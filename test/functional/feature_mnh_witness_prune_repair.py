#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""getblockfrompeer repairs a stripped block on mnhregtest.

node1 is an archive node with 2,400 blocks; block 200 holds a P2MR spend, so its stripped record differs from its full
block. node0 syncs the chain in full, restarts with -witnessprune=2016 and strips heights up to 383. Then
getblockfrompeer on the stripped block 200:
- is refused, nothing is requested: an unknown peer id, and a peer without witness service (RPC errors);
- is requested from a pruned peer (NODE_SIG_PRUNED), which answers notfound: the entry stays stripped and the peer stays;
- is served by the archive peer: the full block replaces the stripped record and reads back byte-identical, and a
  request for a block that is already full is refused.
A repaired block on the active chain is deep and valid, so the next strip batch (every 5 seconds, item 2) strips it
again: the repaired state is checked as soon as it is seen, and the test does not wait for the next batch.
"""

import hashlib
from decimal import Decimal

from test_framework.messages import CInv, MSG_BLOCK, MSG_WITNESS_FLAG, msg_notfound
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

NODE_NETWORK = 1 << 0
NODE_WITNESS = 1 << 3
NODE_SIG_PRUNED = 1 << 13
REPAIRED = 200
TIP = 2400
SEED_A = hashlib.shake_256(b"MNH-19.2 repair key A").digest(72)
SEED_B = hashlib.shake_256(b"MNH-19.2 repair key B").digest(72)


class WitnessPeer(P2PInterface):
    def on_sendmnhoffer(self, message):
        pass


class WitnessPruneRepairTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [[], []]

    def p2mr_spend(self, node, height, key_a, key_b):
        """Spend the coinbase of block `height`, paid to key A, to key B. Returns the txid."""
        coinbase = node.getblock(node.getblockhash(height), 2)["tx"][0]
        amount = Decimal(str(coinbase["vout"][0]["value"]))
        prev = {
            "txid": coinbase["txid"],
            "vout": 0,
            "scriptPubKey": coinbase["vout"][0]["scriptPubKey"]["hex"],
            "amount": float(amount),
        }
        raw = node.createrawtransaction(
            [{"txid": prev["txid"], "vout": 0}],
            [{key_b["address"]: str(amount - Decimal("0.001"))}],
        )
        signed = node.signrawtransactionwithkey(raw, [f"slh:{key_a['seckey']}"], [prev])
        assert signed["complete"], signed
        return node.sendrawtransaction(signed["hex"])

    def newest_peer_id(self, node):
        return max(peer["id"] for peer in node.getpeerinfo())

    def run_test(self):
        node0, node1 = self.nodes
        key_a = node1.createslhdsakey(SEED_A.hex())
        key_b = node1.createslhdsakey(SEED_B.hex())
        self.generatetoaddress(node1, REPAIRED - 1, key_a["address"], sync_fun=self.no_op)
        spend = self.p2mr_spend(node1, 5, key_a, key_b)
        self.generatetoaddress(node1, 1, key_a["address"], sync_fun=self.no_op)
        assert spend in node1.getblock(node1.getblockhash(REPAIRED), 1)["tx"]
        self.generatetoaddress(node1, TIP - REPAIRED, key_a["address"], sync_fun=self.no_op)
        assert_equal(node1.getblockcount(), TIP)

        self.log.info("node0 syncs the chain in full, restarts with -witnessprune=2016 and strips heights up to 383")
        self.connect_nodes(0, 1)
        self.sync_blocks([node0, node1])
        self.disconnect_nodes(0, 1)
        self.restart_node(0, ["-witnessprune=2016"])
        self.wait_until(lambda: node0.getblockheader(node0.getblockhash(TIP - 2016 - 1)).get("stripped") is True, timeout=300)
        assert "stripped" not in node0.getblockheader(node0.getblockhash(TIP - 2016))
        target = node1.getblockhash(REPAIRED)
        full = node1.getblock(target, 0)
        assert node0.getblockheader(target).get("stripped") is True
        assert node0.getblock(target, 0) != full, "the stripped record of block 200 equals its full block"
        self.log.info("gettxoutproof reads the stripped block: the txid merkle proof of its spend is valid (item 5)")
        assert_equal(node0.verifytxoutproof(node0.gettxoutproof([spend], target)), [spend])

        self.log.info("refused: an unknown peer id, and a peer without witness service: the RPC errors")
        assert_raises_rpc_error(-1, "Peer does not exist", node0.getblockfrompeer, target, 999999)
        node0.add_p2p_connection(WitnessPeer(), services=NODE_NETWORK)
        assert_raises_rpc_error(-1, "Pre-SegWit peer", node0.getblockfrompeer, target, self.newest_peer_id(node0))
        node0.disconnect_p2ps()

        self.log.info("a pruned peer is asked and answers notfound: the entry stays stripped, the peer stays connected")
        pruned = node0.add_p2p_connection(WitnessPeer(), services=NODE_NETWORK | NODE_WITNESS | NODE_SIG_PRUNED)
        pruned_id = self.newest_peer_id(node0)
        assert_equal(node0.getblockfrompeer(target, pruned_id), {})
        pruned.wait_for_getdata([int(target, 16)])
        pruned.send_and_ping(msg_notfound(vec=[CInv(MSG_BLOCK | MSG_WITNESS_FLAG, int(target, 16))]))
        assert node0.getblockheader(target).get("stripped") is True
        assert pruned_id in [peer["id"] for peer in node0.getpeerinfo()]
        node0.disconnect_p2ps()

        self.log.info("the archive peer serves the full block: the record is replaced and the block reads back in full")
        self.connect_nodes(0, 1)
        archive_id = self.newest_peer_id(node0)
        assert_equal(node0.getblockfrompeer(target, archive_id), {})
        seen = {}

        def served_in_full():
            # The header and the block are read one after the other: both must show the full block for it to count.
            stripped = "stripped" in node0.getblockheader(target)
            block = node0.getblock(target, 0)
            seen.update(stripped=stripped, block=block)
            return not stripped and block == full

        self.wait_until(served_in_full, timeout=120)
        assert_equal(seen["block"], full)
        assert node0.getblockheader(node0.getblockhash(REPAIRED - 1)).get("stripped") is True
        self.log.info("a request for a block that is already full is refused")
        assert_raises_rpc_error(-1, "Block already downloaded", node0.getblockfrompeer, node0.getbestblockhash(), archive_id)


if __name__ == "__main__":
    WitnessPruneRepairTest(__file__).main()

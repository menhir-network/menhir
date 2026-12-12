#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Witness pruning on mnhregtest: advertising, inv, dumptxoutset, restarts and peer-served stripped blocks (ADR 0010, items 6, 7 and 9).

Chain X from node1 (archive): 2400 blocks, the P2MR spend T in block 300. node0 is witness pruned (D = 2016) and stores
heights below 384 stripped. node2 runs with -prune=550 (advertises neither SIG bit). node3 and node4 are fresh full nodes
that get the blocks below 300 by submitblock; a peer that answers every full-block request with the stripped form
(item 9) serves block 300 to node3 with its parent known and to node4 with its parent unknown; the honest node1 then
supplies the full block.
"""

import hashlib
from decimal import Decimal
from io import BytesIO

from test_framework.messages import BlockTransactionsRequest, CBlock, CBlockHeader, CInv, msg_block, msg_getblocks, msg_getblocktxn, msg_getdata, msg_headers
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

D = 2016
X_TIP = 2400
T_HEIGHT = 300
STRIP_LINE = X_TIP - D
MSG_STRIPPED_BLOCK = 6
CInv.typemap[MSG_STRIPPED_BLOCK] = "StrippedBlock"
SEED_A = hashlib.shake_256(b"MNH-19.2 serve key A").digest(72)
SEED_B = hashlib.shake_256(b"MNH-19.2 serve key B").digest(72)


class WitnessPeer(P2PInterface):
    """Accepts the node's MNH offer announcements, which these tests do not use."""

    def on_sendmnhoffer(self, message):
        pass


class InvObserver(WitnessPeer):
    """Records the inv messages of getblocks and does not request what they announce."""

    def on_inv(self, message):
        pass


class StrippedServer(WitnessPeer):
    """Answers every full-block request with the stripped form it is given (ADR 0010, item 9)."""

    def __init__(self, stripped):
        super().__init__()
        self.stripped = stripped  # {block hash as int: stripped serialization}
        self.requested = []

    def on_getdata(self, message):
        for inv in message.inv:
            self.requested.append(inv.hash)
            if inv.hash in self.stripped:
                block = CBlock()
                block.deserialize(BytesIO(self.stripped[inv.hash]))
                self.send_without_ping(msg_block(block))


class WitnessServeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 5
        self.extra_args = [
            ["-debug=blockstorage"],
            [],
            ["-prune=550"],
            [],
            [],
        ]

    def debug_log_has(self, node, text):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            return any(text in line for line in log)

    def tip_status(self, node, block_hash):
        return next(t["status"] for t in node.getchaintips() if t["hash"] == block_hash)

    def run_test(self):
        node0, node1, node2, node3, node4 = self.nodes
        self.no_op_sync = self.no_op
        for a, b in ((0, 1), (1, 2), (2, 3), (3, 4)):
            self.disconnect_nodes(a, b)

        self.log.info("X: node1 builds the chain, with the P2MR spend T of the coinbase of block 5 mined at height 300")
        key_a = node1.createslhdsakey(SEED_A.hex())
        key_b = node1.createslhdsakey(SEED_B.hex())
        self.generatetoaddress(node1, T_HEIGHT - 1, key_a["address"], sync_fun=self.no_op_sync)
        coinbase = node1.getblock(node1.getblockhash(5), 2)["tx"][0]
        amount = Decimal(str(coinbase["vout"][0]["value"]))
        prev = {
            "txid": coinbase["txid"],
            "vout": 0,
            "scriptPubKey": coinbase["vout"][0]["scriptPubKey"]["hex"],
            "amount": float(amount),
        }
        raw = node1.createrawtransaction([{"txid": prev["txid"], "vout": 0}], [{key_b["address"]: str(amount - Decimal("0.001"))}])
        signed = node1.signrawtransactionwithkey(raw, [f"slh:{key_a['seckey']}"], [prev])
        assert signed["complete"], signed
        t_txid = node1.sendrawtransaction(signed["hex"])
        self.generatetoaddress(node1, 1, key_a["address"], sync_fun=self.no_op_sync)
        assert t_txid in node1.getblock(node1.getblockhash(T_HEIGHT), 1)["tx"]
        self.generatetoaddress(node1, X_TIP - T_HEIGHT, key_a["address"], sync_fun=self.no_op_sync)

        self.log.info("node0 syncs X in full, then restarts with -witnessprune=2016 and strips below the line")
        self.connect_nodes(0, 1)
        self.sync_blocks([node0, node1])
        self.disconnect_nodes(0, 1)
        self.restart_node(0, ["-witnessprune=2016", "-debug=blockstorage"])
        self.wait_until(lambda: node0.getblockheader(node0.getblockhash(STRIP_LINE - 1)).get("stripped") is True, timeout=180)
        assert node0.getblockheader(node0.getblockhash(T_HEIGHT)).get("stripped") is True

        self.log.info("advertising: SIG_PRUNED on node0, SIG_ARCHIVE on node1, neither on a -prune node")
        names0 = node0.getnetworkinfo()["localservicesnames"]
        names1 = node1.getnetworkinfo()["localservicesnames"]
        names2 = node2.getnetworkinfo()["localservicesnames"]
        assert "SIG_PRUNED" in names0 and "SIG_ARCHIVE" not in names0 and "NETWORK" not in names0, names0
        assert "SIG_ARCHIVE" in names1 and "SIG_PRUNED" not in names1 and "NETWORK" in names1, names1
        assert "SIG_PRUNED" not in names2 and "SIG_ARCHIVE" not in names2, names2
        self.log.info("the version services: node1 sees node0 as SIG_PRUNED once they are connected")
        self.connect_nodes(0, 1)
        peer0 = next(p for p in node1.getpeerinfo() if p["subver"] == node0.getnetworkinfo()["subversion"])
        assert "SIG_PRUNED" in peer0["servicesnames"] and "SIG_ARCHIVE" not in peer0["servicesnames"], peer0["servicesnames"]
        self.disconnect_nodes(0, 1)

        self.log.info("dumptxoutset rollback to 300 across the strip line: node0 and the archive node write the same file")
        path0 = node0.datadir_path / "rollback0.dat"
        path1 = node1.datadir_path / "rollback1.dat"
        dump0 = node0.dumptxoutset(str(path0), rollback=T_HEIGHT)
        dump1 = node1.dumptxoutset(str(path1), rollback=T_HEIGHT)
        assert_equal(dump0["txoutset_hash"], dump1["txoutset_hash"])
        assert_equal(dump0["base_height"], T_HEIGHT)
        assert_equal(node0.getblockcount(), X_TIP)
        assert_equal(path0.read_bytes(), path1.read_bytes())

        self.log.info("inv: a getblocks answer never carries a stripped block")
        p2p0 = node0.add_p2p_connection(InvObserver())
        getblocks = msg_getblocks()
        getblocks.locator.vHave = [int(node0.getblockhash(0), 16)]
        p2p0.send_without_ping(getblocks)
        p2p0.wait_until(lambda: p2p0.last_message.get("inv") is not None, timeout=60)
        announced = {item.hash for item in p2p0.last_message["inv"].inv}
        for height in range(1, STRIP_LINE):
            assert int(node1.getblockhash(height), 16) not in announced, f"stripped block at height {height} in inv"
        assert int(node1.getblockhash(STRIP_LINE), 16) in announced

        self.log.info("getblocktxn for a stripped block of node0: no reply (ADR 0010, item 5)")
        p2p_txn = node0.add_p2p_connection(WitnessPeer())
        getblocktxn = msg_getblocktxn()
        getblocktxn.block_txn_request = BlockTransactionsRequest(int(node0.getblockhash(1), 16), [0])
        p2p_txn.send_without_ping(getblocktxn)
        p2p_txn.sync_with_ping()
        assert "blocktxn" not in p2p_txn.last_message and "notfound" not in p2p_txn.last_message, p2p_txn.last_message

        self.log.info("the archive node restarts twice: same tip, same services")
        tip1 = node1.getbestblockhash()
        for _ in range(2):
            self.restart_node(1)
            assert_equal(node1.getbestblockhash(), tip1)
            assert "SIG_ARCHIVE" in node1.getnetworkinfo()["localservicesnames"]

        self.log.info("node2 has no SIG bit: MSG_STRIPPED_BLOCK is answered with notfound before any lookup")
        p2p2 = node2.add_p2p_connection(WitnessPeer())
        p2p2.send_without_ping(msg_getdata([CInv(MSG_STRIPPED_BLOCK, int(node2.getblockhash(0), 16))]))
        p2p2.wait_until(lambda: p2p2.last_message.get("notfound") is not None, timeout=60)

        self.log.info("node2 holds block 1, deeper than D: without the SIG bit MSG_STRIPPED_BLOCK is still notfound (ADR 0010, item 9)")
        for height in range(1, X_TIP + 1):
            node2.submitblock(node1.getblock(node1.getblockhash(height), 0))
        assert_equal(node2.getblockcount(), X_TIP)
        p2p2_deep = node2.add_p2p_connection(WitnessPeer())
        p2p2_deep.send_without_ping(msg_getdata([CInv(MSG_STRIPPED_BLOCK, int(node2.getblockhash(1), 16))]))
        p2p2_deep.wait_until(lambda: p2p2_deep.last_message.get("notfound") is not None, timeout=60)
        assert "block" not in p2p2_deep.last_message, "node2 served a stripped block without the SIG bit"

        self.log.info("item 9: a peer answers a full-block request with the stripped form; node3 has the parent, node4 does not")
        block300 = CBlock()
        block300.deserialize(BytesIO(bytes.fromhex(node1.getblock(node1.getblockhash(T_HEIGHT), 0))))
        hash300 = node1.getblockhash(T_HEIGHT)
        stripped300 = bytes.fromhex(node0.getblock(hash300, 0))
        assert stripped300 != bytes.fromhex(node1.getblock(hash300, 0))
        stripped_by_hash = {int(hash300, 16): stripped300}
        for height in range(1, T_HEIGHT):
            node3.submitblock(node1.getblock(node1.getblockhash(height), 0))
        assert_equal(node3.getblockcount(), T_HEIGHT - 1)

        self.log.info("node3, parent known: the stripped answer does not invalidate block 300")
        server3 = node3.add_p2p_connection(StrippedServer(stripped_by_hash))
        server3.send_without_ping(msg_headers([CBlockHeader(block300)]))
        server3.wait_until(lambda: int(hash300, 16) in server3.requested, timeout=60, check_connected=False)
        self.wait_until(lambda: node3.getblockcount() == T_HEIGHT - 1 and self.tip_status(node3, hash300) != "invalid", timeout=60)
        assert_equal(node3.getbestblockhash(), node1.getblockhash(T_HEIGHT - 1))
        assert self.debug_log_has(node3, "mutated"), "no BLOCK_MUTATED path ran on node3"
        assert "invalid" not in self.tip_status(node3, hash300)
        result = node3.submitblock(stripped300.hex())
        assert result is not None, "the stripped block was accepted by submitblock"
        assert all(t["status"] != "invalid" for t in node3.getchaintips() if t["hash"] == hash300)
        self.connect_nodes(3, 1)
        self.sync_blocks([node1, node3], timeout=300)
        assert_equal(node3.getbestblockhash(), node1.getbestblockhash())
        assert_equal(node3.getblock(hash300, 0), node1.getblock(hash300, 0))

        self.log.info("node4, parent data unknown: node4 knows the header of block 299 but not its data, and requests block 300")
        for height in range(1, T_HEIGHT - 1):
            node4.submitblock(node1.getblock(node1.getblockhash(height), 0))
        assert_equal(node4.getblockcount(), T_HEIGHT - 2)
        block299 = CBlock()
        block299.deserialize(BytesIO(bytes.fromhex(node1.getblock(node1.getblockhash(T_HEIGHT - 1), 0))))
        server4 = node4.add_p2p_connection(StrippedServer(stripped_by_hash))
        server4.send_without_ping(msg_headers([CBlockHeader(block299), CBlockHeader(block300)]))
        server4.wait_until(lambda: int(hash300, 16) in server4.requested, timeout=60, check_connected=False)
        self.wait_until(lambda: self.debug_log_has(node4, "mutated"), timeout=60)
        assert_equal(node4.getbestblockhash(), node1.getblockhash(T_HEIGHT - 2))
        assert all(t["status"] != "invalid" for t in node4.getchaintips() if t["hash"] == hash300)
        self.connect_nodes(4, 1)
        self.sync_blocks([node1, node4], timeout=300)
        assert_equal(node4.getbestblockhash(), node1.getbestblockhash())
        assert_equal(node4.getblock(hash300, 0), node1.getblock(hash300, 0))


if __name__ == "__main__":
    WitnessServeTest(__file__).main()

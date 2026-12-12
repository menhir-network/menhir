#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""(B5): nodes of the previous and the new binary on one network across a policy change.

Nodes 0-1 run the previous binary, the first tagged build of the Menhir names (e812a279b3). Nodes 2-3 run
the current build. The two builds have the same consensus and the same policy source, so the divergence between
them comes from startup options, as decision allows: the previous nodes run -dustrelayfee=0.01, the current
nodes run -datacarriersize=80. Outputs on mnhregtest must be P2MR or OP_RETURN (pq_only_outputs), so the two kinds
of transaction are:

- DUST: a P2MR output of 50000 sat. It is dust on the previous nodes (1000 sat/vB) and not on the current nodes
  (default 3 sat/vB): standard under the new policy only.
- DATA: an OP_RETURN output with 100 bytes of data. It is standard on the previous nodes, whose default limit is
  100000 vbytes, and refused by the current nodes, whose limit is 80 bytes: standard under the old policy only.

For each kind the test reads the mempool acceptance of every node, relays the transaction from a node of one version
and checks which nodes hold it, and then mines a block containing it from each side: once from the miner's mempool
and once given to generateblock. Every node must accept every block and end on the same tip, and no node may be
banned, lose a peer or misbehave (no line of MISBEHAVIOUR_LOG in its debug log).
"""

import contextlib
import hashlib
import time

from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, tx_from_hex
from test_framework.script import CScript, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

# The framework reads the previous binaries from PREVIOUS_RELEASES_DIR/<label>/bin, where the label is the version
# written as vMAJOR.MINOR: 320100 is read as v32.1, the label of the first tagged build of the Menhir names (MNH-15).
PREVIOUS_VERSION = 320100
PREVIOUS = [0, 1]
CURRENT = [2, 3]
KEY_TAG = b"MNH-57.13 upgrade across a policy change"
COINBASE_SATS = 5_000_000_000
COINBASE_MATURITY = 100
DUST_SATS = 50_000
DATA_PAYLOAD = 100
FEE_SATS = 50_000
# A relayed transaction reaches a peer after its INV trickles out, a few seconds on average. A peer that refuses
# it never announces it back, so its absence is read after this grace period.
RELAY_GRACE = 15
SATS = 100_000_000

# Debug-log lines of a misbehaviour: a Misbehaving score, a punishment skipped for a NoBan or manual peer
# ("Not punishing ..."), or a discouragement ("discouraged", "discouraging"). None may appear on any node in the phase.
MISBEHAVIOUR_LOG = ["Misbehaving", "discourag", "punishing"]


def btc(sats):
    """Exact MNH amount with 8 decimals, as the float the RPCs take."""
    return float(f"{sats // SATS}.{sats % SATS:08d}")


def unsigned_tx_hex(inputs, outputs):
    """Unsigned transaction from (txid, vout) inputs and (sats, scriptPubKey bytes) outputs."""
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(int(txid, 16), vout)) for txid, vout in inputs]
    tx.vout = [CTxOut(sats, spk) for sats, spk in outputs]
    return tx.serialize().hex()


class MnhUpgradePolicySplitTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.chain = "mnhregtest"
        self.num_nodes = 4
        self.extra_args = [
            ["-dustrelayfee=0.01"],
            ["-dustrelayfee=0.01"],
            ["-datacarriersize=80"],
            ["-datacarriersize=80"],
        ]

    def setup_network(self):
        # Without the previous binaries this test has nothing to compare: it is skipped, not passed.
        self.skip_if_no_previous_releases()
        self.add_nodes(
            self.num_nodes,
            self.extra_args,
            versions=[PREVIOUS_VERSION, PREVIOUS_VERSION, None, None],
        )
        self.start_nodes()
        for a in range(self.num_nodes):
            for b in range(a + 1, self.num_nodes):
                self.connect_nodes(a, b)

    def spend_coinbase(self, height, outputs):
        """Signed transaction spending the coinbase of block height, which pays this test's P2MR key, to outputs
        (sats, scriptPubKey bytes) plus the change back to the key."""
        node = self.nodes[2]
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        assert_equal(cb["vout"][0]["scriptPubKey"]["hex"], self.key["scriptPubKey"])
        assert_equal(cb["vout"][0]["value"], 50)
        spk = bytes.fromhex(self.key["scriptPubKey"])
        change = COINBASE_SATS - sum(sats for sats, _ in outputs) - FEE_SATS
        raw = unsigned_tx_hex([(cb["txid"], 0)], outputs + [(change, spk)])
        signed = node.signrawtransactionwithkey(
            raw,
            ["slh:" + self.key["seckey"]],
            [
                {
                    "txid": cb["txid"],
                    "vout": 0,
                    "scriptPubKey": self.key["scriptPubKey"],
                    "amount": btc(COINBASE_SATS),
                }
            ],
        )
        assert signed["complete"], signed.get("errors")
        return signed["hex"]

    def relay_and_check(self, name, raw, sender, holders):
        """Send raw to node sender; the nodes in holders must keep it in their mempool and the others must not."""
        txid = self.nodes[sender].sendrawtransaction(raw)
        self.wait_until(
            lambda: all(txid in self.nodes[i].getrawmempool() for i in holders),
            timeout=120,
        )
        time.sleep(RELAY_GRACE)
        held = {}
        for i in range(self.num_nodes):
            held[i] = txid in self.nodes[i].getrawmempool()
            assert_equal(held[i], i in holders)
        self.log.info(
            f"{name} sent to node {sender}: in the mempool of nodes {[i for i in range(self.num_nodes) if held[i]]}"
        )
        return txid, held

    def mine_and_check(self, label, miner, txid, *, raw=None):
        """Mine one block on node miner, with txid from the mempool or given as raw, and check that all nodes accept it."""
        if raw is None:
            block = self.generatetoaddress(
                self.nodes[miner], 1, self.key["address"], sync_fun=self.sync_blocks
            )[0]
        else:
            block = self.generateblock(
                self.nodes[miner], self.key["address"], [raw], sync_fun=self.sync_blocks
            )["hash"]
        assert txid in self.nodes[miner].getblock(block)["tx"]
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), block)
        self.log.info(
            f"{label}: block {block[:16]} mined by node {miner}; every node accepts it and has the same tip"
        )

    def run_test(self):
        for i, node in enumerate(self.nodes):
            role = "previous" if i in PREVIOUS else "current"
            self.log.info(f"node {i} ({role}): {node.getnetworkinfo()['subversion']}")

        # P2MR key of this test, as the partition test does: every block pays it, and it spends its coinbases.
        self.key = self.nodes[2].createslhdsakey(
            hashlib.shake_256(KEY_TAG).hexdigest(72)
        )
        assert_equal(len(self.key["seckey"]), 192)
        self.generatetoaddress(
            self.nodes[2],
            COINBASE_MATURITY + 10,
            self.key["address"],
            sync_fun=self.sync_blocks,
        )

        dust_out = [(DUST_SATS, bytes.fromhex(self.key["scriptPubKey"]))]
        data_out = [(0, CScript([OP_RETURN, bytes(DATA_PAYLOAD)]))]
        # One coinbase per transaction: relayed DUST, relayed DATA, raw DUST (generateblock), raw DATA (generateblock).
        dust_hex = self.spend_coinbase(1, dust_out)
        data_hex = self.spend_coinbase(2, data_out)
        dust_raw = self.spend_coinbase(3, dust_out)
        data_raw = self.spend_coinbase(4, data_out)
        self.log.info("signed the four transactions of the matrix")

        # 1. Standardness of each kind on each node, read from testmempoolaccept.
        standard = {}
        for name, raw in (("DUST", dust_hex), ("DATA", data_hex)):
            for i, node in enumerate(self.nodes):
                res = node.testmempoolaccept([raw])[0]
                standard[(name, i)] = (res["allowed"], res.get("reject-reason", ""))
                expected = (i in CURRENT) if name == "DUST" else (i in PREVIOUS)
                self.log.info(
                    f"{name} standard on node {i}: {res['allowed']} {standard[(name, i)][1]}"
                )
                assert_equal(res["allowed"], expected)

        # 2.-4. Relay, blocks and the end state. Every node's debug log is watched for misbehaviour over the whole
        # phase, and the peers at the end must be the ones at the start.
        peers_before = {
            i: sorted(p["id"] for p in node.getpeerinfo())
            for i, node in enumerate(self.nodes)
        }
        with contextlib.ExitStack() as watched:
            for node in self.nodes:
                watched.enter_context(
                    node.assert_debug_log(
                        expected_msgs=[], unexpected_msgs=MISBEHAVIOUR_LOG
                    )
                )

            # 2. Relay and mempool. DUST enters at a current node, DATA at a previous node.
            dust_txid, dust_held = self.relay_and_check(
                "DUST", dust_hex, sender=2, holders=CURRENT
            )
            data_txid, data_held = self.relay_and_check(
                "DATA", data_hex, sender=0, holders=PREVIOUS
            )

            # 3. Blocks from each side with each kind.
            self.mine_and_check("DUST from the mempool of a current node", 2, dust_txid)
            self.mine_and_check(
                "DATA from the mempool of a previous node", 0, data_txid
            )
            self.mine_and_check(
                "DUST given to generateblock by a previous node",
                0,
                tx_from_hex(dust_raw).txid_hex,
                raw=dust_raw,
            )
            self.mine_and_check(
                "DATA given to generateblock by a current node",
                2,
                tx_from_hex(data_raw).txid_hex,
                raw=data_raw,
            )

            # 4. No ban, no lost peer and the same peers as before the phase, on any node.
            for i, node in enumerate(self.nodes):
                assert_equal(node.listbanned(), [])
                assert_equal(len(node.getpeerinfo()), self.num_nodes - 1)
                assert_equal(
                    sorted(p["id"] for p in node.getpeerinfo()), peers_before[i]
                )

        self.log.info(
            "MATRIX (kind, node, version): standard (reject reason) | in mempool after relay"
        )
        for name, held in (("DUST", dust_held), ("DATA", data_held)):
            for i in range(self.num_nodes):
                ok, reason = standard[(name, i)]
                role = "previous" if i in PREVIOUS else "current"
                self.log.info(
                    f"  {name:4} node {i} {role:8} standard={ok!s:5} {reason:12} mempool={held[i]}"
                )


if __name__ == "__main__":
    MnhUpgradePolicySplitTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise MNH-10 policy changes across its actual parent and merge binaries."""

import contextlib
import hashlib

from feature_mnh_upgrade_policy_split import (
    COINBASE_MATURITY, COINBASE_SATS, CURRENT, FEE_SATS, KEY_TAG,
    MISBEHAVIOUR_LOG, PREVIOUS, MnhUpgradePolicySplitTest, btc,
)
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, tx_from_hex
from test_framework.util import assert_equal


class MnhUpgradePolicyBinaryTest(MnhUpgradePolicySplitTest):
    def set_test_params(self):
        super().set_test_params()
        self.extra_args = [[] for _ in range(self.num_nodes)]

    def run_test(self):
        self.key = self.nodes[2].createslhdsakey(hashlib.shake_256(KEY_TAG).hexdigest(72))
        self.generatetoaddress(self.nodes[2], COINBASE_MATURITY + 30, self.key["address"], sync_fun=self.sync_blocks)
        spk = bytes.fromhex(self.key["scriptPubKey"])
        dust = self.spend_coinbase(1, [(1000, spk)])

        parents = []
        prevouts = []
        child = CTransaction()
        for height in range(2, 26):
            raw = self.spend_coinbase(height, [])
            parent = tx_from_hex(raw)
            parents.append(raw)
            child.vin.append(CTxIn(COutPoint(int(parent.txid_hex, 16), 0)))
            prevouts.append({"txid": parent.txid_hex, "vout": 0, "scriptPubKey": self.key["scriptPubKey"],
                             "amount": btc(COINBASE_SATS - FEE_SATS)})
        child.vout = [CTxOut(24 * (COINBASE_SATS - FEE_SATS) - FEE_SATS, spk)]
        signed = self.nodes[2].signrawtransactionwithkey(
            child.serialize().hex(), ["slh:" + self.key["seckey"]], prevouts)
        assert signed["complete"], signed
        package = parents + [signed["hex"]]
        weight = sum(self.nodes[2].decoderawtransaction(raw)["weight"] for raw in package)
        assert 404000 < weight < 820000, weight
        self.log.info(f"Package weight: {weight} WU")

        for i, node in enumerate(self.nodes):
            result = node.testmempoolaccept([dust])[0]
            assert_equal(result["allowed"], i in PREVIOUS)
            if i in CURRENT:
                assert_equal(result["reject-reason"], "dust")
            results = node.testmempoolaccept(package)
            if i in PREVIOUS:
                assert all(r.get("package-error") == "package-too-large" for r in results), results
            else:
                assert all(r.get("allowed") for r in results), results

        peers = [sorted(p["id"] for p in node.getpeerinfo()) for node in self.nodes]
        with contextlib.ExitStack() as watched:
            for node in self.nodes:
                watched.enter_context(node.assert_debug_log(expected_msgs=[], unexpected_msgs=MISBEHAVIOUR_LOG))
            dust_txid, _ = self.relay_and_check("DUST", dust, sender=0, holders=PREVIOUS)
            self.mine_and_check("DUST from previous node", 0, dust_txid)
            for raw in package:
                self.nodes[2].sendrawtransaction(raw)
            ids = [tx_from_hex(raw).txid_hex for raw in package]
            self.wait_until(lambda: all(txid in self.nodes[3].getrawmempool() for txid in ids), timeout=180)
            assert all(txid in self.nodes[2].getrawmempool() for txid in ids)
            assert ids[-1] not in self.nodes[0].getrawmempool()
            assert ids[-1] not in self.nodes[1].getrawmempool()
            block = self.generatetoaddress(self.nodes[2], 1, self.key["address"], sync_fun=self.sync_blocks)[0]
            assert all(txid in self.nodes[2].getblock(block)["tx"] for txid in ids)
            self.log.info(f"Package block {block}: all 25 transactions mined by current node")
            for i, node in enumerate(self.nodes):
                assert_equal(node.getbestblockhash(), block)
                assert_equal(node.listbanned(), [])
                assert_equal(sorted(p["id"] for p in node.getpeerinfo()), peers[i])


if __name__ == "__main__":
    MnhUpgradePolicyBinaryTest(__file__).main()

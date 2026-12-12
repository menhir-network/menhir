#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""MNH-10: P2MR dust and replacement fee boundaries."""

from feature_mnh_p2mr import MnhP2mrTest, SEED_A, p2mr_script, leaf_hash, to_hex
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, tx_from_hex
from test_framework.script import CScript, OP_RETURN
from test_framework.util import assert_equal


class MnhDustFeeTest(MnhP2mrTest):
    def set_test_params(self):
        super().set_test_params()

    def run_test(self):
        node = self.nodes[0]
        assert_equal(node.getmempoolinfo()["limitclustersize"], 205000)
        key = node.createslhdsakey(SEED_A.hex())
        script = p2mr_script(leaf_hash(bytes.fromhex(key["leaf_script"])))
        self.generatetoaddress(node, 130, key["address"])
        prev = self.coinbase_utxo(node, 1)
        value = round(prev["amount"] * COIN)

        def spend(output, fee):
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(int(prev["txid"], 16), 0), b"", 0xfffffffd)]
            tx.vout = [CTxOut(output, script), CTxOut(value - output - fee, script)]
            signed = node.signrawtransactionwithkey(to_hex(tx), ["slh:" + key["seckey"]], [prev], "DEFAULT")
            assert signed["complete"], signed
            return signed["hex"]

        below = spend(12464, 10000)
        result = node.testmempoolaccept([below])[0]
        assert_equal(result["allowed"], False)
        assert_equal(result["reject-reason"], "dust")
        at = spend(12465, 10000)
        result = node.testmempoolaccept([at])[0]
        assert result["allowed"], result
        vsize = node.decoderawtransaction(at)["vsize"]
        assert_equal(len(tx_from_hex(at).wit.vtxinwit[0].scriptWitness.stack[0]), 16224)
        txid = node.sendrawtransaction(at)
        assert node.prioritisetransaction(txid, 0, 0)
        bump = (vsize * 100 + 999) // 1000
        result = node.testmempoolaccept([spend(12465, 10000 + bump - 1)])[0]
        assert_equal(result["allowed"], False)
        result = node.testmempoolaccept([spend(12465, 10000 + bump)])[0]
        assert result["allowed"], result

        # Fill a single cluster to its exact 205,000-vbyte limit using signed
        # P2MR spends, then try one byte beyond it.
        prev = self.coinbase_utxo(node, 2)
        value = round(prev["amount"] * COIN)
        total = 0

        def chain_spend(padding):
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(int(prev["txid"], 16), 0), b"", 0xfffffffd)]
            tx.vout = [CTxOut(value - 10000, script)]
            if padding is not None:
                tx.vout.append(CTxOut(0, CScript([OP_RETURN, bytes(padding)])))
            signed = node.signrawtransactionwithkey(to_hex(tx), ["slh:" + key["seckey"]], [prev], "DEFAULT")
            assert signed["complete"], signed
            return signed["hex"]

        for _ in range(24):
            raw = chain_spend(4000)
            decoded = node.decoderawtransaction(raw)
            total += decoded["vsize"]
            node.sendrawtransaction(raw)
            value -= 10000
            prev = {"txid": decoded["txid"], "vout": 0, "scriptPubKey": script.hex(), "amount": value / COIN}

        probe = chain_spend(6000)
        padding = 6000 + 205000 - total - node.decoderawtransaction(probe)["vsize"]
        at_limit = chain_spend(padding)
        over_limit = chain_spend(padding + 1)
        assert_equal(total + node.decoderawtransaction(at_limit)["vsize"], 205000)
        assert_equal(total + node.decoderawtransaction(over_limit)["vsize"], 205001)
        result = node.testmempoolaccept([over_limit])[0]
        assert_equal(result["allowed"], False)
        result = node.testmempoolaccept([at_limit])[0]
        assert result["allowed"], result

        # A full 25-transaction child-with-parents package has 24 signed
        # parents and a child spending all 24 outputs, so it is nearly 199 kB.
        parents = []
        child_prevs = []
        child = CTransaction()
        total_value = 0
        for height in range(3, 27):
            coin = self.coinbase_utxo(node, height)
            coin_value = round(coin["amount"] * COIN)
            parent = CTransaction()
            parent.vin = [CTxIn(COutPoint(int(coin["txid"], 16), 0), b"", 0xfffffffd)]
            parent.vout = [CTxOut(coin_value - 10000, script)]
            signed = node.signrawtransactionwithkey(to_hex(parent), ["slh:" + key["seckey"]], [coin], "DEFAULT")
            assert signed["complete"], signed
            parents.append(signed["hex"])
            parent_tx = tx_from_hex(signed["hex"])
            child.vin.append(CTxIn(COutPoint(int(parent_tx.txid_hex, 16), 0), b"", 0xfffffffd))
            child_prevs.append({"txid": parent_tx.txid_hex, "vout": 0, "scriptPubKey": script.hex(), "amount": (coin_value - 10000) / COIN})
            total_value += coin_value - 10000
        child.vout = [CTxOut(total_value - 10000, script)]
        signed_child = node.signrawtransactionwithkey(to_hex(child), ["slh:" + key["seckey"]], child_prevs, "DEFAULT")
        assert signed_child["complete"], signed_child
        package = parents + [signed_child["hex"]]
        package_weight = sum(node.decoderawtransaction(raw)["weight"] for raw in package)
        assert 404000 < package_weight < 820000, package_weight
        results = node.testmempoolaccept(package)
        assert_equal(len(results), 25)
        for entry in results:
            assert entry["allowed"], entry

        # Padding contributes 25,240 WU to the measured 794,758 WU
        # package. Two explicit ALL sighashes add one witness byte each;
        # a third gives the adjacent 820,001 WU package.
        for extra in (2, 3):
            parents = []
            child_prevs = []
            child = CTransaction()
            total_value = 0
            for index, height in enumerate(range(3, 27)):
                coin = self.coinbase_utxo(node, height)
                coin_value = round(coin["amount"] * COIN)
                parent = CTransaction()
                parent.vin = [CTxIn(COutPoint(int(coin["txid"], 16), 0), b"", 0xfffffffd)]
                parent.vout = [CTxOut(coin_value - 10000, script)]
                if index == 0:
                    parent.vout.append(CTxOut(0, CScript([OP_RETURN, bytes(6295)])))
                signed = node.signrawtransactionwithkey(to_hex(parent), ["slh:" + key["seckey"]], [coin], "ALL" if index < extra else "DEFAULT")
                assert signed["complete"], signed
                parents.append(signed["hex"])
                parent_tx = tx_from_hex(signed["hex"])
                child.vin.append(CTxIn(COutPoint(int(parent_tx.txid_hex, 16), 0), b"", 0xfffffffd))
                child_prevs.append({"txid": parent_tx.txid_hex, "vout": 0, "scriptPubKey": script.hex(), "amount": (coin_value - 10000) / COIN})
                total_value += coin_value - 10000
            child.vout = [CTxOut(total_value - 10000, script)]
            signed = node.signrawtransactionwithkey(to_hex(child), ["slh:" + key["seckey"]], child_prevs, "DEFAULT")
            assert signed["complete"], signed
            package = parents + [signed["hex"]]
            assert_equal(sum(node.decoderawtransaction(raw)["weight"] for raw in package), 820000 + extra - 2)
            results = node.testmempoolaccept(package)
            assert_equal(len(results), 25)
            if extra == 2:
                assert all(entry.get("package-error") != "package-too-large" for entry in results), results
            else:
                assert all(entry.get("package-error") == "package-too-large" for entry in results), results


if __name__ == "__main__":
    MnhDustFeeTest(__file__).main()

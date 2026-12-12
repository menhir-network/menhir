#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""signrawtransactionwithwallet signs a P2MR transaction with several inputs.

Every key is imported with its own importdescriptors call, so each one is a ScriptPubKeyMan of its own. A signing call
runs one pass per ScriptPubKeyMan, and a pass holds only its own keys: the signature made by one pass must survive the
passes that follow. A 2-input and a 3-input spend, with and without prevtxs, must come back complete, with no errors,
and be accepted by testmempoolaccept. A 1-input spend is the control.
"""

import hashlib

from test_framework.test_framework import BitcoinTestFramework

COIN = 100_000_000
RESERVE_PER_INPUT = 10_000  # sat per input left to fee: about 2 sat/vB for a P2MR input


def seed(label):
    return hashlib.shake_256(b"MNH-57.7.1 functional " + label.encode()).digest(72).hex()


def sat_str(sat):
    assert sat > 0
    return f"{sat // COIN}.{sat % COIN:08d}"


class MnhMultiSignTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def new_key(self, node, label):
        return node.createslhdsakey(seed(label))

    def import_key(self, wallet, node, key):
        secret = f"mr(slh({key['seckey']}))"
        checksum = node.getdescriptorinfo(secret)["checksum"]
        res = wallet.importdescriptors([{"desc": f"{secret}#{checksum}", "timestamp": "now"}])
        assert all(r["success"] for r in res), "every key imports"

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="miner", blank=True)
        miner = node.get_wallet_rpc("miner")
        miner_key = self.new_key(node, "miner")
        self.import_key(miner, node, miner_key)
        node.generatetoaddress(101, miner_key["address"], called_by_framework=True)

        node.createwallet(wallet_name="w", blank=True)
        w = node.get_wallet_rpc("w")
        keys = [self.new_key(node, f"key {i}") for i in range(3)]
        for key in keys:
            self.import_key(w, node, key)
        external = self.new_key(node, "external")["address"]

        # Keys 0 and 1 are paid by one transaction, key 2 by another.
        change = {"change_address": miner_key["address"], "fee_rate": 1}
        assert miner.send(outputs=[{keys[0]["address"]: 1}, {keys[1]["address"]: 1}], options=change)["complete"]
        assert miner.send(outputs=[{keys[2]["address"]: 1}], options=change)["complete"]
        node.generatetoaddress(1, miner_key["address"], called_by_framework=True)

        by_address = {u["address"]: u for u in w.listunspent()}
        u0, u1, u2 = (by_address[k["address"]] for k in keys)
        assert u0["txid"] == u1["txid"] and u0["txid"] != u2["txid"], "keys 0 and 1 share a funding transaction"
        cases = [
            ("2 inputs of one funding transaction", [u0, u1]),
            ("2 inputs of two funding transactions", [u0, u2]),
            ("3 inputs", [u0, u1, u2]),
            ("1 input (control)", [u0]),
        ]
        for label, utxos in cases:
            for with_prevtxs in (False, True):
                self.check_spend(w, node, label, utxos, external, with_prevtxs)
        self.check_foreign_input(w, node, miner, miner_key, u0, external, change)
        self.log.info(" PASS: multi-input P2MR signing across keystores")

    def check_foreign_input(self, wallet, node, miner, miner_key, owned, external, change):
        """Failure: the second input's key is not in the wallet. The owned input is signed, the foreign one is not and
        is the only entry of errors, and the transaction is incomplete."""
        foreign = self.new_key(node, "foreign")
        funded = miner.send(outputs=[{foreign["address"]: 1}], options=change)
        assert funded["complete"], "the foreign key is paid"
        node.generatetoaddress(1, miner_key["address"], called_by_framework=True)
        fvout = next(o["n"] for o in node.decoderawtransaction(miner.gettransaction(funded["txid"])["hex"])["vout"]
                     if o["scriptPubKey"]["hex"] == foreign["scriptPubKey"])
        total = round(owned["amount"] * COIN) + COIN
        raw = node.createrawtransaction([{"txid": owned["txid"], "vout": owned["vout"]}, {"txid": funded["txid"], "vout": fvout}],
                                        [{external: sat_str(total - 2 * RESERVE_PER_INPUT)}])
        prevtxs = [{"txid": funded["txid"], "vout": fvout, "scriptPubKey": foreign["scriptPubKey"], "amount": 1}]
        signed = wallet.signrawtransactionwithwallet(raw, prevtxs)
        assert not signed["complete"], "foreign: the transaction stays incomplete"
        errors = signed.get("errors", [])
        assert len(errors) == 1, f"foreign: exactly one input in errors ({errors})"
        assert (errors[0]["txid"], errors[0]["vout"]) == (funded["txid"], fvout), "foreign: the foreign input is the one in errors"
        vin = node.decoderawtransaction(signed["hex"])["vin"]
        assert vin[0].get("txinwitness"), "foreign: the owned input is signed"
        assert not vin[1].get("txinwitness"), "foreign: the foreign input is unsigned"
        self.log.info("foreign input: incomplete, the owned input signed, the foreign one in errors")

    def check_spend(self, wallet, node, label, utxos, external, with_prevtxs):
        case = f"{label}, {'with' if with_prevtxs else 'without'} prevtxs"
        total = sum(round(u["amount"] * COIN) for u in utxos)
        raw = node.createrawtransaction(
            [{"txid": u["txid"], "vout": u["vout"]} for u in utxos],
            [{external: sat_str(total - RESERVE_PER_INPUT * len(utxos))}],
        )
        if with_prevtxs:
            prevtxs = [{"txid": u["txid"], "vout": u["vout"], "scriptPubKey": u["scriptPubKey"], "amount": u["amount"]} for u in utxos]
            signed = wallet.signrawtransactionwithwallet(raw, prevtxs)
        else:
            signed = wallet.signrawtransactionwithwallet(raw)
        assert signed["complete"], f"{case}: complete (errors: {signed.get('errors')})"
        assert "errors" not in signed, f"{case}: no errors ({signed.get('errors')})"
        vin = node.decoderawtransaction(signed["hex"])["vin"]
        assert len(vin) == len(utxos), f"{case}: the transaction keeps its inputs"
        assert all(i.get("txinwitness") for i in vin), f"{case}: every input carries a witness"
        accepted = node.testmempoolaccept([signed["hex"]])[0]
        assert accepted["allowed"], f"{case}: accepted by testmempoolaccept ({accepted.get('reject-reason')})"
        self.log.info("%s: complete, accepted", case)


if __name__ == "__main__":
    MnhMultiSignTest(__file__).main()

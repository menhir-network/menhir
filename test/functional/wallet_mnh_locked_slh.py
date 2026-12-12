#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A locked wallet keeps no usable SLH-DSA secret.

The reference is a wallet encrypted and locked after a restart: it holds no secret in memory, which is the upstream
"keys unavailable" behaviour. Every locked state reached without a restart (encryptwallet then walletlock; a passphrase
that expired; a key imported into an unlocked encrypted wallet, then locked) must answer each RPC of the matrix as the
reference does: the same error code and message, or the same unsigned or complete: false result. No locked attempt may
change the mempool. After walletpassphrase the same RPCs must work. An encrypted wallet restarted locked, the ownership
matrix, an unencrypted wallet, signrawtransactionwithkey and signp2mrleaf are checked too.
"""
import hashlib
import json
import re

from test_framework.messages import tx_from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import JSONRPCException, assert_equal

LEAF_VER = 0xC0
COINBASE_MATURITY = 100
PASS = "pass"
PAYMENT = 0.4  # every P2MR output is funded with this amount
SPEND = 0.1  # every attempt sends this amount
FEE_RATE = 5
RPCS = (
    "send",
    "sendall",
    "bumpfee",
    "psbtbumpfee",
    "walletcreatefundedpsbt",
    "walletprocesspsbt",
    "signrawtransactionwithwallet",
    "listdescriptors_private",
    "listdescriptors",
)
# Each RPC that takes an outpoint gets its own funded output and key, once per phase.
OUTPOINT_RPCS = ("send", "walletcreatefundedpsbt", "walletprocesspsbt", "signrawtransactionwithwallet")
RBF_RPCS = ("bumpfee", "psbtbumpfee")
PHASES = ("locked", "unlocked")


def seed(label):
    return hashlib.shake_256(b"MNH-8.6 functional " + label.encode()).digest(72).hex()


def tagged_hash(tag, data):
    h = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(h + h + data).digest()


def find_output(node, txid, script_hex):
    """Outpoint of the output of txid whose scriptPubKey is script_hex."""
    tx = tx_from_hex(node.gettransaction(txid)["hex"])
    for n, out in enumerate(tx.vout):
        if out.scriptPubKey.hex() == script_hex:
            return {"txid": txid, "vout": n}
    raise AssertionError("output not found")


def normal(message):
    """An error message with its hashes replaced: outpoints differ between attempts, the wording must not."""
    message = re.sub(r"[0-9a-f]{64}", "<hash>", message)
    return re.sub(r"COutPoint\([0-9a-f]+, \d+\)", "COutPoint(<outpoint>)", message)


class Key:
    """An SLH-DSA key from createslhdsakey, with the single-key P2MR output it spends from."""

    def __init__(self, info, label):
        self.label = label
        self.sk = info["seckey"]
        self.address = info["address"]
        self.script = bytes.fromhex(info["leaf_script"])
        root = tagged_hash("TapLeaf", bytes([LEAF_VER, len(self.script)]) + self.script)
        self.p2mr_hex = (bytes([0x52, 0x20]) + root).hex()


class MnhLockedSlhTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    # Helpers.

    def new_key(self, label):
        key = Key(self.nodes[0].createslhdsakey(seed(label)), label)
        self.keys.append(key)
        return key

    def import_key(self, wallet, key, internal=False):
        desc = "mr(slh(" + key.sk + "))"
        info = self.nodes[1].getdescriptorinfo(desc)
        res = wallet.importdescriptors([{"desc": desc + "#" + info["checksum"], "timestamp": 0, "active": False, "internal": internal}])
        assert res[0]["success"], res

    def fund(self, key):
        """Pays PAYMENT from the miner to the P2MR output of key; returns its outpoint."""
        sent = self.miner.send(outputs=[{key.address: PAYMENT}], options={"change_address": self.miner_key.address, "fee_rate": FEE_RATE})
        return find_output(self.miner, sent["txid"], key.p2mr_hex)

    def spend(self, wallet, outpoint, key):
        txid = wallet.send(outputs=[{self.miner_key.address: SPEND}], options={"inputs": [outpoint], "add_inputs": False, "change_address": key.address, "fee_rate": FEE_RATE})["txid"]
        # The miner (node 0) must hold the spend before the next mine() includes it.
        self.wait_until(lambda: txid in self.nodes[0].getrawmempool())
        return txid

    def mine(self):
        self.nodes[0].generatetoaddress(1, self.miner_key.address, called_by_framework=True)
        self.sync_blocks()

    def restart(self):
        self.restart_node(1)
        self.connect_nodes(0, 1)

    def make_wallet(self, name):
        self.nodes[1].createwallet(wallet_name=name, blank=True)
        self.wallet_names.append(name)
        return self.nodes[1].get_wallet_rpc(name)

    def reload_all(self):
        """After a restart: loads every wallet of the run; returns them by name."""
        loaded = {}
        for name in self.wallet_names:
            if name not in self.nodes[1].listwallets():
                self.nodes[1].loadwallet(name)
            loaded[name] = self.nodes[1].get_wallet_rpc(name)
        return loaded

    def mempool(self):
        return sorted(self.nodes[1].getrawmempool())

    def secrets_in(self, value):
        """The labels of the keys of this run whose secret shows up in value (a JSON-serializable result)."""
        text = json.dumps(value)
        return sorted(k.label for k in self.keys if k.sk in text)

    def signed_in(self, psbt):
        decoded = self.nodes[1].decodepsbt(psbt)
        return any("partial_signatures" in i or "final_scriptwitness" in i for i in decoded["inputs"])

    def outcome(self, call):
        """What one RPC answered, normalized so that two attempts on different outpoints compare equal."""
        try:
            res = call()
        except JSONRPCException as e:
            return ("error", e.error["code"], normal(e.error["message"]))
        if "descriptors" in res:
            return ("list", self.secrets_in(res))
        if "txid" in res:
            return ("broadcast",)
        if "psbt" in res:
            return ("psbt", res.get("complete"), self.signed_in(res["psbt"]))
        return ("hex", res["complete"])

    def expect_unsigned_spend(self, wallet, outpoint, key):
        """A locked wallet knows the leaf of its own output: it sizes the spend and builds the PSBT, and cannot sign it."""
        res = wallet.send(outputs=[{self.miner_key.address: SPEND}], options={"inputs": [outpoint], "add_inputs": False, "change_address": key.address, "fee_rate": FEE_RATE})
        assert_equal(res["complete"], False)
        assert "txid" not in res

    def expect_refused(self, call):
        try:
            call()
        except JSONRPCException:
            return
        raise AssertionError("the call was not refused")

    def expect_unsigned(self, wallet, raw):
        """A locked wallet refuses to sign (RPC_WALLET_UNLOCK_NEEDED) or leaves the input unsigned; never complete."""
        try:
            assert not wallet.signrawtransactionwithwallet(raw)["complete"]
        except JSONRPCException as e:
            assert_equal(e.error["code"], -13)

    def fixtures(self, label, w, wa):
        """Keys, funded outpoints, RBF transactions, raw transactions and PSBTs for both phases.
        w and wa must be unlocked. The RBF transactions are in the mempool when this returns."""
        fx = {"keys": {}, "out": {}, "rbf": {}, "raw": {}, "psbt": {}}
        for rpc in OUTPOINT_RPCS + RBF_RPCS:
            for phase in PHASES:
                key = self.new_key(f"{label} {rpc} {phase}")
                fx["keys"][(rpc, phase)] = key
                # Change of the RBF transactions goes back to their key: internal, so that bumpfee recognises it as change.
                self.import_key(w, key, internal=rpc in RBF_RPCS)
                fx["out"][(rpc, phase)] = self.fund(key)
        for phase in PHASES:
            key = self.new_key(f"{label} sendall {phase}")
            self.import_key(wa, key)
            fx["out"][("sendall", phase)] = self.fund(key)
        self.mine()
        for phase in PHASES:
            for rpc in RBF_RPCS:
                key = fx["keys"][(rpc, phase)]
                fx["rbf"][(rpc, phase)] = w.send(outputs=[{self.miner_key.address: SPEND}], options={"inputs": [fx["out"][(rpc, phase)]], "add_inputs": False, "change_address": key.address, "replaceable": True, "fee_rate": FEE_RATE})["txid"]
            out = fx["out"][("signrawtransactionwithwallet", phase)]
            fx["raw"][("signrawtransactionwithwallet", phase)] = self.nodes[1].createrawtransaction([out], [{self.miner_key.address: SPEND}])
            out = fx["out"][("walletprocesspsbt", phase)]
            fx["psbt"][("walletprocesspsbt", phase)] = self.nodes[1].createpsbt([out], [{self.miner_key.address: SPEND}])
        assert all(txid in self.mempool() for txid in fx["rbf"].values())
        return fx

    def attempts(self, w, wa, fx, phase):
        """One call per RPC of the matrix, on the fixtures of phase."""
        dest = self.miner_key.address
        out, keys = fx["out"], fx["keys"]
        return {
            "send": lambda: w.send(outputs=[{dest: SPEND}], options={"inputs": [out[("send", phase)]], "add_inputs": False, "change_address": keys[("send", phase)].address}),
            "sendall": lambda: wa.sendall(recipients=[dest]),
            "bumpfee": lambda: w.bumpfee(fx["rbf"][("bumpfee", phase)]),
            "psbtbumpfee": lambda: w.psbtbumpfee(fx["rbf"][("psbtbumpfee", phase)]),
            "walletcreatefundedpsbt": lambda: w.walletcreatefundedpsbt(inputs=[out[("walletcreatefundedpsbt", phase)]], outputs=[{dest: SPEND}], options={"add_inputs": False, "change_address": keys[("walletcreatefundedpsbt", phase)].address, "fee_rate": FEE_RATE}),
            "walletprocesspsbt": lambda: w.walletprocesspsbt(psbt=fx["psbt"][("walletprocesspsbt", phase)], sign=True),
            "signrawtransactionwithwallet": lambda: w.signrawtransactionwithwallet(fx["raw"][("signrawtransactionwithwallet", phase)]),
            "listdescriptors_private": lambda: w.listdescriptors(True),
            "listdescriptors": lambda: w.listdescriptors(),
        }

    def locked_matrix(self, w, wa, fx):
        """Every RPC of the matrix on a locked wallet, on the locked fixtures. No attempt may change the mempool."""
        calls = self.attempts(w, wa, fx, "locked")
        results = {}
        for rpc in RPCS:
            before = self.mempool()
            results[rpc] = self.outcome(calls[rpc])
            assert self.mempool() == before, f"{rpc} changed the mempool"
        return results

    def unlocked_checks(self, w, wa, fx):
        """After walletpassphrase: broadcasting RPCs enter the mempool, signing RPCs complete and their result is accepted."""
        n1 = self.nodes[1]
        calls = self.attempts(w, wa, fx, "unlocked")
        assert calls["send"]()["txid"] in self.mempool()
        assert calls["sendall"]()["txid"] in self.mempool()
        assert calls["bumpfee"]()["txid"] in self.mempool()
        processed = w.walletprocesspsbt(calls["psbtbumpfee"]()["psbt"])
        assert processed["complete"]
        assert n1.finalizepsbt(processed["psbt"])["hex"]
        assert not self.signed_in(calls["walletcreatefundedpsbt"]()["psbt"])
        processed = calls["walletprocesspsbt"]()
        assert processed["complete"]
        assert n1.testmempoolaccept([n1.finalizepsbt(processed["psbt"])["hex"]])[0]["allowed"]
        signed = calls["signrawtransactionwithwallet"]()
        assert signed["complete"]
        assert n1.testmempoolaccept([signed["hex"]])[0]["allowed"]
        assert self.secrets_in(w.listdescriptors(True))
        assert_equal(self.secrets_in(w.listdescriptors()), [])

    def assert_signature_free(self, outcomes):
        """The reference holds no signature: no broadcast, no psbt with a signed or a complete input, no complete
        transaction (F3 of). A state equal to a reference that signed would pass on that signature."""
        for rpc, outcome in outcomes.items():
            kind = outcome[0]
            assert kind != "broadcast", f"{rpc}: a locked wallet broadcast"
            if kind == "psbt":
                assert not outcome[1] and not outcome[2], f"{rpc}: a locked wallet returned a complete or signed psbt"
            elif kind == "hex":
                assert not outcome[1], f"{rpc}: a locked wallet returned a complete transaction"

    def check_locked_then_unlock(self, w, wa, fx, reference):
        """The locked matrix must equal the reference; then the wallets unlock and the unlocked checks pass."""
        assert_equal(self.locked_matrix(w, wa, fx), reference)
        w.walletpassphrase(PASS, 600)
        wa.walletpassphrase(PASS, 600)
        self.unlocked_checks(w, wa, fx)
        w.walletlock()
        wa.walletlock()
        self.mine()

    # The test.

    def run_test(self):
        n0, n1 = self.nodes
        self.connect_nodes(0, 1)
        assert_equal(n0.getblockchaininfo()["chain"], "mnhregtest")
        self.keys = []
        self.wallet_names = []

        self.log.info("Miner: coinbase to a P2MR output of the miner wallet")
        self.miner_key = self.new_key("miner")
        n0.createwallet(wallet_name="miner", blank=True)
        self.miner = n0.get_wallet_rpc("miner")
        self.import_key(self.miner, self.miner_key)
        n0.generatetoaddress(COINBASE_MATURITY + 1, self.miner_key.address, called_by_framework=True)
        self.sync_all()

        self.log.info("Unencrypted wallet: import, spend, restart, spend again; signrawtransactionwithkey with an slh key")
        wu = self.make_wallet("U")
        u1 = self.new_key("U1")
        self.import_key(wu, u1)
        out1 = self.fund(u1)
        self.mine()
        txid = self.spend(wu, out1, u1)
        self.mine()
        assert_equal(wu.gettransaction(txid)["confirmations"], 1)
        self.restart()
        wu = self.reload_all()["U"]
        u2 = self.new_key("U2")
        self.import_key(wu, u2)
        out2 = self.fund(u2)
        self.mine()
        assert self.spend(wu, out2, u2) in self.mempool()
        self.mine()
        u3 = self.new_key("U3")
        out3 = self.fund(u3)
        self.mine()
        raw = n1.createrawtransaction([out3], [{self.miner_key.address: SPEND}])
        prev = [{"txid": out3["txid"], "vout": out3["vout"], "scriptPubKey": u3.p2mr_hex, "amount": PAYMENT}]
        signed = n1.signrawtransactionwithkey(raw, ["slh:" + u3.sk], prev)
        assert signed["complete"], signed
        assert n1.testmempoolaccept([signed["hex"]])[0]["allowed"]

        # Funded before the RBF fixtures: the mine() of fixtures confirms it. No mine() may follow the RBF fixtures,
        # since a confirmed RBF transaction cannot be bumped.
        sp = self.new_key("signp2mrleaf")
        out_sp = self.fund(sp)
        self.log.info("Reference R: encrypted, restarted, locked")
        wr, wra = self.make_wallet("R"), self.make_wallet("RA")
        fx_r = self.fixtures("R", wr, wra)
        wr.encryptwallet(PASS)
        wra.encryptwallet(PASS)
        self.restart()
        loaded = self.reload_all()
        wr, wra = loaded["R"], loaded["RA"]
        assert all(txid in self.mempool() for txid in fx_r["rbf"].values())
        reference = self.locked_matrix(wr, wra, fx_r)
        self.assert_signature_free(reference)
        self.log.info(f"Reference outcomes: {reference}")
        self.log.info("signp2mrleaf signs with an explicit slh: key while the reference wallet is locked")
        raw = n1.createrawtransaction([out_sp], [{self.miner_key.address: SPEND}])
        prev = [{"txid": out_sp["txid"], "vout": out_sp["vout"], "scriptPubKey": sp.p2mr_hex, "amount": PAYMENT}]
        assert "signature" in n1.signp2mrleaf(raw, 0, "slh:" + sp.sk, prev, sp.script.hex())
        wr.walletpassphrase(PASS, 600)
        wra.walletpassphrase(PASS, 600)
        self.unlocked_checks(wr, wra, fx_r)
        wr.walletlock()
        wra.walletlock()
        self.mine()

        # Coverage (F2 of MNH-8.6, measured for MNH-8.7): on the instrumented menhird, omitting State 1, State 3 or the encrypted
        # restart loses no executed region of the 48 wallet and script sources of src/wallet and src/script (the coin selection
        # and sqlite lines that vary between runs are random paths, left out). Each adds no coverage beyond the reference R and
        # State 2, so they are redundant for coverage; they stay, because each one checks the RPC matrix on another history.
        # State 2 is the only one with its own lines: the passphrase timeout relock (src/wallet/rpc/encrypt.cpp:106-113).
        self.log.info("State 1: encryptwallet, then walletlock, no restart")
        w1, w1a = self.make_wallet("S1"), self.make_wallet("S1A")
        fx1 = self.fixtures("S1", w1, w1a)
        w1.encryptwallet(PASS)
        w1a.encryptwallet(PASS)
        w1.walletlock()
        w1a.walletlock()
        self.check_locked_then_unlock(w1, w1a, fx1, reference)

        self.log.info("State 2: walletpassphrase with a timeout that expires, no restart")
        w2, w2a = self.make_wallet("S2"), self.make_wallet("S2A")
        fx2 = self.fixtures("S2", w2, w2a)
        w2.encryptwallet(PASS)
        w2a.encryptwallet(PASS)
        w2.walletpassphrase(PASS, 1)
        w2a.walletpassphrase(PASS, 1)
        self.wait_until(lambda: w2.getwalletinfo().get("unlocked_until", 0) == 0)
        self.wait_until(lambda: w2a.getwalletinfo().get("unlocked_until", 0) == 0)
        self.check_locked_then_unlock(w2, w2a, fx2, reference)

        self.log.info("State 3: a key imported into an encrypted, unlocked wallet, then walletlock, no restart")
        w3, w3a = self.make_wallet("S3"), self.make_wallet("S3A")
        w3.encryptwallet(PASS)
        w3a.encryptwallet(PASS)
        w3.walletpassphrase(PASS, 600)
        w3a.walletpassphrase(PASS, 600)
        fx3 = self.fixtures("S3", w3, w3a)
        w3.walletlock()
        w3a.walletlock()
        self.check_locked_then_unlock(w3, w3a, fx3, reference)

        # Coverage (F2 of MNH-8.6): see the note on State 1.
        self.log.info("Encrypted restart: keys imported into an encrypted wallet, restart, locked matrix equals R, then spend")
        we, wea = self.make_wallet("E"), self.make_wallet("EA")
        we.encryptwallet(PASS)
        wea.encryptwallet(PASS)
        we.walletpassphrase(PASS, 600)
        wea.walletpassphrase(PASS, 600)
        fxe = self.fixtures("E", we, wea)
        we.walletlock()
        wea.walletlock()
        self.restart()
        loaded = self.reload_all()
        self.check_locked_then_unlock(loaded["E"], loaded["EA"], fxe, reference)

        self.log.info("Ownership matrix: A and B, each with its own keys and outputs")
        oa = [self.new_key("own A1"), self.new_key("own A2")]
        ob = [self.new_key("own B1"), self.new_key("own B2")]
        wa_own, wb_own = self.make_wallet("OA"), self.make_wallet("OB")
        for key in oa:
            self.import_key(wa_own, key)
        for key in ob:
            self.import_key(wb_own, key)
        oa1, oa2 = (self.fund(k) for k in oa)
        ob1, ob2 = (self.fund(k) for k in ob)
        self.mine()
        dest = self.miner_key.address
        raw_a2 = n1.createrawtransaction([oa2], [{dest: SPEND}])
        raw_b2 = n1.createrawtransaction([ob2], [{dest: SPEND}])
        # Unlocked A spends A's output; it cannot sign or spend B's.
        assert self.spend(wa_own, oa1, oa[0]) in self.mempool()
        assert not wa_own.signrawtransactionwithwallet(raw_b2)["complete"]
        self.expect_refused(lambda: self.spend(wa_own, ob2, oa[1]))
        # Unlocked B spends B's output; it cannot sign or spend A's.
        assert self.spend(wb_own, ob1, ob[0]) in self.mempool()
        assert not wb_own.signrawtransactionwithwallet(raw_a2)["complete"]
        self.expect_refused(lambda: self.spend(wb_own, oa2, ob[1]))
        # Locked A cannot spend or sign A's output; locked B the same for B's.
        wa_own.encryptwallet(PASS)
        wb_own.encryptwallet(PASS)
        before = self.mempool()
        self.expect_unsigned(wa_own, raw_a2)
        self.expect_unsigned(wb_own, raw_b2)
        self.expect_unsigned_spend(wa_own, oa2, oa[1])
        self.expect_unsigned_spend(wb_own, ob2, ob[1])
        assert_equal(self.mempool(), before)
        self.mine()


if __name__ == "__main__":
    MnhLockedSlhTest(__file__).main()

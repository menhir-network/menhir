#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Air-gapped signing of P2MR spends on mnhregtest.

Node 0 is online: a watch-only wallet (public descriptors, no private keys) builds the PSBT with walletcreatefundedpsbt,
and the online node finalises and broadcasts the signed PSBT. Node 1 is the offline signer, started with -connect=0
-listen=0: its one wallet holds the secret key, and it never has a peer. The PSBT crosses between the two nodes as a
base64 string only.

Scope: single-signer, single-key P2MR inputs. walletprocesspsbt on the offline node signs and finalises the inputs it
owns, and the final witness travels in the PSBT (PSBT_IN_FINAL_SCRIPTWITNESS). The PSBT carries no P2MR leaf, control
block or SLH-DSA partial signature; doc/menhir/cold-storage.md states that gap.

A watch-only wallet cannot size a P2MR input (spend_tests p2mr_wallet_sizes_only_what_it_can_sign). The online step
therefore declares the weight of each P2MR input in walletcreatefundedpsbt, derived below from the sizes a single-key
spend has. After offline signing, the declared weight is checked against the signed witness of every owned input, and
the fee the wallet paid against the vsize of the signed transaction.
"""

import hashlib
import json
import struct

from test_framework.messages import CTransaction, COutPoint, CTxIn, CTxInWitness, CTxOut, from_binary
from test_framework.psbt import (
    PSBT,
    PSBT_GLOBAL_FALLBACK_LOCKTIME,
    PSBT_GLOBAL_TX_VERSION,
    PSBT_GLOBAL_UNSIGNED_TX,
    PSBT_IN_OUTPUT_INDEX,
    PSBT_IN_PREVIOUS_TXID,
    PSBT_IN_SEQUENCE,
    PSBT_OUT_AMOUNT,
    PSBT_OUT_SCRIPT,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

COIN = 100_000_000
FEE_RATE = 3             # sat/vB of every spend
SIG_SIZE = 16224         # slhdsa::SIGNATURE_SIZE, one signature with SIGHASH_DEFAULT (as in wallet_mnh_flows.py)
CONTROL_SINGLE_LEAF = 1  # the control block of a single-leaf P2MR tree is one byte (sign.cpp, P2MRSingleKeyLeaf)
INPUT_BASE_WEIGHT = 41 * 4  # outpoint, empty scriptSig and sequence, scaled by the witness scale factor
RPC_VERIFY_REJECTED = -26
REFUSED_EMPTY_WITNESS = "mempool-script-verify-flag-failed (Witness program was passed an empty witness)"
TAMPER_SAT = 1000        # taken from the payment output of the tampered PSBT


def seed(label):
    return hashlib.shake_256(b"MNH-8.9 functional " + label.encode()).digest(72).hex()


def sats(btc):
    # Integer satoshi: a float sum of BTC amounts would not compare exactly.
    return round(btc * COIN)


def compact_size(n):
    return 1 if n < 0xfd else 3 if n <= 0xffff else 5


def witness_weight(items):
    """Weight of an input whose witness stack holds items (bytes): the base part plus the serialized stack."""
    return INPUT_BASE_WEIGHT + compact_size(len(items)) + sum(compact_size(len(i)) + len(i) for i in items)


def declared_input_weight(leaf_script_hex):
    """Weight declared for a signed single-key P2MR input: signature, leaf script of the key, one-byte control block."""
    return witness_weight([bytes(SIG_SIZE), bytes.fromhex(leaf_script_hex), bytes(CONTROL_SINGLE_LEAF)])


def signed_input_weight(decoded_input):
    return witness_weight([bytes.fromhex(item) for item in decoded_input["final_scriptwitness"]])


def mr_secret(key):
    return "mr(slh(" + key["seckey"] + "))"


def mr_public(key):
    return "mr(slh(" + key["pubkey"] + "))"


def unsigned_tx_of(psbt_b64):
    """The unsigned transaction a PSBT describes: its global map in version 0, its input and output maps in version 2."""
    psbt = PSBT.from_base64(psbt_b64)
    if PSBT_GLOBAL_UNSIGNED_TX in psbt.g.map:
        return from_binary(CTransaction, psbt.g.map[PSBT_GLOBAL_UNSIGNED_TX])
    tx = CTransaction()
    tx.version = int.from_bytes(psbt.g.map[PSBT_GLOBAL_TX_VERSION], "little")
    tx.nLockTime = int.from_bytes(psbt.g.map.get(PSBT_GLOBAL_FALLBACK_LOCKTIME, bytes(4)), "little")
    tx.vin = [CTxIn(COutPoint(int.from_bytes(i.map[PSBT_IN_PREVIOUS_TXID], "little"),
                              int.from_bytes(i.map[PSBT_IN_OUTPUT_INDEX], "little")),
                    nSequence=int.from_bytes(i.map.get(PSBT_IN_SEQUENCE, b"\xff\xff\xff\xff"), "little")) for i in psbt.i]
    tx.vout = [CTxOut(int.from_bytes(o.map[PSBT_OUT_AMOUNT], "little"), o.map[PSBT_OUT_SCRIPT]) for o in psbt.o]
    return tx


def import_desc(node, wallet, desc):
    checksum = node.getdescriptorinfo(desc)["checksum"]
    res = wallet.importdescriptors([{"desc": f"{desc}#{checksum}", "timestamp": "now"}])
    assert all(r["success"] for r in res), f"import failed: {res}"


def trusted_sats(wallet):
    balances = wallet.getbalances()
    return sum(sats(balances[section]["trusted"]) for section in ("mine", "watchonly") if section in balances)


class WalletMNHAirgappedTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        # No -bind in menhir.conf: the framework default conflicts with -listen=0 (see rpc_bind.py).
        self.bind_to_localhost_only = False
        # Neither node listens: the PSBT string is the only link. Node 1 is the offline signer and never connects.
        self.extra_args = [["-listen=0"], ["-connect=0", "-listen=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        # The default topology connects the nodes. Here none is connected: the PSBT string is the only link.
        self.setup_nodes()

    def assert_no_peers(self):
        for node in self.nodes:
            assert_equal(node.getconnectioncount(), 0)

    def coin(self, wallet, address, amount):
        found = [u for u in wallet.listunspent() if u["address"] == address and sats(u["amount"]) == sats(amount)]
        assert_equal(len(found), 1)
        return found[0]

    def create_psbt(self, watch, inputs, pay, change_address, payee):
        """walletcreatefundedpsbt on the watch-only wallet: exactly these inputs, each with its declared weight."""
        return watch.walletcreatefundedpsbt(
            inputs=[{"txid": u["txid"], "vout": u["vout"], "weight": self.input_weight[u["address"]]} for u in inputs],
            outputs=[{payee: pay}],
            options={"add_inputs": False, "change_address": change_address, "fee_rate": FEE_RATE},
        )

    def offline_sign(self, signer, psbt):
        processed = signer.walletprocesspsbt(psbt)
        self.assert_no_peers()
        return processed

    def assert_signed(self, psbt, keys):
        """keys[i] is the key whose signature input i must carry in its final witness, or None for an input it does not own."""
        inputs = self.nodes[0].decodepsbt(psbt)["inputs"]
        assert_equal(len(inputs), len(keys))
        for decoded, key in zip(inputs, keys):
            if key is None:
                assert "final_scriptwitness" not in decoded
                assert "partial_signatures" not in decoded
                continue
            witness = [bytes.fromhex(item) for item in decoded["final_scriptwitness"]]
            assert_equal(len(witness), 3)  # signature, leaf script, control block
            signature, leaf, control = witness
            assert_equal(len(signature), SIG_SIZE)
            assert_equal(leaf, bytes.fromhex(key["leaf_script"]))
            assert_equal(len(control), CONTROL_SINGLE_LEAF)

    def assert_declared_weight(self, psbt, declared):
        """Each owned input's signed weight is the weight the wallet was given; None marks an input not owned."""
        for decoded, weight in zip(self.nodes[0].decodepsbt(psbt)["inputs"], declared):
            if weight is not None:
                assert_equal(signed_input_weight(decoded), weight)

    def check_spend(self, label, online, watch, signer, payee_wallet, sink, key, inputs, pay, change_address, payee):
        """Offline signs every input, online finalises, broadcasts and mines; the balances move by pay and the fee."""
        built = self.create_psbt(watch, inputs, pay, change_address, payee)
        processed = self.offline_sign(signer, built["psbt"])
        assert_equal(processed["complete"], True)
        self.assert_signed(processed["psbt"], [key] * len(inputs))
        declared = [self.input_weight[u["address"]] for u in inputs]
        self.assert_declared_weight(processed["psbt"], declared)
        final = online.finalizepsbt(processed["psbt"])
        assert_equal(final["complete"], True)
        accepted = online.testmempoolaccept([final["hex"]])[0]
        assert accepted["allowed"], f"{label}: accepted before broadcast"
        # The fee paid at FEE_RATE matches the signed vsize within 1 vbyte, as in wallet_mnh_flows.py.
        estimated_vsize = sats(built["fee"]) / FEE_RATE
        assert abs(estimated_vsize - accepted["vsize"]) <= 1, f"{label}: fee implies {estimated_vsize} vB, signed is {accepted['vsize']} vB"
        before_watch, before_payee = trusted_sats(watch), trusted_sats(payee_wallet)
        txid = online.sendrawtransaction(final["hex"])
        online.generatetoaddress(1, sink, called_by_framework=True)
        assert_equal(watch.gettransaction(txid)["confirmations"], 1)
        fee = sats(-watch.gettransaction(txid)["fee"])
        assert_equal(trusted_sats(watch), before_watch - sats(pay) - fee)
        assert_equal(trusted_sats(payee_wallet), before_payee + sats(pay))
        self.log.info(f"{label}: signed offline, mined, fee {fee} sat, balances moved by {sats(pay)} + fee")
        self.assert_no_peers()
        return txid

    def run_test(self):
        online, offline = self.nodes
        self.assert_no_peers()

        self.log.info("Step 1: the signer generates its key offline; the online node receives only its public descriptor")
        key_a = offline.createslhdsakey(seed("signer key A"))
        key_b = online.createslhdsakey(seed("foreign key B"))
        miner_key = online.createslhdsakey(seed("miner"))
        payee_key = online.createslhdsakey(seed("payee"))
        sink = online.createslhdsakey(seed("reward sink"))["address"]
        self.input_weight = {
            key_a["address"]: declared_input_weight(key_a["leaf_script"]),
            key_b["address"]: declared_input_weight(key_b["leaf_script"]),
        }
        assert_equal(self.input_weight[key_a["address"]], 16446)  # 164 + a 16,282-byte witness: see the module docstring

        offline.createwallet(wallet_name="signer", blank=True)
        signer = offline.get_wallet_rpc("signer")
        import_desc(offline, signer, mr_secret(key_a))

        online.createwallet(wallet_name="miner", blank=True)
        miner = online.get_wallet_rpc("miner")
        import_desc(online, miner, mr_secret(miner_key))

        # The payee holds no coinbase, so its balance moves only with the spends made here.
        online.createwallet(wallet_name="payee", blank=True)
        payee_wallet = online.get_wallet_rpc("payee")
        import_desc(online, payee_wallet, mr_secret(payee_key))

        online.createwallet(wallet_name="other", blank=True)
        other = online.get_wallet_rpc("other")
        import_desc(online, other, mr_secret(key_b))

        online.createwallet(wallet_name="watch", disable_private_keys=True, blank=True)
        watch = online.get_wallet_rpc("watch")
        import_desc(online, watch, mr_public(key_a))
        import_desc(online, watch, mr_public(key_b))

        self.log.info("Step 1b: each secret is held by its own wallet only; the watch-only wallet holds none")
        assert_equal(watch.getwalletinfo()["private_keys_enabled"], False)
        secret_holders = {
            "signer": (signer, key_a),
            "miner": (miner, miner_key),
            "payee": (payee_wallet, payee_key),
            "other": (other, key_b),
        }
        for name, (wallet, _) in secret_holders.items():
            listing = json.dumps(wallet.listdescriptors(True))
            for owner, (_, key) in secret_holders.items():
                assert_equal(key["seckey"] in listing, owner == name)
        watch_listing = json.dumps(watch.listdescriptors())
        assert all(key["seckey"] not in watch_listing for key in (key_a, key_b, miner_key, payee_key))
        self.assert_no_peers()

        self.log.info("Step 2: fund the watched P2MR outputs: five to key A, one to key B")
        online.generatetoaddress(101, miner_key["address"], called_by_framework=True)
        addr_a, addr_b = key_a["address"], key_b["address"]
        payee_addr = payee_key["address"]
        # One send per output: send refuses the same address twice in one transaction.
        for address, amount in [(addr_a, 0.5), (addr_a, 0.3), (addr_a, 0.25), (addr_a, 0.2), (addr_a, 0.1), (addr_b, 1.0)]:
            funding = miner.send(
                outputs=[{address: amount}],
                options={"change_address": miner_key["address"], "fee_rate": 1},
            )
            assert_equal(funding["complete"], True)
        online.generatetoaddress(1, sink, called_by_framework=True)
        assert_equal(len(watch.listunspent()), 6)
        self.assert_no_peers()

        self.log.info("Step 3: a 1-input spend, built online, signed offline, finalised and broadcast online")
        self.check_spend("1 input", online, watch, signer, payee_wallet, sink, key_a,
                         [self.coin(watch, addr_a, 0.5)], 0.3, addr_a, payee_addr)

        self.log.info("Step 4: a 2-input spend, both inputs owned by the signer")
        self.check_spend("2 inputs", online, watch, signer, payee_wallet, sink, key_a,
                         [self.coin(watch, addr_a, 0.3), self.coin(watch, addr_a, 0.25)], 0.4, addr_a, payee_addr)

        self.log.info("Step 5: ownership matrix: an input the signer does not own stays unsigned and does not finalise")
        mixed_inputs = [self.coin(watch, addr_a, 0.2), self.coin(watch, addr_b, 1.0)]
        mixed = self.create_psbt(watch, mixed_inputs, 0.1, addr_a, payee_addr)
        processed = self.offline_sign(signer, mixed["psbt"])
        assert_equal(processed["complete"], False)
        self.assert_signed(processed["psbt"], [key_a, None])
        self.assert_declared_weight(processed["psbt"], [self.input_weight[addr_a], None])
        fin = online.finalizepsbt(processed["psbt"])
        assert_equal(fin["complete"], False)
        assert "hex" not in fin
        # The transaction of the mixed PSBT itself: the unsigned transaction it describes, with the final witness the signer
        # made on the owned input and no witness on the foreign input. The mempool and the broadcast refuse it for the foreign
        # input alone.
        spend = unsigned_tx_of(processed["psbt"])
        unsigned_txid = online.decoderawtransaction(spend.serialize().hex())["txid"]
        mixed_decoded = online.decodepsbt(processed["psbt"])
        owned_witness = mixed_decoded["inputs"][0]["final_scriptwitness"]
        spend.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        spend.wit.vtxinwit[0].scriptWitness.stack = [bytes.fromhex(item) for item in owned_witness]
        spend_hex = spend.serialize().hex()
        decoded = online.decoderawtransaction(spend_hex)
        assert_equal(decoded["txid"], unsigned_txid)
        assert_equal(decoded["vin"][0].get("txinwitness"), owned_witness)
        assert "txinwitness" not in decoded["vin"][1]
        refused = online.testmempoolaccept([spend_hex])[0]
        assert_equal(refused["allowed"], False)
        assert_equal(refused["reject-reason"], REFUSED_EMPTY_WITNESS)
        assert_raises_rpc_error(RPC_VERIFY_REJECTED, REFUSED_EMPTY_WITNESS, online.sendrawtransaction, spend_hex, 0)
        self.assert_no_peers()

        self.log.info("Step 5b: a PSBT with no input the signer owns is returned unchanged")
        foreign = self.create_psbt(watch, [self.coin(watch, addr_b, 1.0)], 0.1, addr_b, payee_addr)
        processed = self.offline_sign(signer, foreign["psbt"])
        assert_equal(processed["complete"], False)
        assert_equal(processed["psbt"], foreign["psbt"])

        self.log.info("Step 6: a PSBT whose payment changes after signing is refused, and so is its transaction")
        built = self.create_psbt(watch, [self.coin(watch, addr_a, 0.1)], 0.05, addr_a, payee_addr)
        signed = self.offline_sign(signer, built["psbt"])
        assert_equal(signed["complete"], True)
        genuine = online.finalizepsbt(signed["psbt"])
        assert_equal(genuine["complete"], True)
        assert online.testmempoolaccept([genuine["hex"]])[0]["allowed"], "genuine: accepted"
        # The wallet writes PSBT version 2: each output carries its amount (PSBT_OUT_AMOUNT) and its script.
        psbt = PSBT.from_base64(signed["psbt"])
        payments = [o for o in psbt.o if o.map.get(PSBT_OUT_SCRIPT) == bytes.fromhex(payee_key["scriptPubKey"])]
        assert_equal(len(payments), 1)
        amount = struct.unpack("<q", payments[0].map[PSBT_OUT_AMOUNT])[0]
        payments[0].map[PSBT_OUT_AMOUNT] = struct.pack("<q", amount - TAMPER_SAT)
        # The signature no longer verifies against the changed output, so the PSBT does not finalise.
        tampered = online.finalizepsbt(psbt.to_base64())
        assert_equal(tampered["complete"], False)
        assert "hex" not in tampered
        # The transaction the genuine witness would give on the changed output is refused at broadcast.
        forged = from_binary(CTransaction, bytes.fromhex(genuine["hex"]))
        payment_index = [i for i, out in enumerate(forged.vout) if out.scriptPubKey == bytes.fromhex(payee_key["scriptPubKey"])]
        assert_equal(len(payment_index), 1)
        forged.vout[payment_index[0]].nValue -= TAMPER_SAT
        forged_hex = forged.serialize().hex()
        assert_equal(online.testmempoolaccept([forged_hex])[0]["allowed"], False)
        assert_raises_rpc_error(RPC_VERIFY_REJECTED, "mempool-script-verify-flag-failed",
                                online.sendrawtransaction, forged_hex)
        txid = online.sendrawtransaction(genuine["hex"])
        online.generatetoaddress(1, sink, called_by_framework=True)
        assert_equal(watch.gettransaction(txid)["confirmations"], 1)
        self.assert_no_peers()

if __name__ == "__main__":
    WalletMNHAirgappedTest(__file__).main()

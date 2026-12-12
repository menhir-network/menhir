#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Wallet flows on P2MR keys on mnhregtest.

A new descriptor wallet is created with the ranged seed descriptors: getnewaddress and
getrawchangeaddress return P2MR addresses (witness version 2), the change address comes from the
change branch (1'), a locked wallet keeps drawing pre-derived keys of its keypool, and an explicit
ECDSA address type keeps the refusal. Coin selection and fees: the fee the wallet computes
for a transaction with 16 kB P2MR inputs matches the signed transaction within 1 vbyte for send,
fundrawtransaction, bumpfee and sendall, every signature is 16,224 bytes, and change is avoided
when paying it would leave exactly zero. The per-key signature counter reported by getaddressinfo
increments once per signature for the key that signed, is zero for keys that did not, is absent
for addresses the wallet does not own, and survives a restart of the node.
"""

from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    JSONRPCException,
    assert_equal,
    assert_raises_rpc_error,
)

RPC_INVALID_ADDRESS_OR_KEY = -5
RPC_INVALID_PARAMETER = -8
MNH49_REFUSAL = "Output is not payable on this chain (PQ-only outputs)"
FEE_RATE = 3          # sat/vB used for every fee assertion below
BUMP_RATE = 6         # sat/vB of the replacement; must beat FEE_RATE + incremental relay fee
SIG_SIZE = 16224      # slhdsa::SIGNATURE_SIZE, the size of one Menhir signature


def sats(btc):
    # gettransaction reports fee as a Decimal: an int multiplier keeps it exact (a float would break the multiply).
    return round(btc * 100_000_000)


def witness_sig_size(vin):
    """Size in bytes of the signature of a signed P2MR input, or None if it is not a signed P2MR input."""
    witness = vin.get("txinwitness")
    if not witness or len(witness) != 3:
        return None
    return len(bytes.fromhex(witness[0]))


class WalletMNHFlowsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-fallbackfee=0.0001"], ["-fallbackfee=0.0001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    # ---------------------------------------------------------------- helpers

    def counts(self, wallet_rpc, address):
        """The signature counts reported by getaddressinfo, as a list of ints."""
        info = wallet_rpc.getaddressinfo(address)
        assert "signatures" in info, f"no signature counter on {address}: {info}"
        return sorted(info["signatures"].values())

    def fee_of(self, wallet_rpc, txid):
        return sats(abs(wallet_rpc.gettransaction(txid)["fee"]))

    def vsize_of(self, txid):
        return self.nodes[0].getrawtransaction(txid, True)["vsize"]

    def assert_fee_within_one_vbyte(self, label, fee_sat, fee_rate, txid):
        estimated = fee_sat / fee_rate
        actual = self.vsize_of(txid)
        assert abs(estimated - actual) <= 1, (
            f"{label}: the wallet paid for {estimated} vbytes but the signed transaction is "
            f"{actual} vbytes (fee {fee_sat} sat at {fee_rate} sat/vB)"
        )

    def assert_p2mr_inputs(self, label, raw):
        for vin in raw["vin"]:
            size = witness_sig_size(vin)
            assert size == SIG_SIZE, (
                f"{label}: input signed with a {size}-byte signature, expected {SIG_SIZE}"
            )

    def mature_coinbase(self, wallet_rpc, address):
        """Give the wallet one spendable coinbase paid to `address` and nothing else."""
        node = self.nodes[0]
        other = self.nodes[1].getnewaddress()
        self.generatetoaddress(node, 1, address)
        self.generatetoaddress(node, 100, other)
        utxos = wallet_rpc.listunspent()
        assert_equal(len(utxos), 1)
        assert_equal(utxos[0]["address"], address)
        return utxos[0]

    # ------------------------------------------------------------------- tests

    def test_addresses_and_change(self):
        """Item 1: new wallets issue P2MR addresses, change comes from 1', the locked keypool serves."""
        self.log.info("Item 1: getnewaddress, getrawchangeaddress and the locked keypool on P2MR")
        node = self.nodes[0]

        info = node.getwalletinfo()
        assert_equal(info["keypoolsize"], 100)

        addr = node.getnewaddress()
        gai = node.getaddressinfo(addr)
        assert gai["ismine"], addr
        assert_equal(gai["witness_version"], 2)
        assert_equal(node.decodescript(gai["scriptPubKey"])["type"], "witness_v2_p2mr")
        assert "/1024h/1h/0h/0h/*h" in gai["parent_desc"], gai["parent_desc"]

        change = node.getrawchangeaddress()
        gai_change = node.getaddressinfo(change)
        assert gai_change["ismine"], change
        assert_equal(gai_change["witness_version"], 2)
        # The change branch of the seed is 1'. This assert runs before ischange so that the mutation
        # "change drawn from the receive branch" is the one that goes red.
        assert "/1024h/1h/0h/1h/*h" in gai_change["parent_desc"], gai_change["parent_desc"]
        assert gai_change["ischange"], change
        assert change != addr

        # MNH-49 still refuses every explicit ECDSA type on this chain. getnewaddress takes the label first: the
        # type is the second argument, so passing it alone would only name the label.
        for ec_type in ("legacy", "p2sh-segwit", "bech32", "bech32m"):
            assert_raises_rpc_error(
                RPC_INVALID_ADDRESS_OR_KEY, MNH49_REFUSAL, node.getnewaddress, "", ec_type
            )
            assert_raises_rpc_error(
                RPC_INVALID_ADDRESS_OR_KEY, MNH49_REFUSAL, node.getrawchangeaddress, ec_type
            )

        # The explicit spelling parses and pays on this chain (both RPCs' type argument).
        explicit = node.getnewaddress("", "p2mr")
        assert_equal(node.getaddressinfo(explicit)["witness_version"], 2)
        explicit_change = node.getrawchangeaddress("p2mr")
        assert_equal(node.getaddressinfo(explicit_change)["witness_version"], 2)

        # The two creation RPCs that cannot express a single SLH-DSA key refuse "p2mr" by name: a p2mr
        # descriptor only comes from the wallet seed, and a multisig cannot pay to a p2mr leaf.
        assert_raises_rpc_error(
            RPC_INVALID_PARAMETER,
            "A p2mr descriptor comes from the wallet seed",
            node.createwalletdescriptor,
            "p2mr",
        )
        # createmultisig parses its keys before the type, so the refusal needs a key the RPC accepts:
        # a fresh secp256k1 public key from the framework's own crypto (the refusal never uses it).
        multisig_key = ECKey()
        multisig_key.generate()
        assert_raises_rpc_error(
            RPC_INVALID_ADDRESS_OR_KEY,
            "createmultisig cannot create p2mr multisig addresses",
            node.createmultisig,
            1,
            [multisig_key.get_pubkey().get_bytes().hex()],
            "p2mr",
        )

        locked = node.get_wallet_rpc(
            node.createwallet(wallet_name="lockedflows", passphrase="correct horse battery")[
                "name"
            ]
        )
        assert_equal(locked.getwalletinfo()["keypoolsize"], 100)
        locked_addr = locked.getnewaddress()  # the wallet is locked: pre-derived keys only
        locked_gai = locked.getaddressinfo(locked_addr)
        assert locked_gai["ismine"], locked_addr
        assert_equal(locked_gai["witness_version"], 2)
        assert "/1024h/1h/0h/0h/*h" in locked_gai["parent_desc"], locked_gai["parent_desc"]
        assert_raises_rpc_error(
            RPC_INVALID_ADDRESS_OR_KEY, MNH49_REFUSAL, locked.getnewaddress, "", "legacy"
        )

    def test_fees_and_selection(self):
        """Item 2: fee estimates within 1 vbyte, P2MR inputs signed with 16 kB, change avoidance."""
        self.log.info("Item 2: send pays for the real size of its 16 kB inputs")
        node = self.nodes[0]
        fees = node.get_wallet_rpc(node.createwallet(wallet_name="fees")["name"])
        dest = self.nodes[1].getnewaddress()
        first = fees.getnewaddress()
        self.mature_coinbase(fees, first)

        txid = fees.send(outputs=[{dest: 1.0}], fee_rate=FEE_RATE)["txid"]
        self.assert_fee_within_one_vbyte(
            "send", self.fee_of(fees, txid), FEE_RATE, txid
        )
        raw = node.getrawtransaction(txid, True)
        self.assert_p2mr_inputs("send", raw)
        # The verbose form reports scriptSig as {asm, hex}: a P2MR input carries nothing in it.
        assert_equal(raw["vin"][0]["scriptSig"]["hex"], "")

        self.log.info("Item 2: fundrawtransaction and a signed copy of it, within 1 vbyte")
        self.generatetoaddress(node, 1, self.nodes[1].getnewaddress())
        utxo = fees.listunspent()[0]
        raw_fund = node.createrawtransaction(
            inputs=[{"txid": utxo["txid"], "vout": utxo["vout"]}], outputs=[{dest: 0.5}]
        )
        funded = fees.fundrawtransaction(
            raw_fund, {"add_inputs": False, "fee_rate": FEE_RATE}
        )
        signed = fees.signrawtransactionwithwallet(funded["hex"])
        assert signed["complete"], signed
        signed_vsize = node.decoderawtransaction(signed["hex"])["vsize"]
        estimated = sats(funded["fee"]) / FEE_RATE
        assert abs(estimated - signed_vsize) <= 1, (
            f"fundrawtransaction: the wallet paid for {estimated} vbytes, the signed transaction "
            f"is {signed_vsize} vbytes"
        )

        self.log.info("Item 1: a payment with no P2MR output takes its change from the seed (1')")
        # OP_RETURN is the one output this chain pays that is not a P2MR script: no recipient maps to a
        # known type, so TransactionChangeType falls through to the P2MR seed of the wallet (wallet.cpp:2363).
        raw_data = node.createrawtransaction(inputs=[], outputs=[{"data": "6d6e68"}])
        funded_data = fees.fundrawtransaction(raw_data)
        assert funded_data["changepos"] != -1, funded_data
        change_out = node.decoderawtransaction(funded_data["hex"])["vout"][funded_data["changepos"]]
        assert_equal(change_out["scriptPubKey"]["type"], "witness_v2_p2mr")
        gai_data = fees.getaddressinfo(change_out["scriptPubKey"]["address"])
        assert gai_data["ischange"], gai_data
        assert "/1024h/1h/0h/1h/*h" in gai_data["parent_desc"], gai_data["parent_desc"]

        self.log.info("Item 2: bumpfee replacement pays for its real size")
        bumpable = fees.send(outputs=[{dest: 2.0}], fee_rate=2)["txid"]
        bumped = fees.bumpfee(bumpable, {"fee_rate": BUMP_RATE})
        self.assert_fee_within_one_vbyte(
            "bumpfee", sats(bumped["fee"]), BUMP_RATE, bumped["txid"]
        )
        self.assert_p2mr_inputs("bumpfee", node.getrawtransaction(bumped["txid"], True))
        self.generatetoaddress(node, 1, self.nodes[1].getnewaddress())

        self.log.info("Item 2: change is avoided when paying it would leave exactly zero")
        utxo = fees.listunspent()[0]
        utxo_sat = sats(utxo["amount"])
        # Probe: the fee of a transaction with this single input and a single output, no change.
        probe_hex = node.createrawtransaction(
            inputs=[{"txid": utxo["txid"], "vout": utxo["vout"]}],
            outputs=[{dest: utxo["amount"]}],
        )
        probe = fees.fundrawtransaction(
            probe_hex,
            # fundrawtransaction spells this option camelCase; send uses snake_case.
            {"add_inputs": False, "fee_rate": FEE_RATE, "subtractFeeFromOutputs": [0]},
        )
        assert_equal(probe["changepos"], -1)
        fee_1_in_1_out = sats(probe["fee"])
        # Paying the input back minus the fee of exactly this transaction must leave zero change. The wallet
        # gates preset inputs on their effective value, which rounds a few sats off the probe's fee, so step
        # the output down sat by sat until it accepts the payment. Whatever is left stays orders of magnitude
        # below a viable P2MR change output, so no change can appear either way.
        exact = None
        exact_amount = None
        for cushion in range(32):
            exact_amount = (utxo_sat - fee_1_in_1_out - cushion) / 1e8
            raw_exact = node.createrawtransaction(
                inputs=[{"txid": utxo["txid"], "vout": utxo["vout"]}],
                outputs=[{dest: exact_amount}],
            )
            try:
                exact = fees.fundrawtransaction(raw_exact, {"add_inputs": False, "fee_rate": FEE_RATE})
                break
            except JSONRPCException:
                continue
        assert exact is not None, "the wallet never accepted a payment that leaves no change"
        assert exact["changepos"] == -1, (
            f"the wallet added a change output where change would be zero (changepos "
            f"{exact['changepos']})"
        )

        self.log.info("Item 2: sendall sweeps every P2MR input at the same precision")
        swept = fees.sendall([dest], fee_rate=FEE_RATE)["txid"]
        self.assert_fee_within_one_vbyte(
            "sendall", self.fee_of(fees, swept), FEE_RATE, swept
        )
        self.assert_p2mr_inputs("sendall", node.getrawtransaction(swept, True))
        self.generatetoaddress(node, 1, self.nodes[1].getnewaddress())

    def test_signature_counter(self):
        """Item 4: the per-key counter increments per signature and survives a restart."""
        self.log.info("Item 4: the counter follows each key through a signature and a restart")
        node = self.nodes[0]
        counters = node.get_wallet_rpc(node.createwallet(wallet_name="counters")["name"])
        payee = self.nodes[1]
        dest = payee.getnewaddress()

        key_a = counters.getnewaddress()
        key_b = counters.getnewaddress()
        # Two coinbases, one per key, so both keys can sign in one transaction.
        self.generatetoaddress(node, 1, key_a)
        self.generatetoaddress(node, 1, key_b)
        self.generatetoaddress(node, 100, payee.getnewaddress())
        utxos = counters.listunspent()
        assert_equal(len(utxos), 2)

        # Before any signature: zero for both keys of this wallet, absent for foreign addresses.
        assert_equal(self.counts(counters, key_a), [0])
        assert_equal(self.counts(counters, key_b), [0])
        assert "signatures" in payee.getaddressinfo(dest)
        assert_equal(sorted(payee.getaddressinfo(dest)["signatures"].values()), [0])
        assert "signatures" not in payee.getaddressinfo(key_a), (
            "a foreign address carries no counter"
        )

        # One signature per input: both funding keys go 0 -> 1, the change key stays at zero.
        inputs = [
            {"txid": u["txid"], "vout": u["vout"]} for u in sorted(utxos, key=lambda u: u["vout"])
        ]
        sent = counters.send(
            outputs=[{dest: 3.0}], fee_rate=FEE_RATE, options={"inputs": inputs, "add_inputs": False}
        )["txid"]
        self.assert_p2mr_inputs("counter send", node.getrawtransaction(sent, True))
        assert_equal(self.counts(counters, key_a), [1])
        assert_equal(self.counts(counters, key_b), [1])

        # The change of that transaction belongs to another key of the change branch, at zero.
        self.generatetoaddress(node, 1, payee.getnewaddress())
        change_addr = counters.listunspent()[0]["address"]
        assert change_addr not in (key_a, key_b)
        assert_equal(self.counts(counters, change_addr), [0])

        # Spending the change signs with the change key only.
        counters.send(outputs=[{dest: 0.5}], fee_rate=FEE_RATE)
        assert_equal(self.counts(counters, key_a), [1])
        assert_equal(self.counts(counters, key_b), [1])
        assert_equal(self.counts(counters, change_addr), [1])
        assert_equal(sorted(payee.getaddressinfo(dest)["signatures"].values()), [0])

        # The counters are in the wallet database: a restart keeps them.
        self.restart_node(0)
        if "counters" not in node.listwallets():
            node.loadwallet("counters")
        counters = node.get_wallet_rpc("counters")
        assert_equal(self.counts(counters, key_a), [1])
        assert_equal(self.counts(counters, key_b), [1])
        assert_equal(self.counts(counters, change_addr), [1])

    def test_change_fallback_under_another_default_type(self):
        """Item 1: an OP_RETURN payment takes P2MR change from the seed when the default address type is not P2MR."""
        self.log.info("Item 1: OP_RETURN change on a node with -addresstype=bech32 still comes from the P2MR seed")
        # -addresstype sets the default type of every wallet of the node, and the chain accepts it for configuration.
        # The seed is untouched, so the change of this payment is P2MR only through the fallback of
        # TransactionChangeType (wallet.cpp:2360-2364). -changetype does not reach it: a set change type returns first.
        self.restart_node(0, extra_args=["-fallbackfee=0.0001", "-addresstype=bech32"])
        self.connect_nodes(0, 1)
        node = self.nodes[0]
        bech32 = node.get_wallet_rpc(node.createwallet(wallet_name="bech32default")["name"])
        # The default type is bech32, which this chain refuses: a plain getnewaddress says so, which proves the change
        # below cannot come from the default type and must come from the fallback.
        assert_raises_rpc_error(RPC_INVALID_ADDRESS_OR_KEY, MNH49_REFUSAL, bech32.getnewaddress)
        # The seed still issues P2MR addresses: an explicit p2mr address is funded from it.
        funding = bech32.getnewaddress("", "p2mr")
        assert_equal(bech32.getaddressinfo(funding)["witness_version"], 2)
        self.mature_coinbase(bech32, funding)

        raw_data = node.createrawtransaction(inputs=[], outputs=[{"data": "6d6e68"}])
        funded_data = bech32.fundrawtransaction(raw_data)
        assert funded_data["changepos"] != -1, funded_data
        change_out = node.decoderawtransaction(funded_data["hex"])["vout"][funded_data["changepos"]]
        assert_equal(change_out["scriptPubKey"]["type"], "witness_v2_p2mr")
        gai_change = bech32.getaddressinfo(change_out["scriptPubKey"]["address"])
        assert gai_change["ischange"], gai_change
        assert "/1024h/1h/0h/1h/*h" in gai_change["parent_desc"], gai_change["parent_desc"]

    def run_test(self):
        self.test_addresses_and_change()
        self.test_fees_and_selection()
        self.test_signature_counter()
        self.test_change_fallback_under_another_default_type()


if __name__ == "__main__":
    WalletMNHFlowsTest(__file__).main()

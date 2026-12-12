#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the emission floor of mnhregtest (D5).

mnhregtest pays max(upstream subsidy, 0.78125 MNH): the floor binds from height
900 (halving interval 150). Upstream regtest, mined in parallel by a node of the
same build, keeps the unfloored schedule bit for bit. The UTXO total is checked
with and without -coinstatsindex, a coinbase may claim floor + fees and one sat
more is bad-cb-amount, and the height-1,050 coinbase is spent by its own SLH-DSA
key (accepted) and by another node's key (rejected)."""

import os
import subprocess
import tempfile
from decimal import Decimal

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
    wrap_with_filler_parent,
)
from test_framework.messages import CTxInWitness, CTxOut, tx_from_hex
from test_framework.script import CScript, TaprootSignatureHash
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.test_node import TestNode
from test_framework.util import (
    assert_equal,
    get_datadir_path,
    initialize_datadir,
)

# Subsidy at the given heights, in satoshis: mnhregtest (floored) and upstream regtest.
HEIGHTS = [149, 150, 899, 900, 1050]
MNHREGTEST_SUBSIDY = [5_000_000_000, 2_500_000_000, 156_250_000, 78_125_000, 78_125_000]
REGTEST_SUBSIDY = [5_000_000_000, 2_500_000_000, 156_250_000, 78_125_000, 39_062_500]
FLOOR = 78_125_000  # 0.78125 MNH
# Sum of the subsidies of heights 0..1050 minus the 50 MNH genesis output, which
# is never in the UTXO set. Neither chain carries fees or burns up to then.
MNHREGTEST_TOTAL = Decimal("14833.59375")
REGTEST_TOTAL = Decimal("14833.203125")  # the floor adds 0.390625 at height 1,050
FEE = 10_000  # satoshis, paid by the spend mined at height 1051
CONTROL = bytes([0xC1])  # P2MR control block of a leaf with no path
SLHDSA_REJECT = "mempool-script-verify-flag-failed (SLH-DSA signature verification failed)"
SEED_A = bytes.fromhex("aa" * 72)
OPENSSL = "/opt/homebrew/bin/openssl"  # OpenSSL 4.1: the SLH-DSA reference of the wrong-key case
ALG_ID_SLHDSA_192S = bytes.fromhex("300b0609608648016503040316")  # SEQUENCE { id-slh-dsa-sha2-192s }
SIG_LEN = 16224  # SLH-DSA-SHA2-192s signature with SIGHASH_DEFAULT


def to_hex(obj):
    return obj.serialize().hex()


def first_sig(hexstr):
    return tx_from_hex(hexstr).wit.vtxinwit[0].scriptWitness.stack[0]


def set_witness(tx, stack):
    witness = CTxInWitness()
    witness.scriptWitness.stack = list(stack)
    tx.wit.vtxinwit = [witness]
    return tx


def der(tag, content):
    """DER TLV with a short-form length, enough for the keys encoded here (under 128 bytes)."""
    return bytes([tag, len(content)]) + content


def spki_der(pubkey):
    """SubjectPublicKeyInfo of an SLH-DSA-SHA2-192s public key, as OpenSSL reads it with -pubin -keyform DER."""
    return der(0x30, ALG_ID_SLHDSA_192S + der(0x03, b"\x00" + pubkey))


def pkcs8_der(seckey):
    """PrivateKeyInfo of an SLH-DSA-SHA2-192s secret key (96 bytes), as OpenSSL reads it with -keyform DER."""
    return der(0x30, der(0x02, b"\x00") + ALG_ID_SLHDSA_192S + der(0x04, seckey))


def openssl_verify(workdir, pubkey, msg, sig):
    """Pure SLH-DSA verification of msg with an empty context, by OpenSSL: True when the signature is valid."""
    paths = {name: os.path.join(workdir, name) for name in ("pub.der", "msg.bin", "sig.bin")}
    for name, data in (("pub.der", spki_der(pubkey)), ("msg.bin", msg), ("sig.bin", sig)):
        with open(paths[name], "wb") as f:
            f.write(data)
    run = subprocess.run(
        [OPENSSL, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", paths["pub.der"],
         "-rawin", "-in", paths["msg.bin"], "-sigfile", paths["sig.bin"]],
        capture_output=True, check=False)
    return run.returncode == 0


def openssl_sign(workdir, seckey, msg):
    """Pure SLH-DSA signature of msg with an empty context, by OpenSSL."""
    paths = {name: os.path.join(workdir, name) for name in ("priv.der", "msg.bin", "sig.bin")}
    for name, data in (("priv.der", pkcs8_der(seckey)), ("msg.bin", msg)):
        with open(paths[name], "wb") as f:
            f.write(data)
    subprocess.run(
        [OPENSSL, "pkeyutl", "-sign", "-keyform", "DER", "-inkey", paths["priv.der"],
         "-rawin", "-in", paths["msg.bin"], "-out", paths["sig.bin"]],
        capture_output=True, check=True)
    with open(paths["sig.bin"], "rb") as f:
        return f.read()


class MnhEmissionTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-coinstatsindex=1"], []]

    def block_at_tip(self, node, coinbase_script, *, coinbase_value=None, fees=0, txs=()):
        """Solved block on the current tip. Its coinbase pays coinbase_script."""
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["time"] + 1
        coinbase = create_coinbase(height, script_pubkey=CScript(coinbase_script), fees=fees)
        if coinbase_value is not None:
            # create_coinbase computes the unfloored regtest subsidy; the floored
            # value is set here, in satoshis.
            coinbase.vout[0].nValue = coinbase_value
        block = create_block(hashprev=int(tip, 16), coinbase=coinbase, ntime=ntime, txlist=list(txs))
        add_witness_commitment(block)
        wrap_with_filler_parent(block)
        return block

    def start_regtest_node(self):
        index = 2
        initialize_datadir(self.options.tmpdir, index, "regtest", self.disable_autoconnect)
        regtest = TestNode(
            index,
            get_datadir_path(self.options.tmpdir, index),
            chain="regtest",
            rpchost=None,
            timewait=self.rpc_timeout,
            timeout_factor=self.options.timeout_factor,
            binaries=self.get_binaries(),
            coverage_dir=self.options.coveragedir,
            cwd=self.options.tmpdir,
            extra_args=[],
            uses_wallet=False,
        )
        regtest.start()
        regtest.wait_for_rpc_connection()
        return regtest

    def run_test(self):
        node = self.nodes[0]
        regtest = self.start_regtest_node()
        self.nodes.append(regtest)  # stopped by the framework at teardown

        info = node.getblockchaininfo()
        assert_equal(info["chain"], "mnhregtest")
        assert_equal(regtest.getblockchaininfo()["chain"], "regtest")

        # Key A (owns the coinbases of mnhregtest) comes from the mnhregtest node; key B, "another node's
        # key", from a second mnhregtest node of the same build: createslhdsakey refuses on a chain without
        # P2MR (MNH-47), so the -regtest node cannot make it.
        key_a = node.createslhdsakey(SEED_A.hex())
        key_b = self.nodes[1].createslhdsakey()
        a_addr = key_a["address"]
        # The root of key B, mined to on mnhregtest (mnhrt prefix) and on regtest (bcrt prefix).
        b_root = bytes.fromhex(key_b["scriptPubKey"])[2:]
        b_addr_mnh = encode_segwit_address("mnhrt", 2, b_root)
        b_addr_bcrt = encode_segwit_address("bcrt", 2, b_root)
        a_spk = bytes.fromhex(key_a["scriptPubKey"])
        leaf_a = bytes.fromhex(key_a["leaf_script"])

        self.log.info("mine to height 1,050: 1-949 to A, 950-999 to B, 1000-1050 to A")
        self.generatetoaddress(node, 949, a_addr, sync_fun=self.no_op)
        self.generatetoaddress(node, 50, b_addr_mnh, sync_fun=self.no_op)
        self.generatetoaddress(node, 51, a_addr, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), 1050)

        self.log.info("UTXO total at 1,050: subsidy sum minus the unspendable genesis output")
        for use_index in (False, True):
            stats = node.gettxoutsetinfo("muhash", None, use_index)
            assert_equal(stats["height"], 1050)
            assert_equal(stats["total_amount"], MNHREGTEST_TOTAL)
            # The coinstatsindex path omits the fields only ComputeUTXOStats provides.
            assert_equal("transactions" in stats, not use_index)
        assert_equal(regtest.getblockcount(), 0)
        self.generatetoaddress(regtest, 1050, b_addr_bcrt, sync_fun=self.no_op)
        assert_equal(regtest.gettxoutsetinfo("muhash")["total_amount"], REGTEST_TOTAL)

        self.log.info("getblockstats subsidy at %s: floored on mnhregtest, upstream on regtest", HEIGHTS)
        for height, mnh_expected, reg_expected in zip(HEIGHTS, MNHREGTEST_SUBSIDY, REGTEST_SUBSIDY):
            assert_equal(node.getblockstats(height)["subsidy"], mnh_expected)
            assert_equal(regtest.getblockstats(height)["subsidy"], reg_expected)

        self.log.info("height 1,051: coinbase claiming floor + fees is accepted, one sat more is bad-cb-amount")
        cb949 = node.getblock(node.getblockhash(949), 2)["tx"][0]
        prev = {
            "txid": cb949["txid"],
            "vout": 0,
            "scriptPubKey": cb949["vout"][0]["scriptPubKey"]["hex"],
            "amount": cb949["vout"][0]["value"],
        }
        assert_equal(prev["scriptPubKey"], key_a["scriptPubKey"])
        assert_equal(prev["amount"], Decimal("0.78125"))  # height 949: 6 halvings, the floor value
        raw = node.createrawtransaction([{"txid": prev["txid"], "vout": 0}], [{a_addr: 0.78115}])
        signed = node.signrawtransactionwithkey(raw, [f"slh:{key_a['seckey']}"], [prev])
        assert signed["complete"], signed
        spend = tx_from_hex(signed["hex"])
        tip = node.getbestblockhash()
        greedy = self.block_at_tip(node, a_spk, coinbase_value=FLOOR + FEE + 1, fees=FEE, txs=[spend])
        assert_equal(node.submitblock(to_hex(greedy)), "bad-cb-amount")
        assert_equal(node.getbestblockhash(), tip)
        honest = self.block_at_tip(node, a_spk, coinbase_value=FLOOR + FEE, fees=FEE, txs=[spend])
        assert_equal(node.submitblock(to_hex(honest)), None)
        assert_equal(node.getbestblockhash(), honest.hash_hex)

        self.log.info("mine to 1,100 and on to 1,149, where the height-1,050 coinbase is mature")
        self.generatetoaddress(node, 49, a_addr, sync_fun=self.no_op)  # 1051 + 49 = 1100
        assert_equal(node.getblockcount(), 1100)
        self.generatetoaddress(node, 49, a_addr, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), 1149)

        self.log.info("ownership: the height-1,050 coinbase is a P2MR single-key output of A")
        cb1050 = node.getblock(node.getblockhash(1050), 2)["tx"][0]
        out1050 = cb1050["vout"][0]
        assert_equal(out1050["scriptPubKey"]["hex"], key_a["scriptPubKey"])
        assert_equal(out1050["scriptPubKey"]["type"], "witness_v2_p2mr")
        assert_equal(out1050["value"], Decimal("0.78125"))
        prev1050 = {"txid": cb1050["txid"], "vout": 0, "scriptPubKey": key_a["scriptPubKey"], "amount": out1050["value"]}
        raw1050 = node.createrawtransaction([{"txid": cb1050["txid"], "vout": 0}], [{a_addr: 0.78124}])
        signed1050 = node.signrawtransactionwithkey(raw1050, [f"slh:{key_a['seckey']}"], [prev1050])
        assert signed1050["complete"], signed1050
        accepted = node.testmempoolaccept([signed1050["hex"]])[0]
        assert accepted["allowed"], accepted

        self.log.info("ownership: the same spend signed with another node's key is rejected")
        if not os.path.exists(OPENSSL) or "SLH-DSA-SHA2-192s" not in subprocess.run(
                [OPENSSL, "list", "-signature-algorithms"], capture_output=True, text=True).stdout:
            raise SkipTest(f"{OPENSSL} is absent or lacks SLH-DSA-SHA2-192s: the wrong-key case needs OpenSSL 4.1")
        # Both signatures are checked against the sighash of A's own spend: same input, output, leaf, control block
        # and hash type. Only the signature differs between the owner case and the wrong-key case.
        sighash = TaprootSignatureHash(
            tx_from_hex(raw1050), [CTxOut(FLOOR, a_spk)], 0, scriptpath=True, leaf_script=leaf_a,
            codeseparator_pos=0xFFFFFFFF)  # no OP_CODESEPARATOR in the leaf
        sig_a = first_sig(signed1050["hex"])
        pk_a, pk_b = bytes.fromhex(key_a["pubkey"]), bytes.fromhex(key_b["pubkey"])
        with tempfile.TemporaryDirectory(dir=self.options.tmpdir) as workdir:
            sig_b = openssl_sign(workdir, bytes.fromhex(key_b["seckey"]), sighash)
            assert_equal(len(sig_a), SIG_LEN)
            assert_equal(len(sig_b), SIG_LEN)
            assert openssl_verify(workdir, pk_a, sighash, sig_a), "A's signature does not verify over the sighash"
            assert openssl_verify(workdir, pk_b, sighash, sig_b), "B's signature does not verify over the sighash"
        wrong = set_witness(tx_from_hex(raw1050), [sig_b, leaf_a, CONTROL])
        rejected = node.testmempoolaccept([to_hex(wrong)])[0]
        assert not rejected["allowed"], rejected
        assert_equal(rejected["reject-reason"], SLHDSA_REJECT)


if __name__ == "__main__":
    MnhEmissionTest(__file__).main()

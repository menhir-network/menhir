#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The consensus and policy conditions no other test checks, one method per mutant.

Source: audit AUD-2026-11-25, findings AUD-20261125-10 and AUD-20261125-12. Each method names the
mutant id it kills: S01, S03, I08, I09, I18, C05, I05 and V19 run on mnhregtest; V16 and V18 run on
upstream regtest, where the Menhir parameters are off. Every rejection asserts its exact reason and
that the tip does not move; every acceptance asserts that the tip moves. Leaves and roots are
recomputed here from BIP 341, so the node's answer is compared against an independent computation.
"""

import hashlib

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, wrap_with_filler_parent
from test_framework.messages import (
    COIN,
    SEQUENCE_FINAL,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    tx_from_hex,
)
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import TestNode
from test_framework.util import assert_equal, get_datadir_path, initialize_datadir

SEED = hashlib.shake_256(b"MNH-48 functional key").digest(72)
FEE = 100000  # satoshis; every spend below pays 0.001 MNH on top of its input

# Reason asserted for each condition, as the node returns it.
NON_PQ = "bad-txns-nonpq-output"
CONTROL_SIZE = "Invalid Taproot control block size"
PROGRAM_MISMATCH = "Witness program hash mismatch"
HASH_TYPE = "Invalid Schnorr signature hash type"
EMPTY_WITNESS = "Witness program was passed an empty witness"
WITNESS_VERSION = "Witness version reserved for soft-fork upgrades"
NONSTANDARD_INPUTS = "bad-txns-nonstandard-inputs"
WITNESS_NONSTANDARD = "bad-witness-nonstandard"

# The seven hash type bytes outside the BIP-341 set (0x00..0x03, 0x81..0x83).
BAD_HASH_TYPES = (0x04, 0x05, 0x11, 0x41, 0x7D, 0x80, 0x84)

LEAF_TRUE = bytes([0x51])  # OP_TRUE: a leaf that validates without a signature
CONTROL_NO_PATH = bytes([0xC1])  # leaf version 0xc0 | 1; no branch node follows


def to_hex(obj):
    return obj.serialize().hex()


def tagged_hash(tag, data):
    h = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(h + h + data).digest()


def leaf_hash(leaf, leaf_ver=0xC0):
    """BIP 341 TapLeaf hash, computed in the test."""
    assert len(leaf) < 253
    return tagged_hash("TapLeaf", bytes([leaf_ver, len(leaf)]) + leaf)


def branch_hash(left, right):
    """BIP 341 TapBranch hash with the ordered pair, as the node folds it."""
    if right < left:
        left, right = right, left
    return tagged_hash("TapBranch", left + right)


def p2mr_script(root):
    return bytes([0x52, 0x20]) + root


def set_witness(tx, stack):
    witness = CTxInWitness()
    witness.scriptWitness.stack = list(stack)
    tx.wit.vtxinwit = [witness]
    return tx


class MnhConsensusSidesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-debug=net"]]

    # ------------------------------------------------------------------ helpers

    def block_at_tip(self, node, coinbase_script, *, fees=0, txs=()):
        """Solved block on the current tip. Its coinbase pays coinbase_script."""
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["time"] + 1
        coinbase = create_coinbase(height, script_pubkey=CScript(coinbase_script), fees=fees)
        block = create_block(hashprev=int(tip, 16), coinbase=coinbase, ntime=ntime, txlist=list(txs))
        add_witness_commitment(block)
        if node.chain in ("mnhregtest", "mnhdevnet"):
            wrap_with_filler_parent(block)  # MNH-101: the filler proof of this chain
        else:
            block.solve()  # the upstream chains keep their own hash as proof
        return block

    def coinbase_utxo(self, node, height):
        """Output 0 of the coinbase at height, as a prevtxs entry for signrawtransactionwithkey."""
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        out = cb["vout"][0]
        return {"txid": cb["txid"], "vout": 0, "scriptPubKey": out["scriptPubKey"]["hex"], "amount": float(out["value"])}

    def take_coinbase(self, node):
        """The next never-spent coinbase: heights 1..9 are all mature at the starting tip of 110."""
        height = self.cb_cursor
        self.cb_cursor += 1
        assert height <= node.getblockcount() - 99, f"coinbase {height} not mature at tip {node.getblockcount()}"
        return self.coinbase_utxo(node, height)

    @staticmethod
    def value_of(prev):
        return int(round(prev["amount"] * COIN))

    def sign(self, node, prev, outputs, sighash="DEFAULT"):
        """Spend prev to outputs, signed by the SLH-DSA key of SEED. Returns the signed transaction."""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(prev["txid"], 16), prev["vout"]), b"", SEQUENCE_FINAL)]
        tx.vout = outputs
        signed = node.signrawtransactionwithkey(to_hex(tx), [f"slh:{self.seckey}"], [prev], sighash)
        assert signed["complete"], signed
        return tx_from_hex(signed["hex"])

    def fund(self, node, root):
        """Mine an output of the given P2MR root, spent from a mature coinbase. Returns its prevtxs entry."""
        prev = self.take_coinbase(node)
        spk = p2mr_script(root)
        fund_tx = self.sign(node, prev, [CTxOut(self.value_of(prev) - FEE, spk)])
        block = self.block_at_tip(node, self.spk, fees=FEE, txs=[fund_tx])
        assert_equal(node.submitblock(to_hex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        return {"txid": fund_tx.txid_hex, "vout": 0, "scriptPubKey": spk.hex(), "amount": (self.value_of(prev) - FEE) / COIN}

    def craft_spend(self, prev, control, stack=None, annex=None):
        """Unsigned spend of prev paying to this node's own P2MR key, with the given witness."""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(prev["txid"], 16), prev["vout"]), b"", SEQUENCE_FINAL)]
        tx.vout = [CTxOut(self.value_of(prev) - FEE, self.spk)]
        if stack is None:
            stack = [LEAF_TRUE, control]
        if annex is not None:
            stack = list(stack) + [annex]
        return set_witness(tx, stack)

    @staticmethod
    def root_with(nodes, leaf=LEAF_TRUE, leaf_ver=0xC0):
        """Root of a tree with one leaf and the given branch nodes, folded as the node folds them."""
        k = leaf_hash(leaf, leaf_ver)
        for node_hash in nodes:
            k = branch_hash(k, node_hash)
        return k

    def assert_block_rejects(self, node, tx, reason, coinbase_script, note):
        tip = node.getbestblockhash()
        block = self.block_at_tip(node, coinbase_script, fees=FEE, txs=[tx])
        result = node.submitblock(to_hex(block))
        assert result is not None and reason in result, f"{note}: submitblock returned {result!r}, want {reason!r}"
        assert_equal(node.getbestblockhash(), tip)

    def assert_block_accepts(self, node, tx, coinbase_script, note):
        block = self.block_at_tip(node, coinbase_script, fees=FEE, txs=[tx])
        result = node.submitblock(to_hex(block))
        assert result is None, f"{note}: submitblock returned {result!r}"
        assert_equal(node.getbestblockhash(), block.hash_hex)

    def assert_mempool_rejects(self, node, tx, reason, note):
        result = node.testmempoolaccept([to_hex(tx)])[0]
        assert not result["allowed"], f"{note}: testmempoolaccept allowed it: {result}"
        assert reason in result["reject-reason"], f"{note}: reject-reason {result['reject-reason']!r} lacks {reason!r}"

    def assert_mempool_accepts(self, node, tx, note):
        result = node.testmempoolaccept([to_hex(tx)])[0]
        assert result["allowed"], f"{note}: testmempoolaccept rejected it: {result}"

    def start_regtest_node(self, extra_args):
        """An upstream regtest node in its own datadir, appended to self.nodes (stopped at teardown)."""
        index = len(self.nodes)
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
            extra_args=extra_args,
            uses_wallet=False,
        )
        regtest.start()
        regtest.wait_for_rpc_connection()
        self.nodes.append(regtest)
        return regtest

    def upstream_v2_spend(self, regtest):
        """On regtest: 101 blocks paying a v2/32 output, then that coinbase spent with a valid SLH-DSA
        witness and paid to another v2/32 output. The caller asserts what the mempool answers."""
        # P2MR key and signing RPCs are refused on -regtest (MNH-47): the key and the witness come from the
        # mnhregtest node. Regtest only mines the output and checks the signed bytes.
        signer = self.nodes[0]
        key = signer.createslhdsakey(SEED.hex())
        spk = bytes.fromhex(key["scriptPubKey"])
        for _ in range(101):
            block = self.block_at_tip(regtest, spk)
            assert_equal(regtest.submitblock(to_hex(block)), None)
        prev = self.coinbase_utxo(regtest, 1)
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(prev["txid"], 16), prev["vout"]), b"", SEQUENCE_FINAL)]
        tx.vout = [CTxOut(self.value_of(prev) - FEE, spk)]
        signed = signer.signrawtransactionwithkey(to_hex(tx), [f"slh:{key['seckey']}"], [prev])
        assert signed["complete"], signed
        return tx_from_hex(signed["hex"])

    # ------------------------------------------------------------------ mutants

    def mutant_s01(self):
        """S01 (script.cpp): a PQ output is exactly 34 bytes."""
        node = self.nodes[0]
        exact_p2mr = bytes([0x52, 0x20]) + b"\x11" * 32  # 34 bytes: accepted
        one_byte_more = exact_p2mr + b"\x00"  # 35 bytes: rejected

        tip = node.getbestblockhash()
        block = self.block_at_tip(node, one_byte_more)
        result = node.submitblock(to_hex(block))
        assert_equal(result, NON_PQ)
        assert_equal(node.getbestblockhash(), tip)
        block = self.block_at_tip(node, exact_p2mr)
        assert_equal(node.submitblock(to_hex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)

        # The mempool side of the same condition: a signed spend paying the 35-byte output.
        prev = self.take_coinbase(node)
        spend = self.sign(node, prev, [CTxOut(self.value_of(prev) - FEE, self.spk), CTxOut(0, one_byte_more)])
        self.assert_mempool_rejects(node, spend, NON_PQ, "S01 mempool, 35-byte output")

    def mutant_s03(self):
        """S03 (script.cpp): the second byte of a PQ output is the push of 32."""
        node = self.nodes[0]
        # 34 bytes each: the first claims a 33-byte push over 32 bytes, the second a 75-byte push.
        shapes = (
            ("52 21 <32 bytes>", bytes([0x52, 0x21]) + b"\x22" * 32),
            ("52 4b <32 bytes>", bytes([0x52, 0x4B]) + b"\x33" * 32),
        )
        tip = node.getbestblockhash()
        for _name, script in shapes:
            block = self.block_at_tip(node, script)
            result = node.submitblock(to_hex(block))
            assert_equal(result, NON_PQ)
            assert_equal(node.getbestblockhash(), tip)

        prev = self.take_coinbase(node)
        for name, script in shapes:
            spend = self.sign(node, prev, [CTxOut(self.value_of(prev) - FEE, self.spk), CTxOut(0, script)])
            self.assert_mempool_rejects(node, spend, NON_PQ, f"S03 mempool, {name}")

    def mutant_i08(self):
        """I08 (interpreter.cpp): a control block holds at most 128 nodes."""
        node = self.nodes[0]
        path = [hashlib.sha256(b"MNH-48 path %d" % i).digest() for i in range(129)]
        prev = self.fund(node, self.root_with(path[:129]))
        # The path is the real one for this root: only its length is wrong.
        spend = self.craft_spend(prev, bytes([0xC1]) + b"".join(path[:129]))
        self.assert_mempool_rejects(node, spend, CONTROL_SIZE, "I08 mempool, 129-node control")
        self.assert_block_rejects(node, spend, CONTROL_SIZE, self.spk, "I08 block, 129-node control")

    def mutant_i09(self):
        """I09 (interpreter.cpp): a control block of exactly 128 nodes is allowed."""
        node = self.nodes[0]
        path = [hashlib.sha256(b"MNH-48 path %d" % i).digest() for i in range(128)]
        prev = self.fund(node, self.root_with(path))
        spend = self.craft_spend(prev, bytes([0xC1]) + b"".join(path))
        self.assert_mempool_accepts(node, spend, "I09 mempool, 128-node control")
        self.assert_block_accepts(node, spend, self.spk, "I09 block, 128-node control")

    def mutant_i18(self):
        """I18 (interpreter.cpp): every node of the path is folded into the root."""
        node = self.nodes[0]
        path = [hashlib.sha256(b"MNH-48 path %d" % i).digest() for i in range(129)]

        # A one-node tree spent with a control block of two nodes (the second node is arbitrary).
        prev = self.fund(node, self.root_with(path[:1]))
        spend = self.craft_spend(prev, bytes([0xC1]) + path[0] + path[1])
        self.assert_mempool_rejects(node, spend, PROGRAM_MISMATCH, "I18 mempool, two-node control over one node")
        self.assert_block_rejects(node, spend, PROGRAM_MISMATCH, self.spk, "I18 block, two-node control over one node")

        # The real 128-node path for its own root is accepted: the other side of the condition.
        prev = self.fund(node, self.root_with(path[:128]))
        spend = self.craft_spend(prev, bytes([0xC1]) + b"".join(path[:128]))
        self.assert_mempool_accepts(node, spend, "I18 mempool, real 128-node path")
        self.assert_block_accepts(node, spend, self.spk, "I18 block, real 128-node path")

    def mutant_c05(self):
        """C05 (interpreter.cpp): hash type bytes outside the BIP-341 set are invalid."""
        node = self.nodes[0]
        prev = self.take_coinbase(node)
        good = self.sign(node, prev, [CTxOut(self.value_of(prev) - FEE, self.spk)], sighash="ALL")
        sig = good.wit.vtxinwit[0].scriptWitness.stack[0]
        assert_equal(len(sig), 16224 + 1)  # SLH-DSA signature plus its hash type byte
        assert_equal(sig[-1], 0x01)  # SIGHASH_ALL

        for bad in BAD_HASH_TYPES:
            tampered = tx_from_hex(to_hex(good))
            tampered.wit.vtxinwit[0].scriptWitness.stack[0] = sig[:-1] + bytes([bad])
            note = f"hash type 0x{bad:02x}"
            self.assert_mempool_rejects(node, tampered, HASH_TYPE, f"C05 mempool, {note}")
            self.assert_block_rejects(node, tampered, HASH_TYPE, self.spk, f"C05 block, {note}")

        # The original signature is accepted, and the tip advances.
        self.assert_mempool_accepts(node, good, "C05 mempool, original signature")
        self.assert_block_accepts(node, good, self.spk, "C05 block, original signature")

    def mutant_i05(self):
        """I05 (interpreter.cpp): a P2MR output spent with an empty witness."""
        node = self.nodes[0]
        prev = self.fund(node, self.root_with([]))
        # No witness at all: the witness of a transaction without witness items is empty.
        spend = CTransaction()
        spend.vin = [CTxIn(COutPoint(int(prev["txid"], 16), prev["vout"]), b"", SEQUENCE_FINAL)]
        spend.vout = [CTxOut(self.value_of(prev) - FEE, self.spk)]
        self.assert_mempool_rejects(node, spend, EMPTY_WITNESS, "I05 mempool, empty witness")
        self.assert_block_rejects(node, spend, EMPTY_WITNESS, self.spk, "I05 block, empty witness")

    def mutant_v19(self):
        """V19 (validation.cpp): the node passes the chain's p2mr to IsWitnessStandard (call site)."""
        node = self.nodes[0]
        prev = self.fund(node, self.root_with([]))
        plain = self.craft_spend(prev, CONTROL_NO_PATH)
        annex = self.craft_spend(prev, CONTROL_NO_PATH, annex=bytes([0x50, 0x01]))
        # The plain spend reaches the mempool: the call site runs and passes it.
        self.assert_mempool_accepts(node, plain, "V19 mempool, plain P2MR spend")
        # The annex is refused by that same call, before any script runs.
        self.assert_mempool_rejects(node, annex, WITNESS_NONSTANDARD, "V19 mempool, annex")

    def mutant_v16(self):
        """V16 (validation.cpp): the mempool sets the P2MR script flag on every chain.

        On upstream regtest with -acceptnonstdtxn=1 both standardness gates are off, so the script
        check runs without SCRIPT_VERIFY_P2MR and must refuse the witness v2 spend.
        """
        regtest = self.start_regtest_node(["-acceptnonstdtxn=1"])
        spend = self.upstream_v2_spend(regtest)
        self.assert_mempool_rejects(regtest, spend, WITNESS_VERSION, "V16 mempool, witness v2 on regtest")

    def mutant_v18(self):
        """V18 (validation.cpp): input standardness passes the chain's p2mr, not true.

        On upstream regtest with default policy a witness v2 input is refused as undefined, with
        bad-txns-nonstandard-inputs, before any witness or script check runs.
        """
        regtest = self.start_regtest_node([])
        spend = self.upstream_v2_spend(regtest)
        result = regtest.testmempoolaccept([to_hex(spend)])[0]
        assert not result["allowed"], f"V18 mempool allowed the spend: {result}"
        assert_equal(result["reject-reason"], NONSTANDARD_INPUTS)

    # ------------------------------------------------------------------ run

    def run_test(self):
        node = self.nodes[0]
        key = node.createslhdsakey(SEED.hex())
        self.seckey = key["seckey"]
        self.spk = bytes.fromhex(key["scriptPubKey"])
        assert_equal(key["address"][:6], "mnhrt1")
        # Maturity for every coinbase the methods below spend; each takes its own height.
        self.generatetoaddress(node, 110, key["address"])
        self.cb_cursor = 1

        self.log.info("S01: a PQ output is exactly 34 bytes")
        self.mutant_s01()
        self.log.info("S03: the second byte is the push of 32")
        self.mutant_s03()
        self.log.info("I08: control block of at most 128 nodes")
        self.mutant_i08()
        self.log.info("I09: 128 nodes are allowed")
        self.mutant_i09()
        self.log.info("I18: every node of the path is folded into the root")
        self.mutant_i18()
        self.log.info("C05: hash type bytes outside the BIP-341 set are invalid")
        self.mutant_c05()
        self.log.info("I05: a P2MR output cannot be spent with an empty witness")
        self.mutant_i05()
        self.log.info("V19: the mempool call site passes p2mr to IsWitnessStandard")
        self.mutant_v19()
        self.log.info("V16: the mempool script flags keep the P2MR flag off upstream")
        self.mutant_v16()
        self.log.info("V18: input standardness keeps a witness v2 input non-standard upstream")
        self.mutant_v18()


if __name__ == "__main__":
    MnhConsensusSidesTest(__file__).main()

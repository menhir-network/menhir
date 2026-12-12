#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The P2MR operand limit with the move exemption, on mnhregtest, in the mempool and in a block.

A leaf that copies a 521-byte witness element with OP_DUP is refused by the mempool and by block validation, with the new
reason. The same leaf with a 520-byte element is accepted by both. An oversized element under a branch that does not run is
not an operand: accepted by both. Every rejection asserts its reason and that the tip does not move.

The exempt moves (OP_DROP, OP_2DROP, OP_NIP, OP_SWAP, OP_ROT, OP_2SWAP) accept an oversized element that a real 16,224-byte
SLH-DSA signature occupies, signed with signp2mrleaf, and the leaf then checks that signature with OP_CHECKSIGVERIFY. Each
copy of the same signature (OP_DUP OP_DROP right after the move) is refused with the new reason. The copying opcodes
(OP_ROLL, OP_2ROT, OP_TUCK, OP_TOALTSTACK) stay refused. Every table row whose 520-byte operand is accepted and standard is
accepted by both. The mempool preflight is not modified: an upgradable key with a non-empty signature is accepted by block
validation and refused by the standard policy with its existing reason.

The same spends on -regtest, where P2MR is not active, are checked in feature_mnh_p2mr_operand_limit_upstream.py.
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
from test_framework.script import (
    CScript,
    OP_1,
    OP_2DROP,
    OP_2ROT,
    OP_2SWAP,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_DUP,
    OP_FROMALTSTACK,
    OP_NIP,
    OP_ROLL,
    OP_ROT,
    OP_SWAP,
    OP_TOALTSTACK,
    OP_TUCK,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

SEED = hashlib.shake_256(b"MNH-14.3 functional key").digest(72)
FEE = 100000  # satoshis paid on top of each input
OPERAND_REASON = "P2MR opcode operand exceeds 520 bytes"
UPGRADABLE_REASON = "Public key version reserved for soft-fork upgrades"  # SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE
LEAF_COPY = bytes([0x76, 0x75, 0x75, 0x51])  # OP_DUP OP_DROP OP_DROP OP_1
LEAF_BRANCH = bytes([0x00, 0x63, 0x75, 0x68])  # OP_0 OP_IF OP_DROP OP_ENDIF: the DROP never runs
CONTROL_NO_PATH = bytes([0xC1])  # leaf version 0xc0 | 1; a single leaf has no branch node
UPGRADABLE_KEY = bytes([0x02]) + bytes([0x33]) * 48  # 49 bytes, an algorithm id that is not SLH-DSA: upgradable
SLHDSA_SIG_SIZE = 16224  # SLH-DSA-SHA2-192s signature, sighash default
SIG = object()  # a witness item: the 16,224-byte signature of this spend and leaf, by the test key
# Rows of the table whose 520-byte operand is accepted and standard (unit tests: script_p2mr_element_tests): the five
# hashes of a 520-byte input, and NIP with the 520-byte element at either position.
STANDARD_520_ROWS = [
    ("RIPEMD160 of 520 bytes", bytes([0xA6]), [bytes([0x01]) * 520]),
    ("SHA1 of 520 bytes", bytes([0xA7]), [bytes([0x01]) * 520]),
    ("SHA256 of 520 bytes", bytes([0xA8]), [bytes([0x01]) * 520]),
    ("HASH160 of 520 bytes", bytes([0xA9]), [bytes([0x01]) * 520]),
    ("HASH256 of 520 bytes", bytes([0xAA]), [bytes([0x01]) * 520]),
    ("NIP, 520 bytes at position 1", bytes([0x77]), [bytes([0x01]) * 520, bytes([0x01])]),
    ("NIP, 520 bytes at position 0", bytes([0x77]), [bytes([0x01]), bytes([0x01]) * 520]),
]


def to_hex(obj):
    return obj.serialize().hex()


def tagged_hash(tag, data):
    h = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(h + h + data).digest()


def leaf_hash(leaf, leaf_ver=0xC0):
    """BIP 341 TapLeaf hash, computed in the test."""
    return tagged_hash("TapLeaf", bytes([leaf_ver, len(leaf)]) + leaf)


def p2mr_script(root):
    return bytes([0x52, 0x20]) + root


def ones(size):
    return bytes([0x01]) * size


class MnhP2mrOperandLimitTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1

    def block_at_tip(self, node, coinbase_script, *, fees=0, txs=()):
        """Solved block on the current tip. Its coinbase pays coinbase_script."""
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["time"] + 1
        coinbase = create_coinbase(height, script_pubkey=CScript(coinbase_script), fees=fees)
        block = create_block(hashprev=int(tip, 16), coinbase=coinbase, ntime=ntime, txlist=list(txs))
        add_witness_commitment(block)
        wrap_with_filler_parent(block)
        return block

    def coinbase_utxo(self, node, height):
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        out = cb["vout"][0]
        return {"txid": cb["txid"], "vout": 0, "scriptPubKey": out["scriptPubKey"]["hex"], "amount": float(out["value"])}

    def take_coinbase(self, node):
        height = self.cb_cursor
        self.cb_cursor += 1
        return self.coinbase_utxo(node, height)

    @staticmethod
    def value_of(prev):
        return int(round(prev["amount"] * COIN))

    def sign(self, node, prev, outputs):
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(prev["txid"], 16), prev["vout"]), b"", SEQUENCE_FINAL)]
        tx.vout = outputs
        signed = node.signrawtransactionwithkey(to_hex(tx), [f"slh:{self.seckey}"], [prev])
        assert signed["complete"], signed
        return tx_from_hex(signed["hex"])

    def fund(self, node, root):
        """Mine an output of the given P2MR root from a mature coinbase. Returns its prevtxs entry."""
        prev = self.take_coinbase(node)
        spk = p2mr_script(root)
        fund_tx = self.sign(node, prev, [CTxOut(self.value_of(prev) - FEE, spk)])
        block = self.block_at_tip(node, self.spk, fees=FEE, txs=[fund_tx])
        assert_equal(node.submitblock(to_hex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        return {"txid": fund_tx.txid_hex, "vout": 0, "scriptPubKey": spk.hex(), "amount": (self.value_of(prev) - FEE) / COIN}

    def unsigned_spend(self, prev):
        """The spend of prev without a witness: the message that signp2mrleaf signs."""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(prev["txid"], 16), prev["vout"]), b"", SEQUENCE_FINAL)]
        tx.vout = [CTxOut(self.value_of(prev) - FEE, self.spk)]
        return tx

    def craft_spend(self, prev, stack):
        """Spend of prev paying to this node's P2MR key, with the given witness stack."""
        tx = self.unsigned_spend(prev)
        witness = CTxInWitness()
        witness.scriptWitness.stack = list(stack)
        tx.wit.vtxinwit = [witness]
        return tx

    def sign_spend(self, node, prev, leaf, items):
        """Spend of prev through leaf, with witness items (bottom to top); SIG is a signature of this spend and leaf."""
        raw = to_hex(self.unsigned_spend(prev))
        prevs = [{"txid": prev["txid"], "vout": prev["vout"], "scriptPubKey": prev["scriptPubKey"], "amount": prev["amount"]}]
        stack = []
        for item in items:
            if item is SIG:
                result = node.signp2mrleaf(raw, 0, f"slh:{self.seckey}", prevs, leaf.hex(), "DEFAULT")
                stack.append(bytes.fromhex(result["signature"]))
            else:
                stack.append(item)
        return self.craft_spend(prev, stack + [bytes(leaf), CONTROL_NO_PATH])

    def assert_block_rejects(self, node, tx, reason, note):
        tip = node.getbestblockhash()
        block = self.block_at_tip(node, self.spk, fees=FEE, txs=[tx])
        result = node.submitblock(to_hex(block))
        assert result is not None and reason in result, f"{note}: submitblock returned {result!r}, want {reason!r}"
        assert_equal(node.getbestblockhash(), tip)

    def assert_block_accepts(self, node, tx, note):
        block = self.block_at_tip(node, self.spk, fees=FEE, txs=[tx])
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

    def both_accept(self, node, leaf, items, note):
        prev = self.fund(node, leaf_hash(leaf))
        tx = self.sign_spend(node, prev, leaf, items)
        self.assert_mempool_accepts(node, tx, note)
        self.assert_block_accepts(node, tx, note)

    def both_refuse(self, node, leaf, items, note):
        prev = self.fund(node, leaf_hash(leaf))
        tx = self.sign_spend(node, prev, leaf, items)
        self.assert_mempool_rejects(node, tx, OPERAND_REASON, note)
        self.assert_block_rejects(node, tx, OPERAND_REASON, note)

    def run_test(self):
        node = self.nodes[0]
        key = node.createslhdsakey(SEED.hex())
        self.seckey = key["seckey"]
        self.pk = bytes([0x01]) + bytes.fromhex(key["pubkey"])  # the 49-byte key: algorithm id 0x01 and the 48-byte public key
        self.spk = bytes.fromhex(key["scriptPubKey"])
        self.generatetoaddress(node, 110, key["address"])
        self.cb_cursor = 1

        self.log.info("A copy of a 521-byte witness element (OP_DUP): refused by the mempool and by block validation")
        copy_prev = self.fund(node, leaf_hash(LEAF_COPY))
        tx_521 = self.craft_spend(copy_prev, [ones(521), LEAF_COPY, CONTROL_NO_PATH])
        self.assert_mempool_rejects(node, tx_521, OPERAND_REASON, "copy 521")
        self.assert_block_rejects(node, tx_521, OPERAND_REASON, "copy 521")

        self.log.info("The same copy with a 520-byte element: accepted by the mempool and by block validation")
        tx_520 = self.craft_spend(copy_prev, [ones(520), LEAF_COPY, CONTROL_NO_PATH])
        self.assert_mempool_accepts(node, tx_520, "copy 520")
        self.assert_block_accepts(node, tx_520, "copy 520")

        self.log.info("A 521-byte element under a branch that does not run is not an operand: accepted")
        branch_prev = self.fund(node, leaf_hash(LEAF_BRANCH))
        tx_branch = self.craft_spend(branch_prev, [ones(521), LEAF_BRANCH, CONTROL_NO_PATH])
        self.assert_mempool_accepts(node, tx_branch, "branch 521")
        self.assert_block_accepts(node, tx_branch, "branch 521")

        self.log.info("Every table row whose 520-byte operand is accepted and standard: accepted by the mempool and by block validation")
        for name, leaf, stack in STANDARD_520_ROWS:
            prev = self.fund(node, leaf_hash(leaf))
            tx = self.craft_spend(prev, stack + [leaf, CONTROL_NO_PATH])
            self.assert_mempool_accepts(node, tx, name)
            self.assert_block_accepts(node, tx, name)

        self.log.info("Preflight: an upgradable key with a non-empty signature is accepted by block validation and refused by the standard policy with its existing reason")
        upgradable_leaf = bytes([0x31]) + UPGRADABLE_KEY + bytes([0xAC])  # <49 bytes> OP_CHECKSIG
        upgradable_prev = self.fund(node, leaf_hash(upgradable_leaf))
        tx_upgradable = self.craft_spend(upgradable_prev, [bytes([0x01]), upgradable_leaf, CONTROL_NO_PATH])
        result = node.testmempoolaccept([to_hex(tx_upgradable)])[0]
        assert not result["allowed"] and UPGRADABLE_REASON in result["reject-reason"], result
        self.assert_block_accepts(node, tx_upgradable, "upgradable key")

        # Exempt moves (#5918): each leaf checks a real 16,224-byte signature after the opcode has moved or removed the
        # oversized element next to it. The copy leaf puts OP_DUP OP_DROP on the signature right after the opcode.
        exempt = [
            ("OP_SWAP", [OP_SWAP, self.pk, OP_CHECKSIGVERIFY], [SIG, bytes([0x01])],
             [OP_SWAP, OP_DUP, OP_DROP, self.pk, OP_CHECKSIGVERIFY]),
            ("OP_ROT", [OP_ROT, self.pk, OP_CHECKSIGVERIFY, OP_DROP], [SIG, bytes([0x01]), bytes([0x01])],
             [OP_ROT, OP_DUP, OP_DROP, self.pk, OP_CHECKSIGVERIFY, OP_DROP]),
            # The key is pushed by the leaf (signp2mrleaf needs it there) and dropped; the witness holds the key for the check.
            ("OP_2SWAP", [self.pk, OP_DROP, OP_2SWAP, OP_CHECKSIGVERIFY, OP_DROP], [SIG, self.pk, bytes([0x01]), bytes([0x01])],
             [self.pk, OP_DROP, OP_2SWAP, OP_SWAP, OP_DUP, OP_DROP, OP_SWAP, OP_CHECKSIGVERIFY, OP_DROP]),
            ("OP_NIP", [OP_NIP, self.pk, OP_CHECKSIGVERIFY, OP_1], [SIG, SIG],
             [OP_NIP, OP_DUP, OP_DROP, self.pk, OP_CHECKSIGVERIFY, OP_1]),
            ("OP_DROP", [OP_DROP, self.pk, OP_CHECKSIGVERIFY, OP_1], [SIG, SIG],
             [OP_DROP, OP_DUP, OP_DROP, self.pk, OP_CHECKSIGVERIFY, OP_1]),
            ("OP_2DROP", [OP_2DROP, self.pk, OP_CHECKSIGVERIFY, OP_1], [SIG, SIG, ones(SLHDSA_SIG_SIZE)],
             [OP_2DROP, OP_DUP, OP_DROP, self.pk, OP_CHECKSIGVERIFY, OP_1]),
        ]
        for name, accept_ops, items, copy_ops in exempt:
            self.log.info(f"{name} moves a 16,224-byte signature: accepted by the mempool and by block validation")
            self.both_accept(node, CScript(accept_ops), items, name)
            self.log.info(f"{name} with OP_DUP on the same signature: refused by the mempool and by block validation")
            self.both_refuse(node, CScript(copy_ops), items, name + " copy")

        # Copying opcodes stay refused with the reason. Items are junk: the opcode refuses before any signature is read.
        junk = ones(SLHDSA_SIG_SIZE)
        for name, ops, items in [
            ("OP_ROLL", [OP_ROLL, OP_DROP], [junk, bytes([0x01]), bytes([0x01])]),
            ("OP_2ROT", [OP_2ROT, OP_DROP, OP_DROP, OP_DROP, OP_DROP, OP_DROP], [junk] + [bytes([0x01])] * 5),
            ("OP_TUCK", [OP_TUCK, OP_DROP, OP_DROP], [junk, bytes([0x01])]),
            ("OP_TOALTSTACK", [OP_TOALTSTACK], [junk]),
            ("OP_TOALTSTACK OP_FROMALTSTACK", [OP_TOALTSTACK, OP_FROMALTSTACK], [junk]),
        ]:
            self.log.info(f"{name} copies the 16,224-byte element: refused by the mempool and by block validation")
            self.both_refuse(node, CScript(ops), items, name)


if __name__ == "__main__":
    MnhP2mrOperandLimitTest(__file__).main()

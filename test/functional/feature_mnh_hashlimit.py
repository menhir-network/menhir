#!/usr/bin/env python3
"""Hash opcodes refuse inputs above 520 bytes in a P2MR leaf on mnhregtest (AUD-20261125-1).

The audit probe transaction (leaf OP_DUP OP_RIPEMD160 OP_DROP x 126,000 over one 16,384-byte element) is refused by
testmempoolaccept and by submitblock; its 520-byte version is accepted. Each of the five hash opcodes accepts a
520-byte input and refuses 521 and 16,384 bytes. The HTLC claim with a 32-byte preimage is accepted. Ownership:
the owner spends a P2MR output with a 520-byte preimage, and the same spend of an output owned by another key is
refused for the signature, not for the hash rule.
"""

import hashlib

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, wrap_with_filler_parent
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    ser_compact_size,
)
from test_framework.script import (
    CScript,
    OP_CHECKSIG,
    OP_DROP,
    OP_DUP,
    OP_EQUALVERIFY,
    OP_HASH160,
    OP_HASH256,
    OP_RIPEMD160,
    OP_SHA1,
    OP_SHA256,
    OP_SIZE,
    OP_TRUE,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

# MNH-91 (#5918): on mnhregtest the operand limit refuses an element over 520 bytes at the first opcode that copies or
# hashes it, before the hash-input check runs; the hash-input check is pinned on the chains without the limit by the unit tests.
OPERAND_LIMIT = "P2MR opcode operand exceeds 520 bytes"
SLHDSA_SIG = "SLH-DSA signature verification failed"

LEAF_VER = 0xC0
CONTROL = bytes([LEAF_VER | 1])  # control block of a leaf with no path
FEE = 1_000_000  # satoshis: about 10 sat/vB on the 378,000-byte probe transaction
FUNDED = 400_000_000  # 4 MNH per P2MR leaf
SEED_A = hashlib.shake_256(b"MNH-45 functional key A").digest(72)
SEED_B = hashlib.shake_256(b"MNH-45 functional key B").digest(72)


def to_hex(obj):
    return obj.serialize().hex()


def tagged_hash(tag, data):
    h = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(h + h + data).digest()


def leaf_hash(leaf):
    """BIP 341 TapLeaf hash of a leaf of any length, computed in the test."""
    return tagged_hash("TapLeaf", bytes([LEAF_VER]) + ser_compact_size(len(leaf)) + leaf)


def p2mr_script(root):
    return bytes([0x52, 0x20]) + root


def single_key_leaf(pubkey):
    """Push of 0x01 || pubkey (49 bytes), then OP_CHECKSIG."""
    return bytes([0x31, 0x01]) + pubkey + bytes([OP_CHECKSIG])


def hashlock_leaf(size, hashlock, pubkey):
    """HTLC-shaped claim: the preimage is size bytes and hashes to hashlock, then the single-key check."""
    return bytes(CScript([OP_SIZE, size, OP_EQUALVERIFY, OP_SHA256, hashlock, OP_EQUALVERIFY])) + single_key_leaf(pubkey)


def set_witness(tx, stack):
    witness = CTxInWitness()
    witness.scriptWitness.stack = list(stack)
    tx.wit.vtxinwit = [witness]
    return tx


class MnhHashLimitTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1

    def coinbase_utxo(self, node, height):
        """Output 0 of the coinbase at height, as a prevtxs entry."""
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        out = cb["vout"][0]
        return {"txid": cb["txid"], "vout": 0, "scriptPubKey": out["scriptPubKey"]["hex"], "amount": float(out["value"])}

    def fund(self, node, key, leaves):
        """Pays FUNDED to each P2MR leaf from the next mature coinbase, mines it. Returns the outputs as prevtxs entries."""
        prev = self.coinbase_utxo(node, self.next_height)
        self.next_height += 1
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(prev["txid"], 16), 0))]
        tx.vout = [CTxOut(FUNDED, p2mr_script(leaf_hash(leaf))) for leaf in leaves]
        signed = node.signrawtransactionwithkey(to_hex(tx), [f"slh:{key['seckey']}"], [prev])
        assert signed["complete"], signed
        txid = node.sendrawtransaction(signed["hex"], 0)
        self.generatetoaddress(node, 1, key["address"])
        return [
            {"txid": txid, "vout": i, "scriptPubKey": p2mr_script(leaf_hash(leaf)).hex(), "amount": FUNDED / 1e8}
            for i, leaf in enumerate(leaves)
        ]

    def spend(self, key, prev, stack=None):
        """Spends prev to the key's P2MR output, paying FUNDED - FEE. Without stack: the unsigned transaction."""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(prev["txid"], 16), prev["vout"]))]
        tx.vout = [CTxOut(FUNDED - FEE, bytes.fromhex(key["scriptPubKey"]))]
        return tx if stack is None else set_witness(tx, stack)

    def block_with(self, node, key, tx):
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["time"] + 1
        coinbase = create_coinbase(height, script_pubkey=CScript(bytes.fromhex(key["scriptPubKey"])), fees=FEE)
        block = create_block(hashprev=int(tip, 16), coinbase=coinbase, ntime=ntime, txlist=[tx])
        add_witness_commitment(block)
        wrap_with_filler_parent(block)
        return block

    def assert_mempool_accepts(self, node, tx):
        result = node.testmempoolaccept([to_hex(tx)])[0]
        assert result["allowed"], result

    def assert_mempool_rejects(self, node, tx, reason):
        result = node.testmempoolaccept([to_hex(tx)])[0]
        assert not result["allowed"], result
        assert reason in result["reject-reason"], result["reject-reason"]

    def assert_block_accepts(self, node, key, tx):
        block = self.block_with(node, key, tx)
        assert_equal(node.submitblock(to_hex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)

    def assert_block_rejects(self, node, key, tx, reason):
        tip = node.getbestblockhash()
        result = node.submitblock(to_hex(self.block_with(node, key, tx)))
        assert reason in result, result
        assert_equal(node.getbestblockhash(), tip)

    def run_test(self):
        node = self.nodes[0]
        key = node.createslhdsakey(SEED_A.hex())
        pub_a = bytes.fromhex(key["pubkey"])
        other = node.createslhdsakey(SEED_B.hex())
        pub_b = bytes.fromhex(other["pubkey"])
        seckey_a = f"slh:{key['seckey']}"
        # Coinbases at heights 1 and up mature once the tip reaches 101: one per funding below.
        self.generatetoaddress(node, 101, key["address"])
        self.next_height = 1

        self.log.info("(a) audit probe: OP_DUP OP_RIPEMD160 OP_DROP x 126,000 over one 16,384-byte element")
        probe_leaf = bytes([OP_DUP, OP_RIPEMD160, OP_DROP]) * 126_000
        (out,) = self.fund(node, key, [probe_leaf])
        self.assert_mempool_rejects(node, self.spend(key, out, [b"\x01" * 16384, probe_leaf, CONTROL]), OPERAND_LIMIT)
        self.assert_block_rejects(node, key, self.spend(key, out, [b"\x01" * 16384, probe_leaf, CONTROL]), OPERAND_LIMIT)
        probe_520 = self.spend(key, out, [b"\x01" * 520, probe_leaf, CONTROL])
        self.assert_mempool_accepts(node, probe_520)
        self.assert_block_accepts(node, key, probe_520)

        self.log.info("(b) each hash opcode: 520-byte input accepted, 521 and 16,384 refused")
        ops = [OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_HASH160, OP_HASH256]
        leaves = [bytes([op, OP_DROP, OP_TRUE]) for op in ops]
        outs = self.fund(node, key, leaves)
        for leaf, prev in zip(leaves, outs):
            self.assert_mempool_accepts(node, self.spend(key, prev, [b"\x01" * 520, leaf, CONTROL]))
            for size in (521, 16384):
                self.assert_mempool_rejects(node, self.spend(key, prev, [b"\x01" * size, leaf, CONTROL]), OPERAND_LIMIT)

        self.log.info("(c) HTLC claim: 32-byte preimage, OP_SHA256, signed with signp2mrleaf: accepted")
        preimage = hashlib.sha256(b"MNH-45 functional preimage").digest()
        htlc = hashlock_leaf(32, hashlib.sha256(preimage).digest(), pub_a)
        (out,) = self.fund(node, key, [htlc])
        unsigned = self.spend(key, out)
        sig = bytes.fromhex(node.signp2mrleaf(to_hex(unsigned), 0, seckey_a, [out], htlc.hex(), "DEFAULT")["signature"])
        self.assert_mempool_accepts(node, self.spend(key, out, [sig, preimage, htlc, CONTROL]))

        self.log.info("(d) ownership: owner spends a 520-byte preimage (accepted); another key's output refused for the signature")
        preimage_520 = hashlib.shake_256(b"MNH-45 520-byte preimage").digest(520)
        hashlock_520 = hashlib.sha256(preimage_520).digest()
        owned = hashlock_leaf(520, hashlock_520, pub_a)
        not_owned = hashlock_leaf(520, hashlock_520, pub_b)
        out_owned, out_other = self.fund(node, key, [owned, not_owned])
        unsigned_owned = self.spend(key, out_owned)
        sig_owned = bytes.fromhex(
            node.signp2mrleaf(to_hex(unsigned_owned), 0, seckey_a, [out_owned], owned.hex(), "DEFAULT")["signature"]
        )
        self.assert_mempool_accepts(node, self.spend(key, out_owned, [sig_owned, preimage_520, owned, CONTROL]))
        # The signature is made for the leaf of the owner's output, so it does not verify under the other leaf.
        unsigned_other = self.spend(key, out_other)
        sig_wrong = bytes.fromhex(
            node.signp2mrleaf(to_hex(unsigned_other), 0, seckey_a, [out_other], owned.hex(), "DEFAULT")["signature"]
        )
        self.assert_mempool_rejects(node, self.spend(key, out_other, [sig_wrong, preimage_520, not_owned, CONTROL]), SLHDSA_SIG)


if __name__ == "__main__":
    MnhHashLimitTest(__file__).main()

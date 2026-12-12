#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Validation-weight charge of an SLH-DSA check on mnhregtest (DESIGN item 6).

A check with the SLH-DSA-SHA2-192s key costs one signature (16,224) of the input's budget whatever the signature size
(16,224 or 16,225 bytes); a check with an unknown key costs 50. The budget of an input is 50 plus its serialized witness
size (BIP 342). Each spend is sent to the mempool and to a block. The padding of a witness is computed here from the
serialized size, so each boundary is exact: one byte short is refused, the exact padding is accepted.
"""

import hashlib

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
    wrap_with_filler_parent,
)
from test_framework.messages import CTxInWitness, tx_from_hex
from test_framework.script import (
    CScript,
    OP_2,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_DUP,
    OP_EQUALVERIFY,
    OP_SHA256,
    OP_SIZE,
)
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

WEIGHT = "Too much signature validation relative to witness weight"
# MNH-91 (#5918): on mnhregtest the operand limit refuses an element over 520 bytes at the copy, before any budget is charged.
OPERAND_LIMIT = "P2MR opcode operand exceeds 520 bytes"
UNKNOWN_PUBKEY = "Public key version reserved for soft-fork upgrades"
LEAF_VER = 0xC0
CONTROL = bytes(
    [LEAF_VER | 1]
)  # leaf version | 1: a tree of one leaf, or the path below is empty
SIG = 16224  # one SLH-DSA-SHA2-192s signature: the charge of one check with the id 0x01 key
FEE = 100000  # satoshis: every spend below pays 0.001 MNH
SEED_A = hashlib.shake_256(b"MNH-9.1 functional key A").digest(72)
SEED_B = hashlib.shake_256(b"MNH-9.1 functional key B").digest(72)


def tagged_hash(tag, data):
    h = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(h + h + data).digest()


def leaf_hash(leaf):
    """BIP 341 TapLeaf hash with the P2MR leaf version."""
    assert len(leaf) < 253
    return tagged_hash("TapLeaf", bytes([LEAF_VER, len(leaf)]) + leaf)


def branch_hash(a, b):
    return tagged_hash("TapBranch", min(a, b) + max(a, b))


def p2mr_script(root):
    return bytes([0x52, 0x20]) + root


def slh_push(pubkey):
    """Push of 0x01 || pubkey (49 bytes): the P2MR key of the SLH-DSA-SHA2-192s key."""
    data = bytes([0x01]) + pubkey
    return bytes([len(data)]) + data


def single_key_leaf(pubkey):
    return slh_push(pubkey) + bytes([OP_CHECKSIG])


def double_check_leaf(pubkey):
    """One signature checked twice: the signature is copied, then checked with the same key."""
    return (
        bytes([OP_DROP, OP_DUP])
        + slh_push(pubkey)
        + bytes([OP_CHECKSIGVERIFY])
        + slh_push(pubkey)
        + bytes([OP_CHECKSIG])
    )


def unknown_key_leaf():
    """Three checks with an unknown key (the one-byte key OP_2) on one signature: 3 * 50."""
    return (
        bytes([OP_DROP])
        + bytes([OP_DUP, OP_2, OP_CHECKSIGVERIFY]) * 2
        + bytes([OP_2, OP_CHECKSIG])
    )


def htlc_claim_leaf(hashlock, pubkey):
    return (
        bytes(
            CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, hashlock, OP_EQUALVERIFY])
        )
        + slh_push(pubkey)
        + bytes([OP_CHECKSIG])
    )


def htlc_refund_leaf(timeout, pubkey):
    return (
        bytes(CScript([timeout, OP_CHECKLOCKTIMEVERIFY, OP_DROP]))
        + slh_push(pubkey)
        + bytes([OP_CHECKSIG])
    )


def vault_everyday_leaf(delay, pubkey):
    return (
        bytes(CScript([delay, OP_CHECKSEQUENCEVERIFY, OP_DROP]))
        + slh_push(pubkey)
        + bytes([OP_CHECKSIG])
    )


def compact_size(n):
    return 1 if n < 253 else 3 if n <= 0xFFFF else 5


def witness_size(stack):
    """Serialized size of a witness stack, as BIP 342 counts it."""
    return compact_size(len(stack)) + sum(compact_size(len(e)) + len(e) for e in stack)


def pad_to_budget(stack, budget):
    """stack with one padding element before the leaf and the control block (its last two elements), sized so that
    50 + witness size == budget exactly. The padding element is the one the leaf drops first."""
    pos = len(stack) - 2
    padded = list(stack[:pos]) + [b""] + list(stack[pos:])
    for _ in range(8):
        diff = budget - (50 + witness_size(padded))
        if diff == 0:
            assert len(padded[pos]) <= 16384
            return padded
        padded[pos] = padded[pos] + b"\x00" * diff if diff > 0 else padded[pos][:diff]
    raise AssertionError("padding does not converge")


def with_stacks(tx_hex, stacks):
    """The transaction of tx_hex with one witness stack per input."""
    tx = tx_from_hex(tx_hex)
    witnesses = []
    for stack in stacks:
        witness = CTxInWitness()
        witness.scriptWitness.stack = list(stack)
        witnesses.append(witness)
    tx.wit.vtxinwit = witnesses
    return tx


class MnhP2mrWeightTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1

    def block_at_tip(self, node, coinbase_script, *, fees=0, txs=()):
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["time"] + 1
        coinbase = create_coinbase(
            height, script_pubkey=CScript(coinbase_script), fees=fees
        )
        block = create_block(
            hashprev=int(tip, 16), coinbase=coinbase, ntime=ntime, txlist=list(txs)
        )
        add_witness_commitment(block)
        wrap_with_filler_parent(block)
        return block

    def coinbase_utxo(self, node, height):
        block = node.getblock(node.getblockhash(height), 2)
        cb = block["tx"][0]
        out = cb["vout"][0]
        return {
            "txid": cb["txid"],
            "vout": 0,
            "scriptPubKey": out["scriptPubKey"]["hex"],
            "amount": float(out["value"]),
        }

    def fund(self, node, key, prev, address):
        """Pays 49.999 from prev (a single-key output of key) to address. Returns the prevout of the new output."""
        raw = node.createrawtransaction(
            [{"txid": prev["txid"], "vout": prev["vout"]}], [{address: 49.999}]
        )
        signed = node.signrawtransactionwithkey(raw, [f"slh:{key['seckey']}"], [prev])
        assert signed["complete"], signed
        txid = node.sendrawtransaction(signed["hex"])
        return {"txid": txid, "vout": 0, "scriptPubKey": "", "amount": 49.999}

    def leaf_sig(self, node, raw, index, key, prevs, leaf, sighash="DEFAULT"):
        result = node.signp2mrleaf(
            raw, index, f"slh:{key['seckey']}", prevs, leaf.hex(), sighash
        )
        return bytes.fromhex(result["signature"])

    def reject_both(self, node, tx, reason, coinbase_script, mempool_reason=None):
        """Refused by the mempool with mempool_reason (default: reason), and in a block with reason."""
        mempool_reason = mempool_reason or reason
        hexstr = tx.serialize().hex()
        result = node.testmempoolaccept([hexstr])[0]
        assert not result["allowed"], result
        assert mempool_reason in result["reject-reason"], result["reject-reason"]
        assert_raises_rpc_error(-26, mempool_reason, node.sendrawtransaction, hexstr)
        tip = node.getbestblockhash()
        block = self.block_at_tip(node, coinbase_script, fees=FEE, txs=[tx])
        result = node.submitblock(block.serialize().hex())
        assert reason in result, result
        assert_equal(node.getbestblockhash(), tip)

    def accept_in_block(self, node, tx, coinbase_script, fees=FEE):
        block = self.block_at_tip(node, coinbase_script, fees=fees, txs=[tx])
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)

    def accept_both(self, node, tx, coinbase_script, fees=FEE):
        hexstr = tx.serialize().hex()
        assert node.testmempoolaccept([hexstr])[0]["allowed"], node.testmempoolaccept(
            [hexstr]
        )
        block = self.block_at_tip(node, coinbase_script, fees=fees, txs=[tx])
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)

    def run_test(self):
        node = self.nodes[0]
        key_a = node.createslhdsakey(SEED_A.hex())
        key_b = node.createslhdsakey(SEED_B.hex())
        pk_a = bytes.fromhex(key_a["pubkey"])
        pk_b = bytes.fromhex(key_b["pubkey"])
        leaf_a = single_key_leaf(pk_a)
        a_addr = key_a["address"]
        a_spk = p2mr_script(leaf_hash(leaf_a))
        a_coinbase = a_spk
        assert_equal(key_a["leaf_script"], leaf_a.hex())

        self.log.info("Mine 121 blocks to A: coinbases of heights 1 to 21 are mature")
        self.generatetoaddress(node, 121, a_addr)

        self.log.info(
            "(a) honest single-key spends: 16,224-byte signature (DEFAULT) and 16,225 (ALL)"
        )
        for height, sighash, size in ((1, "DEFAULT", SIG), (2, "ALL", SIG + 1)):
            cb = self.coinbase_utxo(node, height)
            raw = node.createrawtransaction(
                [{"txid": cb["txid"], "vout": 0}], [{a_addr: 49.998}]
            )
            sig = self.leaf_sig(node, raw, 0, key_a, [cb], leaf_a, sighash)
            assert_equal(len(sig), size)
            self.accept_both(
                node, with_stacks(raw, [[sig, leaf_a, CONTROL]]), a_coinbase
            )

        self.log.info(
            "(b) two inputs, one check each: 2 * 16,224 in two budgets, both accepted"
        )
        cb3, cb4 = self.coinbase_utxo(node, 3), self.coinbase_utxo(node, 4)
        raw = node.createrawtransaction(
            [{"txid": cb3["txid"], "vout": 0}, {"txid": cb4["txid"], "vout": 0}],
            [{a_addr: 99.997}],
        )
        sigs = [
            self.leaf_sig(node, raw, i, key_a, [cb3, cb4], leaf_a) for i in range(2)
        ]
        self.accept_both(
            node,
            with_stacks(raw, [[sig, leaf_a, CONTROL] for sig in sigs]),
            a_coinbase,
            fees=2 * FEE,
        )

        self.log.info(
            "Fund the outputs of the special leaves from A's coinbases at heights 5 to 11, mine them"
        )
        leaf_dc = double_check_leaf(pk_a)
        dc_default = self.fund(
            node,
            key_a,
            self.coinbase_utxo(node, 5),
            encode_segwit_address("mnhrt", 2, leaf_hash(leaf_dc)),
        )
        dc_all = self.fund(
            node,
            key_a,
            self.coinbase_utxo(node, 6),
            encode_segwit_address("mnhrt", 2, leaf_hash(leaf_dc)),
        )
        leaf_u = unknown_key_leaf()
        unknown = self.fund(
            node,
            key_a,
            self.coinbase_utxo(node, 7),
            encode_segwit_address("mnhrt", 2, leaf_hash(leaf_u)),
        )
        preimage = hashlib.sha256(b"MNH-9.1 functional preimage").digest()
        hashlock = hashlib.sha256(preimage).digest()
        leaf_claim = htlc_claim_leaf(hashlock, pk_a)
        leaf_refund = htlc_refund_leaf(100, pk_b)
        root_htlc = branch_hash(leaf_hash(leaf_claim), leaf_hash(leaf_refund))
        htlc_claim = self.fund(
            node,
            key_a,
            self.coinbase_utxo(node, 8),
            encode_segwit_address("mnhrt", 2, root_htlc),
        )
        htlc_refund = self.fund(
            node,
            key_a,
            self.coinbase_utxo(node, 9),
            encode_segwit_address("mnhrt", 2, root_htlc),
        )
        leaf_everyday = vault_everyday_leaf(10, pk_a)
        leaf_recovery = slh_push(pk_b) + bytes([OP_CHECKSIG])
        root_vault = branch_hash(leaf_hash(leaf_everyday), leaf_hash(leaf_recovery))
        vault_everyday = self.fund(
            node,
            key_a,
            self.coinbase_utxo(node, 10),
            encode_segwit_address("mnhrt", 2, root_vault),
        )
        vault_recovery = self.fund(
            node,
            key_a,
            self.coinbase_utxo(node, 11),
            encode_segwit_address("mnhrt", 2, root_vault),
        )
        self.generatetoaddress(node, 1, a_addr)
        self.generatetoaddress(
            node, 10, a_addr
        )  # the everyday leaf's OP_CHECKSEQUENCEVERIFY needs 10 blocks of age

        self.log.info(
            "(c) one signature checked twice: OP_DUP copies the 16,224-byte signature, refused by the operand limit at every padding"
        )

        def dc_spk_prev(prev):
            return {**prev, "scriptPubKey": p2mr_script(leaf_hash(leaf_dc)).hex()}

        for prev, sighash, size in (
            (dc_default, "DEFAULT", SIG),
            (dc_all, "ALL", SIG + 1),
        ):
            prevout = dc_spk_prev(prev)
            raw = node.createrawtransaction(
                [{"txid": prevout["txid"], "vout": 0}], [{a_addr: 49.998}]
            )
            sig = self.leaf_sig(node, raw, 0, key_a, [prevout], leaf_dc, sighash)
            assert_equal(len(sig), size)
            base = [sig, leaf_dc, CONTROL]
            # MNH-91 (#5918): on mnhregtest the copy is refused before any budget is charged, for every padding. The
            # budget of a signature checked twice is pinned without the operand limit by script_p2mr_tests.
            self.reject_both(
                node,
                with_stacks(raw, [[sig, b"", leaf_dc, CONTROL]]),
                OPERAND_LIMIT,
                a_coinbase,
            )
            short = pad_to_budget(base, 2 * SIG - 1)
            self.reject_both(node, with_stacks(raw, [short]), OPERAND_LIMIT, a_coinbase)
            self.reject_both(
                node,
                with_stacks(raw, [pad_to_budget(base, 2 * SIG)]),
                OPERAND_LIMIT,
                a_coinbase,
            )

        self.log.info(
            "(d) unknown key (one-byte key): three checks cost 150; 149 refused, 150 accepted"
        )
        prevout = {**unknown, "scriptPubKey": p2mr_script(leaf_hash(leaf_u)).hex()}
        raw = node.createrawtransaction(
            [{"txid": prevout["txid"], "vout": 0}], [{a_addr: 49.998}]
        )
        # The mempool refuses an unknown key by policy (DISCOURAGE_UPGRADABLE_PUBKEYTYPE) at its first check; the block
        # rule is the budget alone, so the block refuses 149 and accepts 150.
        self.reject_both(
            node,
            with_stacks(raw, [pad_to_budget([b"\x01", leaf_u, CONTROL], 149)]),
            WEIGHT,
            a_coinbase,
            mempool_reason=UNKNOWN_PUBKEY,
        )
        exact = with_stacks(raw, [pad_to_budget([b"\x01", leaf_u, CONTROL], 150)])
        policy = node.testmempoolaccept([exact.serialize().hex()])[0]
        assert not policy["allowed"] and UNKNOWN_PUBKEY in policy["reject-reason"], (
            policy
        )
        self.accept_in_block(node, exact, a_coinbase)

        self.log.info(
            "(e) HTLC: claim with the 32-byte preimage (accepted); refund after locktime 100 (accepted)"
        )
        prevout = {**htlc_claim, "scriptPubKey": p2mr_script(root_htlc).hex()}
        raw = node.createrawtransaction(
            [{"txid": prevout["txid"], "vout": 0}], [{a_addr: 49.998}]
        )
        sig = self.leaf_sig(node, raw, 0, key_a, [prevout], leaf_claim)
        control_claim = CONTROL + leaf_hash(leaf_refund)
        self.accept_both(
            node,
            with_stacks(raw, [[sig, preimage, leaf_claim, control_claim]]),
            a_coinbase,
        )
        prevout = {**htlc_refund, "scriptPubKey": p2mr_script(root_htlc).hex()}
        raw = node.createrawtransaction(
            [{"txid": prevout["txid"], "vout": 0, "sequence": 0}],
            [{a_addr: 49.998}],
            100,
        )
        sig = self.leaf_sig(node, raw, 0, key_b, [prevout], leaf_refund)
        control_refund = CONTROL + leaf_hash(leaf_claim)
        self.accept_both(
            node, with_stacks(raw, [[sig, leaf_refund, control_refund]]), a_coinbase
        )

        self.log.info(
            "(f) vault: everyday key after 10 blocks (accepted, the delay is met); recovery key with no delay"
        )
        prevout = {**vault_everyday, "scriptPubKey": p2mr_script(root_vault).hex()}
        raw = node.createrawtransaction(
            [{"txid": prevout["txid"], "vout": 0, "sequence": 10}], [{a_addr: 49.998}]
        )
        sig = self.leaf_sig(node, raw, 0, key_a, [prevout], leaf_everyday)
        self.accept_both(
            node,
            with_stacks(
                raw, [[sig, leaf_everyday, CONTROL + leaf_hash(leaf_recovery)]]
            ),
            a_coinbase,
        )
        prevout = {**vault_recovery, "scriptPubKey": p2mr_script(root_vault).hex()}
        raw = node.createrawtransaction(
            [{"txid": prevout["txid"], "vout": 0}], [{a_addr: 49.998}]
        )
        sig = self.leaf_sig(node, raw, 0, key_b, [prevout], leaf_recovery)
        self.accept_both(
            node,
            with_stacks(
                raw, [[sig, leaf_recovery, CONTROL + leaf_hash(leaf_everyday)]]
            ),
            a_coinbase,
        )


if __name__ == "__main__":
    MnhP2mrWeightTest(__file__).main()

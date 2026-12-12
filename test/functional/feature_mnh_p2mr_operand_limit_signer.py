#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
""", contract item 2: the signer plumbing of the P2MR operand limit, through the production callers.

On mnhregtest (the chain with the operand limit) a spend whose witness copies a 16,224-byte signature with OP_DUP is
reported incomplete with the operand reason by signrawtransactionwithkey and by signrawtransactionwithwallet: both sign
through SignTransaction with the chain's parameter (rawtransaction_util.cpp, scriptpubkeyman.cpp). The same witness shape with
the exempt move OP_SWAP is complete with both. A mutant that forces the parameter off in either caller turns the copy into a
complete witness, and this test fails.
"""

import hashlib

from test_framework.messages import COIN, SEQUENCE_FINAL, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, tx_from_hex
from test_framework.script import CScript, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_DROP, OP_DUP, OP_SWAP
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

SEED = hashlib.shake_256(b"MNH-91 round 2 signer key").digest(72)
FEE = 100000  # satoshis paid on top of each input
OPERAND_REASON = "P2MR opcode operand exceeds 520 bytes"
CONTROL_NO_PATH = bytes([0xC1])  # leaf version 0xc0 | 1; a single leaf has no branch node
SIG = object()  # a witness item: the 16,224-byte signature of this spend and leaf, by the test key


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


class MnhP2mrOperandLimitSignerTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.uses_wallet = True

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

    @staticmethod
    def prevs_of(prev):
        return [{"txid": prev["txid"], "vout": prev["vout"], "scriptPubKey": prev["scriptPubKey"], "amount": prev["amount"]}]

    def fund(self, node, root):
        """Mine an output of the given P2MR root from a mature coinbase of this node's key. Returns its prevtxs entry."""
        prev = self.take_coinbase(node)
        spk = p2mr_script(root)
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(prev["txid"], 16), prev["vout"]), b"", SEQUENCE_FINAL)]
        tx.vout = [CTxOut(self.value_of(prev) - FEE, spk)]
        signed = node.signrawtransactionwithkey(to_hex(tx), [f"slh:{self.seckey}"], [prev])
        assert signed["complete"], signed
        fund_tx = tx_from_hex(signed["hex"])
        block = node.generateblock(self.output, [to_hex(fund_tx)], True, called_by_framework=True)
        assert_equal(node.getbestblockhash(), block["hash"])
        return {"txid": fund_tx.txid_hex, "vout": 0, "scriptPubKey": spk.hex(), "amount": (self.value_of(prev) - FEE) / COIN}

    def unsigned(self, prev):
        """The spend of prev without a witness, paying to this node's P2MR key."""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(prev["txid"], 16), prev["vout"]), b"", SEQUENCE_FINAL)]
        tx.vout = [CTxOut(self.value_of(prev) - FEE, self.spk)]
        return tx

    def signed_spend(self, node, prev, leaf, items):
        """The spend of prev through leaf, witness items bottom to top; SIG is the signature of this spend (signp2mrleaf)."""
        raw = to_hex(self.unsigned(prev))
        stack = []
        for item in items:
            if item is SIG:
                result = node.signp2mrleaf(raw, 0, f"slh:{self.seckey}", self.prevs_of(prev), leaf.hex(), "DEFAULT")
                stack.append(bytes.fromhex(result["signature"]))
            else:
                stack.append(item)
        tx = self.unsigned(prev)
        witness = CTxInWitness()
        witness.scriptWitness.stack = stack + [bytes(leaf), CONTROL_NO_PATH]
        tx.wit.vtxinwit = [witness]
        return tx

    def check_refused(self, result, note):
        assert_equal(result["complete"], False)
        errors = result.get("errors", [])
        assert_equal(len(errors), 1)
        assert_equal(errors[0]["error"], OPERAND_REASON)
        self.log.info("%s: incomplete, the input error is the operand reason" % note)

    def check_complete(self, result, note):
        assert_equal(result["complete"], True)
        assert "errors" not in result, result
        self.log.info("%s: complete" % note)

    def run_test(self):
        node = self.nodes[0]
        key = node.createslhdsakey(SEED.hex())
        self.seckey = key["seckey"]
        self.pk = bytes([0x01]) + bytes.fromhex(key["pubkey"])  # the 49-byte key: algorithm id 0x01 and the 48-byte public key
        self.spk = bytes.fromhex(key["scriptPubKey"])
        self.output = "raw(%s)" % self.spk.hex()
        self.generatetoaddress(node, 110, key["address"])
        self.cb_cursor = 1
        node.createwallet(wallet_name="signer")
        self.wallet = node.get_wallet_rpc("signer")

        # The copy leaf: OP_DUP copies the signature (position 0), then the key is checked. The move leaf: OP_SWAP moves the
        # signature (exempt, #5918), then the key is checked; the witness item under it is the value left on the stack.
        copy_leaf = CScript([OP_DUP, OP_DROP, self.pk, OP_CHECKSIG])
        move_leaf = CScript([OP_SWAP, self.pk, OP_CHECKSIGVERIFY])
        copy_prev = self.fund(node, leaf_hash(copy_leaf))
        move_prev = self.fund(node, leaf_hash(move_leaf))

        copy_tx = self.signed_spend(node, copy_prev, copy_leaf, [SIG])
        move_tx = self.signed_spend(node, move_prev, move_leaf, [SIG, bytes([0x01])])

        self.log.info("The copy: the signers of the chain refuse the witness with the operand reason")
        by_key = node.signrawtransactionwithkey(to_hex(copy_tx), [f"slh:{self.seckey}"], self.prevs_of(copy_prev))
        self.check_refused(by_key, "signrawtransactionwithkey (copy)")
        by_wallet = self.wallet.signrawtransactionwithwallet(to_hex(copy_tx), self.prevs_of(copy_prev))
        self.check_refused(by_wallet, "signrawtransactionwithwallet (copy)")

        self.log.info("The exempt move with the same signature: the signers complete it")
        self.check_complete(node.signrawtransactionwithkey(to_hex(move_tx), [f"slh:{self.seckey}"], self.prevs_of(move_prev)), "signrawtransactionwithkey (move)")
        self.check_complete(self.wallet.signrawtransactionwithwallet(to_hex(move_tx), self.prevs_of(move_prev)), "signrawtransactionwithwallet (move)")


if __name__ == "__main__":
    MnhP2mrOperandLimitSignerTest(__file__).main()

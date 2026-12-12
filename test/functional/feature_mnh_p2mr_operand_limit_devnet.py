#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
""", contract item 1: the mempool gate of the P2MR operand limit on mnhdevnet.

mnhdevnet has P2MR active and no operand limit. The spend that mnhregtest refuses with the operand reason
(feature_mnh_p2mr_operand_limit.py: a 521-byte element copied by OP_DUP) must not get that reason here: the mempool
accepts it (the named answer: allowed, with no reject reason), and block validation accepts it. Its signature control:
the signers of this chain complete the copy of a real 16,224-byte signature, and the mempool accepts it. A mempool that
applied the operand limit here would refuse with the operand reason, and this test would fail.
"""

import hashlib
import time

from test_framework.messages import COIN, SEQUENCE_FINAL, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, tx_from_hex
from test_framework.script import CScript, OP_CHECKSIG, OP_DROP, OP_DUP
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

SEED = hashlib.shake_256(b"MNH-91 round 2 devnet key").digest(72)
FEE = 100000  # satoshis paid on top of each input
OPERAND_REASON = "P2MR opcode operand exceeds 520 bytes"
# The easiest powLimit, 64 hex digits (-mnhdevnetpowlimit, test only). The default is testnet's, too hard to mine 110 blocks.
POW_LIMIT = "7f" + "ff" * 31
LEAF_COPY = bytes([0x76, 0x75, 0x75, 0x51])  # OP_DUP OP_DROP OP_DROP OP_1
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


def ones(size):
    return bytes([0x01]) * size


class MnhP2mrOperandLimitDevnetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhdevnet"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.genesis_time = int(time.time())
        self.extra_args = [["-mnhdevnetgenesistime=%d" % self.genesis_time, "-mnhdevnetpowlimit=" + POW_LIMIT]]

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

    def unsigned(self, prev):
        """The spend of prev without a witness, paying to this node's P2MR key."""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(prev["txid"], 16), prev["vout"]), b"", SEQUENCE_FINAL)]
        tx.vout = [CTxOut(self.value_of(prev) - FEE, self.spk)]
        return tx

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
        self.mine(node, [fund_tx])
        return {"txid": fund_tx.txid_hex, "vout": 0, "scriptPubKey": spk.hex(), "amount": (self.value_of(prev) - FEE) / COIN}

    def mine(self, node, txs):
        """A block of the node's own template with txs (generateblock solves it and submits it): block validation decides."""
        result = node.generateblock(self.output, [to_hex(tx) for tx in txs], True, called_by_framework=True)
        assert_equal(node.getbestblockhash(), result["hash"])
        return result["hash"]

    def spend(self, prev, stack):
        tx = self.unsigned(prev)
        witness = CTxInWitness()
        witness.scriptWitness.stack = list(stack)
        tx.wit.vtxinwit = [witness]
        return tx

    def signed_spend(self, node, prev, leaf, items):
        """Spend of prev through leaf, witness items bottom to top; SIG is the signature of this spend and leaf (signp2mrleaf)."""
        raw = to_hex(self.unsigned(prev))
        stack = []
        for item in items:
            if item is SIG:
                result = node.signp2mrleaf(raw, 0, f"slh:{self.seckey}", self.prevs_of(prev), leaf.hex(), "DEFAULT")
                stack.append(bytes.fromhex(result["signature"]))
            else:
                stack.append(item)
        return self.spend(prev, stack + [bytes(leaf), CONTROL_NO_PATH])

    def run_test(self):
        node = self.nodes[0]
        key = node.createslhdsakey(SEED.hex())
        self.seckey = key["seckey"]
        self.pk = bytes([0x01]) + bytes.fromhex(key["pubkey"])  # the 49-byte key: algorithm id 0x01 and the 48-byte public key
        self.spk = bytes.fromhex(key["scriptPubKey"])
        self.output = "raw(%s)" % self.spk.hex()
        self.generatetoaddress(node, 110, key["address"])
        self.cb_cursor = 1

        self.log.info("The copy that mnhregtest refuses with the operand reason: no operand limit here")
        copy_prev = self.fund(node, leaf_hash(LEAF_COPY))
        tx_521 = self.spend(copy_prev, [ones(521), LEAF_COPY, CONTROL_NO_PATH])
        result = node.testmempoolaccept([to_hex(tx_521)])[0]
        # The named answer on this chain: accepted, with no reject reason (testmempoolaccept omits it when it allows).
        assert result["allowed"] is True and "reject-reason" not in result, "the mempool answer is not accepted: %s" % result
        self.log.info("the mempool accepts it: allowed, with no reject reason")
        self.mine(node, [tx_521])

        self.log.info("The copy of a real signature: the signers of this chain complete it, the mempool accepts it")
        leaf_sig = CScript([OP_DUP, OP_DROP, self.pk, OP_CHECKSIG])
        sig_prev = self.fund(node, leaf_hash(leaf_sig))
        tx_sig = self.signed_spend(node, sig_prev, leaf_sig, [SIG])
        by_key = node.signrawtransactionwithkey(to_hex(tx_sig), [f"slh:{self.seckey}"], self.prevs_of(sig_prev))
        assert by_key["complete"] and "errors" not in by_key, by_key
        assert node.testmempoolaccept([to_hex(tx_sig)])[0]["allowed"]
        self.mine(node, [tx_sig])

        self.log.info("A control block of the wrong size: refused by the script check, with the reason this chain gives")
        wrong_prev = self.fund(node, leaf_hash(LEAF_COPY))
        tx_wrong = self.spend(wrong_prev, [ones(1), LEAF_COPY, bytes([0xC1, 0x00])])
        result = node.testmempoolaccept([to_hex(tx_wrong)])[0]
        assert result["allowed"] is False
        assert result["reject-reason"] == "mempool-script-verify-flag-failed (Invalid Taproot control block size)", result
        # #6057: this chain punishes consensus-invalid transactions, so its P2MR preflight answers before the script check, and
        # the reason names the input instead of the script check's "spending" wording.
        assert result["reject-details"] == "mempool-script-verify-flag-failed (Invalid Taproot control block size), input 0", result


if __name__ == "__main__":
    MnhP2mrOperandLimitDevnetTest(__file__).main()

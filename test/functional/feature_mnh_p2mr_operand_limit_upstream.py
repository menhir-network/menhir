#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The P2MR operand limit does not reach upstream regtest.

P2MR is not active on -regtest (consensus.p2mr is false there), so a witness version 2 output is an unknown witness program
and its witness is not executed. The spend that the rule refuses on mnhregtest (a 521-byte element copied by OP_DUP, in
feature_mnh_p2mr_operand_limit.py) is accepted here by block validation, and the mempool refuses it only with its upstream
standardness reason, never with the operand reason. Upstream behaviour is unchanged.
"""

import hashlib

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.messages import COIN, SEQUENCE_FINAL, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

OPERAND_REASON = "P2MR opcode operand exceeds 520 bytes"
UPSTREAM_REASON = "input 0 witness program is undefined"  # the standard policy of this tree (bad-txns-nonstandard-inputs), as before the rule
FEE = 100000
CONTROL_NO_PATH = bytes([0xC1])
LEAF_COPY = bytes([0x76, 0x75, 0x75, 0x51])  # OP_DUP OP_DROP OP_DROP OP_1
PAYEE = bytes([0x00, 0x14]) + bytes([0x11]) * 20  # a standard output script for the spend


def to_hex(obj):
    return obj.serialize().hex()


def ones(size):
    return bytes([0x01]) * size


class MnhP2mrOperandLimitUpstreamTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "regtest"
        self.setup_clean_chain = True
        self.num_nodes = 1

    def block_at_tip(self, node, coinbase_script, *, fees=0, txs=()):
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["time"] + 1
        coinbase = create_coinbase(height, script_pubkey=CScript(coinbase_script), fees=fees)
        block = create_block(hashprev=int(tip, 16), coinbase=coinbase, ntime=ntime, txlist=list(txs))
        add_witness_commitment(block)
        block.solve()
        return block

    def run_test(self):
        node = self.nodes[0]
        # Coinbases pay OP_TRUE (raw(51)): no wallet or key is needed, and a coinbase matures after 100 blocks.
        address_spk = bytes([0x51])
        self.generatetodescriptor(node, 110, "raw(51)")

        self.log.info("A witness version 2 output is not P2MR on regtest: it is funded from a mature coinbase of the wallet")
        cb = node.getblock(node.getblockhash(1), 2)["tx"][0]
        cb_value = int(round(float(cb["vout"][0]["value"]) * COIN))
        program = hashlib.sha256(b"MNH-91 upstream regtest program").digest()
        funding = CTransaction()
        funding.vin = [CTxIn(COutPoint(int(cb["txid"], 16), 0), b"", SEQUENCE_FINAL)]
        funding.vout = [CTxOut(cb_value - FEE, bytes([0x52, 0x20]) + program)]
        block = self.block_at_tip(node, address_spk, fees=FEE, txs=[funding])
        assert_equal(node.submitblock(to_hex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)

        self.log.info("The copy with a 521-byte element: not an operand on regtest, accepted by block validation")
        spend = CTransaction()
        spend.vin = [CTxIn(COutPoint(int(funding.txid_hex, 16), 0), b"", SEQUENCE_FINAL)]
        spend.vout = [CTxOut(cb_value - 2 * FEE, PAYEE)]
        witness = CTxInWitness()
        witness.scriptWitness.stack = [ones(521), LEAF_COPY, CONTROL_NO_PATH]
        spend.wit.vtxinwit = [witness]
        result = node.testmempoolaccept([to_hex(spend)])[0]
        assert not result["allowed"], result
        assert OPERAND_REASON not in result["reject-reason"], result
        assert UPSTREAM_REASON in result["reject-details"], result
        tip = node.getbestblockhash()
        block = self.block_at_tip(node, address_spk, fees=FEE, txs=[spend])
        assert_equal(node.submitblock(to_hex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        assert tip != node.getbestblockhash()

        self.log.info("P2MR signing is refused on -regtest (DESIGN.md, P2MR key and signing RPCs): the signers have no control here")
        prevs = [{"txid": funding.txid_hex, "vout": 0, "scriptPubKey": funding.vout[0].scriptPubKey.hex(), "amount": (cb_value - FEE) / COIN}]
        assert_raises_rpc_error(-32600, "P2MR is not active on this chain", node.signrawtransactionwithkey, to_hex(spend), ["slh:" + "11" * 96], prevs)


if __name__ == "__main__":
    MnhP2mrOperandLimitUpstreamTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise the test-only P2MR algorithm: refusal on the other chains, policy before and after activation, and an old-node reorg."""

import hashlib

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, wrap_with_filler_parent
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import CScript, OP_0, OP_CHECKSIG, OP_ELSE, OP_ENDIF, OP_IF
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import TestNode
from test_framework.util import assert_equal, get_datadir_path, initialize_datadir

PREIMAGE = b"MNH-20 preimage"
KEY = bytes([0xfe]) + hashlib.sha256(PREIMAGE).digest()
# PreflightUpgradableKeys (src/script/interpreter.cpp) forgets every known value at an IF-family opcode. The key pushed
# before OP_ELSE is forgotten there, so the OP_CHECKSIG after OP_ENDIF finds its key unknown: the preflight passes the
# leaf and the script decides, under the standard flags of the mempool. A key pushed right before its OP_CHECKSIG is
# refused by the preflight, so the script never runs.
LEAF = CScript([OP_IF, KEY, OP_ELSE, OP_0, OP_ENDIF, OP_CHECKSIG])
CONDITION = b"\x01"
TAG = hashlib.sha256(b"TapLeaf").digest()
ROOT = hashlib.sha256(TAG + TAG + bytes([0xc0, len(LEAF)]) + LEAF).digest()
SPK = CScript(bytes([0x52, 0x20]) + ROOT)
ACTIVATION = 105
NON_STANDARD = "mempool-script-verify-flag-failed (Public key version reserved for soft-fork upgrades)"


class TestAlgorithmActivation(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [[f"-mnhtestalgo={ACTIVATION}"], []]

    def setup_network(self):
        self.setup_nodes()

    def block(self, node, txs=()):
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        coinbase = create_coinbase(height, script_pubkey=SPK)
        block = create_block(hashprev=int(tip, 16), coinbase=coinbase,
                             ntime=node.getblockheader(tip)["time"] + 1, txlist=list(txs))
        add_witness_commitment(block)
        wrap_with_filler_parent(block)
        return block

    def spend(self, node, height, sig):
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(cb["txid"], 16), 0))]
        tx.vout = [CTxOut(50 * COIN - 100_000, SPK)]
        witness = CTxInWitness()
        witness.scriptWitness.stack = [sig, CONDITION, LEAF, b"\xc1"]
        tx.wit.vtxinwit = [witness]
        return tx

    def submit(self, node, block, expected=None):
        assert_equal(node.submitblock(block.serialize().hex()), expected)

    def assert_policy(self, node, tx, reason):
        result = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(result["allowed"], False)
        assert_equal(result["reject-reason"], reason)

    def refuse_chain(self, index, chain, option="-mnhtestalgo=105",
                     expected="-mnhtestalgo is only allowed with -chain=mnhregtest", extra_args=()):
        initialize_datadir(self.options.tmpdir, index, chain, self.disable_autoconnect)
        node = TestNode(index, get_datadir_path(self.options.tmpdir, index), chain=chain,
                        rpchost=None, timewait=self.rpc_timeout, timeout_factor=self.options.timeout_factor,
                        binaries=self.get_binaries(), coverage_dir=self.options.coveragedir,
                        cwd=self.options.tmpdir, extra_args=[])
        try:
            node.assert_start_raises_init_error(extra_args=[option, *extra_args], expected_msg=f"Error: {expected}")
        finally:
            # A menhird that starts instead of refusing would outlive the test: stop it here.
            if node.process is not None and node.process.poll() is None:
                node.process.kill()
                node.process.wait()

    def run_test(self):
        new, old = self.nodes
        # The option is refused on every chain but mnhregtest, with the exact message.
        self.refuse_chain(2, "main")
        self.refuse_chain(3, "testnet3")
        self.refuse_chain(4, "testnet4")
        self.refuse_chain(5, "signet")
        self.refuse_chain(6, "regtest")
        # mnhdevnet builds its genesis at startup, which needs its time on an empty datadir before the option check.
        self.refuse_chain(7, "mnhdevnet", extra_args=["-mnhdevnetgenesistime=1700000000"])
        self.refuse_chain(8, "mnhregtest", "-mnhtestalgo=0",
                          "-mnhtestalgo must be a positive integer height")
        self.refuse_chain(9, "mnhregtest", "-mnhtestalgo=invalid",
                          "-mnhtestalgo must be a positive integer height")
        for _ in range(103):
            block = self.block(new)
            self.submit(new, block)
            self.submit(old, block)
        # Before activation the key is an unknown key type: any non-empty signature is consensus-valid, and the mempool
        # refuses both the wrong and the right preimage as non-standard.
        pre = self.spend(new, 1, b"invalid")
        self.assert_policy(new, pre, NON_STANDARD)
        valid = self.spend(new, 2, PREIMAGE)
        self.assert_policy(new, valid, NON_STANDARD)
        block = self.block(new, [pre])
        self.submit(new, block)
        self.submit(old, block)
        # AUD-20261204-9: ACTIVATION is the first enforced height, so the wrong preimage in the block at ACTIVATION is refused. The block
        # at ACTIVATION - 1 with the wrong preimage was accepted above. The other node has no flag: it would accept this block.
        wrong_at_activation = self.block(new, [self.spend(new, 4, b"invalid")])
        assert_equal(new.submitblock(wrong_at_activation.serialize().hex()),
                     "block-script-verify-flag-failed (Invalid Schnorr signature)")
        assert_equal(new.getblockcount(), ACTIVATION - 1)
        block = self.block(new, [valid])  # height ACTIVATION: the first block enforcing the test algorithm
        self.submit(new, block)
        self.submit(old, block)
        assert_equal(new.getbestblockhash(), old.getbestblockhash())
        # After activation the test flag is still not a standard flag: the mempool refuses the right and the wrong
        # preimage, so only a block carries them.
        after_valid = self.spend(new, 3, PREIMAGE)
        self.assert_policy(new, after_valid, NON_STANDARD)
        bad = self.spend(new, 3, b"invalid")
        self.assert_policy(new, bad, NON_STANDARD)
        bad_block = self.block(old, [bad])
        self.submit(old, bad_block)
        assert_equal(new.submitblock(bad_block.serialize().hex()),
                     "block-script-verify-flag-failed (Invalid Schnorr signature)")
        good_block = self.block(new, [after_valid])
        self.submit(new, good_block)
        self.submit(old, good_block, "inconclusive")
        extension = self.block(new)
        self.submit(new, extension)
        self.submit(old, extension)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(old.getbestblockhash(), new.getbestblockhash())
        assert_equal(old.getblockcount(), 107)


if __name__ == "__main__":
    TestAlgorithmActivation(__file__).main()

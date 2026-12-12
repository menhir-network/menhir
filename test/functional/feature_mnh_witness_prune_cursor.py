#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Witness pruning keeps the stripped stream and the full stream in their own block files across a restart on mnhregtest.

node0 mines 2,400 blocks. Block 111 holds a P2MR spend of the coinbase of block 5, and block 401 one of the coinbase of
block 200, so their stripped records differ from their full ones; the other blocks are coinbase-only, their stripped and
full records are identical, and they are not located. The first strip (heights up to 383) puts the stripped record of
block 111 in the stripped stream, file S. The node restarts: a block mined after the restart is full and must not land
in S. Mining to 2,601 strips heights up to 584: the stripped record of block 401 must land in S again, and the full
blocks 2,401 to 2,601 must not.
"""

import hashlib
from decimal import Decimal

from test_framework.block_files import files_holding, read_block_files
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

D = 2016
EARLY_SPEND = 111
LATE_SPEND = 401
SEED_A = hashlib.shake_256(b"MNH-19.2 cursor key A").digest(72)
SEED_B = hashlib.shake_256(b"MNH-19.2 cursor key B").digest(72)


class WitnessPruneCursorTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-witnessprune=2016"]]

    def p2mr_spend(self, node, height, key_a, key_b):
        """Spend the coinbase of block `height`, paid to key A, to key B. Returns the txid."""
        coinbase = node.getblock(node.getblockhash(height), 2)["tx"][0]
        amount = Decimal(str(coinbase["vout"][0]["value"]))
        prev = {
            "txid": coinbase["txid"],
            "vout": 0,
            "scriptPubKey": coinbase["vout"][0]["scriptPubKey"]["hex"],
            "amount": float(amount),
        }
        raw = node.createrawtransaction(
            [{"txid": prev["txid"], "vout": 0}],
            [{key_b["address"]: str(amount - Decimal("0.001"))}],
        )
        signed = node.signrawtransactionwithkey(raw, [f"slh:{key_a['seckey']}"], [prev])
        assert signed["complete"], signed
        return node.sendrawtransaction(signed["hex"])

    def is_stripped(self, node, height):
        return node.getblockheader(node.getblockhash(height)).get("stripped") is True

    def body(self, node, height):
        return bytes.fromhex(node.getblock(node.getblockhash(height), 0))

    def single_file(self, files, body):
        holding = files_holding(files, body)
        assert len(holding) == 1, f"{len(holding)} block files hold the record: {holding}"
        return holding[0]

    def run_test(self):
        node = self.nodes[0]
        key_a = node.createslhdsakey(SEED_A.hex())
        key_b = node.createslhdsakey(SEED_B.hex())
        self.generatetoaddress(node, 110, key_a["address"], sync_fun=self.no_op)
        early_txid = self.p2mr_spend(node, 5, key_a, key_b)
        self.generatetoaddress(node, 1, key_a["address"], sync_fun=self.no_op)
        assert early_txid in node.getblock(node.getblockhash(EARLY_SPEND), 1)["tx"]
        # Capture the full record before mining reaches the pruning depth.
        full_early = self.body(node, EARLY_SPEND)
        self.generatetoaddress(node, 289, key_a["address"], sync_fun=self.no_op)
        late_txid = self.p2mr_spend(node, 200, key_a, key_b)
        self.generatetoaddress(node, 1, key_a["address"], sync_fun=self.no_op)
        assert late_txid in node.getblock(node.getblockhash(LATE_SPEND), 1)["tx"]
        full_late = self.body(node, LATE_SPEND)
        self.generatetoaddress(node, 1999, key_a["address"], sync_fun=self.no_op)
        assert_equal(node.getblockcount(), 2400)
        full = {EARLY_SPEND: full_early, LATE_SPEND: full_late}

        self.log.info("the first strip: heights up to 383 are stripped; block 111 locates the stripped stream")
        self.wait_until(lambda: self.is_stripped(node, 2400 - D - 1), timeout=300)
        # The batches strip the heights in several passes: block 111 can be stripped after block 383, so wait for it too.
        self.wait_until(lambda: self.is_stripped(node, EARLY_SPEND), timeout=300)
        assert not self.is_stripped(node, 2400 - D)
        files = read_block_files(node)
        early_stripped = self.body(node, EARLY_SPEND)
        assert early_stripped != full[EARLY_SPEND], "block 111: the stripped record equals the full block"
        stream = self.single_file(files, early_stripped)
        assert stream not in files_holding(files, full[EARLY_SPEND]), "the full copy of block 111 is in the stripped stream"
        self.log.info(f"the stripped stream is blk{stream:05}.dat")

        self.log.info("restart: the block mined now is full and must not land in the stripped stream")
        self.restart_node(0, ["-witnessprune=2016"])
        mined = self.generatetoaddress(node, 1, key_a["address"], sync_fun=self.no_op)[0]
        assert_equal(node.getblockcount(), 2401)
        files = read_block_files(node)
        new_file = self.single_file(files, self.body(node, 2401))
        assert new_file != stream, f"full block {mined} is in the stripped stream blk{stream:05}.dat"
        self.log.info(f"full block 2401 is in blk{new_file:05}.dat")

        self.log.info("mine to 2601: the strip reaches height 584; block 401 is stripped again into the same stream")
        self.generatetoaddress(node, 200, key_a["address"], sync_fun=self.no_op)
        self.wait_until(lambda: self.is_stripped(node, 2601 - D - 1), timeout=300)
        self.wait_until(lambda: self.is_stripped(node, LATE_SPEND), timeout=300)
        assert not self.is_stripped(node, 2601 - D)
        files = read_block_files(node)
        late_stripped = self.body(node, LATE_SPEND)
        assert late_stripped != full[LATE_SPEND], "block 401: the stripped record equals the full block"
        assert_equal(self.single_file(files, late_stripped), stream)
        for height in range(2401, 2602):
            assert self.single_file(files, self.body(node, height)) != stream, f"full block {height} is in the stripped stream"
        self.log.info("the stripped stream resumed after the restart; the full blocks 2401 to 2601 are elsewhere")


if __name__ == "__main__":
    WitnessPruneCursorTest(__file__).main()

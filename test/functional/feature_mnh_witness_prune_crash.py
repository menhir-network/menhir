#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Witness pruning crash test on mnhregtest (ADR 0010, item 3).

node0 holds a copy of the chain of node1 (archive), 4300 blocks with three P2MR spends. Each run: node0 is restarted
with -witnessprune=2016, the batch line of its first batch (2,000 records) is awaited, and the node is killed with
SIGKILL after the first chunk of 200 records is indexed, inside the batch. After the restart the invariant is checked
for every height against the archive node:
  - an unflagged entry is the archive's block, byte for byte: its txids, merkle root and witness commitment hold;
  - a flagged entry is readable, has the archive's txids and merkle root, and its witnesses have the stripped shape of
    item 2 (every stack input emptied, every annex reduced to 0x50, all other elements unchanged).
The batch then finishes, and the invariant is checked again. This is repeated RUNS times on a fresh copy of the store.
"""

import hashlib
import os
import re
from decimal import Decimal
from io import BytesIO

from test_framework.blocktools import get_witness_script
from test_framework.messages import CBlock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

D = 2016
TIP = 4300
RUNS = 5
BATCH = 2000
CHUNK = 200
ELIGIBLE_HEIGHTS = TIP - D  # heights 1 .. TIP - D - 1 are stripped (height 0 has no undo data)
INDEXED = re.compile(r"witnessprune: (\d+) records indexed")
SEED_A = hashlib.shake_256(b"MNH-19.2 crash key A").digest(72)
SEED_B = hashlib.shake_256(b"MNH-19.2 crash key B").digest(72)


def txids(block):
    return [tx.txid_hex for tx in block.vtx]


class WitnessCrashTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [[], []]

    def debug_has(self, node, text):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            return any(text in line for line in log)

    def make_spend(self, node, key_a, key_b, funding_height):
        coinbase = node.getblock(node.getblockhash(funding_height), 2)["tx"][0]
        amount = Decimal(str(coinbase["vout"][0]["value"]))
        prev = {
            "txid": coinbase["txid"],
            "vout": 0,
            "scriptPubKey": coinbase["vout"][0]["scriptPubKey"]["hex"],
            "amount": float(amount),
        }
        raw = node.createrawtransaction([{"txid": prev["txid"], "vout": 0}], [{key_b["address"]: str(amount - Decimal("0.001"))}])
        signed = node.signrawtransactionwithkey(raw, [f"slh:{key_a['seckey']}"], [prev])
        assert signed["complete"], signed
        return node.sendrawtransaction(signed["hex"])

    def build_chain(self):
        node1 = self.nodes[1]
        key_a = node1.createslhdsakey(SEED_A.hex())
        key_b = node1.createslhdsakey(SEED_B.hex())
        addr = key_a["address"]
        no_sync = self.no_op
        self.generatetoaddress(node1, 299, addr, sync_fun=no_sync)
        self.make_spend(node1, key_a, key_b, 5)
        self.generatetoaddress(node1, 1, addr, sync_fun=no_sync)
        self.generatetoaddress(node1, 999 - 300, addr, sync_fun=no_sync)
        self.make_spend(node1, key_a, key_b, 10)
        self.generatetoaddress(node1, 1, addr, sync_fun=no_sync)
        self.generatetoaddress(node1, 1499 - 1000, addr, sync_fun=no_sync)
        self.make_spend(node1, key_a, key_b, 20)
        self.generatetoaddress(node1, 1, addr, sync_fun=no_sync)
        self.generatetoaddress(node1, TIP - 1500, addr, sync_fun=no_sync)
        assert_equal(node1.getblockcount(), TIP)

    def fresh_store(self):
        """node0 gets the whole chain from node1 without -witnessprune, then stops: its store is complete and unstripped."""
        node0, node1 = self.nodes[0], self.nodes[1]
        if node0.process is not None:
            self.stop_node(0)
        for name in ("blocks", "chainstate", "indexes"):
            if (node0.chain_path / name).exists():
                self.cleanup_folder(node0.chain_path / name)
        self.start_node(0)
        self.connect_nodes(0, 1)
        self.sync_blocks([node0, node1], timeout=900)
        self.disconnect_nodes(0, 1)
        self.stop_node(0)

    def check_store(self, node0, node1):
        """The invariant of item 3, for every height. Returns the number of flagged entries."""
        flagged = emptied = 0
        for height in range(TIP + 1):
            block_hash = node0.getblockhash(height)
            assert_equal(node1.getblockhash(height), block_hash)
            archive = CBlock()
            archive.deserialize(BytesIO(bytes.fromhex(node1.getblock(block_hash, 0))))
            got_hex = node0.getblock(block_hash, 0)
            got = CBlock()
            got.deserialize(BytesIO(bytes.fromhex(got_hex)))
            assert_equal(txids(got), txids(archive))
            assert_equal(got.calc_merkle_root(), archive.hashMerkleRoot)
            if node0.getblockheader(block_hash).get("stripped") is not True:
                assert got_hex == node1.getblock(block_hash, 0), f"unflagged block {height} differs from the archive"
                if height == 0:
                    # The genesis coinbase has no witness and no witness commitment: nothing to check.
                    assert not got.vtx[0].wit.vtxinwit
                    continue
                assert_equal(got.calc_witness_merkle_root(), archive.calc_witness_merkle_root())
                nonce = got.vtx[0].wit.vtxinwit[0].scriptWitness.stack[0]
                commitment = get_witness_script(got.calc_witness_merkle_root(), int.from_bytes(nonce, "little"))
                assert any(out.scriptPubKey == commitment for out in got.vtx[0].vout), f"no witness commitment at {height}"
                continue
            flagged += 1
            for t in range(1, len(got.vtx)):
                for i, txin in enumerate(got.vtx[t].wit.vtxinwit):
                    stripped_stack = txin.scriptWitness.stack
                    full_stack = archive.vtx[t].wit.vtxinwit[i].scriptWitness.stack
                    assert_equal(len(stripped_stack), len(full_stack))
                    for s, f in zip(stripped_stack, full_stack):
                        if s == f:
                            continue
                        if s == b"":
                            emptied += 1
                            continue
                        assert s == b"\x50" and f[:1] == b"\x50", f"block {height} tx {t} input {i}: not a stripped element"
        return flagged, emptied

    def run_once(self, run):
        node0 = self.nodes[0]
        flag = ["-witnessprune=2016", "-debug=blockstorage"]
        offset = os.path.getsize(node0.debug_log_path)
        self.start_node(0, extra_args=flag)
        self.wait_until(lambda: self.indexed_count(node0, offset) >= CHUNK, timeout=300, check_interval=0.01)
        assert self.debug_from(node0, offset, f"witnessprune: batch start, {BATCH} blocks to strip"), "the first batch is not 2,000 records"
        node0.kill_process()
        indexed = self.indexed_count(node0, offset)
        assert CHUNK <= indexed < BATCH, f"the kill is not inside the first batch: {indexed} records indexed"
        self.log.info(f"run {run}: killed with {indexed} of the batch's {BATCH} records indexed; restart and check the invariant")
        self.start_node(0, extra_args=flag)
        flagged, _ = self.check_store(node0, self.nodes[1])
        assert flagged >= CHUNK
        self.log.info(f"run {run}: after the crash {flagged} entries are flagged; the invariant holds")
        self.wait_until(lambda: self.count_flagged(node0) == ELIGIBLE_HEIGHTS - 1, timeout=900)
        flagged, emptied = self.check_store(node0, self.nodes[1])
        assert_equal(flagged, ELIGIBLE_HEIGHTS - 1)
        assert emptied > 0, "no P2MR stack input was emptied"
        self.log.info(f"run {run}: the batches finish: {flagged} entries flagged, {emptied} stack inputs emptied, invariant holds")
        self.stop_node(0)

    def debug_from(self, node, offset, text):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            log.seek(offset)
            return any(text in line for line in log)

    def indexed_count(self, node, offset):
        """Records indexed by the batches of this run: the debug log is read from the offset where the run started."""
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            log.seek(offset)
            return sum(int(m.group(1)) for m in (INDEXED.search(line) for line in log) if m)

    def count_flagged(self, node):
        return sum(node.getblockheader(node.getblockhash(h)).get("stripped") is True for h in range(TIP + 1))

    def run_test(self):
        self.no_op = self.no_op
        self.build_chain()
        for run in range(RUNS):
            self.fresh_store()
            self.run_once(run)


if __name__ == "__main__":
    WitnessCrashTest(__file__).main()

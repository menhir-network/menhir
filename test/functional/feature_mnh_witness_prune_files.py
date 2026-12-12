#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Witness pruning releases block files on mnhregtest (ADR 0010, item 3: space release is file-level).

node0 runs with -fastprune (block files of 64 KiB, about 240 blocks each) and -witnessprune=2016. It mines 3,000 blocks:
the batches strip every record more than D below the tip, heights 1 to 983. A block file all of whose records are dead
is unlinked: the file numbers then have gaps, and each unlinked file logs once. The file that holds the undo data of
its blocks stays (rev*.dat is never unlinked here). After a restart the stripped and the full blocks read as before.
The cap holds for the stripped stream too (review F8): no block file exceeds 64 KiB, before and after a restart, and
every block still reads after the release, so the released files held dead records only.
"""

import os
import re

from test_framework.block_files import file_extents, read_block_files
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

D = 2016
TIP = 3000
RELEASED = re.compile(r"released dead block file (\d+)")


class WitnessPruneFilesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-fastprune", "-witnessprune=2016", "-debug=blockstorage"]]

    def blk_numbers(self, node):
        names = [n for n in os.listdir(node.chain_path / "blocks") if n.startswith("blk") and n.endswith(".dat")]
        return sorted(int(n[3:8]) for n in names)

    def released_lines(self, node):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            return [int(m.group(1)) for m in (RELEASED.search(line) for line in log) if m]

    def assert_capped(self, node):
        over = {n: size for n, size in file_extents(read_block_files(node)).items() if size > 0x10000}
        assert not over, f"block files over the 64 KiB cap of -fastprune: {over}"

    def run_test(self):
        node = self.nodes[0]
        key = node.createslhdsakey("00" * 72)["address"]
        self.generatetoaddress(node, TIP, key, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), TIP)
        eligible_top = TIP - D - 1
        self.wait_until(lambda: node.getblockheader(node.getblockhash(eligible_top)).get("stripped") is True, timeout=300)
        stripped = [h for h in range(1, TIP + 1) if node.getblockheader(node.getblockhash(h)).get("stripped") is True]
        assert_equal(stripped, list(range(1, eligible_top + 1)))
        self.assert_capped(node)

        self.log.info("the released files: numbers with gaps below the highest file, one log line per unlinked file")
        numbers = self.blk_numbers(node)
        gaps = sorted(set(range(numbers[0], numbers[-1])) - set(numbers))
        released = self.released_lines(node)
        assert gaps, "no block file was released"
        assert_equal(sorted(released), gaps)
        self.log.info(f"released files {gaps}; {len(numbers)} block files remain")

        self.log.info("after a restart: the same stripped range, the released files stay released, the tip reads as before")
        tip_hash = node.getbestblockhash()
        self.restart_node(0, ["-fastprune", "-witnessprune=2016", "-debug=blockstorage"])
        assert_equal(node.getbestblockhash(), tip_hash)
        assert_equal(self.blk_numbers(node), numbers)
        assert node.getblockheader(node.getblockhash(eligible_top))["stripped"] is True
        assert "stripped" not in node.getblockheader(tip_hash)
        assert node.getblock(node.getblockhash(eligible_top), 0)
        for height in range(TIP + 1):
            node.getblock(node.getblockhash(height), 0)
        self.log.info("the stripped stream resumes after the restart: 300 more blocks, the next strip, the same cap")
        self.generatetoaddress(node, 300, key, sync_fun=self.no_op)
        self.wait_until(lambda: node.getblockheader(node.getblockhash(TIP + 300 - D - 1)).get("stripped") is True, timeout=300)
        self.assert_capped(node)
        for height in range(TIP + 301):
            node.getblock(node.getblockhash(height), 0)


if __name__ == "__main__":
    WitnessPruneFilesTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The stripped stream keeps its block file across a repair and a restart
on mnhregtest.

node1 never runs the witness pruning. It mines 2,018 blocks, and node0 syncs them in full. node0 restarts with
-witnessprune=2016: the only block below the strip line (height 1) is stripped into a new block file S, the stripped
stream. node0 restarts without -witnessprune and repairs block 1 with getblockfrompeer, so that no live stripped entry
points into S any more. After a restart with -witnessprune, the block mined next is full and must not land in S, and
block 1, still older than the pruning depth, is stripped again: its stripped record goes to S, the marked file, and
never to a file the normal cursor has written into since the restart. Last, node1 keeps its tip in the file that the
upstream cursor uses across a restart.
"""

import hashlib

from test_framework.block_files import files_holding, read_block_files
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

TIP = 2018  # the strip line is TIP - 2016 = 2: height 1 is the only block that the first batch strips
SEED = hashlib.shake_256(b"MNH-19.2 r3 marker").digest(72)


class WitnessPruneMarkerTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [[], []]

    def is_stripped(self, node, height):
        return node.getblockheader(node.getblockhash(height)).get("stripped") is True

    def body(self, node, height):
        return bytes.fromhex(node.getblock(node.getblockhash(height), 0))

    def homes(self, node, height):
        """The block files that hold the stored bytes of the block at `height`."""
        return files_holding(read_block_files(node), self.body(node, height))

    def run_test(self):
        node0, node1 = self.nodes
        addr = node1.createslhdsakey(SEED.hex())["address"]

        self.log.info(f"node1 mines {TIP} blocks; node0 syncs them in full before its first strip")
        self.generatetoaddress(node1, TIP, addr, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.sync_blocks([node0, node1])
        self.disconnect_nodes(0, 1)
        full_files = set(read_block_files(node0))
        assert_equal(full_files, {0})

        self.log.info("node0 restarts with -witnessprune: block 1 is stripped into a new file, the stripped stream")
        self.restart_node(0, ["-witnessprune=2016"])
        self.wait_until(lambda: self.is_stripped(node0, 1), timeout=300)
        assert not self.is_stripped(node0, 2)
        files = read_block_files(node0)
        stream = sorted(set(files) - full_files)
        assert_equal(stream, [1])
        assert_equal(len(files[1]), 1)
        stream_file = stream[0]
        self.log.info(f"the stripped stream is blk{stream_file:05}.dat, with the stripped record of block 1")

        self.log.info("node0 restarts without -witnessprune and repairs block 1 from node1: no stripped entry is left")
        self.restart_node(0, [])
        self.connect_nodes(0, 1)
        archive = max(peer["id"] for peer in node0.getpeerinfo())
        assert_equal(node0.getblockfrompeer(node0.getblockhash(1), archive), {})
        self.wait_until(lambda: not self.is_stripped(node0, 1), timeout=60)
        self.disconnect_nodes(0, 1)

        self.log.info("restart with -witnessprune: the block mined next is full and must not land in the stripped stream")
        self.restart_node(0, ["-witnessprune=2016"])
        self.generatetoaddress(node0, 1, addr, sync_fun=self.no_op)
        assert_equal(node0.getblockcount(), TIP + 1)
        normal_homes = self.homes(node0, TIP + 1)
        assert stream_file not in normal_homes, f"full block {TIP + 1} is in the stripped stream blk{stream_file:05}.dat"
        self.log.info(f"full block {TIP + 1} is in {normal_homes}, not in the stripped stream")

        self.log.info("the next batch strips block 1 again: its stripped record goes to the marked stream file")
        self.wait_until(lambda: self.is_stripped(node0, 1), timeout=60)
        stripped_homes = [n for n in self.homes(node0, 1) if n >= stream_file]
        assert_equal(stripped_homes, [stream_file])
        assert not set(stripped_homes) & set(normal_homes)

        self.log.info("node1 never ran the witness pruning: its blocks keep going into the file the upstream cursor uses")
        tip_before = self.homes(node1, node1.getblockcount())
        assert_equal(tip_before, [0])
        self.restart_node(1)
        self.generatetoaddress(node1, 1, addr, sync_fun=self.no_op)
        assert_equal(self.homes(node1, node1.getblockcount()), tip_before)


if __name__ == "__main__":
    WitnessPruneMarkerTest(__file__).main()

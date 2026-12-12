#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Direct fetch of a stripped block that is no longer eligible, on a side chain (S31; ADR 0010, item 1).

node1 is the chain X, 2,400 blocks. node0 is witness pruned (D = 2016) and anchored at the X tip: it strips the blocks 1 to 383.
node2 mines the fork Y from height 378 (Y_OLD, 2,401 blocks in all), and node0 reorgs to it, so the stripped blocks 379 to 383 of
X are off the active chain: data-bearing, stripped, and not on the best header chain. Y_EXT (Y_OLD and two blocks more) is
announced to node0 as headers only, which makes it the best header chain. Then X' (X and two blocks more) is announced by a
peer that serves no block: its direct fetch walks down from X' to the active chain at 378 and asks for the two headers of
X' and for the five stripped blocks 379 to 383, each in full, since none of them is eligible.
"""

import hashlib
from io import BytesIO

from test_framework.messages import (
    MSG_WITNESS_FLAG,
    CBlock,
    CBlockHeader,
    msg_headers,
    uint256_from_str,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

D = 2016
FORK = 378
X_TIP = 2400
STRIPPED_LAST = X_TIP - D - 1  # 383: the last height that node0 strips on X
X_EXT = X_TIP + 2
MSG_BLOCK = 2
MSG_WITNESS_BLOCK = MSG_BLOCK | MSG_WITNESS_FLAG
NODE_NETWORK = 1 << 0
NODE_WITNESS = 1 << 3
SEED_X = hashlib.shake_256(b"MNH-95.1 side fetch chain X").digest(72)
SEED_Y = hashlib.shake_256(b"MNH-95.1 side fetch chain Y").digest(72)


def hash_int(hex_hash):
    return uint256_from_str(bytes.fromhex(hex_hash)[::-1])


def block_from_hex(hex_string):
    block = CBlock()
    block.deserialize(BytesIO(bytes.fromhex(hex_string)))
    return block


def header_of(node, block_hash):
    return CBlockHeader(block_from_hex(node.getblock(block_hash, 0)))


class SideChainPeer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.getdata_inv = []

    def on_getdata(self, message):
        self.getdata_inv.extend(message.inv)

    def requested_in_full(self):
        return {inv.hash for inv in self.getdata_inv if inv.type == MSG_WITNESS_BLOCK}


class SideChainFetchTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [[], [], []]

    def run_test(self):
        node0, node1, node2 = self.nodes
        self.no_op_sync = self.no_op
        # The framework connects the nodes in a line at start: every connection below is made by the test.
        self.disconnect_nodes(0, 1)
        self.disconnect_nodes(1, 2)
        key_x = node1.createslhdsakey(SEED_X.hex())["address"]
        key_y = node2.createslhdsakey(SEED_Y.hex())["address"]

        self.log.info("X: node1 mines to 378, node2 takes them, then X grows to 2,400")
        self.generatetoaddress(node1, FORK, key_x, sync_fun=self.no_op_sync)
        self.connect_nodes(2, 1)
        self.sync_blocks([node1, node2])
        self.disconnect_nodes(2, 1)
        self.generatetoaddress(node1, X_TIP - FORK, key_x, sync_fun=self.no_op_sync)
        assert_equal(node1.getblockcount(), X_TIP)

        self.log.info("node0 syncs X in full, then restarts witness pruned, anchored at the X tip")
        self.connect_nodes(0, 1)
        self.sync_blocks([node0, node1])
        self.disconnect_nodes(0, 1)
        x_tip = node1.getbestblockhash()
        self.restart_node(0, ["-witnessprune=2016", f"-witnesspruneanchor={x_tip}"])
        x_stripped_last = node1.getblockhash(STRIPPED_LAST)
        self.wait_until(lambda: node0.getblockheader(x_stripped_last).get("stripped") is True, timeout=180)
        assert "stripped" not in node0.getblockheader(node1.getblockhash(STRIPPED_LAST + 1))

        self.log.info("Y: node2 mines the fork from 378 with one block less than X', and node0 reorgs to it")
        self.generatetoaddress(node2, X_TIP - FORK + 1, key_y, sync_fun=self.no_op_sync)
        self.connect_nodes(0, 2)
        self.sync_blocks([node0, node2])
        self.disconnect_nodes(0, 2)
        assert_equal(node0.getbestblockhash(), node2.getbestblockhash())
        y_old_tip = node2.getbestblockhash()
        # The stripped block 383 of X is off the active chain now, and still stripped with its data
        x_stripped = node0.getblockheader(x_stripped_last)
        assert_equal(x_stripped["confirmations"], -1)
        assert x_stripped.get("stripped") is True

        self.log.info("Y_EXT: node2 adds two blocks to Y; node0 receives their headers only, so Y_EXT is the best header chain")
        self.generatetoaddress(node2, 2, key_y, sync_fun=self.no_op_sync)
        y_ext_headers = [header_of(node2, node2.getblockhash(h)) for h in (node2.getblockcount() - 1, node2.getblockcount())]
        peer = node0.add_p2p_connection(SideChainPeer(), services=NODE_NETWORK | NODE_WITNESS)
        peer.send_and_ping(msg_headers(headers=y_ext_headers))
        assert_equal(node0.getbestblockhash(), y_old_tip)

        self.log.info("X': node1 adds two blocks to X; their headers reach node0 from a peer that serves no block")
        self.generatetoaddress(node1, X_EXT - X_TIP, key_x, sync_fun=self.no_op_sync)
        x_ext_headers = [header_of(node1, node1.getblockhash(h)) for h in (X_TIP + 1, X_EXT)]
        expected = {hash_int(node1.getblockhash(h)) for h in range(FORK + 1, STRIPPED_LAST + 1)}
        expected |= {hash_int(node1.getblockhash(h)) for h in (X_TIP + 1, X_EXT)}
        peer.send_and_ping(msg_headers(headers=x_ext_headers))

        self.log.info("the direct fetch asks for the stripped blocks 379 to 383 of X in full, as none of them is eligible")
        self.wait_until(lambda: expected <= peer.requested_in_full(), timeout=60)


if __name__ == "__main__":
    SideChainFetchTest(__file__).main()

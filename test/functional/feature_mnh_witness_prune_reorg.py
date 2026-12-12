#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Witness pruning across a deep reorg on mnhregtest (ADR 0010, items 7 and 8).

Chains: X is the chain of node1 (archive): 2400 blocks, with a P2MR spend T in block 300. Y is node2's fork from
block 200 with 2600 blocks, more work than X. X' is X extended to 2800 blocks, more work than Y.

node0 (witness pruned, D = 2016) stores X stripped below height 384 (stripped: 201 to 383 after the fork point 200).
It reorgs to Y with no connection to node1: T of the stripped block 300 must not come back to the mempool, and the
stale blocks of X above the strip line stay full. X' is handed to node0 by submitblock, so its candidate path needs
the full copies of X 201 to 383: no peer has them until node1 connects. The candidate is logged once per candidate
and tip; an archive peer connecting logs it again, a peer without full blocks does not; node1 then supplies the full
copies, the replacement completes and node0 reorgs to X'.
"""

import hashlib
import re
from decimal import Decimal

from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

REORG_POOL = re.compile(r"Reorg: (\d+) transactions from the disconnect pool")
D = 2016
FORK = 200
X_TIP = 2400
Y_TIP = 2600
XP_TIP = 2800
T_HEIGHT = 300
STRIP_LINE = X_TIP - D  # heights below this are stripped on X (383 is the last stripped)
NODE_NETWORK = 1 << 0
NODE_WITNESS = 1 << 3
NODE_SIG_ARCHIVE = 1 << 12
NODE_SIG_PRUNED = 1 << 13
SEED_A = hashlib.shake_256(b"MNH-19.2 reorg key A").digest(72)
SEED_B = hashlib.shake_256(b"MNH-19.2 reorg key B").digest(72)
SEED_Y = hashlib.shake_256(b"MNH-19.2 reorg fork Y").digest(72)


class WitnessPeer(P2PInterface):
    def on_sendmnhoffer(self, message):
        pass


class WitnessPruneReorgTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [[], [], []]

    def candidate_lines(self, node):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            return sum("Witness pruning: candidate" in line for line in log)

    def chaintip_status(self, node, block_hash):
        return next(t["status"] for t in node.getchaintips() if t["hash"] == block_hash)

    def run_test(self):
        node0, node1, node2 = self.nodes
        self.no_op_sync = self.no_op
        # The framework connects the nodes in a line at start: every connection below is made by the test.
        self.disconnect_nodes(0, 1)
        self.disconnect_nodes(1, 2)

        self.log.info("X: node1 mines 200 blocks, node2 takes them, then X grows to 2400 with the spend T in block 300")
        key_a = node1.createslhdsakey(SEED_A.hex())
        key_b = node1.createslhdsakey(SEED_B.hex())
        self.generatetoaddress(node1, FORK, key_a["address"], sync_fun=self.no_op_sync)
        self.connect_nodes(2, 1)
        self.sync_blocks([node1, node2])
        self.disconnect_nodes(2, 1)

        self.generatetoaddress(node1, T_HEIGHT - 1 - FORK, key_a["address"], sync_fun=self.no_op_sync)
        prev_block = node1.getblock(node1.getblockhash(5), 2)
        coinbase = prev_block["tx"][0]
        amount = Decimal(str(coinbase["vout"][0]["value"]))
        prev = {
            "txid": coinbase["txid"],
            "vout": 0,
            "scriptPubKey": coinbase["vout"][0]["scriptPubKey"]["hex"],
            "amount": float(amount),
        }
        raw = node1.createrawtransaction(
            [{"txid": prev["txid"], "vout": prev["vout"]}],
            [{key_b["address"]: str(amount - Decimal("0.001"))}],
        )
        signed = node1.signrawtransactionwithkey(raw, [f"slh:{key_a['seckey']}"], [prev])
        assert signed["complete"], signed
        t_txid = node1.sendrawtransaction(signed["hex"])
        self.generatetoaddress(node1, 1, key_a["address"], sync_fun=self.no_op_sync)
        assert_equal(node1.getblockcount(), T_HEIGHT)
        assert t_txid in node1.getblock(node1.getblockhash(T_HEIGHT), 1)["tx"]
        self.generatetoaddress(node1, X_TIP - T_HEIGHT, key_a["address"], sync_fun=self.no_op_sync)
        assert_equal(node1.getblockcount(), X_TIP)

        self.log.info("node0 syncs X in full, then restarts with -witnessprune=2016 and strips it below the line")
        self.connect_nodes(0, 1)
        self.sync_blocks([node0, node1])
        self.disconnect_nodes(0, 1)
        self.restart_node(0, ["-witnessprune=2016", "-debug=blockstorage"])
        self.wait_until(lambda: node0.getblockheader(node0.getblockhash(STRIP_LINE - 1)).get("stripped") is True, timeout=180)
        assert "stripped" not in node0.getblockheader(node0.getblockhash(STRIP_LINE))
        x300 = node1.getblockhash(T_HEIGHT)
        assert node0.getblockheader(x300).get("stripped") is True

        self.log.info("Y: node2 mines a fork from 200 to 2600, more work than X")
        key_y = node2.createslhdsakey(SEED_Y.hex())["address"]
        self.generatetoaddress(node2, Y_TIP - FORK, key_y, sync_fun=self.no_op_sync)

        self.log.info("node0 reorgs to Y with node2 as its only peer: T of the stripped block 300 stays out of the mempool")
        self.connect_nodes(0, 2)
        self.sync_blocks([node0, node2])
        self.disconnect_nodes(0, 2)
        assert_equal(node0.getbestblockhash(), node2.getbestblockhash())
        assert t_txid not in node0.getrawmempool()
        self.log.info("the disconnect pool of the reorg holds the D + 1 full blocks' coinbases only: the stripped block 300 is not returned to it")
        # Every full block of X above the strip line (heights 384 to 2400, D + 1 of them) puts its coinbase in the pool;
        # the stripped blocks 201 to 383 put nothing in it, T included.
        counts = self.reorg_pool_counts(node0)
        assert_equal(counts, [D + 1])
        self.log.info("the stale stripped block 300 of X keeps its stripped record and stays out of the active chain")
        assert node0.getblockheader(x300).get("stripped") is True
        assert_equal(node0.getblockheader(x300)["confirmations"], -1)

        self.log.info("the batch strips Y below its strip line, while the stale blocks of X above it stay full")
        y300 = node2.getblockhash(T_HEIGHT)
        self.wait_until(lambda: node0.getblockheader(y300).get("stripped") is True, timeout=180)
        x500 = node1.getblockhash(500)
        assert "stripped" not in node0.getblockheader(x500)
        assert_equal(node0.getblockheader(x500)["confirmations"], -1)
        x2400 = node1.getblockhash(X_TIP)
        assert "stripped" not in node0.getblockheader(x2400)

        self.log.info("X': X grows to 2800 on node1; node0 gets its blocks by submitblock, so no peer serves X 201-383 in full")
        self.generatetoaddress(node1, XP_TIP - X_TIP, key_a["address"], sync_fun=self.no_op_sync)
        before_submit = self.candidate_lines(node0)
        for height in range(X_TIP + 1, XP_TIP + 1):
            node0.submitblock(node1.getblock(node1.getblockhash(height), 0))
        xp_tip = node1.getbestblockhash()
        assert_equal(node0.getbestblockhash(), node2.getbestblockhash())
        assert self.candidate_lines(node0) > before_submit, "no candidate line for X'"
        assert self.debug_has(node0, f"candidate {xp_tip}"), "the waiting candidate is not X'"
        assert self.chaintip_status(node0, xp_tip) != "invalid", "X' is marked invalid"

        self.log.info("same candidate, same tip: another evaluation logs nothing")
        logged = self.candidate_lines(node0)
        node0.preciousblock(xp_tip)
        assert_equal(self.candidate_lines(node0), logged)
        assert_equal(node0.getbestblockhash(), node2.getbestblockhash())

        self.log.info("a witness-pruned peer connects: it cannot serve X 201-383 in full, so nothing is logged")
        node0.add_p2p_connection(WitnessPeer(), services=NODE_NETWORK | NODE_WITNESS | NODE_SIG_PRUNED)
        assert_equal(self.candidate_lines(node0), logged)

        self.log.info("an archive peer connects: the waiting candidate is logged again at once")
        node0.add_p2p_connection(WitnessPeer(), services=NODE_NETWORK | NODE_WITNESS | NODE_SIG_ARCHIVE)
        self.wait_until(lambda: self.candidate_lines(node0) == logged + 1, timeout=60)
        assert_equal(node0.getbestblockhash(), node2.getbestblockhash())

        self.log.info("node1 connects: it supplies the full copies of X 201-383, the replacement completes, node0 reorgs to X'")
        self.connect_nodes(0, 1)
        self.wait_until(lambda: node0.getbestblockhash() == xp_tip, timeout=300)
        self.sync_blocks([node0, node1])
        assert_equal(node0.getblockcount(), XP_TIP)
        assert t_txid not in node0.getrawmempool()
        assert_equal(self.chaintip_status(node0, xp_tip), "active")

    def reorg_pool_counts(self, node):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            return [int(m.group(1)) for m in (REORG_POOL.search(line) for line in log) if m]

    def debug_has(self, node, text):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            return any(text in line for line in log)


if __name__ == "__main__":
    WitnessPruneReorgTest(__file__).main()

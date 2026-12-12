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
RELEASED_FILE = re.compile(r"released dead block file (\d+)")
PREALLOCATED_BLOCK_FILE = re.compile(r"Pre-allocating up to position \S+ in blk(\d{5})\.dat")
D = 2016
FORK = 200
X_TIP = 3000
Y_TIP = 3200
XP_TIP = 3400
T_HEIGHT = 300
STRIP_LINE = X_TIP - D  # heights below this are stripped on X (383 is the last stripped)
NODE_NETWORK = 1 << 0
NODE_WITNESS = 1 << 3
NODE_SIG_ARCHIVE = 1 << 12
NODE_SIG_PRUNED = 1 << 13
SEED_A = hashlib.shake_256(b"MNH-19.2 reorg key A").digest(72)
SEED_B = hashlib.shake_256(b"MNH-19.2 reorg key B").digest(72)
SEED_Y = hashlib.shake_256(b"MNH-19.2 reorg fork Y").digest(72)


class ReleaseEvidence:
    """Incremental reader of the recreation evidence in a node's debug log (see run_test). The log only
    grows: update reads the bytes added since the last call and returns the numbers proven so far."""

    def __init__(self, path):
        self.path = path
        self.pos = 0
        self.partial = b""
        self.first_release = set()
        self.allocated = set()
        self.proven = set()

    def update(self):
        with open(self.path, "rb") as log:
            log.seek(self.pos)
            data = log.read()
        self.pos += len(data)
        *lines, self.partial = (self.partial + data).split(b"\n")
        for raw in lines:
            line = raw.decode("utf-8", errors="replace")
            if (m := RELEASED_FILE.search(line)):
                n = int(m.group(1))
                if n not in self.first_release:
                    self.first_release.add(n)
                elif n in self.allocated:
                    self.proven.add(n)
                    self.allocated.discard(n)
            elif (m := PREALLOCATED_BLOCK_FILE.search(line)) and int(m.group(1)) in self.first_release:
                self.allocated.add(int(m.group(1)))
        return set(self.proven)


class WitnessPeer(P2PInterface):
    def on_sendmnhoffer(self, message):
        pass


class WitnessPruneReorgTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [["-fastprune"], [], []]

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
        self.restart_node(0, ["-fastprune", "-witnessprune=2016", "-debug=blockstorage"])
        self.wait_until(lambda: node0.getblockheader(node0.getblockhash(STRIP_LINE - 1)).get("stripped") is True, timeout=180)
        assert "stripped" not in node0.getblockheader(node0.getblockhash(STRIP_LINE))
        x300 = node1.getblockhash(T_HEIGHT)
        assert node0.getblockheader(x300).get("stripped") is True

        released = {int(m.group(1)) for line in open(node0.debug_log_path) if (m := re.search(r"released dead block file (\d+)", line))}
        assert released, "no file released"
        self.log.info(f"released before replacement: {released}")
        # Physical release: after the release line the block file of each released number is gone from the blocks directory.
        # Only the block file goes; its undo file rev*.dat stays (blockstorage.cpp, UnlinkDeadBlockFiles). This snapshot is
        # taken before any write that could reuse those numbers: the replacement comes after node1 connects.
        blocks_dir = node0.chain_path / "blocks"
        for n in sorted(released):
            assert not (blocks_dir / f"blk{n:05}.dat").exists(), f"released block file blk{n:05}.dat is still on disk after its release line"
            assert (blocks_dir / f"rev{n:05}.dat").exists(), f"undo file rev{n:05}.dat is gone: only the block file is released"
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
        x500 = node1.getblockhash(1000)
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
        # Recreation evidence (MNH-87 r3). The replacement writes full copies into the released block files, and the
        # witness batch (every 5 s) strips and releases them again within seconds. A sample of the disk can miss a file,
        # and this thread can be descheduled past the whole window, so for each released N either source counts:
        #  - a sample that saw blkN on disk: N was released before this point (the released set is read from the log
        #    before the replacement), so a file present now was recreated after its release;
        #  - the debug log, after the first release line of N: an allocation of blkN, then a second release line of N.
        #    The release line is logged only when fs::remove removed the file (src/node/blockstorage.cpp:1141-1142), so
        #    the second one proves that blkN existed after the first release, and the allocation proves it was written.
        # The log is read incrementally, so a check made late still sees every record.
        on_disk = set()
        evidence = ReleaseEvidence(node0.debug_log_path)

        def recreation_evidence_complete():
            on_disk.update(n for n in released if (blocks_dir / f"blk{n:05}.dat").exists())
            return released <= (on_disk | evidence.update())

        self.connect_nodes(0, 1)
        self.wait_until(lambda: node0.getbestblockhash() == xp_tip, timeout=300)
        try:
            self.wait_until(recreation_evidence_complete, timeout=120)
        except AssertionError:
            pass  # the assertion below names the numbers that have no evidence
        recreation_evidence_complete()
        in_log = evidence.update()
        missing = sorted(released - (on_disk | in_log))
        assert not missing, (
            f"no recreation evidence for released block file(s) {missing}: neither a sample of blk<N>.dat on disk after its "
            "release, nor in the debug log an allocation of blk<N> followed by a second release line for N"
        )
        self.log.info(f"recreated {sorted(released)}: sampled on disk {sorted(on_disk)}, second release in the log {sorted(in_log)}")
        self.sync_blocks([node0, node1])
        assert_equal(node0.getblockcount(), XP_TIP)
        assert t_txid not in node0.getrawmempool()
        assert_equal(self.chaintip_status(node0, xp_tip), "active")
        # The batch strips these deep blocks again within seconds (ADR 0010), so node0 may hold the stripped form here. The
        # block is looked up by its hash, and stripping keeps the transaction ids: compare those.
        for h in range(FORK + 1, STRIP_LINE):
            bh = node1.getblockhash(h)
            assert_equal(node0.getblock(bh, 1)["tx"], node1.getblock(bh, 1)["tx"])

    def reorg_pool_counts(self, node):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            return [int(m.group(1)) for m in (REORG_POOL.search(line) for line in log) if m]

    def debug_has(self, node, text):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            return any(text in line for line in log)


if __name__ == "__main__":
    WitnessPruneReorgTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Repeated reorgs on mnhregtest, 10 cycles of invalidateblock and reconsiderblock.

One node mines 6 blocks of 23 pre-signed SLH-DSA spends each (-blockmaxweight=400000), 138 spends in all. A cycle
invalidates the first of the 6 blocks: all six disconnect and their 138 spends return to the mempool through the
disconnect pool and are re-announced. The cycle then reconsiders that block, which mines the spends back. Checked in
every cycle:
- the disconnect pool restores all 138 spends (node logs the count, -debug=mempool);
- a counter peer receives each restored spend in exactly one INV of that cycle, counted by wtxid, and no INV of the
  same spend arrives within the 15 s after the first one (the inbound inventory timer is 5 s on average, so a duplicate
  queued by the backlog would show there).
After the cycles the tip is the block it was before the first cycle and the mempool is empty.

Then a burst of BURST reorgs back to back, with the inventory buckets empty: each restored spend is queued once, so the
backlog stays at SPENDS entries (measured in the node log, one line per reorg), and the counter gets every spend. A
peer connected after the burst then receives every restored spend once.

Then a pair of reorgs back to back: invalidate, reconsider, invalidate. Both restore the same spends. A spend
still pending in the backlog is announced once; a spend the inventory timer sent in between is announced again, and only
those: the count is bounded by the tokens of the window (the test asserts the bound, and that no spend is announced more
than twice). The exact count of one per spend is asserted by the unit tests (overlapping_reorg_replaces_pending).
"""

import hashlib
import multiprocessing
import os
import re
import time

from feature_mnh_partition_reorg import (
    btc,
    presign_init,
    presign_job,
    unsigned_tx_hex,
    wait_for,
)
from feature_mnh_reorg_restored import CountingPeer
from test_framework.messages import tx_from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

K = 6
CYCLES = 10
BLOCK_MAX_WEIGHT = 400_000
RESERVED_WEIGHT = 8000         # DEFAULT_BLOCK_RESERVED_WEIGHT (src/policy/policy.h)
TX_WEIGHT = 16660              # one input, one output, SLH-DSA-SHA2-192s witness (feature_mnh_partition_reorg.py)
PER_BLOCK = (BLOCK_MAX_WEIGHT - RESERVED_WEIGHT) // TX_WEIGHT   # 23 spends per block
SPENDS = K * PER_BLOCK         # 138 spends, all restored by every cycle
SATS = 100_000_000
COINBASE_MATURITY = 100        # src/consensus/consensus.h
COINBASE_SATS = 50 * SATS      # subsidy of the first blocks (asserted in feature_mnh_partition_reorg.py)
UTXO_SATS = 250_000            # value of each funded P2MR output
FUND_FEE_SATS = 500_000
SPEND_FEE_SATS = 10_000
PRESIGN_WORKERS = 3
TIMEOUT_S = 120
DRAIN_TIMEOUT_S = 300          # decision #4626 (ADR 0007): empty bucket, 138 x 16,380 B at 20 kB/s is ~113 s
DUPLICATE_WINDOW_S = 15
KEY_TAG = b"MNH-10.2 reorg repeat functional key"
REORG_LOG = re.compile(r"Reorg: (\d+) transactions from the disconnect pool, (\d+) bytes")
BACKLOG_LOG = re.compile(r"Reorg re-announce: (\d+) transactions queued, backlog inbound (\d+), outbound (\d+)")
BURST = 10                     # reorgs back to back in the burst phase: 10 or more (MNH-10.3, MEDIUM-3)


class ReorgRepeatTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self):
        self.extra_args = [["-logtimemicros", "-debug=mempool", f"-blockmaxweight={BLOCK_MAX_WEIGHT}", "-txsendrate=100"]]
        self.setup_nodes()

    def run_test(self):
        node = self.nodes[0]
        self.key = node.createslhdsakey(hashlib.shake_256(KEY_TAG).hexdigest(72))
        assert_equal(len(self.key["seckey"]), 192)
        spends = self.presign(self.fund())
        txids = {txid for txid, _, _ in spends}
        wtxids = {wtxid for _, wtxid, _ in spends}
        for _, _, raw in spends:
            node.sendrawtransaction(raw)
        assert_equal(len(node.getrawmempool()), SPENDS)
        blocks = []
        for _ in range(K):
            block_hash = self.generatetoaddress(node, 1, self.key["address"])[0]
            assert_equal(len(node.getblock(block_hash, 1)["tx"]) - 1, PER_BLOCK)
            blocks.append(block_hash)
        assert_equal(node.getrawmempool(), [])
        tip = node.getbestblockhash()
        assert_equal(tip, blocks[-1])

        # Connected after the spends are mined, so the INVs it counts come from the cycles only.
        counter = node.add_p2p_connection(CountingPeer())
        log_path = node.debug_log_path
        for cycle in range(1, CYCLES + 1):
            before = {wtxid: counter.tx_invs_received.get(wtxid, 0) for wtxid in wtxids}
            offset = os.path.getsize(log_path)
            unbroadcast_before = node.getmempoolinfo()["unbroadcastcount"]
            started = time.time()
            node.invalidateblock(blocks[0])
            wait_for(lambda: txids <= set(node.getrawmempool()), TIMEOUT_S,
                     f"cycle {cycle}: the {SPENDS} spends back in the mempool")
            # restored spends are announced through the inventory path, not added to the unbroadcast set
            assert_equal(node.getmempoolinfo()["unbroadcastcount"], unbroadcast_before)
            with open(log_path, "rb") as fh:
                fh.seek(offset)
                logged = REORG_LOG.findall(fh.read().decode())
            restored = sum(int(n) for n, _ in logged)
            # the pool holds the coinbases of the disconnected blocks too; they are dropped on re-add
            assert_equal(restored, SPENDS + K)
            try:
                wait_for(lambda: all(counter.tx_invs_received.get(w, 0) > before[w] for w in wtxids), DRAIN_TIMEOUT_S,
                         f"cycle {cycle}: an INV for every restored spend")
            except AssertionError as err:
                arrived = sum(1 for w in wtxids if counter.tx_invs_received.get(w, 0) > before[w])
                raise AssertionError(f"{err}; {arrived} of {SPENDS} arrived") from err
            drained = time.time() - started
            time.sleep(DUPLICATE_WINDOW_S)
            counts = [counter.tx_invs_received.get(w, 0) - before[w] for w in wtxids]
            assert_equal(sorted(set(counts)), [1])
            node.reconsiderblock(blocks[0])
            wait_for(lambda: node.getbestblockhash() == tip and not node.getrawmempool(), TIMEOUT_S,
                     f"cycle {cycle}: the spends mined back")
            self.log.info(f"PASS cycle {cycle}: {restored} restored, one INV each, INVs in {drained:.0f} s, "
                          f"{DUPLICATE_WINDOW_S} s window clean")
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getrawmempool(), [])

        # Burst: BURST reorgs back to back. The buckets are empty after the cycles, so the spends restored by one
        # reorg are still pending in the backlog when the next one restores them: each wtxid is queued once.
        offset = os.path.getsize(log_path)
        before = {wtxid: counter.tx_invs_received.get(wtxid, 0) for wtxid in wtxids}
        for burst in range(BURST):
            node.invalidateblock(blocks[0])
            wait_for(lambda: txids <= set(node.getrawmempool()), TIMEOUT_S,
                     f"burst {burst}: the {SPENDS} spends back in the mempool")
            if burst < BURST - 1:
                node.reconsiderblock(blocks[0])
                wait_for(lambda: node.getbestblockhash() == tip and not node.getrawmempool(), TIMEOUT_S,
                         f"burst {burst}: the spends mined back")
        # The last restore stays in the mempool until its announcement drains: a spend mined again is not announced.
        with open(log_path, "rb") as fh:
            fh.seek(offset)
            queued = [tuple(int(x) for x in m) for m in BACKLOG_LOG.findall(fh.read().decode())]
        assert_equal(len(queued), BURST)
        assert_equal(sorted({announced for announced, _, _ in queued}), [SPENDS])
        backlog_max = max(inbound for _, inbound, _ in queued)
        self.log.info(f"measure: burst backlog after each reorg {[inbound for _, inbound, _ in queued]} "
                      f"(bound {SPENDS}); buckets empty at the start of the burst")
        assert backlog_max <= SPENDS, f"backlog grew with duplicates: {backlog_max} > {SPENDS}"
        try:
            wait_for(lambda: all(counter.tx_invs_received.get(w, 0) > before[w] for w in wtxids), DRAIN_TIMEOUT_S,
                     "burst: an INV for every restored spend")
        except AssertionError as err:
            arrived = sum(1 for w in wtxids if counter.tx_invs_received.get(w, 0) > before[w])
            raise AssertionError(f"{err}; {arrived} of {SPENDS} arrived") from err
        # one INV per reorg at most: a spend drained between two reorgs is announced again by the next one
        assert max(counter.tx_invs_received.get(w, 0) - before[w] for w in wtxids) <= BURST
        node.reconsiderblock(blocks[0])
        wait_for(lambda: node.getbestblockhash() == tip and not node.getrawmempool(), TIMEOUT_S,
                 "burst: the spends mined back")

        # A peer that connects after the reorgs still receives every restored spend, once.
        late = node.add_p2p_connection(CountingPeer())
        before_late = {wtxid: late.tx_invs_received.get(wtxid, 0) for wtxid in wtxids}
        node.invalidateblock(blocks[0])
        wait_for(lambda: txids <= set(node.getrawmempool()), TIMEOUT_S, "late peer: the spends back in the mempool")
        try:
            wait_for(lambda: all(late.tx_invs_received.get(w, 0) > before_late[w] for w in wtxids), DRAIN_TIMEOUT_S,
                     "late peer: an INV for every restored spend")
        except AssertionError as err:
            arrived = sum(1 for w in wtxids if late.tx_invs_received.get(w, 0) > before_late[w])
            raise AssertionError(f"{err}; {arrived} of {SPENDS} arrived") from err
        assert_equal(sorted({late.tx_invs_received.get(w, 0) - before_late[w] for w in wtxids}), [1])
        node.reconsiderblock(blocks[0])
        wait_for(lambda: node.getbestblockhash() == tip and not node.getrawmempool(), TIMEOUT_S,
                 "late peer: the spends mined back")
        # Pair: two real reorgs back to back (MNH-10.3 r3). The first reorg queues every spend in the backlog and the second
        # restores them: a spend still pending in the backlog is not queued again, so it is announced once. A spend the
        # inventory timer sent in between is announced again by the second restore, as a spend drained between two reorgs
        # is (one INV per reorg, above). The buckets are empty at the first reorg but refill during the window between the
        # two, and the take that emptied them can leave a positive balance: the spends that window pays for are bounded
        # by the refill of the inbound timer and of the window itself.
        before_pair = {wtxid: counter.tx_invs_received.get(wtxid, 0) for wtxid in wtxids}
        pair_start = time.time()
        node.invalidateblock(blocks[0])
        wait_for(lambda: txids <= set(node.getrawmempool()), TIMEOUT_S, "pair: first reorg, the spends back in the mempool")
        node.reconsiderblock(blocks[0])
        wait_for(lambda: node.getbestblockhash() == tip and not node.getrawmempool(), TIMEOUT_S,
                 "pair: the spends mined back between the two reorgs")
        node.invalidateblock(blocks[0])
        pair_window = time.time() - pair_start
        wait_for(lambda: txids <= set(node.getrawmempool()), TIMEOUT_S, "pair: second reorg, the spends back in the mempool")
        try:
            wait_for(lambda: all(counter.tx_invs_received.get(w, 0) > before_pair[w] for w in wtxids), DRAIN_TIMEOUT_S,
                     "pair: an INV for every restored spend")
        except AssertionError as err:
            arrived = sum(1 for w in wtxids if counter.tx_invs_received.get(w, 0) > before_pair[w])
            raise AssertionError(f"{err}; {arrived} of {SPENDS} arrived") from err
        time.sleep(DUPLICATE_WINDOW_S)
        pair_counts = [counter.tx_invs_received.get(w, 0) - before_pair[w] for w in wtxids]
        assert_equal([c for c in sorted(set(pair_counts)) if c not in (1, 2)], [])
        twice = sum(1 for c in pair_counts if c == 2)
        # The tokens left by the take that emptied the buckets (and those the window adds) pay for a few spends; the inbound
        # timer that takes them is random (mean 5 s), so the bound is generous: without the dedupe every spend is announced
        # twice, and the bound is half of them.
        bound = SPENDS // 2
        assert twice <= bound, f"pair: {twice} spends announced twice, bound {bound} (window {pair_window:.1f} s)"
        self.log.info(f"PASS pair: {SPENDS - twice} spends announced once, {twice} twice (bound {bound}, window {pair_window:.1f} s)")
        node.reconsiderblock(blocks[0])
        wait_for(lambda: node.getbestblockhash() == tip and not node.getrawmempool(), TIMEOUT_S,
                 "pair: the spends mined back")
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getrawmempool(), [])

    def fund(self):
        """Mature coinbase of the P2MR key pays one funding transaction with SPENDS outputs; returns the outpoints."""
        node = self.nodes[0]
        self.generatetoaddress(node, COINBASE_MATURITY + 1, self.key["address"])
        cb = node.getblock(node.getblockhash(1), 2)["tx"][0]
        assert_equal(cb["vout"][0]["scriptPubKey"]["hex"], self.key["scriptPubKey"])
        spk = bytes.fromhex(self.key["scriptPubKey"])
        change = COINBASE_SATS - SPENDS * UTXO_SATS - FUND_FEE_SATS
        raw = unsigned_tx_hex([(cb["txid"], 0)], [(UTXO_SATS, spk)] * SPENDS + [(change, spk)])
        signed = node.signrawtransactionwithkey(
            raw, ["slh:" + self.key["seckey"]],
            [{"txid": cb["txid"], "vout": 0, "scriptPubKey": self.key["scriptPubKey"], "amount": btc(COINBASE_SATS)}])
        assert signed["complete"], signed.get("errors")
        txid = node.sendrawtransaction(signed["hex"])
        self.generatetoaddress(node, 1, self.key["address"])
        assert node.gettxout(txid, SPENDS - 1) is not None
        return [(txid, vout) for vout in range(SPENDS)]

    def presign(self, outpoints):
        """Pre-signs one spend per outpoint in PRESIGN_WORKERS processes; returns (txid, wtxid, hex) in order."""
        spk = self.key["scriptPubKey"]
        jobs = []
        for pos, (txid, vout) in enumerate(outpoints):
            raw = unsigned_tx_hex([(txid, vout)], [(UTXO_SATS - SPEND_FEE_SATS, bytes.fromhex(spk))])
            jobs.append((raw, txid, vout, spk, btc(UTXO_SATS), pos))
        hexes = [None] * len(jobs)
        ctx = multiprocessing.get_context("spawn")
        with ctx.Pool(PRESIGN_WORKERS, initializer=presign_init,
                      initargs=(self.nodes[0].url, self.key["seckey"])) as workers:
            for pos, hexstr, errors in workers.imap(presign_job, jobs, chunksize=4):
                if hexstr is None:
                    raise AssertionError(f"pool position {pos} did not sign: {errors}")
                hexes[pos] = hexstr
        spends = []
        for hexstr in hexes:
            tx = tx_from_hex(hexstr)
            weight = 3 * len(tx.serialize_without_witness()) + len(tx.serialize_with_witness())
            assert_equal(weight, TX_WEIGHT)
            spends.append((tx.txid_hex, tx.wtxid_int, hexstr))
        assert_equal(len({txid for txid, _, _ in spends}), SPENDS)
        return spends


if __name__ == '__main__':
    ReorgRepeatTest(__file__).main()

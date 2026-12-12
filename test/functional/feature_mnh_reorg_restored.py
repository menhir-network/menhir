#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Reorg-restored transactions on mnhregtest, one reorg of K = 6 full blocks.

Nodes 0-1 are side A, nodes 2-3 side B, and 1-2 is the only cross link, as in feature_mnh_partition_reorg.py. With the
link cut, side A mines K full blocks of pre-signed SLH-DSA spends (-blockmaxweight 4000000) and side B mines K + 1
empty blocks. Rejoining makes node 1 restore every side A spend to its mempool. Checked:
- the disconnect pool holds all of them: node 1 logs the count and the pool bytes (-debug=mempool);
- no spend is lost: every one is in the mempool of some node once the four nodes converge;
- every one reaches both side B mempools (nodes 2 and 3), which needs the announcement of;
- a peer of node 1 connected before the reorg receives each restored spend in exactly one INV (counted by wtxid).
- the inbound size bucket of node 1 charges the restored spends: the counter's last INV is no earlier than the drain
  lower bound of decision (ADR 0007), with the bucket balance at the restore read from node 1's heartbeat log.
The peak RSS of node 1 during the reorg is logged. The helpers of feature_mnh_partition_reorg.py are reused.
"""

import hashlib
import multiprocessing
import os
import re
import time
from collections import defaultdict

from feature_mnh_partition_reorg import (
    RSS_INTERVAL_S,
    RssSampler,
    btc,
    peers_contain,
    presign_init,
    presign_job,
    unsigned_tx_hex,
    wait_for,
)
from test_framework.messages import msg_mempool, tx_from_hex
from test_framework.p2p import P2PTxInvStore
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

CHAIN = "mnhregtest"
NUM_NODES = 4
K = 6
BLOCK_MAX_WEIGHT = 4_000_000
RESERVED_WEIGHT = 8000         # DEFAULT_BLOCK_RESERVED_WEIGHT (src/policy/policy.h)
TX_WEIGHT = 16660              # one input, one output, SLH-DSA-SHA2-192s witness (feature_mnh_partition_reorg.py)
PER_BLOCK = (BLOCK_MAX_WEIGHT - RESERVED_WEIGHT) // TX_WEIGHT   # 239 spends fill a block
SPENDS = K * PER_BLOCK         # side A spends, all restored by the reorg
SATS = 100_000_000
COINBASE_MATURITY = 100        # src/consensus/consensus.h
COINBASE_SATS = 50 * SATS      # subsidy of the first blocks (asserted in feature_mnh_partition_reorg.py)
UTXO_SATS = 250_000            # value of each funded P2MR output
FUND_FEE_SATS = 500_000
SPEND_FEE_SATS = 10_000
PRESIGN_WORKERS = 3
TIMEOUT_S = 240
DRAIN_MARGIN = 1.25             # drain timeout over the predicted drain: decision #4626, ADR 0007
SIZE_REFILL_BYTES_PER_S = 20_000  # SIZE_REFILL (src/net_processing.cpp): the inbound size bucket refills at this rate
SIZE_FLOOR_BYTES = 50_000      # InvToSendBucket::decrement: the size bucket may go this far below zero before it stops
DUPLICATE_WINDOW_S = 15        # the inbound inventory timer is 5 s on average
KEY_TAG = b"MNH-10.2 reorg restored functional key"
REORG_LOG = re.compile(r"Reorg: (\d+) transactions from the disconnect pool, (\d+) bytes")
HEARTBEAT_LOG = re.compile(r"Transaction rate-limiting backlog inbound=(\d+) itok=\S+ isz=(-?[\d.]+) outbound=")


class CountingPeer(P2PTxInvStore):
    """Counts INVs per wtxid; ignores the Menhir offer message the node sends on connect."""

    def on_sendmnhoffer(self, message):
        pass


class NoRelayPeer(CountingPeer):
    """A blocks-only peer: its version message says relay = 0, so the node announces no transaction to it."""

    def peer_connect_send_version(self, services):
        super().peer_connect_send_version(services)
        self.on_connection_send_msg.relay = 0


def restored_drain_bound(log_path, offset, restored, drain_bytes, max_spend_bytes):
    """Lower bound, in seconds, on the time the inbound size bucket of node 1 needs to charge the restored spends.

    Each transaction taken from the inbound backlog is charged its serialized size. The bucket refills at
    SIZE_REFILL_BYTES_PER_S, and a take starts only while its balance is positive. So the bytes charged by time t after
    the restore are below V + SIZE_REFILL_BYTES_PER_S * t + SIZE_FLOOR_BYTES + max_spend_bytes, with V the balance at
    the restore. The first heartbeat line with restored spends in the backlog states the balance B at its own time,
    and the spends taken before that line are at most restored - queued, so V <= B + (restored - queued) * max_spend.
    """
    with open(log_path, "rb") as fh:
        fh.seek(offset)
        text = fh.read().decode()
    reorg = REORG_LOG.search(text)
    assert reorg is not None, "no reorg line in the log: the restore is not logged"
    for beat in HEARTBEAT_LOG.finditer(text, reorg.end()):
        queued = int(beat.group(1))
        if queued > 0:
            break
    else:
        raise AssertionError("no backlog heartbeat after the restore: the size bucket balance is not known")
    assert queued <= restored, f"{queued} spends queued after the restore, more than the {restored} restored"
    balance = float(beat.group(2))
    allowance = balance + (restored - queued) * max_spend_bytes
    bound = (drain_bytes - allowance - SIZE_FLOOR_BYTES - max_spend_bytes) / SIZE_REFILL_BYTES_PER_S
    return bound, balance, queued


class TimedCountingPeer(CountingPeer):
    """CountingPeer that also keeps the monotonic time of each INV entry per wtxid (failure diagnostics)."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.inv_times = defaultdict(list)

    def on_inv(self, message):
        super().on_inv(message)
        now = time.monotonic()
        for i in message.inv:
            self.inv_times[i.hash].append(now)


class ReorgRestoredTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = CHAIN
        self.setup_clean_chain = True
        self.num_nodes = NUM_NODES

    def setup_network(self):
        self.extra_args = [["-logtimemicros", "-debug=mempool", f"-blockmaxweight={BLOCK_MAX_WEIGHT}", "-txsendrate=100", "-peerbloomfilters=1"]
                           for _ in range(NUM_NODES)]
        self.setup_nodes()
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        self.connect_nodes(2, 3)
        self.sync_all()

    def run_test(self):
        node0, node1, node2, node3 = self.nodes
        self.key = node0.createslhdsakey(hashlib.shake_256(KEY_TAG).hexdigest(72))
        assert_equal(len(self.key["seckey"]), 192)
        outpoints = self.fund()
        spends = self.presign(outpoints)
        # Decision #4626 (ADR 0007): a re-announce is charged to the inbound size bucket like any announcement. With the
        # bucket empty at the reorg, the last spend reaches the counter after sum(sizes) / SIZE_REFILL_BYTES_PER_S seconds.
        drain_bytes = sum(len(bytes.fromhex(hexstr)) for _, _, hexstr in spends)
        max_spend_bytes = max(len(bytes.fromhex(hexstr)) for _, _, hexstr in spends)
        drain_predicted = drain_bytes / SIZE_REFILL_BYTES_PER_S
        drain_timeout = DRAIN_MARGIN * drain_predicted
        self.log.info(f"drain: {len(spends)} spends of {drain_bytes} bytes, predicted {drain_predicted:.0f} s at "
                      f"{SIZE_REFILL_BYTES_PER_S} B/s, timeout {drain_timeout:.0f} s")
        txids = {txid for txid, _, _ in spends}
        wtxids = {wtxid for _, wtxid, _ in spends}
        failures = []

        def check(ok, what):
            self.log.info(f"{'PASS' if ok else 'FAIL'}: {what}")
            if not ok:
                failures.append(what)

        # 1. partition: side A broadcasts and mines K full blocks, side B mines K + 1 empty blocks
        self.disconnect_nodes(1, 2)
        wait_for(lambda: not any(peers_contain(self.nodes[a], b) for a in (0, 1) for b in (2, 3)), 60,
                 "the cross link 1-2 to drop")
        for _, _, raw in spends:
            node0.sendrawtransaction(raw)
        wait_for(lambda: txids <= set(node1.getrawmempool()), TIMEOUT_S, "side A spends in node 1's mempool")
        a_blocks = [self.generatetoaddress(node0, 1, self.key["address"], sync_fun=self.no_op)[0] for _ in range(K)]
        assert_equal(node0.getrawmempool(), [])
        for block_hash in a_blocks:
            assert_equal(len(node0.getblock(block_hash, 1)["tx"]) - 1, PER_BLOCK)
        self.sync_blocks([node0, node1])
        self.generatetoaddress(node3, K + 1, self.key["address"], sync_fun=self.no_op)
        self.sync_blocks([node2, node3])
        tip_a = node0.getbestblockhash()
        tip_b = node3.getbestblockhash()
        assert_equal(node1.getbestblockhash(), tip_a)
        assert_equal(node2.getbestblockhash(), tip_b)
        cw_a = int(node0.getblockheader(tip_a)["chainwork"], 16)
        cw_b = int(node3.getblockheader(tip_b)["chainwork"], 16)
        check(cw_b > cw_a, f"side B has more work than side A ({cw_b:x} > {cw_a:x})")
        check(not (txids & set(node2.getrawmempool())) and not (txids & set(node3.getrawmempool())),
              "no side A spend is in side B's mempools before rejoining")

        # The counter is connected to node 1 after the spends reached its mempool and before the reorg, so every INV it
        # gets for a restored spend comes from the reorg.
        counter = node1.add_p2p_connection(TimedCountingPeer())
        # A blocks-only peer (relay = 0: no announcement may reach it) and a peer that asks for the mempool (BIP35, allowed
        # by NODE_BLOOM from -peerbloomfilters). Both reach the branches of SendMessages that drop the reorg marks of a peer.
        blocks_only = node1.add_p2p_connection(NoRelayPeer())
        asker = node1.add_p2p_connection(CountingPeer())

        # 2. rejoin: node 1 restores the side A spends; they must reach side B
        pids = {i: node.process.pid for i, node in enumerate(self.nodes)}
        offset = os.path.getsize(node1.debug_log_path)
        sampler = RssSampler({1: pids[1]})
        sampler.start()
        started = time.monotonic()
        self.connect_nodes(1, 2)
        asker.send_without_ping(msg_mempool())
        converged = True
        try:
            wait_for(lambda: all(node.getbestblockhash() == tip_b for node in self.nodes), TIMEOUT_S,
                     "all four nodes on side B's tip")
        except AssertionError as err:
            converged = False
            failures.append(str(err))
        conv_s = time.monotonic() - started
        reach = {}
        drain = {}
        for i in (2, 3):
            try:
                wait_for(lambda i=i: txids <= set(self.nodes[i].getrawmempool()), drain_timeout,
                         f"the side A spends in node {i}'s mempool")
                drain[i] = time.monotonic() - started
            except AssertionError as err:
                failures.append(str(err))
            reach[i] = len(txids - set(self.nodes[i].getrawmempool()))
        try:
            wait_for(lambda: all(counter.tx_invs_received.get(w, 0) >= 1 for w in wtxids), drain_timeout,
                     "an INV for every restored spend on the counter")
            drain["counter"] = time.monotonic() - started
        except AssertionError as err:
            failures.append(str(err))
        time.sleep(DUPLICATE_WINDOW_S)  # a second announcement of a spend would show within this window
        sampler.stop()
        peak_kb = max(sampler.samples.get(1, [0]) or [0])
        counts = [counter.tx_invs_received.get(w, 0) for w in wtxids]
        once = sum(1 for n in counts if n == 1)
        blocks_only_invs = sum(blocks_only.tx_invs_received.get(w, 0) for w in wtxids)

        # 3. the pool and the mempools after convergence
        with open(node1.debug_log_path, "rb") as fh:
            fh.seek(offset)
            logged = REORG_LOG.findall(fh.read().decode())
        pool_txs = sum(int(n) for n, _ in logged) if logged else None
        pool_bytes = sum(int(b) for _, b in logged) if logged else None
        pools = [set(node.getrawmempool()) for node in self.nodes]
        lost = txids - set().union(*pools)

        try:
            bound_s, balance, queued = restored_drain_bound(node1.debug_log_path, offset, SPENDS, drain_bytes,
                                                            max_spend_bytes)
            allowance = balance + (SPENDS - queued) * max_spend_bytes
            heartbeat = f"heartbeat balance {balance:.0f} B, {queued} queued"
            self.log.info(f"measure: size bucket at the restore <= {allowance:.0f} B ({heartbeat}); "
                          f"lower bound {bound_s:.1f} s")
            counter_txt = "n/a" if drain.get("counter") is None else f"{drain['counter']:.1f}"
            check(drain.get("counter") is not None and drain["counter"] >= bound_s,
                  f"restored spends wait for the size bucket: last INV on the counter after {counter_txt} s, "
                  f"lower bound {bound_s:.1f} s")
        except AssertionError as err:
            failures.append(str(err))
        check(converged, f"all four nodes on side B's tip within {TIMEOUT_S} s (took {conv_s:.1f} s)")
        check(pool_txs == SPENDS + K,
              f"node 1 disconnect pool holds {pool_txs}: {SPENDS} side A spends and the {K} coinbases of the blocks")
        check(not lost, f"no side A spend lost: {len(lost)} of {SPENDS} in no mempool")
        check(reach[2] == 0 and reach[3] == 0,
              f"side B mempools hold every side A spend: missing on node 2 {reach[2]}, node 3 {reach[3]}")
        dup_info = "; ".join(
            f"spend {i} INVs at {[round(t - started, 1) for t in counter.inv_times[wtxid]]} s after the rejoin"
            for i, (_, wtxid, _) in enumerate(spends) if counter.tx_invs_received.get(wtxid, 0) > 1)
        check(once == SPENDS, f"each restored spend in exactly one INV on the counter: {once} of {SPENDS}"
              + (f" ({dup_info})" if dup_info else ""))
        check(blocks_only_invs == 0, f"no restored spend announced to the blocks-only peer: {blocks_only_invs} INVs")
        self.log.info(f"measure: pool bytes {pool_bytes} for {pool_txs} spends (limit 40000000); peak RSS of node 1 "
                      f"{peak_kb} kB; RSS samples every {RSS_INTERVAL_S} s; convergence {conv_s:.1f} s")
        self.log.info(f"measure: mempool sizes {[len(p) for p in pools]}; INV counts {sorted(set(counts))}")
        self.log.info(f"measure: seconds from the rejoin to the last spend in node 2 {drain.get(2)}, node 3 "
                      f"{drain.get(3)}, counter {drain.get('counter')} (timeout {drain_timeout:.0f} s)")
        if failures:
            raise AssertionError("; ".join(failures))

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
    ReorgRestoredTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""(A4): partition and reorg on four mnhregtest nodes.

Nodes 0-1 are side A, nodes 2-3 are side B, and 1-2 is the only cross link. While the link is cut,
side A mines k full blocks and side B mines k + 1 full blocks of pre-signed one-input one-output
P2MR SLH-DSA-SHA2-192s spends. The link is then restored, and the test checks that all four nodes
converge on side B's tip with the same UTXO set, that no still-valid side A transaction is lost,
and that no node crashes.

Short mode (the suite): k = 1, 6 at -blockmaxweight 400000; the first red pass line fails the test.
Measure mode (one host, once): k = 1, 6, 50, 200 at -blockmaxweight 4000000; every pass line and
measurement is recorded for every k, a per-k table is printed, and the exit code is nonzero if any
line or measurement failed.
"""

import datetime
import hashlib
import json
import math
import multiprocessing
import os
import random
import re
import shutil
import subprocess
import threading
import time

from test_framework.authproxy import AuthServiceProxy
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, tx_from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

CHAIN = "mnhregtest"
NUM_NODES = 4
SIDE_NODES = {"A": (0, 1), "B": (2, 3)}
MINER = {"A": 0, "B": 3}
PEER = {"A": 1, "B": 2}
CROSS = (1, 2)
SATS = 100_000_000
COINBASE_MATURITY = 100        # src/consensus/consensus.h
COINBASE_SATS = 50 * SATS      # subsidy below height 150 (nSubsidyHalvingInterval = 150 on MnhRegTest)
UTXO_SATS = 250_000            # value of each funded P2MR output: above dust for every fee used below
FUND_FEE_SATS = 500_000
FUND_OUTS_PER_TX = 2100        # keeps a funding tx under MAX_STANDARD_TX_WEIGHT (400000 WU)
PAIRS = 5                      # double-spend pairs: a_i for side A, b_i for side B
TX_WEIGHT = 16660              # 4 x 94-byte body + 16284 witness bytes (SLH-DSA-SHA2-192s signature: 16224 bytes)
TX_VSIZE = TX_WEIGHT // 4
RESERVED_WEIGHT = 8000         # DEFAULT_BLOCK_RESERVED_WEIGHT (src/policy/policy.h)
FULL_FRACTION = 0.95
FEE_RANGE = (1, 50)            # sat/vB, uniform integers
PRESIGN_WORKERS = 3
PRESIGN_SAMPLE = 300
PRESIGN_LIMIT_S = 3 * 3600
DISCONNECT_POOL_CAP = 20_000_000   # MAX_DISCONNECTED_TX_POOL_BYTES (src/kernel/disconnected_transactions.h)
MAXMEMPOOL_CAP = 300_000_000       # -maxmempool default: 300 MB
CONVERGE_LIMIT_S = 600
OBSERVE_DELAY_S = 60
LOSS_FREE_MAX_K = 6            # #4562: the 40 MB pool loses no side A spend at k = 6; deeper losses are measured, not required
WATCH_INTERVAL_S = 0.5         # measure mode: the mempools are polled this often after the rejoin
WATCH_STABLE_S = 120           # ... the watch ends once no node's set of side A spends has changed for this long
WATCH_LIMIT_S = 3600           # ... or this long after the rejoin
RSS_INTERVAL_S = 1.0
RSS_INTERVAL_MEASURE_S = 0.1  # measure mode: finer, so the window of a reorg with a full pool is sampled (MNH-10.3 r3)
KEY_TAG = b"MNH-57.4 partition and reorg functional key"
FIXTURE_TXID = "cd" * 32
FIXTURE_LOST_TXID = "ef" * 32
MODES = {
    "short": {"depths": [1, 6], "weight": 400_000},
    "measure": {"depths": [1, 6, 50, 200], "weight": 4_000_000},
}


class SetupFailure(Exception):
    """Funding, signing or a block that cannot be filled: the run aborts with diagnostics."""


def btc(sats):
    """Exact MNH amount with 8 decimals, as the float the RPCs take."""
    return float(f"{sats // SATS}.{sats % SATS:08d}")


def ps(pid, field):
    done = subprocess.run(["ps", "-o", f"{field}=", "-p", str(pid)], capture_output=True, text=True)
    return done.stdout.strip()


def cpu_seconds(pid):
    """CPU time from ps -o time=, and the resolution implied by its printed decimals."""
    text = ps(pid, "time")
    if not text:
        return None, None
    days = 0
    if "-" in text:
        day_part, text = text.split("-", 1)
        days = int(day_part)
    seconds = 0.0
    for part in text.split(":"):
        seconds = seconds * 60 + float(part)
    decimals = len(text.split(".")[1]) if "." in text else 0
    return days * 86400 + seconds, 10.0 ** -decimals


POOL_LIMIT_LOG = re.compile(r"Disconnect pool at its limit: (\d+) bytes, limit (\d+), (\d+) transactions evicted")
POOL_TAKEN_LOG = re.compile(r"Reorg: (\d+) transactions from the disconnect pool, (\d+) bytes")


class RssSampler(threading.Thread):
    """ps -o rss= for each node PID every interval seconds until stop. With every RSS sample, the disconnect pool of
    the node at that moment: the pool is at its limit after a trim that the node's debug log reports
    ('Disconnect pool at its limit') and empty again once a reorg takes it ('Reorg:... from the disconnect pool'). The
    debug logs are read up to the sample, so the RSS and the pool state of one sample share one timestamp."""

    def __init__(self, pids, log_paths=None, offsets=None, interval=RSS_INTERVAL_S):
        super().__init__(daemon=True)
        self.pids = pids
        self.log_paths = log_paths
        self.offsets = None if offsets is None else dict(offsets)
        self.interval = interval
        self.samples = {i: [] for i in pids}
        self.pool_samples = {i: [] for i in pids}
        self.exited = set()
        self._pool = {i: None for i in pids}
        self._stop_event = threading.Event()

    def _read_pool_events(self, i):
        """Reads the complete lines of node i's debug log written since the last read: the last pool event wins."""
        with open(self.log_paths[i], "rb") as fh:
            fh.seek(self.offsets[i])
            data = fh.read()
        end = data.rfind(b"\n")
        if end < 0:
            return
        self.offsets[i] += end + 1
        for line in data[:end].decode("utf-8", "replace").split("\n"):
            limit = POOL_LIMIT_LOG.search(line)
            taken = None if limit else POOL_TAKEN_LOG.search(line)
            if limit is None and taken is None:
                continue
            micros = log_micros(line)
            when = None if micros is None else micros / 1e6
            if limit is not None:
                self._pool[i] = ("limit", int(limit.group(1)), int(limit.group(2)), when)
            else:
                self._pool[i] = ("taken", int(taken.group(2)), None, when)

    def run(self):
        t0 = time.monotonic()
        tick = 0
        while not self._stop_event.is_set():
            for i, pid in self.pids.items():
                if i in self.exited:
                    continue
                wall = time.time()
                if self.log_paths is not None:
                    self._read_pool_events(i)
                text = ps(pid, "rss")
                if text:
                    self.samples[i].append(int(text))
                    event = self._pool[i]
                    self.pool_samples[i].append({
                        "wall": wall,
                        "rss_kb": int(text),
                        "pool_at_limit": event is not None and event[0] == "limit",
                        "pool_bytes": event[1] if event else None,
                        "pool_limit": event[2] if event else None,
                        "pool_event_wall": event[3] if event else None,
                    })
                else:
                    self.exited.add(i)
            tick += 1
            self._stop_event.wait(max(0.0, t0 + tick * self.interval - time.monotonic()))

    def stop(self):
        self._stop_event.set()
        self.join()


def utc_iso(wall):
    return datetime.datetime.fromtimestamp(wall, datetime.timezone.utc).isoformat(timespec="microseconds")


def rss_at_pool_limit(samples):
    """Per node: the largest RSS among the samples taken while its disconnect pool was at its limit (trimmed, not yet
    taken by its reorg), with the sample's timestamp; None when no sample was taken at the limit."""
    out = {}
    for i, rows in samples.items():
        full = [row for row in rows if row["pool_at_limit"]]
        if not full:
            out[str(i)] = None
            continue
        best = max(full, key=lambda row: row["rss_kb"])
        out[str(i)] = {"rss_kb": best["rss_kb"], "sample_utc": utc_iso(best["wall"]),
                       "pool_bytes": best["pool_bytes"], "pool_limit": best["pool_limit"],
                       "last_pool_event_utc": None if best["pool_event_wall"] is None else utc_iso(best["pool_event_wall"]),
                       "samples_at_limit": len(full)}
    return out


LOG_TIME = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d+)Z")


def log_micros(line):
    """Integer microseconds of a debug.log line written with -logtimemicros, or None."""
    m = LOG_TIME.match(line)
    if m is None:
        return None
    year, month, day, hour, minute, second, frac = m.groups()
    when = datetime.datetime(int(year), int(month), int(day), int(hour), int(minute), int(second),
                             tzinfo=datetime.timezone.utc)
    return int(when.timestamp()) * 1_000_000 + int(frac.ljust(6, "0")[:6])


def reorg_seconds(path, offset, tip):
    """Seconds from the first UpdateTip after offset to the UpdateTip carrying tip: (seconds, None),
    or (None, reason) when a marker is missing or unordered."""
    with open(path, "rb") as fh:
        fh.seek(offset)
        text = fh.read().decode("utf-8", "replace")
    first = None
    for line in text.splitlines():
        if "UpdateTip:" not in line:
            continue
        micros = log_micros(line)
        if micros is None:
            return None, "UpdateTip line without a microsecond timestamp"
        if first is None:
            first = micros
        if f"new best={tip}" in line:
            if micros < first:
                return None, "side B tip UpdateTip is earlier than the first UpdateTip"
            return (micros - first) / 1e6, None
    if first is None:
        return None, "no UpdateTip line after the offset"
    return None, "no UpdateTip line for side B's tip after the offset"


class MempoolWatch(threading.Thread):
    """Measure mode: polls the mempool of every node after the rejoin, each through an RPC connection of its own, and
    keeps for each node the monotonic time of the last poll at which its set of side A spends (ua) changed. last[i] - r
    is then the time from the rejoin to the last side A spend that reached node i. The watch ends once every node has
    seen a spend and none has changed for WATCH_STABLE_S seconds, or WATCH_LIMIT_S after the rejoin."""

    def __init__(self, nodes, ua, r):
        super().__init__(daemon=True)
        self.rpcs = [node.create_new_rpc_connection() for node in nodes]
        self.ua = ua
        self.r = r
        self.last = {i: None for i in range(len(self.rpcs))}
        self.complete = False
        self.error = None
        self.stop_event = threading.Event()

    def run(self):
        seen = {i: frozenset() for i in self.last}
        try:
            while not self.stop_event.is_set():
                now = time.monotonic()
                for i, rpc in enumerate(self.rpcs):
                    resident = frozenset(rpc.getrawmempool()) & self.ua
                    if resident != seen[i]:
                        seen[i] = resident
                        self.last[i] = now
                stamps = list(self.last.values())
                if all(t is not None for t in stamps) and now - max(stamps) >= WATCH_STABLE_S:
                    self.complete = True
                    return
                if now - self.r >= WATCH_LIMIT_S:
                    return
                time.sleep(WATCH_INTERVAL_S)
        except Exception as err:  # recorded with the result; the run does not hang on it
            self.error = repr(err)

    def finish(self):
        self.join(WATCH_LIMIT_S + 60)
        self.stop_event.set()
        self.join()


class Plan:
    """Pool layout for the largest depth. Pool positions run S, UA, UB, the a_i, then the b_i.

    Each pool position spends one funded outpoint; a_i and b_i spend the same outpoint, so the
    outpoints are the S, UA and UB positions plus PAIRS pair outpoints.
    """

    def __init__(self, kmax, weight):
        self.weight = weight
        self.n = (weight - RESERVED_WEIGHT) // TX_WEIGHT
        self.n_s = self.n // 2
        self.n_own = self.n - self.n_s
        assert self.n_own > PAIRS
        self.ua_base = (kmax + 1) * self.n_s
        self.ub_base = self.ua_base + kmax * self.n_own - PAIRS
        self.a_base = self.ub_base + (kmax + 1) * self.n_own - PAIRS
        self.b_base = self.a_base + PAIRS
        self.txs = self.b_base + PAIRS
        self.outpoints = self.a_base + PAIRS

    def outpoint_of(self, pos):
        if pos >= self.a_base:
            return self.a_base + (pos - self.a_base) % PAIRS
        return pos


def side_batches(plan, k, side):
    """Planned blocks of one side as lists of (set name, pool position). Side A has k blocks, side B k + 1.
    Every block holds n transactions: n_s shared S ones and n_own own ones; block 0 carries the pairs."""
    own_base = plan.ua_base if side == "A" else plan.ub_base
    own_name = "UA" if side == "A" else "UB"
    pair_base = plan.a_base if side == "A" else plan.b_base
    pair_name = "a" if side == "A" else "b"
    blocks = []
    for j in range(k if side == "A" else k + 1):
        batch = [("S", j * plan.n_s + i) for i in range(plan.n_s)]
        start = max(0, j * plan.n_own - PAIRS)
        count = plan.n_own - PAIRS if j == 0 else plan.n_own
        batch += [(own_name, own_base + start + i) for i in range(count)]
        if j == 0:
            batch += [(pair_name, pair_base + p) for p in range(PAIRS)]
        assert len(batch) == plan.n
        blocks.append(batch)
    return blocks


class Pool:
    """Pre-signed raw transactions on disk; index[pos] = (txid, offset, length)."""

    def __init__(self, path, index):
        self.index = index
        self._fh = open(path, "rb")

    def txid(self, pos):
        return self.index[pos][0]

    def length(self, pos):
        return self.index[pos][2]

    def raw(self, pos):
        _, offset, length = self.index[pos]
        self._fh.seek(offset)
        return self._fh.read(length)


def utxo_convergence(nodes):
    """Read and compare every node's UTXO hash and height."""
    infos = [node.gettxoutsetinfo("hash_serialized_3") for node in nodes]
    hashes = [info["hash_serialized_3"] for info in infos]
    heights = [info["height"] for info in infos]
    ok = len(set(hashes)) == 1 and len(set(heights)) == 1 and heights[0] == nodes[0].getblockcount()
    return ok, hashes, heights


def check_utxo_convergence_fixture():
    """A different hash or height on another node must fail line 2."""
    class FixtureNode:
        def __init__(self, utxo_hash, height):
            self.info = {"hash_serialized_3": utxo_hash, "height": height}

        def gettxoutsetinfo(self, hash_type):
            assert_equal(hash_type, "hash_serialized_3")
            return self.info

        def getblockcount(self):
            return self.info["height"]

    hash_a = "a" * 64
    hash_b = "b" * 64

    def nodes(last_hash, last_height):
        return [FixtureNode(hash_a, 100) for _ in range(3)] + [FixtureNode(last_hash, last_height)]

    assert_equal(utxo_convergence(nodes(hash_a, 100))[0], True)
    assert_equal(utxo_convergence(nodes(hash_a, 101))[0], False)
    assert_equal(utxo_convergence(nodes(hash_b, 100))[0], False)


def classify(ua, a_set, confirmed, pools):
    """Classes of the UA txids: confirmed on the active chain; resident (unconfirmed and in the mempool of at
    least one node, partial residency included); lost (neither). The a_i are conflicted, never lost."""
    classes = {"confirmed": set(), "resident": set(), "lost": set(), "conflicted": set(a_set)}
    for txid in ua:
        if txid in confirmed:
            classes["confirmed"].add(txid)
        elif any(txid in pool for pool in pools):
            classes["resident"].add(txid)
        else:
            classes["lost"].add(txid)
    return classes


_SIGNER: dict = {}


def presign_init(url, seckey):
    _SIGNER["rpc"] = AuthServiceProxy(url)
    _SIGNER["seckey"] = seckey


def unsigned_tx_hex(inputs, outputs):
    """Unsigned transaction from (txid, vout) inputs and (sats, scriptPubKey bytes) outputs. Built here, not by
    createrawtransaction, which refuses repeated addresses."""
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(int(txid, 16), vout)) for txid, vout in inputs]
    tx.vout = [CTxOut(sats, spk) for sats, spk in outputs]
    return tx.serialize().hex()


def presign_job(job):
    raw, txid, vout, spk, in_btc, pos = job
    signed = _SIGNER["rpc"].signrawtransactionwithkey(
        raw, ["slh:" + _SIGNER["seckey"]],
        [{"txid": txid, "vout": vout, "scriptPubKey": spk, "amount": in_btc}])
    return (pos, signed["hex"] if signed["complete"] else None, signed.get("errors"))


def peers_contain(node, other):
    return any(f"testnode{other}" in peer["subver"] for peer in node.getpeerinfo())


def confirmed_txids(node, lo, hi):
    out = set()
    for height in range(lo, hi + 1):
        out.update(node.getblock(node.getblockhash(height), 1)["tx"][1:])
    return out


def wait_for(predicate, timeout, what):
    """Polls predicate until it holds, or fails at the deadline (wall time). predicate runs in a daemon thread, so the
    deadline also ends a call that blocks: the wait fails at the deadline and the thread is told to stop. Each RPC in a
    predicate has its own timeout (the node's client timeout, test_node.py create_new_rpc_connection)."""
    stop = threading.Event()
    state = {}

    def poll():
        try:
            while not predicate():
                if stop.is_set():
                    return
                time.sleep(0.05)
            state["done"] = True
        except BaseException as err:  # re-raised in the caller
            state["error"] = err

    worker = threading.Thread(target=poll, daemon=True)
    worker.start()
    worker.join(timeout)
    stop.set()
    if "error" in state:
        raise state["error"]
    if "done" not in state:
        raise AssertionError(f"timed out after {timeout} s waiting for {what}")


def fmt(value, spec):
    return "n/a" if value is None else format(value, spec)


def format_rows(results):
    rows = ["k | blocks A/B | conv s | reorg n0 s | reorg n1 s | cpu n0 s | cpu n1 s | peak RSS MB n0,n1,n2,n3 "
            "| mempool n0,n1,n2,n3 | UA txs | UA MB | confirmed | resident | lost | lost MB | lines 1-4"]
    for r in results:
        rss = ",".join(fmt(None if r["rss_peak_kb"].get(str(i)) is None else r["rss_peak_kb"][str(i)] / 1024, ".1f")
                       for i in range(NUM_NODES))
        mem = ",".join(str(r["mempool_after"].get(str(i), "n/a")) for i in range(NUM_NODES))
        cls = r["classes"]
        lines = " ".join("PASS" if r["lines"].get(str(n)) else "FAIL" for n in (1, 2, 3, 4))
        rows.append(" | ".join([
            str(r["k"]), f"{r['blocks']['A']}/{r['blocks']['B']}", fmt(r["conv_s"], ".2f"),
            fmt(r["reorg_s"].get("0"), ".3f"), fmt(r["reorg_s"].get("1"), ".3f"),
            fmt(r["cpu_s"].get("0"), ".2f"), fmt(r["cpu_s"].get("1"), ".2f"), rss, mem,
            str(r["ua_txs"]), fmt(r["ua_bytes"] / 1e6, ".1f"), str(cls.get("confirmed")),
            f"{cls.get('resident')} ({cls.get('resident_all_four')} all four, {cls.get('resident_partial')} partial)",
            str(cls.get("lost")), fmt(cls.get("lost_bytes", 0) / 1e6, ".1f"), lines]))
    return rows


class PartitionReorgTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = CHAIN
        self.setup_clean_chain = True
        self.num_nodes = NUM_NODES

    def add_options(self, parser):
        parser.add_argument("--seed", dest="seed", type=int, default=1,
                            help="seed of the feerates drawn for the pre-signed pool (default: %(default)s)")
        parser.add_argument("--mode", dest="mode", choices=sorted(MODES), default="short",
                            help="short (the suite, default) or measure (one host, once)")
        parser.add_argument("--depths", dest="depths", default=None,
                            help="test-only: comma-separated depths k replacing the mode's list")

    def setup_network(self):
        self.weight = MODES[self.options.mode]["weight"]
        # measure mode logs the pool's bytes per reorg (Reorg: ... bytes, validation.cpp), which needs -debug=mempool
        debug = ["-debug=mempool"] if self.options.mode == "measure" else []
        self.extra_args = [["-logtimemicros", f"-blockmaxweight={self.weight}"] + debug for _ in range(NUM_NODES)]
        self.setup_nodes()
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        self.connect_nodes(2, 3)
        self.sync_all()

    def run_test(self):
        check_utxo_convergence_fixture()
        opts = self.options
        depths = [int(d) for d in opts.depths.split(",")] if opts.depths else MODES[opts.mode]["depths"]
        plan = Plan(max(depths), self.weight)
        self.log.info(f"mode={opts.mode} seed={opts.seed} W={self.weight} depths={depths} txs/block={plan.n} "
                      f"S/block={plan.n_s} own/block={plan.n_own} pool={plan.txs} outpoints={plan.outpoints}")
        work = os.path.join(opts.tmpdir, "partition")
        os.makedirs(work)
        self.key = self.nodes[0].createslhdsakey(hashlib.shake_256(KEY_TAG).hexdigest(72))
        assert_equal(len(self.key["seckey"]), 192)
        outpoints = self.fund(plan)
        pool = self.presign(plan, outpoints, opts.seed, work)
        snapshot = self.snapshot(work)
        results = []
        for k in depths:
            results.append(self.run_k(k, plan, pool, snapshot, work))
        self.report(results, work)

    def fund(self, plan):
        """Mature coinbases of the P2MR key pay funding transactions; every funded output is confirmed."""
        node = self.nodes[0]
        n_txs = math.ceil(plan.outpoints / FUND_OUTS_PER_TX)
        self.generatetoaddress(node, COINBASE_MATURITY + n_txs, self.key["address"])
        outpoints = []
        left = plan.outpoints
        for f in range(n_txs):
            cb = node.getblock(node.getblockhash(f + 1), 2)["tx"][0]
            assert_equal(cb["vout"][0]["scriptPubKey"]["hex"], self.key["scriptPubKey"])
            assert_equal(cb["vout"][0]["value"], 50.0)
            n_out = min(FUND_OUTS_PER_TX, left)
            left -= n_out
            change = COINBASE_SATS - n_out * UTXO_SATS - FUND_FEE_SATS
            assert change > UTXO_SATS
            spk = bytes.fromhex(self.key["scriptPubKey"])
            raw = unsigned_tx_hex([(cb["txid"], 0)], [(UTXO_SATS, spk)] * n_out + [(change, spk)])
            signed = node.signrawtransactionwithkey(
                raw, ["slh:" + self.key["seckey"]],
                [{"txid": cb["txid"], "vout": 0, "scriptPubKey": self.key["scriptPubKey"], "amount": btc(COINBASE_SATS)}])
            if not signed["complete"]:
                raise SetupFailure(f"funding transaction {f} did not sign: {signed.get('errors')}")
            txid = node.sendrawtransaction(signed["hex"])
            outpoints.extend((txid, v) for v in range(n_out))
        mined = 0
        while node.getrawmempool():
            mined += 1
            if mined > n_txs + 5:
                raise SetupFailure("funding transactions were not mined")
            self.generatetoaddress(node, 1, self.key["address"])
        self.sync_all()
        assert_equal(len(outpoints), plan.outpoints)
        for txid, vout in (outpoints[0], outpoints[-1]):
            if node.gettxout(txid, vout) is None:
                raise SetupFailure(f"funded outpoint {txid}:{vout} is not in the UTXO set")
        self.log.info(f"funded {len(outpoints)} P2MR outputs of {UTXO_SATS} sat in {n_txs} confirmed transactions")
        return outpoints

    def presign(self, plan, outpoints, seed, work):
        """Pre-signs every pool transaction with signrawtransactionwithkey in up to PRESIGN_WORKERS processes."""
        rng = random.Random(seed)
        feerates = [rng.randint(*FEE_RANGE) for _ in range(plan.txs)]
        jobs = []
        fees = []
        for pos in range(plan.txs):
            txid, vout = outpoints[plan.outpoint_of(pos)]
            fee = feerates[pos] * TX_VSIZE
            out_sats = UTXO_SATS - fee
            assert out_sats > 20_000, out_sats
            fees.append(fee)
            spk = bytes.fromhex(self.key["scriptPubKey"])
            raw = unsigned_tx_hex([(txid, vout)], [(out_sats, spk)])
            jobs.append((raw, txid, vout, self.key["scriptPubKey"], btc(UTXO_SATS), pos))
        path = os.path.join(work, "pool.bin")
        index = [None] * plan.txs
        node = self.nodes[0]
        ctx = multiprocessing.get_context("spawn")
        started = time.monotonic()
        sample = None
        offset = 0
        with open(path, "wb") as out, ctx.Pool(PRESIGN_WORKERS, initializer=presign_init,
                                              initargs=(node.url, self.key["seckey"])) as workers:
            for done, (pos, hexstr, errors) in enumerate(workers.imap(presign_job, jobs, chunksize=4), 1):
                if hexstr is None:
                    raise SetupFailure(f"pool position {pos} did not sign: {errors}")
                tx = tx_from_hex(hexstr)
                weight = 3 * len(tx.serialize_without_witness()) + len(tx.serialize_with_witness())
                if weight != TX_WEIGHT:
                    raise SetupFailure(f"signed weight {weight} at pool position {pos} is not {TX_WEIGHT}")
                raw = bytes.fromhex(hexstr)
                out.write(raw)
                index[pos] = (tx.txid_hex, offset, len(raw))
                offset += len(raw)
                if done == PRESIGN_SAMPLE:
                    sample = time.monotonic() - started
                    estimate = sample * plan.txs / PRESIGN_SAMPLE
                    self.log.info(f"pre-sign: first {PRESIGN_SAMPLE} signatures in {sample:.1f} s; "
                                  f"estimate for {plan.txs}: {estimate / 3600:.2f} h")
                    if self.options.mode == "measure" and estimate > PRESIGN_LIMIT_S:
                        raise SetupFailure(f"pre-signing estimate {estimate / 3600:.2f} h exceeds 3 h: "
                                           "stopped before the partition phase")
                if done % 5000 == 0:
                    self.log.info(f"pre-signed {done}/{plan.txs} in {time.monotonic() - started:.0f} s")
        total = time.monotonic() - started
        self.presign_info = {"signatures": plan.txs, "seconds": total, "first_300_seconds": sample,
                             "estimate_hours": (sample * plan.txs / PRESIGN_SAMPLE / 3600) if sample else None,
                             "workers": PRESIGN_WORKERS}
        self.log.info(f"pre-signed {plan.txs} transactions in {total:.1f} s with {PRESIGN_WORKERS} workers")
        with open(os.path.join(work, "pool.json"), "w") as fh:
            json.dump({"seed": self.options.seed, "mode": self.options.mode, "weight": self.weight,
                       "per_block": plan.n, "tx_weight": TX_WEIGHT, "fees_sat": fees, "index": index}, fh)
        return Pool(path, index)

    def snapshot(self, work):
        """Stops the nodes and keeps a copy of the funded data directories; every depth starts from it."""
        self.stop_nodes()
        snap = os.path.join(work, "funded")
        for i, node in enumerate(self.nodes):
            shutil.copytree(node.datadir_path, os.path.join(snap, f"node{i}"))
        return snap

    def restore_and_start(self, snapshot):
        for i, node in enumerate(self.nodes):
            if os.path.isdir(node.datadir_path):
                self.cleanup_folder(node.datadir_path)
            shutil.copytree(os.path.join(snapshot, f"node{i}"), node.datadir_path)
        self.start_nodes()
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)
        self.connect_nodes(2, 3)
        self.sync_blocks(wait=0.1)

    def check(self, res, num, ok, detail):
        res["lines"][str(num)] = bool(ok)
        res["detail"][str(num)] = detail
        self.log.info(f"k={res['k']} pass line {num}: {'PASS' if ok else 'FAIL'} ({detail})")
        if not ok and self.options.mode == "short":
            raise AssertionError(f"pass line {num} red at k={res['k']}: {detail}")

    def send_and_mine(self, side, j, batch, pool, planned):
        """Sends the planned batch to the miner of its side, checks every acceptance, mines, syncs, and asserts
        from the mined block that it holds exactly the planned transactions."""
        miner = self.nodes[MINER[side]]
        peer = self.nodes[PEER[side]]
        for name, pos in batch:
            txid = miner.sendrawtransaction(pool.raw(pos).hex())
            assert_equal(txid, pool.txid(pos))
        block_hash = self.generatetoaddress(miner, 1, self.key["address"], sync_fun=self.no_op)[0]
        self.sync_blocks([miner, peer], wait=0.1)
        block = miner.getblock(block_hash, 1)
        block_txs = block["tx"][1:]
        batch_txids = [pool.txid(pos) for _, pos in batch]
        missing = set(batch_txids) - set(block_txs)
        extra = set(block_txs) - set(batch_txids)
        assert set(block_txs) == set(batch_txids), (
            f"side {side} block {j}: {len(missing)} planned txids not in the block, {len(extra)} txids not planned")
        assert set(block_txs) <= planned
        weight = block["weight"]
        if not (FULL_FRACTION * self.weight <= weight <= self.weight):
            raise SetupFailure(f"side {side} block {j} weighs {weight}, not full for W={self.weight}")
        leftovers = miner.getrawmempool()
        if leftovers:
            raise SetupFailure(f"side {side} block {j}: {len(leftovers)} transactions left in the mempool")

    def run_k(self, k, plan, pool, snapshot, work):
        kdir = os.path.join(work, f"k{k}")
        os.makedirs(kdir)
        rss_interval = RSS_INTERVAL_MEASURE_S if self.options.mode == "measure" else RSS_INTERVAL_S
        res = {"k": k, "blocks": {"A": k, "B": k + 1}, "lines": {}, "detail": {}, "measure_errors": [],
               "conv_s": None, "reorg_s": {}, "cpu_s": {}, "cpu_resolution_s": None, "rss_peak_kb": {},
               "rss_interval_s": rss_interval, "rss_samples": {}, "mempool_after": {}, "classes": {},
               "ua_txs": 0, "ua_bytes": 0, "exited_during_sampling": []}
        self.restore_and_start(snapshot)
        h0 = self.nodes[0].getblockcount()
        batches = {side: side_batches(plan, k, side) for side in ("A", "B")}
        manifest = []
        for side in ("A", "B"):
            for j, batch in enumerate(batches[side]):
                for name, pos in batch:
                    manifest.append({"txid": pool.txid(pos), "set": name, "side": side, "block": j, "pos": pos})
        with open(os.path.join(kdir, "manifest.json"), "w") as fh:
            json.dump(manifest, fh)
        ua = {m["txid"] for m in manifest if m["set"] == "UA"}
        a_set = {m["txid"] for m in manifest if m["set"] == "a"}
        b_set = {m["txid"] for m in manifest if m["set"] == "b"}
        planned = {m["txid"] for m in manifest}
        res["ua_txs"] = len(ua)
        res["ua_bytes"] = sum(pool.length(m["pos"]) for m in manifest if m["set"] == "UA")

        # 1. partition
        self.disconnect_nodes(*CROSS)
        wait_for(lambda: not any(peers_contain(self.nodes[a], b) for a in SIDE_NODES["A"] for b in SIDE_NODES["B"]),
                 60, "the cross link to drop")
        self.log.info(f"k={k} step 1: link 1-2 cut, no cross peer on either side")

        # 2. blocks: side A k full blocks, side B k + 1 full blocks
        for side in ("A", "B"):
            for j, batch in enumerate(batches[side]):
                self.send_and_mine(side, j, batch, pool, planned)
        tip_a = self.nodes[0].getbestblockhash()
        tip_b = self.nodes[3].getbestblockhash()
        assert_equal(self.nodes[1].getbestblockhash(), tip_a)
        assert_equal(self.nodes[2].getbestblockhash(), tip_b)
        self.log.info(f"k={k} step 2: A {k} blocks and B {k + 1} blocks mined, all full and as planned")

        # 3. before rejoining
        for i in (2, 3):
            held = set(self.nodes[i].getrawmempool()) & (ua | a_set)
            assert not held, f"node {i} holds side A transactions before rejoining: {len(held)}"
        cw_a = int(self.nodes[0].getblockheader(tip_a)["chainwork"], 16)
        cw_b = int(self.nodes[3].getblockheader(tip_b)["chainwork"], 16)
        res["chainwork"] = {"A": format(cw_a, "x"), "B": format(cw_b, "x")}
        pre_ok = cw_b > cw_a
        self.check(res, 1, pre_ok, f"chainwork B {cw_b:x} > A {cw_a:x}")

        # 4. rejoin at monotonic time r
        offsets = {i: os.path.getsize(self.nodes[i].debug_log_path) for i in range(NUM_NODES)}
        pids = {i: self.nodes[i].process.pid for i in range(NUM_NODES)}
        cpu_r = {i: cpu_seconds(pids[i])[0] for i in (0, 1)}
        sampler = RssSampler(pids, {i: self.nodes[i].debug_log_path for i in range(NUM_NODES)}, offsets,
                             rss_interval)
        assert_equal(res["rss_interval_s"], sampler.interval)  # the recorded interval is the one sampled
        self.log.info(f"k={k} rss_interval_s={res['rss_interval_s']} mode={self.options.mode}")
        r = time.monotonic()
        sampler.start()
        watch = MempoolWatch(self.nodes, ua, r) if self.options.mode == "measure" else None
        if watch is not None:
            watch.start()
        self.connect_nodes(*CROSS)

        # 5. converged at monotonic time c
        c = None
        while True:
            tips = []
            for node in self.nodes:
                try:
                    tips.append(node.getbestblockhash())
                except Exception:
                    tips.append(None)
            if all(t == tip_b for t in tips):
                c = time.monotonic()
                break
            if time.monotonic() - r > CONVERGE_LIMIT_S or any(n.process.poll() is not None for n in self.nodes):
                break
            time.sleep(0.05)
        cpu_c = {i: cpu_seconds(pids[i]) for i in (0, 1)} if c is not None else {}
        sampler.stop()
        res["exited_during_sampling"] = sorted(sampler.exited)
        res["rss_samples"] = {str(i): len(s) for i, s in sampler.samples.items()}
        res["rss_peak_kb"] = {str(i): (max(s) if s else None) for i, s in sampler.samples.items()}
        res["rss_at_pool_limit"] = rss_at_pool_limit(sampler.pool_samples)
        if self.options.mode == "measure" and k > LOSS_FREE_MAX_K and not any(res["rss_at_pool_limit"][str(i)] for i in (0, 1)):
            res["measure_errors"].append("no RSS sample with a disconnect pool at its limit on nodes 0 and 1")
        if c is not None:
            res["conv_s"] = c - r
            for i in (0, 1):
                start, end = cpu_r[i], cpu_c[i][0]
                res["cpu_s"][str(i)] = None if start is None or end is None else end - start
                res["cpu_resolution_s"] = cpu_c[i][1]
        conv_ok = c is not None and res["conv_s"] <= CONVERGE_LIMIT_S
        self.check(res, 1, pre_ok and conv_ok,
                   f"chainwork ok: {pre_ok}; all four on side B's tip within {CONVERGE_LIMIT_S} s: {conv_ok}; "
                   f"c - r = {res['conv_s']}")
        for i in (0, 1):
            seconds, err = reorg_seconds(self.nodes[i].debug_log_path, offsets[i], tip_b)
            res["reorg_s"][str(i)] = seconds
            if err:
                res["measure_errors"].append(f"node {i} reorg marker: {err}")

        # 3 (cont.) one observation per node at c + 60 s
        observe_at = (c if c is not None else time.monotonic()) + OBSERVE_DELAY_S
        time.sleep(max(0.0, observe_at - time.monotonic()))
        pools = [set(node.getrawmempool()) for node in self.nodes]
        confirmed = confirmed_txids(self.nodes[0], h0 + 1, self.nodes[0].getblockcount())
        res["mempool_after"] = {str(i): len(p) for i, p in enumerate(pools)}
        ua_expected = set(ua)
        cls = classify(ua_expected, a_set, confirmed, pools)
        union = cls["confirmed"] | cls["resident"] | cls["lost"]
        disjoint = len(cls["confirmed"]) + len(cls["resident"]) + len(cls["lost"]) == len(union)
        exhaustive = union == ua_expected
        all_pools = set().union(*pools)
        a_ok = not (a_set & all_pools) and b_set <= confirmed
        fixture = classify({FIXTURE_TXID, FIXTURE_LOST_TXID}, set(), set(), [set(), set(), {FIXTURE_TXID}, set()])
        fixture_ok = fixture["resident"] == {FIXTURE_TXID} and fixture["lost"] == {FIXTURE_LOST_TXID}
        lost_bytes = sum(pool.length(m["pos"]) for m in manifest if m["set"] == "UA" and m["txid"] in cls["lost"])
        held = {txid: sum(txid in pool for pool in pools) for txid in cls["resident"]}
        res["residency_hist"] = {str(n): sum(1 for t in ua if t not in confirmed and sum(t in p for p in pools) == n)
                                 for n in range(NUM_NODES + 1)}
        res["resident_all_four"] = sum(1 for n in held.values() if n == NUM_NODES)
        res["resident_partial"] = len(held) - res["resident_all_four"]
        with open(os.path.join(kdir, "residency.json"), "w") as fh:
            json.dump([{"txid": t, "mempools": [i for i, p in enumerate(pools) if t in p]} for t in sorted(ua)], fh)
        res["classes"] = {"confirmed": len(cls["confirmed"]), "resident": len(cls["resident"]),
                          "resident_all_four": res["resident_all_four"], "resident_partial": res["resident_partial"],
                          "lost": len(cls["lost"]), "lost_bytes": lost_bytes,
                          "a_in_mempool": len(a_set & all_pools), "b_confirmed": len(b_set & confirmed),
                          "conflicted_a": len(a_set)}
        loss_ok = not cls["lost"] or k > LOSS_FREE_MAX_K
        lost_rule = "none allowed" if k <= LOSS_FREE_MAX_K else "measured: losses beyond k = 6 accepted"
        ok3 = disjoint and exhaustive and loss_ok and a_ok and fixture_ok
        self.check(res, 3, ok3, f"confirmed {len(cls['confirmed'])}, resident {len(cls['resident'])}, "
                                f"lost {len(cls['lost'])} of {len(ua_expected)} ({lost_rule}); mempools {[len(p) for p in pools]}; disjoint {disjoint}, "
                                f"exhaustive {exhaustive}; a_i out of mempools and b_i confirmed {a_ok}; "
                                f"fixture {fixture_ok}")

        # 2. the UTXO set and height of all four nodes
        ok2, hashes, heights = utxo_convergence(self.nodes)
        self.check(res, 2, ok2, f"hash_serialized_3 {hashes}; heights {heights}")

        # 4. no crash
        counts = []
        for node in self.nodes:
            try:
                counts.append(node.getblockcount())
            except Exception as e:
                counts.append(f"error: {e}")
        crash_hits = []
        for i, node in enumerate(self.nodes):
            with open(node.debug_log_path, "rb") as fh:
                log = fh.read()
            for needle in (b"Assertion", b"bad_alloc"):
                if needle in log:
                    crash_hits.append(f"node {i}: {needle.decode()}")
        ok4 = all(isinstance(x, int) for x in counts) and not sampler.exited and not crash_hits
        self.check(res, 4, ok4, f"getblockcount {counts}; exited during sampling {sorted(sampler.exited)}; "
                                f"log hits {crash_hits}")

        if watch is not None:
            watch.finish()
            res["last_spend_s"] = {str(i): (None if t is None else round(t - r, 1)) for i, t in watch.last.items()}
            res["watch"] = {"complete": watch.complete, "error": watch.error,
                            "stable_s": WATCH_STABLE_S, "limit_s": WATCH_LIMIT_S}
            self.log.info(f"k={k} measure: seconds from the rejoin to the last side A spend per node "
                          f"{res['last_spend_s']}; watch complete {watch.complete}, error {watch.error}")
        self.stop_nodes()
        for i, node in enumerate(self.nodes):
            shutil.copy(node.debug_log_path, os.path.join(kdir, f"node{i}.debug.log"))
            if os.path.isdir(node.datadir_path):
                self.cleanup_folder(node.datadir_path)
        with open(os.path.join(kdir, "rss_samples.json"), "w") as fh:
            json.dump({str(i): rows for i, rows in sampler.pool_samples.items()}, fh, default=str)
        with open(os.path.join(kdir, "result.json"), "w") as fh:
            json.dump(res, fh, indent=1, default=str)
        if res["measure_errors"] and self.options.mode == "short":
            raise AssertionError(f"measurement failed at k={k}: {res['measure_errors']}")
        return res

    def report(self, results, work):
        for row in format_rows(results):
            self.log.info(row)
        with open(os.path.join(work, "results.json"), "w") as fh:
            json.dump({"presign": self.presign_info, "results": results}, fh, indent=1, default=str)
        failed = [f"k={r['k']} line {n}" for r in results for n, ok in sorted(r["lines"].items()) if not ok]
        failed += [f"k={r['k']} {e}" for r in results for e in r["measure_errors"]]
        if failed:
            raise AssertionError("failed: " + "; ".join(failed))
        self.log.info("all pass lines green for every depth")


if __name__ == "__main__":
    PartitionReorgTest(__file__).main()

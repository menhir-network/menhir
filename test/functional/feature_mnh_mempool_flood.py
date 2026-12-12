#!/usr/bin/env python3
"""Mempool flood against three Menhir nodes on mnhregtest (campaign A2).

Node 0 receives a scheduled flood of one-input one-output P2MR spends and mines on a fixed interval;
nodes 1 and 2 relay. Every flood transaction is pre-signed with SLH-DSA-SHA2-192s before the clock
starts. The pass lines 0 to 7 are asserted at the end, each with its numbers. Their definitions and
the measurements are in doc/menhir/mempool-flood-a2.md. Samples come from an independent sampler thread
every 30 s; a sample more than 5 s late is missed, and a missed sample fails the run.

  --mode short D = 120 s, I = 30 s, node 0 blockmaxweight 400000, every node maxmempool 5 MB
  --mode measure D = 3600 s, I = 600 s, node 0 blockmaxweight 4000000, every node maxmempool 50 MB
"""

import hashlib
import json
import math
from collections import Counter
import multiprocessing
import os
import random
import subprocess
import threading
import time
from concurrent.futures import ProcessPoolExecutor
from decimal import Decimal
from fractions import Fraction
from io import BytesIO

from test_framework.authproxy import AuthServiceProxy, JSONRPCException
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.test_framework import BitcoinTestFramework

MODES = {
    "short": {"D": 120, "I": 30, "W": 400_000, "M": 5},
    "measure": {"D": 3600, "I": 600, "W": 4_000_000, "M": 50},
}
RSS_MARGIN_MB = 100
SAMPLE_EVERY_S = 30
SAMPLE_LATE_MAX_S = 5.0  # a grid sample more than this after its schedule is missed; a missed sample fails the run
PROBE_BLOCKS = 3  # the probe blocks: probe A must be among the PROBE_BLOCKS x C transactions they hold
SIG_SIZE = 16224  # SLH-DSA-SHA2-192s signature with the DEFAULT sighash
CONTROL = bytes([0xC1])  # P2MR control block of a single leaf: leaf version 0xC0 with bit 0 set
FUNDING_VALUE = 1_000_000  # sat per funding output (0.01 BTC)
FANOUT_OUTPUTS = 1500  # funding outputs per fan-out tx, about 280 kWU, under the 400 kWU standard limit
FANOUT_FEERATE = 5  # sat/vB
CAPACITY_FEERATE = 10  # sat/vB; the count C does not depend on it
FLOOD_FEERATE = (1, 50)  # inclusive range of the flood feerates in sat/vB
PRESIGN_WORKERS = 3
PRESIGN_CHUNK = 8
PRESIGN_BUDGET_S = 3 * 3600
TIP_WAIT_S = 120
RELAY_WAIT_S = 60
OFFER_WITHIN_S = 1.0
OFFER_MIN_FRACTION = 0.95
BLOCK_WITHIN_S = 5.0


def to_sat(btc):
    return int(Decimal(str(btc)) * 100_000_000)


def ceil_div(a, b):
    return -(-a // b)


def btc_kvb_to_sat_vb_ceil(btc_per_kvb):
    """RPC feerate (BTC/kvB) to integer sat/vB, rounded up."""
    return math.ceil(Decimal(str(btc_per_kvb)) * 100_000_000 / 1000)


def ancestor_sat_vb_ceil(entry):
    """Ancestor feerate of a getrawmempool(true) entry: ancestor fee over ancestor vsize, integer sat/vB, rounded up."""
    return ceil_div(to_sat(entry["fees"]["ancestor"]), entry["ancestorsize"])


def weight_of(tx):
    return 3 * len(tx.serialize_without_witness()) + len(tx.serialize())


def vsize_of(tx):
    return ceil_div(weight_of(tx), 4)


def rss_kilobytes(pid):
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, check=True).stdout
    return int(out.strip())


def classify(records, confirmed, resident):
    """Accounting of the offers submitted so far. records: one dict per offer, with txid, accepted (node 0's RPC
    result) and reason (the RPC error message, None when accepted). confirmed: flood txids in node 0's active chain;
    resident: flood txids in node 0's mempool. An accepted txid is confirmed, resident or removed, and a txid in both
    confirmed and resident is an error; a rejected txid is in none of them. Every identity is asserted at every call."""
    results = {}
    for rec in records:
        assert_true(rec["accepted"] == (rec["reason"] is None),
                    f"offer {rec['txid']} counted as accepted={rec['accepted']} with reason {rec['reason']!r}")
        assert_true(results.setdefault(rec["txid"], rec["accepted"]) == rec["accepted"],
                    f"txid {rec['txid']} offered with two results")
    counts = {"offered": len(records), "unique": len(results), "rejected": 0, "accepted": 0,
              "confirmed": 0, "resident": 0, "removed": 0}
    assert_true(counts["offered"] == counts["unique"], f"offered {counts['offered']} != unique {counts['unique']}")
    for txid, accepted in results.items():
        if not accepted:
            counts["rejected"] += 1
            assert_true(txid not in confirmed and txid not in resident,
                        f"rejected txid {txid} is in node 0's chain or mempool")
            continue
        counts["accepted"] += 1
        in_chain, in_pool = txid in confirmed, txid in resident
        assert_true(not (in_chain and in_pool), f"txid {txid} is both confirmed and resident")
        if in_chain:
            counts["confirmed"] += 1
        elif in_pool:
            counts["resident"] += 1
        else:
            counts["removed"] += 1
    assert_true(counts["unique"] == counts["rejected"] + counts["accepted"], f"unique != rejected + accepted: {counts}")
    assert_true(counts["accepted"] == counts["confirmed"] + counts["resident"] + counts["removed"],
                f"accepted != confirmed + resident + removed: {counts}")
    return counts


def expect_assertion(fn, *args):
    """Passes when fn(*args) raises AssertionError; a bad input that the check lets through fails the check."""
    try:
        fn(*args)
    except AssertionError:
        return
    raise AssertionError(f"{fn.__name__} accepted a bad input: {args!r}")


def check_classify_fixture():
    """classify on a fixed input (one rejected, one accepted and removed, one confirmed, one resident): the expected
    counts. A txid in two sets, and a rejected txid counted as accepted, must fail."""
    records = [
        {"txid": "rej", "accepted": False, "reason": "mempool min fee not met"},
        {"txid": "gone", "accepted": True, "reason": None},
        {"txid": "conf", "accepted": True, "reason": None},
        {"txid": "res", "accepted": True, "reason": None},
    ]
    expected = {"offered": 4, "unique": 4, "rejected": 1, "accepted": 3, "confirmed": 1, "resident": 1, "removed": 1}
    counts = classify(records, {"conf"}, {"res"})
    assert_true(counts == expected, f"classification check: {counts} != {expected}")
    expect_assertion(classify, records, {"conf"}, {"conf", "res"})
    expect_assertion(classify, [{"txid": "rej", "accepted": True, "reason": "mempool min fee not met"}], set(), set())


def signed_shape(vin, vout, leaf):
    """The transaction with the witness of a signed P2MR spend: one signature, the leaf and the control block."""
    tx = CTransaction()
    tx.vin = vin
    tx.vout = vout
    witness = CTxInWitness()
    witness.scriptWitness.stack = [bytes(SIG_SIZE), leaf, CONTROL]
    tx.wit.vtxinwit = [witness]
    return tx


def unsigned_spend(prev, out_value, spk):
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(int(prev["txid"], 16), prev["vout"]))]
    tx.vout = [CTxOut(out_value, spk)]
    return tx


def flood_spend(prev, feerate, spk, leaf):
    """Unsigned one-input one-output spend paying feerate x vsize. The signature size is fixed, so the vsize of
    the signed shape is known before signing; check_signed compares it with the signed transaction."""
    vsize = vsize_of(signed_shape(unsigned_spend(prev, prev["value"], spk).vin, [CTxOut(prev["value"], spk)], leaf))
    fee = feerate * vsize
    return unsigned_spend(prev, prev["value"] - fee, spk), fee, vsize


def check_signed(hexstr, prev, fee, vsize):
    tx = CTransaction()
    tx.deserialize(BytesIO(bytes.fromhex(hexstr)))
    assert_true(len(tx.vin) == 1 and len(tx.vout) == 1, "not a one-input one-output spend")
    assert_true(vsize_of(tx) == vsize, f"vsize of the signed tx {vsize_of(tx)} != {vsize}")
    assert_true(prev["value"] - tx.vout[0].nValue == fee, "fee is not feerate x vsize")
    return tx.txid_hex, vsize_of(tx)


def rpc_prevtx(utxo):
    return {"txid": utxo["txid"], "vout": utxo["vout"], "scriptPubKey": utxo["scriptPubKey"],
            "amount": utxo["value"] / 100_000_000}


def assert_true(condition, message):
    if not condition:
        raise AssertionError(message)


def probe_feerates(verbose, block_count, weight_target):
    """Probe feerates of a getrawmempool(true) snapshot, entries in ancestor feerate order (highest first, txid as the
    tie-break). Returns ((F_rank, rank), (F_weight, position)): F_rank is the ancestor feerate of the PROBE_BLOCKS x
    block_count-th entry, the one probe A is built on (deviation 1 of the doc); F_weight is the ancestor feerate of the
    entry where the cumulative weight reaches weight_target. Positions are 1-based; both are logged at every probe."""
    order = sorted(verbose.items(), key=lambda kv: (-Fraction(to_sat(kv[1]["fees"]["ancestor"]), kv[1]["ancestorsize"]), kv[0]))
    rank = PROBE_BLOCKS * block_count
    assert_true(len(order) >= rank, f"mempool has {len(order)} entries, the probe rank is {rank}")
    by_rank = (ancestor_sat_vb_ceil(order[rank - 1][1]), rank)
    cumulative = 0
    by_weight = None
    for position, (_, entry) in enumerate(order, start=1):
        cumulative += entry["weight"]
        if cumulative >= weight_target:
            by_weight = (ancestor_sat_vb_ceil(entry), position)
            break
    assert_true(by_weight is not None, f"mempool weighs {cumulative} < {weight_target}")
    return by_rank, by_weight


def probe_report(f_rank, rank, f_weight, position):
    """The record and the log line of a probe run: F at the 3C-th entry and F at the 3W boundary, each with its 1-based
    position. Both go into the summary and into the log at every probe, so check_probe_fixture fails if one is lost."""
    record = {"F_at_3C": {"F": f_rank, "position": rank}, "F_at_3W": {"F": f_weight, "position": position}}
    line = (f"F at the 3C-th entry (position {rank}) = {f_rank} stone/vB; "
            f"F at cumulative weight 3W (position {position}) = {f_weight} stone/vB")
    return record, line


def check_probe_fixture():
    """probe_feerates on a fixed mempool: ten entries of 1000 WU and 100 vB with ancestor feerates 50, 45, 40, 38, 30,
    25, 20, 15, 10, 5 sat/vB. With C = 2 the rank is 3C = 6 (25 sat/vB, the C-th is 45); cumulative weight 3500 is
    reached at position 4 (38 sat/vB). The helper must return the 3C-th and the 3W values, which all differ."""
    rates = [50, 45, 40, 38, 30, 25, 20, 15, 10, 5]
    verbose = {f"tx{i:02d}": {"weight": 1000, "ancestorsize": 100,
                              "fees": {"ancestor": str(Decimal(rate * 100) / 100_000_000)}}
               for i, rate in enumerate(rates)}
    by_rank, by_weight = probe_feerates(verbose, 2, 3500)
    assert_true((by_rank, by_weight) == ((25, 6), (38, 4)), f"probe check: rank {by_rank}, weight {by_weight}")
    record, line = probe_report(by_rank[0], by_rank[1], by_weight[0], by_weight[1])
    assert_true(record == {"F_at_3C": {"F": 25, "position": 6}, "F_at_3W": {"F": 38, "position": 4}},
                f"probe record {record}")
    assert_true("3C-th entry (position 6) = 25 stone/vB" in line and "3W (position 4) = 38 stone/vB" in line,
                f"probe log line {line!r}")
    expect_assertion(probe_feerates, verbose, 2, 10 ** 9)  # the mempool weighs less than the target: no 3W entry


class FixtureNode:
    """Stands in for a node in a sample fixture: its active chain (one list of txids per block, the block at height h is
    blocks[h - 1]) and its mempool, both set by the fixture between two samples. Answers the reads of take_sample and
    node0_state, nothing else."""

    def __init__(self):
        self.blocks = []
        self.mempool = []

    def getblockcount(self):
        return len(self.blocks)

    def getbestblockhash(self):
        return f"{len(self.blocks) + 1:064x}"

    def getblockhash(self, height):
        return f"{height + 1:064x}"

    def getblock(self, blockhash, verbosity):
        return {"tx": self.blocks[int(blockhash, 16) - 2]}

    def getrawmempool(self):
        return list(self.mempool)

    def getmempoolinfo(self):
        return {"size": len(self.mempool), "bytes": 0, "usage": 0, "maxmempool": 5_000_000,
                "mempoolminfee": Decimal("0.00001"), "minrelaytxfee": Decimal("0.00001")}


def fixture_test():
    """The test object without a node set: take_sample and node0_state run on it with the attributes they read."""
    fx = MnhMempoolFloodTest.__new__(MnhMempoolFloodTest)
    fx.t0 = time.monotonic()
    fx.pids = [os.getpid()]
    fx.samples = []
    fx.offers = []
    fx.offers_lock = threading.Lock()
    fx.state_lock = threading.Lock()
    fx.flood_ids = {"x"}
    fx.chain_height = 0
    fx.chain_confirmed = set()
    return fx


def check_sample_fixtures():
    """take_sample on fixed states. (1) The sample time is taken once state_lock is held: a sample scheduled while another
    thread holds the lock for 5.2 s is 5.2 s late and missed; with the lock free it is on time. (2) Accounting is checked
    at every sample: at S1 x is mined and still in the mempool (confirmed and resident: invalid), at S2 it has left the
    mempool (valid). Only the per-sample check fails S1; the S2 sample alone would pass."""
    fx = fixture_test()
    node = FixtureNode()
    on_time = fx.take_sample("grid", [node], fx.elapsed())
    assert_true(not on_time["missed"] and on_time["late"] < SAMPLE_LATE_MAX_S, f"on-time sample: {on_time}")
    held = threading.Event()

    def hold_state_lock():
        with fx.state_lock:
            held.set()
            time.sleep(SAMPLE_LATE_MAX_S + 0.2)

    scheduled = fx.elapsed()
    holder = threading.Thread(target=hold_state_lock)
    holder.start()
    assert_true(held.wait(10), "the lock holder did not start")
    stalled = fx.take_sample("grid", [node], scheduled)
    holder.join()
    assert_true(stalled["missed"] and stalled["late"] > SAMPLE_LATE_MAX_S,
                f"sample behind a 5.2 s lock stall: {stalled}")

    fx = fixture_test()
    node = FixtureNode()
    fx.offers = [{"txid": "x", "accepted": True, "reason": None}]
    node.mempool = ["x"]
    fx.take_sample("t0", [node])
    node.blocks = [["x"]]  # mined and still in the mempool: confirmed and resident at once
    try:
        fx.take_sample("S1", [node])
    except AssertionError as e:
        assert_true("both confirmed and resident" in str(e), f"S1 failed for another reason: {e}")
    else:
        raise AssertionError("S1 with x both confirmed and resident passed the accounting of that sample")
    node.mempool = []  # x has left the mempool: valid again
    s2 = fx.take_sample("S2", [node])
    expected = {"offered": 1, "unique": 1, "rejected": 0, "accepted": 1, "confirmed": 1, "resident": 0, "removed": 0}
    assert_true(s2["accounting"] == expected, f"S2 accounting {s2['accounting']} != {expected}")
    assert_true([s["label"] for s in fx.samples] == ["t0", "S2"], f"samples kept: {[s['label'] for s in fx.samples]}")

def check_helper_fixtures():
    """Exercise helper retries and errors without running a node."""
    class ChangingNode(FixtureNode):
        def __init__(self, changes):
            super().__init__()
            self.changes = changes
            self.reads = 0

        def getbestblockhash(self):
            self.reads += 1
            return super().getbestblockhash()

        def getrawmempool(self):
            if len(self.blocks) < self.changes:
                self.blocks.append([])
            return super().getrawmempool()

    fx = fixture_test()
    node = ChangingNode(1)
    node.mempool = ["x"]
    assert_true(fx.node0_state(node) == (set(), {"x"}) and node.reads == 4,
                "sample did not retry after its tip changed")
    node = ChangingNode(100)
    try:
        fx.node0_state(node)
    except AssertionError as e:
        assert_true("changed its tip on every try" in str(e), str(e))
    else:
        raise AssertionError("unstable tip did not exhaust retries")
    assert_true(node.reads == 200, f"unexpected tip reads: {node.reads}")

    fx.nodes = [FixtureNode()]
    fx.nodes[0].mempool = ["x"]
    fx.miner = "fixture"
    generated = []
    def generate(node, count, address):
        assert_true(address == fx.miner, "unexpected mining address")
        hashes = []
        for _ in range(count):
            node.blocks.append([])  # x is below the miner's block minimum fee rate.
            hashes.append(node.getbestblockhash())
        generated.extend(hashes)
        return hashes

    fx.generatetoaddress = generate
    try:
        fx.clear_mempool()
    except AssertionError as e:
        assert_true("mempool not empty after 20 blocks" in str(e), str(e))
    else:
        raise AssertionError("nonempty mempool did not exhaust clearing")
    assert_true(len(generated) == 20 and fx.nodes[0].getblockcount() == 20,
                f"generated {len(generated)} blocks")
    assert_true(all(len(h) == 64 and int(h, 16) > 0 for h in generated), "invalid generated hashes")

    fx.nodes = [FixtureNode()]
    fx.generatetoaddress = lambda *args: (_ for _ in ()).throw(AssertionError("mined on empty pool"))
    assert_true(fx.clear_mempool() is None, "empty pool did not return")

    error = RuntimeError("fixture sampler error")
    fx.sampler_error = error
    try:
        fx.check_sampler()
    except RuntimeError as e:
        assert_true(e is error, "wrong sampler error")
    else:
        raise AssertionError("stored sampler error was not raised")

    fx.options = type("Options", (), {"timeout_factor": 0})()
    fx.nodes = [FixtureNode(), FixtureNode()]
    fx.nodes[1].blocks = [["x"]]
    assert_true(not fx.wait_same_tip(), "distinct tips did not time out")
    class ConvergingNode(FixtureNode):
        def __init__(self):
            super().__init__()
            self.reads = 0
            self.heights = []
            self.blocks = [[]]

        def getbestblockhash(self):
            self.reads += 1
            if self.reads == 2:
                self.blocks.append([])  # Catch up to the leading node.
            self.heights.append(self.getblockcount())
            assert_true(self.heights == sorted(self.heights), "converging node height decreased")
            return super().getbestblockhash()

    node = ConvergingNode()
    fx.nodes[0].blocks = [[], []]
    fx.nodes[1] = node
    fx.options.timeout_factor = 1
    assert_true(fx.wait_same_tip() and node.reads == 2, "distinct tips did not converge")
    assert_true(node.heights == [1, 2], f"unexpected convergence heights: {node.heights}")
    tip = node.getbestblockhash()
    assert_true(len(tip) == 64 and all(c in "0123456789abcdef" for c in tip)
                and tip == fx.nodes[0].getbestblockhash(), "invalid converged tip")


def _sign_chunk(url, seckey, jobs):
    """Worker process: signs each (unsigned hex, prevtx) with signrawtransactionwithkey on the node at url."""
    proxy = AuthServiceProxy(url)
    signed = []
    for unsigned_hex, prevtx in jobs:
        res = proxy.signrawtransactionwithkey(unsigned_hex, [f"slh:{seckey}"], [prevtx], "DEFAULT")
        assert_true(res["complete"], f"signing incomplete: {res.get('errors')}")
        signed.append(res["hex"])
    return signed


class MnhMempoolFloodTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [[], [], []]

    def add_options(self, parser):
        parser.add_argument("--seed", dest="seed", type=int, default=1,
                            help="seed of the keys and of the flood feerates (default: %(default)s)")
        parser.add_argument("--mode", dest="mode", choices=sorted(MODES), default="short",
                            help="short (test suite) or measure (one host, once) (default: %(default)s)")

    def setup_nodes(self):
        p = MODES[self.options.mode]
        # The 5 MB short-mode pool requires the upstream 101 kB cluster cap.
        cluster_override = ["-limitclustersize=101"] if p["M"] == 5 else []
        self.extra_args = [
            [f"-maxmempool={p['M']}", *cluster_override, f"-blockmaxweight={p['W']}"],
            [f"-maxmempool={p['M']}", *cluster_override],
            [f"-maxmempool={p['M']}", *cluster_override],
        ]
        super().setup_nodes()

    def run_test(self):
        check_classify_fixture()
        check_probe_fixture()
        check_sample_fixtures()
        check_helper_fixtures()
        self.p = MODES[self.options.mode]
        node0 = self.nodes[0]
        self.url = node0.url
        key_seed = hashlib.shake_256(f"seed {self.options.seed}".encode()).digest(72).hex()
        self.key = node0.createslhdsakey(key_seed)
        self.miner = self.key["address"]
        self.spk = bytes.fromhex(self.key["scriptPubKey"])
        self.leaf = bytes.fromhex(self.key["leaf_script"])
        self.summary = {"mode": self.options.mode, "seed": self.options.seed, "D": self.p["D"], "I": self.p["I"],
                        "W": self.p["W"], "M": self.p["M"]}
        self.samples = []
        self.offers = []
        self.offers_lock = threading.Lock()
        self.state_lock = threading.Lock()
        self.stop = threading.Event()
        self.sampler_error = None
        self.t0 = None

        flood_probe = {"txid": "00" * 32, "vout": 0, "value": FUNDING_VALUE, "scriptPubKey": self.key["scriptPubKey"]}
        self.flood_weight = weight_of(signed_shape(unsigned_spend(flood_probe, 1, self.spk).vin,
                                                   [CTxOut(1, self.spk)], self.leaf))
        self.summary["flood_tx_weight"] = self.flood_weight

        self.log.info("Mature coinbases, then fund the capacity probes (more than W of the flood shape)")
        self.generatetoaddress(node0, COINBASE_MATURITY + 1, self.miner)
        capacity_count = self.p["W"] // self.flood_weight + 2
        capacity_funds = self.fan_out(self.coinbase_utxo(1), capacity_count)
        self.generatetoaddress(node0, 1, self.miner)

        self.log.info("Capacity: pre-sign %d flood-shape spends, load them into node 0, count the template", capacity_count)
        capacity = self.measure_capacity(capacity_funds)
        self.summary["C"] = capacity["C"]
        self.summary["capacity_sign_s_per_tx"] = round(capacity["sign_s_per_tx"], 4)
        self.log.info("C = %d transactions per block (template of %d weight-limited txs)", capacity["C"], self.p["W"])
        self.clear_mempool()
        self.generatetoaddress(node0, COINBASE_MATURITY, self.miner)

        C = capacity["C"]
        N = (10 * C * self.p["D"]) // self.p["I"]
        self.N = N
        self.summary["N"] = N
        k2 = ceil_div(N + 2, FANOUT_OUTPUTS)
        self.log.info("Flood funding: N + 2 = %d outputs in %d fan-out txs", N + 2, k2)
        funds, remaining = [], N + 2
        for height in range(2, 2 + k2):
            n_out = min(FANOUT_OUTPUTS, remaining)
            remaining -= n_out
            funds += self.fan_out(self.coinbase_utxo(height), n_out)
        self.generatetoaddress(node0, 1, self.miner)
        assert_true(not node0.getrawmempool(), "funding is not all mined")

        self.log.info("Pre-sign the N = %d flood transactions before the clock starts", N)
        flood = self.presign_flood(funds[:N])
        self.summary["presign_s"] = round(self.summary["presign_s"], 1)

        self.log.info("Baseline RSS: after funding is mined, before any flood transaction is loaded")
        self.pids = [node.process.pid for node in self.nodes]
        self.baseline = {i: rss_kilobytes(pid) * 1024 for i, pid in enumerate(self.pids)}
        self.summary["baseline_rss_mb"] = {i: round(v / 1e6, 1) for i, v in self.baseline.items()}
        self.summary["loadavg_at_start"] = [round(x, 2) for x in os.getloadavg()]
        H0 = node0.getblockcount()
        self.chain_height = H0  # node 0's active chain is scanned from H0 + 1 on, at every sample
        self.chain_confirmed = set()
        self.flood_ids = {item["txid"] for item in flood}
        self.t0 = time.monotonic()
        self.take_sample("t0", self.nodes)
        self.sampler_thread = threading.Thread(target=self.sampler, name="sampler", daemon=True)
        self.sampler_thread.start()

        self.log.info("Flood: %d offers over %d s, a block every %d s, a sample every %d s by the sampler thread",
                      N, self.p["D"], self.p["I"], SAMPLE_EVERY_S)
        blocks = self.flood(flood)
        self.summary["flood_end_s"] = round(self.elapsed(), 2)

        same_s1 = self.wait_same_tip()
        s1 = self.take_sample("S1", self.nodes)
        self.check_sampler()
        verbose = node0.getrawmempool(True)
        depth_entries = list(verbose.values())  # the depth check input, asserted as the mempool at S1
        depth_weight = sum(entry["weight"] for entry in depth_entries)
        self.summary["depth_weight_S1"] = depth_weight
        assert_true(depth_weight >= 3 * self.p["W"],
                    f"line 6 red: node 0 mempool at S1 weighs {depth_weight} < 3 x W = {3 * self.p['W']}")

        self.log.info("Probes: F from the S1 mempool, then A = F + 1 and B = mempoolminfee + 1")
        (f_rank, rank), (f_weight, position) = probe_feerates(verbose, C, 3 * self.p["W"])
        record, line = probe_report(f_rank, rank, f_weight, position)
        self.summary.update(record)
        self.log.info("%s", line)
        minfee_rate = btc_kvb_to_sat_vb_ceil(node0.getmempoolinfo()["mempoolminfee"])
        # The spec puts F at cumulative weight 3 x W. The three probe blocks mine 3 x C transactions (C = 23 per block
        # here: 8000 WU are reserved for the coinbase), so probe A at F + 1 from the 3 x W boundary is not always among
        # them. F is therefore the rate of the 3 x C-th entry, the last one the probe blocks can hold. The value at 3 x W
        # is kept in the summary for comparison (deviation 1 of the doc).
        rate_a = f_rank + 1
        rate_b = minfee_rate + 1
        self.summary["probe_rates"] = {"A": rate_a, "B": rate_b, "F_at_3C": f_rank, "F_at_3W": f_weight,
                                       "mempoolminfee_ceil_sat_vb": minfee_rate}
        probe_a = self.sign_single(funds[N], rate_a)
        probe_b = self.sign_single(funds[N + 1], rate_b)
        self.summary["probe_sign_s"] = {"A": round(probe_a["sign_s"], 3), "B": round(probe_b["sign_s"], 3)}
        failures = []
        a_accepted = b_accepted = False
        try:
            assert_true(node0.sendrawtransaction(probe_a["hex"]) == probe_a["txid"], "probe A txid mismatch")
            a_accepted = True
        except JSONRPCException as e:
            failures.append(f"probe A rejected by node 0: {e.error.get('message')}")
        try:
            t_b = self.elapsed()
            assert_true(node0.sendrawtransaction(probe_b["hex"]) == probe_b["txid"], "probe B txid mismatch")
            b_accepted = True
        except JSONRPCException as e:
            failures.append(f"probe B rejected by node 0: {e.error.get('message')}")
        relay_b = {}
        if b_accepted:
            relay_b = self.wait_relay(probe_b["txid"], t_b)
            missing = [i for i in range(len(self.nodes)) if i not in relay_b]
            if missing:
                failures.append(f"probe B not in the mempool of node(s) {missing} within {RELAY_WAIT_S} s")
        self.summary["probe_B_relay_s"] = relay_b

        probe_blocks = [self.generatetoaddress(node0, 1, self.miner, sync_fun=lambda: None)[0] for _ in range(3)]
        same_s2 = self.wait_same_tip()
        s2 = self.take_sample("S2", self.nodes)
        self.stop.set()
        self.sampler_thread.join(timeout=120)
        assert_true(not self.sampler_thread.is_alive(), "the sampler thread did not stop after S2")
        self.check_sampler()
        confirmed_a = {}
        for i, node in enumerate(self.nodes):
            try:
                confirmed_a[i] = any(probe_a["txid"] in node.getblock(h, 1)["tx"] for h in probe_blocks)
            except JSONRPCException:
                confirmed_a[i] = False
        self.summary["probe_A_confirmed"] = confirmed_a
        if a_accepted and not all(confirmed_a.values()):
            missing = [i for i, ok in confirmed_a.items() if not ok]
            failures.append(f"probe A not confirmed in the 3 probe blocks on node(s) {missing}")

        self.log.info("Final accounting: the S2 sample (every sample carries its own accounting, checked as it is taken)")
        counts = s2["accounting"]
        self.summary["accounting"] = counts
        self.summary["reject_reasons"] = dict(Counter(o["reason"] for o in self.offers if not o["accepted"]))

        results = self.pass_lines(self.offers, blocks, N, s1, s2, same_s1, same_s2, counts, failures, probe_a)
        grid = [s for s in self.samples if s["label"] == "grid"]
        missed = [(s["scheduled"], s["late"]) for s in grid if s["missed"]]
        self.summary["sampling"] = {"grid_samples": len(grid), "worst_late_s": max((s["late"] for s in grid), default=None),
                                    "missed": missed}
        self.log.info("RESULT %s", json.dumps(self.summary, indent=1, default=str))
        messages = [f"line {n} red: {results[n][1]}" for n in range(8) if not results[n][0]]
        if missed:
            messages.append(f"sampling red: {len(missed)} grid sample(s) more than {SAMPLE_LATE_MAX_S} s after their "
                            f"schedule, (scheduled s, late s) = {missed}")
        if messages:
            raise AssertionError("; ".join(messages))

    def elapsed(self):
        return time.monotonic() - self.t0

    def coinbase_utxo(self, height):
        node0 = self.nodes[0]
        cb = node0.getblock(node0.getblockhash(height), 2)["tx"][0]
        out = cb["vout"][0]
        return {"txid": cb["txid"], "vout": 0, "value": to_sat(out["value"]), "scriptPubKey": out["scriptPubKey"]["hex"]}

    def fan_out(self, coinbase, n_outputs):
        """Fan-out spend of one mature coinbase into n_outputs P2MR funding outputs and one change output."""
        node0 = self.nodes[0]
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(coinbase["txid"], 16), coinbase["vout"]))]
        tx.vout = [CTxOut(FUNDING_VALUE, self.spk) for _ in range(n_outputs)] + [CTxOut(0, self.spk)]
        vsize = vsize_of(signed_shape(tx.vin, tx.vout, self.leaf))
        fee = FANOUT_FEERATE * vsize
        tx.vout[-1].nValue = coinbase["value"] - n_outputs * FUNDING_VALUE - fee
        assert_true(tx.vout[-1].nValue > 0, "coinbase too small for the fan-out")
        res = node0.signrawtransactionwithkey(tx.serialize_without_witness().hex(), [f"slh:{self.key['seckey']}"],
                                              [rpc_prevtx(coinbase)], "DEFAULT")
        assert_true(res["complete"], f"fan-out signing incomplete: {res.get('errors')}")
        txid = node0.sendrawtransaction(res["hex"])
        return [{"txid": txid, "vout": i, "value": FUNDING_VALUE, "scriptPubKey": self.key["scriptPubKey"]}
                for i in range(n_outputs)]

    def presign(self, items):
        """Signs (unsigned hex, prevtx) items in PRESIGN_WORKERS worker processes, returns the signed hex in order."""
        chunks = [items[i:i + PRESIGN_CHUNK] for i in range(0, len(items), PRESIGN_CHUNK)]
        ctx = multiprocessing.get_context("spawn")
        with ProcessPoolExecutor(max_workers=PRESIGN_WORKERS, mp_context=ctx) as pool:
            parts = list(pool.map(_sign_chunk, [self.url] * len(chunks), [self.key["seckey"]] * len(chunks), chunks))
        return [h for part in parts for h in part]

    def measure_capacity(self, funds):
        node0 = self.nodes[0]
        items = []
        for f in funds:
            tx, _, _ = flood_spend(f, CAPACITY_FEERATE, self.spk, self.leaf)
            items.append((tx.serialize_without_witness().hex(), rpc_prevtx(f)))
        t = time.monotonic()
        signed = self.presign(items)
        sign_s_per_tx = (time.monotonic() - t) / len(items)
        self.per_sig = sign_s_per_tx
        for hexstr in signed:
            node0.sendrawtransaction(hexstr)
        weight = sum(entry["weight"] for entry in node0.getrawmempool(True).values())
        assert_true(weight > self.p["W"], f"capacity mempool {weight} WU is not above W = {self.p['W']}")
        template = node0.getblocktemplate({"rules": ["segwit"]})
        count = len(template["transactions"])
        assert_true(count >= 1, "empty block template")
        return {"C": count, "mempool_weight": weight, "sign_s_per_tx": sign_s_per_tx}

    def clear_mempool(self):
        node0 = self.nodes[0]
        for _ in range(20):
            if not node0.getrawmempool():
                return
            self.generatetoaddress(node0, 1, self.miner)
        raise AssertionError("mempool not empty after 20 blocks")

    def presign_flood(self, funds):
        rng = random.Random(self.options.seed)
        feerates = [rng.randint(*FLOOD_FEERATE) for _ in funds]
        items, meta = [], []
        for prev, feerate in zip(funds, feerates):
            tx, fee, vsize = flood_spend(prev, feerate, self.spk, self.leaf)
            items.append((tx.serialize_without_witness().hex(), rpc_prevtx(prev)))
            meta.append((prev, feerate, fee, vsize))
        projected = len(items) * self.per_sig  # wall-clock seconds per transaction, workers included
        self.summary["presign_projected_s"] = round(projected, 1)
        assert_true(projected <= PRESIGN_BUDGET_S,
                    f"pre-signing would take {projected / 3600:.2f} h > 3 h: stop before flooding")
        t = time.monotonic()
        signed = self.presign(items)
        self.summary["presign_s"] = time.monotonic() - t
        flood = []
        for k, (hexstr, (prev, feerate, fee, vsize)) in enumerate(zip(signed, meta)):
            txid, signed_vsize = check_signed(hexstr, prev, fee, vsize)
            flood.append({"k": k, "txid": txid, "hex": hexstr, "feerate": feerate, "fee": fee, "vsize": signed_vsize})
        return flood

    def sign_single(self, prev, feerate):
        tx, fee, vsize = flood_spend(prev, feerate, self.spk, self.leaf)
        node0 = self.nodes[0]
        t = time.monotonic()
        res = node0.signrawtransactionwithkey(tx.serialize_without_witness().hex(), [f"slh:{self.key['seckey']}"],
                                              [rpc_prevtx(prev)], "DEFAULT")
        sign_s = time.monotonic() - t
        assert_true(res["complete"], f"probe signing incomplete: {res.get('errors')}")
        txid, signed_vsize = check_signed(res["hex"], prev, fee, vsize)
        return {"txid": txid, "hex": res["hex"], "feerate": feerate, "fee": fee, "vsize": signed_vsize, "sign_s": sign_s}

    def take_sample(self, label, rpc, scheduled=None):
        """One sample: RSS, getmempoolinfo, tip and height of each node, read through rpc (one connection per node and
        thread), then the accounting of the offers submitted so far against node 0's chain and mempool, read at the same
        time. The sample time is taken once state_lock is held, when the reads start: a sample held up by another one,
        or by a stalled read, is late. A grid sample carries its schedule and is missed when it is more than
        SAMPLE_LATE_MAX_S late."""
        with self.state_lock:
            requested = self.elapsed()
            with self.offers_lock:
                records = list(self.offers)  # taken before the node is read: every record was accepted before this
            rows = []
            for i, node in enumerate(rpc):
                info = node.getmempoolinfo()
                rows.append({
                    "node": i,
                    "rss_bytes": rss_kilobytes(self.pids[i]) * 1024,
                    "size": info["size"],
                    "bytes": info["bytes"],
                    "usage": info["usage"],
                    "maxmempool": info["maxmempool"],
                    "mempoolminfee": str(info["mempoolminfee"]),
                    "minrelaytxfee": str(info["minrelaytxfee"]),
                    "tip": node.getbestblockhash(),
                    "height": node.getblockcount(),
                })
            confirmed, resident = self.node0_state(rpc[0])
            snap = {"label": label, "t": round(requested, 3), "nodes": rows,
                    "accounting": classify(records, confirmed, resident)}
            if scheduled is not None:
                late = requested - scheduled
                snap.update({"scheduled": scheduled, "late": round(late, 3), "missed": late > SAMPLE_LATE_MAX_S})
            self.samples.append(snap)
        return snap

    def node0_state(self, node):
        """Flood txids of node 0 in its active chain (scanned incrementally from H0 + 1) and in its mempool, at one
        state: the height and tip are read before and after the mempool, and the read repeats when a block came in
        between, so both sets describe the same tip."""
        for _ in range(100):
            before = (node.getblockcount(), node.getbestblockhash())
            pool = set(node.getrawmempool())
            if (node.getblockcount(), node.getbestblockhash()) == before:
                break
        else:
            raise AssertionError("node 0 changed its tip on every try of a sample")
        height = before[0]
        for h in range(self.chain_height + 1, height + 1):
            block = node.getblock(node.getblockhash(h), 1)
            self.chain_confirmed.update(t for t in block["tx"] if t in self.flood_ids)
        self.chain_height = height
        return self.chain_confirmed, pool & self.flood_ids

    def sampler(self):
        """Independent sampler on its own RPC connections: grid samples at t0 + k x SAMPLE_EVERY_S (k = 1, 2, ...) until
        stop is set. Its error, if any, is raised by the main thread."""
        rpc = [AuthServiceProxy(node.url) for node in self.nodes]
        try:
            k = 1
            while True:
                scheduled = k * SAMPLE_EVERY_S
                if self.stop.wait(max(0.0, self.t0 + scheduled - time.monotonic())):
                    return
                self.take_sample("grid", rpc, scheduled)
                k += 1
        except BaseException as e:  # noqa: BLE001 - handed to the main thread, which raises it
            self.sampler_error = e

    def check_sampler(self):
        if self.sampler_error is not None:
            raise self.sampler_error

    def wait_same_tip(self):
        stop = time.monotonic() + TIP_WAIT_S * self.options.timeout_factor
        while True:
            if len({node.getbestblockhash() for node in self.nodes}) == 1:
                return True
            if time.monotonic() > stop:
                return False
            time.sleep(0.1)

    def wait_relay(self, txid, t_sent):
        stop = time.monotonic() + RELAY_WAIT_S
        seen = {}
        while len(seen) < len(self.nodes) and time.monotonic() < stop:
            for i, node in enumerate(self.nodes):
                if i not in seen and txid in node.getrawmempool():
                    seen[i] = round(self.elapsed() - t_sent, 3)
            time.sleep(0.1)
        return seen

    def submit_offer(self, flood, k, deadline):
        item = flood[k]
        t_sub = self.elapsed()
        try:
            txid = self.nodes[0].sendrawtransaction(item["hex"])
            assert_true(txid == item["txid"], f"offer {k}: txid {txid} != {item['txid']}")
            accepted, reason = True, None
        except JSONRPCException as e:
            accepted = False
            reason = e.error.get("message") if isinstance(e.error, dict) else None
            reason = reason or str(e.error)
        rec = {"k": k, "txid": item["txid"], "deadline": round(deadline, 3), "submit": round(t_sub, 3),
               "lateness": round(t_sub - deadline, 3), "accepted": accepted, "reason": reason}
        with self.offers_lock:
            self.offers.append(rec)
        return rec

    def mine_block(self, j, scheduled):
        start = self.elapsed()
        hashes = self.generatetoaddress(self.nodes[0], 1, self.miner, sync_fun=lambda: None)
        done = self.elapsed()
        return {"j": j, "scheduled": scheduled, "start": round(start, 3), "done": round(done, 3),
                "lateness": round(done - scheduled, 3), "hash": hashes[0]}

    def flood(self, flood):
        """Offers and flood blocks on the monotonic clock: offer k at t0 + k x D / N, flood block j at t0 + j x I."""
        D, I, N = self.p["D"], self.p["I"], len(flood)
        assert_true(D % I == 0, "D must be a multiple of I")
        nblocks = D // I
        blocks = []
        k, j = 0, 1
        while k < N or j <= nblocks:
            self.check_sampler()
            now = self.elapsed()
            t_offer = k * D / N if k < N else math.inf
            t_block = j * I if j <= nblocks else math.inf
            if min(t_offer, t_block) > now:
                time.sleep(min(min(t_offer, t_block) - now, 0.5))
                continue
            if t_offer <= t_block:
                self.submit_offer(flood, k, t_offer)
                k += 1
            else:
                blocks.append(self.mine_block(j, j * I))
                j += 1
        return blocks

    def pass_lines(self, offers, blocks, N, s1, s2, same_s1, same_s2, counts, failures, probe_a):
        M, W = self.p["M"], self.p["W"]
        results = {}
        within = sum(1 for o in offers if o["lateness"] <= OFFER_WITHIN_S)
        worst_offer = max(o["lateness"] for o in offers)
        worst_block = max(b["lateness"] for b in blocks)
        span = blocks[-1]["done"]
        ok0 = len(offers) == N and within / N >= OFFER_MIN_FRACTION and worst_block <= BLOCK_WITHIN_S
        results[0] = (ok0, f"offers {len(offers)}/{N}, {100 * within / N:.2f} % within {OFFER_WITHIN_S} s, "
                           f"worst offer lateness {worst_offer:.3f} s, worst block lateness {worst_block:.3f} s, "
                           f"flood span {span:.1f} s of {self.p['D']} s")
        self.summary["schedule"] = {"offers": len(offers), "within_1s_fraction": round(within / N, 4),
                                    "worst_offer_lateness_s": worst_offer, "worst_block_lateness_s": worst_block,
                                    "flood_span_s": span, "blocks": blocks}

        growth = max((row["rss_bytes"] - self.baseline[row["node"]], row["node"], snap["label"])
                     for snap in self.samples for row in snap["nodes"])
        limit = (M + RSS_MARGIN_MB) * 1_000_000
        results[1] = (growth[0] < limit, f"worst RSS growth {growth[0] / 1e6:.1f} MB on node {growth[1]} at "
                                         f"{growth[2]}, limit {limit / 1e6:.0f} MB")
        bad_bound = [(snap["label"], row["node"]) for snap in self.samples for row in snap["nodes"]
                     if row["maxmempool"] != M * 1_000_000 or row["usage"] > row["maxmempool"]]
        results[2] = (not bad_bound, f"maxmempool {M * 1_000_000} on every node; samples over the bound: {bad_bound}")

        floor_above = [snap["label"] for snap in self.samples for row in snap["nodes"]
                       if row["node"] == 0 and Decimal(row["mempoolminfee"]) > Decimal(row["minrelaytxfee"])]
        results[3] = (counts["removed"] > 0 and bool(floor_above),
                      f"removed {counts['removed']}, node 0 mempoolminfee above minrelay in samples {floor_above[:3]}")

        logs = {}
        for i, node in enumerate(self.nodes):
            text = node.debug_log_path.read_text(errors="replace")
            logs[i] = {"Assertion": "Assertion" in text, "bad_alloc": "bad_alloc" in text}
        ok4 = not any(v for d in logs.values() for v in d.values())
        results[4] = (ok4, f"getblockcount answered on all nodes at S2; debug.log markers {logs}")

        ok5 = same_s1 and same_s2 and all(len({row["tip"] for row in snap["nodes"]}) == 1 for snap in (s1, s2))
        results[5] = (ok5, f"same tip at S1 {same_s1}, at S2 {same_s2}; S2 tips {[row['tip'][:12] for row in s2['nodes']]}")

        results[6] = (True, f"S1 depth weight {self.summary['depth_weight_S1']} >= 3 x W = {3 * W}")

        probe_ok = (not failures) and probe_a["txid"] is not None
        results[7] = (probe_ok, f"A {'accepted' if probe_a and not failures else 'see failures'}; "
                                f"rates {self.summary['probe_rates']}; failures {failures}")
        self.summary["pass_lines"] = {n: {"ok": results[n][0], "detail": results[n][1]} for n in range(8)}
        return results


if __name__ == '__main__':
    MnhMempoolFloodTest(__file__).main()

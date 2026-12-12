#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Wallet at scale on mnhregtest: 5,000 keys, 20,000 incoming payments, 1,000 signed sends, backup and restore.

Node 0 funds and mines. Node 1 holds the wallet under test, the descriptor wallet "scale". Node 2 is the restore target
and stays apart from the network until step 8, so both restores are made at the same tip.

Keys: key i is the createslhdsakey template of the 72-byte seed SHAKE-256(" key" || seed as 8 bytes big-endian
|| i as 4 bytes big-endian). Each key is imported as mr(slh(SECRET)); key material is never printed.
Amounts: random.Random(seed).randint(1000000, 100000000), in satoshi, drawn round by round (round 0 for keys 0..K-1,
then round 1...). Input choice is deterministic: the incoming outputs of non-reserved keys, sorted by (txid, vout).
Fee rate 1 sat/vB. A send pays the sum of its inputs minus FEE_BUDGET_PER_INPUT per input to a fixed external P2MR
address; the change goes to a fixed address of "scale".

--short runs 100 keys, 400 payments and 20 sends. Every count is asserted in both forms.
"""

import hashlib
import json
import math
import os
import random
import subprocess
import threading
import time

from test_framework.test_framework import BitcoinTestFramework

COIN = 100_000_000
PAYMENT_MIN = 1_000_000
PAYMENT_MAX = 100_000_000
OUTPUTS_PER_KEY = 4
FEE_RATE = 1
FEE_BUDGET_PER_INPUT = 10_000
SEND_INPUT_COUNTS = (1, 2, 5, 10)
MAX_CONF_BLOCKS = 10
RSS_PERIOD = 5
FIXTURES = ("missing-reserved", "stale-restore", "swap-restore", "swap-rescan", "pending-payment")
FULL = {"keys": 5000, "timing_batches": (1, 100, 1000), "timing_group": 1000, "reserved": 100,
        "sends_per_count": 250, "pay_batch": 500, "send_chunk": 25}
SHORT = {"keys": 100, "timing_batches": (1, 10, 20), "timing_group": 20, "reserved": 2,
         "sends_per_count": 5, "pay_batch": 50, "send_chunk": 5}


def key_seed(seed, index):
    material = b"MNH-57.7 key" + seed.to_bytes(8, "big") + index.to_bytes(4, "big")
    return hashlib.shake_256(material).digest(72).hex()


def sat_str(sat):
    assert sat > 0, "amounts are positive"
    return f"{sat // COIN}.{sat % COIN:08d}"


def to_sat(amount):
    return round(amount * COIN)


def chunks(seq, size):
    for start in range(0, len(seq), size):
        yield seq[start:start + size]


def stats(values):
    """Nearest-rank percentiles: the p-th percentile is the value at rank ceil(p * n) of the sorted values."""
    ordered = sorted(values)
    assert ordered, "statistics need samples"

    def rank(p):
        return ordered[max(1, math.ceil(p * len(ordered))) - 1]

    return {"n": len(ordered), "median": rank(0.5), "p90": rank(0.9)}


def cpu_seconds(text):
    """ps -o time= prints [[hh:]mm:]ss.hh; a day count would be a change of format, and the assert says so."""
    assert "-" not in text, f"unexpected ps time format: {text}"
    total = 0.0
    for part in text.strip().split(":"):
        total = total * 60 + float(part)
    return total


def ps_value(pid, field):
    return subprocess.run(["ps", "-o", f"{field}=", "-p", str(pid)], capture_output=True, text=True,
                          check=True).stdout.strip()


def outpoint(utxo):
    return (utxo["txid"], utxo["vout"], to_sat(utxo["amount"]), utxo["address"])


def swapped(utxos, replacement):
    """Negative control: one outpoint replaced by another real outpoint, so the set keeps its size."""
    victim = min(utxos)
    return (utxos - {victim}) | {replacement}


class Key:
    """A workload key: the node's SLH-DSA template for its seed and the descriptor that imports it."""

    def __init__(self, index, info, desc):
        self.index = index
        self.address = info["address"]
        self.script_pubkey = info["scriptPubKey"]
        self.desc = desc


class RssSampler:
    """Resident set size of a node process every RSS_PERIOD seconds, from a thread that is joined on stop()."""

    def __init__(self, pid):
        self.pid = pid
        self.samples = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._t0 = time.monotonic()

    def start(self):
        self._thread.start()

    def _run(self):
        while True:
            self.samples.append((round(time.monotonic() - self._t0, 1), int(ps_value(self.pid, "rss"))))
            if self._stop.wait(RSS_PERIOD):
                return

    def stop(self):
        self._stop.set()
        self._thread.join()
        return [kb for _, kb in self.samples]


class WalletScaleTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 3
        # A full wallet (5,000 descriptors) takes longer than the default RPC client timeout (30 s) to load and rescan.
        self.rpc_timeout = 1200

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def add_options(self, parser):
        parser.add_argument("--seed", type=int, default=1, help="workload seed, 0 <= seed < 2**64 (default: 1)")
        parser.add_argument("--short", action="store_true",
                            help="100 keys, 400 payments and 20 sends instead of 5,000, 20,000 and 1,000")
        parser.add_argument("--fixture", choices=FIXTURES,
                            help="negative control: the run must fail at the assertion the fixture is for")

    def setup_network(self):
        self.setup_nodes()
        # Node 2 stays apart until step 8 (the stale fixture connects it once, before step 4).
        self.connect_nodes(1, 0)
        self.converge(self.nodes[:2])

    def converge(self, nodes):
        self.sync_blocks(nodes)
        self.sync_mempools(nodes)

    def load(self, label):
        load = os.getloadavg()[0]
        self.M["load_1min"][label] = round(load, 2)
        self.log.info("load average (1 min) at %s: %.2f", label, load)

    def mine_one(self):
        self.nodes[0].generatetoaddress(1, self.miner.address, called_by_framework=True)

    def make_key(self, index):
        info = self.nodes[2].createslhdsakey(key_seed(self.seed, index))
        secret_text = f"mr(slh({info['seckey']}))"
        checksum = self.nodes[2].getdescriptorinfo(secret_text)["checksum"]
        return Key(index, info, f"{secret_text}#{checksum}")

    def run_test(self):
        n0, n1, n2 = self.nodes
        self.p = SHORT if self.options.short else FULL
        self.seed = self.options.seed
        assert 0 <= self.seed < 2**64, "the seed is 8 bytes"
        self.fixture = self.options.fixture
        K, R = self.p["keys"], self.p["reserved"]
        self.M = {"mode": "short" if self.options.short else "full", "seed": self.seed, "fixture": self.fixture,
                  "keys": K, "reserved": R, "load_1min": {}, "backup": {}, "restore": {}, "sends": {}}
        self.load("start")

        self.log.info("Step 0: %d scale keys (%d reserved), fresh, external, miner and change keys", K, R)
        self.keys = [self.make_key(i) for i in range(K)]
        self.fresh = self.make_key(K)
        self.external = self.make_key(K + 1)
        self.miner = self.make_key(K + 2)
        self.external_addr = self.external.address
        self.by_address = {k.address: k for k in self.keys}
        self.by_script = {k.script_pubkey: k for k in self.keys}
        self.reserved = list(range(K - R, K))
        self.spend_index = K - R
        self.owned_index = K - 1
        self.change_addr = self.keys[0].address
        assert len(self.keys) == K and len(self.reserved) == R

        n0.createwallet(wallet_name="funder", blank=True)
        self.funder = n0.get_wallet_rpc("funder")
        res = self.funder.importdescriptors([{"desc": self.miner.desc, "timestamp": "now"}])
        assert all(r["success"] for r in res), "the funder imports its miner key"
        n1.createwallet(wallet_name="scale", blank=True)
        self.scale = n1.get_wallet_rpc("scale")

        self.log.info("Step 1: import the keys: timing groups, then the remaining keys with the best batch size")
        self.load("step 1")
        self.import_keys()

        self.log.info("Step 2: incoming payments, %d outputs", K * OUTPUTS_PER_KEY)
        self.load("step 2")
        self.payments()

        self.log.info("Step 3: reserved keys hold a confirmed unspent output before the first backup")
        self.assert_reserved_unspent("step 3")

        self.log.info("Step 5: backup X before the sends")
        x_path = self.backup(self.scale, "X")

        self.load("step 4")
        self.log.info("Step 4: %d signed sends, input counts %s", sum(self.p["sends_per_count"] for _ in SEND_INPUT_COUNTS), SEND_INPUT_COUNTS)
        if self.fixture == "stale-restore":
            self.connect_nodes(2, 1)
            self.converge(self.nodes)
            self.disconnect_nodes(2, 1)
        reserved = set(self.reserved)
        self.pool = sorted((u for u in self.incoming if u["index"] not in reserved), key=lambda u: (u["txid"], u["vout"]))
        self.ptr = 0
        for k in SEND_INPUT_COUNTS:
            self.send_group(k, self.p["sends_per_count"])
        assert self.ptr == sum(k * self.p["sends_per_count"] for k in SEND_INPUT_COUNTS), "A7: step 4: the planned inputs were all spent"
        self.assert_reserved_unspent("step 4")

        self.log.info("Step 5: backup Y after the sends")
        self.converge([n0, n1])
        y_path = self.backup(self.scale, "Y")

        self.load("step 6")
        self.log.info("Step 6: reference snapshot of scale, nothing is mined until step 8 ends")
        self.converge([n0, n1])
        snap = self.snapshot(self.scale, descriptors=True)
        assert len(snap["descriptors"]) == K, "A7: step 6: scale lists every imported key"

        self.load("step 7")
        self.log.info("Step 7: rescanblockchain from 0 on scale")
        t0 = time.perf_counter()
        res = self.scale.rescanblockchain(0)
        seconds = time.perf_counter() - t0
        blocks = res["stop_height"] - res["start_height"] + 1
        self.M["rescan"] = {"seconds": round(seconds, 3), "blocks": blocks, "blocks_per_second": round(blocks / seconds, 2)}
        self.compare("step 7: scale after rescan", self.scale, snap,
                     swap=self.pool_outpoint() if self.fixture == "swap-rescan" else None)

        self.load("step 8")
        self.log.info("Step 8: restore Y as ry and X as rx on node 2")
        if self.fixture == "stale-restore":
            rx = self.restore(n2, "rx", x_path)
            self.compare("step 8: rx restored while node 2 is at the pre-step-4 tip", rx, snap)
        self.connect_nodes(2, 1)
        self.converge(self.nodes)
        ry_path = y_path
        if self.fixture == "missing-reserved":
            ry_path = self.missing_reserved_backup(n2)
        ry = self.restore(n2, "ry", ry_path)
        self.compare("step 8: ry", ry, snap, descriptors=True,
                     swap=self.pool_outpoint() if self.fixture == "swap-restore" else None)
        rx = self.restore(n2, "rx", x_path)
        self.compare("step 8: rx", rx, snap)

        self.load("step 9")
        self.log.info("Step 9: ry spends one reserved output to the external address")
        spend_key = self.keys[self.spend_index]
        cands = sorted((u for u in ry.listunspent() if u["address"] == spend_key.address),
                       key=lambda u: (u["txid"], u["vout"]))
        assert cands, "A7: step 9: the reserved key has an unspent output in ry"
        utxo = cands[0]
        raw = n2.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}],
                                      [{self.external_addr: sat_str(to_sat(utxo["amount"]) - FEE_BUDGET_PER_INPUT)}])
        funded = ry.fundrawtransaction(raw, {"add_inputs": False, "fee_rate": FEE_RATE, "changeAddress": self.change_addr})
        signed = ry.signrawtransactionwithwallet(funded["hex"])
        assert signed["complete"], "A7: step 9: ry signs its reserved input"
        spend = n2.sendrawtransaction(signed["hex"])
        self.converge(self.nodes)
        self.mine_one()
        self.converge(self.nodes)
        assert ry.gettransaction(spend)["confirmations"] >= 1, "A7: step 9: the restored spend confirms"
        gone = (utxo["txid"], utxo["vout"])
        assert all((u["txid"], u["vout"]) != gone for u in ry.listunspent()), "A7: step 9: the spent outpoint is gone from ry"
        assert all((u["txid"], u["vout"]) != gone for u in self.scale.listunspent()), "A7: step 9: the spent outpoint is gone from scale"
        self.M["restored_spend"] = {"txid": spend, "outpoint": f"{utxo['txid']}:{utxo['vout']}"}

        self.load("step 10")
        self.log.info("Step 10: ownership matrix on scale and on ry")
        fresh_txid = self.pay_from_funder({self.fresh.address: COIN})
        self.converge([n0, n1])
        self.mine_one()
        self.converge(self.nodes)
        fresh_out = self.output_to(fresh_txid, self.fresh.script_pubkey)
        owned_key = self.keys[self.owned_index]
        owned = sorted((u for u in self.scale.listunspent() if u["address"] == owned_key.address),
                       key=lambda u: (u["txid"], u["vout"]))[0]
        owned_prev = {"txid": owned["txid"], "vout": owned["vout"], "scriptPubKey": owned_key.script_pubkey,
                      "amount": sat_str(to_sat(owned["amount"]))}
        fresh_prev = {"txid": fresh_txid, "vout": fresh_out["vout"], "scriptPubKey": self.fresh.script_pubkey,
                      "amount": sat_str(fresh_out["amount"])}
        total = to_sat(owned["amount"]) + fresh_out["amount"]
        raw = n1.createrawtransaction([{"txid": owned["txid"], "vout": owned["vout"]},
                                       {"txid": fresh_txid, "vout": fresh_out["vout"]}],
                                      [{self.external_addr: sat_str(total - 2 * FEE_BUDGET_PER_INPUT)}])
        for label, wallet in (("scale", self.scale), ("ry", ry)):
            assert wallet.getaddressinfo(owned_key.address)["ismine"] is True, f"A7: step 10: {label} owns the key of its output"
            assert wallet.getaddressinfo(self.fresh.address)["ismine"] is False, f"A7: step 10: {label} does not own the fresh key"
            signed = wallet.signrawtransactionwithwallet(raw, [owned_prev, fresh_prev])
            assert signed["complete"] is False, f"A7: step 10: {label} reports the transaction incomplete"
            assert len(signed["errors"]) == 1, f"A7: step 10: {label} reports exactly one input in errors"
            error = signed["errors"][0]
            assert (error["txid"], error["vout"]) == (fresh_txid, fresh_out["vout"]), f"A7: step 10: {label} reports the foreign input in errors"
            vin = n1.decoderawtransaction(signed["hex"])["vin"]
            assert vin[0].get("txinwitness"), f"A7: step 10: {label} signs the owned input"
            assert not vin[1].get("txinwitness"), f"A7: step 10: {label} leaves the foreign input unsigned"

        self.M["pass"] = ["restores equal the snapshot", "ry descriptors equal", "restored spend confirmed",
                          "rescan unchanged", "sends confirmed with their input counts", "all incoming outputs seen",
                          "ownership matrix"]
        self.log.info("MEASUREMENTS %s", json.dumps(self.M, sort_keys=True))
        self.log.info("A7 PASS (%s, seed %d)", self.M["mode"], self.seed)

    def import_keys(self):
        K, G = self.p["keys"], self.p["timing_group"]
        groups, pos = [], 0
        for batch in self.p["timing_batches"]:
            group = self.keys[pos:pos + G]
            pos += G
            groups.append(self.import_group(group, batch))
        best = min(groups, key=lambda g: g["per_key_ms"])["batch"]
        remaining = self.keys[pos:]
        assert len(remaining) == K - 3 * G, "A7: step 1: remaining keys are K minus the three timing groups"
        self.M["import"] = {"groups": groups, "remaining": self.import_group(remaining, best), "best_batch": best}
        assert len(self.scale.listdescriptors()["descriptors"]) == K, "A7: step 1: scale lists K descriptors"
        self.log.info("Step 1: best batch size %d for the remaining %d keys", best, len(remaining))
        # Wallet file size after the import: unloadwallet closes the database (folding the write-ahead log in), the
        # file is measured, and loadwallet opens the same wallet again.
        self.nodes[1].unloadwallet("scale")
        self.M["wallet_file_bytes"] = (self.nodes[1].wallets_path / "scale" / "wallet.dat").stat().st_size
        self.nodes[1].loadwallet("scale")
        self.scale = self.nodes[1].get_wallet_rpc("scale")

    def import_group(self, group, batch):
        call_ms = []
        for part in chunks(group, batch):
            reqs = [{"desc": k.desc, "timestamp": "now"} for k in part]
            t0 = time.perf_counter()
            res = self.scale.importdescriptors(reqs)
            call_ms.append((time.perf_counter() - t0) * 1000)
            assert all(r["success"] for r in res), "A7: step 1: every descriptor imports"
        assert len(call_ms) == math.ceil(len(group) / batch), "A7: step 1: one call per batch, the last one partial"
        total = sum(call_ms)
        return {"batch": batch, "keys": len(group), "calls": len(call_ms), "per_call_ms": stats(call_ms),
                "total_ms": round(total, 1), "per_key_ms": total / len(group)}

    def payments(self):
        K = self.p["keys"]
        rng = random.Random(self.seed)
        amounts = [[rng.randint(PAYMENT_MIN, PAYMENT_MAX) for _ in range(K)] for _ in range(OUTPUTS_PER_KEY)]
        plan = [(r, idx) for r in range(OUTPUTS_PER_KEY) for idx in chunks(list(range(K)), self.p["pay_batch"])]
        total = sum(sum(row) for row in amounts)
        assert sum(len(idx) for _, idx in plan) == K * OUTPUTS_PER_KEY, "A7: step 2: one payment per key and round"
        need = total + 2 * COIN
        while to_sat(self.funder.getbalances()["mine"]["trusted"]) < need:
            self.nodes[0].generatetoaddress(50, self.miner.address, called_by_framework=True)
        self.converge(self.nodes[:2])

        rss = RssSampler(self.nodes[1].process.pid)
        rss.start()
        expected, batches, self.incoming = 0, [], []
        for r, idx in plan:
            self.converge(self.nodes[:2])
            planned = {self.keys[i].address: amounts[r][i] for i in idx}
            txid = self.pay_from_funder(planned)
            expected += sum(planned.values())
            start = time.perf_counter()
            blocks = 0
            while True:
                self.nodes[0].generatetoaddress(1, self.miner.address, called_by_framework=True)
                blocks += 1
                returned = time.perf_counter()
                if not self.nodes[0].getrawmempool():
                    break
                assert blocks < MAX_CONF_BLOCKS, "A7: step 2: a payment batch is mined within 10 blocks"
            self.wait_until(lambda: to_sat(self.scale.getbalances()["mine"]["trusted"]) == expected, timeout=300)
            seen = time.perf_counter()
            batches.append({"outputs": len(idx), "blocks": blocks, "A_ms": (seen - start) * 1000,
                            "B_ms": (seen - returned) * 1000})
            self.incoming.extend(self.decode_outputs(txid, planned))
        rss_kb = rss.stop()

        if self.fixture == "pending-payment":
            self.pay_from_funder({self.keys[0].address: COIN})
            self.converge(self.nodes[:2])

        bal = self.balances(self.scale)
        assert bal["trusted"] == expected, f"A7: step 2: trusted balance equals the sum sent ({bal['trusted']} != {expected})"
        assert bal["pending"] == 0, "A7: step 2: getbalances untrusted_pending is 0"
        assert bal["immature"] == 0, "A7: step 2: getbalances immature is 0"
        expected_utxos = frozenset((u["txid"], u["vout"], u["amount"], u["address"]) for u in self.incoming)
        assert len(expected_utxos) == K * OUTPUTS_PER_KEY, "A7: step 2: the expected outpoints are distinct"
        assert frozenset(outpoint(u) for u in self.scale.listunspent()) == expected_utxos, "A7: step 2: listunspent holds exactly the expected outpoints"
        self.M["payments"] = {"outputs": len(self.incoming), "sum_sat": expected, "batches": len(batches),
                              "blocks": sum(b["blocks"] for b in batches), "A_ms": stats([b["A_ms"] for b in batches]),
                              "B_ms": stats([b["B_ms"] for b in batches]), "rss_kb_every_5s": rss_kb,
                              "rss_kb_max": max(rss_kb), "batch_detail": batches}

    def pool_outpoint(self):
        """A real outpoint that step 4 spent: a restore or rescan listing holding it has the same size and a wrong set."""
        p = self.pool[0]
        return (p["txid"], p["vout"], p["amount"], p["address"])

    def pay_from_funder(self, planned):
        """One transaction paying every planned output. sendmany cannot name a P2MR change address on this chain (its
        change is taproot, which is refused), so the funder uses send with an explicit change address, as the MNH
        descriptor tests do. Amounts in satoshi."""
        sent = self.funder.send(outputs=[{address: sat_str(sat)} for address, sat in planned.items()],
                                options={"change_address": self.miner.address, "fee_rate": FEE_RATE})
        assert sent["complete"], "A7: the funder sends the batch"
        return sent["txid"]

    def decode_outputs(self, txid, planned):
        tx = self.nodes[0].decoderawtransaction(self.funder.gettransaction(txid)["hex"])
        found = []
        for out in tx["vout"]:
            key = self.by_script.get(out["scriptPubKey"]["hex"])
            if key is not None:
                found.append({"txid": txid, "vout": out["n"], "amount": to_sat(out["value"]), "address": key.address, "index": key.index})
        assert {(f["address"], f["amount"]) for f in found} == set(planned.items()), "A7: step 2: every planned payment is an output of its transaction"
        assert len(found) == len(planned), "A7: step 2: no extra output to a workload key"
        return found

    def output_to(self, txid, script_hex):
        tx = self.nodes[0].decoderawtransaction(self.funder.gettransaction(txid)["hex"])
        matches = [out for out in tx["vout"] if out["scriptPubKey"]["hex"] == script_hex]
        assert len(matches) == 1, "A7: the funder's transaction pays the script exactly once"
        return {"vout": matches[0]["n"], "amount": to_sat(matches[0]["value"])}

    def balances(self, wallet):
        bal = wallet.getbalances()["mine"]
        return {"trusted": to_sat(bal["trusted"]), "pending": to_sat(bal["untrusted_pending"]), "immature": to_sat(bal["immature"])}

    def snapshot(self, wallet, *, descriptors):
        bal = self.balances(wallet)
        snap = {"balances": (bal["trusted"], bal["pending"], bal["immature"]),
                "utxos": frozenset(outpoint(u) for u in wallet.listunspent())}
        if descriptors:
            snap["descriptors"] = frozenset(d["desc"] for d in wallet.listdescriptors()["descriptors"])
        return snap

    def compare(self, label, wallet, snap, *, descriptors=False, swap=None):
        got = self.snapshot(wallet, descriptors=descriptors)
        utxos = got["utxos"] if swap is None else swapped(got["utxos"], swap)
        assert got["balances"] == snap["balances"], f"A7: {label}: balances equal the snapshot (trusted, untrusted_pending, immature)"
        assert utxos == snap["utxos"], f"A7: {label}: the UTXO set equals the snapshot as a set"
        if descriptors:
            assert got["descriptors"] == snap["descriptors"], f"A7: {label}: listdescriptors equal the snapshot"

    def assert_reserved_unspent(self, label):
        held = {self.by_address[u[3]].index for u in (outpoint(x) for x in self.scale.listunspent()) if u[3] in self.by_address}
        for index in self.reserved:
            assert index in held, f"A7: {label}: every reserved key has a confirmed unspent output"

    def backup(self, wallet, name):
        path = os.path.join(self.options.tmpdir, f"{name}.dat")
        t0 = time.perf_counter()
        wallet.backupwallet(path)
        self.M["backup"][name] = {"seconds": round(time.perf_counter() - t0, 3), "bytes": os.path.getsize(path)}
        return path

    def restore(self, node, name, path):
        t0 = time.perf_counter()
        node.restorewallet(name, path)
        self.M["restore"][name] = {"seconds": round(time.perf_counter() - t0, 3)}
        return node.get_wallet_rpc(name)

    def missing_reserved_backup(self, node):
        """Negative control: a wallet of node 2 holding every key but the reserved ones, built from the same seeds."""
        node.createwallet(wallet_name="fixture", blank=True)
        fixture = node.get_wallet_rpc("fixture")
        present = [k for k in self.keys if k.index not in self.reserved]
        for part in chunks(present, 1000):
            res = fixture.importdescriptors([{"desc": k.desc, "timestamp": "now"} for k in part])
            assert all(r["success"] for r in res), "the fixture imports its keys"
        fixture.rescanblockchain(0)
        path = os.path.join(self.options.tmpdir, "fixture.dat")
        fixture.backupwallet(path)
        return path

    def send_group(self, k, count):
        n1 = self.nodes[1]
        pid = n1.process.pid
        chunk = self.p["send_chunk"]
        per_tx_ms, per_input_ms, vsize_per_input, fee_sat, conf_blocks = [], [], [], [], []
        sign_wall = sign_cpu = 0.0
        done = 0
        while done < count:
            m = min(chunk, count - done)
            done += m
            batch = []
            for _ in range(m):
                inputs = self.pool[self.ptr:self.ptr + k]
                assert len(inputs) == k, "A7: step 4: the pool holds the inputs of every send"
                self.ptr += k
                amount_in = sum(u["amount"] for u in inputs)
                out_sat = amount_in - FEE_BUDGET_PER_INPUT * k
                raw = n1.createrawtransaction([{"txid": u["txid"], "vout": u["vout"]} for u in inputs],
                                              [{self.external_addr: sat_str(out_sat)}])
                funded = self.scale.fundrawtransaction(raw, {"add_inputs": False, "fee_rate": FEE_RATE, "changeAddress": self.change_addr})
                cpu0 = cpu_seconds(ps_value(pid, "time"))
                t0 = time.perf_counter()
                signed = self.scale.signrawtransactionwithwallet(funded["hex"])
                t1 = time.perf_counter()
                cpu1 = cpu_seconds(ps_value(pid, "time"))
                errs = [(e["txid"][:12], e["vout"], e["error"]) for e in signed.get("errors", [])]
                assert signed["complete"], f"A7: step 4: every send is signed completely (k={k}, errors={errs}, pool index {self.ptr - k})"
                dec = n1.decoderawtransaction(signed["hex"])
                assert len(dec["vin"]) == k, f"A7: step 4: a send has exactly {k} inputs (has {len(dec['vin'])})"
                paid = [o for o in dec["vout"] if o["scriptPubKey"]["hex"] == self.external.script_pubkey]
                assert len(paid) == 1 and to_sat(paid[0]["value"]) == out_sat, "A7: step 4: the external output pays the planned amount"
                vsize = n1.testmempoolaccept([signed["hex"]])[0]["vsize"]
                fee = to_sat(funded["fee"])
                assert fee >= FEE_RATE * vsize, f"A7: step 4: the fee pays 1 sat/vB ({fee} sat for {vsize} vB)"
                dt = t1 - t0
                sign_wall += dt
                sign_cpu += cpu1 - cpu0
                per_tx_ms.append(dt * 1000)
                per_input_ms.append(dt * 1000 / k)
                vsize_per_input.append(vsize / k)
                fee_sat.append(fee)
                batch.append((signed["hex"], dec["txid"]))
            for hex_tx, _ in batch:
                n1.sendrawtransaction(hex_tx)
            self.converge(self.nodes[:2])
            conf_blocks.extend(self.confirm([txid for _, txid in batch]).values())
        self.M["sends"][str(k)] = {
            "txs": count, "per_tx_ms": stats(per_tx_ms), "per_input_ms": stats(per_input_ms),
            "vsize_per_input": stats(vsize_per_input), "fee_sat": stats(fee_sat),
            "blocks_to_confirm": stats(conf_blocks), "sign_wall_s": round(sign_wall, 3),
            "sign_cpu_s": round(sign_cpu, 3), "cpu_over_wall": round(sign_cpu / sign_wall, 2),
        }
        self.log.info("Step 4: %d sends with %d inputs signed in %.1f s (cpu/wall %.2f)", count, k, sign_wall, sign_cpu / sign_wall)

    def confirm(self, txids):
        pending = set(txids)
        at, blocks = {}, 0
        while pending:
            if blocks == MAX_CONF_BLOCKS:
                raise AssertionError(f"A7: step 4: {len(pending)} sends not confirmed within {MAX_CONF_BLOCKS} blocks")
            self.mine_one()
            blocks += 1
            self.converge(self.nodes[:2])
            for txid in list(pending):
                if self.scale.gettransaction(txid)["confirmations"] >= 1:
                    at[txid] = blocks
                    pending.discard(txid)
        return at


if __name__ == "__main__":
    WalletScaleTest(__file__).main()

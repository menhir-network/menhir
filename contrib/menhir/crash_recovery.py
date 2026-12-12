#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""(A5): crash and recovery, sync from zero, reindex.

Kills node 1 with kill -9 at seeded random moments inside the phases where block connection or the
chainstate flush dominates (sync, block submission, forced flush, clean shutdown), restarts it on the
same datadir without -reindex and with no peers, and checks that it reaches the reference tip with both
UTXO hashes equal to the reference node. A node synced from zero is killed at 1/3 and 2/3 of its sync
time and checked the same way; a copy at the tip is reindexed with -reindex, then -reindex-chainstate.

The kills do not prove where they landed: the tree has no block-identified start or end event for
ConnectBlock or a flush. The pass line is about recovery after every kill.

Run it through the port window of the host (it refuses to run without one):
  sh <port-run.sh> <window> python3 contrib/menhir/crash_recovery.py --mode short --seed 1

Exit codes: 0 pass; 1 a recorded failure or a short series; 3 free disk below the mode's floor; 4 aborted: an exception
escaped the run, an RPC timeout included (no reply within RPC_TIMEOUT of run time). An aborted run writes report.json
with verdict "aborted", the cause (the innermost exception: type, message, RPC method), the attempt in progress (null
outside a series) and the time; the traceback goes to run.log. 5 the run ended, but report.json could not be written:
the verdict and the write error go to stderr. 130 interrupted (SIGINT); 143 terminated (SIGTERM). An interrupted run
stops every node it started (kill -9 of the PIDs it recorded) and removes its node datadirs; run.log and failed/ stay.

A run.log that cannot be written (EFBIG, ENOSPC, a quota) does not change the outcome of the run: its first write error is
one line on stderr, later lines go to stdout only, and the run ends with its verdict and report as usual.

A refusal before the run starts writes no report: 1 for no menhird or a port window that is not usable, 3 for free disk
below the mode's floor (the run stops before it starts). Any other exception, from preflight on, is an abort (exit 4,
with a report).

Deadlines and measured durations count run time (RUN_CLOCK): the monotonic time less the stops of the run, such as the
disk guard's SIGSTOP of its process group, which stops this process too. A gap of more than STOP_GAP (1 s) between two
ticks of RUN_CLOCK (RUN_TICK, 0.1 s) is a stop and is charged one tick; a shorter gap is run time. An RPC call waits
RPC_TIMEOUT seconds of run time.
"""

import argparse
import base64
import hashlib
import heapq
import http.client
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
# The built binaries: ctest passes the CMake binary directory in MNH_BIN_DIR (MNH-101.6); by hand, the tree's build/bin.
BIN_DIR = Path(os.environ.get("MNH_BIN_DIR") or REPO / "build" / "bin")
WORKLOAD_VERSION = 1
COIN = 100_000_000
BLOCK_WEIGHT_LIMIT = 4_000_000
COINBASE_MATURITY = 100
FUNDING_HEIGHT = COINBASE_MATURITY + 1
SIGNING_WORKERS = 3
CAL_STOPS = 3  # uninterrupted clean stops measured; D_stop is the longest of them
RPC_TIMEOUT = 900
RPC_SLICE = 1.0  # seconds per slice of an RPC wait (bounded_call)
ABORTED_EXIT = 4  # the exit code of a run that an exception ended (report.json verdict "aborted")
REPORT_FAILED_EXIT = 5  # the exit code of a run whose report.json could not be written (the verdict and the error go to stderr)
SOAK_RANGE = range(47000, 48000)
REQUIRED_MANIFEST_KEYS = ("key", "workload_version", "seed", "chainparams_sha256", "git_head", "spends", "height",
                          "tip", "block_hashes", "payment_weight", "hash_serialized_3", "muhash", "blocks_sha256")
REQUIRED_SERIES = ("sync", "submit", "flush", "clean")

MODES = {
    # spends: P2MR spends per workload block. measure: 237 one-input two-output payments fill 4,000,000 WU
    # (A1's count); short: 10 per block, as the spec's short chain.
    "short": {"blocks": 50, "spends": 10, "attempts": 3, "sync_timeout": 120, "long_timeout": 600,
              "min_free_gb": 0.5, "cache": False, "require_full": False},
    "measure": {"blocks": 2000, "spends": 237, "attempts": 20, "sync_timeout": 600, "long_timeout": 3600,
                "min_free_gb": 30.0, "cache": True, "require_full": True},
}

PORT_BASE = [0]
BIND_TRIES = 5


class HarnessError(Exception):
    """A step of the run failed in a way that stops the run."""


class PreflightRefused(HarnessError):
    """A refusal before the run starts (no menhird, free disk below the floor): main exits 1 or 3, and writes no report."""


class RpcError(Exception):
    def __init__(self, code, message):
        super().__init__(f"RPC {code}: {message}")
        self.code = code


class RpcTimeout(Exception):
    """An RPC call got no reply within RPC_TIMEOUT seconds of run time. It is not a NET_ERRORS member: nothing retries
    it, and the run ends as aborted."""

    def __init__(self, method):
        super().__init__(f"RPC {method} got no reply within {RPC_TIMEOUT} s of run time")
        self.method = method


NET_ERRORS = (HarnessError, RpcError, OSError, http.client.HTTPException)


def root_cause(e):
    """The innermost exception of the __cause__ chain of e, and the exceptions above it, outermost first. kill_after_start
    wraps an error of its action in a HarnessError, with the original as __cause__."""
    wrappers = []
    while e.__cause__ is not None:
        wrappers.append(e)
        e = e.__cause__
    return e, wrappers


class Terminated(BaseException):
    """SIGTERM arrived: raised in the main thread so that the cleanup in Harness.run() stops every node."""

    def __init__(self, signum):
        super().__init__(f"signal {signum}")
        self.signum = signum


SIGTERM_SEEN = [False]


def on_sigterm(signum, frame):
    """The first SIGTERM unwinds into the cleanup; a second one, during the cleanup, is ignored."""
    if SIGTERM_SEEN[0]:
        return
    SIGTERM_SEEN[0] = True
    raise Terminated(signum)


def log(msg, sink=None):
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    if sink is not None:
        sink.write(line + "\n")
        sink.flush()


class RunLog:
    """run.log, the sink of the run's lines. A write, a flush or the close that fails (EFBIG, ENOSPC, a quota) does not
    raise: the first error is one line on stderr, the file is dropped, and the lines go on to stdout only. So a run.log
    that cannot be written neither stops the run nor replaces its verdict and report. An open that fails leaves no file
    to write to: its error is one line on stderr, and it is raised, so the run ends as aborted (Harness.run)."""

    def __init__(self, path):
        self.path = Path(path)
        self.failed = False
        try:
            self.file = open(self.path, "a")
        except OSError as e:
            print(f"crash_recovery: run.log {self.path} cannot be opened ({e})", file=sys.stderr, flush=True)
            raise

    def write(self, text):
        self.guarded(lambda f: f.write(text))

    def flush(self):
        self.guarded(lambda f: f.flush())

    def close(self):
        f, self.file = self.file, None
        if f is not None:
            try:
                f.close()
            except OSError as e:
                self.fail(e)

    def guarded(self, action):
        if self.file is None:
            return
        try:
            action(self.file)
        except OSError as e:
            self.fail(e)
            self.close()

    def fail(self, e):
        if not self.failed:
            self.failed = True
            print(f"crash_recovery: run.log {self.path} cannot be written ({e}): later lines go to stdout only",
                  file=sys.stderr, flush=True)


# ---------------------------------------------------------------- the run clock
RUN_TICK = 0.1  # seconds: the run clock ticks this often
STOP_GAP = 1.0  # a gap this long between two ticks is a stop of the run: it is charged one tick (RunClock.tick)


class RunClock:
    """The run's own time: monotonic time less the stops of the run. Every deadline and every measured duration of the
    harness reads it, so a SIGSTOP of the run by the disk guard, which stops this process too, is not counted. A daemon
    thread ticks it (start), and each read advances it too. A gap of more than STOP_GAP seconds between two ticks is a
    stop: one tick is charged, and the rest of the gap goes to excluded. Shorter gaps are run time."""

    def __init__(self):
        self.lock = threading.Lock()
        self.total = 0.0
        self.excluded = 0.0
        self.stops = 0
        self.last = time.monotonic()

    def start(self):
        threading.Thread(target=self.ticker, name="run-clock", daemon=True).start()

    def ticker(self):
        while True:
            time.sleep(RUN_TICK)
            self.tick()

    def tick(self):
        with self.lock:
            now = time.monotonic()
            gap = now - self.last
            self.last = now
            if gap > STOP_GAP:
                self.stops += 1
                self.excluded += gap - RUN_TICK
                gap = RUN_TICK
            self.total += gap

    def now(self):
        # Include the time since the last background tick. Clean-stop samples are often shorter than RUN_TICK;
        # quantizing them to whole ticks can inflate the kill window and contribute to early exits under load.
        self.tick()
        with self.lock:
            return self.total

    def wait_until(self, target, stop=None):
        """Waits until the run clock reads target. False when stop is set first."""
        while (remaining := target - self.now()) > 0:
            if stop is not None and stop.is_set():
                return False
            time.sleep(min(0.02, remaining))
        return True

    def wait_for(self, done, seconds):
        """Polls done() until it is true (True) or until seconds of run time have passed (False)."""
        target = self.now() + seconds
        while not done():
            if self.now() >= target:
                return False
            time.sleep(0.02)
        return True

    def sleep(self, seconds):
        self.wait_until(self.now() + seconds)


class RunTimer(threading.Thread):
    """threading.Timer on the run clock: fn() runs once delay seconds of run time have passed, unless cancel() comes first.
    An error that fn raises is kept, not printed by the thread: join_and_raise() rethrows it in the thread that waits."""

    def __init__(self, delay, fn):
        super().__init__(daemon=True)
        self.delay = delay
        self.fn = fn
        self.cancelled = threading.Event()
        self.error = None

    def cancel(self):
        self.cancelled.set()

    def run(self):
        try:
            if RUN_CLOCK.wait_until(RUN_CLOCK.now() + self.delay, self.cancelled):
                self.fn()
        except BaseException as e:  # kept: an exception that ends a thread is only printed by the thread
            self.error = e

    def join_and_raise(self):
        """Waits for the timer, then rethrows the error its callback raised, so the caller ends with that cause."""
        self.join()
        if self.error is not None:
            raise self.error


RUN_CLOCK = RunClock()
RUN_CLOCK.start()


# ---------------------------------------------------------------- pure helpers (unit-tested)

def seed_material(seed):
    """72 bytes from the seed: the SLH-DSA seed of the miner key (createslhdsakey takes 144 hex characters)."""
    return hashlib.shake_256(f"mnh-57.5 seed {seed}".encode()).digest(72)


def varint(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def unsigned_tx(inputs, outputs):
    """Version 2 transaction without witness. inputs: [(txid, vout)], outputs: [(value_sat, script)]."""
    raw = (2).to_bytes(4, "little") + varint(len(inputs))
    for txid, vout in inputs:
        raw += bytes.fromhex(txid)[::-1] + vout.to_bytes(4, "little") + b"\x00" + b"\xff\xff\xff\xff"
    raw += varint(len(outputs))
    for value, script in outputs:
        raw += value.to_bytes(8, "little") + varint(len(script)) + script
    return raw + b"\x00\x00\x00\x00"


def txid_of(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()


def weight_of(unsigned, signed):
    """BIP 141 weight: 4 x base size + witness bytes (marker and flag included)."""
    return 4 * len(unsigned) + (len(signed) - len(unsigned))


def payment_outputs(value, script):
    """One payment: two outputs that split the input value (no fee)."""
    first = value // 2
    return [(first, script), (value - first, script)]


def fanout_outputs(value, count, script):
    per = value // count
    return [(per, script)] * (count - 1) + [(value - per * (count - 1), script)]


def block_header_hash(raw_block):
    return hashlib.sha256(hashlib.sha256(raw_block[:80]).digest()).digest()[::-1].hex()


def workload_problems(infos, spends, payment_weight, require_full):
    """infos: [(height, ntx, weight)] of the workload blocks. Full: weight within one payment of the limit."""
    problems = []
    for height, ntx, weight in infos:
        if ntx - 1 != spends:
            problems.append(f"block {height}: {ntx - 1} spends, want {spends}")
        elif require_full and weight < BLOCK_WEIGHT_LIMIT - payment_weight:
            problems.append(f"block {height}: weight {weight} below {BLOCK_WEIGHT_LIMIT - payment_weight} (not full)")
    return problems


def cache_key(seed, chainparams_sha256, git_head, spends, blocks):
    material = {"seed": seed, "chainparams_sha256": chainparams_sha256, "git_head": git_head,
                "workload_version": WORKLOAD_VERSION, "spends": spends, "blocks": blocks}
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()


def validate_manifest(manifest, expected_key):
    if not isinstance(manifest, dict):
        return ["manifest is not an object"]
    missing = [k for k in REQUIRED_MANIFEST_KEYS if k not in manifest]
    if missing:
        return ["manifest lacks " + ", ".join(missing)]
    problems = []
    if manifest["key"] != expected_key:
        problems.append("key differs: the seed, the build (chainparams or HEAD) or the workload changed")
    if len(manifest["block_hashes"]) != manifest["height"]:
        problems.append("block count differs from the manifest height")
    return problems


def validate_chain(expected, observed, spends, require_full):
    """expected: manifest-like dict; observed: what the node reports after the import."""
    problems = []
    if observed["height"] != expected["height"]:
        problems.append(f"height {observed['height']} != {expected['height']}")
    if observed["tip"] != expected["tip"]:
        problems.append("tip differs from the manifest")
    for key in ("hash_serialized_3", "muhash"):
        if observed[key] != expected[key]:
            problems.append(f"{key} differs from the manifest")
    problems += workload_problems(observed["infos"], spends, expected["payment_weight"], require_full)
    return problems


def compare_utxo(ref, got):
    """Both UTXO hashes are compared, each from its own call, and the tip each call reports."""
    problems = []
    for key in ("hash_serialized_3", "muhash", "bestblock"):
        if ref[key] != got[key]:
            problems.append(f"{key} differs: {got[key]} != reference {ref[key]}")
    return problems


def kill_delay(rng, bound):
    return rng.uniform(0.0, bound)


def parse_ps_time(text):
    """ps -o time= prints [[dd-]hh:]mm:ss[.ff]; returns seconds."""
    rest = text.strip()
    days = 0
    if "-" in rest:
        day, rest = rest.split("-", 1)
        days = int(day)
    secs = 0.0
    for part in rest.split(":"):
        secs = secs * 60 + float(part)
    return days * 86400 + secs


def connect_ms_total(debug_text):
    """Sum of the per-block 'Connect block' bench lines of -debug=bench, in ms."""
    return sum(float(m) for m in re.findall(r"- Connect block: ([0-9.]+)ms", debug_text))


def free_gb(path):
    return shutil.disk_usage(path).free / 1e9


def check_free_space(path, floor_gb):
    free = free_gb(path)
    if free < floor_gb:
        raise PreflightRefused(f"free disk {free:.1f} GB at {path} is below the {floor_gb:g} GB floor: stopping before the run")
    return free


def ports_for(base, index):
    """P2P at base + 10 i, RPC at base + 10 i + 5: the P2P listener of this tree also binds its port + 1 on
    loopback, so an RPC port at port + 1 collides with it (measured: 'Unable to bind to 127.0.0.1:<port+1>')."""
    return base + 10 * index, base + 10 * index + 5


def check_port_window(base):
    top = base + 10 * 4 + 5
    if base < 1024 or top >= 65535:
        raise HarnessError(f"port window {base} is not usable")
    if base <= SOAK_RANGE[-1] and top >= SOAK_RANGE[0]:
        raise HarnessError("the port window overlaps the soak devnet (47000-47999)")
    return base


def series_problems(name, done, required, tries, max_tries):
    if done < required:
        return [f"series {name}: {done} of {required} attempts after {tries} tries (cap {max_tries})"]
    return []


def missing_series_problems(series, required):
    return [f"series {name} did not run" for name in required if name not in series]


def exit_code(failures):
    """Nothing is cleared: any recorded failure makes the run fail."""
    return 1 if failures else 0


def reindex_markers(text, height):
    """-reindex rebuilds the block index from blk*.dat ('Reindexing block file' and 'Reindexing finished').
    -reindex-chainstate keeps the block index and connects every block again: one 'new best=' line per block."""
    return {"reindex": "Reindexing finished" in text and "Reindexing block file" in text,
            "reindex-chainstate": text.count("new best=") >= height}


# ---------------------------------------------------------------- the stop reply
STOP_SUFFIX = " stopping"  # RPC stop answers CLIENT_NAME + this (src/rpc/server.cpp, stop())


def stop_reply_from_version(version_text):
    """The reply of RPC stop, from the output of `menhird -version`: its first line is "<CLIENT_NAME> version <v>".
    The name is the one the binary gives itself: the node is Menhir since the rename, Bitcoin Core before."""
    first = version_text.split("\n", 1)[0]
    name, sep, _ = first.partition(" version ")
    if not sep or not name:
        raise PreflightRefused(f"menhird -version does not name the node: {first!r}")
    return name + STOP_SUFFIX


def expected_stop_reply(menhird):
    """The reply the harness requires from RPC stop, read from the binary it runs."""
    out = subprocess.run([str(menhird), "-version"], capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        raise PreflightRefused(f"{menhird} -version exited {out.returncode}: {out.stderr.strip()[-300:]!r}")
    return stop_reply_from_version(out.stdout)


def check_stop_reply(reply, expected):
    if reply != expected:
        raise HarnessError(f"stop was not accepted: {reply!r}, expected {expected!r}")


def bounded_call(fn, method):
    """Runs fn() in a thread and waits for its result until RPC_TIMEOUT seconds of run time have passed, in slices of
    RPC_SLICE seconds. Run time is RUN_CLOCK's: a stop of the run is not counted. An error of fn is raised here. A call
    without a result when its time is used up raises RpcTimeout; its thread stays blocked on the socket until the node is
    killed, which ends the run."""
    outcome = {}

    def target():
        try:
            outcome["value"] = fn()
        except BaseException as e:  # raised again below, in the caller's thread
            outcome["error"] = e

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    deadline = RUN_CLOCK.now() + RPC_TIMEOUT
    while worker.is_alive():
        remaining = deadline - RUN_CLOCK.now()
        if remaining <= 0:
            raise RpcTimeout(method)
        worker.join(min(RPC_SLICE, max(remaining, 0.05)))
    if "error" in outcome:
        raise outcome["error"]
    return outcome["value"]


# ---------------------------------------------------------------- nodes (one menhird per Node)

class Node:
    def __init__(self, bindir, datadir, index, name):
        self.bindir = bindir
        self.dir = Path(datadir)
        self.p2p, self.rpc_port = ports_for(PORT_BASE[0], index)
        self.name = name
        self.proc = None
        self.auth = None
        self.killed = False
        self.lock = threading.Lock()

    @property
    def debug_log(self):
        return self.dir / "debug.log"

    def argv(self, extra):
        return [str(self.bindir / "menhird"), "-chain=mnhregtest", f"-datadir={self.dir}", f"-port={self.p2p}",
                f"-rpcport={self.rpc_port}", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
                f"-rpccookiefile={self.dir / '.cookie'}", f"-debuglogfile={self.debug_log}", "-printtoconsole=0",
                "-listen=1", "-connect=0", "-dnsseed=0", "-fixedseeds=0", "-listenonion=0", "-natpmp=0",
                "-discover=0", "-debug=bench", *extra]

    def start(self, extra=()):
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / ".cookie").unlink(missing_ok=True)
        self.auth = None
        self.killed = False
        with open(self.dir / "stdout.log", "ab") as out:
            self.proc = subprocess.Popen(self.argv(list(extra)), stdout=out, stderr=subprocess.STDOUT)
        log(f"{self.name}: started, pid {self.proc.pid}")

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def rpc(self, method, *params):
        if self.auth is None:
            try:
                self.auth = (self.dir / ".cookie").read_text().strip()
            except OSError as e:
                raise RpcError(-1, f"no cookie yet: {e}") from e
        body = json.dumps({"jsonrpc": "1.0", "id": "a5", "method": method, "params": list(params)})
        token = base64.b64encode(self.auth.encode()).decode()

        def exchange():
            # No socket timeout: bounded_call bounds the wait, and a socket timeout would count a stop of the run.
            conn = http.client.HTTPConnection("127.0.0.1", self.rpc_port)
            try:
                conn.request("POST", "/", body, {"Authorization": "Basic " + token, "Content-Type": "application/json"})
                resp = conn.getresponse()
                return resp.status, resp.read()
            finally:
                conn.close()

        status, raw = bounded_call(exchange, method)
        data = json.loads(raw or b"null")
        if not isinstance(data, dict):
            raise RpcError(-1, f"no JSON-RPC reply (HTTP {status})")
        if data.get("error"):
            raise RpcError(data["error"]["code"], data["error"]["message"])
        return data["result"]

    def wait_ready(self, timeout):
        deadline = RUN_CLOCK.now() + timeout
        last = None
        while True:
            if self.proc is None or self.proc.poll() is not None:
                code = None if self.proc is None else self.proc.returncode
                raise HarnessError(f"{self.name} exited with code {code} before its RPC was ready")
            try:
                self.rpc("getblockcount")
                return
            except (OSError, RpcError, http.client.HTTPException) as e:
                last = e
                self.auth = None
            if RUN_CLOCK.now() > deadline:
                raise HarnessError(f"{self.name} RPC not ready after {timeout}s: {last}")
            time.sleep(0.1)

    def start_ready(self, timeout, extra=()):
        """Starts and waits for RPC. A bind error while the previous owner of the port is still closing is retried."""
        tries = 0
        while True:
            tries += 1
            self.start(extra)
            try:
                self.wait_ready(timeout)
                log(f"{self.name}: RPC ready")
                return
            except HarnessError:
                text = self.debug_log.read_text(errors="replace") if self.debug_log.exists() else ""
                if tries == BIND_TRIES or self.alive() or "Unable to bind" not in text:
                    raise
                time.sleep(3)

    def kill9(self):
        """kill -9 of the PID this harness started. False when the process had already exited."""
        with self.lock:
            if self.proc is not None and self.proc.poll() is None:
                self.proc.kill()
                self.killed = True  # set once the kill has been sent: a kill that raises leaves it False
                self.proc.wait()
                return True
            return False

    def stop_clean(self, timeout=300):
        """RPC stop (its reply is returned) and the run seconds from the accepted stop to the exit."""
        reply = self.rpc("stop")
        t0 = RUN_CLOCK.now()
        if not RUN_CLOCK.wait_for(lambda: self.proc.poll() is not None, timeout):
            self.kill9()
            raise HarnessError(f"{self.name} did not exit {timeout}s after stop")
        return reply, RUN_CLOCK.now() - t0

    def close(self):
        if self.alive():
            self.kill9()


def clone_tree(src, dst):
    """APFS clone (copy-on-write, no extra space) where the system offers it; a real copy otherwise."""
    dst = Path(dst)
    if dst.exists():
        shutil.rmtree(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    if subprocess.run(["cp", "-cR", str(src), str(dst)], capture_output=True).returncode != 0:
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(src, dst)
    return dst


def utxo_hashes(node):
    """Both UTXO hashes, each from its own gettxoutsetinfo call, with the tip each call reports."""
    hs = node.rpc("gettxoutsetinfo", "hash_serialized_3")
    mu = node.rpc("gettxoutsetinfo", "muhash")
    return {"hash_serialized_3": hs["hash_serialized_3"], "muhash": mu["muhash"], "bestblock": hs["bestblock"],
            "bestblock_muhash": mu["bestblock"]}


def wait_height(node, target, timeout):
    deadline = RUN_CLOCK.now() + timeout
    while True:
        height = node.rpc("getblockcount")
        if height == target:
            return
        if height > target:
            raise HarnessError(f"{node.name} height {height} is above the target {target}")
        if not node.alive():
            raise HarnessError(f"{node.name} exited at height {height} while waiting for {target}")
        if RUN_CLOCK.now() > deadline:
            raise HarnessError(f"{node.name} at height {height}, not {target}, after {timeout}s")
        time.sleep(0.05)


def feed(src, dst, first, last, started=lambda: None):
    """submitblock of blocks first..last from src to dst. started() runs once the first block is accepted, so a kill
    armed on it always lands among the blocks that follow. Returns the seconds it took."""
    t0 = RUN_CLOCK.now()
    for height in range(first, last + 1):
        raw = src.rpc("getblock", src.rpc("getblockhash", height), 0)
        reply = dst.rpc("submitblock", raw)
        if reply is not None:
            raise HarnessError(f"{dst.name} rejected block {height}: {reply}")
        if height == first:
            started()
    return RUN_CLOCK.now() - t0


def kill_after_start(node, delay, action):
    """Runs action(start) in a thread. The kill timer is armed only once the action has called start(), right before
    its first RPC, so a zero delay still lands inside the action; it kills node after delay seconds. Returns in_action:
    whether the action had started and not ended when the kill was sent, or None when no kill was armed because the
    action ended or raised before start(). An error the action raises before start() propagates unchanged and nothing
    is killed. After start(), an error before the kill is a HarnessError; one after the kill is expected; any other
    error after the kill is re-raised. An error the kill itself raises is rethrown first."""
    started, ended, ready = threading.Event(), threading.Event(), threading.Event()
    state = {"in_action": None}
    failure = []

    def start():
        started.set()
        ready.set()

    def body():
        try:
            action(start)
        except BaseException as e:  # re-raised or wrapped below, after the kill has been decided
            failure.append(e)
        finally:
            ended.set()
            ready.set()

    def kill():
        state["in_action"] = started.is_set() and not ended.is_set()
        node.kill9()

    worker = threading.Thread(target=body, daemon=True)
    worker.start()
    ready.wait()  # set by start(), or by the action's end when it never reached start()
    if not started.is_set():
        worker.join()
        if failure:
            raise failure[0]
        return None
    timer = RunTimer(delay, kill)
    timer.start()
    worker.join()
    if failure and not node.killed:
        timer.cancel()  # the action failed before its kill: no kill is sent
    timer.join_and_raise()  # an error the kill raised ends the attempt with that cause, before the kill is used
    if failure and not node.killed:
        raise HarnessError(f"{node.name}: the action failed before its kill: {failure[0]}") from failure[0]
    if failure and not isinstance(failure[0], NET_ERRORS):
        raise failure[0]
    return state["in_action"]


# ---------------------------------------------------------------- chain builder

class Pool:
    """Spendable outpoints. A heap by availability height, so the oldest eligible output is spent first."""

    def __init__(self):
        self.heap = []
        self.seq = 0

    def add(self, avail, txid, vout, value):
        self.seq += 1
        heapq.heappush(self.heap, (avail, self.seq, txid, vout, value))

    def take(self, height, count):
        out = []
        while len(out) < count:
            if not self.heap or self.heap[0][0] > height:
                raise HarnessError(f"pool short at height {height}: need {count}, have {len(out)} spendable")
            _, _, txid, vout, value = heapq.heappop(self.heap)
            out.append((txid, vout, value))
        return out


def coinbase_entry(node, height):
    cb = node.rpc("getblock", node.rpc("getblockhash", height), 2)["tx"][0]
    return cb["txid"], 0, round(cb["vout"][0]["value"] * COIN)


class Signer:
    def __init__(self, node, seckey, script_hex):
        self.node = node
        self.seckey = seckey
        self.script_hex = script_hex

    def sign(self, unsigned, prev):
        txid, vout, value = prev
        reply = self.node.rpc("signrawtransactionwithkey", unsigned.hex(), [f"slh:{self.seckey}"],
                              [{"txid": txid, "vout": vout, "scriptPubKey": self.script_hex, "amount": value / COIN}],
                              "DEFAULT")
        if not reply.get("complete"):
            raise HarnessError(f"signing failed: {reply.get('errors')}")
        return bytes.fromhex(reply["hex"])


def build_block(node, addr, pool, height, items, signer, workers):
    """items: [(prev, outputs)]. Signs in parallel and mines the block with generateblock. Returns the
    weight of every signed input."""
    unsigned = [unsigned_tx([(prev[0], prev[1])], outs) for prev, outs in items]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        signed = list(ex.map(lambda i: signer.sign(unsigned[i], items[i][0]), range(len(items))))
    node.rpc("generateblock", addr, [s.hex() for s in signed])
    for raw, (_, outs) in zip(unsigned, items):
        txid = txid_of(raw)
        for vout, (value, _) in enumerate(outs):
            pool.add(height + 1, txid, vout, value)
    return [weight_of(u, s) for u, s in zip(unsigned, signed)]


def build_chain(node, opts, cfg, sink):
    """Mines the funding prefix and the workload on node. Block 101 spends coinbase 1 into the spend outputs;
    blocks 102..T each carry the spends of the mode. Returns the chain description."""
    spends, blocks = cfg["spends"], cfg["blocks"]
    miner = node.rpc("createslhdsakey", seed_material(opts.seed).hex())
    addr, seckey = miner["address"], miner["seckey"]
    script_hex = node.rpc("validateaddress", addr)["scriptPubKey"]
    signer = Signer(node, seckey, script_hex)
    script = bytes.fromhex(script_hex)
    node.rpc("generatetoaddress", COINBASE_MATURITY, addr)
    pool = Pool()
    for h in range(1, COINBASE_MATURITY + 1):
        pool.add(h + COINBASE_MATURITY, *coinbase_entry(node, h))
    top = FUNDING_HEIGHT + blocks
    t0 = RUN_CLOCK.now()
    payment_weight = None
    for height in range(FUNDING_HEIGHT, top + 1):
        if height == FUNDING_HEIGHT:
            prev = pool.take(height, 1)[0]
            items = [(prev, fanout_outputs(prev[2], spends, script))]
        else:
            items = [(prev, payment_outputs(prev[2], script)) for prev in pool.take(height, spends)]
        block_weights = build_block(node, addr, pool, height, items, signer, SIGNING_WORKERS)
        if height == FUNDING_HEIGHT + 1:
            payment_weight = block_weights[0]
        pool.add(height + COINBASE_MATURITY, *coinbase_entry(node, height))
        if height % 100 == 0 or height == top:
            log(f"built block {height}/{top} ({RUN_CLOCK.now() - t0:.0f} s)", sink)
    if node.rpc("getblockcount") != top:
        raise HarnessError("the builder did not reach the workload tip")
    infos = []
    block_hashes = []
    for height in range(1, top + 1):
        block_hashes.append(node.rpc("getblockhash", height))
        if height > FUNDING_HEIGHT:
            stats = node.rpc("getblock", block_hashes[-1], 1)
            infos.append((height, len(stats["tx"]), stats["weight"]))
    hashes = utxo_hashes(node)
    return {"height": top, "tip": block_hashes[-1], "block_hashes": block_hashes, "payment_weight": payment_weight,
            "infos": infos, "seckey": seckey, "hash_serialized_3": hashes["hash_serialized_3"],
            "muhash": hashes["muhash"], "build_seconds": RUN_CLOCK.now() - t0}


# ---------------------------------------------------------------- the run

class Harness:
    def __init__(self, opts):
        self.opts = opts
        self.cfg = dict(MODES[opts.mode])
        if opts.attempts is not None:
            self.cfg["attempts"] = opts.attempts
        self.cache_on = self.cfg["cache"] if opts.cache is None else opts.cache
        self.repo = Path(opts.repo)
        self.bindir = Path(opts.bindir)
        self.root = Path(opts.workdir) / f"{opts.mode}-seed{opts.seed}"
        self.cache_root = Path(opts.workdir) / "cache"
        self.nodes = []
        self.failures = []
        self.series = {}
        self.calib = {}
        self.zero = {}
        self.reindex_results = {}
        self.sink = None
        self.load_avg = {}
        self.disk = {}
        self.meta = {}
        self.terminated = False
        self.info = {}  # the chain of obtain_chain; empty until it returns
        self.T = self.H0 = self.mid = None
        self.attempt = None  # {"series", "try"} of the series attempt in progress, else None

    def node(self, datadir, index, name):
        n = Node(self.bindir, datadir, index, name)
        self.nodes.append(n)
        return n

    def record_failure(self, label, problems, datadir):
        kept = None
        if datadir is not None and Path(datadir).exists():
            target = self.root / "failed" / label
            if target.exists():
                shutil.rmtree(target)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(datadir), str(target))
            kept = str(target)
        self.failures.append({"label": label, "problems": problems, "datadir_kept": kept})
        log(f"FAILED {label}: {'; '.join(problems)} (datadir kept: {kept})", self.sink)

    def preflight(self):
        self.root.mkdir(parents=True, exist_ok=True)
        self.sink = RunLog(self.root / "run.log")
        free = check_free_space(self.root, self.cfg["min_free_gb"])
        self.disk["before_gb"] = round(free, 2)
        log(f"free disk {free:.1f} GB at {self.root} (floor {self.cfg['min_free_gb']:g} GB)", self.sink)
        if not (self.bindir / "menhird").exists():
            raise PreflightRefused(f"no menhird at {self.bindir}: build the tree first")
        self.stop_reply = expected_stop_reply(self.bindir / "menhird")
        self.load_avg["start"] = round(os.getloadavg()[0], 2)

    def git_head(self):
        try:
            return subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD"], capture_output=True, text=True,
                                  check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            return "unknown"

    def fresh_ref(self):
        self.ref.close()
        shutil.rmtree(self.ref.dir, ignore_errors=True)
        self.ref.start_ready(self.cfg["sync_timeout"])

    def try_load_cache(self, key):
        final = self.cache_root / key
        if not final.exists():
            log(f"no cache for key {key[:12]}: building", self.sink)
            return None
        problems = []
        manifest = None
        try:
            manifest = json.loads((final / "manifest.json").read_text())
        except (OSError, ValueError) as e:
            problems.append(f"manifest unreadable: {e}")
        if manifest is not None:
            problems += validate_manifest(manifest, key)
        if not problems:
            digest = hashlib.sha256()
            try:
                with open(final / "blocks.bin", "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        digest.update(chunk)
            except OSError as e:
                problems.append(f"blocks.bin unreadable: {e}")
            else:
                if digest.hexdigest() != manifest["blocks_sha256"]:
                    problems.append("blocks.bin does not match the manifest: truncated or corrupt")
        if problems:
            log(f"cache {key[:12]} discarded: {'; '.join(problems)}", self.sink)
            shutil.rmtree(final, ignore_errors=True)
            return None
        self.fresh_ref()
        with open(final / "blocks.bin", "rb") as f:
            for expected in manifest["block_hashes"]:
                size = int.from_bytes(f.read(8), "little")
                raw = f.read(size)
                if len(raw) != size or block_header_hash(raw) != expected:
                    problems.append(f"block {expected[:16]} does not match the manifest")
                    break
                reply = self.ref.rpc("submitblock", raw.hex())
                if reply is not None:
                    problems.append(f"import rejected a cached block: {reply}")
                    break
        if not problems:
            hashes = utxo_hashes(self.ref)
            observed = {"height": self.ref.rpc("getblockcount"), "tip": self.ref.rpc("getbestblockhash"),
                        "hash_serialized_3": hashes["hash_serialized_3"], "muhash": hashes["muhash"], "infos": []}
            for height in range(FUNDING_HEIGHT + 1, manifest["height"] + 1):
                stats = self.ref.rpc("getblock", manifest["block_hashes"][height - 1], 1)
                observed["infos"].append((height, len(stats["tx"]), stats["weight"]))
            problems += validate_chain(manifest, observed, self.cfg["spends"], self.cfg["require_full"])
        if problems:
            log(f"cache {key[:12]} discarded after import: {'; '.join(problems)}", self.sink)
            shutil.rmtree(final, ignore_errors=True)
            return None
        log(f"cache {key[:12]} reused: {manifest['height']} blocks verified", self.sink)
        return {"height": manifest["height"], "tip": manifest["tip"], "block_hashes": manifest["block_hashes"],
                "payment_weight": manifest["payment_weight"], "hash_serialized_3": manifest["hash_serialized_3"],
                "muhash": manifest["muhash"], "from_cache": True, "build_seconds": 0.0}

    def store_cache(self, key, info, git, chainparams_sha):
        self.cache_root.mkdir(parents=True, exist_ok=True)
        tmp = self.cache_root / f".tmp-{key[:12]}-{os.getpid()}"
        shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir(parents=True)
        digest = hashlib.sha256()
        with open(tmp / "blocks.bin", "wb") as f:
            for height in range(1, info["height"] + 1):
                raw = bytes.fromhex(self.ref.rpc("getblock", info["block_hashes"][height - 1], 0))
                rec = len(raw).to_bytes(8, "little") + raw
                f.write(rec)
                digest.update(rec)
        manifest = {"key": key, "workload_version": WORKLOAD_VERSION, "seed": self.opts.seed,
                    "chainparams_sha256": chainparams_sha, "git_head": git, "spends": self.cfg["spends"],
                    "height": info["height"], "tip": info["tip"], "block_hashes": info["block_hashes"],
                    "payment_weight": info["payment_weight"], "hash_serialized_3": info["hash_serialized_3"],
                    "muhash": info["muhash"], "blocks_sha256": digest.hexdigest()}
        (tmp / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
        shutil.rmtree(self.cache_root / key, ignore_errors=True)
        os.rename(tmp, self.cache_root / key)
        log(f"cache {key[:12]} published ({info['height']} blocks)", self.sink)

    def obtain_chain(self):
        git = self.git_head()
        chainparams_sha = hashlib.sha256((self.repo / "src/kernel/chainparams.cpp").read_bytes()).hexdigest()
        key = cache_key(self.opts.seed, chainparams_sha, git, self.cfg["spends"], self.cfg["blocks"])
        self.meta = {"git_head": git, "chainparams_sha256": chainparams_sha, "cache_key": key}
        self.ref = self.node(self.root / "ref", 0, "ref")
        self.fresh_ref()
        info = self.try_load_cache(key) if self.cache_on else None
        if info is None:
            if self.cache_on:
                self.fresh_ref()
            info = build_chain(self.ref, self.opts, self.cfg, self.sink)
            problems = workload_problems(info["infos"], self.cfg["spends"], info["payment_weight"],
                                         self.cfg["require_full"])
            if problems:
                raise HarnessError("the builder produced a block that is not as specified: " + "; ".join(problems[:5]))
            log(f"chain built: {info['height']} blocks in {info['build_seconds']:.0f} s, payment weight "
                f"{info['payment_weight']} WU", self.sink)
            if self.cache_on:
                self.store_cache(key, info, git, chainparams_sha)
        self.load_avg["middle"] = round(os.getloadavg()[0], 2)
        return info

    def attempt_dir(self, series, n_try):
        return self.root / "attempts" / f"{series}-{n_try}"

    def snapshot(self):
        """Node 1 synced to H0 by submitblock and cleanly stopped: the snapshot every attempt copies."""
        n = self.node(self.root / "snap-node", 1, "snap")
        shutil.rmtree(n.dir, ignore_errors=True)
        n.start_ready(self.cfg["sync_timeout"])
        feed(self.ref, n, 1, self.H0)
        if n.rpc("getblockcount") != self.H0:
            raise HarnessError("the snapshot node is not at H0")
        n.stop_clean()
        self.snapshot_dir = clone_tree(n.dir, self.root / "snapshot")
        log(f"snapshot at H0={self.H0} of T={self.T}", self.sink)

    def start_attempt(self, series, n_try):
        d = clone_tree(self.snapshot_dir, self.attempt_dir(series, n_try))
        node = self.node(d, 1, f"node1:{series}-{n_try}")
        node.start_ready(self.cfg["sync_timeout"])
        height = node.rpc("getblockcount")
        if not height < self.T:
            raise HarnessError(f"attempt {series}-{n_try} starts at {height}, not below T={self.T}")
        if height != self.H0:
            raise HarnessError(f"attempt {series}-{n_try} starts at {height}, not H0={self.H0}")
        return node

    def calibrate(self):
        """Uninterrupted runs that set the kill windows: D_sync, D_stop, D_submit, D_flush."""
        n = self.start_attempt("cal-sync", 0)
        n.rpc("addnode", self.ref_addr, "onetry")
        t0 = RUN_CLOCK.now()
        wait_height(n, self.T, self.cfg["sync_timeout"])
        d_sync = RUN_CLOCK.now() - t0
        share = connect_ms_total(n.debug_log.read_text(errors="replace")) / 1000.0 / d_sync
        n.stop_clean()
        self.calib.update({"D_sync": d_sync, "connect_share": round(share, 4)})
        stops = []
        for k in range(CAL_STOPS):
            n = self.start_attempt("cal-clean", k)
            n.rpc("addnode", self.ref_addr, "onetry")
            self.sync_past_H0(n)
            stops.append(n.stop_clean()[1])
        self.calib.update({"D_stop": max(stops), "D_stop_samples": [round(s, 4) for s in stops]})
        n = self.start_attempt("cal-submit", 0)
        self.calib["D_submit"] = feed(self.ref, n, self.H0 + 1, self.T)
        n.stop_clean()
        n = self.start_attempt("cal-flush", 0)
        feed(self.ref, n, self.H0 + 1, self.mid)
        t0 = RUN_CLOCK.now()
        n.rpc("gettxoutsetinfo")
        self.calib["D_flush"] = RUN_CLOCK.now() - t0
        n.stop_clean()
        log(f"calibration: {self.calib}", self.sink)
        for name in ("cal-sync", "cal-submit", "cal-flush"):
            shutil.rmtree(self.attempt_dir(name, 0), ignore_errors=True)
        for k in range(CAL_STOPS):
            shutil.rmtree(self.attempt_dir("cal-clean", k), ignore_errors=True)

    def check_restart(self, label, datadir, bound, in_action=None):
        """Restart on the same datadir: no -reindex, no peers. Before any peer, height >= bound. Then peers
        and wait for T; both UTXO hashes of both nodes at T. A failure is permanent."""
        n = self.node(datadir, 1, f"check:{label}")
        problems = []
        recovery = None
        try:
            t0 = RUN_CLOCK.now()
            n.start_ready(self.cfg["sync_timeout"])
            before = n.rpc("getblockcount")
            if bound is not None and before < bound:
                problems.append(f"before peers getblockcount {before} < {bound}: the block index did not survive")
            n.rpc("addnode", self.ref_addr, "onetry")
            wait_height(n, self.T, self.cfg["sync_timeout"])
            recovery = RUN_CLOCK.now() - t0
            problems += compare_utxo(utxo_hashes(self.ref), utxo_hashes(n))
            if n.rpc("getbestblockhash") != self.info["tip"]:
                problems.append("tip differs from the reference tip")
        except NET_ERRORS as e:
            problems.append(str(e))
        if n.alive():
            try:
                n.stop_clean()
            except NET_ERRORS as e:
                problems.append(f"stop: {e}")
                n.kill9()
        result = {"label": label, "ok": not problems, "recovery_s": None if recovery is None else round(recovery, 3),
                  "in_action": in_action}
        if problems:
            self.record_failure(label, problems, datadir)
        else:
            shutil.rmtree(datadir, ignore_errors=True)
        log(f"check {label}: {'ok' if not problems else 'FAILED'} recovery={result['recovery_s']} s "
            f"in_action={in_action}", self.sink)
        return result

    def run_series(self, name, runner):
        K = self.cfg["attempts"]
        max_tries = 3 * K
        results, tries, early = [], 0, 0
        while len(results) < K and tries < max_tries:
            tries += 1
            self.attempt = {"series": name, "try": tries}
            outcome = runner(tries, random.Random(f"{self.opts.seed}:{name}:{tries}"))
            if outcome == "early-exit":
                early += 1
                log(f"series {name}: process exited before the kill on try {tries}; retried", self.sink)
                continue
            results.append(outcome)
        self.attempt = None
        self.series[name] = {"done": len(results), "tries": tries, "early_exits": early, "results": results}
        for problem in series_problems(name, len(results), K, tries, max_tries):
            self.failures.append({"label": f"series:{name}", "problems": [problem], "datadir_kept": None})
            log(f"FAILED {problem}", self.sink)

    def series_sync(self):
        def run(n_try, rng):
            node = self.start_attempt("sync", n_try)
            node.rpc("addnode", self.ref_addr, "onetry")
            RUN_CLOCK.sleep(kill_delay(rng, self.calib["D_sync"]))
            node.kill9()
            return self.check_restart(f"sync-{n_try}", node.dir, self.H0)
        self.run_series("sync", run)

    def series_submit(self):
        def run(n_try, rng):
            node = self.start_attempt("submit", n_try)
            in_action = kill_after_start(
                node, kill_delay(rng, self.calib["D_submit"]),
                lambda start: feed(self.ref, node, self.H0 + 1, self.T, started=start))
            if self.opts.fixture == "corrupt-block" and n_try == 1:
                self.corrupt_block_file(node.dir)
            return self.check_restart(f"submit-{n_try}", node.dir, self.H0, in_action=in_action)
        self.run_series("submit", run)

    def corrupt_block_file(self, datadir):
        blocks = Path(datadir) / "mnhregtest" / "blocks"
        blk = sorted(blocks.glob("blk?????.dat"))[-1]  # the file that holds the tip
        size = blk.stat().st_size
        keep = min(size, 4096)  # the snapshot's blocks start within the first KiB: VerifyDB reads them at startup
        os.truncate(blk, keep)
        log(f"fixture: truncated {blk} from {size} to {keep} bytes", self.sink)

    def series_flush(self):
        def run(n_try, rng):
            node = self.start_attempt("flush", n_try)
            feed(self.ref, node, self.H0 + 1, self.mid)

            def flush(start):
                start()
                node.rpc("gettxoutsetinfo")
            in_action = kill_after_start(node, kill_delay(rng, self.calib["D_flush"]), flush)
            return self.check_restart(f"flush-{n_try}", node.dir, self.H0, in_action=in_action)
        self.run_series("flush", run)

    def sync_past_H0(self, node):
        """Waits until node is one block above the snapshot height: the state the clean series stops in, and the
        state D_stop is measured in (a stop after a longer sync flushes more and exits later)."""
        deadline = RUN_CLOCK.now() + self.cfg["sync_timeout"]
        while node.rpc("getblockcount") <= self.H0:
            if RUN_CLOCK.now() > deadline:
                raise HarnessError(f"{node.name} did not sync past H0 within {self.cfg['sync_timeout']} s")
            time.sleep(0.05)

    def series_clean(self):
        def run(n_try, rng):
            node = self.start_attempt("clean", n_try)
            node.rpc("addnode", self.ref_addr, "onetry")
            self.sync_past_H0(node)
            reply = node.rpc("stop")
            check_stop_reply(reply, self.stop_reply)
            t_stop = RUN_CLOCK.now()
            exited = {}

            def watch():  # when the process exits: by itself, or by the kill below
                node.proc.wait()
                exited["s"] = round(RUN_CLOCK.now() - t_stop, 3)
            watcher = threading.Thread(target=watch, daemon=True)
            watcher.start()
            state = {"early": False}
            delay = kill_delay(rng, self.calib["D_stop"])

            def kill_or_note():
                state["early"] = not node.kill9()
            timer = RunTimer(delay, kill_or_note)
            timer.start()
            timer.join_and_raise()
            watcher.join()
            if state["early"]:
                log(f"series clean: try {n_try} exited {exited.get('s')} s after stop, before its kill at "
                    f"{delay:.3f} s; retried", self.sink)
                shutil.rmtree(node.dir, ignore_errors=True)
                return "early-exit"
            result = self.check_restart(f"clean-{n_try}", node.dir, self.H0)
            result["kill_delay_s"] = round(delay, 3)
            result["exit_s"] = exited.get("s")
            return result
        self.run_series("clean", run)

    def sync_from_zero(self):
        z = self.node(self.root / "zero", 2, "zero")
        shutil.rmtree(z.dir, ignore_errors=True)
        z.start_ready(self.cfg["sync_timeout"])
        peak = {"rss_kb": 0}
        stop = threading.Event()

        def sample():
            while not stop.is_set() and z.alive():
                out = subprocess.run(["ps", "-o", "rss=", "-p", str(z.proc.pid)], capture_output=True, text=True)
                if out.stdout.strip().isdigit():
                    peak["rss_kb"] = max(peak["rss_kb"], int(out.stdout.strip()))
                stop.wait(1.0)
        sampler = threading.Thread(target=sample, daemon=True)
        sampler.start()
        z.rpc("addnode", self.ref_addr, "onetry")
        t0 = RUN_CLOCK.now()
        wait_height(z, self.T, self.cfg["long_timeout"])
        wall = RUN_CLOCK.now() - t0
        cpu_out = subprocess.run(["ps", "-o", "time=", "-p", str(z.proc.pid)], capture_output=True, text=True)
        stop.set()
        sampler.join()
        zero_hashes = utxo_hashes(z)
        hash_problems = compare_utxo(utxo_hashes(self.ref), zero_hashes)
        z.stop_clean()
        self.zero = {"wall_s": round(wall, 2), "blocks_per_s": round(self.T / wall, 2),
                     "peak_rss_mb": round(peak["rss_kb"] / 1024, 1),
                     "cpu_s": round(parse_ps_time(cpu_out.stdout), 2), "hash_problems": hash_problems,
                     "utxo": zero_hashes}
        log(f"sync from zero: {self.zero}", self.sink)
        if hash_problems:
            self.record_failure("zero-sync", hash_problems, None)
        clone_tree(z.dir, self.root / "zero-final")
        self.zero["kills"] = []
        for frac, name in ((1 / 3, "zero-kill-1of3"), (2 / 3, "zero-kill-2of3")):
            node = self.start_attempt_zero(name)
            node.rpc("addnode", self.ref_addr, "onetry")
            RUN_CLOCK.sleep(frac * wall)
            node.kill9()
            self.zero["kills"].append(self.check_restart(name, node.dir, None))

    def start_attempt_zero(self, name):
        d = self.attempt_dir(name, 0)
        shutil.rmtree(d, ignore_errors=True)
        node = self.node(d, 2, f"node2:{name}")
        node.start_ready(self.cfg["sync_timeout"])
        return node

    def reindex_run(self, extra, datadir):
        """Starts datadir with extra, waits for T, compares both hashes before the stop, stops cleanly.
        Returns the wall time, the problems and the debug.log text written by this run."""
        n = self.node(datadir, 2, f"reindex:{' '.join(extra)}")
        offset = n.debug_log.stat().st_size if n.debug_log.exists() else 0
        t0 = RUN_CLOCK.now()
        n.start_ready(self.cfg["long_timeout"], extra)
        wait_height(n, self.T, self.cfg["long_timeout"])
        wall = RUN_CLOCK.now() - t0
        hashes = utxo_hashes(n)
        problems = compare_utxo(utxo_hashes(self.ref), hashes)
        n.stop_clean()
        with open(n.debug_log, "rb") as f:
            f.seek(offset)
            text = f.read().decode(errors="replace")
        return wall, problems, text, hashes

    def reindex(self):
        src = clone_tree(self.root / "zero-final", self.root / "reindex")
        wall, problems, text, hashes = self.reindex_run(["-reindex"], src)
        markers = reindex_markers(text, self.T)
        if not markers["reindex"]:
            problems.append("-reindex left no marker in debug.log: the block index was not rebuilt")
        self.reindex_results["reindex"] = {"wall_s": round(wall, 2), "blocks_per_s": round(self.T / wall, 2),
                                   "marker": markers["reindex"], "utxo": hashes}
        if problems:
            self.record_failure("reindex", problems, None)
        wall, problems, text, hashes = self.reindex_run(["-reindex-chainstate"], src)
        markers = reindex_markers(text, self.T)
        if not markers["reindex-chainstate"]:
            problems.append("-reindex-chainstate left no marker in debug.log: the chainstate was not rebuilt")
        self.reindex_results["reindex-chainstate"] = {"wall_s": round(wall, 2), "blocks_per_s": round(self.T / wall, 2),
                                              "marker": markers["reindex-chainstate"], "utxo": hashes}
        if problems:
            self.record_failure("reindex-chainstate", problems, None)
        log(f"reindex: {self.reindex_results}", self.sink)

    def write_report(self, verdict, code, abort=None):
        """report.json: the state of the run and its verdict; abort names the cause, the attempt and the time of an
        aborted run. The report is written to a temporary file in the same directory, fsynced and renamed over
        report.json, so a write that fails leaves the previous report as it was. Raises OSError when the write fails."""
        report = {"mode": self.opts.mode, "seed": self.opts.seed, "meta": self.meta, "T": self.T, "H0": self.H0,
                  "mid": self.mid, "payment_weight": self.info.get("payment_weight"), "calibration": self.calib,
                  "series": self.series, "zero": self.zero, "reindex": self.reindex_results, "failures": self.failures,
                  "load_avg": self.load_avg, "disk": self.disk, "build_seconds": self.info.get("build_seconds"),
                  "from_cache": self.info.get("from_cache", False), "verdict": verdict, "exit_code": code}
        if abort is not None:
            report["abort"] = abort
        self.root.mkdir(parents=True, exist_ok=True)
        text = json.dumps(report, indent=1, sort_keys=True, default=str) + "\n"
        fd, tmp = tempfile.mkstemp(dir=self.root, prefix=".report.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.root / "report.json")
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def publish(self, verdict, code, abort=None):
        """write_report, and a write that fails does not raise: the verdict and the error go to stderr, and the exit code
        is REPORT_FAILED_EXIT, so no bare traceback replaces the outcome of the run."""
        try:
            self.write_report(verdict, code, abort)
        except OSError as e:
            print(f"crash_recovery: verdict {verdict}: report.json was not written: {e}", file=sys.stderr, flush=True)
            return REPORT_FAILED_EXIT
        return code

    def finish(self):
        for problem in missing_series_problems(self.series, REQUIRED_SERIES):
            self.failures.append({"label": "series", "problems": [problem], "datadir_kept": None})
        self.load_avg["end"] = round(os.getloadavg()[0], 2)
        self.disk["after_gb"] = round(free_gb(self.root), 2)
        code = exit_code(self.failures)
        verdict = "PASS" if code == 0 else "FAIL"
        published = self.publish(verdict, code)
        if published == code:
            log(f"verdict: {verdict}, {len(self.failures)} recorded failures; report "
                f"{self.root / 'report.json'}", self.sink)
        return published

    def abort(self, e):
        """An exception that escapes the run ends it as an aborted attempt, an RPC timeout included: report.json has
        verdict "aborted", with the cause (the innermost exception of the chain: type, message, RPC method; the wrappers
        above it are listed), the attempt in progress and the time. The traceback goes to run.log. Returns ABORTED_EXIT,
        or REPORT_FAILED_EXIT when the report cannot be written."""
        cause, wrappers = root_cause(e)
        info = {"type": type(cause).__name__, "message": str(cause), "method": getattr(cause, "method", None),
                "wrapped_by": [{"type": type(w).__name__, "message": str(w)} for w in wrappers]}
        log(f"ABORTED in attempt {self.attempt}: {info['type']}: {info['message']}", self.sink)
        if self.sink is not None:
            self.sink.write("".join(traceback.format_exception(e)))
            self.sink.flush()
        return self.publish("aborted", ABORTED_EXIT,
                            {"cause": info, "attempt": self.attempt, "time": time.strftime("%Y-%m-%dT%H:%M:%S%z")})

    def discard_scratch(self):
        """An interrupted run leaves no node datadir: the directories of its run go; run.log and failed/ stay."""
        if not self.root.is_dir():
            return
        for child in self.root.iterdir():
            if child.is_dir() and child.name != "failed":
                shutil.rmtree(child, ignore_errors=True)

    def run(self):
        try:
            self.preflight()
            self.info = self.obtain_chain()
            self.T = self.info["height"]
            self.H0 = self.T // 2
            self.mid = self.H0 + (self.T - self.H0) // 2
            self.ref_addr = f"127.0.0.1:{self.ref.p2p}"
            self.snapshot()
            self.calibrate()
            self.series_sync()
            self.series_submit()
            self.series_flush()
            self.series_clean()
            self.sync_from_zero()
            self.reindex()
            return self.finish()
        except (KeyboardInterrupt, Terminated):
            self.terminated = True
            raise
        except PreflightRefused:
            raise
        except Exception as e:
            # A signal interrupting Condition.wait() can surface as a RuntimeError while the lock is restored
            # (Python 3.15); preserve the original interruption and the same cleanup as a direct signal.
            if isinstance(e.__context__, (KeyboardInterrupt, Terminated)):
                self.terminated = True
                raise e.__context__
            return self.abort(e)
        finally:
            for n in self.nodes:
                try:
                    n.close()
                except OSError as e:  # the verdict stands: the node is named on stderr and the cleanup goes on
                    print(f"crash_recovery: {n.name} could not be stopped: {e}", file=sys.stderr, flush=True)
            if self.sink is not None:
                self.sink.close()
            if self.terminated:
                self.discard_scratch()


def parse_args(argv):
    p = argparse.ArgumentParser(description="Crash and recovery test (see the module docstring).")
    p.add_argument("--mode", choices=sorted(MODES), default="short")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--port-base", type=int, default=None,
                   help="first port of the leased window (default: TEST_RUNNER_PORT_MIN, set by port-run.sh)")
    p.add_argument("--repo", default=str(REPO), help="the worktree (git HEAD and chainparams.cpp)")
    p.add_argument("--bindir", default=str(BIN_DIR))
    p.add_argument("--workdir", default=str(REPO / "build" / "crash-recovery"))
    p.add_argument("--attempts", type=int, default=None, help="K per series (default by mode)")
    p.add_argument("--cache", action=argparse.BooleanOptionalAction, default=None,
                   help="reuse a verified chain cache (default: on for measure, off for short)")
    p.add_argument("--fixture", choices=["none", "corrupt-block"], default="none",
                   help="corrupt-block truncates a block file of one copy: the recorded-failure path")
    opts = p.parse_args(argv)
    base = opts.port_base if opts.port_base is not None else os.environ.get("TEST_RUNNER_PORT_MIN")
    if base is None:
        p.error("no port window: run through port-run.sh (it sets TEST_RUNNER_PORT_MIN) or pass --port-base")
    opts.port_base = int(base)
    return opts


def main(argv=None):
    opts = parse_args(sys.argv[1:] if argv is None else argv)
    SIGTERM_SEEN[0] = False
    previous = signal.signal(signal.SIGTERM, on_sigterm)
    try:
        PORT_BASE[0] = check_port_window(opts.port_base)
        return Harness(opts).run()
    except HarnessError as e:
        print(f"crash_recovery: {e}", file=sys.stderr)
        return 3 if "free disk" in str(e) else 1
    except Terminated as e:
        print(f"crash_recovery: stopped by signal {e.signum}: nodes stopped, run datadirs removed", file=sys.stderr)
        return 128 + e.signum
    except KeyboardInterrupt:
        print("crash_recovery: interrupted: nodes stopped, run datadirs removed", file=sys.stderr)
        return 130
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    sys.exit(main())

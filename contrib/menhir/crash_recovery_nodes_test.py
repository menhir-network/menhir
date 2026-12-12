#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The tests of crash_recovery.py that need a real menhird on a leased port window: the branches that run a
node, and whole short runs on the same ports. Without TEST_RUNNER_PORT_MIN every test here skips, so run-python-suite.sh
fails the file. ctest runs it through port-run.sh (label menhir-nodes), which leases the window. The pure helpers are in
crash_recovery_test.py."""

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path[:] = [p for p in sys.path if p != str(Path(__file__).resolve().parent)]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import crash_recovery as cr  # noqa: E402
from crash_recovery_test import UNIT_DIR, child_env, run_identity, snippet_command  # noqa: E402

# The binaries of this build (crash_recovery.BIN_DIR: the CMake binary directory that ctest passes in MNH_BIN_DIR).
BIN_DIR = cr.BIN_DIR


def harness_command(*args):
    """The harness as a child process. CRASH_RECOVERY_COVERAGE=1 runs the child under coverage.py (branch data in
    parallel files next to COVERAGE_FILE), so the signal paths of a child count in the combined report."""
    cmd = [sys.executable]
    if os.environ.get("CRASH_RECOVERY_COVERAGE"):
        cmd += ["-m", "coverage", "run", "--parallel-mode", "--branch"]
    return [*cmd, cr.__file__, *args]


def pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


@unittest.skipUnless(os.environ.get("TEST_RUNNER_PORT_MIN") and (BIN_DIR / "menhird").exists(),
                     "needs a leased port window (port-run.sh) and a built menhird")
class RealNodes(unittest.TestCase):
    """Branches that need a real menhird on the leased ports. The node is the tree's own binary."""

    @classmethod
    def setUpClass(cls):
        cr.PORT_BASE[0] = cr.check_port_window(int(os.environ["TEST_RUNNER_PORT_MIN"]))
        cls.bindir = BIN_DIR

    def setUp(self):
        self.nodes = []

    def tearDown(self):
        for n in self.nodes:
            n.close()

    def node(self, name, index):
        n = cr.Node(self.bindir, UNIT_DIR / "nodes" / name, index, name)
        self.nodes.append(n)
        return n

    def test_wait_ready_gives_up_when_nothing_answers(self):
        n = self.node("silent", 5)
        n.proc = subprocess.Popen(["sleep", "30"])
        with self.assertRaises(cr.HarnessError) as ctx:
            n.wait_ready(0.3)
        self.assertIn("RPC not ready", str(ctx.exception))

    def test_kill9_reports_a_process_that_is_not_running(self):
        n = self.node("kill", 4)
        self.assertFalse(n.kill9())
        n.proc = subprocess.Popen(["sleep", "30"])
        self.assertTrue(n.kill9())
        self.assertFalse(n.kill9())

    def test_a_kill_that_raises_leaves_killed_false(self):
        # Node.kill9 itself, on a real process whose kill is refused: the flag is set once the kill has been sent, so it
        # stays False, and the process is still running.
        n = self.node("kill-raises", 6)
        n.proc = subprocess.Popen(["sleep", "30"])
        with mock.patch.object(n.proc, "kill", side_effect=PermissionError("kill refused")):
            with self.assertRaises(PermissionError):
                n.kill9()
        self.assertFalse(n.killed)
        self.assertIsNone(n.proc.poll())  # tearDown's close() kills it

    def test_start_ready_gives_up_when_the_rpc_port_is_taken(self):
        n = self.node("taken", 3)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", n.rpc_port))
        sock.listen(1)
        try:
            with self.assertRaises(cr.HarnessError):
                n.start_ready(60)
        finally:
            sock.close()
        self.assertIn("Unable to bind", n.debug_log.read_text(errors="replace"))

    def test_wait_height_rejects_a_node_above_the_target_and_a_deadline(self):
        n = self.node("fresh", 0)
        n.start_ready(60)
        with self.assertRaises(cr.HarnessError) as above:
            cr.wait_height(n, -1, 10)
        self.assertIn("above the target", str(above.exception))
        with self.assertRaises(cr.HarnessError) as late:
            cr.wait_height(n, 5, 0.0)
        self.assertIn("not 5", str(late.exception))

    def test_feed_stops_at_a_block_the_destination_rejects(self):
        n = self.node("feeder", 0)
        n.start_ready(60)
        addr = n.rpc("createslhdsakey", cr.seed_material(1).hex())["address"]
        n.rpc("generatetoaddress", 1, addr)
        with self.assertRaises(cr.HarnessError) as ctx:
            cr.feed(n, n, 1, 1)
        self.assertIn("rejected block 1", str(ctx.exception))

    def test_signer_refuses_a_signature_that_does_not_satisfy_the_script(self):
        n = self.node("signer", 1)
        n.start_ready(60)
        addr = n.rpc("createslhdsakey", cr.seed_material(1).hex())["address"]
        n.rpc("generatetoaddress", 1, addr)
        script_hex = n.rpc("validateaddress", addr)["scriptPubKey"]
        txid, vout, value = cr.coinbase_entry(n, 1)
        other_key = n.rpc("createslhdsakey", cr.seed_material(2).hex())["seckey"]
        unsigned = cr.unsigned_tx([(txid, vout)], cr.payment_outputs(value, bytes.fromhex(script_hex)))
        with self.assertRaises(cr.HarnessError) as ctx:
            cr.Signer(n, other_key, script_hex).sign(unsigned, (txid, vout, value))
        self.assertIn("signing failed", str(ctx.exception))

    def test_sync_past_H0_gives_up_at_the_deadline(self):
        n = self.node("stalled", 7)
        n.start_ready(60)
        h = cr.Harness(cr.parse_args(["--mode", "short", "--port-base", str(cr.PORT_BASE[0]),
                                      "--workdir", str(UNIT_DIR / "stalled")]))
        h.H0 = 0
        h.cfg["sync_timeout"] = 0.5
        with self.assertRaises(cr.HarnessError) as ctx:
            h.sync_past_H0(n)
        self.assertIn("did not sync past H0", str(ctx.exception))

    def test_a_cached_block_the_node_rejects_discards_the_entry(self):
        workdir = UNIT_DIR / "rejected-cache"
        shutil.rmtree(workdir, ignore_errors=True)
        h = cr.Harness(cr.parse_args(["--mode", "short", "--port-base", str(cr.PORT_BASE[0]),
                                      "--workdir", str(workdir)]))
        h.ref = h.node(h.root / "ref", 0, "ref")
        self.addCleanup(h.ref.close)
        raw = bytes(80) + b"\x00"  # a header and an empty transaction list: the node rejects it
        rec = len(raw).to_bytes(8, "little") + raw
        key, git, chainparams = run_identity()
        entry = h.cache_root / key
        entry.mkdir(parents=True)
        (entry / "blocks.bin").write_bytes(rec)
        block = cr.block_header_hash(raw)
        (entry / "manifest.json").write_text(json.dumps({
            "key": key, "workload_version": cr.WORKLOAD_VERSION, "seed": 1, "chainparams_sha256": chainparams,
            "git_head": git, "spends": 10, "height": 1, "tip": block, "block_hashes": [block],
            "payment_weight": 16832, "hash_serialized_3": "hs", "muhash": "mu",
            "blocks_sha256": hashlib.sha256(rec).hexdigest()}))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result = h.try_load_cache(key)
        self.assertIsNone(result)
        self.assertIn("import rejected a cached block", out.getvalue())
        self.assertFalse(entry.exists())

    def test_a_cached_block_that_does_not_hash_to_its_manifest_entry_is_discarded(self):
        workdir = UNIT_DIR / "mismatched-cache"
        shutil.rmtree(workdir, ignore_errors=True)
        h = cr.Harness(cr.parse_args(["--mode", "short", "--port-base", str(cr.PORT_BASE[0]),
                                      "--workdir", str(workdir)]))
        h.ref = h.node(h.root / "ref", 0, "ref")
        self.addCleanup(h.ref.close)
        raw = bytes(80) + b"\x00"
        rec = len(raw).to_bytes(8, "little") + raw
        key, git, chainparams = run_identity()
        entry = h.cache_root / key
        entry.mkdir(parents=True)
        (entry / "blocks.bin").write_bytes(rec)
        (entry / "manifest.json").write_text(json.dumps({
            "key": key, "workload_version": cr.WORKLOAD_VERSION, "seed": 1, "chainparams_sha256": chainparams,
            "git_head": git, "spends": 10, "height": 1, "tip": "1" * 64, "block_hashes": ["1" * 64],
            "payment_weight": 16832, "hash_serialized_3": "hs", "muhash": "mu",
            "blocks_sha256": hashlib.sha256(rec).hexdigest()}))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result = h.try_load_cache(key)
        self.assertIsNone(result)
        self.assertIn("does not match the manifest", out.getvalue())
        self.assertFalse(entry.exists())


NEEDS_NODES = unittest.skipUnless(os.environ.get("TEST_RUNNER_PORT_MIN") and (BIN_DIR / "menhird").exists(),
                                  "needs a leased port window (port-run.sh) and a built menhird")


@NEEDS_NODES
class RealRuns(unittest.TestCase):
    """Whole short runs on the leased ports: the signal paths, kills forced to zero delay, a cache entry whose
    blocks.bin is missing."""

    @classmethod
    def setUpClass(cls):
        cls.base = cr.check_port_window(int(os.environ["TEST_RUNNER_PORT_MIN"]))

    def test_zero_delay_kills_still_land_inside_submit_and_flush(self):
        workdir = UNIT_DIR / "zero-delay"
        shutil.rmtree(workdir, ignore_errors=True)
        real = cr.kill_delay
        cr.kill_delay = lambda rng, bound: 0.0
        try:
            code = cr.main(["--mode", "short", "--seed", "40", "--attempts", "1", "--port-base", str(self.base),
                            "--workdir", str(workdir)])
        finally:
            cr.kill_delay = real
        self.assertEqual(code, 0)
        report = json.loads((workdir / "short-seed40" / "report.json").read_text())
        for series in ("submit", "flush"):
            results = report["series"][series]["results"]
            self.assertEqual(len(results), 1)
            self.assertTrue(results[0]["in_action"], series)

    def signal_run(self, sig, expected_code):
        workdir = UNIT_DIR / f"signal-{sig.name}"
        shutil.rmtree(workdir, ignore_errors=True)
        proc = subprocess.Popen(harness_command("--mode", "short", "--seed", "1", "--port-base", str(self.base),
                                                "--workdir", str(workdir)),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        lines, reached = [], threading.Event()

        def read():
            for line in proc.stdout:
                lines.append(line)
                if "node1:sync-1: RPC ready" in line:
                    reached.set()
        reader = threading.Thread(target=read, daemon=True)
        reader.start()

        def recorded():
            return [int(p) for line in list(lines) for p in re.findall(r"started, pid (\d+)", line)]
        try:
            self.assertTrue(reached.wait(600), "".join(lines[-30:]))
            proc.send_signal(sig)
            code = proc.wait(timeout=30)
            reader.join(30)
            pids = recorded()
            self.assertGreaterEqual(len(pids), 2)
            for pid in pids:
                self.assertFalse(pid_alive(pid), f"node pid {pid} still running after the harness exited")
            self.assertEqual(code, expected_code, "".join(lines[-30:]))
            leftover = sorted(p.name for p in (workdir / "short-seed1").iterdir())
            self.assertEqual(leftover, ["run.log"])
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            reader.join(30)
            proc.stdout.close()
            for pid in recorded():  # a failed run must not leave its nodes behind
                if pid_alive(pid):
                    os.kill(pid, signal.SIGKILL)

    def test_sigterm_stops_every_node_and_removes_the_run_datadirs(self):
        self.signal_run(signal.SIGTERM, 143)

    def test_sigint_takes_the_same_cleanup(self):
        self.signal_run(signal.SIGINT, 130)

    def test_sigint_during_thread_condition_restore_keeps_interrupt_semantics(self):
        workdir = UNIT_DIR / "signal-condition"
        shutil.rmtree(workdir, ignore_errors=True)
        cr.PORT_BASE[0] = self.base
        h = cr.Harness(cr.parse_args(["--mode", "short", "--seed", "1", "--port-base", str(self.base),
                                      "--workdir", str(workdir)]))

        def interrupt_condition(frame, event, arg):
            if (event == "call" and frame.f_code.co_name == "_acquire_restore"
                    and frame.f_globals.get("__name__") == "threading"):
                sys.settrace(None)
                signal.raise_signal(signal.SIGINT)
            return interrupt_condition

        try:
            sys.settrace(interrupt_condition)
            with self.assertRaises(KeyboardInterrupt):
                h.run()
        finally:
            sys.settrace(None)
        self.assertTrue(h.terminated)
        self.assertTrue(all(not node.alive() for node in h.nodes))
        self.assertEqual(sorted(p.name for p in h.root.iterdir()), ["run.log"])

    def test_a_cache_entry_without_blocks_bin_is_rebuilt_and_the_run_passes(self):
        workdir = UNIT_DIR / "cache-run"
        shutil.rmtree(workdir, ignore_errors=True)
        h = cr.Harness(cr.parse_args(["--mode", "short", "--seed", "1", "--port-base", str(self.base),
                                      "--workdir", str(workdir)]))
        key, git, chainparams = run_identity()
        entry = h.cache_root / key
        entry.mkdir(parents=True)
        (entry / "manifest.json").write_text(json.dumps({
            "key": key, "workload_version": cr.WORKLOAD_VERSION, "seed": 1, "chainparams_sha256": chainparams,
            "git_head": git, "spends": 10, "height": 0, "tip": "0" * 64, "block_hashes": [],
            "payment_weight": 16832, "hash_serialized_3": "hs", "muhash": "mu",
            "blocks_sha256": hashlib.sha256(b"").hexdigest()}))
        done = subprocess.run(harness_command("--mode", "short", "--seed", "1", "--cache", "--port-base",
                                              str(self.base), "--workdir", str(workdir)),
                              capture_output=True, text=True, timeout=1200)
        self.assertEqual(done.returncode, 0, done.stdout[-2000:] + done.stderr[-2000:])
        self.assertIn("blocks.bin unreadable", done.stdout)
        self.assertIn(f"cache {key[:12]} published", done.stdout)

    def test_clean_series_retries_a_node_that_exits_before_its_kill(self):
        workdir = UNIT_DIR / "clean-early"
        shutil.rmtree(workdir, ignore_errors=True)
        cached = UNIT_DIR / "cache-run" / "cache"
        if cached.exists():
            shutil.copytree(cached, workdir / "cache")
        cr.PORT_BASE[0] = self.base
        h = cr.Harness(cr.parse_args(["--mode", "short", "--seed", "1", "--attempts", "1", "--cache",
                                      "--port-base", str(self.base), "--workdir", str(workdir)]))
        try:
            h.preflight()
            h.info = h.obtain_chain()
            h.T = h.info["height"]
            h.H0 = h.T // 2
            h.mid = h.H0 + (h.T - h.H0) // 2
            h.ref_addr = f"127.0.0.1:{h.ref.p2p}"
            h.snapshot()
            h.calibrate()
            # Make the real stop finish before its kill, using the stop measured in this run.
            h.calib["D_stop"] *= 100
            h.series_clean()
            self.assertGreater(h.series["clean"]["early_exits"], 0)
        finally:
            for node in h.nodes:
                node.close()
            if h.sink is not None:
                h.sink.close()


def rpc_reply(result):
    return json.dumps({"result": result, "error": None, "id": "a5"}).encode()


CHILD_RPC = r"""
import sys
from pathlib import Path
import crash_recovery as cr
port, timeout, step, datadir = int(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3]), Path(sys.argv[4])
cr.RPC_TIMEOUT, cr.RPC_SLICE = timeout, step
node = cr.Node(datadir, datadir, 0, "child")
node.rpc_port = port
print(node.rpc("getblockcount"), flush=True)
"""


class FakeRpcServer:
    """A JSON-RPC endpoint on a real socket of the leased window. One connection at a time, one request per connection,
    as Node.rpc sends them. The reply is answer(request) after hold seconds from the request; with hold None it is never
    sent, and the connection is dropped by close()."""

    def __init__(self, port, answer, hold):
        self.port, self.answer, self.hold = port, answer, hold
        self.received = threading.Event()
        self.closing = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(4)
        self.sock.settimeout(0.1)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.closing.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            with conn:
                self.handle(conn)

    def handle(self, conn):
        conn.settimeout(30)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        length = int(re.search(rb"Content-Length: (\d+)", head, re.IGNORECASE).group(1))
        while len(body) < length:
            body += conn.recv(4096)
        request = json.loads(body[:length])
        self.received.set()
        release = None if self.hold is None else time.monotonic() + self.hold
        while not self.closing.is_set() and (release is None or time.monotonic() < release):
            time.sleep(0.02)
        if self.closing.is_set():
            return
        payload = self.answer(request)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n"
                     b"Connection: close\r\n\r\n" % len(payload) + payload)

    def close(self):
        self.closing.set()
        self.thread.join(10)
        self.sock.close()


class RpcReplies(unittest.TestCase):
    """The RPC wait against a real socket endpoint on the leased window: a stop of the run during a call, a reply that
    never comes, a reply that is no JSON-RPC object, a refused connection, and the report an aborted attempt leaves."""

    @classmethod
    def setUpClass(cls):
        cls.base = cr.check_port_window(int(os.environ["TEST_RUNNER_PORT_MIN"]))

    def setUp(self):
        self.servers = []
        self.saved = {name: getattr(cr, name) for name in ("RPC_TIMEOUT", "RPC_SLICE") if hasattr(cr, name)}

    def tearDown(self):
        for server in self.servers:
            server.close()
        for name, value in self.saved.items():
            setattr(cr, name, value)

    def port(self, offset):
        """A port of the leased window for a test endpoint: never the soak devnet's (47000-47999), never past the window."""
        port = self.base + offset
        if offset >= 1000 or port in cr.SOAK_RANGE:
            raise AssertionError(f"port {port} is outside the test endpoints of window {self.base}")
        return port

    def server(self, offset, answer, hold):
        server = FakeRpcServer(self.port(offset), answer, hold)
        self.servers.append(server)
        return server

    def budget(self, timeout, step):
        cr.RPC_TIMEOUT, cr.RPC_SLICE = timeout, step

    def endpoint(self, offset, name):
        datadir = UNIT_DIR / "endpoints" / name
        datadir.mkdir(parents=True, exist_ok=True)
        (datadir / ".cookie").write_text("user:password")
        node = cr.Node(BIN_DIR, datadir, 0, name)
        node.rpc_port = self.port(offset)
        return node

    def harness(self, name):
        h = cr.Harness(cr.parse_args(["--mode", "short", "--port-base", str(self.base), "--workdir", str(UNIT_DIR)]))
        h.root = UNIT_DIR / name
        shutil.rmtree(h.root, ignore_errors=True)
        h.root.mkdir(parents=True)
        return h

    def test_a_paused_run_does_not_time_out_its_rpc_call(self):
        # The reply comes 3.6 s after the request. The run is stopped (SIGSTOP of its own process group) from 0.3 s to
        # 3.3 s after the request: a 3 s stop, longer than the 3 s RPC_TIMEOUT. The call completes once the stop lifts.
        datadir = UNIT_DIR / "endpoints" / "paused"
        datadir.mkdir(parents=True, exist_ok=True)
        (datadir / ".cookie").write_text("user:password")
        server = self.server(960, lambda request: rpc_reply(7), hold=3.6)
        proc = subprocess.Popen(snippet_command(CHILD_RPC, str(server.port), "3", "0.2", str(datadir)),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
                                env=child_env())
        try:
            self.assertTrue(server.received.wait(60), "the request never arrived")
            time.sleep(0.3)
            os.killpg(proc.pid, signal.SIGSTOP)
            time.sleep(3.0)
            os.killpg(proc.pid, signal.SIGCONT)
            out, err = proc.communicate(timeout=60)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        self.assertEqual(proc.returncode, 0, err)
        self.assertEqual(out.strip(), "7")

    def test_b_a_call_without_a_pause_ends_its_attempt_as_aborted(self):
        self.budget(1.0, 0.2)
        self.server(961, lambda request: rpc_reply(0), hold=None)  # never answers before close()
        node = self.endpoint(961, "silent")
        h = self.harness("rpc-timeout")
        began = time.monotonic()
        try:
            h.run_series("sync", lambda n_try, rng: node.rpc("getblockcount"))
        except Exception as e:  # Harness.run() ends an exception that escapes its phases the same way
            code = h.abort(e)
        else:
            self.fail("an RPC call with no reply returned")
        elapsed = time.monotonic() - began
        self.assertGreaterEqual(elapsed, 0.9)
        self.assertLess(elapsed, 30)
        self.assertEqual(code, cr.ABORTED_EXIT)
        report = json.loads((h.root / "report.json").read_text())
        self.assertEqual((report["verdict"], report["exit_code"]), ("aborted", 4))
        self.assertEqual(report["abort"]["cause"]["type"], "RpcTimeout")
        self.assertEqual(report["abort"]["cause"]["method"], "getblockcount")
        self.assertEqual(report["abort"]["attempt"], {"series": "sync", "try": 1})
        self.assertIn("getblockcount", report["abort"]["cause"]["message"])

    def test_c_an_unexpected_exception_inside_an_attempt_ends_the_run_as_aborted(self):
        self.server(962, lambda request: b'{"id": "a5", "error": null}', hold=0.0)  # a reply without a result
        node = self.endpoint(962, "malformed")
        h = self.harness("unexpected")
        try:
            h.run_series("sync", lambda n_try, rng: node.rpc("getblockcount"))
        except Exception as e:  # Harness.run() ends an exception that escapes its phases the same way
            code = h.abort(e)
        else:
            self.fail("a reply without a result returned")
        self.assertEqual(code, cr.ABORTED_EXIT)
        report = json.loads((h.root / "report.json").read_text())
        self.assertEqual((report["verdict"], report["exit_code"]), ("aborted", 4))
        self.assertEqual((report["abort"]["cause"]["type"], report["abort"]["cause"]["message"]), ("KeyError", "'result'"))
        self.assertIsNone(report["abort"]["cause"]["method"])
        self.assertEqual(report["abort"]["attempt"], {"series": "sync", "try": 1})

    def test_d_a_reply_within_the_timeout_is_returned(self):
        self.server(963, lambda request: rpc_reply([request["method"], request["params"]]), hold=0.0)
        node = self.endpoint(963, "echo")
        self.assertEqual(node.rpc("getblockhash", 5), ["getblockhash", [5]])

    def test_e_a_refused_connection_raises_at_once(self):
        node = self.endpoint(964, "refused")  # nothing listens on this port
        began = time.monotonic()
        with self.assertRaises(ConnectionRefusedError):
            node.rpc("getblockcount")
        self.assertLess(time.monotonic() - began, 10)

    def test_f_a_reply_that_is_no_json_rpc_object_is_an_rpc_error(self):
        self.server(965, lambda request: b"[]", hold=0.0)
        node = self.endpoint(965, "list")
        with self.assertRaises(cr.RpcError) as ctx:
            node.rpc("getblockcount")
        self.assertIn("no JSON-RPC reply (HTTP 200)", str(ctx.exception))

    def test_g_an_rpc_timeout_in_the_kill_window_keeps_its_type_and_method(self):
        self.budget(1.0, 0.2)
        self.server(967, lambda request: rpc_reply(0), hold=None)  # never answers before close()
        node = self.endpoint(967, "kill-window")
        h = self.harness("kill-window")
        try:
            h.run_series("submit", lambda n_try, rng: cr.kill_after_start(
                node, 60.0, lambda start: (start(), node.rpc("submitblock", "00"))))
        except cr.HarnessError as e:  # kill_after_start wraps an error of its action before the kill, and chains it
            self.assertIsInstance(e.__cause__, cr.RpcTimeout)
            code = h.abort(e)
        else:
            self.fail("an action with no reply returned")
        self.assertEqual(code, cr.ABORTED_EXIT)
        report = json.loads((h.root / "report.json").read_text())
        self.assertEqual((report["verdict"], report["exit_code"]), ("aborted", 4))
        self.assertEqual((report["abort"]["cause"]["type"], report["abort"]["cause"]["method"]), ("RpcTimeout", "submitblock"))
        self.assertEqual([w["type"] for w in report["abort"]["cause"]["wrapped_by"]], ["HarnessError"])
        self.assertEqual(report["abort"]["attempt"], {"series": "submit", "try": 1})

    def test_h_stop_clean_gives_up_on_a_process_that_never_exits(self):
        self.server(968, lambda request: rpc_reply("Menhir stopping"), hold=0.0)
        node = self.endpoint(968, "stubborn")
        node.proc = subprocess.Popen(["sleep", "600"])  # a stand-in for a node that does not exit after stop
        with self.assertRaises(cr.HarnessError) as ctx:
            node.stop_clean(timeout=0.5)
        self.assertIn("did not exit", str(ctx.exception))
        self.assertIsNotNone(node.proc.poll())


CHILD_RPC_TIMEOUT = 8.0  # the RPC budget of the run children below: a node stopped by the test answers nothing for this long

CHILD_MAIN = r"""
import sys
from pathlib import Path
import crash_recovery as cr
cr.RPC_TIMEOUT = float(sys.argv[1])
sys.exit(cr.main(sys.argv[2:]))
"""

CHILD_PAUSE = r"""
import subprocess, sys
from pathlib import Path
import crash_recovery as cr
node = cr.Node(Path(sys.argv[2]), Path(sys.argv[2]), 0, "paused")
node.rpc_port = int(sys.argv[1])
node.proc = subprocess.Popen(["sleep", "600"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # the node's process: a stand-in, only its liveness is checked here
try:
    cr.wait_height(node, 6, 3)
    print("reached", flush=True)
finally:
    node.proc.kill()
"""


def child_command(script, *args):
    """A child script run by this interpreter, under coverage.py when CRASH_RECOVERY_COVERAGE is set."""
    cmd = [sys.executable]
    if os.environ.get("CRASH_RECOVERY_COVERAGE"):
        cmd += ["-m", "coverage", "run", "--parallel-mode", "--branch"]
    return [*cmd, str(script), *args]


def listening(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
        return True
    except OSError:
        return False


def stop_when_listening(pid, attempt_dir, rpc_port, stopped):
    """SIGSTOP of one node, once its cookie is there and its RPC port accepts a connection: the harness's next call to
    it gets no reply, and the call's budget ends it. Only that node is stopped, not the run."""
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        if (attempt_dir / ".cookie").exists() and listening(rpc_port):
            os.kill(pid, signal.SIGSTOP)
            stopped.append(pid)
            return
        time.sleep(0.005)


class RunsAndPauses(unittest.TestCase):
    """Whole runs of real menhird nodes on the leased window, through Harness.run: a node that stops answering (an RPC
    timeout with no stop of the run), an unexpected exception inside an attempt, and a stop of the run that spans a wait
    with a deadline (wait_height). The runs are children, with the RPC budget of CHILD_RPC_TIMEOUT."""

    @classmethod
    def setUpClass(cls):
        cls.base = cr.check_port_window(int(os.environ["TEST_RUNNER_PORT_MIN"]))
        UNIT_DIR.mkdir(parents=True, exist_ok=True)
        cls.child_main = UNIT_DIR / "child_main.py"
        cls.child_main.write_text(CHILD_MAIN)

    def child_run(self, workdir, extra, on_line=lambda line, proc: None):
        """Harness main() in a child process. Returns the exit code, the stdout and the stderr. The node pids the child
        logs are read from its stdout, and any still alive when it ends are killed by pid."""
        pids, lines = [], []
        err_path = UNIT_DIR / f"{workdir.name}.stderr"
        with open(err_path, "w") as err:
            proc = subprocess.Popen(child_command(self.child_main, str(CHILD_RPC_TIMEOUT),
                                                  "--port-base", str(self.base), *extra),
                                    stdout=subprocess.PIPE, stderr=err, text=True, start_new_session=True,
                                    env=child_env())

            def read():
                for line in proc.stdout:
                    lines.append(line)
                    found = re.search(r"started, pid (\d+)", line)
                    if found:
                        pids.append(int(found.group(1)))
                    on_line(line, proc)
            reader = threading.Thread(target=read, daemon=True)
            reader.start()
            try:
                code = proc.wait(timeout=900)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                reader.join(30)
                proc.stdout.close()
                for pid in pids:
                    if pid_alive(pid):
                        os.kill(pid, signal.SIGKILL)
        return code, "".join(lines), err_path.read_text()

    def assert_aborted(self, root, code, out, err, cause_type, method, attempt):
        self.assertEqual(code, 4, out[-2000:] + err[-2000:])
        self.assertNotIn("Traceback", out)
        self.assertNotIn("Traceback", err)
        report = json.loads((root / "report.json").read_text())
        self.assertEqual((report["verdict"], report["exit_code"]), ("aborted", 4))
        self.assertEqual((report["abort"]["cause"]["type"], report["abort"]["cause"]["method"]), (cause_type, method))
        self.assertEqual(report["abort"]["attempt"], attempt)
        self.assertTrue(report["abort"]["time"])
        return report

    def test_a_node_that_stops_answering_ends_the_run_as_aborted_through_run(self):
        workdir = UNIT_DIR / "abort-run"
        root = workdir / "short-seed1"
        shutil.rmtree(root, ignore_errors=True)
        stopped, started = [], []
        rpc_port = cr.ports_for(self.base, 1)[1]  # the node of the first attempt is node index 1

        def on_line(line, proc):
            found = re.search(r"node1:sync-1: started, pid (\d+)", line)
            if found and not started:
                started.append(True)
                threading.Thread(target=stop_when_listening,
                                 args=(int(found.group(1)), root / "attempts" / "sync-1", rpc_port, stopped),
                                 daemon=True).start()
        code, out, err = self.child_run(workdir, ["--mode", "short", "--seed", "1", "--cache", "--bindir", str(BIN_DIR),
                                                  "--workdir", str(workdir)], on_line)
        self.assertTrue(stopped, "the node of the first attempt was not stopped")
        self.assert_aborted(root, code, out, err, "RpcTimeout", "getblockcount", {"series": "sync", "try": 1})
        self.assertFalse(pid_alive(stopped[0]), "the stopped node is still running after the run")

    def test_an_unexpected_exception_inside_an_attempt_through_run_ends_the_run_as_aborted(self):
        workdir = UNIT_DIR / "abort-run"
        root = workdir / "short-seed1"
        shutil.rmtree(root, ignore_errors=True)
        (root / "attempts").mkdir(parents=True)
        (root / "attempts" / "sync-1").write_text("a file where the attempt's directory belongs\n")
        code, out, err = self.child_run(workdir, ["--mode", "short", "--seed", "1", "--cache", "--bindir", str(BIN_DIR),
                                                  "--workdir", str(workdir)])
        report = self.assert_aborted(root, code, out, err, "NotADirectoryError", None, {"series": "sync", "try": 1})
        self.assertEqual(report["abort"]["cause"]["wrapped_by"], [])

    def test_a_pause_longer_than_sync_timeout_does_not_fail_wait_height(self):
        datadir = UNIT_DIR / "pause-wait"
        datadir.mkdir(parents=True, exist_ok=True)
        (datadir / ".cookie").write_text("user:password")
        release = time.monotonic() + 6.0  # the chain reaches height 6 six seconds after the start
        server = FakeRpcServer(self.base + 966, lambda request: rpc_reply(6 if time.monotonic() >= release else 5),
                               hold=0.0)
        self.addCleanup(server.close)
        proc = subprocess.Popen(snippet_command(CHILD_PAUSE, str(server.port), str(datadir)),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
                                env=child_env())
        try:
            self.assertTrue(server.received.wait(60), "the first poll never arrived")
            time.sleep(0.2)
            os.killpg(proc.pid, signal.SIGSTOP)  # the disk guard's stop: the group, the node stand-in included
            time.sleep(5.0)  # longer than the 3 s sync_timeout of the child
            os.killpg(proc.pid, signal.SIGCONT)
            out, err = proc.communicate(timeout=60)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stdout.close()
            proc.stderr.close()
        self.assertEqual(proc.returncode, 0, err)
        self.assertEqual(out.strip(), "reached")


if __name__ == "__main__":
    unittest.main()

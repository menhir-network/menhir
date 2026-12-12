#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regression tests for Stratum vardiff's pure rate calculation."""

import collections
import json
import socket
import tempfile
import threading
import time
import types
from pathlib import Path
import unittest

import stratum_bridge as bridge


def recorded_bits():
    path = Path(__file__).parent / "test-fixtures/lv07-stratum-wire-2026-11-30.log"
    for line in path.read_text(encoding="utf-8").splitlines():
        if '"method":"mining.notify"' in line:
            return int(json.loads(line.split(" <- ", 1)[1])["params"][6], 16)
    raise AssertionError("no recorded job")


class VardiffTest(unittest.TestCase):
    def step(self, times, difficulty, share_diff, now, ceiling=float("inf")):
        return bridge.vardiff_step(times, difficulty, share_diff, now, 0.1, ceiling)

    def test_old_job_shares_do_not_cause_runaway(self):
        times = collections.deque(maxlen=8)
        old = 0.441313
        for now in (0, 3, 6, 9):
            result = self.step(times, old, old, now)
        raised, _ = result
        self.assertGreater(raised, old)
        self.assertEqual(len(times), 0)
        for now in range(10, 30):
            self.assertIsNone(self.step(times, raised, old, now))
        self.assertEqual(len(times), 0)

    def test_new_difficulty_adjusts_up_and_down(self):
        times = collections.deque(maxlen=8)
        difficulty = 0.441313
        for now in (0, 1, 2, 3):
            result = self.step(times, difficulty, difficulty, now)
        raised, _ = result
        self.assertGreater(raised, difficulty)
        for now in (10, 50, 90, 130):
            result = self.step(times, raised, raised, now)
        lowered, _ = result
        self.assertLess(lowered, raised)
        self.assertGreaterEqual(lowered, bridge.MIN_DIFFICULTY)

    def test_miner_converges_to_target_after_fast_and_slow_rates(self):
        # The miner's share rate is inversely proportional to the difficulty it applies on the next job.
        for initial_interval in (1.0, 40.0):
            times = collections.deque(maxlen=8)
            difficulty = 0.441313
            interval = initial_interval
            now = 0.0
            for _ in range(12):
                old = difficulty
                result = None
                for _ in range(4):
                    now += interval
                    result = self.step(times, difficulty, difficulty, now)
                if result is None:
                    break
                difficulty, _ = result
                interval *= difficulty / old
            self.assertAlmostEqual(interval, 10.0, delta=1e-9)
            self.assertIsNone(result)

    def test_target_band_and_floor(self):
        times = collections.deque(maxlen=8)
        for now in (0, 10, 20, 30):
            self.assertIsNone(self.step(times, bridge.MIN_DIFFICULTY, bridge.MIN_DIFFICULTY, now))
        for now in (100, 200, 300, 400, 500, 600, 700, 800):
            result = self.step(times, bridge.MIN_DIFFICULTY, bridge.MIN_DIFFICULTY, now)
            if result is not None:
                self.assertEqual(result[0], bridge.MIN_DIFFICULTY)
                break
        else:
            self.fail("slow shares did not trigger a difficulty update")

    def test_idle_decay_clears_previous_rate_window(self):
        args = bridge.parse_args(["--cookie-file", "unused", "--rpc-port", "1", "--payout-script", "5220" + "00" * 32,
                                  "--start-difficulty", "0.441313"])
        instance = bridge.Bridge(args, bytes.fromhex(args.payout_script))
        left, right = socket.socketpair()
        try:
            conn = instance.open_connection(left, ("local", 0))
            conn.started = True
            conn.last_change = 0
            conn.last_share = 0
            conn.share_times.extend((1, 2, 3))
            instance.vardiff_tick()
            self.assertEqual(conn.difficulty, 0.441313 / 4)
            self.assertFalse(conn.share_times)
        finally:
            left.close()
            right.close()

    def test_idle_decay_is_off_under_the_share_time_hook(self):
        # MNH-113.2: with MNH_STRATUM_TEST_SHARE_TIMES the test drives the vardiff clock, so the wall-clock idle tick
        # must not fire: a stall of the test process would otherwise lower the difficulty in the middle of a run.
        args = bridge.parse_args(["--cookie-file", "unused", "--rpc-port", "1", "--payout-script", "5220" + "00" * 32,
                                  "--start-difficulty", "0.441313"])
        instance = bridge.Bridge(args, bytes.fromhex(args.payout_script))
        instance.test_share_times = [0.001, 0.002]
        left, right = socket.socketpair()
        try:
            conn = instance.open_connection(left, ("local", 0))
            conn.started = True
            conn.last_change = 0
            conn.last_share = 0
            instance.vardiff_tick()
            self.assertEqual(conn.difficulty, 0.441313)
        finally:
            left.close()
            right.close()

    def test_stats_address_is_null_when_node_is_unavailable(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            path = Path(directory)
            args = bridge.parse_args(["--cookie-file", str(path / "missing-cookie"), "--rpc-port", "1",
                                      "--payout-script", "5220" + "00" * 32, "--stats-json", str(path / "stats")])
            instance = bridge.Bridge(args, bytes.fromhex(args.payout_script))
            instance.write_stats()
            self.assertIsNone(json.loads((path / "stats").read_text())["payout_address"])

    def test_fast_miner_cannot_exceed_recorded_block_difficulty(self):
        ceiling = bridge.DIFF1 / bridge.target_from_bits(recorded_bits())
        times = collections.deque(maxlen=8)
        difficulty = ceiling / 2
        for now in (0, 0.01, 0.02, 0.03):
            result = self.step(times, difficulty, difficulty, now, ceiling)
        self.assertEqual(result[0], ceiling)


def make_bridge(extra=()):
    args = bridge.parse_args(["--cookie-file", "unused", "--rpc-port", "1", "--payout-script", "5220" + "00" * 32,
                              *extra])
    return bridge.Bridge(args, bytes.fromhex(args.payout_script))


def drain(sock):
    """The complete JSON lines written to the other end of a socket pair so far."""
    sock.setblocking(False)
    data = b""
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    except BlockingIOError:
        pass
    sock.setblocking(True)
    return [json.loads(line) for line in data.splitlines()]


def silent_listener():
    """A listening socket that never answers. Ports 64500-64999 are above the port windows of port-run and outside the
    devnet ports (47000-47999, 63333-63335, 64000-64199): the first free one is taken."""
    for port in range(64500, 65000):
        listener = socket.socket()
        try:
            listener.bind(("127.0.0.1", port))
        except OSError:
            listener.close()
            continue
        listener.listen()
        return listener
    raise AssertionError("no free port in 64500-64999")


def join_lookups():
    """Waits for the payout lookup threads the bridge has started."""
    for thread in threading.enumerate():
        if thread.name == "payout":
            thread.join(60)


class BridgeTest(unittest.TestCase):
    def connection(self, instance):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        return instance.open_connection(left, ("local", 0)), right

    def test_share_path_step_is_capped_at_the_block_ceiling(self):
        # difficulty_ceiling() reads only the bits of the current job: the recorded job's bits, from the fixture.
        instance = make_bridge()
        instance.current = types.SimpleNamespace(bits=recorded_bits())
        ceiling = instance.difficulty_ceiling()
        conn, _ = self.connection(instance)
        conn.started = True
        conn.difficulty = ceiling / 2
        with self.assertLogs("stratum_bridge", level="INFO") as logs:
            for now in (0, 0.01, 0.02, 0.03):
                instance.vardiff_on_share(conn, now, conn.difficulty)
        steps = [line for line in logs.output if " -> " in line]
        self.assertEqual(len(steps), 1, logs.output)
        self.assertLessEqual(float(steps[0].rsplit(" -> ", 1)[1]), ceiling * (1 + 1e-5), steps[0])
        self.assertEqual(conn.difficulty, ceiling)

    def test_start_line_states_the_effective_difficulty_after_the_ceiling(self):
        instance = make_bridge(["--start-difficulty", "1"])
        self.assertEqual(instance.start_difficulty_text(), "vardiff from 1")  # no job yet: no ceiling known
        instance.current = types.SimpleNamespace(bits=recorded_bits())  # difficulty_ceiling() reads only the bits
        ceiling = instance.difficulty_ceiling()
        self.assertEqual(instance.start_difficulty_text(), "vardiff from %g configured=1" % ceiling)

    def test_failed_first_template_leaves_the_start_line_configured(self):
        # The cookie file does not exist: the RPC raises, the template is left to the template loop, and the start line
        # keeps the configured difficulty.
        instance = make_bridge(["--cookie-file", "/nonexistent/stratum-test-cookie", "--start-difficulty", "1"])
        instance.fetch_first_template()
        self.assertIsNone(instance.current)
        self.assertEqual(instance.start_difficulty_text(), "vardiff from 1")

    def test_set_difficulty_sends_a_change_only(self):
        instance = make_bridge()
        conn, right = self.connection(instance)
        instance.set_difficulty(conn, 0.5)
        instance.set_difficulty(conn, 0.5)
        self.assertEqual([m["params"] for m in drain(right)], [[0.5]])
        instance.set_difficulty(conn, 0.25)
        self.assertEqual([m["params"] for m in drain(right)], [[0.25]])

    def test_idle_ticks_at_the_floor_do_not_resend(self):
        instance = make_bridge()
        conn, right = self.connection(instance)
        conn.started = True
        instance.set_difficulty(conn, bridge.MIN_DIFFICULTY)
        for _ in range(2):
            conn.last_share = conn.last_change = 0
            instance.vardiff_tick()
        self.assertEqual([m["params"] for m in drain(right)], [[bridge.MIN_DIFFICULTY]])

    def test_unstarted_connection_is_not_decayed(self):
        # Subscribed through the real route, never authorized: the ticker skips it, so it keeps its start difficulty.
        instance = make_bridge(["--start-difficulty", "0.441313"])
        conn, right = self.connection(instance)
        instance.dispatch(conn, {"id": 1, "method": "mining.subscribe", "params": ["tester/1.0"]})
        self.assertTrue(conn.subscribed)
        self.assertFalse(conn.started)
        conn.last_share = conn.last_change = 0
        instance.vardiff_tick()
        self.assertEqual(conn.difficulty, 0.441313)
        self.assertEqual([message.get("id") for message in drain(right)], [1])  # the subscribe reply, nothing else

    def test_failed_payout_lookup_backs_off_and_caps(self):
        # The cookie file does not exist: the RPC raises on every try. Each deadline is counted from its own failure.
        instance = make_bridge(["--cookie-file", "/nonexistent/stratum-test-cookie"])
        delays = []
        for _ in range(9):
            instance.lookup_payout(instance.payout)
            delays.append(instance.payout_retry_at - time.monotonic())
        for delay, expected in zip(delays, [1, 2, 4, 8, 16, 32, 60, 60, 60]):
            self.assertAlmostEqual(delay, expected, delta=0.5)

    def test_payout_lookup_starts_only_when_due(self):
        instance = make_bridge(["--cookie-file", "/nonexistent/stratum-test-cookie"])
        instance.payout_retry_at = 1000.0
        instance.start_payout_lookup(999.0)
        self.assertFalse(instance.payout_busy)  # not due: no thread
        instance.start_payout_lookup(1000.0)
        join_lookups()
        self.assertEqual(instance.payout_failures, 1)
        self.assertGreater(instance.payout_retry_at, time.monotonic())  # due one second after that failure

    def test_retry_deadline_counts_from_the_failure_not_from_the_start(self):
        # The RPC never answers, so it times out after RETRY_SECONDS. A deadline counted from the start of the lookup
        # would already be past when the lookup fails.
        listener = silent_listener()
        self.addCleanup(listener.close)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            cookie = Path(directory) / "cookie"
            cookie.write_text("user:password", encoding="utf-8")
            instance = make_bridge(["--cookie-file", str(cookie), "--rpc-port", str(listener.getsockname()[1])])
            instance.start_payout_lookup(time.monotonic())
            join_lookups()
        after = time.monotonic()
        self.assertEqual(instance.payout_failures, 1)
        self.assertGreater(instance.payout_retry_at - after, 0.5)
        self.assertLessEqual(instance.payout_retry_at - after, 1.0)


if __name__ == "__main__":
    unittest.main()

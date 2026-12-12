#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Unit tests of the pure helpers of crash_recovery.py. The tests that need a real node on a leased port window are in
crash_recovery_nodes_test.py."""

import ast
import contextlib
import errno
import hashlib
import io
import json
import os
import random
import resource
import shutil
import signal
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path[:] = [p for p in sys.path if p != str(Path(__file__).resolve().parent)]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import crash_recovery as cr  # noqa: E402

sys.path[:] = [p for p in sys.path if p != str(Path(__file__).resolve().parents[2] / "test" / "functional")]
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "test" / "functional"))
from test_framework.util import PORT_MIN  # noqa: E402

WINDOW_BASE = PORT_MIN  # the run's window: TEST_RUNNER_PORT_MIN, set by port-run.sh (framework default otherwise)

UNIT_DIR = Path(__file__).resolve().parents[2] / "build" / "crash-recovery" / "unit"

def child_env():
    """The environment of a child that imports crash_recovery from this directory. The path comes in PYTHONPATH, not as an
    insert into sys.path of the snippet: test_syspath_once.py counts the snippets that insert, and its list is fixed."""
    here = str(Path(cr.__file__).resolve().parent)
    previous = os.environ.get("PYTHONPATH")
    return {**os.environ, "PYTHONPATH": here if not previous else os.pathsep.join([here, previous])}


def snippet_command(snippet, *args):
    """The argv of a child that runs a code snippet with -c. -P keeps the working directory out of sys.path, so the
    snippet imports crash_recovery from PYTHONPATH (child_env) whatever the working directory holds."""
    return [sys.executable, "-P", "-c", snippet, *args]


SCRIPT = [0x52, 0x20] + [0x11] * 32
SCRIPT_BYTES = bytes(SCRIPT)


def run_identity(seed=1):
    """(cache key, git HEAD, chainparams SHA-256) of a short run in this worktree, computed as obtain_chain does."""
    git = subprocess.run(["git", "-C", str(cr.REPO), "rev-parse", "HEAD"], capture_output=True, text=True,
                         check=True).stdout.strip()
    chainparams = hashlib.sha256((cr.REPO / "src/kernel/chainparams.cpp").read_bytes()).hexdigest()
    short = cr.MODES["short"]
    return cr.cache_key(seed, chainparams, git, short["spends"], short["blocks"]), git, chainparams


class SeedAndTransactions(unittest.TestCase):
    def test_seed_material_is_deterministic_and_72_bytes(self):
        self.assertEqual(len(cr.seed_material(1)), 72)
        self.assertEqual(cr.seed_material(1), cr.seed_material(1))
        self.assertNotEqual(cr.seed_material(1), cr.seed_material(2))

    def test_varint_boundaries(self):
        self.assertEqual(cr.varint(0xFC), b"\xfc")
        self.assertEqual(cr.varint(0xFD), b"\xfd\xfd\x00")
        self.assertEqual(cr.varint(0xFFFF), b"\xfd\xff\xff")
        self.assertEqual(cr.varint(0x10000), b"\xfe\x00\x00\x01\x00")
        self.assertEqual(cr.varint(0x100000000), b"\xff" + (0x100000000).to_bytes(8, "little"))

    def test_unsigned_tx_layout_and_txid(self):
        raw = cr.unsigned_tx([("ab" * 32, 1)], [(5, SCRIPT_BYTES), (7, SCRIPT_BYTES)])
        self.assertEqual(raw[:4], (2).to_bytes(4, "little"))
        self.assertEqual(raw[4], 1)
        self.assertEqual(raw[5:37], bytes.fromhex("ab" * 32)[::-1])
        self.assertEqual(raw[-4:], b"\x00\x00\x00\x00")
        self.assertEqual(len(cr.txid_of(raw)), 64)

    def test_weight_is_bip141(self):
        base = bytes(100)
        signed = base + bytes(12)  # marker, flag and witness
        self.assertEqual(cr.weight_of(base, signed), 100 * 3 + 112)

    def test_payment_and_fanout_split_the_value(self):
        self.assertEqual(cr.payment_outputs(7, SCRIPT_BYTES), [(3, SCRIPT_BYTES), (4, SCRIPT_BYTES)])
        outs = cr.fanout_outputs(1001, 4, SCRIPT_BYTES)
        self.assertEqual(len(outs), 4)
        self.assertEqual(sum(v for v, _ in outs), 1001)

    def test_pool_spends_the_oldest_eligible_output(self):
        pool = cr.Pool()
        pool.add(5, "aa" * 32, 0, 10)
        pool.add(3, "bb" * 32, 1, 20)
        pool.add(9, "cc" * 32, 2, 30)
        self.assertEqual(pool.take(4, 1), [("bb" * 32, 1, 20)])
        self.assertEqual(pool.take(5, 1), [("aa" * 32, 0, 10)])
        with self.assertRaises(cr.HarnessError):
            pool.take(5, 1)


class Verdicts(unittest.TestCase):
    def test_workload_problems_counts_spends(self):
        self.assertEqual(cr.workload_problems([(102, 11, 0)], 10, 16832, False), [])
        self.assertEqual(len(cr.workload_problems([(102, 10, 0)], 10, 16832, False)), 1)

    def test_workload_problems_rejects_a_half_full_block(self):
        limit = cr.BLOCK_WEIGHT_LIMIT
        pw = 16832
        self.assertEqual(cr.workload_problems([(102, 238, limit - pw)], 237, pw, True), [])
        half = cr.workload_problems([(102, 238, limit // 2)], 237, pw, True)
        self.assertEqual(len(half), 1)
        self.assertIn("not full", half[0])
        self.assertEqual(cr.workload_problems([(102, 238, limit // 2)], 237, pw, False), [])

    def test_cache_key_follows_seed_build_and_workload(self):
        base = cr.cache_key(1, "c" * 64, "h" * 40, 10, 50)
        self.assertEqual(base, cr.cache_key(1, "c" * 64, "h" * 40, 10, 50))
        self.assertNotEqual(base, cr.cache_key(2, "c" * 64, "h" * 40, 10, 50))
        self.assertNotEqual(base, cr.cache_key(1, "d" * 64, "h" * 40, 10, 50))
        self.assertNotEqual(base, cr.cache_key(1, "c" * 64, "g" * 40, 10, 50))
        self.assertNotEqual(base, cr.cache_key(1, "c" * 64, "h" * 40, 237, 50))

    def manifest(self, key="k1"):
        return {"key": key, "workload_version": 1, "seed": 1, "chainparams_sha256": "c", "git_head": "h",
                "spends": 10, "height": 2, "tip": "t2", "block_hashes": ["t1", "t2"], "payment_weight": 16832,
                "hash_serialized_3": "hs", "muhash": "mu", "blocks_sha256": "b"}

    def test_validate_manifest_accepts_the_matching_key(self):
        self.assertEqual(cr.validate_manifest(self.manifest("k1"), "k1"), [])

    def test_validate_manifest_rejects_a_mismatched_key(self):
        problems = cr.validate_manifest(self.manifest("k1"), "k2")
        self.assertEqual(len(problems), 1)
        self.assertIn("key differs", problems[0])

    def test_validate_manifest_rejects_a_corrupt_manifest(self):
        self.assertEqual(cr.validate_manifest(["not", "an", "object"], "k1"), ["manifest is not an object"])
        missing = self.manifest()
        del missing["muhash"]
        self.assertIn("lacks muhash", cr.validate_manifest(missing, "k1")[0])
        short = self.manifest()
        short["height"] = 3
        self.assertIn("block count", cr.validate_manifest(short, "k1")[0])

    def observed(self, **over):
        base = {"height": 2, "tip": "t2", "hash_serialized_3": "hs", "muhash": "mu", "infos": [(102, 11, 16832)]}
        base.update(over)
        return base

    def test_validate_chain_accepts_a_matching_import(self):
        self.assertEqual(cr.validate_chain(self.manifest(), self.observed(), 10, False), [])

    def test_validate_chain_rejects_each_mismatch(self):
        exp = self.manifest()
        self.assertTrue(cr.validate_chain(exp, self.observed(height=1), 10, False))
        self.assertTrue(cr.validate_chain(exp, self.observed(tip="x"), 10, False))
        self.assertTrue(cr.validate_chain(exp, self.observed(hash_serialized_3="x"), 10, False))
        self.assertTrue(cr.validate_chain(exp, self.observed(muhash="x"), 10, False))
        half = self.observed(infos=[(102, 11, 100)])
        self.assertTrue(cr.validate_chain(exp, half, 10, True))

    def test_compare_utxo_needs_both_hashes_and_the_tip(self):
        ref = {"hash_serialized_3": "a", "muhash": "m", "bestblock": "t"}
        self.assertEqual(cr.compare_utxo(ref, dict(ref)), [])
        self.assertEqual(len(cr.compare_utxo(ref, {**ref, "hash_serialized_3": "x"})), 1)
        # the fixture where only muhash disagrees: a comparison of hash_serialized_3 alone would pass it
        self.assertEqual(len(cr.compare_utxo(ref, {**ref, "muhash": "x"})), 1)
        self.assertEqual(len(cr.compare_utxo(ref, {**ref, "bestblock": "x"})), 1)


class Timing(unittest.TestCase):
    def test_kill_delay_is_uniform_in_the_window_and_seeded(self):
        values = [cr.kill_delay(random.Random(f"1:sync:{n}"), 2.5) for n in range(1, 50)]
        self.assertTrue(all(0.0 <= v <= 2.5 for v in values))
        self.assertEqual(cr.kill_delay(random.Random("1:sync:1"), 2.5), values[0])

    def test_parse_ps_time_formats(self):
        self.assertEqual(cr.parse_ps_time("0:12.34\n"), 12.34)
        self.assertEqual(cr.parse_ps_time("1:02:03.5"), 3723.5)
        self.assertEqual(cr.parse_ps_time("2-01:00:00.00"), 2 * 86400 + 3600)

    def test_connect_ms_total_reads_the_bench_lines(self):
        # the line format is the one debug.log of a short-mode run prints (validation.cpp:3141)
        text = ("2026-11-28T09:53:32Z [bench] - Connect block: 0.06ms [0.00s (0.06ms/blk)]\n"
                "2026-11-28T09:53:32Z [bench]   - Connect total: 0.01ms [0.00s (0.01ms/blk)]\n"
                "2026-11-28T09:53:33Z [bench] - Connect block: 1.25ms [0.00s (1.25ms/blk)]\n")
        self.assertAlmostEqual(cr.connect_ms_total(text), 1.31)


class Guards(unittest.TestCase):
    def test_free_space_floor(self):
        self.assertGreater(cr.check_free_space(UNIT_DIR.parent, 0), 0)
        with self.assertRaises(cr.HarnessError) as ctx:
            cr.check_free_space(UNIT_DIR.parent, 10 ** 9)
        self.assertIn("free disk", str(ctx.exception))

    def test_ports_stay_in_the_window_and_avoid_the_soak_devnet(self):
        self.assertEqual(cr.ports_for(WINDOW_BASE, 0), (WINDOW_BASE, WINDOW_BASE + 5))
        self.assertEqual(cr.ports_for(WINDOW_BASE, 2), (WINDOW_BASE + 20, WINDOW_BASE + 25))
        self.assertEqual(cr.check_port_window(WINDOW_BASE), WINDOW_BASE)
        with self.assertRaises(cr.HarnessError):
            cr.check_port_window(cr.SOAK_RANGE[0] - 5)
        with self.assertRaises(cr.HarnessError):
            cr.check_port_window(500)

    def test_series_and_exit_code(self):
        self.assertEqual(cr.series_problems("sync", 3, 3, 3, 9), [])
        self.assertEqual(len(cr.series_problems("sync", 2, 3, 9, 9)), 1)
        self.assertEqual(cr.missing_series_problems({"sync": {}}, ("sync", "clean")), ["series clean did not run"])
        self.assertEqual(cr.exit_code([]), 0)
        self.assertEqual(cr.exit_code([{"label": "x"}]), 1)

    def test_reindex_markers(self):
        text = "Reindexing block file blk00000.dat (0% complete)...\nReindexing finished\n"
        self.assertEqual(cr.reindex_markers(text, 3), {"reindex": True, "reindex-chainstate": False})
        lines = "UpdateTip: new best=h height=%d\n" * 3
        text2 = "".join(lines % (i, i, i) for i in range(1, 4))
        self.assertEqual(cr.reindex_markers(text2, 3), {"reindex": False, "reindex-chainstate": True})
        self.assertEqual(cr.reindex_markers("", 3), {"reindex": False, "reindex-chainstate": False})

    def test_parse_args_takes_the_port_window_from_the_environment(self):
        old = os.environ.get("TEST_RUNNER_PORT_MIN")
        os.environ["TEST_RUNNER_PORT_MIN"] = str(WINDOW_BASE)
        try:
            self.assertEqual(cr.parse_args(["--mode", "short"]).port_base, WINDOW_BASE)
        finally:
            if old is None:
                del os.environ["TEST_RUNNER_PORT_MIN"]
            else:
                os.environ["TEST_RUNNER_PORT_MIN"] = old
        self.assertEqual(cr.parse_args(["--port-base", str(WINDOW_BASE + 100)]).port_base, WINDOW_BASE + 100)

    def test_parse_args_refuses_to_run_without_a_window(self):
        old = os.environ.pop("TEST_RUNNER_PORT_MIN", None)
        try:
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                cr.parse_args(["--mode", "short"])
        finally:
            if old is not None:
                os.environ["TEST_RUNNER_PORT_MIN"] = old

    def test_node_argv_has_the_fixed_flags_and_no_reindex(self):
        cr.PORT_BASE[0] = WINDOW_BASE
        node = cr.Node(Path("/bin-x"), UNIT_DIR / "node", 1, "n")
        argv = node.argv(["-reindex-chainstate"])
        self.assertIn("-chain=mnhregtest", argv)
        self.assertIn(f"-port={WINDOW_BASE + 10}", argv)
        self.assertIn(f"-rpcport={WINDOW_BASE + 15}", argv)
        self.assertIn("-connect=0", argv)
        self.assertNotIn("-reindex", argv)
        self.assertEqual(argv[-1], "-reindex-chainstate")

    def test_clone_tree_copies_files(self):
        src = UNIT_DIR / "clone-src"
        dst = UNIT_DIR / "clone-dst"
        src.mkdir(parents=True, exist_ok=True)
        (src / "f.txt").write_text("payload")
        cr.clone_tree(src, dst)
        self.assertEqual((dst / "f.txt").read_text(), "payload")

    def test_main_refuses_measure_below_the_floor(self):
        # The measure floor is 30 GB. A host with more free than that would start the measure, so the floor is raised
        # past this disk for the test: the refusal and the free space are real, and no run starts.
        measure = cr.MODES["measure"]
        self.assertEqual(measure["min_free_gb"], 30.0)
        self.addCleanup(measure.__setitem__, "min_free_gb", 30.0)
        measure["min_free_gb"] = 10 ** 9
        code = cr.main(["--mode", "measure", "--port-base", str(WINDOW_BASE), "--workdir", str(UNIT_DIR)])
        self.assertEqual(code, 3)


class StopReply(unittest.TestCase):
    """The reply of RPC stop is the name the binary gives itself, with ' stopping' (CLIENT_NAME, src/rpc/server.cpp).
    The harness reads that name from `menhird -version`; a reply of any other text is refused."""
    VERSION = ("Menhir version v0.1.0 (based on Bitcoin Core v32.1.0)\n"
               "Build: 9bdab14a5112\n"
               "Copyright (C) 2009-2026 The Menhir developers\n")

    def test_the_reply_is_the_name_the_version_line_gives(self):
        self.assertEqual(cr.stop_reply_from_version(self.VERSION), "Menhir stopping")
        self.assertEqual(cr.stop_reply_from_version("Bitcoin Core version v32.1.0\n"), "Bitcoin Core stopping")

    def test_a_version_text_without_a_name_is_refused(self):
        for text in ("v0.1.0\n", " version v0.1.0\n", ""):
            with self.subTest(text=text), self.assertRaises(cr.HarnessError):
                cr.stop_reply_from_version(text)

    def test_a_wrong_reply_is_refused(self):
        expected = "Menhir stopping"
        cr.check_stop_reply(expected, expected)
        for reply in ("Bitcoin Core stopping", "Menhir stopped", "menhir stopping", "Menhir stopping\n", ""):
            with self.subTest(reply=reply), self.assertRaises(cr.HarnessError) as ctx:
                cr.check_stop_reply(reply, expected)
            self.assertIn("stop was not accepted", str(ctx.exception))

    def test_a_binary_that_fails_on_version_is_refused(self):
        with self.assertRaises(cr.HarnessError) as ctx:
            cr.expected_stop_reply(Path("/usr/bin/false"))  # a real program: exits 1 on any argument
        self.assertIn("-version exited 1", str(ctx.exception))


class HarnessPaths(unittest.TestCase):
    """Branches of the run logic that need no node: real files, real git, real processes."""

    def opts(self, *args):
        return cr.parse_args(["--port-base", str(WINDOW_BASE), "--workdir", str(UNIT_DIR), *args])

    def test_log_without_a_sink(self):
        cr.log("log without a sink")

    def test_clone_tree_fails_when_the_source_is_missing(self):
        with self.assertRaises(OSError):
            cr.clone_tree(UNIT_DIR / "no-such-source", UNIT_DIR / "clone-bad")

    def test_record_failure_keeps_the_datadir_and_replaces_an_old_copy(self):
        h = cr.Harness(self.opts("--mode", "short"))
        h.root = UNIT_DIR / "record"
        for n in range(2):
            d = UNIT_DIR / "record-src" / f"dd{n}"
            d.mkdir(parents=True, exist_ok=True)
            (d / "marker").write_text(str(n))
            h.record_failure("same-label", [f"problem {n}"], d)
            self.assertFalse(d.exists())
        self.assertEqual((h.root / "failed" / "same-label" / "marker").read_text(), "1")
        h.record_failure("no-datadir", ["p"], None)
        self.assertIsNone(h.failures[-1]["datadir_kept"])

    def test_attempts_override_and_missing_bitcoind(self):
        h = cr.Harness(self.opts("--mode", "short", "--attempts", "2"))
        self.assertEqual(h.cfg["attempts"], 2)
        h = cr.Harness(self.opts("--mode", "short", "--bindir", str(UNIT_DIR / "no-bin")))
        with self.assertRaises(cr.HarnessError) as ctx:
            h.preflight()
        self.assertIn("no menhird", str(ctx.exception))
        h.sink.close()

    def test_git_head_is_unknown_outside_a_repository(self):
        h = cr.Harness(self.opts("--mode", "short", "--repo", str(UNIT_DIR / "not-a-repo")))
        self.assertEqual(h.git_head(), "unknown")

    def test_run_series_records_a_short_series(self):
        h = cr.Harness(self.opts("--mode", "short"))
        h.cfg["attempts"] = 2
        h.run_series("probe", lambda n, rng: "early-exit")
        self.assertEqual(h.series["probe"]["done"], 0)
        self.assertEqual(h.series["probe"]["tries"], 6)
        self.assertEqual(h.series["probe"]["early_exits"], 6)
        self.assertTrue(any(f["label"] == "series:probe" for f in h.failures))

    def test_finish_records_series_that_did_not_run(self):
        h = cr.Harness(self.opts("--mode", "short"))
        h.root = UNIT_DIR / "finish"
        h.root.mkdir(parents=True, exist_ok=True)
        h.T, h.H0, h.mid = 151, 75, 113
        h.info = {"payment_weight": 16832}
        h.meta, h.calib, h.zero, h.reindex_results, h.load_avg, h.disk, h.series = {}, {}, {}, {}, {}, {}, {}
        self.assertEqual(h.finish(), 1)
        self.assertTrue(any("did not run" in f["problems"][0] for f in h.failures))


class FakeNode:
    """A node with no process: kill9() only counts the kills it is sent."""
    name = "fake"

    def __init__(self):
        self.killed = False
        self.kills = 0

    def kill9(self):
        self.kills += 1
        self.killed = True
        return True


class KillBarrier(unittest.TestCase):
    """kill_after_start: the kill lands inside the action, and an error is reported on the right side of the kill.
    The nodes are real: a sleep process stands in for a menhird, so no node or port is needed."""

    def node_with_process(self, name, index):
        n = cr.Node(Path("/bin-x"), UNIT_DIR / "barrier" / name, index, name)
        n.proc = subprocess.Popen(["sleep", "30"])
        self.addCleanup(n.close)
        return n

    def test_a_zero_delay_kill_lands_inside_the_action(self):
        n = self.node_with_process("zero", 0)

        def action(start):
            time.sleep(0.2)
            start()
            time.sleep(0.5)
        self.assertTrue(cr.kill_after_start(n, 0.0, action))
        self.assertTrue(n.killed)
        self.assertIsNotNone(n.proc.poll())

    def test_an_action_that_never_starts_is_not_in_action(self):
        n = self.node_with_process("never", 1)
        self.assertIsNone(cr.kill_after_start(n, 0.0, lambda start: None))
        self.assertFalse(n.killed)

    def test_an_rpc_error_before_start_propagates_unchanged_and_kills_nothing(self):
        node = FakeNode()

        def failing(error):
            def action(start):
                raise error
            return action
        for _ in range(50):
            error = cr.RpcError(-1, "refused")
            with self.assertRaises(cr.RpcError) as caught:
                cr.kill_after_start(node, 0.0, failing(error))
            self.assertIs(caught.exception, error)
        self.assertEqual(node.kills, 0)
        self.assertFalse(node.killed)

    def test_a_kill_after_start_is_counted_on_the_fake_node(self):
        node = FakeNode()

        def action(start):
            start()
            time.sleep(0.5)
        cr.kill_after_start(node, 0.0, action)
        self.assertEqual(node.kills, 1)

    def test_an_error_before_the_kill_ends_the_wait_and_is_a_harness_error(self):
        n = self.node_with_process("early", 2)

        def action(start):
            start()
            raise cr.RpcError(-1, "refused")
        t0 = time.monotonic()
        with self.assertRaises(cr.HarnessError):
            cr.kill_after_start(n, 60.0, action)
        self.assertLess(time.monotonic() - t0, 30)
        self.assertFalse(n.killed)

    def test_an_rpc_error_after_the_kill_is_expected(self):
        n = self.node_with_process("late", 3)

        def action(start):
            start()
            time.sleep(0.5)
            raise cr.RpcError(-1, "connection reset")
        self.assertTrue(cr.kill_after_start(n, 0.0, action))

    def test_a_bug_after_the_kill_is_re_raised(self):
        n = self.node_with_process("bug", 4)

        def action(start):
            start()
            time.sleep(0.5)
            raise ValueError("bug")
        with self.assertRaises(ValueError):
            cr.kill_after_start(n, 0.0, action)


class CacheEntries(unittest.TestCase):
    """try_load_cache on entries that are not sound: each is discarded and the caller rebuilds. Every check runs
    before an entry is imported, so no node is needed."""

    def setUp(self):
        self.workdir = UNIT_DIR / "cache-entries"
        shutil.rmtree(self.workdir, ignore_errors=True)
        self.h = cr.Harness(cr.parse_args(["--mode", "short", "--port-base", str(WINDOW_BASE), "--workdir", str(self.workdir)]))
        self.key, self.git, self.chainparams = run_identity()
        self.entry = self.h.cache_root / self.key

    def manifest(self, **over):
        base = {"key": self.key, "workload_version": cr.WORKLOAD_VERSION, "seed": 1,
                "chainparams_sha256": self.chainparams, "git_head": self.git, "spends": 10, "height": 0,
                "tip": "0" * 64, "block_hashes": [], "payment_weight": 16832, "hash_serialized_3": "hs",
                "muhash": "mu", "blocks_sha256": hashlib.sha256(b"").hexdigest()}
        base.update(over)
        return base

    def write_entry(self, manifest_text, blocks=None):
        self.entry.mkdir(parents=True, exist_ok=True)
        (self.entry / "manifest.json").write_text(manifest_text)
        if blocks is not None:
            (self.entry / "blocks.bin").write_bytes(blocks)

    def load(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result = self.h.try_load_cache(self.key)
        return result, out.getvalue()

    def test_no_entry_means_build(self):
        result, text = self.load()
        self.assertIsNone(result)
        self.assertIn("no cache for key", text)

    def test_a_missing_blocks_bin_discards_the_entry(self):
        self.write_entry(json.dumps(self.manifest()))
        result, text = self.load()
        self.assertIsNone(result)
        self.assertIn("blocks.bin unreadable", text)
        self.assertFalse(self.entry.exists())

    def test_a_corrupt_manifest_discards_the_entry(self):
        self.write_entry("{not json")
        result, text = self.load()
        self.assertIsNone(result)
        self.assertIn("manifest unreadable", text)
        self.assertFalse(self.entry.exists())

    def test_a_manifest_for_another_key_discards_the_entry(self):
        self.write_entry(json.dumps(self.manifest(key="other")), b"")
        result, text = self.load()
        self.assertIsNone(result)
        self.assertIn("key differs", text)
        self.assertFalse(self.entry.exists())

    def test_blocks_that_do_not_match_the_digest_discard_the_entry(self):
        self.write_entry(json.dumps(self.manifest(blocks_sha256=hashlib.sha256(b"x").hexdigest())), b"")
        result, text = self.load()
        self.assertIsNone(result)
        self.assertIn("does not match the manifest", text)
        self.assertFalse(self.entry.exists())


class Gate(unittest.TestCase):
    """The final gate and the scratch cleanup of an interrupted run, on real files and no node."""

    def harness(self, name):
        h = cr.Harness(cr.parse_args(["--mode", "short", "--port-base", str(WINDOW_BASE), "--workdir", str(UNIT_DIR)]))
        h.root = UNIT_DIR / name
        shutil.rmtree(h.root, ignore_errors=True)
        h.root.mkdir(parents=True)
        h.T, h.H0, h.mid = 151, 75, 113
        h.info = {"payment_weight": 16832}
        h.meta, h.calib, h.zero, h.reindex_results, h.load_avg, h.disk = {}, {}, {}, {}, {}, {}
        h.series = {series: {"done": 3} for series in cr.REQUIRED_SERIES}
        return h

    def test_a_recorded_failure_stays_at_the_final_gate(self):
        h = self.harness("gate")
        self.assertEqual(h.finish(), 0)
        h.record_failure("submit-2", ["restart failed"], None)
        self.assertEqual(h.finish(), 1)

    def test_the_report_names_its_verdict(self):
        h = self.harness("verdict")
        h.finish()
        self.assertEqual(json.loads((h.root / "report.json").read_text())["verdict"], "PASS")
        h.record_failure("submit-2", ["restart failed"], None)
        h.finish()
        report = json.loads((h.root / "report.json").read_text())
        self.assertEqual((report["verdict"], report["exit_code"]), ("FAIL", 1))

    def test_discard_scratch_keeps_the_log_and_the_failed_copies(self):
        h = self.harness("discard")
        (h.root / "ref").mkdir()
        (h.root / "failed" / "submit-1").mkdir(parents=True)
        (h.root / "run.log").write_text("log")
        h.discard_scratch()
        self.assertEqual(sorted(p.name for p in h.root.iterdir()), ["failed", "run.log"])

    def test_discard_scratch_without_a_run_directory(self):
        h = self.harness("never-made")
        shutil.rmtree(h.root)
        h.discard_scratch()
        self.assertFalse(h.root.exists())

    def test_runtime_error_with_sigterm_context_terminates_and_cleans_up(self):
        class InterruptedHarness(cr.Harness):
            def preflight(self):
                try:
                    raise cr.Terminated(signal.SIGTERM)
                finally:
                    raise RuntimeError("release unlocked lock")

        h = InterruptedHarness(cr.parse_args(["--port-base", str(WINDOW_BASE), "--workdir", str(UNIT_DIR)]))
        h.root = UNIT_DIR / "wrapped-sigterm"
        h.root.mkdir(parents=True, exist_ok=True)
        (h.root / "ref").mkdir(exist_ok=True)
        with self.assertRaises(cr.Terminated) as ctx:
            h.run()
        self.assertTrue(h.terminated)
        self.assertEqual(128 + ctx.exception.signum, 143)
        self.assertFalse((h.root / "ref").exists())

    def test_sigterm_is_raised_once_and_later_ones_are_ignored(self):
        cr.SIGTERM_SEEN[0] = False
        try:
            with self.assertRaises(cr.Terminated) as ctx:
                cr.on_sigterm(signal.SIGTERM, None)
            self.assertEqual(ctx.exception.signum, signal.SIGTERM)
            self.assertIsNone(cr.on_sigterm(signal.SIGTERM, None))
        finally:
            cr.SIGTERM_SEEN[0] = False


class BoundedCall(unittest.TestCase):
    """The wait of an RPC call, with no socket: its value, the error of the call, its budget."""

    def budget(self, timeout, step):
        old = cr.RPC_TIMEOUT, cr.RPC_SLICE
        cr.RPC_TIMEOUT, cr.RPC_SLICE = timeout, step
        self.addCleanup(setattr, cr, "RPC_TIMEOUT", old[0])
        self.addCleanup(setattr, cr, "RPC_SLICE", old[1])

    def test_a_fast_call_returns_its_value(self):
        self.assertEqual(cr.bounded_call(lambda: 5, "getblockcount"), 5)

    def test_an_error_of_the_call_is_raised_in_the_caller(self):
        def boom():
            raise ValueError("bad reply")
        with self.assertRaises(ValueError) as ctx:
            cr.bounded_call(boom, "getblockcount")
        self.assertEqual(str(ctx.exception), "bad reply")

    def test_a_call_that_outlives_its_budget_raises_rpc_timeout(self):
        self.budget(0.3, 0.05)
        release = threading.Event()
        self.addCleanup(release.set)
        began = time.monotonic()
        with self.assertRaises(cr.RpcTimeout) as ctx:
            cr.bounded_call(lambda: release.wait(60), "submitblock")
        self.assertEqual(ctx.exception.method, "submitblock")
        self.assertLess(time.monotonic() - began, 10)

    def test_an_rpc_timeout_is_not_a_net_error(self):
        self.assertFalse(isinstance(cr.RpcTimeout("getblockcount"), cr.NET_ERRORS))


class RunEnds(unittest.TestCase):
    """How an exception that escapes the run ends it: a refusal before the run starts is not an abort; any other
    exception is an aborted run, with a report, and its traceback in run.log."""

    def harness(self, name, bindir):
        h = cr.Harness(cr.parse_args(["--mode", "short", "--port-base", str(WINDOW_BASE), "--workdir", str(UNIT_DIR),
                                      "--bindir", str(bindir)]))
        h.root = UNIT_DIR / name
        shutil.rmtree(h.root, ignore_errors=True)
        return h

    def test_a_refusal_before_the_run_is_not_an_abort(self):
        h = self.harness("refused", UNIT_DIR / "no-bin")
        with self.assertRaises(cr.PreflightRefused):
            h.run()
        self.assertFalse((h.root / "report.json").exists())

    def test_an_unexpected_exception_that_escapes_the_run_ends_it_as_aborted(self):
        bindir = UNIT_DIR / "not-executable"
        bindir.mkdir(parents=True, exist_ok=True)
        (bindir / "menhird").write_text("not a program\n")
        (bindir / "menhird").chmod(0o644)  # present, but not executable: the version check raises PermissionError
        h = self.harness("unexecutable", bindir)
        self.assertEqual(h.run(), cr.ABORTED_EXIT)
        report = json.loads((h.root / "report.json").read_text())
        self.assertEqual((report["verdict"], report["exit_code"]), ("aborted", 4))
        self.assertEqual(report["abort"]["cause"]["type"], "PermissionError")
        self.assertIsNone(report["abort"]["attempt"])
        self.assertIn("ABORTED", (h.root / "run.log").read_text())


class RunClockTests(unittest.TestCase):
    """The run clock: a gap between two ticks is run time, unless it is a stop of the run (longer than STOP_GAP)."""

    def test_reads_measure_elapsed_time_between_ticks(self):
        clock = cr.RunClock()
        before = clock.now()
        began = time.monotonic()
        time.sleep(0.03)
        elapsed = clock.now() - before
        measured = time.monotonic() - began
        # A scheduler gap over STOP_GAP is treated as a pause and charged one tick.
        self.assertGreater(elapsed, min(measured / 2, cr.RUN_TICK / 2))

    def test_short_wait_tracks_a_measured_sleep(self):
        delay = 0.005
        clock = cr.RunClock()
        sleeps, waits = [], []
        for _ in range(20):
            began = time.monotonic()
            time.sleep(delay)
            sleeps.append(time.monotonic() - began)
            began = time.monotonic()
            clock.wait_until(clock.now() + delay)
            waits.append(time.monotonic() - began)
        self.assertLess(min(waits), 2 * min(sleeps))

    def test_a_normal_gap_is_run_time(self):
        clock = cr.RunClock()
        clock.last = time.monotonic() - 0.5
        before = clock.total
        clock.tick()
        self.assertAlmostEqual(clock.now() - before, 0.5, delta=0.05)
        self.assertEqual(clock.stops, 0)

    def test_a_gap_longer_than_a_stop_is_charged_one_tick(self):
        clock = cr.RunClock()
        clock.last = time.monotonic() - 30
        before = clock.total
        clock.tick()
        self.assertAlmostEqual(clock.total - before, cr.RUN_TICK, places=9)
        self.assertEqual(clock.stops, 1)
        self.assertAlmostEqual(clock.excluded, 30 - cr.RUN_TICK, delta=0.05)

    def test_sleep_and_wait_for_follow_the_running_clock(self):
        began = time.monotonic()
        cr.RUN_CLOCK.sleep(0.3)
        self.assertGreaterEqual(time.monotonic() - began, 0.25)
        self.assertFalse(cr.RUN_CLOCK.wait_for(lambda: False, 0.2))
        self.assertTrue(cr.RUN_CLOCK.wait_for(lambda: True, 0.2))

    def test_a_run_timer_fires_after_its_delay_and_a_cancelled_one_does_not(self):
        fired = threading.Event()
        timer = cr.RunTimer(0.2, fired.set)
        timer.start()
        timer.join(30)
        self.assertTrue(fired.is_set())
        late = threading.Event()
        timer = cr.RunTimer(60, late.set)
        timer.start()
        timer.cancel()
        timer.join(30)
        self.assertFalse(timer.is_alive())
        self.assertFalse(late.is_set())


class RootCauseAndAbort(unittest.TestCase):
    """The cause an abort reports: the innermost exception of the __cause__ chain, with the wrappers above it."""

    def harness(self, name, bindir=None):
        args = ["--mode", "short", "--port-base", str(WINDOW_BASE), "--workdir", str(UNIT_DIR)]
        if bindir is not None:
            args += ["--bindir", str(bindir)]
        h = cr.Harness(cr.parse_args(args))
        h.root = UNIT_DIR / name
        shutil.rmtree(h.root, ignore_errors=True)
        return h

    def test_root_cause_walks_the_chain_outermost_first(self):
        inner = cr.RpcTimeout("submitblock")
        outer = cr.HarnessError("the action failed")
        outer.__cause__ = inner
        self.assertEqual(cr.root_cause(outer), (inner, [outer]))
        self.assertEqual(cr.root_cause(inner), (inner, []))

    def test_an_abort_names_the_rpc_method_under_a_wrapper(self):
        h = self.harness("wrapped-abort")
        h.attempt = {"series": "submit", "try": 2}
        outer = cr.HarnessError("the action failed before its kill")
        outer.__cause__ = cr.RpcTimeout("submitblock")
        self.assertEqual(h.abort(outer), cr.ABORTED_EXIT)
        report = json.loads((h.root / "report.json").read_text())
        self.assertEqual((report["verdict"], report["exit_code"]), ("aborted", 4))
        cause = report["abort"]["cause"]
        self.assertEqual((cause["type"], cause["method"]), ("RpcTimeout", "submitblock"))
        self.assertEqual([w["type"] for w in cause["wrapped_by"]], ["HarnessError"])
        self.assertEqual(report["abort"]["attempt"], {"series": "submit", "try": 2})
        self.assertTrue(report["abort"]["time"])


class AtomicReport(unittest.TestCase):
    """report.json is replaced in one rename; a write that fails leaves the old report, and the run says so on stderr."""

    def harness(self, name, bindir=None):
        return RootCauseAndAbort.harness(self, name, bindir)

    def test_a_report_that_fails_midway_leaves_the_old_report_intact(self):
        h = self.harness("midway")
        h.root.mkdir(parents=True)
        report = h.root / "report.json"
        report.write_text('{"old": true}\n')
        soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        old_handler = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (64, hard))  # the new report is longer: its write fails at 64 bytes
        try:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                code = h.publish("PASS", 0)
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
            signal.signal(signal.SIGXFSZ, old_handler)
        self.assertEqual(code, cr.REPORT_FAILED_EXIT)
        self.assertEqual(report.read_text(), '{"old": true}\n')
        self.assertEqual(sorted(p.name for p in h.root.iterdir()), ["report.json"])
        self.assertIn("verdict PASS: report.json was not written", err.getvalue())

    def test_a_report_that_cannot_replace_the_old_one_leaves_no_temporary_file(self):
        h = self.harness("occupied")
        h.root.mkdir(parents=True)
        (h.root / "report.json" / "inside").mkdir(parents=True)  # a directory where the report goes
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = h.publish("FAIL", 1)
        self.assertEqual(code, cr.REPORT_FAILED_EXIT)
        self.assertEqual(sorted(p.name for p in h.root.iterdir()), ["report.json"])
        self.assertIn("verdict FAIL: report.json was not written", err.getvalue())

    def test_a_finished_run_whose_report_cannot_be_written_exits_5(self):
        h = self.harness("occupied-finish")
        h.root.mkdir(parents=True)
        (h.root / "report.json" / "inside").mkdir(parents=True)
        h.T, h.H0, h.mid = 151, 75, 113
        h.info = {"payment_weight": 16832}
        h.meta, h.calib, h.zero, h.reindex_results, h.load_avg, h.disk = {}, {}, {}, {}, {}, {}
        h.series = {series: {"done": 3} for series in cr.REQUIRED_SERIES}
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(h.finish(), cr.REPORT_FAILED_EXIT)
        self.assertIn("verdict PASS: report.json was not written", err.getvalue())

    def test_a_run_whose_report_cannot_be_written_exits_5_with_the_verdict_on_stderr(self):
        bindir = UNIT_DIR / "not-executable"
        bindir.mkdir(parents=True, exist_ok=True)
        (bindir / "menhird").write_text("not a program\n")
        (bindir / "menhird").chmod(0o644)
        h = self.harness("occupied-run", bindir)
        h.root.mkdir(parents=True)
        (h.root / "report.json" / "inside").mkdir(parents=True)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = h.run()
        self.assertEqual(code, cr.REPORT_FAILED_EXIT)
        self.assertIn("verdict aborted: report.json was not written", err.getvalue())
        self.assertEqual(sorted(p.name for p in h.root.iterdir() if not p.name.startswith("run")), ["report.json"])


FAILING_LOG_CHILD = r"""
import resource, signal, sys
import crash_recovery as cr
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)  # a write past the limit fails with EFBIG; the default action ends the process
hard = resource.getrlimit(resource.RLIMIT_FSIZE)[1]
resource.setrlimit(resource.RLIMIT_FSIZE, (int(sys.argv[1]), hard))  # the size limit of every file this process writes
code = cr.Harness(cr.parse_args(sys.argv[2:])).run()
resource.setrlimit(resource.RLIMIT_FSIZE, (hard, hard))  # the run is over: a coverage data file, written at exit, is not limited
sys.exit(code)
"""


class GoneNode(cr.Node):
    """A real Node whose kill9 is kill(2) on a PID that was already reaped: the kernel answers ESRCH, so kill9 raises
    ProcessLookupError. Node.kill9 itself returns False for an exited process, so the raising case needs this kill."""

    def __init__(self, datadir, index, name, gone_pid):
        super().__init__(UNIT_DIR, datadir, index, name)
        self.gone_pid = gone_pid

    def kill9(self):
        os.kill(self.gone_pid, signal.SIGKILL)


def reaped_pid():
    child = subprocess.Popen(snippet_command("pass"))
    child.wait()
    return child.pid


class FailingRunLog(unittest.TestCase):
    """A run.log that cannot be written (a real EFBIG, from RLIMIT_FSIZE in a child process) does not end the run with a
    traceback: the run ends with its verdict, and the error is one line on stderr."""

    def run_child(self, name, limit, prefill):
        workdir = UNIT_DIR / name
        shutil.rmtree(workdir, ignore_errors=True)
        root = workdir / "short-seed1"
        root.mkdir(parents=True)
        bindir = UNIT_DIR / "not-executable"
        bindir.mkdir(parents=True, exist_ok=True)
        (bindir / "menhird").write_text("not a program\n")
        (bindir / "menhird").chmod(0o644)  # the run aborts in the version check, after its first run.log line
        if prefill:
            (root / "run.log").write_bytes(b"x" * (limit - 1) + b"\n")  # at the limit: the next write to run.log fails
        child = UNIT_DIR / "failing_log_child.py"
        child.write_text(FAILING_LOG_CHILD)
        cmd = [sys.executable]
        if os.environ.get("CRASH_RECOVERY_COVERAGE"):  # measured like the children of the nodes suite
            cmd += ["-m", "coverage", "run", "--parallel-mode", "--branch"]
        proc = subprocess.run([*cmd, str(child), str(limit),
                               "--mode", "short", "--seed", "1", "--port-base", str(WINDOW_BASE),
                               "--workdir", str(workdir), "--bindir", str(bindir)],
                              capture_output=True, text=True, timeout=300, env=child_env())
        return proc, root

    def assert_one_run_log_diagnostic(self, proc):
        self.assertNotIn("Traceback", proc.stdout + proc.stderr)
        diagnostics = [line for line in proc.stderr.splitlines() if "run.log" in line]
        self.assertEqual(len(diagnostics), 1, proc.stderr)
        self.assertIn("File too large", diagnostics[0])

    def test_no_report_can_be_written_the_run_exits_5_with_both_errors_on_stderr(self):
        proc, root = self.run_child("log-efbig", 0, prefill=False)
        self.assertEqual(proc.returncode, cr.REPORT_FAILED_EXIT, proc.stdout[-1000:] + proc.stderr[-1000:])
        self.assert_one_run_log_diagnostic(proc)
        self.assertIn("verdict aborted: report.json was not written: [Errno 27] File too large", proc.stderr)
        self.assertFalse((root / "report.json").exists())

    def test_a_run_log_at_its_limit_still_ends_the_run_with_its_report(self):
        proc, root = self.run_child("log-full", 4096, prefill=True)
        self.assertEqual(proc.returncode, cr.ABORTED_EXIT, proc.stdout[-1000:] + proc.stderr[-1000:])
        self.assert_one_run_log_diagnostic(proc)
        report = json.loads((root / "report.json").read_text())
        self.assertEqual((report["verdict"], report["exit_code"]), ("aborted", 4))
        self.assertEqual((report["abort"]["cause"]["type"], report["abort"]["attempt"]), ("PermissionError", None))
        self.assertEqual((root / "run.log").stat().st_size, 4096)  # nothing was appended to it


class RunLogOpen(unittest.TestCase):
    """A run.log that cannot be opened ends the run through run(): one line on stderr names the run.log error and no
    traceback is printed. The report is written as aborted (exit 4). In a read-only directory no report can be written
    either: exit 5, with the report error as the second stderr line. Run in-process, with the permissions of the test user."""

    def harness(self, name):
        h = RootCauseAndAbort.harness(self, name)
        h.root.mkdir(parents=True)
        return h

    def run_captured(self, h):
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
            code = h.run()
        return code, err.getvalue()

    def test_a_read_only_run_log_ends_the_run_aborted_with_one_stderr_line(self):
        if os.geteuid() == 0:
            self.skipTest("root writes to a read-only file")
        h = self.harness("runlog-readonly-file")
        (h.root / "run.log").write_text("an earlier run\n")
        (h.root / "run.log").chmod(0o444)
        code, err = self.run_captured(h)
        self.assertEqual(code, cr.ABORTED_EXIT, err)
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertIn("run.log", err)
        self.assertIn("Permission denied", err)
        self.assertNotIn("Traceback", err)
        report = json.loads((h.root / "report.json").read_text())
        self.assertEqual((report["verdict"], report["exit_code"]), ("aborted", 4))
        self.assertEqual(report["abort"]["cause"]["type"], "PermissionError")
        self.assertEqual((h.root / "run.log").read_text(), "an earlier run\n")

    def test_a_read_only_directory_exits_5_with_the_run_log_line_and_the_report_error(self):
        if os.geteuid() == 0:
            self.skipTest("root writes to a read-only directory")
        h = self.harness("runlog-readonly-dir")
        h.root.chmod(0o555)
        self.addCleanup(h.root.chmod, 0o755)  # so that a later run can remove the directory
        code, err = self.run_captured(h)
        self.assertEqual(code, cr.REPORT_FAILED_EXIT, err)
        lines = err.splitlines()
        self.assertEqual(len(lines), 2, err)
        self.assertEqual(sum("run.log" in line for line in lines), 1, err)
        self.assertIn("Permission denied", lines[0])
        self.assertIn("verdict aborted: report.json was not written", lines[1])
        self.assertNotIn("Traceback", err)
        self.assertFalse((h.root / "report.json").exists())


class CleanupSurvives(unittest.TestCase):
    """The cleanup of Harness.run stops every node. A node that cannot be stopped there is reported on stderr, and the
    cleanup goes on: the verdict of the run is not replaced by the error."""

    def test_a_node_that_cannot_be_stopped_in_the_cleanup_does_not_replace_the_verdict(self):
        bindir = UNIT_DIR / "not-executable"
        bindir.mkdir(parents=True, exist_ok=True)
        (bindir / "menhird").write_text("not a program\n")
        (bindir / "menhird").chmod(0o644)  # the run aborts in the version check, before any node is started
        h = RootCauseAndAbort.harness(self, "cleanup-kill", bindir)
        live = subprocess.Popen(snippet_command("import time; time.sleep(600)"))
        self.addCleanup(lambda: (live.kill(), live.wait()))
        node = GoneNode(h.root / "gone", 1, "gone", reaped_pid())
        node.proc = live
        h.nodes.append(node)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(h.run(), cr.ABORTED_EXIT)
        self.assertIn("gone could not be stopped", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        self.assertEqual(json.loads((h.root / "report.json").read_text())["verdict"], "aborted")


class TimerErrors(unittest.TestCase):
    """A RunTimer callback that raises: the timer keeps the error and the thread that joins it rethrows it, so the run
    ends with that cause instead of printing it from a thread and going on as if the kill had happened."""

    def test_join_and_raise_rethrows_the_error_of_the_callback(self):
        def callback():
            raise OSError(errno.EIO, "the callback failed")
        timer = cr.RunTimer(0.05, callback)
        timer.start()
        with self.assertRaises(OSError) as caught:
            timer.join_and_raise()
        self.assertEqual(caught.exception.errno, errno.EIO)

    def test_a_kill_that_raises_ends_kill_after_start_with_that_cause(self):
        node = GoneNode(UNIT_DIR / "kill-raises", 1, "gone", reaped_pid())

        def action(start):
            start()
            time.sleep(0.5)  # the kill is due after 0.05 s, while the action runs
        with self.assertRaises(ProcessLookupError) as caught:
            cr.kill_after_start(node, 0.05, action)
        h = RootCauseAndAbort.harness(self, "kill-raises")
        h.attempt = {"series": "flush", "try": 1}
        self.assertEqual(h.abort(caught.exception), cr.ABORTED_EXIT)
        report = json.loads((h.root / "report.json").read_text())
        self.assertEqual((report["verdict"], report["exit_code"]), ("aborted", 4))
        cause = report["abort"]["cause"]
        self.assertEqual((cause["type"], cause["wrapped_by"]), ("ProcessLookupError", []))
        self.assertEqual(report["abort"]["attempt"], {"series": "flush", "try": 1})


def raw_snippet_lines(tree):
    """Line numbers of the argv lists of a tree that carry "-c" outside snippet_command: a child started without it."""
    inside = {id(node) for fn in ast.walk(tree) if isinstance(fn, ast.FunctionDef) and fn.name == "snippet_command"
              for node in ast.walk(fn)}
    return [node.lineno for node in ast.walk(tree) if isinstance(node, ast.List) and id(node) not in inside
            and any(isinstance(e, ast.Constant) and e.value == "-c" for e in node.elts)]


def snippet_calls(tree):
    """The number of calls of snippet_command in a tree."""
    return sum(isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "snippet_command"
               for node in ast.walk(tree))


class PlantedWorkingDirectory(unittest.TestCase):
    """A child started with -c inherits a working directory that holds a crash_recovery.py raising on import: it must
    import this tree's module, not the planted one."""

    def test_a_snippet_child_imports_this_tree_from_a_planted_working_directory(self):
        planted = UNIT_DIR / "planted-cwd"
        shutil.rmtree(planted, ignore_errors=True)
        planted.mkdir(parents=True)
        self.addCleanup(shutil.rmtree, planted, True)
        (planted / "crash_recovery.py").write_text('raise RuntimeError("planted crash_recovery.py was imported")\n')
        proc = subprocess.run(snippet_command("import crash_recovery; print(crash_recovery.__file__)"), cwd=planted,
                              env=child_env(), capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(Path(proc.stdout.strip()).resolve(), Path(cr.__file__).resolve())


class SnippetChildren(unittest.TestCase):
    """Every child that the two suites start with -c goes through snippet_command, whose argv carries -P.
    A list of its own that runs "-c" fails this class, whatever flags it carries."""

    def test_the_scan_flags_a_list_that_runs_c(self):
        self.assertEqual(raw_snippet_lines(ast.parse('subprocess.Popen([sys.executable, "-c", "pass"])')), [1])
        self.assertEqual(raw_snippet_lines(ast.parse('subprocess.Popen(snippet_command("pass"))')), [])

    def test_every_snippet_child_goes_through_snippet_command(self):
        calls = 0
        for name in ("crash_recovery_test.py", "crash_recovery_nodes_test.py"):
            tree = ast.parse((Path(__file__).parent / name).read_text())
            self.assertEqual(raw_snippet_lines(tree), [], f"{name}: a child started with -c outside snippet_command")
            calls += snippet_calls(tree)
        self.assertGreaterEqual(calls, 4)  # reaped_pid, the sleep, CHILD_RPC and CHILD_PAUSE


if __name__ == "__main__":
    unittest.main()

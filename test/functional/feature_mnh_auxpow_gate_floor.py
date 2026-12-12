#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The delivery floor of the headers-sync gate holder (DESIGN, merged mining, P2P).

On a chain with merged mining one peer at a time holds the redownload gate. A full REDOWNLOAD headers message from the holder
(IsFullHeadersMessage: 2,000 headers, or the 3.5 MB threshold) is rated on its own: its serialized size times 8, over the time
from the REDOWNLOAD getheaders that asked for it to the complete receipt of the message on the network thread. Below 250,000
bit/s the holder loses the gate and is marked failed, as on the 120 s bound, while another waiting peer that has not failed
can take it. Once no other peer that has not failed in this sync is syncing headers at all (neither waiting for the gate nor
in presync), the floor is off for the rest of that sync, whether or not a holder was released before.

Time is mock time. Each answer is delivered at the mock time its transfer completes at the rate its case gives: rounded up to
whole seconds below the floor, rounded down at or above it. So the node rates each message at the case's rate, on the right
side of the floor.

(1) Node 2: three holders at 150 kbit/s, each waiting behind the one before: two floor releases, then the floor is off when the
    third holds the gate with nobody waiting; the third completes, and no peer is disconnected.
(2) Node 3: a dripper at 248,800 bit/s (delivered at 248,793, just below the floor) with two fast honest peers waiting behind
    it: released at its first full message, and the first honest peer completes the sync. The released dripper is marked
    failed: its later headers are ignored, and it starts no new presync.
(7) Node 3, empty: a lone holder below the floor with no other peer syncing headers: the floor switches off for the sync with
    that reason, and the holder keeps the gate to the tip.
(3) Node 4: one holder at 251 kbit/s on both messages: kept, the sync reaches the tip. Its sizes and sync time are logged for
    doc/menhir/measurements/mnh-98.1-headers-gate.md.
(4) Node 4, again empty: the first message at 251 kbit/s, the second (300 headers, not full) at 100 kbit/s: kept, because only a
    full message is rated.
(5) Node 2, again empty: holder A is released at 150 kbit/s; holder B's first full message at 150 kbit/s finds nobody waiting, so
    the floor is off for the sync; holder C then waits; B withholds its next answer and is released by the 120 s bound,
    not by the floor, and C completes.
(6) Upstream chain (regtest, no gate): a holder dripping at 235 kbit/s keeps the redownload; the floor never rates it.
(7) Node 4, empty: the first full message of holder A is received at 261,233 bit/s (above the floor), while a flood of pings
    sent ahead of it delays its processing until the mock clock is 40 s past the request (130,616 bit/s). It is rated at its
    receipt on the network thread: A is kept and completes, with B waiting throughout.
(8) Node 2, empty: A is released while B waits, and B's first full message switches the floor off. B then sends a REDOWNLOAD
    message that does not match its presync commitments, ending its sync in FINAL with failure: the floor does not reset
    there. C takes the gate and D waits; C's first full message below the floor is not released, and C completes.
"""

import math
import os
import time
from datetime import datetime, timezone

from feature_mnh_auxpow_presync import CHAIN_LENGTH, AuxPowPresyncTest, Holder, RawHeaders
from test_framework.messages import msg_ping
from test_framework.test_node import TestNode
from test_framework.util import assert_equal, get_datadir_path, initialize_datadir

FLOOR_BPS = 250_000  # REDOWNLOAD_MIN_BITS_PER_SEC (MNH-98.2)
BOUND_S = 120  # HEADERS_RESPONSE_TIME: a REDOWNLOAD getheaders unanswered for more than this releases the gate
FAST_BPS = 10**9  # an honest peer: each answer completes one second after its request
FULL_ENTRIES = 2000  # max_headers_result
PRESYNC_REQUESTS = 2  # the presync of a holder: two messages, answered at once
HELD_BACK = "Initial headers sync held back with peer="
COMPLETE = "Initial headers sync complete with peer="
RELEASED = "Initial headers sync released by the delivery floor with peer="
FLOOR_OFF = "Initial headers sync delivery floor off for this sync"
TIMED_OUT = "Initial headers sync timed out with peer="
STALL_PINGS = 100_000  # 3.2 MB of pings plus the 0.65 MB headers message stays below the 5 MB receive flood limit


class GateFloorTest(AuxPowPresyncTest):
    def set_test_params(self):
        super().set_test_params()
        self.num_nodes = 5  # 0 and 1: the source; 2 to 4: the fresh nodes; node 5 is the parent (PARENT_INDEX)
        self.extra_args = [
            ["-rest"],
            ["-rest"],
            ["-rest", "-debug=net"],
            ["-rest", "-debug=net"],
            ["-rest", "-debug=net"],
        ]

    def run_test(self):
        self.start_parent()
        try:
            self.build_source()
            self.case_three_slow_holders()
            self.case_dripper_with_fast_waiters()
            self.case_holder_above_floor()
            self.case_second_message_is_not_rated()
            self.case_lone_holder_below_floor()
            self.case_floor_off_then_withholding_holder()
            self.case_upstream_regtest()
            self.case_receipt_time_not_processing_time()
            self.case_failed_redownload_keeps_floor_off()
        finally:
            self.parent.stop_node()

    def restart_with_minimum_work(self, node_index, *, empty=False, source=None):
        """Starts node_index with -minimumchainwork at the source's work. With empty, its chain directory is set aside first
        (renamed, not deleted), so the node starts from genesis."""
        chainwork = (source or self.nodes[0]).getblockchaininfo()["chainwork"]
        extra_args = ["-rest", "-debug=net", f"-minimumchainwork={chainwork}"]
        if empty:
            self.stop_node(node_index)
            chain_dir = os.path.dirname(self.nodes[node_index].debug_log_path)
            set_aside = f"{chain_dir}.set-aside"
            if os.path.isdir(set_aside):
                self.cleanup_folder(set_aside)
            os.rename(chain_dir, set_aside)
            self.start_node(node_index, extra_args=extra_args)
        else:
            self.restart_node(node_index, extra_args=extra_args)
        return self.nodes[node_index]

    def count_in_log(self, node, text):
        with open(node.debug_log_path, encoding="utf-8") as f:
            return f.read().count(text)

    def completed_holder(self, n, ids):
        """The one of ids whose headers sync completes. Which waiting peer takes the gate after a release depends on the order
        of the send pass, so the test finds the completing peer in the log instead of assuming it."""
        found = []

        def one_completed():
            found[:] = [i for i in ids if self.log_contains(n, f"{COMPLETE}{i}:")]
            return len(found) == 1

        self.wait_until(one_completed, timeout=180)
        return found[0]

    @staticmethod
    def transfer_seconds(size, bps):
        """Whole seconds for size bytes at bps: rounded up below the floor, rounded down at or above it, and at least one."""
        exact = size * 8 / bps
        whole = math.ceil(exact) if bps < FLOOR_BPS else math.floor(exact)
        return max(1, whole)

    def connect_held_back(self, n, tip, raw, hashes, held, presync=PRESYNC_REQUESTS):
        """Connects a holder that reaches REDOWNLOAD while the gate is held: it is held back, and sends nothing more."""
        trigger = RawHeaders([raw[tip] + b"\x00"])
        h = n.add_p2p_connection(Holder(raw, hashes, answers=presync, hold=True))
        peer_id = max(p["id"] for p in n.getpeerinfo())
        h.send_without_ping(trigger)
        self.wait_until(lambda: self.count_in_log(n, HELD_BACK) == held, timeout=60)
        return h, peer_id

    def connect_gate_holders(self, n, count, tip, raw, hashes, presync=PRESYNC_REQUESTS):
        """Connects count holders. The first takes the gate: its REDOWNLOAD getheaders is queued after its presync. Each later
        one reaches REDOWNLOAD behind it and is held back."""
        holders, ids = [], []
        for i in range(count):
            if i == 0:
                h = n.add_p2p_connection(Holder(raw, hashes, answers=presync, hold=True))
                ids.append(max(p["id"] for p in n.getpeerinfo()))
                self.wait_until(lambda: len(h.queued) == 1, timeout=60)
            else:
                h, peer_id = self.connect_held_back(n, tip, raw, hashes, self.count_in_log(n, HELD_BACK) + 1, presync)
                ids.append(peer_id)
            holders.append(h)
        return holders, ids

    def answer(self, n, holders, holder, requested, bps):
        """Delivers holder's queued REDOWNLOAD answer at bps, requested at mock time requested. Every holder then syncs with the
        node, so the node has processed the answer at its delivery time. Returns that mock time and the answer's record."""
        msg = holder.serve(holder.queued[0])
        size = len(msg.serialize())
        seconds = self.transfer_seconds(size, bps)
        now = requested + seconds
        n.setmocktime(now)
        holder.answer_queued()
        for p in holders:
            p.sync_with_ping()
        record = {"holder": holders.index(holder), "entries": len(msg.entries), "bytes": size, "seconds": seconds, "bps": bps}
        self.log.info(f"answer: holder {record['holder']}, {record['entries']} headers, {size} bytes, {seconds} s, {bps} bit/s "
                      f"requested at {requested}, delivered at {now}")
        return now, record

    def serve_gate(self, n, holders, bps_of, *, tip, start):
        """Answers the REDOWNLOAD getheaders of holders, the gate holder first, at the rate bps_of(holder index, answer number)
        gives, until node n has the tip. A holder that takes the gate has its request answered at the mock time it took it.
        Returns the answer records and the mock time of the last answer."""
        stamp = {h: start for h in holders if h.queued}
        counts = {h: 0 for h in holders}
        records = []
        now = start
        while n.getblockchaininfo()["headers"] != tip:
            ready = [h for h in holders if h.queued]
            if not ready:
                self.wait_until(lambda: any(h.queued for h in holders) or n.getblockchaininfo()["headers"] == tip, timeout=120)
                for h in holders:
                    if h.queued and h not in stamp:
                        stamp[h] = now
                continue
            h = ready[0]
            bps = bps_of(holders.index(h), counts[h])
            counts[h] += 1
            now, record = self.answer(n, holders, h, stamp.pop(h), bps)
            records.append(record)
            for p in holders:
                if p.queued and p not in stamp:
                    stamp[p] = now
        return records, now

    def build_clock(self, n):
        start = int(time.time())
        n.setmocktime(start)
        return start

    def case_three_slow_holders(self):
        self.log.info("node 2: three holders at 150 kbit/s, each waiting behind the one before")
        n = self.restart_with_minimum_work(2)
        tip = len(self.raw_headers) - 1
        start = self.build_clock(n)
        holders, ids = self.connect_gate_holders(n, 3, tip, self.raw_headers, self.hash_heights)
        self.serve_gate(n, holders, lambda i, k: 150_000, tip=tip, start=start)
        done = self.completed_holder(n, ids)
        assert_equal(self.count_in_log(n, RELEASED), 2)
        for i in ids:
            if i != done:
                assert self.log_contains(n, f"{RELEASED}{i}:"), f"peer {i} was not released by the floor"
        assert not self.log_contains(n, f"{RELEASED}{done}:"), "the completing peer was released with nobody waiting"
        assert_equal(self.count_in_log(n, FLOOR_OFF), 1)
        assert_equal(self.count_in_log(n, TIMED_OUT), 0)
        assert_equal(len(n.getpeerinfo()), 3)  # no peer is disconnected

    def case_dripper_with_fast_waiters(self):
        self.log.info("node 3: a dripper at 248,800 bit/s (delivered at 248,793), two fast honest peers waiting behind it")
        n = self.restart_with_minimum_work(3)
        tip = len(self.raw_headers) - 1
        start = self.build_clock(n)
        holders, ids = self.connect_gate_holders(n, 3, tip, self.raw_headers, self.hash_heights)
        # The dripper's first message is answered first. Once it is released, the dripper is sent a header of the chain that
        # the node is still downloading: it is marked failed, so the header is ignored and it starts no new presync (MNH-98.2
        # spec item 2). The honest peer then takes the gate and completes the sync.
        dripper = holders[0]
        now, _ = self.answer(n, holders, dripper, start, 248_800)
        self.wait_until(lambda: self.log_contains(n, f"{RELEASED}{ids[0]}:"), timeout=60)
        starts_before = self.count_in_log(n, f"Initial headers sync started with peer={ids[0]}:")
        dripper.send_without_ping(RawHeaders([self.raw_headers[tip] + b"\x00"]))
        self.wait_log(n, f"Ignoring headers from peer={ids[0]}:", "the released dripper's later headers were not ignored")
        assert_equal(self.count_in_log(n, f"Initial headers sync started with peer={ids[0]}:"), starts_before)
        self.serve_gate(n, holders, lambda i, k: FAST_BPS, tip=tip, start=now)
        self.completed_holder(n, ids[1:])  # either fast peer may take the gate first: the send pass order decides
        assert_equal(self.count_in_log(n, RELEASED), 1)
        assert self.log_contains(n, f"{RELEASED}{ids[0]}:"), "the dripper was not released by the floor"
        assert_equal(self.count_in_log(n, FLOOR_OFF), 0)
        assert_equal(self.count_in_log(n, TIMED_OUT), 0)

    def case_lone_holder_below_floor(self):
        self.log.info("node 3, empty: a lone holder at 235 kbit/s with no other peer syncing headers")
        n = self.restart_with_minimum_work(3, empty=True)
        tip = len(self.raw_headers) - 1
        start = self.build_clock(n)
        holders, ids = self.connect_gate_holders(n, 1, tip, self.raw_headers, self.hash_heights)
        self.serve_gate(n, holders, lambda i, k: 235_000, tip=tip, start=start)
        self.wait_log(n, f"{COMPLETE}{ids[0]}:", "the lone holder did not complete the sync")
        assert_equal(self.count_in_log(n, RELEASED), 0)
        assert_equal(self.count_in_log(n, FLOOR_OFF), 1)
        assert self.log_contains(n, f"syncs headers (peer={ids[0]}:"), "the switch-off does not name the reason"
        assert_equal(self.count_in_log(n, TIMED_OUT), 0)

    def case_holder_above_floor(self):
        self.log.info("node 4: one holder at 251 kbit/s on both messages")
        n = self.restart_with_minimum_work(4)
        tip = len(self.raw_headers) - 1
        start = self.build_clock(n)
        holders, ids = self.connect_gate_holders(n, 1, tip, self.raw_headers, self.hash_heights)
        records, end = self.serve_gate(n, holders, lambda i, k: 251_000, tip=tip, start=start)
        self.wait_log(n, f"{COMPLETE}{ids[0]}:", "the holder above the floor did not complete the sync")
        assert_equal(len(records), 2)
        assert_equal(records[0]["entries"], FULL_ENTRIES)
        assert_equal(records[1]["entries"], tip - FULL_ENTRIES)
        assert_equal(self.count_in_log(n, RELEASED), 0)
        assert_equal(self.count_in_log(n, FLOOR_OFF), 0)
        assert_equal(self.count_in_log(n, TIMED_OUT), 0)
        self.log.info(f"measured: sync of {tip} headers by one holder at 251 kbit/s: messages {[(r['entries'], r['bytes'], r['seconds']) for r in records]}, "
                      f"tip reached {end - start} mock seconds after the request")

    def case_second_message_is_not_rated(self):
        self.log.info("node 4, empty: the second message (not full) at 100 kbit/s is not rated")
        n = self.restart_with_minimum_work(4, empty=True)
        tip = len(self.raw_headers) - 1
        start = self.build_clock(n)
        # A second peer waits behind the holder: a rated second message at 100 kbit/s would release the holder to it.
        holders, ids = self.connect_gate_holders(n, 2, tip, self.raw_headers, self.hash_heights)
        records, _ = self.serve_gate(n, holders, lambda i, k: 251_000 if k == 0 else 100_000, tip=tip, start=start)
        self.wait_log(n, f"{COMPLETE}{ids[0]}:", "the holder did not complete the sync")
        assert_equal(records[1]["entries"], tip - FULL_ENTRIES)
        assert records[1]["bps"] < FLOOR_BPS
        assert records[1]["seconds"] < BOUND_S, "the second answer is itself held to the bound"
        assert_equal(self.count_in_log(n, RELEASED), 0)
        assert_equal(self.count_in_log(n, FLOOR_OFF), 0)
        assert_equal(self.count_in_log(n, TIMED_OUT), 0)

    def case_floor_off_then_withholding_holder(self):
        self.log.info("node 2, empty: holder A released; holder B's full message finds nobody waiting; then B withholds")
        n = self.restart_with_minimum_work(2, empty=True)
        tip = len(self.raw_headers) - 1
        start = self.build_clock(n)
        holders, ids = self.connect_gate_holders(n, 2, tip, self.raw_headers, self.hash_heights)
        a, b = holders
        now, rec_a = self.answer(n, holders, a, start, 150_000)
        assert_equal(rec_a["entries"], FULL_ENTRIES)
        assert self.log_contains(n, f"{RELEASED}{ids[0]}:"), "holder A was not released by the floor"
        self.wait_until(lambda: len(b.queued) == 1, timeout=60)
        now, rec_b = self.answer(n, holders, b, now, 150_000)
        assert_equal(rec_b["entries"], FULL_ENTRIES)
        assert_equal(self.count_in_log(n, FLOOR_OFF), 1)
        assert_equal(self.count_in_log(n, RELEASED), 1)
        c, c_id = self.connect_held_back(n, tip, self.raw_headers, self.hash_heights, 2)
        self.wait_until(lambda: len(b.queued) == 1, timeout=60)
        # B withholds the answer to its next request: the 120 s bound releases it, not the floor, and C takes the gate.
        withheld_at = now
        now = withheld_at + BOUND_S + 1
        n.setmocktime(now)
        b.sync_with_ping()
        self.wait_log(n, f"{TIMED_OUT}{ids[1]}:", "the withholding holder was not released by the bound")
        assert_equal(self.count_in_log(n, RELEASED), 1)
        self.wait_until(lambda: len(c.queued) == 1, timeout=60)
        self.serve_gate(n, [c], lambda i, k: FAST_BPS, tip=tip, start=now)
        self.wait_log(n, f"{COMPLETE}{c_id}:", "the third holder did not complete the sync")
        assert_equal(self.count_in_log(n, RELEASED), 1)
        assert_equal(self.count_in_log(n, TIMED_OUT), 1)
        assert_equal(self.count_in_log(n, FLOOR_OFF), 1)

    def case_upstream_regtest(self):
        self.log.info("regtest, upstream (no gate): a dripper at 235 kbit/s keeps the redownload, and the floor never rates it")
        source = self.parent
        source.generatetodescriptor(CHAIN_LENGTH - source.getblockcount(), "raw(51)", called_by_framework=True)
        tip = source.getblockcount()
        raw = [bytes.fromhex(source.getblockheader(source.getblockhash(h), False)) for h in range(tip + 1)]
        hashes = {source.getblockhash(h): h for h in range(tip + 1)}
        chainwork = source.getblockchaininfo()["chainwork"]
        index = 6
        initialize_datadir(self.options.tmpdir, index, "regtest", self.disable_autoconnect)
        node = TestNode(
            index,
            get_datadir_path(self.options.tmpdir, index),
            chain="regtest",
            rpchost=None,
            timewait=self.rpc_timeout,
            timeout_factor=self.options.timeout_factor,
            binaries=self.get_binaries(),
            coverage_dir=self.options.coveragedir,
            cwd=self.options.tmpdir,
            extra_args=["-rest", "-debug=net", f"-minimumchainwork={chainwork}"],
            uses_wallet=False,
        )
        node.start()
        node.wait_for_rpc_connection()
        try:
            start = self.build_clock(node)
            holders, ids = self.connect_gate_holders(node, 1, tip, raw, hashes)
            self.serve_gate(node, holders, lambda i, k: 235_000, tip=tip, start=start)
            self.wait_log(node, f"{COMPLETE}{ids[0]}:", "the regtest holder did not complete the sync")
            assert_equal(self.count_in_log(node, RELEASED), 0)
            assert_equal(self.count_in_log(node, FLOOR_OFF), 0)
            assert_equal(self.count_in_log(node, TIMED_OUT), 0)
            assert_equal(self.count_in_log(node, HELD_BACK), 0)
        finally:
            node.stop_node()

    @staticmethod
    def headers_bytes(n, peer_id):
        for p in n.getpeerinfo():
            if p["id"] == peer_id:
                return p["bytesrecv_per_msg"].get("headers", 0)
        raise AssertionError(f"peer {peer_id} is gone")

    def case_receipt_time_not_processing_time(self):
        self.log.info("node 4, empty: a full message received at 261,233 bit/s whose processing is delayed past the floor is rated at receipt")
        n = self.restart_with_minimum_work(4, empty=True)
        tip = len(self.raw_headers) - 1
        start = self.build_clock(n)
        holders, ids = self.connect_gate_holders(n, 2, tip, self.raw_headers, self.hash_heights)
        a = holders[0]
        self.wait_until(lambda: len(a.queued) == 1, timeout=60)
        msg = a.serve(a.queued.pop(0))
        assert_equal(len(msg.entries), FULL_ENTRIES)
        raw_msg = a.build_message(msg)
        received_at = start + 20  # 653,082 bytes in 20 s: 261,233 bit/s, above the floor
        processed_at = start + 40  # measured at processing instead, 40 s: 130,616 bit/s, below the floor
        n.setmocktime(received_at)
        before = self.headers_bytes(n, ids[0])
        # The pings go ahead of the headers in one socket write: the network thread receives all of it at once, while the
        # message handler works through the pings before it reaches the headers.
        stall = b"".join(a.build_message(msg_ping(i + 1)) for i in range(STALL_PINGS))
        t0 = time.time()
        a.send_raw_message(stall + raw_msg)
        self.wait_until(lambda: self.headers_bytes(n, ids[0]) >= before + len(raw_msg), timeout=60, check_interval=0.01)
        n.setmocktime(processed_at)
        self.log.info(f"headers received; mock clock moved to +40 s {time.time() - t0:.3f} s after the send")
        a.sync_with_ping(timeout=300)
        self.log.info(f"processing done {time.time() - t0:.3f} s after the send")
        # Conclusive only if the headers were processed after the clock moved: the log line carries the later mocktime.
        stamp = datetime.fromtimestamp(processed_at, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with open(n.debug_log_path, encoding="utf-8") as f:
            lines = [l for l in f if f"received: headers ({len(msg.serialize())} bytes) peer={ids[0]}" in l]
        assert lines, "the headers message was not processed"
        self.log.info(f"processing log line: {lines[-1].strip()[:200]}")
        assert f"(mocktime: {stamp})" in lines[-1], "inconclusive: the headers message was processed before the clock moved"
        assert_equal(self.count_in_log(n, RELEASED), 0)
        self.serve_gate(n, holders, lambda i, k: FAST_BPS, tip=tip, start=processed_at)
        self.wait_log(n, f"{COMPLETE}{ids[0]}:", "holder A did not complete the sync")
        assert_equal(self.count_in_log(n, RELEASED), 0)
        assert_equal(self.count_in_log(n, FLOOR_OFF), 0)
        assert_equal(self.count_in_log(n, TIMED_OUT), 0)

    def case_failed_redownload_keeps_floor_off(self):
        self.log.info("node 2, empty: a failed REDOWNLOAD does not reset the floor; a later slow holder with a waiter is not released")
        n = self.restart_with_minimum_work(2, empty=True)
        tip = len(self.raw_headers) - 1
        start = self.build_clock(n)
        holders, ids = self.connect_gate_holders(n, 2, tip, self.raw_headers, self.hash_heights)
        a, b = holders
        now, rec_a = self.answer(n, holders, a, start, 150_000)
        assert_equal(rec_a["entries"], FULL_ENTRIES)
        assert self.log_contains(n, f"{RELEASED}{ids[0]}:"), "holder A was not released by the floor"
        self.wait_until(lambda: len(b.queued) == 1, timeout=60)
        now, rec_b = self.answer(n, holders, b, now, 150_000)
        assert_equal(rec_b["entries"], FULL_ENTRIES)
        assert_equal(self.count_in_log(n, FLOOR_OFF), 1)
        assert_equal(self.count_in_log(n, RELEASED), 1)

        # B's REDOWNLOAD does not connect to what its presync committed to (header 1 again instead of height 2,001):
        # the sync ends in FINAL with success == false, and the floor must not reset there (only a completed sync resets it).
        self.wait_until(lambda: len(b.queued) == 1, timeout=60)
        b.send_without_ping(RawHeaders([self.raw_headers[1] + b"\x00"]))
        b.sync_with_ping()
        self.wait_log(n, f"Initial headers sync aborted with peer={ids[1]}: non-continuous headers at height={FULL_ENTRIES + 1} (redownload phase)",
                      "B's non-matching REDOWNLOAD message did not fail its sync")
        assert_equal(self.count_in_log(n, COMPLETE), 0)

        # C takes the released gate and D waits. C's first full message below the floor must find the floor still off:
        # resetting the floor on B's failed FINAL would switch it back on and release C to D.
        c = n.add_p2p_connection(Holder(self.raw_headers, self.hash_heights, answers=PRESYNC_REQUESTS, hold=True))
        c_id = max(p["id"] for p in n.getpeerinfo())
        c.send_without_ping(RawHeaders([self.raw_headers[tip] + b"\x00"]))
        self.wait_until(lambda: len(c.queued) == 1, timeout=60)
        d, _ = self.connect_held_back(n, tip, self.raw_headers, self.hash_heights, self.count_in_log(n, HELD_BACK) + 1)
        now, rec_c = self.answer(n, [c, d], c, now, 150_000)
        assert_equal(rec_c["entries"], FULL_ENTRIES)
        assert_equal(self.count_in_log(n, RELEASED), 1)
        assert not self.log_contains(n, f"{RELEASED}{c_id}:"), "the floor was reset by a failed REDOWNLOAD and released C"
        self.serve_gate(n, [c, d], lambda i, k: FAST_BPS, tip=tip, start=now)
        self.wait_log(n, f"{COMPLETE}{c_id}:", "C did not complete the sync")
        assert_equal(self.count_in_log(n, RELEASED), 1)
        assert_equal(self.count_in_log(n, FLOOR_OFF), 1)
        assert_equal(self.count_in_log(n, TIMED_OUT), 0)


if __name__ == "__main__":
    GateFloorTest(__file__).main()

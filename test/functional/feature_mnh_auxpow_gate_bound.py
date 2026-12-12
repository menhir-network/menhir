#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What a holder that answers just inside the two-minute bound costs an honest peer, and the bound.

The redownload gate is held by one peer at a time (HeadersRedownloadGate), on the chains with merged mining. A
holder loses it only when a REDOWNLOAD getheaders it was sent is not answered within HEADERS_RESPONSE_TIME (120 s, strictly
more than 120 s). A holder that answers each REDOWNLOAD getheaders 119 s after it was sent is released by the delivery floor at its
first full message: 653 KB in 119 s is about 44 kbit/s, below 250 kbit/s. A holder that answers 121 s after it was sent loses
the gate at that moment, by the bound.

Time is mock time (setmocktime moves NodeClock on the node under test). After each advance of mock time the test does a ping
round trip with the holder before it sends the answer. The node's message loop runs the send pass for a peer right after it
handles a message from that peer (net.cpp, ThreadMessageHandler), and the timeout is checked in that send pass, so the node has
acted on the timeout at that mock time before it reads the answer. Without the round trip the answer could overtake the check,
and a bound of 60 s would pass.

What is measured: the mock time from the moment the honest peer is held back until the node reaches the tip. The tip is
supplied by the first slow holder to take the gate, not by the honest peer: that holder completes its sync, and the node has
every header (see the assertions at the end of sync_behind_holders). The test pins the current behaviour and its measured
delay; it does not set a bound. The bound is the coordinator's decision, from the numbers in the measurement campaign report.

(a) Node 2, no slow holder: the honest peer is served at once, delay 0 s.
(b) Node 3, one holder answering at 119 s: the floor releases it at its first full message, and the honest peer is served at
    119 s; the tip is reached at 119 s.
(c) Node 4, three holders answering at 119 s: each holder that takes the gate is released by the floor at its first message while
    another peer waits; the honest peer is served when it takes the gate, at 119 s times the holders released before its turn.
(d) Node 2 again, emptied, one holder answering at 121 s: it loses the gate at 121 s and the honest peer is served then;
    delay 121 s. This pins the other side of the bound: a bound above 121 s keeps the gate, and the timeout line never appears.
"""

import os
import time

from feature_mnh_auxpow_presync import AuxPowPresyncTest, Holder, Honest, RawHeaders
from test_framework.util import assert_equal

HEADERS_RESPONSE_TIME_S = 120  # the bound: a REDOWNLOAD getheaders unanswered for more than this releases the gate
SLOW_ANSWER_S = 119  # just inside the bound
LATE_ANSWER_S = 121  # just outside it
ROUNDS = 2  # REDOWNLOAD messages of CHAIN_LENGTH = 2300 headers: 2,000, then 300
PRESYNC_REQUESTS = 2  # the presync of a holder: two messages, answered at once
RELEASED = "Initial headers sync released by the delivery floor with peer="
HELD_BACK = "Initial headers sync held back with peer="
TIMED_OUT = "Initial headers sync timed out with peer="


class GateBoundTest(AuxPowPresyncTest):
    def set_test_params(self):
        super().set_test_params()
        self.num_nodes = 5  # 0 and 1: the source; 2 to 4: the fresh nodes; node 5 is the parent (PARENT_INDEX)
        # MNH-101: no start-height option; AuxPoW is from height 1 on every Menhir chain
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
            delay_0 = self.sync_behind_holders(2, 0)
            delay_1 = self.sync_behind_holders(3, 1)
            delay_3 = self.sync_behind_holders(4, 3)
            delay_late = self.sync_behind_holders(2, 1, answer_s=LATE_ANSWER_S, empty=True)
            self.log.info(f"measured delay of the honest peer, mock seconds: 0 holders {delay_0}, 1 holder {delay_1}, "
                          f"3 holders {delay_3}, 1 holder answering at {LATE_ANSWER_S} s {delay_late}")
            assert_equal(delay_0, 0)
            # MNH-98.2: the floor releases each holder at its first full message (119 s): the honest peer is served at 119 s
            # with one holder, and at 119 s times the holders released before its turn with three.
            assert_equal(delay_1, SLOW_ANSWER_S)
            assert delay_3 in (SLOW_ANSWER_S, 2 * SLOW_ANSWER_S, 3 * SLOW_ANSWER_S), f"three holders: delay {delay_3}"
            assert_equal(delay_late, LATE_ANSWER_S)
            self.per_request_bound()
        finally:
            self.parent.stop_node()

    def per_request_bound(self):
        """(e) review finding 6: the 120 s bound is per request, not per grant. A holder above the floor whose answers
        sum past 120 s keeps the gate: its first full message arrives 20 s after its request (653 KB in 20 s, about 261 kbit/s,
        above the floor), and its second message (300 headers, not full) arrives 110 s after its own request, inside the bound."""
        n = self.restart_with_minimum_work(3, empty=True)
        tip = len(self.raw_headers) - 1
        start = int(time.time())
        n.setmocktime(start)
        holder = n.add_p2p_connection(Holder(self.raw_headers, self.hash_heights, answers=PRESYNC_REQUESTS, hold=True))
        holder_id = max(p["id"] for p in n.getpeerinfo())
        self.wait_until(lambda: len(holder.queued) == 1, timeout=60)
        now = start + 20
        n.setmocktime(now)
        holder.answer_queued()  # 2,000 headers, 653,082 bytes, 20 s after the request
        holder.sync_with_ping()
        self.wait_until(lambda: len(holder.queued) == 1, timeout=60)  # the second request is sent at the first answer
        now += 110
        n.setmocktime(now)
        holder.sync_with_ping()  # 110 s after the second request: inside the bound, so no timeout in this send pass
        assert_equal(self.count_in_log(n, TIMED_OUT), 0)
        holder.answer_queued()  # 300 headers, 94,503 bytes
        holder.sync_with_ping()
        self.wait_until(lambda: n.getblockchaininfo()["headers"] == tip, timeout=120)
        self.wait_log(n, f"Initial headers sync complete with peer={holder_id}:", "the holder above the floor did not complete")
        assert_equal(self.count_in_log(n, TIMED_OUT), 0)
        self.log.info("(e) node 3: answers 20 s and 110 s after their requests (130 s in all) kept the gate, no timeout")

    def restart_with_minimum_work(self, node_index, *, empty=False):
        """Starts node_index with -minimumchainwork at the source's work. With empty, its chain directory is set aside first
        (renamed, not deleted), so the node starts from genesis: a fresh node on an index an earlier scenario already used."""
        chainwork = self.nodes[0].getblockchaininfo()["chainwork"]
        extra_args = ["-rest", "-debug=net", f"-minimumchainwork={chainwork}"]
        if empty:
            self.stop_node(node_index)
            # menhir.conf stays as the framework wrote it (its bind line is needed for P2P): only the chain directory moves.
            chain_dir = os.path.dirname(self.nodes[node_index].debug_log_path)
            os.rename(chain_dir, f"{chain_dir}.set-aside")
            self.start_node(node_index, extra_args=extra_args)
        else:
            self.restart_node(node_index, extra_args=extra_args)
        return self.nodes[node_index]

    def count_in_log(self, node, text):
        with open(node.debug_log_path, encoding="utf-8") as f:
            return f.read().count(text)

    def sync_behind_holders(self, node_index, slow, answer_s=SLOW_ANSWER_S, *, empty=False):
        """Syncs a fresh node with 'slow' holders and one honest peer; each holder answers answer_s seconds after its REDOWNLOAD
        getheaders was sent. Returns the honest peer's delay in mock seconds."""
        n = self.restart_with_minimum_work(node_index, empty=empty)
        tip = len(self.raw_headers) - 1
        trigger = RawHeaders([self.raw_headers[tip] + b"\x00"])  # a header the node lacks: it asks the peer for headers
        self.log.info(f"node {node_index}: {slow} holder(s) answering at {answer_s} s, and one honest peer")
        start = int(time.time())
        n.setmocktime(start)
        holders, holder_ids = [], []
        for i in range(slow):
            holder = n.add_p2p_connection(Holder(self.raw_headers, self.hash_heights, answers=PRESYNC_REQUESTS, hold=True))
            holders.append(holder)
            holder_ids.append(max(p["id"] for p in n.getpeerinfo()))
            if i == 0:
                # The first holder syncs from its initial getheaders, reaches REDOWNLOAD and takes the gate: its REDOWNLOAD
                # getheaders is queued and not answered until the loop below.
                self.wait_until(lambda: len(holder.queued) == 1, timeout=60)
            else:
                # Later holders reach REDOWNLOAD while the gate is held: they are held back and send nothing more.
                holder.send_without_ping(trigger)
                self.wait_until(lambda: self.count_in_log(n, HELD_BACK) == i, timeout=60)
        honest = n.add_p2p_connection(Honest(self.raw_headers, self.hash_heights))
        honest_id = max(p["id"] for p in n.getpeerinfo())
        honest.send_without_ping(trigger)
        if slow == 0:
            self.wait_until(lambda: n.getblockchaininfo()["headers"] == tip, timeout=120)
            return 0
        self.wait_log(n, f"{HELD_BACK}{honest_id}:", "the honest peer was not held back")
        assert_equal(honest.requests, PRESYNC_REQUESTS)  # held back: no REDOWNLOAD getheaders yet
        held_back_at = start
        answered = {h: 0 for h in holders}

        def pending():
            return [h for h in holders if answered[h] < ROUNDS and h.queued]

        now = start
        while True:
            self.wait_until(lambda: pending() or n.getblockchaininfo()["headers"] == tip, timeout=120)
            if n.getblockchaininfo()["headers"] == tip:
                break
            holder = pending()[0]
            assert_equal(len(holder.queued), 1)
            now += answer_s
            n.setmocktime(now)
            # The round trip is the sync point: the node has checked the holder's REDOWNLOAD getheaders against the bound at
            # this mock time before it handles the answer (see the docstring).
            holder.sync_with_ping()
            if answer_s > HEADERS_RESPONSE_TIME_S:
                self.wait_log(n, f"{TIMED_OUT}{holder_ids[holders.index(holder)]}:", "the holder answering late was not released")
            answered[holder] += 1
            holder.answer_queued()
            for p in holders + [honest]:
                p.sync_with_ping()
        delay = now - held_back_at
        self.log.info(f"node {node_index}: tip reached {delay} mock seconds after the honest peer was held back")
        if answer_s > HEADERS_RESPONSE_TIME_S:
            # The gate is released at the late answer, the honest peer is served then, and the node reaches the tip.
            assert_equal(answered[holders[0]], 1)
            assert_equal(self.count_in_log(n, TIMED_OUT), 1)
            assert_equal(delay, answer_s)
        else:
            # Inside the bound, a holder's first full message is below the delivery floor (MNH-98.2): the floor releases the
            # holder there while another peer waits, and the honest peer is served at answer_s times the holders released before
            # its turn. The bound never fires: each answer is inside it.
            assert_equal(delay, self.count_in_log(n, RELEASED) * answer_s)
            assert_equal(self.count_in_log(n, TIMED_OUT), 0)
            for h in holders:
                assert answered[h] <= 1, "a holder answered past its first full message"
        return delay


if __name__ == "__main__":
    GateBoundTest(__file__).main()

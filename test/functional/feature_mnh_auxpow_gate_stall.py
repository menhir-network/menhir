#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The redownload gate has a liveness bound.

The peer that holds the redownload gate loses it, and its headers sync is reset, when a REDOWNLOAD getheaders it was sent
is not answered within HEADERS_RESPONSE_TIME (2 minutes, upstream's bound). The next peer waiting for the gate then takes
it. Time is mock time: setmocktime moves NodeClock on the node under test.

(a) Node 2, a silent holder: it answers its presync and its first redownload request, then nothing, and it still answers
    pings. An honest peer is held back. After the bound the honest peer takes the gate and node 2 reaches the tip. Without
    the bound node 2 stays at 0 headers for six mock hours (the reviewer's stall on ca0b052ce8).
(b) Node 3, a holder that answers each redownload request within the bound at 100 s: its full message arrives at 52 kbit/s,
    below the delivery floor, so the floor releases it at that message. The honest peer takes the gate then, and
    the sync completes with no timeout.
(c) Node 4, a holder that answers its presync and one redownload request, then goes silent. A second peer is held back,
    takes the gate when the holder times out, and goes silent on its own redownload request. That request is sent on the
    resume path, and the bound applies to it: the second peer times out one bound later, and the honest peer, held back
    meanwhile, takes the gate and node 4 reaches the tip.
"""

import time

from feature_mnh_auxpow_presync import REDOWNLOAD_ANSWERS, AuxPowPresyncTest, Holder, Honest, RawHeaders


class GateStallTest(AuxPowPresyncTest):
    def set_test_params(self):
        super().set_test_params()
        self.num_nodes = 5  # node 4 is the fresh node of (c)
        self.extra_args.append(["-rest", "-debug=net"])

    def run_test(self):
        self.start_parent()
        try:
            self.build_source()
            self.silent_holder()
            self.answering_holder()
            self.resumed_silent_holder()
        finally:
            self.parent.stop_node()

    def restart_with_minimum_work(self, node_index):
        chainwork = self.nodes[0].getblockchaininfo()["chainwork"]
        self.restart_node(node_index, extra_args=["-rest", "-debug=net", f"-minimumchainwork={chainwork}"])
        return self.nodes[node_index]

    def silent_holder(self):
        n2 = self.restart_with_minimum_work(2)
        tip = len(self.raw_headers) - 1
        self.log.info("(a) node 2: a silent holder takes the gate; an honest peer is held back")
        holder = n2.add_p2p_connection(Holder(self.raw_headers, self.hash_heights, answers=REDOWNLOAD_ANSWERS, hold=False))
        self.wait_until(lambda: holder.requests > REDOWNLOAD_ANSWERS, timeout=120)
        self.wait_log(n2, "Initial headers sync transition with peer=", "the holder did not reach REDOWNLOAD")
        honest = n2.add_p2p_connection(Honest(self.raw_headers, self.hash_heights))
        honest.send_without_ping(RawHeaders([self.raw_headers[tip] + b"\x00"]))
        self.wait_log(n2, "Initial headers sync held back with peer=", "the honest peer was not held back")
        self.log.info("(a) advancing mock time by six hours in five-minute steps, with pings to both peers")
        now = int(time.time())
        for i in range(1, 73):
            n2.setmocktime(now + 300 * i)
            holder.sync_with_ping()
            honest.sync_with_ping()
            # The honest source serves headers only: once node 2 has the tip, it would time out on block downloads.
            if n2.getblockchaininfo()["headers"] == tip:
                break
        self.wait_until(lambda: n2.getblockchaininfo()["headers"] == tip, timeout=120)
        self.wait_log(n2, "redownload gate is released", "the silent holder kept the gate")
        self.wait_log(n2, "Initial headers sync resumed with peer=", "the honest peer did not take the gate")
        assert holder.is_connected and honest.is_connected
        self.log.info(f"(a) headers={n2.getblockchaininfo()['headers']}: the honest peer synced after the bound")

    def answering_holder(self):
        n3 = self.restart_with_minimum_work(3)
        tip = len(self.raw_headers) - 1
        self.log.info("(b) node 3: a holder that answers each redownload request within the bound, below the delivery floor")
        # The presync is answered at once; each redownload request is queued until the test answers it.
        holder = n3.add_p2p_connection(Holder(self.raw_headers, self.hash_heights, answers=2, hold=True))
        self.wait_until(lambda: holder.requests > 2, timeout=120)
        self.wait_log(n3, "Initial headers sync transition with peer=", "the holder did not reach REDOWNLOAD")
        honest = n3.add_p2p_connection(Honest(self.raw_headers, self.hash_heights))
        honest.send_without_ping(RawHeaders([self.raw_headers[tip] + b"\x00"]))
        self.wait_log(n3, "Initial headers sync held back with peer=", "the honest peer was not held back")
        now = int(time.time())
        n3.setmocktime(now)
        for step in range(1, 3):
            holder.sync_with_ping()  # the node's redownload request is queued at this mock time
            n3.setmocktime(now + 100 * step)
            holder.answer_queued()  # 100 s after the request: within the bound
            holder.sync_with_ping()
            honest.sync_with_ping()
        self.wait_until(lambda: n3.getblockchaininfo()["headers"] == tip, timeout=120)
        # MNH-98.2: the holder's first full message is below the floor, so the floor releases it there, 100 s after its request,
        # and the honest peer takes the gate then. The bound never fires.
        with open(n3.debug_log_path, encoding="utf-8") as f:
            released = f.read().count("Initial headers sync released by the delivery floor with peer=")
        assert released == 1, f"the holder was released by the floor {released} times, not once"
        assert not self.log_contains(n3, "redownload gate is released"), "the bound released the holder"
        assert self.log_contains(n3, "Initial headers sync resumed with peer="), "the honest peer did not take the gate"
        self.log.info("(b) the floor released the holder at its first message, 100 s after its request; the sync completed with no timeout")

    def resumed_silent_holder(self):
        n4 = self.restart_with_minimum_work(4)
        tip = len(self.raw_headers) - 1
        self.log.info("(c) node 4: a silent holder takes the gate; a second peer is held back, then takes it on timeout")
        holder = n4.add_p2p_connection(Holder(self.raw_headers, self.hash_heights, answers=REDOWNLOAD_ANSWERS, hold=False))
        self.wait_until(lambda: holder.requests > REDOWNLOAD_ANSWERS, timeout=120)
        self.wait_log(n4, "Initial headers sync transition with peer=", "the holder did not reach REDOWNLOAD")
        second = n4.add_p2p_connection(Holder(self.raw_headers, self.hash_heights, answers=2, hold=False))
        second_id = max(p["id"] for p in n4.getpeerinfo())
        second.send_without_ping(RawHeaders([self.raw_headers[tip] + b"\x00"]))
        self.wait_log(n4, f"Initial headers sync held back with peer={second_id}", "the second peer was not held back")
        now = int(time.time())
        n4.setmocktime(now)
        now += 121  # one bound after the holder's unanswered redownload request
        n4.setmocktime(now)
        holder.sync_with_ping()
        second.sync_with_ping()
        self.wait_log(n4, f"Initial headers sync resumed with peer={second_id}", "the second peer did not take the gate", timeout=30)
        # The redownload request sent on the resume path is the second peer's third getheaders: it is never answered.
        self.wait_until(lambda: second.requests > 2, timeout=30)
        self.log.info("(c) the second peer holds the gate through the resume path and leaves its redownload request unanswered")
        honest = n4.add_p2p_connection(Honest(self.raw_headers, self.hash_heights))
        honest_id = max(p["id"] for p in n4.getpeerinfo())
        honest.send_without_ping(RawHeaders([self.raw_headers[tip] + b"\x00"]))
        self.wait_log(n4, f"Initial headers sync held back with peer={honest_id}", "the honest peer was not held back")
        for bound in range(1, 4):
            now += 121
            n4.setmocktime(now)
            for p in (holder, second, honest):
                p.sync_with_ping()
            time.sleep(1)
            if n4.getblockchaininfo()["headers"] == tip:
                break
        assert self.log_contains(n4, f"Initial headers sync timed out with peer={second_id}:"), (
            f"the second peer kept the gate it took by the resume path for {bound * 121} s without answering"
        )
        self.wait_log(n4, f"Initial headers sync resumed with peer={honest_id}", "the honest peer did not take the gate")
        self.wait_until(lambda: n4.getblockchaininfo()["headers"] == tip, timeout=120)
        self.log.info("(c) the second peer timed out one bound after it took the gate; the honest peer synced to the tip")


if __name__ == "__main__":
    GateStallTest(__file__).main()

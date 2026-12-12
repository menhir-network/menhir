#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The redownload gate timeout ends a headers sync like the other endings.

A holder takes the redownload gate and never answers its REDOWNLOAD getheaders (node 2). Time is mock time.

(a) The bound is exceeded only after HEADERS_RESPONSE_TIME (120 s): at exactly 120 s the holder still holds the gate, at
    121 s the gate is released and the sync is reset ("timed out... the redownload gate is released").
(b) The timed-out peer's sync failed, as after the other endings of: its next headers are ignored, with no presync and
    no getheaders, and the peer stays connected. Before the timeout reset the sync without setting
    m_headers_sync_failed, so the peer started a presync again.
(c) An honest peer then syncs the node to the tip.

No upstream twin: the timeout runs only while a node holds the redownload gate. The gate needs nAuxpowVersionBit
(IsContinuationOfLowWorkHeadersSync, gate_wait), and the flag is set only where CutOffPresyncRestart is set; upstream
chains set neither, so the path is not reached there.
"""

import time

from feature_mnh_auxpow_presync import AuxPowPresyncTest, Holder, Honest, RawHeaders
from test_framework.util import assert_equal

HEADERS_RESPONSE_TIME_S = 120  # the bound: a REDOWNLOAD getheaders unanswered for more than this is timed out


class GateTimeoutTest(AuxPowPresyncTest):
    def set_test_params(self):
        super().set_test_params()
        self.num_nodes = 3  # 0 and 1: the source; 2: the fresh node
        # MNH-101: no start-height option; AuxPoW is from height 1 on every Menhir chain
        self.extra_args = [
            ["-rest"],
            ["-rest"],
            ["-rest", "-debug=net"],
        ]

    def run_test(self):
        self.start_parent()
        try:
            self.build_source()
            self.silent_holder_times_out()
        finally:
            self.parent.stop_node()

    def restart_with_minimum_work(self, node_index):
        chainwork = self.nodes[0].getblockchaininfo()["chainwork"]
        self.restart_node(node_index, extra_args=["-rest", "-debug=net", f"-minimumchainwork={chainwork}"])
        return self.nodes[node_index]

    def silent_holder_times_out(self):
        n = self.restart_with_minimum_work(2)
        tip = len(self.raw_headers) - 1
        start = int(time.time())
        n.setmocktime(start)
        # Two presync messages are answered at once; the REDOWNLOAD getheaders that follows is queued and never answered.
        holder = n.add_p2p_connection(Holder(self.raw_headers, self.hash_heights, answers=2, hold=True))
        self.wait_until(lambda: len(holder.queued) == 1, timeout=60)
        self.wait_log(n, "Initial headers sync transition with peer=", "the holder did not reach REDOWNLOAD")
        holder_id = max(p["id"] for p in n.getpeerinfo())

        self.log.info("(a) the holder holds the gate; the bound is exceeded only after 120 s")
        n.setmocktime(start + HEADERS_RESPONSE_TIME_S)
        holder.sync_with_ping()
        assert not self.log_contains(n, "redownload gate is released"), "the gate was released at exactly 120 s, not after it"
        assert_equal(self.log_contains(n, "Initial headers sync timed out"), False)
        n.setmocktime(start + HEADERS_RESPONSE_TIME_S + 1)
        holder.sync_with_ping()
        self.wait_log(n, f"Initial headers sync timed out with peer={holder_id}:", "the gate was not released after 120 s", timeout=60)

        self.log.info("(b) the timed-out peer's sync failed: its headers are ignored, and it is sent no getheaders")
        requests = holder.requests
        holder.send_without_ping(RawHeaders([self.raw_headers[h] + b"\x00" for h in range(1, 2001)]))
        self.wait_log(n, f"Ignoring headers from peer={holder_id}: its headers sync failed",
                      "the timed-out peer was not marked: its headers were not ignored", timeout=30)
        holder.sync_with_ping()
        assert_equal(holder.requests, requests)
        assert holder.is_connected

        self.log.info("(c) an honest peer syncs the node to the tip")
        honest = n.add_p2p_connection(Honest(self.raw_headers, self.hash_heights))
        honest.send_without_ping(RawHeaders([self.raw_headers[tip] + b"\x00"]))
        self.wait_until(lambda: n.getblockchaininfo()["headers"] == tip, timeout=120)


if __name__ == "__main__":
    GateTimeoutTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The gate paths of net_processing.cpp that the ticket's tests did not run.

Node 2 syncs with -minimumchainwork at the tip work; a holder takes the gate and answers its presync and one redownload
request, and an honest peer is held back. Then:
- a held peer sends headers: they are dropped (net_processing.cpp 3161-3163), the sync is not aborted;
- the holder ends its sync with an empty headers message: the gate is released and the honest peer resumes (3483-3484);
The two-block announcement (6613) is not part of this test: a relay pass runs between two new blocks, so no test from outside
the node puts both in one headers message deterministically (see the r3 report).
"""

from feature_mnh_auxpow_presync import REDOWNLOAD_ANSWERS, AuxPowPresyncTest, Holder, Honest, RawHeaders
from test_framework.p2p import P2PInterface
from test_framework.util import assert_equal


class Announced(P2PInterface):
    def __init__(self):
        super().__init__()
        self.counts = []
        self.version_seen = False

    def on_version(self, message):
        # The verack is sent by the test, together with sendheaders (see two_block_announcement).
        self.version_seen = True

    def on_headers(self, message):
        self.counts.append(len(message.headers))


class GatePathsTest(AuxPowPresyncTest):
    def set_test_params(self):
        super().set_test_params()

    def run_test(self):
        self.start_parent()
        try:
            self.build_source()
            self.held_peer_headers_and_empty_holder()
        finally:
            self.parent.stop_node()

    def held_peer_headers_and_empty_holder(self):
        n2 = self.nodes[2]
        chainwork = self.nodes[0].getblockchaininfo()["chainwork"]
        tip = len(self.raw_headers) - 1
        self.restart_node(2, extra_args=["-rest", "-debug=net", f"-minimumchainwork={chainwork}"])
        holder = n2.add_p2p_connection(Holder(self.raw_headers, self.hash_heights, answers=REDOWNLOAD_ANSWERS, hold=False))
        self.wait_until(lambda: holder.requests > REDOWNLOAD_ANSWERS, timeout=120)
        honest = n2.add_p2p_connection(Honest(self.raw_headers, self.hash_heights))
        honest.send_without_ping(RawHeaders([self.raw_headers[tip] + b"\x00"]))
        self.wait_log(n2, "Initial headers sync held back with peer=", "the honest peer was not held back")

        self.log.info("path 1 (3161-3163): the held peer sends headers; they are dropped, the sync is not aborted")
        honest.send_and_ping(RawHeaders([self.raw_headers[tip] + b"\x00"]))
        assert_equal(n2.getblockchaininfo()["headers"], 0)
        assert not self.log_contains(n2, "aborted with peer="), "the held peer's headers reached the sync"
        assert not self.log_contains(n2, "Misbehaving")

        self.log.info("path 2 (3483-3484): the holder ends its sync with an empty headers message; the gate is released")
        holder.send_and_ping(RawHeaders([]))
        self.wait_log(n2, "Initial headers sync resumed with peer=", "the gate was not released by the empty headers message")
        self.wait_until(lambda: n2.getblockchaininfo()["headers"] == tip, timeout=300)
        assert not self.log_contains(n2, "Misbehaving")



if __name__ == "__main__":
    GatePathsTest(__file__).main()

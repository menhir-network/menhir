#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The gate timeout runs on the REDOWNLOAD getheaders, not on the last getheaders.

The holder of the redownload gate answers its presync and one redownload request, then never answers again. Every 121 s
of mock time it would send an inv of an unknown block. The inv handler sends a non-sync getheaders to a peer with
fSyncStarted, and that getheaders resets m_last_getheaders_timestamp. Before r4 the gate timeout read that timestamp, so
an inv every bound kept the gate forever. Now the timeout reads the timestamp of the REDOWNLOAD request alone: the holder
loses the gate after one bound, the next waiting peer takes it, and node 2 reaches the tip.
"""

import random
import time

from feature_mnh_auxpow_gate_stall import GateStallTest
from feature_mnh_auxpow_presync import REDOWNLOAD_ANSWERS, Holder, Honest, RawHeaders
from test_framework.messages import CInv, MSG_BLOCK, msg_inv


class GateInvTest(GateStallTest):
    def set_test_params(self):
        super().set_test_params()

    def run_test(self):
        self.start_parent()
        try:
            self.build_source()
            self.inv_does_not_refresh_the_gate()
        finally:
            self.parent.stop_node()

    def inv_does_not_refresh_the_gate(self):
        n2 = self.restart_with_minimum_work(2)
        tip = len(self.raw_headers) - 1
        self.log.info(
            "node 2: a holder that answers its presync and one redownload request takes the gate; an honest peer is held back"
        )
        holder = n2.add_p2p_connection(
            Holder(
                self.raw_headers,
                self.hash_heights,
                answers=REDOWNLOAD_ANSWERS,
                hold=False,
            )
        )
        self.wait_until(lambda: holder.requests > REDOWNLOAD_ANSWERS, timeout=120)
        self.wait_log(
            n2,
            "Initial headers sync transition with peer=",
            "the holder did not reach REDOWNLOAD",
        )
        honest = n2.add_p2p_connection(Honest(self.raw_headers, self.hash_heights))
        honest.send_without_ping(RawHeaders([self.raw_headers[tip] + b"\x00"]))
        self.wait_log(
            n2,
            "Initial headers sync held back with peer=",
            "the honest peer was not held back",
        )

        mt = int(time.time())
        n2.setmocktime(mt)
        mt += 121  # one bound after the holder's unanswered redownload request
        n2.setmocktime(mt)
        self.log.info(
            "one bound later the holder sends an inv: the node answers it with a getheaders, which must not refresh the gate"
        )
        before = holder.requests
        holder.send_without_ping(msg_inv([CInv(MSG_BLOCK, random.getrandbits(256))]))
        holder.sync_with_ping()
        assert holder.requests > before, (
            "the inv did not make the node send a getheaders"
        )
        self.wait_log(
            n2,
            "redownload gate is released",
            "the holder kept the gate past the bound: its inv refreshed the gate timeout",
        )
        assert holder.is_connected

        self.log.info("the gate passed to the honest peer, which syncs to the tip")
        for step in range(1, 73):
            n2.setmocktime(mt + 300 * step)
            holder.sync_with_ping()
            honest.sync_with_ping()
            if n2.getblockchaininfo()["headers"] == tip:
                break
        self.wait_until(lambda: n2.getblockchaininfo()["headers"] == tip, timeout=120)
        self.wait_log(
            n2,
            "Initial headers sync resumed with peer=",
            "the honest peer did not take the gate",
        )
        assert honest.is_connected
        self.log.info(
            f"headers={n2.getblockchaininfo()['headers']}: the gate was released after one bound, the honest peer synced"
        )


if __name__ == "__main__":
    GateInvTest(__file__).main()

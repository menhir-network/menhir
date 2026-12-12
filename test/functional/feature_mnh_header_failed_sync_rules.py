#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Three rules of a failed sync.

On a Menhir chain (mnhregtest, which sets CutOffPresyncRestart):
E. An empty headers message that ends a presync marks the peer: its next batch is ignored and draws no getheaders.
U. After a sync ends on a short batch, the unconnecting headers of the marked peer are ignored: no getheaders for them.
R. A headers message refused for its time outside a sync (BLOCK_TIME_FUTURE, not punished) does not mark the peer: its
   unconnecting headers are answered with a getheaders.
On upstream regtest (feature_mnh_header_failed_sync_rules_upstream.py) E restarts the presync, and U and R are answered.
"""

import time

from feature_mnh_header_presync_short import (IGNORED, SETTLE, ShortBatchPeer, build_chains, count, log_text, solved_header,
                                              unconnecting_header)
from feature_mnh_header_skew import A_LEN, B_LEN, B_STEP, CLOCK_AT, ONE_HOUR, HonestHeaders, MnhHeaderSkewTest
from test_framework.messages import msg_headers
from test_framework.util import assert_equal


class SilentPeer(HonestHeaders):
    """Answers every getheaders with an empty headers message, so that no sync is started with it."""

    def on_getheaders(self, message):
        self.getheaders_seen += 1
        self.send_without_ping(msg_headers([]))


class MnhHeaderFailedSyncRulesTest(MnhHeaderSkewTest):
    def set_test_params(self):
        super().set_test_params()

    def run_test(self):
        cut = self.chain == "mnhregtest"  # a Menhir chain: CutOffPresyncRestart (MNH-76.1)
        victim, headers, genesis_hash, genesis = build_chains(self)
        bits, tip_time = headers[-1].nBits, headers[-1].nTime

        self.log.info("E: an empty headers message ends the presync; the next batch is ignored, or restarts the presync")
        ignored = count(victim, IGNORED)
        peer = ShortBatchPeer(headers, genesis_hash, "empty-presync")
        victim.add_p2p_connection(peer)
        victim.wait_until(lambda: peer.getheaders_seen >= 2, timeout=60)
        time.sleep(1)
        before = peer.getheaders_seen
        peer.send_first_batch()
        time.sleep(SETTLE)
        growth = peer.getheaders_seen - before
        self.log.info(f"E: {growth} getheaders after one batch in {SETTLE} s")
        if cut:
            assert growth == 0, f"an empty headers message did not mark the peer: {growth} getheaders in {SETTLE} s"
            assert_equal(count(victim, IGNORED) - ignored, 1)
        else:
            assert growth > 0, f"upstream chain did not restart the presync: {growth} getheaders"
        peer.peer_disconnect()
        peer.wait_for_disconnect(timeout=30)

        self.log.info("R: a headers message refused for its time, outside a sync, does not mark the peer")
        ignored = count(victim, IGNORED)
        peer = SilentPeer(headers, genesis_hash)
        victim.add_p2p_connection(peer)
        time.sleep(1)
        # One header on top of the victim's tip, three hours in the future. Its parent has enough work, so the message is
        # not a low-work chain (those are dropped before validation), and the header is refused for its time
        # (BLOCK_TIME_FUTURE, not punished).
        tip = victim.getbestblockhash()
        now = genesis + B_STEP * B_LEN + ONE_HOUR  # the victim's clock, as build_chains leaves it
        future = solved_header(int(tip, 16), int(victim.getblockheader(tip)["bits"], 16), now + 3 * ONE_HOUR)
        peer.send_without_ping(msg_headers([future]))
        time.sleep(SETTLE)
        assert not any(t["height"] == A_LEN + 1 for t in victim.getchaintips()), "the future header was stored"
        before = peer.getheaders_seen
        peer.send_without_ping(msg_headers([unconnecting_header(bits, headers[CLOCK_AT].nTime)]))
        time.sleep(SETTLE)
        growth = peer.getheaders_seen - before
        self.log.info(f"R: {growth} getheaders for the unconnecting headers in {SETTLE} s")
        assert growth > 0, f"a refused headers message marked the peer: {growth} getheaders for unconnecting headers"
        assert_equal(count(victim, IGNORED) - ignored, 0)
        peer.peer_disconnect()
        peer.wait_for_disconnect(timeout=30)


        self.log.info("U: after a sync ends on a short batch, the unconnecting headers of the peer")
        ignored = count(victim, IGNORED)
        phases = count(victim, "(presync phase)")
        peer = ShortBatchPeer(headers, genesis_hash, "short-presync")
        victim.add_p2p_connection(peer)
        victim.wait_until(lambda: count(victim, "(presync phase)") > phases, timeout=60)
        time.sleep(1)
        before = peer.getheaders_seen
        peer.send_without_ping(msg_headers([unconnecting_header(bits, tip_time)]))
        time.sleep(SETTLE)
        growth = peer.getheaders_seen - before
        self.log.info(f"U: {growth} getheaders for the unconnecting headers in {SETTLE} s")
        if cut:
            assert growth == 0, f"a marked peer's unconnecting headers were answered: {growth} getheaders"
            assert_equal(count(victim, IGNORED) - ignored, 1)
        else:
            assert growth > 0, f"upstream chain did not answer the unconnecting headers: {growth} getheaders"
        peer.peer_disconnect()
        peer.wait_for_disconnect(timeout=30)

        assert "Misbehaving" not in log_text(victim), "a peer was punished for a failed sync"
        assert_equal(victim.listbanned(), [])
        victim.disconnect_p2ps()


if __name__ == "__main__":
    MnhHeaderFailedSyncRulesTest(__file__).main()

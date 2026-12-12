#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A presync aborted by a duplicate batch (contract item 1).

Node 0 is the victim, with chain A as in feature_mnh_header_skew.py; node 1 mines chain B. The honest peer answers every
getheaders with its first batch. The victim's first getheaders gets that batch from genesis, which starts a presync; its
second getheaders, sent to continue the presync, gets the same batch again, which does not continue the chain: the presync
fails ("non-continuous headers"). That failure is not punished.

On a Menhir chain (mnhregtest, which sets CutOffPresyncRestart) the failed presync is not restarted with the peer: the
batch the peer sends again is ignored, and the peer is disconnected, without discouragement, on the third ignored message.
On upstream regtest (feature_mnh_header_presync_abort_upstream.py) the victim presyncs again with the peer, as before
"""

import time
from io import BytesIO

from feature_mnh_header_skew import (A_LEN, B_LEN, B_STEP, CLOCK_AT, GETHEADERS_G, MAX_HEADERS, MAX_UNSOLICITED, ONE_HOUR,
                                     WATCH, HonestHeaders, MnhHeaderSkewTest)
from test_framework.messages import CBlockHeader, msg_headers
from test_framework.util import assert_equal


class DuplicatingHeaders(HonestHeaders):
    """Answers every getheaders with its first batch: a continuation of a presync gets a duplicate, not the next batch."""

    def on_getheaders(self, message):
        self.getheaders_seen += 1
        self.send_without_ping(msg_headers(self.chain[:MAX_HEADERS]))


class MnhHeaderPresyncAbortTest(MnhHeaderSkewTest):
    def set_test_params(self):
        super().set_test_params()

    def run_test(self):
        victim, miner = self.nodes
        cut = self.chain == "mnhregtest"  # a Menhir chain: CutOffPresyncRestart (MNH-76)
        genesis = int(victim.getblockheader(victim.getblockhash(0))["time"])
        genesis_hash = int(victim.getblockhash(0), 16)

        self.mine(victim, A_LEN, lambda k: genesis + k)
        self.mine(miner, B_LEN, lambda k: genesis + B_STEP * k)
        b_headers = []
        for height in range(1, B_LEN + 1):
            header = CBlockHeader()
            header.deserialize(BytesIO(bytes.fromhex(miner.getblockheader(miner.getblockhash(height), False))))
            b_headers.append(header)
        victim.setmocktime(genesis + B_STEP * CLOCK_AT + ONE_HOUR)

        self.log.info("Phase 1: the presync starts, and its continuation gets the same batch again: it fails")
        peer = DuplicatingHeaders(b_headers, genesis_hash)
        victim.add_p2p_connection(peer)
        victim.wait_until(lambda: peer.getheaders_seen >= 2, timeout=60)
        time.sleep(1)

        self.log.info("Phase 2: the peer sends its first batch again, which would start a presync with it")
        before = peer.getheaders_seen
        peer.send_first_batch()
        time.sleep(WATCH)
        growth = peer.getheaders_seen - before
        self.log.info(f"After one batch: {growth} getheaders from the victim in {WATCH} s")
        if cut:
            assert growth <= GETHEADERS_G, f"victim restarted presync: {growth} getheaders in {WATCH} s"
        else:
            assert growth > GETHEADERS_G, f"upstream chain did not restart presync: {growth} getheaders"

        self.log.info("Phase 3: the peer keeps sending its first batch: a Menhir chain disconnects it")
        sent = 1
        while peer.is_connected and sent < MAX_UNSOLICITED:
            peer.send_first_batch()
            sent += 1
            time.sleep(0.5)
        if cut:
            victim.wait_until(lambda: not peer.is_connected, timeout=30)
            self.log.info(f"Disconnected after {sent} batches")
        else:
            time.sleep(1)
            assert peer.is_connected, "upstream chain disconnected the peer"

        log = victim.debug_log_path.read_text(encoding="utf-8", errors="replace")
        assert "Misbehaving" not in log, "a peer was punished for a presync that failed"
        assert_equal(victim.listbanned(), [])
        victim.disconnect_p2ps()


if __name__ == "__main__":
    MnhHeaderPresyncAbortTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""An honest sync completes and the peer is not marked (contract item 3).

Node 0 is the victim, with the chains of feature_mnh_header_presync_short.py, and the honest peer serves chain B whole.
The presync reaches its work in a batch that is not full, the redownload ends with a short last batch because the chain
ends there, and the chain is accepted. A completed sync must not mark the peer: an unconnecting header from it is
answered with a getheaders. On upstream regtest, feature_mnh_header_sync_complete_upstream.py runs the same checks.
"""

import time

from feature_mnh_header_presync_short import IGNORED, SETTLE, build_chains, count, log_text, unconnecting_header
from feature_mnh_header_skew import B_LEN, HonestHeaders, MnhHeaderSkewTest
from test_framework.messages import msg_headers
from test_framework.util import assert_equal


class MnhHeaderSyncCompleteTest(MnhHeaderSkewTest):
    def set_test_params(self):
        super().set_test_params()

    def run_test(self):
        victim, headers, genesis_hash, _ = build_chains(self)
        peer = HonestHeaders(headers, genesis_hash)
        victim.add_p2p_connection(peer)

        self.log.info("Phase 1: the presync reaches its work in a batch that is not full, and the redownload completes")
        victim.wait_until(lambda: "Initial headers sync complete" in log_text(victim)
                          and victim.getblockchaininfo()["headers"] == B_LEN, timeout=120)
        assert "reached sufficient work" in log_text(victim)
        assert_equal(count(victim, IGNORED), 0)

        self.log.info("Phase 2: an unconnecting header from the peer is answered: the completed sync did not mark it")
        before = peer.getheaders_seen
        peer.send_without_ping(msg_headers([unconnecting_header(headers[-1].nBits, headers[-1].nTime)]))
        time.sleep(SETTLE)
        growth = peer.getheaders_seen - before
        assert growth > 0, f"the completed sync marked the peer: {growth} getheaders for an unconnecting header"
        assert_equal(count(victim, IGNORED), 0)
        assert "Misbehaving" not in log_text(victim), "a peer was punished for a completed sync"
        assert_equal(victim.listbanned(), [])
        victim.disconnect_p2ps()


if __name__ == "__main__":
    MnhHeaderSyncCompleteTest(__file__).main()

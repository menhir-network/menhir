#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A presync that ends on a short batch marks the peer (contract items 1 and 4).

Node 0 is the victim, with chain A as in feature_mnh_header_skew.py; node 1 mines chain B, and an honest peer serves it.
The victim's first getheaders gets the first batch of chain B from genesis, which starts a presync. Its continuation gets
ten headers, a batch that is not full, so the presync ends without its chain. Before that ending returned
success and did not mark the peer: each batch the peer sent again started a presync and drew a getheaders.

On a Menhir chain (mnhregtest, which sets CutOffPresyncRestart) the ended presync marks the peer: the batches the peer
sends again are ignored and draw no getheaders, the third ignored message disconnects the peer without discouragement,
and the presync started once. On upstream regtest (feature_mnh_header_presync_short_upstream.py) the victim presyncs
again with the peer, as before

feature_mnh_header_redownload_short.py runs the same checks for a redownload that ends on a short batch. The helpers
here are shared with feature_mnh_header_sync_complete.py and feature_mnh_header_failed_sync_rules.py.
"""

import hashlib
import time
from io import BytesIO

from feature_mnh_header_skew import A_LEN, B_LEN, B_STEP, MAX_HEADERS, ONE_HOUR, HonestHeaders, MnhHeaderSkewTest
from test_framework import messages
from test_framework.blocktools import wrap_with_filler_parent
from test_framework.messages import CBlockHeader, msg_headers, uint256_from_compact
from test_framework.util import assert_equal

SETTLE = 5  # seconds to watch for a getheaders: a restart shows within milliseconds
SHORT = 10  # headers in a short batch: not full, so the sync ends
IGNORED = "Ignoring headers from peer"  # logged for each ignored message
DISCONNECTED = "Ignored headers from peer"  # logged with the disconnection, at the third ignored message
PRESYNC_STARTED = "Initial headers sync started"


def log_text(node):
    return node.debug_log_path.read_text(encoding="utf-8", errors="replace")


def count(node, needle):
    return log_text(node).count(needle)


def build_chains(test):
    """Chain A on the victim and chain B on the honest node. The victim's clock is past the tip of chain B, so nothing
    is refused for its time. Returns the victim, the headers of chain B, the hash of genesis and the time of genesis."""
    victim, miner = test.nodes
    genesis = int(victim.getblockheader(victim.getblockhash(0))["time"])
    genesis_hash = int(victim.getblockhash(0), 16)
    MnhHeaderSkewTest.mine(victim, A_LEN, lambda k: genesis + k)
    MnhHeaderSkewTest.mine(miner, B_LEN, lambda k: genesis + B_STEP * k)
    headers = []
    for height in range(1, B_LEN + 1):
        header = CBlockHeader()
        header.deserialize(BytesIO(bytes.fromhex(miner.getblockheader(miner.getblockhash(height), False))))
        headers.append(header)
    victim.setmocktime(genesis + B_STEP * B_LEN + ONE_HOUR)
    return victim, headers, genesis_hash, genesis


def solved_header(prev, bits, nTime):
    """A header on top of `prev`, an integer hash, with valid proof of work at `bits`."""
    header = CBlockHeader()
    header.nVersion = 4
    header.hashPrevBlock = prev
    header.nTime = nTime
    header.nBits = bits
    if messages.AUXPOW_VERSION_BIT:  # MNH-101: on a Menhir chain with AuxPoW the proof of a header is its filler parent
        wrap_with_filler_parent(header)
    else:
        target = uint256_from_compact(bits)  # regtest has no AuxPoW: the header's own hash meets bits
        while header.hash_int > target:
            header.nNonce += 1
    return header


def unconnecting_header(bits, nTime):
    """A header whose parent the victim does not know."""
    return solved_header(int.from_bytes(hashlib.sha256(b"unknown parent").digest(), "little"), bits, nTime)


class ShortBatchPeer(HonestHeaders):
    """Serves chain B. Modes: 'short-presync', the continuation of the presync gets SHORT headers; 'short-redownload', the
    presync is served whole and the redownload from genesis gets SHORT headers; 'empty-presync', the continuation of the
    presync gets an empty headers message; 'honest', every request gets a full batch."""

    def __init__(self, headers, parent_hash, mode):
        super().__init__(headers, parent_hash)
        self.mode = mode
        self.from_genesis = 0

    def on_getheaders(self, message):
        start = 0
        for have in message.locator.vHave:
            if have in self.index:
                start = self.index[have] + 1
                break
        self.getheaders_seen += 1
        if start == 0:
            # The first request from genesis starts the presync; a later one from genesis is the redownload.
            self.from_genesis += 1
            short = self.mode == "short-redownload" and self.from_genesis > 1
            batch = self.chain[:SHORT] if short else self.chain[:MAX_HEADERS]
        elif self.mode == "short-presync":
            batch = self.chain[start:start + SHORT]
        elif self.mode == "empty-presync":
            batch = []
        else:
            batch = self.chain[start:start + MAX_HEADERS]
        self.send_without_ping(msg_headers(batch))


class MnhHeaderPresyncShortTest(MnhHeaderSkewTest):
    """A sync that ends on a short batch: subclasses set the mode of the peer and the phrase the victim logs."""
    mode = "short-presync"
    ending = "(presync phase)"

    def set_test_params(self):
        super().set_test_params()

    def run_test(self):
        cut = self.chain == "mnhregtest"  # a Menhir chain: CutOffPresyncRestart (MNH-76.1)
        victim, headers, genesis_hash, _ = build_chains(self)
        peer = ShortBatchPeer(headers, genesis_hash, self.mode)
        victim.add_p2p_connection(peer)

        self.log.info(f"Phase 1: the sync ends on a short batch, logged as {self.ending}")
        victim.wait_until(lambda: self.ending in log_text(victim), timeout=60)
        time.sleep(1)

        self.log.info("Phase 2: the peer sends its first batch again, which would start a presync with it")
        before = peer.getheaders_seen
        peer.send_first_batch()
        time.sleep(SETTLE)
        growth = peer.getheaders_seen - before
        self.log.info(f"After one batch: {growth} getheaders from the victim in {SETTLE} s")
        if cut:
            assert growth == 0, f"victim restarted the sync: {growth} getheaders in {SETTLE} s"
        else:
            assert growth > 0, f"upstream chain did not restart the sync: {growth} getheaders"

        if cut:
            assert_equal(count(victim, IGNORED), 1)
            assert peer.is_connected, "the peer was disconnected by its first ignored message"
            self.log.info("Phase 3: the second ignored message is logged; the third one disconnects the peer")
            peer.send_first_batch()
            victim.wait_until(lambda: count(victim, IGNORED) >= 2 or not peer.is_connected, timeout=30)
            time.sleep(1)
            assert_equal(count(victim, IGNORED), 2)
            assert peer.is_connected, "the peer was disconnected by its second ignored message"
            peer.send_first_batch()
            victim.wait_until(lambda: not peer.is_connected, timeout=30)
            assert_equal(count(victim, DISCONNECTED), 1)
            assert_equal(count(victim, IGNORED), 2)
            self.log.info("Disconnected on the third ignored message")
        else:
            self.log.info("Phase 3: the peer keeps sending its first batch: the upstream chain keeps it connected")
            for _ in range(3):
                peer.send_first_batch()
                time.sleep(1)
            assert peer.is_connected, "upstream chain disconnected the peer"
            assert_equal(count(victim, IGNORED), 0)

        log = log_text(victim)
        assert "Misbehaving" not in log, "a peer was punished for a sync that ended on a short batch"
        assert_equal(victim.listbanned(), [])
        if cut:
            assert_equal(count(victim, PRESYNC_STARTED), 1)
        victim.disconnect_p2ps()


if __name__ == "__main__":
    MnhHeaderPresyncShortTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Honest peer with a skewed clock, after a failed headers sync (contract items 1 to 3).

Node 0 is the victim. Its chain A is A_LEN blocks one second apart, so the presync threshold of its tip is (A_LEN - 144)
blocks of work. Node 1 mines chain B from the same genesis: B_LEN blocks 600 s apart. An honest peer serves chain B from
node 1 over P2P. Its first MAX_HEADERS headers are low-work for the victim, so the victim starts a presync; the presync
reaches the threshold within the second batch, and the redownload is then refused above height CLOCK_AT + 18: the
victim's clock is one hour after block CLOCK_AT of B, and two hours of future time is 18 blocks. The redownload stores
the time-valid prefix and fails with BLOCK_TIME_FUTURE, which is not punished.

On a Menhir chain (mnhregtest, which sets CutOffPresyncRestart): the victim gives the peer no new presync. The peer is
not discouraged, and it is disconnected only once it keeps sending headers that would start a presync. A new connection
from the same peer syncs chain B once the victim's clock has passed its tip.

On upstream regtest (feature_mnh_header_skew_upstream.py): the victim presyncs again with the same peer, as before, and keeps it connected.
"""

import time
from io import BytesIO

from test_framework.messages import CBlockHeader, msg_headers
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

A_LEN = 2200  # chain A of the victim, one second apart: its presync threshold is (A_LEN - 144) blocks of work
B_LEN = 2600  # chain B of the honest peer, 600 s apart
B_STEP = 600
CLOCK_AT = 1000  # the victim's clock is one hour after block CLOCK_AT of chain B
ONE_HOUR = 60 * 60
MAX_FUTURE = 2 * 60 * 60  # MAX_FUTURE_BLOCK_TIME
MAX_HEADERS = 2000  # MAX_HEADERS_RESULTS
PREFIX_END = CLOCK_AT + (ONE_HOUR + MAX_FUTURE) // B_STEP  # 1018: the last block of chain B the victim accepts
GETHEADERS_G = 2  # getheaders the victim may still send after the failure
MAX_UNSOLICITED = 6  # first batches sent unprompted in the disconnect phase
WATCH = 15  # seconds the victim is watched after the failure


class HonestHeaders(P2PInterface):
    """An honest peer for chain B: answers getheaders from its headers, and can send its first batch unprompted."""

    def __init__(self, headers, parent_hash):
        super().__init__()
        self.chain = headers
        self.index = {h.hash_int: i for i, h in enumerate(headers)}
        self.index[parent_hash] = -1
        self.getheaders_seen = 0

    def on_sendmnhoffer(self, message):
        pass  # Menhir offer relay, sent after the handshake; not part of this test

    def on_getheaders(self, message):
        start = 0
        for have in message.locator.vHave:
            if have in self.index:
                start = self.index[have] + 1
                break
        self.getheaders_seen += 1
        self.send_without_ping(msg_headers(self.chain[start:start + MAX_HEADERS]))

    def send_first_batch(self):
        self.send_without_ping(msg_headers(self.chain[:MAX_HEADERS]))


class MnhHeaderSkewTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-debug=net"], []]

    def setup_network(self):
        # No link between the nodes: node 1 only mines chain B; the honest peer is a P2P connection of node 0.
        self.setup_nodes()

    @staticmethod
    def mine(node, count, stamp):
        for k in range(1, count + 1):
            node.setmocktime(stamp(k))
            node.generateblock("raw(6a)", [], called_by_framework=True)

    def run_test(self):
        victim, miner = self.nodes
        cut = self.chain == "mnhregtest"  # a Menhir chain: CutOffPresyncRestart (MNH-76)
        genesis = int(victim.getblockheader(victim.getblockhash(0))["time"])
        genesis_hash = int(victim.getblockhash(0), 16)

        self.log.info(f"Chain A on the victim: {A_LEN} blocks, one second apart")
        self.mine(victim, A_LEN, lambda k: genesis + k)
        self.log.info(f"Chain B on the honest node: {B_LEN} blocks, {B_STEP} s apart")
        self.mine(miner, B_LEN, lambda k: genesis + B_STEP * k)
        b_headers = []
        for height in range(1, B_LEN + 1):
            header = CBlockHeader()
            header.deserialize(BytesIO(bytes.fromhex(miner.getblockheader(miner.getblockhash(height), False))))
            b_headers.append(header)
        b_tip = miner.getbestblockhash()

        # The victim's clock: one hour after block CLOCK_AT of chain B, so the blocks above PREFIX_END are future.
        victim.setmocktime(genesis + B_STEP * CLOCK_AT + ONE_HOUR)

        self.log.info("Phase 1: the honest peer connects; the redownload fails above the time-valid prefix")
        honest = HonestHeaders(b_headers, genesis_hash)
        victim.add_p2p_connection(honest)
        victim.wait_until(lambda: any(t["height"] == PREFIX_END and t["status"] == "headers-only"
                                      for t in victim.getchaintips()), timeout=120)
        time.sleep(1)

        self.log.info("Phase 2: the peer sends its first batch again, which would start a presync with it")
        before = honest.getheaders_seen
        honest.send_first_batch()
        time.sleep(WATCH)
        growth = honest.getheaders_seen - before
        self.log.info(f"After one batch: {growth} getheaders from the victim in {WATCH} s")
        if cut:
            assert growth <= GETHEADERS_G, f"victim restarted presync: {growth} getheaders in {WATCH} s"
        else:
            assert growth > GETHEADERS_G, f"upstream chain did not restart presync: {growth} getheaders"

        self.log.info("Phase 3: the peer keeps sending its first batch: a Menhir chain disconnects it")
        sent = 1
        while honest.is_connected and sent < MAX_UNSOLICITED:
            honest.send_first_batch()
            sent += 1
            time.sleep(0.5)
        if cut:
            victim.wait_until(lambda: not honest.is_connected, timeout=30)
            self.log.info(f"Disconnected after {sent} batches")
        else:
            time.sleep(1)
            assert honest.is_connected, "upstream chain disconnected the peer"

        log = victim.debug_log_path.read_text(encoding="utf-8", errors="replace")
        assert "Misbehaving" not in log, "a peer was punished for a header sync that failed"
        assert_equal(victim.listbanned(), [])

        # Only one peer at a time runs the initial headers sync (nSyncStarted): the first peer goes before the second.
        if honest.is_connected:
            honest.peer_disconnect()
            honest.wait_for_disconnect(timeout=30)
        self.log.info("Phase 4: the victim's clock passes the tip of chain B; a new connection from the peer is accepted and syncs it")
        victim.setmocktime(genesis + B_STEP * B_LEN + ONE_HOUR)
        second = HonestHeaders(b_headers, genesis_hash)
        victim.add_p2p_connection(second)
        victim.wait_until(lambda: any(t["height"] == B_LEN and t["hash"] == b_tip for t in victim.getchaintips()),
                          timeout=120)
        assert_equal(victim.getblockchaininfo()["headers"], B_LEN)

        victim.disconnect_p2ps()
        log = victim.debug_log_path.read_text(encoding="utf-8", errors="replace")
        assert "Misbehaving" not in log


if __name__ == "__main__":
    MnhHeaderSkewTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""net_processing.cpp 6630, a header after the first in a headers announcement, is reached
deterministically from outside the node.

A reorg connects several blocks in one ActivateBestChainStep (it only returns early once the tip has more work than the
old tip), so one UpdatedBlockTip carries all of them, and one SendMessages pass announces them in one headers message.
Node 0 has tip T, then A1 (announced to the peer). Node 1, disconnected, mines B1 (normal) and B2 (AuxPoW) on T.
Node 0 gets B1 (same work as A1: not activated) and then B2: the reorg T-B1-B2 is announced as one headers message of two
headers, the second carrying its proof, byte for byte what getblockheader(B2, false) returns.
"""

import time

from feature_mnh_auxpow import AUX_START, AuxpowTest
from test_framework import p2p
from test_framework.messages import msg_getheaders, msg_sendheaders, ser_compact_size
from test_framework.p2p import P2PInterface
from test_framework.util import assert_equal


class RawHeadersIn:
    msgtype = b"headers"

    def deserialize(self, f):
        self.raw = f.read()

    def __repr__(self):
        return f"RawHeadersIn({len(self.raw)} bytes)"


# Keep the headers messages as raw bytes: the test compares them byte for byte.
p2p.MESSAGEMAP[b"headers"] = RawHeadersIn


class Announced(P2PInterface):
    def __init__(self):
        super().__init__()
        self.raw = []

    def on_headers(self, message):
        self.raw.append(message.raw)


class TwoHeaderAnnounce(AuxpowTest):
    def set_test_params(self):
        super().set_test_params()

    def run_test(self):
        self.start_parent()
        try:
            self.announce()
        finally:
            self.parent.stop_node()

    def announce(self):
        n0, n1 = self.nodes
        self.mine_normal(n0, AUX_START + 5)
        self.sync_blocks()
        self.disconnect_nodes(0, 1)
        tip = n0.getbestblockhash()
        peer = n0.add_p2p_connection(Announced())
        peer.send_and_ping(msg_sendheaders())
        gh = msg_getheaders()
        gh.locator.vHave = [int(tip, 16)]
        gh.hashstop = 0
        peer.send_and_ping(gh)
        self.wait_until(lambda: len(peer.raw) >= 1)
        assert_equal(peer.raw[-1], ser_compact_size(0))
        a1 = self.mine_normal(n0, 1)[0]
        self.wait_until(lambda: len(peer.raw) >= 2)
        assert_equal(
            peer.raw[-1],
            ser_compact_size(1) + bytes.fromhex(n0.getblockheader(a1, False)) + b"\x00",
        )
        self.log.info(
            "A1 announced as one header; node 1 mines B1 and the aux block B2 on T"
        )
        n1.setmocktime(
            int(time.time()) + 60
        )  # B1 differs from A1 (same template otherwise: same address, same second)
        b1 = self.mine_normal(n1, 1)[0]
        assert b1 != a1
        aux = self.create_aux(n1)
        proof_hex, _ = self.aux_proof(aux["hash"])
        assert_equal(n1.submitauxblock(aux["hash"], proof_hex), None)
        b2 = aux["hash"]
        assert_equal(n1.getbestblockhash(), b2)
        b2_header = bytes.fromhex(n1.getblockheader(b2, False))
        assert len(b2_header) > 80, "B2 carries no proof"
        n0.submitblock(n1.getblock(b1, 0))
        assert_equal(n0.getbestblockhash(), a1)
        time.sleep(1)  # B1 alone is not activated, so no announcement follows
        assert_equal(len(peer.raw), 2)
        n0.submitblock(n1.getblock(b2, 0))
        assert_equal(n0.getbestblockhash(), b2)
        self.wait_until(lambda: len(peer.raw) >= 3)
        expected = (
            ser_compact_size(2)
            + bytes.fromhex(n1.getblockheader(b1, False))
            + b"\x00"
            + b2_header
            + b"\x00"
        )
        self.log.info(
            f"announcement after the reorg: {len(peer.raw[2])} bytes, expected {len(expected)}"
        )
        assert_equal(peer.raw[2].hex(), expected.hex())
        self.log.info(
            "the reorg T-B1-B2 was announced as one message of two headers; the second carries its proof"
        )


if __name__ == "__main__":
    TwoHeaderAnnounce(__file__).main()

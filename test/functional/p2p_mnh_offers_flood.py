#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Honest flooding of the swap offer board on mnhregtest (spec section 4, ADR 0005 section 4).

Nodes 0, 1 and 2 form a triangle, two peers each. All three run with -test=swapofferpoweasy: an offer costs about two
hashes here, so this test measures the flood, not the proof of work (p2p_mnh_offers.py keeps the measured target).
Node 0 publishes 30 offers, one at a time, each on all three pools before the next. Checked after every publication:
  - all published offers are in every pool, and every node keeps its two peers;
  - no peer is punished;
  - each link carries at most one mnhoffer per offer and direction (no peer sends the same offer twice), and no peer
    sends more mnhoffer messages than offers published so far;
  - no echo: a node never sends an offer back to the peer it first accepted that offer from. The known-set rule
    (ADR 0005 section 4) forbids it, and a relay that ignores the known set produces exactly this echo.
A duplicate from the other end of the triangle is normal: the third node relays the offer too, before it has read the
first copy. A relay race may also send an offer back to a peer that has not yet read the sender's own copy. Both kinds
are counted and allowed (spec). Their number is logged, not asserted.

The budget is PEER_RATE_LIMIT (10) per RATE_WINDOW (60 s) per peer. Publications are at least SPACING seconds apart, so
a link carries at most nine offers in any 60 s window.
"""

import re
import time
from collections import Counter

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

SIDE_BUY_MNH = 1
ENDPOINT = "203.0.113.7:8333"
OFFERS = 30
# Seconds between two publications of node 0: 9 offers span 56 s, the tenth would need 63 s, outside the 60 s window.
SPACING = 7
RECEIVED = re.compile(r"received: mnhoffer \(\d+ bytes\) peer=(\d+)")
ACCEPTED = re.compile(r"swap offer ([0-9a-f]{64}) from peer=(\d+) accepted")
DUPLICATE = re.compile(r"swap offer ([0-9a-f]{64}) from peer=(\d+) not accepted")


class SwapOfferFloodTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [["-test=swapofferpoweasy"]] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def offer_ids(self, node):
        return {offer["id"] for offer in node.listswapoffers()}

    def map_peers(self):
        """Maps (node index, peer id in that node's log) to the index of the node at the other end of the link.

        An outbound peer of node i to the port of node j has, on j, an inbound peer whose address is the port that
        the outbound peer is bound to (getpeerinfo addrbind), so the two ends of each link pair up.
        """
        ports = {p2p_port(i): i for i in range(self.num_nodes)}
        outbound = {}
        inbound = []
        for i, node in enumerate(self.nodes):
            for peer in node.getpeerinfo():
                if peer["inbound"]:
                    inbound.append((i, peer["id"], int(peer["addr"].rsplit(":", 1)[1])))
                else:
                    j = ports[int(peer["addr"].rsplit(":", 1)[1])]
                    outbound[(j, int(peer["addrbind"].rsplit(":", 1)[1]))] = (i, peer["id"])
        peer_node = {}
        for j, peer_id, port in inbound:
            i, i_peer_id = outbound[(j, port)]
            peer_node[(j, peer_id)] = i
            peer_node[(i, i_peer_id)] = j
        assert_equal(len(peer_node), 2 * self.num_nodes)
        return peer_node

    def check_links(self, node, published):
        text = node.debug_log_path.read_text(encoding="utf-8", errors="replace")
        assert "Misbehaving: peer=" not in text, f"node {node.index} punished a peer"
        assert_equal(len(node.getpeerinfo()), 2)
        for peer, count in Counter(int(p) for p in RECEIVED.findall(text)).items():
            assert count <= published, f"node {node.index}: {count} mnhoffer from peer {peer} for {published} offers"
        repeated = [pair for pair, count in Counter(DUPLICATE.findall(text)).items() if count > 1]
        assert not repeated, f"node {node.index}: offer received twice from one peer: {repeated[:3]}"

    def check_echoes(self, peer_node):
        """Returns the number of duplicates that are not echoes; asserts there is no echo."""
        texts = [node.debug_log_path.read_text(encoding="utf-8", errors="replace") for node in self.nodes]
        first = {}
        for i, text in enumerate(texts):
            for offer, peer in ACCEPTED.findall(text):
                first.setdefault((i, offer), peer_node[(i, int(peer))])
        echoes, races = Counter(), 0
        for n, text in enumerate(texts):
            for offer, peer in DUPLICATE.findall(text):
                p = peer_node[(n, int(peer))]
                if first.get((p, offer)) == n:
                    echoes[(n, p)] += 1
                else:
                    races += 1
        assert not echoes, f"offers sent back to the peer they were first accepted from (node, peer): {dict(echoes)}"
        return races

    def run_test(self):
        n0, n1, n2 = self.nodes
        self.log.info("setup: triangle 0-1-2, one SLH-DSA key in the node 0 wallet, no mining needed (offers are unfunded)")
        # The framework already links the chain of three nodes. Only 0-2 is added to close the triangle.
        self.connect_nodes(0, 2)
        for node in self.nodes:
            assert_equal(len(node.getpeerinfo()), 2)
        peer_node = self.map_peers()
        n0.createwallet(wallet_name="w0")
        w0 = n0.get_wallet_rpc("w0")
        key = n0.createslhdsakey()
        desc = "mr(slh(%s))" % key["seckey"]
        info = n0.getdescriptorinfo(desc)
        res = w0.importdescriptors([{"desc": desc + "#" + info["checksum"], "timestamp": 0, "active": False}])
        assert res[0]["success"], res

        self.log.info("flood: 30 offers from node 0, one at a time, each on all three pools before the next, 7 s apart")
        published = []
        last_sent = None
        races = 0
        for i in range(OFFERS):
            if last_sent is not None:
                time.sleep(max(0.0, last_sent + SPACING - time.monotonic()))
            offer_id = w0.publishswapoffer(side=SIDE_BUY_MNH, mnh_amount=1000 + i, btc_amount=5000 + i,
                                           ttl_seconds=3600, endpoint=ENDPOINT, signer=key["pubkey"])
            last_sent = time.monotonic()
            published.append(offer_id)
            for node in self.nodes:
                node.wait_until(lambda node=node, oid=offer_id: oid in self.offer_ids(node), timeout=60)
            for node in self.nodes:
                self.check_links(node, len(published))
            races = self.check_echoes(peer_node)

        self.log.info("flood: all 30 offers are on every pool; no peer was disconnected, punished or sent an offer back")
        for node in self.nodes:
            assert set(published) <= self.offer_ids(node)
            self.check_links(node, OFFERS)
        assert_equal(len(published), OFFERS)
        self.log.info(f"flood: duplicates that are not echoes (allowed, logged): {races}")


if __name__ == "__main__":
    SwapOfferFloodTest(__file__).main()

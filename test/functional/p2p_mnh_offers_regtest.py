#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Swap offers are off on chains without the board (ADR 0005).

On -regtest the swap offer RPCs refuse with the chain error, and the node sends no board message to its peers.
"""
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

ENDPOINT = "203.0.113.7:8333"


class QuietPeer(P2PInterface):
    """Records a board announcement; it never sends one itself."""

    def __init__(self):
        super().__init__()
        self.board_announced = False

    def on_sendmnhoffer(self, message):
        self.board_announced = True


class P2pMnhOffersRegtestTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "regtest"
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        assert_equal(node.getblockchaininfo()["chain"], "regtest")

        self.log.info("regtest: -test=swapofferpoweasy is accepted; the board stays off on this chain")
        self.restart_node(0, extra_args=["-test=swapofferpoweasy"])
        assert_equal(node.getblockchaininfo()["chain"], "regtest")

        self.log.info("regtest: the swap offer RPCs refuse with the chain error")
        unavailable = "swap offers are not available on this chain"
        assert_raises_rpc_error(-1, unavailable, node.listswapoffers)
        assert_raises_rpc_error(-1, unavailable, node.getswapoffer, "00" * 32)
        assert_raises_rpc_error(-1, unavailable, node.publishswapoffer, side=1, mnh_amount=1000, btc_amount=5000,
                                ttl_seconds=3600, endpoint=ENDPOINT, signer="07" * 48)

        self.log.info("regtest: no board message is sent to a peer")
        peer = node.add_p2p_connection(QuietPeer())
        peer.wait_for_verack()
        peer.sync_with_ping()
        assert not peer.board_announced
        assert peer.is_connected


if __name__ == '__main__':
    P2pMnhOffersRegtestTest(__file__).main()

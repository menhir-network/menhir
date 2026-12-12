#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""-test=swapofferpoweasy: the easy proof-of-work target is accepted on mnhregtest and refused
at startup on the Menhir test chain (-chain=test).

The refusal is an init error before any network start: the node runs with no connections, no listening socket and no
seeds. regtest accepts the option as well (p2p_mnh_offers_regtest.py).
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

OPTION = "-test=swapofferpoweasy"
REFUSED = "Error: -test=swapofferpoweasy can only be used with regtest and mnhregtest"
NO_NETWORK = ["-connect=0", "-listen=0", "-dnsseed=0", "-fixedseeds=0"]


class SwapOfferTestOptionTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1

    def run_test(self):
        node = self.nodes[0]
        self.log.info("mnhregtest: the option is accepted and the node runs")
        self.restart_node(0, extra_args=[OPTION])
        assert_equal(node.getblockchaininfo()["chain"], "mnhregtest")

        self.log.info("-chain=test: the option is refused at startup, before any network start")
        self.stop_node(0)
        node.assert_start_raises_init_error(extra_args=[OPTION, "-chain=test", *NO_NETWORK], expected_msg=REFUSED)


if __name__ == "__main__":
    SwapOfferTestOptionTest(__file__).main()

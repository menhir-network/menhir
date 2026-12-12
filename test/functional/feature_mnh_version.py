#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Menhir product version is announced on mnhregtest as well as regtest."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class MenhirVersionTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.num_nodes = 2
        self.setup_clean_chain = True

    def run_test(self):
        info = self.nodes[0].getnetworkinfo()
        assert info["subversion"].startswith("/Menhir:0.1.0(")
        assert_equal(info["version"], 320100)
        assert any(peer["subver"] == info["subversion"] for peer in self.nodes[1].getpeerinfo())


if __name__ == "__main__":
    MenhirVersionTest(__file__).main()

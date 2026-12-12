#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Consolidation help is absent on upstream chains (MNH-112)."""

import json
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class WalletMenhirHelpTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "regtest"
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        assert "consolidatecoins" not in node.help()
        assert_equal(node.help("consolidatecoins"), node.help("not_a_real_command").replace("not_a_real_command", "consolidatecoins"))
        # Captured from 25dd7ec840's RPC metadata with the same help renderer.
        fixture = Path(__file__).resolve().parent / "data" / "mnh112_base_help.json"
        with fixture.open(encoding="utf-8") as source:
            base_help = json.load(source)
        for command, expected in base_help.items():
            assert_equal(node.help(command), expected)


if __name__ == "__main__":
    WalletMenhirHelpTest(__file__).main()

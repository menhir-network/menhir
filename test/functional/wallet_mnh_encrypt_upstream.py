#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Upstream chains keep the upstream encryptwallet text and the upstream keypool (AUD-20261204-5 and -6).

On regtest there is no Menhir seed: encryptwallet keeps the upstream text, getwalletinfo has no restore gap fields, and
addresses handed out past 100 are not logged as restore gap warnings.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

UPSTREAM = ("wallet encrypted; The keypool has been flushed and a new HD seed was generated. You need to make a new backup "
            "with the backupwallet RPC.")


class WalletMNHEncryptUpstreamTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "regtest"
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        w = node.get_wallet_rpc(node.createwallet(wallet_name="up")["name"])
        assert_equal(w.encryptwallet("correct horse battery"), UPSTREAM)
        info = w.getwalletinfo()
        assert "restore_gap" not in info
        assert "beyond_restore_gap" not in info
        for _ in range(101):
            w.getnewaddress()
        with open(node.debug_log_path, encoding="utf-8") as log:
            assert "Restore gap exceeded" not in log.read()


if __name__ == "__main__":
    WalletMNHEncryptUpstreamTest(__file__).main()

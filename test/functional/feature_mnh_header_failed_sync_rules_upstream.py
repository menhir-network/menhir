#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The failed-sync rules of feature_mnh_header_failed_sync_rules.py on upstream regtest (contract item 2)."""

from feature_mnh_header_failed_sync_rules import MnhHeaderFailedSyncRulesTest


class MnhHeaderFailedSyncRulesUpstreamTest(MnhHeaderFailedSyncRulesTest):
    def set_test_params(self):
        super().set_test_params()
        self.chain = "regtest"

    def run_test(self):
        super().run_test()


if __name__ == "__main__":
    MnhHeaderFailedSyncRulesUpstreamTest(__file__).main()

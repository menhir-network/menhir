#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The honest sync of feature_mnh_header_sync_complete.py on upstream regtest (contract item 2): the same."""

from feature_mnh_header_sync_complete import MnhHeaderSyncCompleteTest


class MnhHeaderSyncCompleteUpstreamTest(MnhHeaderSyncCompleteTest):
    def set_test_params(self):
        super().set_test_params()
        self.chain = "regtest"

    def run_test(self):
        super().run_test()


if __name__ == "__main__":
    MnhHeaderSyncCompleteUpstreamTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The redownload that ends on a short batch, on upstream regtest (contract item 2): the victim presyncs again."""

from feature_mnh_header_redownload_short import MnhHeaderRedownloadShortTest


class MnhHeaderRedownloadShortUpstreamTest(MnhHeaderRedownloadShortTest):
    def set_test_params(self):
        super().set_test_params()
        self.chain = "regtest"

    def run_test(self):
        super().run_test()


if __name__ == "__main__":
    MnhHeaderRedownloadShortUpstreamTest(__file__).main()

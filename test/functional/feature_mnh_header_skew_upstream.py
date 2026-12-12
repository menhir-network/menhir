#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The honest clock-skew case of feature_mnh_header_skew.py on upstream regtest (contract item 2).

Upstream chains keep upstream behaviour: after the failed redownload the victim presyncs again with the same peer, and
the peer is not disconnected for sending its first batch.
"""

from feature_mnh_header_skew import MnhHeaderSkewTest


class MnhHeaderSkewUpstreamTest(MnhHeaderSkewTest):
    def set_test_params(self):
        super().set_test_params()
        self.chain = "regtest"

    def run_test(self):
        super().run_test()


if __name__ == "__main__":
    MnhHeaderSkewUpstreamTest(__file__).main()

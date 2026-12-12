#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The aborted presync of feature_mnh_header_presync_abort.py on upstream regtest (contract item 2).

Upstream chains keep upstream behaviour: the victim presyncs again with the peer after the failure.
"""

from feature_mnh_header_presync_abort import MnhHeaderPresyncAbortTest


class MnhHeaderPresyncAbortUpstreamTest(MnhHeaderPresyncAbortTest):
    def set_test_params(self):
        super().set_test_params()
        self.chain = "regtest"

    def run_test(self):
        super().run_test()


if __name__ == "__main__":
    MnhHeaderPresyncAbortUpstreamTest(__file__).main()

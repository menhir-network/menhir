#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A redownload that ends on a short batch marks the peer (contract items 1 and 4).

Node 0 is the victim, with the chains of feature_mnh_header_presync_short.py. The honest peer serves chain B whole to the
presync, so the presync reaches its work and the victim redownloads chain B from genesis; the peer answers that
redownload with ten headers, a batch that is not full. Before that ending returned success and did not mark the
peer. The checks are those of feature_mnh_header_presync_short.py. On upstream regtest:
feature_mnh_header_redownload_short_upstream.py.
"""

from feature_mnh_header_presync_short import MnhHeaderPresyncShortTest


class MnhHeaderRedownloadShortTest(MnhHeaderPresyncShortTest):
    mode = "short-redownload"
    ending = "(redownload phase)"

    def set_test_params(self):
        super().set_test_params()

    def run_test(self):
        super().run_test()


if __name__ == "__main__":
    MnhHeaderRedownloadShortTest(__file__).main()

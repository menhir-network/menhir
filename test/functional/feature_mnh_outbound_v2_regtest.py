#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""The two OutboundUsesV2 call sites of feature_mnh_outbound_v2.py on upstream regtest.

Upstream chains keep upstream behaviour: the peers lack NODE_P2P_V2, so both the automatic outbound connection and the
private broadcast connection start v1.
"""

from feature_mnh_outbound_v2 import MnhOutboundV2Test


class MnhOutboundV2RegtestTest(MnhOutboundV2Test):
    def set_test_params(self):
        super().set_test_params()
        self.chain = "regtest"

    def run_test(self):
        super().run_test()


if __name__ == "__main__":
    MnhOutboundV2RegtestTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The fewest-inputs test on -regtest: the same payments, with the upstream selection.

consensus.p2mr is not set on regtest, so the rule is off and the candidates are ranked by waste, ties going to more
inputs, as upstream ranks them. The test asserts the total inputs over the payments are at least
TOTAL_INPUTS_MIN_REGTEST: the rule forced on for regtest would pay about a third of that.
"""

from feature_mnh_fewest_inputs import FewestInputsTest


class FewestInputsRegtestTest(FewestInputsTest):
    def set_test_params(self):
        super().set_test_params()
        self.chain = "regtest"

    def run_test(self):
        super().run_test()


if __name__ == "__main__":
    FewestInputsRegtestTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The public miner guide states the bridge limits of the shipped code.

doc/menhir/mining.md is exported into the public repository, so every limit it
names must be the constant of contrib/menhir/stratum_bridge.py: when a number
in the guide differs from the code (for example after a limit change), this
suite fails until the guide is updated. Run by ctest (label menhir-python) and
shipped in the public export, where it guards the same invariant.
"""

import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path[:] = [p for p in sys.path if p != HERE]
sys.path.insert(0, HERE)

import stratum_bridge as bridge  # noqa: E402

GUIDE = os.path.join(ROOT, "doc", "menhir", "mining.md")


def guide_number(pattern, text):
    """The integer that follows the first match of `pattern` in the guide."""
    m = re.search(pattern + r"[^0-9]*(\d+)", text)
    if not m:
        raise AssertionError("guide does not state a number after %r" % pattern)
    return int(m.group(1))


class GuideLimitsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(GUIDE, encoding="utf-8") as fh:
            cls.guide = fh.read()

    def test_max_payouts_matches_the_code(self):
        self.assertEqual(
            guide_number(r"`MAX_PAYOUTS`?\s*=?", self.guide), bridge.MAX_PAYOUTS)

    def test_job_table_bound_is_twice_max_payouts(self):
        self.assertEqual(
            guide_number(r"2\s*x\s*`?MAX_PAYOUTS`?", self.guide),
            2 * bridge.MAX_PAYOUTS)

    def test_refused_payout_is_the_one_past_the_limit(self):
        flat = re.sub(r"\s+", " ", self.guide)
        self.assertIn(
            "%dth distinct payout" % (bridge.MAX_PAYOUTS + 1), flat)

    def test_per_connection_job_bound_matches_the_code(self):
        self.assertEqual(
            guide_number(r"`?MAX_JOBS`?\s*\(?\s*=", self.guide), bridge.MAX_JOBS)

    def test_public_endpoint_limits_match_the_code(self):
        args = bridge.parse_args(["--cookie-file", "cookie", "--rpc-port", "29443"])
        for option, value in (("--max-connections", args.max_connections),
                              ("--max-connections-per-ip", args.max_connections_per_ip),
                              ("--handshake-timeout", args.handshake_timeout),
                              ("--idle-timeout", args.idle_timeout)):
            stated = guide_number(re.escape(option) + r"`?\s*=", self.guide)
            self.assertEqual(stated, value,
                             "%s: the guide says %r, the code default is %r" % (option, stated, value))


if __name__ == "__main__":
    unittest.main()


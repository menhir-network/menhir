#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Unit tests of the pure helpers of the per-miner payout of the Stratum bridge: the user name parser and
the wire reason address_reason derives from validateaddress's own error string. Everything else the ticket tests
runs against a real mnhregtest node in test/functional/feature_mnh_stratum_payout.py (the job table, authorize, the
refusals and the payout limit): no stub node, no invented addresses or RPC answers (specs/_common.md). The error
strings quoted here are the ones the node sources produce: src/key_io.cpp and src/rpc/output_script.cpp."""

import unittest

import stratum_bridge as bridge


class UsernameParserTest(unittest.TestCase):
    def test_split_at_the_first_dot(self):
        self.assertEqual(bridge.split_username("NAME.worker.1"), ("NAME", "worker.1"))

    def test_no_dot_gives_an_empty_worker(self):
        self.assertEqual(bridge.split_username("NAME"), ("NAME", ""))

    def test_empty_username(self):
        self.assertEqual(bridge.split_username(""), ("", ""))


class RefusalReasonTest(unittest.TestCase):
    """address_reason maps the node's own error strings to the wire reasons; the functional test asserts the same
    mapping against the answers of a live node."""

    def test_base58_checksum_failure_is_bad_checksum(self):
        # src/key_io.cpp:126
        self.assertEqual(bridge.address_reason(
            "Invalid checksum or length of Base58 address (P2PKH or P2SH)"), "bad checksum")

    def test_unpayable_output_is_not_p2mr(self):
        # src/rpc/output_script.cpp: the unpayable branch of validateaddress (MNH-49)
        self.assertEqual(bridge.address_reason(
            "Output is not payable on this chain (PQ-only outputs)"), "not a P2MR address")

    def test_another_chain_s_encoding_is_not_an_address_here(self):
        # src/key_io.cpp:118 and :124
        self.assertEqual(bridge.address_reason(
            "Invalid or unsupported Base58-encoded address."), "not an address for this chain")
        self.assertEqual(bridge.address_reason(
            "Invalid or unsupported Segwit (Bech32) or Base58 encoding."), "not an address for this chain")


if __name__ == "__main__":
    unittest.main()

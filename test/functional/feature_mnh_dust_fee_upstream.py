#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""MNH-10: witness v2 dust remains unchanged on upstream regtest."""

from decimal import Decimal

from test_framework.messages import CTxOut
from test_framework.script import CScript, OP_2, OP_DUP, OP_HASH160, OP_EQUALVERIFY, OP_CHECKSIG
from test_framework.test_framework import BitcoinTestFramework
from test_framework.segwit_addr import encode_segwit_address
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet


class MnhDustUpstreamTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.uses_wallet = None

    def run_test(self):
        node = self.nodes[0]
        assert_equal(node.getmempoolinfo()["limitclustersize"], 101000)
        wallet = MiniWallet(node)
        script = CScript([OP_2, bytes(32)])
        tx = wallet.create_self_transfer()["tx"]
        p2pkh = CScript([OP_DUP, OP_HASH160, bytes(20), OP_EQUALVERIFY, OP_CHECKSIG])
        for script, value, expected in ((p2pkh, 545, False), (p2pkh, 546, True), (script, 329, False), (script, 330, True), (script, 12464, True)):
            tx.vout = tx.vout[:1]
            tx.vout.append(CTxOut(value, script))
            result = node.testmempoolaccept([tx.serialize().hex()])[0]
            assert_equal(result["allowed"], expected)
            if not expected:
                assert_equal(result["reject-reason"], "dust")

        # Wallet funding retains upstream dust thresholds on regtest.
        node.createwallet("dust")
        address = node.getnewaddress(address_type="legacy")
        self.generatetoaddress(node, 101, address)
        v2_address = encode_segwit_address("bcrt", 2, bytes(32))
        for destination, low, high in ((address, 545, 546), (v2_address, 329, 330)):
            options = {"fee_rate": 1}
            assert_raises_rpc_error(-4, "Transaction amount too small", node.walletcreatefundedpsbt, [], {destination: Decimal(low) / 100000000}, 0, options)
            node.walletcreatefundedpsbt([], {destination: Decimal(high) / 100000000}, 0, options)
            assert_raises_rpc_error(-4, "Transaction amount too small", node.send, [{destination: Decimal(low) / 100000000}], options=options)
            node.send([{destination: Decimal(high) / 100000000}], options={**options, "add_to_wallet": False})


if __name__ == "__main__":
    MnhDustUpstreamTest(__file__).main()

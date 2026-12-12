#!/usr/bin/env python3
# Copyright (c) 2015-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test a node with the -disablewallet option.

- Test that validateaddress RPC works when running with -disablewallet
- Test that it is not possible to mine to an invalid address.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_raises_rpc_error, assert_equal

class DisableWalletTest (BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-disablewallet"]]
        self.wallet_names = []

    def run_test (self):
        # Make sure wallet is really disabled
        assert_raises_rpc_error(-32601, 'Method not found', self.nodes[0].getwalletinfo)
        x = self.nodes[0].validateaddress('3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy')
        assert_equal(x['isvalid'], False)
        # MNH-8.3: what the test needs is a second address this chain does decode; a regtest base58 literal has
        # the wrong version bytes here (MNH-15.1), so use a P2MR literal of this chain's HRP.
        valid_address = 'mneYUmWYsuk7kySiURxCi3AGxrAqZxLgPZ' if self.chain != "mnhregtest" \
            else 'mnhrt1zphf456mluanurw7wt29e8ysqewqlc5vfug98l6khcfe4vmxxdp4qzsmfma'
        x = self.nodes[0].validateaddress(valid_address)
        assert_equal(x['isvalid'], True)


if __name__ == '__main__':
    DisableWalletTest(__file__).main()

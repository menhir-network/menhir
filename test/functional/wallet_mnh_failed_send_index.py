#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A change index that a failed send returns is not handed out, so it is not warned about (LOW-1 of
AUD-20261204-5).

After 101 getrawchangeaddress calls the index 100 is past the restore gap and is warned about once. Three sends that
fail for lack of funds reserve change indexes and return them: none of them is handed out, so no warning is logged for
them, and the next change address is index 101, which is warned about as the first index of its own.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

RPC_WALLET_INSUFFICIENT_FUNDS = -6


class WalletMNHFailedSendIndexTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-fallbackfee=0.0001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def change_warnings(self):
        with open(self.nodes[0].debug_log_path, encoding="utf-8") as log:
            return [line for line in log if "Restore gap exceeded" in line and "handed out change index" in line]

    def run_test(self):
        node = self.nodes[0]
        sink = node.get_wallet_rpc(node.createwallet(wallet_name="sink")["name"]).getnewaddress()
        chg = node.get_wallet_rpc(node.createwallet(wallet_name="chg")["name"])
        self.generatetoaddress(node, 101, chg.getnewaddress())

        for _ in range(101):
            chg.getrawchangeaddress()
        warned = self.change_warnings()
        assert_equal(len(warned), 1)
        assert "handed out change index 100," in warned[0]
        assert_equal(chg.getwalletinfo()["beyond_restore_gap"]["change"], 1)

        self.log.info("Three sends that fail for lack of funds return their change indexes: no warning for them")
        for _ in range(3):
            assert_raises_rpc_error(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds", chg.sendtoaddress, sink, 1000000)
        assert_equal(len(self.change_warnings()), 1)
        assert_equal(chg.getwalletinfo()["beyond_restore_gap"]["change"], 1)

        self.log.info("The next change address is index 101, the first index that is warned about as its own")
        chg.getrawchangeaddress()
        warned = self.change_warnings()
        assert_equal(len(warned), 2)
        assert "handed out change index 101," in warned[1]
        assert_equal(chg.getwalletinfo()["beyond_restore_gap"]["change"], 2)


if __name__ == "__main__":
    WalletMNHFailedSendIndexTest(__file__).main()

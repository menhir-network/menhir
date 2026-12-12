#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The restore frontier of a Menhir seed wallet (MEDIUM-1 of AUD-20261204-5; r3 MEDIUM-A).

A restore from the 24 words is ONE rescan of the chain. It visits the blocks in height order, the transactions of a block
in position order and the outputs of a transaction in output order. A handed-out index is found only while the scan's reach
covers it. The reach starts at 99 (MNH_SEED_KEYPOOL_SIZE - 1), and each index found moves it to that index plus 100.

The audit's case: receive index 11 and change index 2 used, 131 receive addresses (0 to 130). A payment to 130 is past the
reach of the scan (111 after receive 11), so one rescan loses it. Index 111 paid afterwards is confirmed in a later block:
the scan has already passed 130 when its reach grows, so one rescan still loses the coin paid at 130 (the order case of
review r2). beyond_restore_gap stays non-zero and the warning keeps being logged.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

GAP_WARNING = "Restore gap exceeded"


class WalletMNHRestoreFrontierTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-fallbackfee=0.0001"], ["-fallbackfee=0.0001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def warnings(self, node, what):
        with open(node.debug_log_path, encoding="utf-8") as log:
            return [line for line in log if GAP_WARNING in line and what in line]

    def restored_balance(self, words, name):
        """One rescan of a wallet restored from the words, as the restore is documented (r3: no repeated rescans)."""
        restorer = self.nodes[1].get_wallet_rpc(self.nodes[1].createwallet(wallet_name=name, blank=True)["name"])
        restorer.sethdwords(words)
        self.sync_blocks()
        restorer.rescanblockchain(0)
        return restorer.getbalance()

    def run_test(self):
        node = self.nodes[0]
        orig = node.get_wallet_rpc(node.createwallet(wallet_name="orig")["name"])
        words = orig.gethdwords()
        sink = node.get_wallet_rpc(node.createwallet(wallet_name="sink")["name"]).getnewaddress()

        self.log.info("The audit's case: receive 11 and change 2 used, 131 receive addresses, paid at 130")
        recv = [orig.getnewaddress() for _ in range(12)]
        change = [orig.getrawchangeaddress() for _ in range(6)]
        self.generatetoaddress(node, 1, recv[5])
        self.generatetoaddress(node, 1, recv[11])
        self.generatetoaddress(node, 1, change[2])
        recv += [orig.getnewaddress() for _ in range(119)]
        assert_equal(len(recv), 131)
        assert_equal(len(self.warnings(node, '"orig"')), 19)
        assert_equal(orig.getwalletinfo()["beyond_restore_gap"], {"receive": 19, "change": 0})

        self.generatetoaddress(node, 1, recv[130])
        self.generatetoaddress(node, 100, sink)
        self.log.info("Paid at 130 and not closed: beyond_restore_gap stays 19, and one rescan loses that coin")
        assert_equal(orig.getwalletinfo()["beyond_restore_gap"], {"receive": 19, "change": 0})
        coin_130 = orig.listunspent(1, 9999999, [recv[130]])[0]["amount"]
        assert_equal(orig.getbalance() - self.restored_balance(words, "restore_before"), coin_130)

        self.log.info("Handing out index 131 after that payment is past the reach: warned")
        recv.append(orig.getnewaddress())
        assert_equal(len(self.warnings(node, "handed out receive index 131")), 1)
        assert_equal(orig.getwalletinfo()["beyond_restore_gap"], {"receive": 20, "change": 0})

        self.log.info("Order case: index 111 is confirmed in a block after 130's, so the scan has passed 130 when 111 reaches it")
        self.generatetoaddress(node, 1, recv[111])
        self.generatetoaddress(node, 100, sink)
        assert_equal(orig.getwalletinfo()["beyond_restore_gap"], {"receive": 1, "change": 0})
        before = len(self.warnings(node, '"orig"'))
        recv.append(orig.getnewaddress())
        assert_equal(len(self.warnings(node, '"orig"')), before + 1)
        assert_equal(orig.getbalance() - self.restored_balance(words, "restore_after"), coin_130)


if __name__ == "__main__":
    WalletMNHRestoreFrontierTest(__file__).main()

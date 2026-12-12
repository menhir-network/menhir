#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The restore gap of a Menhir seed wallet (AUD-20261204-5), the audit's case on mnhregtest.

A restore from the 24 words finds a payment only up to MNH_SEED_KEYPOOL_SIZE (100) indexes past the last used index of
its chain. A seed wallet still hands out addresses past that limit, so the node logs a warning in debug.log for each
address handed out past it, naming the wallet, the index and the lookahead, and no warning below it. getwalletinfo
reports restore_gap and beyond_restore_gap per chain. A coin paid past the limit is missing from a restore with the
default keypool and found on a node started with -keypool=200 and keypoolrefill(200).
"""

import re

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

RESTORE_GAP = 100
WARNING = "Restore gap exceeded"


class WalletMNHRestoreGapTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-fallbackfee=0.0001"], ["-fallbackfee=0.0001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def gap_warnings(self, node):
        with open(node.debug_log_path, encoding="utf-8") as log:
            return [line for line in log if WARNING in line]

    def run_test(self):
        node, restorer = self.nodes

        self.log.info("Below the gap: indexes 0 to 99 are handed out and nothing is logged")
        w = node.get_wallet_rpc(node.createwallet(wallet_name="orig")["name"])
        words = w.gethdwords()
        info = w.getwalletinfo()
        assert_equal(info["restore_gap"], RESTORE_GAP)
        assert_equal(info["beyond_restore_gap"], {"receive": 0, "change": 0})
        recv = [w.getnewaddress() for _ in range(RESTORE_GAP)]
        assert_equal(self.gap_warnings(node), [])
        # The lower side of the gap: with nothing used the last used index is -1, so index 100 is the first one past it.
        recv.append(w.getnewaddress())
        lower = self.gap_warnings(node)
        assert_equal(len(lower), 1)
        assert "handed out receive index 100," in lower[0] and 'wallet "orig"' in lower[0] and "past index 99" in lower[0]

        self.log.info("Last used indexes: receive 11 and change 2, paid on the chain")
        change = [w.getrawchangeaddress() for _ in range(6)]
        self.generatetoaddress(node, 1, recv[5])
        self.generatetoaddress(node, 1, recv[11])
        self.generatetoaddress(node, 1, change[2])
        assert_equal(len(self.gap_warnings(node)), 1)

        self.log.info("Receive indexes 100 to 130 are handed out: warnings from 112 on, the first index past 111")
        far = [w.getnewaddress() for _ in range(30)]
        warned = self.gap_warnings(node)
        handed = [int(m.group(1)) for m in (re.search(r"handed out receive index (\d+)", line) for line in warned) if m]
        assert_equal(handed, [100] + list(range(112, 131)))
        assert all('wallet "orig"' in line and "100" in line for line in warned[1:])
        assert all("past index 111" in line for line in warned[1:])
        assert_equal(len(warned), 20)
        info = w.getwalletinfo()
        assert_equal(info["beyond_restore_gap"], {"receive": 19, "change": 0})
        assert_equal(info["restore_gap"], RESTORE_GAP)

        self.log.info("A coin paid to receive index 130 is past the gap: the default restore misses it")
        self.generatetoaddress(node, 1, far[-1])
        sink = node.get_wallet_rpc(node.createwallet(wallet_name="sink")["name"]).getnewaddress()
        self.generatetoaddress(node, 100, sink)
        far_amount = w.listunspent(0, 9999999, [far[-1]])[0]["amount"]
        balance = w.getbalance()
        self.connect_nodes(0, 1)
        restored = restorer.get_wallet_rpc(restorer.createwallet(wallet_name="restore", blank=True)["name"])
        restored.sethdwords(words)
        self.sync_blocks()
        restored.rescanblockchain(0)
        assert_equal(restored.getbalance(), balance - far_amount)
        assert_equal(self.gap_warnings(restorer), [])

        self.log.info("Restart the restoring node with -keypool=200: keypoolrefill(200) and a rescan find the coin")
        self.restart_node(1, extra_args=self.extra_args[1] + ["-keypool=200"])
        self.connect_nodes(0, 1)
        restorer = self.nodes[1]
        wide = restorer.get_wallet_rpc(restorer.createwallet(wallet_name="restore200", blank=True)["name"])
        wide.sethdwords(words)
        wide.keypoolrefill(200)
        wide.rescanblockchain(0)
        assert_equal(wide.getbalance(), balance)


if __name__ == "__main__":
    WalletMNHRestoreGapTest(__file__).main()

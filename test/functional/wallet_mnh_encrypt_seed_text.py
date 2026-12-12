#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""encryptwallet on a Menhir chain (AUD-20261204-6): the seed is kept, so the text says so.

The upstream text claims that a new HD seed was generated. A Menhir wallet keeps its seed through encryption,
so the text says the seed and its words are unchanged, and that a backup made before the encryption holds the seed in
clear. A wallet with no seed gets its own text. The words and the descriptors are the same after the call.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

SEED_KEPT = ("wallet encrypted; the HD seed and its words are unchanged. A backup made before encryption holds the seed "
             "unencrypted: destroy it or keep it as safe as the words.")
NO_SEED = "wallet encrypted; the wallet has no HD seed, and none was generated."
UPSTREAM = ("wallet encrypted; The keypool has been flushed and a new HD seed was generated. You need to make a new backup "
            "with the backupwallet RPC.")
PASSPHRASE = "correct horse battery"


class WalletMNHEncryptSeedTextTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]

        self.log.info("A seed wallet: the text says the seed is kept, and the words and descriptors do not change")
        w = node.get_wallet_rpc(node.createwallet(wallet_name="seed")["name"])
        words = w.gethdwords()
        descs = sorted(d["desc"] for d in w.listdescriptors(True)["descriptors"])
        text = w.encryptwallet(PASSPHRASE)
        assert_equal(text, SEED_KEPT)
        assert text != UPSTREAM
        w.walletpassphrase(PASSPHRASE, 600)
        assert_equal(w.gethdwords(), words)
        assert_equal(sorted(d["desc"] for d in w.listdescriptors(True)["descriptors"]), descs)
        w.walletlock()

        self.log.info("A blank wallet has no seed: its own text, not the upstream one")
        b = node.get_wallet_rpc(node.createwallet(wallet_name="blank", blank=True)["name"])
        assert_equal(b.encryptwallet(PASSPHRASE), NO_SEED)


if __name__ == "__main__":
    WalletMNHEncryptSeedTextTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""encryptwallet of a wallet whose seed was imported as a descriptor (audit finding LOW-2 of AUD-20261204-6), and of a
wallet with words that also holds an imported seed (NIT-D).

The seed of such a wallet is a MASTER: it has no words, so the text must not speak of them. The seed is kept, and a
backup made before the call holds it unencrypted, so the text says that. A wallet with words that also holds an imported
seed names both: its words, and the imported seed, which has none.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

RPC_WALLET_ERROR = -4
IMPORTED = ("wallet encrypted; the HD seed was imported as a descriptor and has no words, so it is unchanged. A backup "
            "made before encryption holds the seed unencrypted: destroy it or keep it as safe as the seed.")
WORDS_AND_IMPORTED = ("wallet encrypted; the HD seed and its words are unchanged. The wallet also holds an imported seed, a "
                      "descriptor with no words, which is unchanged too. A backup made before encryption holds the seeds "
                      "unencrypted: destroy it or keep it as safe as the words.")
PASSPHRASE = "correct horse battery"


class WalletMNHEncryptImportedTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        src = node.get_wallet_rpc(node.createwallet(wallet_name="src")["name"])
        desc = [d["desc"] for d in src.listdescriptors(True)["descriptors"] if d.get("active") and not d.get("internal")][0]

        self.log.info("A blank wallet imports the MASTER of another wallet: a seed with no words")
        imp = node.get_wallet_rpc(node.createwallet(wallet_name="imp", blank=True)["name"])
        assert imp.importdescriptors([{"desc": desc, "timestamp": "now", "range": [0, 1], "active": True, "internal": False}])[0]["success"]
        text = imp.encryptwallet(PASSPHRASE)
        assert_equal(text, IMPORTED)
        assert "its words" not in text

        self.log.info("The wallet still has no words, and it still holds the seed")
        imp.walletpassphrase(PASSPHRASE, 600)
        assert_raises_rpc_error(RPC_WALLET_ERROR, "its seed was imported as a descriptor", imp.gethdwords)
        assert imp.listdescriptors(True)["descriptors"]
        imp.walletlock()

        self.log.info("A wallet with words that also holds an imported seed: the reply names both")
        mixed = node.get_wallet_rpc(node.createwallet(wallet_name="mixed")["name"])
        assert mixed.importdescriptors([{"desc": desc, "timestamp": "now", "range": [0, 1], "active": True, "internal": False}])[0]["success"]
        assert_equal(mixed.encryptwallet(PASSPHRASE), WORDS_AND_IMPORTED)


if __name__ == "__main__":
    WalletMNHEncryptImportedTest(__file__).main()

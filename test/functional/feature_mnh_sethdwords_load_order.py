#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Menhir seed words do not depend on the load order (AUD-20261202-1, ADR 0015).

A wallet that was given words returns them on every load, whatever else it imported. A wallet that holds only an
imported ranged MASTER says so on every load, with the same message. A blank wallet that imported a MASTER is refused by
sethdwords with the message of a wallet that is not blank, on every load. Each of the three wallets is unloaded and
loaded again ten times, and the answers of every load are compared with the expected ones.
"""

import json
from pathlib import Path

from test_framework.descriptors import descsum_create
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    JSONRPCException,
)

RPC_WALLET_ERROR = -4
VECTORS = "src/test/data/mnh_hd_vectors.json"
LOADS = 10
ALREADY_HAS_WORDS = "Error: This wallet already has seed words; sethdwords never replaces a seed"
NOT_BLANK = "Error: sethdwords needs a blank wallet, but this wallet has keys or transactions"
IMPORTED_NO_WORDS = "Error: This wallet has no HD words: its seed was imported as a descriptor"


def answer(call, *args):
    """The result of an RPC call, or its error as (code, message), so that every answer is compared the same way."""
    try:
        return call(*args)
    except JSONRPCException as e:
        return (e.error["code"], e.error["message"])


class MnhSethdwordsLoadOrderTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-fallbackfee=0.0001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def answers(self, name, calls):
        """The answer of each call on the wallet as it is loaded now."""
        wallet = self.nodes[0].get_wallet_rpc(name)
        return {method: answer(getattr(wallet, method), *args) for method, args in calls.items()}

    def run_test(self):
        node = self.nodes[0]
        vectors = json.loads((Path(self.config["environment"]["SRCDIR"]) / VECTORS).read_text())
        words = vectors["receive_mnhregtest"]["mnemonic"]
        master = vectors["masters"]["zero"]["master_test"]
        # The receive chain of the zero seed as a ranged private descriptor: its MASTER is the only private material.
        imported = [{
            "desc": descsum_create(f"mr(slh({master}/1024h/1h/0h/0h/*h))"),
            "timestamp": "now",
            "range": [0, 9],
        }]

        self.log.info("Words, then an imported MASTER: the words on every load")
        seed_and_master = node.get_wallet_rpc(node.createwallet(wallet_name="seed_and_master", blank=True)["name"])
        seed_and_master.sethdwords(words)
        assert_equal([r["success"] for r in seed_and_master.importdescriptors(imported)], [True])

        self.log.info("An imported MASTER on a blank wallet, and no words: the same message on every load")
        master_only = node.get_wallet_rpc(node.createwallet(wallet_name="master_only", blank=True)["name"])
        assert_equal([r["success"] for r in master_only.importdescriptors(imported)], [True])

        self.log.info("An imported MASTER on a blank wallet, then sethdwords: its refusal on every load")
        import_then_seed = node.get_wallet_rpc(node.createwallet(wallet_name="import_then_seed", blank=True)["name"])
        assert_equal([r["success"] for r in import_then_seed.importdescriptors(imported)], [True])

        plan = {
            "seed_and_master": (
                {"gethdwords": (), "sethdwords": (words,)},
                {"gethdwords": words, "sethdwords": (RPC_WALLET_ERROR, ALREADY_HAS_WORDS)},
            ),
            "master_only": (
                {"gethdwords": ()},
                {"gethdwords": (RPC_WALLET_ERROR, IMPORTED_NO_WORDS)},
            ),
            "import_then_seed": (
                {"sethdwords": (words,), "gethdwords": ()},
                {"sethdwords": (RPC_WALLET_ERROR, NOT_BLANK), "gethdwords": (RPC_WALLET_ERROR, IMPORTED_NO_WORDS)},
            ),
        }
        # Every mismatch is kept, so that one run shows every load that answers differently. Load 0 is the wallet as it
        # was created. Each later load unloads the three wallets and loads them again in an order that changes from one
        # load to the next: the set of managers of a wallet is ordered by address, and the addresses depend on what was
        # loaded before, so the same wallet can come back with its managers in another order.
        mismatches = []
        for name, (calls, want) in plan.items():
            got = self.answers(name, calls)
            if got != want:
                mismatches.append(f"{name}, load 0: {got} != {want}")
        names = list(plan)
        node = self.nodes[0]
        for load in range(1, LOADS + 1):
            for name in names:
                node.unloadwallet(name)
            order = names[load % len(names):] + names[:load % len(names)]
            if load % 2:
                order.reverse()
            for name in order:
                node.loadwallet(name)
            for name, (calls, want) in plan.items():
                got = self.answers(name, calls)
                if got != want:
                    mismatches.append(f"{name}, load {load}: {got} != {want}")
        assert not mismatches, "\n".join(mismatches)
        self.log.info(f"{len(plan)} wallets answered the same on the creation and on {LOADS} loads each")


if __name__ == "__main__":
    MnhSethdwordsLoadOrderTest(__file__).main()

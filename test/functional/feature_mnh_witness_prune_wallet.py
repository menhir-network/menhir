#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Wallet rescan over the stripped range (ADR 0010, item 6: the documented wallet exception).

node1 is an archive node, node0 is witness pruned (D = 2016); both have a descriptor wallet that watches the scriptPubKey
of the P2MR payment of block 102 (raw descriptor). The rescan of node0 reads the stripped records of that block. The
balances and the transaction list equal the archive node's; the transaction hex of node0 differs (its stack inputs are
empty: the wallet exception of doc/menhir/witness-pruning.md).
"""

import hashlib
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

D = 2016
SEED_A = hashlib.shake_256(b"MNH-19.2 wallet key A").digest(72)
SEED_B = hashlib.shake_256(b"MNH-19.2 wallet key B").digest(72)


class WitnessPruneWalletTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-witnessprune=2016", "-debug=blockstorage"], []]
        self.skip_if_no_wallet()

    def run_test(self):
        node0, node1 = self.nodes
        no_sync = self.no_op
        key_a = node1.createslhdsakey(SEED_A.hex())
        key_b = node1.createslhdsakey(SEED_B.hex())
        self.generatetoaddress(node1, 101, key_a["address"], sync_fun=no_sync)
        coinbase = node1.getblock(node1.getblockhash(1), 2)["tx"][0]
        amount = Decimal(str(coinbase["vout"][0]["value"]))
        prev = {"txid": coinbase["txid"], "vout": 0, "scriptPubKey": coinbase["vout"][0]["scriptPubKey"]["hex"], "amount": float(amount)}
        raw = node1.createrawtransaction([{"txid": prev["txid"], "vout": 0}], [{key_b["address"]: str(amount - Decimal("0.001"))}])
        signed = node1.signrawtransactionwithkey(raw, [f"slh:{key_a['seckey']}"], [prev])
        assert signed["complete"], signed
        spend_txid = node1.sendrawtransaction(signed["hex"])
        spend_hash = self.generatetoaddress(node1, 1, key_a["address"], sync_fun=no_sync)[0]
        assert spend_txid in node1.getblock(spend_hash, 1)["tx"]
        self.generatetoaddress(node1, 2400 - node1.getblockcount(), key_a["address"], sync_fun=no_sync)

        script = node1.getrawtransaction(spend_txid, True, spend_hash)["vout"][0]["scriptPubKey"]["hex"]
        desc = node1.getdescriptorinfo(f"raw({script})")["descriptor"]

        self.log.info("node0 syncs the chain and strips it; both nodes watch the payment in a descriptor wallet")
        self.connect_nodes(0, 1)
        self.sync_blocks([node0, node1], timeout=600)
        # Before the import: its automatic rescan covers the last two hours, that is the whole test chain, and must read the
        # stripped block too, or the wallet would keep the full transaction (a race that made the test flaky).
        self.wait_until(lambda: node0.getblockheader(node0.getblockhash(102)).get("stripped") is True, timeout=300)
        for node in (node0, node1):
            node.createwallet(wallet_name="watch", disable_private_keys=True, blank=True)
            wallet = node.get_wallet_rpc("watch")
            res = wallet.importdescriptors([{"desc": desc, "timestamp": 0}])
            assert res[0]["success"], res

        self.log.info("the rescan over the stripped range finds the same balance and transactions as the archive node")
        w0 = node0.get_wallet_rpc("watch")
        w1 = node1.get_wallet_rpc("watch")
        w0.rescanblockchain(0, 400)
        w1.rescanblockchain(0, 400)
        assert_equal(w0.getbalance(), w1.getbalance())
        assert w1.getbalance() > 0
        assert_equal(
            sorted(t["txid"] for t in w0.listtransactions("*", 1000, 0, True)),
            sorted(t["txid"] for t in w1.listtransactions("*", 1000, 0, True)),
        )
        self.log.info("the wallet exception: the transaction of the stripped block is stored without its stack inputs")
        hex0 = w0.gettransaction(spend_txid)["hex"]
        hex1 = w1.gettransaction(spend_txid)["hex"]
        assert hex0 != hex1 and len(hex0) < len(hex1), (len(hex0), len(hex1))


if __name__ == "__main__":
    WitnessPruneWalletTest(__file__).main()

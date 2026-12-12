#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Encryption, backup and restore of a P2MR wallet on mnhregtest.

A new wallet keeps its seed through encryptwallet: the words and the descriptor list are
the same after the encryption and after a restart of the node. An encrypted wallet locked draws
addresses from its pre-derived keypool but cannot sign or reveal the words; unlocked it sends.
backupwallet/restorewallet recover the same descriptors, the same addresses, the same balance and
the same next address, with the restored wallet locked. Restoring the 24 words in a fresh blank
wallet and rescanning the whole chain recovers the balance of a payment made at index 59 of the
keypool, within the 100-key gap limit of
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

RPC_WALLET_ERROR = -4
RPC_WALLET_UNLOCK_NEEDED = -13
FEE_RATE = 3


class WalletMNHBackupTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-fallbackfee=0.0001"], ["-fallbackfee=0.0001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def descs(self, wallet_rpc):
        return sorted(d["desc"] for d in wallet_rpc.listdescriptors()["descriptors"])

    def run_test(self):
        node = self.nodes[0]
        payee = self.nodes[1]

        self.log.info("A wallet from fresh entropy: words, addresses, and a payment in the keypool")
        w = node.get_wallet_rpc(node.createwallet(wallet_name="plain")["name"])
        words = w.gethdwords()
        addr1 = w.getnewaddress()
        addr2 = w.getnewaddress()
        deep = [w.getnewaddress() for _ in range(58)]  # addr1 is index 0: deep[-1] is index 59
        descs_before = self.descs(w)
        self.generatetoaddress(node, 1, addr2)
        self.generatetoaddress(node, 1, deep[-1])
        self.generatetoaddress(node, 100, payee.getnewaddress())
        assert w.getbalance() > 0
        assert w.getaddressinfo(deep[-1])["ismine"]

        self.log.info("encryptwallet: the seed words, the descriptors and the addresses survive")
        w.encryptwallet("correct horse battery")
        self.restart_node(0)
        # A restart drops the peer link: reconnect before anything syncs (restart_node never re-does it).
        self.connect_nodes(0, 1)
        if "plain" not in node.listwallets():
            node.loadwallet("plain")
        w = node.get_wallet_rpc("plain")
        assert_equal(self.descs(w), descs_before)
        assert w.getaddressinfo(addr1)["ismine"]
        assert w.getaddressinfo(deep[-1])["ismine"]

        self.log.info("Locked: the keypool still gives addresses, words are refused, a payment cannot be sized")
        locked_addr = w.getnewaddress()  # locked after the restart: pre-derived keys only
        assert w.getaddressinfo(locked_addr)["ismine"]
        assert_raises_rpc_error(
            RPC_WALLET_UNLOCK_NEEDED, "walletpassphrase", w.gethdwords
        )
        # A locked wallet knows the leaves of its P2MR outputs, so it sizes a payment as an unlocked one does (#6067,
        # MNH-8.4). It builds the PSBT and cannot sign it: no transaction id is returned.
        locked_payment = w.send(outputs=[{payee.getnewaddress(): 0.1}], fee_rate=FEE_RATE)
        assert_equal(locked_payment["complete"], False)
        assert "txid" not in locked_payment

        self.log.info("Unlocked: the words come back and a payment is signed")
        w.walletpassphrase("correct horse battery", 600)
        assert_equal(w.gethdwords(), words)
        sent = w.send(outputs=[{payee.getnewaddress(): 1.0}], fee_rate=FEE_RATE)["txid"]
        assert w.gettransaction(sent)["txid"] == sent
        self.generatetoaddress(node, 1, payee.getnewaddress())
        w.walletlock()
        # Locked again: the payment is sized and built as a PSBT, and not signed (#6067, MNH-8.4).
        relocked_payment = w.send(outputs=[{payee.getnewaddress(): 0.1}], fee_rate=FEE_RATE)
        assert_equal(relocked_payment["complete"], False)
        assert "txid" not in relocked_payment

        self.log.info("backupwallet/restorewallet: descriptors, addresses, balance and next address")
        balance_before = w.getbalance()
        backup_path = node.datadir_path / "plain.bak"
        w.backupwallet(str(backup_path))
        restored = node.get_wallet_rpc(
            node.restorewallet("plainrestored", str(backup_path))["name"]
        )
        assert_equal(self.descs(restored), descs_before)
        assert_equal(restored.getbalance(), balance_before)
        for address in (addr1, addr2, deep[-1], locked_addr):
            assert restored.getaddressinfo(address)["ismine"], address
        # The restored wallet is encrypted and locked: it still draws its pre-derived keypool.
        assert_equal(restored.getnewaddress(), w.getnewaddress())

        self.log.info("24 words restore: a rescan recovers the balance within the gap limit")
        w.walletpassphrase("correct horse battery", 600)
        words = w.gethdwords()
        fresh = node.get_wallet_rpc(
            node.createwallet(wallet_name="fromwords", blank=True)["name"]
        )
        fresh.sethdwords(words)
        fresh.rescanblockchain(0)
        assert_equal(fresh.gethdwords(), words)
        assert_equal(fresh.getbalance(), balance_before)
        for address in (addr1, addr2, deep[-1]):
            assert fresh.getaddressinfo(address)["ismine"], address


if __name__ == "__main__":
    WalletMNHBackupTest(__file__).main()

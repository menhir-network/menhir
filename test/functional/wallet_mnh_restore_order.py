#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The order of payments in one restore from the words.

One rescan visits the blocks in height order, the transactions of a block in position order, and the outputs of a
transaction in output order. Once receive index 11 is walked the reach is 111. A transaction is taken in when one of its
outputs is covered by the reach; the scan then tops up the keypool for each covered output in output order, and the wallet
credits every output that the reach after the transaction covers. An output past the reach is missed, and the reach does
not move for it. Each case uses a seed wallet with 131 receive addresses (0 to 130) and receive index 11 paid and confirmed:

  closed an unconfirmed payment to 111 changes nothing (a rescan does not see it); 111 confirmed in a block before
              130's closes the gap: beyond_restore_gap is 0 and one rescan finds every coin, also 130's.
  same tx one transaction pays 130 and 111. Both are credited. Output order decides how far the reach goes: [130, 111]
              raises it to 211, [111, 130] to 230. A later payment to 220 is then lost in the first case and found in the
              second.
  same block two transactions in one block: the one paying 130 comes first by feerate, so 130 is missed and lost for good;
              111 first finds both.
  split one transaction pays 111 and 250, in that output order: the reach after it is 211, so 250 is missed. A later
              payment to 200 moves the reach to 300, past 250, and beyond_restore_gap still reads 1 (the missed output stays
              counted); one rescan loses the 0.3 paid at 250.

A missed payment stays missed: once the scan has passed its block, no later payment can reach back to it.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

GAP_WARNING = "Restore gap exceeded"
AMOUNT_130 = 0.1
AMOUNT_111 = 0.2
AMOUNT_220 = 0.3
AMOUNT_200 = 0.4
AMOUNT_250 = 0.3


class WalletMNHRestoreOrderTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-fallbackfee=0.0001"], ["-fallbackfee=0.0001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def warnings(self, node, name):
        with open(node.debug_log_path, encoding="utf-8") as log:
            return [line for line in log if GAP_WARNING in line and '"%s"' % name in line]

    def restored_balance(self, words, name):
        """One rescan of a wallet restored from the words."""
        restorer = self.nodes[1].get_wallet_rpc(self.nodes[1].createwallet(wallet_name=name, blank=True)["name"])
        restorer.sethdwords(words)
        self.sync_blocks()
        restorer.rescanblockchain(0)
        return restorer.getbalance()

    def make_wallet(self, name):
        node = self.nodes[0]
        w = node.get_wallet_rpc(node.createwallet(wallet_name=name)["name"])
        words = w.gethdwords()
        recv = [w.getnewaddress() for _ in range(131)]
        self.generatetoaddress(node, 1, recv[11])
        assert_equal(w.getwalletinfo()["beyond_restore_gap"], {"receive": 19, "change": 0})
        return w, recv, words

    def finish(self, w, name, words, lost_amount=None):
        """Matures the coins, then checks that one rescan finds what the wallet holds, less any lost payment."""
        self.generatetoaddress(self.nodes[0], 100, self.sink)
        restored = self.restored_balance(words, name + "_restore")
        if lost_amount is None:
            assert_equal(restored, w.getbalance())
        else:
            assert_equal(w.getbalance() - restored, lost_amount)

    def pay_in_order(self, recv, outputs):
        """One transaction paying the given (index, amount) pairs in that output order; returns its txid."""
        node = self.nodes[0]
        raw = self.sink_wallet.createrawtransaction([], [{recv[i]: amount} for i, amount in outputs])
        funded = self.sink_wallet.fundrawtransaction(raw, {"changePosition": len(outputs)})
        signed = self.sink_wallet.signrawtransactionwithwallet(funded["hex"])
        assert signed["complete"], signed
        txid = self.sink_wallet.sendrawtransaction(signed["hex"])
        vout = {out["scriptPubKey"]["address"]: out["n"] for out in node.getrawtransaction(txid, True)["vout"]}
        for (first, _), (second, _) in zip(outputs, outputs[1:]):
            assert vout[recv[first]] < vout[recv[second]], (vout, outputs)
        return txid

    def run_test(self):
        node = self.nodes[0]
        self.sink_wallet = node.get_wallet_rpc(node.createwallet(wallet_name="sink")["name"])
        self.sink = self.sink_wallet.getnewaddress()
        self.generatetoaddress(node, 300, self.sink)

        self.log.info("Closed: an unconfirmed payment to 111 is not in a block, so it changes nothing")
        w, recv, words = self.make_wallet("closed")
        self.sink_wallet.sendtoaddress(recv[111], AMOUNT_111)
        assert_equal(w.getwalletinfo()["beyond_restore_gap"], {"receive": 19, "change": 0})
        self.log.info("Closed: 111 is then confirmed in a block before 130's: the gap is closed and quiet")
        self.sink_wallet.sendtoaddress(recv[111], AMOUNT_111)
        self.generatetoaddress(node, 1, self.sink)
        assert_equal(w.getwalletinfo()["beyond_restore_gap"], {"receive": 0, "change": 0})
        before = len(self.warnings(node, "closed"))
        recv.append(w.getnewaddress())
        assert_equal(len(self.warnings(node, "closed")), before)
        self.generatetoaddress(node, 1, recv[130])
        assert_equal(w.getwalletinfo()["beyond_restore_gap"], {"receive": 0, "change": 0})
        self.finish(w, "closed", words)

        self.log.info("Same transaction: the output order decides how far the reach goes, and so what a later payment finds")
        for name, order in (("tx_130_first", (130, 111)), ("tx_111_first", (111, 130))):
            w, recv, words = self.make_wallet(name)
            recv += [w.getnewaddress() for _ in range(90)]
            assert_equal(len(recv), 221)
            amounts = {130: AMOUNT_130, 111: AMOUNT_111}
            self.pay_in_order(recv, [(i, amounts[i]) for i in order])
            self.generatetoaddress(node, 1, self.sink)
            lost = order[0] == 130
            assert_equal(w.getwalletinfo()["beyond_restore_gap"], {"receive": 9 if lost else 0, "change": 0})
            self.sink_wallet.sendtoaddress(recv[220], AMOUNT_220)
            self.generatetoaddress(node, 1, self.sink)
            assert_equal(w.getwalletinfo()["beyond_restore_gap"], {"receive": 9 if lost else 0, "change": 0})
            coin_220 = w.listunspent(1, 9999999, [recv[220]])[0]["amount"]
            self.finish(w, name, words, lost_amount=coin_220 if lost else None)

        self.log.info("Same block: the transaction paying 130 is first in the block by feerate, so 130 is missed")
        for name, first in (("block_lost", 130), ("block_found", 111)):
            w, recv, words = self.make_wallet(name)
            second = 111 if first == 130 else 130
            amounts = {130: AMOUNT_130, 111: AMOUNT_111}
            fee_rate = {first: 20, second: 2}
            txids = {i: self.sink_wallet.sendtoaddress(address=recv[i], amount=amounts[i], fee_rate=fee_rate[i]) for i in (130, 111)}
            self.generatetoaddress(node, 1, self.sink)
            txs = node.getblock(node.getbestblockhash())["tx"]
            assert txs.index(txids[first]) < txs.index(txids[second]), (name, txs)
            lost = first == 130
            assert_equal(w.getwalletinfo()["beyond_restore_gap"], {"receive": int(lost), "change": 0})
            self.finish(w, name, words, lost_amount=w.listunspent(1, 9999999, [recv[130]])[0]["amount"] if lost else None)

        self.log.info("Split: one transaction pays 111 and 250, and 250 is past the reach after it; 200 later moves the reach over it")
        w, recv, words = self.make_wallet("split")
        recv += [w.getnewaddress() for _ in range(120)]
        assert_equal(len(recv), 251)
        self.pay_in_order(recv, [(111, AMOUNT_111), (250, AMOUNT_250)])
        self.generatetoaddress(node, 1, self.sink)
        assert_equal(w.getwalletinfo()["beyond_restore_gap"], {"receive": 39, "change": 0})
        self.sink_wallet.sendtoaddress(recv[200], AMOUNT_200)
        self.generatetoaddress(node, 1, self.sink)
        assert_equal(w.getwalletinfo()["beyond_restore_gap"], {"receive": 1, "change": 0})
        self.finish(w, "split", words, lost_amount=w.listunspent(1, 9999999, [recv[250]])[0]["amount"])


if __name__ == "__main__":
    WalletMNHRestoreOrderTest(__file__).main()

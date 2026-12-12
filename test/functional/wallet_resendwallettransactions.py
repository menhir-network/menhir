#!/usr/bin/env python3
# Copyright (c) 2017-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that the wallet resends transactions periodically."""
import time

from test_framework.blocktools import (
    create_block,
    create_coinbase,
)
from test_framework.blocktools import wrap_with_filler_parent
from test_framework.messages import DEFAULT_MEMPOOL_EXPIRY_HOURS
from test_framework.p2p import P2PTxInvStore
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

# 36 hours is the upper limit of the resend timer, see CWallet::SetNextResend()
RESEND_TIMER_LIMIT = 36 * 60 * 60


class ResendWalletTransactionsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.noban_tx_relay = True  # Needed due to mocktime

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def announced_id(self, node, txid):
        """Identifier the peer's invs carry for txid on this chain."""
        if self.chain != "mnhregtest":
            return txid
        # MNH-8.3: the peer negotiates BIP339 wtxid relay, so the node announces MSG_WTX invs. Upstream
        # waits with the txid and passes only because its framework funds wallets with legacy,
        # witness-less coins, where wtxid == txid; a Menhir transaction always carries its ~16 kB SLH
        # witness, so the inv hash is the wtxid (measured: mnhregtest inv type=WTX, run 3 of item 5).
        return node.getrawtransaction(txid, True)["hash"]

    def mine_empty_block(self, node, ntime):
        """Hand-built, solved, empty block at ntime, submitted to node (upstream pattern)."""
        height = node.getblockcount() + 1
        if self.chain == "mnhregtest":
            # MNH-8.3: Menhir's consensus refuses any output that is not PQ (reject reason
            # "bad-txns-nonpq-output", consensus.pq_only_outputs on mnhregtest) while blocktools'
            # default coinbase pays the upstream anyone-can-spend OP_TRUE — measured: submitblock
            # returns 'bad-txns-nonpq-output' for this test's unmodified block on mnhregtest, no
            # block connects, m_best_block_time never advances and the wallet never resubmits.
            # Pay the coinbase to a fresh P2MR address of this node instead (the pattern
            # feature_mnh_p2mr.py already uses); the crafted header's nBits and solve need no
            # change (mnhregtest's relative capped ASERT stays at 0x207fffff here).
            addr = node.getnewaddress()
            script = CScript(bytes.fromhex(node.validateaddress(addr)["scriptPubKey"]))
            coinbase = create_coinbase(height, script_pubkey=script)
            block = create_block(int(node.getbestblockhash(), 16), coinbase=coinbase, ntime=ntime)
        else:
            block = create_block(int(node.getbestblockhash(), 16), height=height, ntime=ntime)
        if self.chain == "mnhregtest":
            wrap_with_filler_parent(block)  # MNH-101: the filler proof of this chain
        else:
            block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), None)
        return block

    def setup_network(self):
        self.setup_nodes()  # Don't connect nodes

    def two_funding_coins(self, node):
        """The two coins the test preselects for its 1 BTC sends (parent first, indep second)."""
        coins = node.listunspent()
        if self.chain != "mnhregtest":
            return coins[:2]
        # MNH-8.3: listunspent's order says nothing about the coins' value, and every send below
        # uses inputs=[coin] for a 1 BTC payment, so the coin must cover 1.0 plus the fee
        # (measured on mnhregtest: run 5 failed at the parent send and run 6 at indep_send with
        # "The preselected coins total amount does not cover the transaction target", both because
        # [:2] returned a 1.00000000 coin — a P2MR input costs 4,112 vb = 84,160 sats at the
        # 20 sat/vB fallbackfee, so 1.0 cannot fund 1.0 + 0.0008416). Take the two largest coins;
        # every large coin the wallet holds covers that target on either chain.
        return sorted(coins, key=lambda u: -u["amount"])[:2]

    def run_test(self):
        node = self.nodes[0]  # alias

        peer_first = node.add_p2p_connection(P2PTxInvStore())

        self.log.info("Create a new transaction and wait until it's broadcast")
        parent_utxo, indep_utxo = self.two_funding_coins(node)
        addr = node.getnewaddress()
        txid = node.send(outputs=[{addr: 1}], inputs=[parent_utxo])["txid"]

        # Can take a few seconds due to transaction trickling
        peer_first.wait_for_broadcast([self.announced_id(node, txid)])

        # Add a second peer since txs aren't rebroadcast to the same peer (see m_tx_inventory_known_filter)
        peer_second = node.add_p2p_connection(P2PTxInvStore())

        self.log.info("Create a block")
        # Create and submit a block without the transaction.
        # Transactions are only rebroadcast if there has been a block at least five minutes
        # after the last time we tried to broadcast. Use mocktime and give an extra minute to be sure.
        block_time = int(time.time()) + 6 * 60
        node.setmocktime(block_time)
        self.mine_empty_block(node, block_time)

        # Set correct m_best_block_time, which is used in ResubmitWalletTransactions
        node.syncwithvalidationinterfacequeue()
        now = int(time.time())

        # Transaction should not be rebroadcast within first 12 hours
        # Leave 2 mins for buffer
        twelve_hrs = 12 * 60 * 60
        two_min = 2 * 60
        node.setmocktime(now + twelve_hrs - two_min)
        node.mockscheduler(60)  # Tell scheduler to call MaybeResendWalletTxs now
        # On a Menhir chain the invs carry the wtxid (BIP339), so the identifier to look for — here,
        # to be sure it is absent — is announced_id, not the raw txid (same as the waits above).
        assert_equal(int(self.announced_id(node, txid), 16) in peer_second.get_invs(), False)

        self.log.info("Bump time & check that transaction is rebroadcast")
        # Transaction should be rebroadcast approximately 24 hours in the future,
        # but can range from 12-36. So bump 36 hours to be sure.
        with node.assert_debug_log(['resubmit 1 unconfirmed transactions']):
            node.setmocktime(now + RESEND_TIMER_LIMIT)
            # Tell scheduler to call MaybeResendWalletTxs now.
            node.mockscheduler(60)
            peer_second.wait_for_broadcast([self.announced_id(node, txid)])

        self.log.info("Chain of unconfirmed not-in-mempool txs are rebroadcast")
        # We cannot predict the ordering in mapWallet of parent and child, so
        # try a few times to get both.
        evict_time = 0
        for _ in range(10):
            child_inputs = [{"txid": txid, "vout": 0}]
            child_txid = node.sendall(recipients=[addr], inputs=child_inputs)["txid"]
            # Get the child tx's info for manual bumping
            entry_time = node.getmempoolentry(child_txid)["time"]

            # tx must be at least 5 minutes older than the last block to be rebroadcast
            block_time = entry_time + 5 * 60 + 1
            node.setmocktime(block_time)
            self.mine_empty_block(node, block_time)
            # Set correct m_best_block_time, which is used in ResubmitWalletTransactions
            node.syncwithvalidationinterfacequeue()

            evict_time = block_time + 60 * 60 * DEFAULT_MEMPOOL_EXPIRY_HOURS + 5
            # Flush out currently scheduled resubmit attempt now so that there can't be one right between eviction and check.
            with node.assert_debug_log(['resubmit 2 unconfirmed transactions'], timeout=2):
                node.setmocktime(evict_time)
                node.mockscheduler(60)

            # Evict these txs from the mempool
            indep_send = node.send(outputs=[{node.getnewaddress(): 1}], inputs=[indep_utxo])
            node.getmempoolentry(indep_send["txid"])
            assert_raises_rpc_error(-5, "Transaction not in mempool", node.getmempoolentry, txid)
            assert_raises_rpc_error(-5, "Transaction not in mempool", node.getmempoolentry, child_txid)

            # Rebroadcast and check that parent and child are both in the mempool
            with node.assert_debug_log(['resubmit 2 unconfirmed transactions'], timeout=2):
                node.setmocktime(evict_time + RESEND_TIMER_LIMIT)
                node.mockscheduler(60)
            node.getmempoolentry(txid)
            node.getmempoolentry(child_txid)

            # clear mempool
            self.generate(node, 1, sync_fun=self.no_op)
            parent_utxo, indep_utxo = self.two_funding_coins(node)
            txid = node.send(outputs=[{addr: 1}], inputs=[parent_utxo])["txid"]

        self.log.info("Test rebroadcast of transactions received by others")
        # clear mempool
        self.generate(node, 1, sync_fun=self.no_op)
        # Sync node1's mocktime to node0's before connecting so it accepts node0's blocks
        node1 = self.nodes[1]
        node1.setmocktime(evict_time + RESEND_TIMER_LIMIT)
        self.connect_nodes(1, 0)
        self.sync_all()

        self.log.info("node0 sends a tx to node1 and disconnects")
        recv_addr = node1.getnewaddress()
        recv_txid = node.sendtoaddress(recv_addr, 1)
        self.sync_mempools()
        node1.syncwithvalidationinterfacequeue()

        wallet_tx = node1.gettransaction(recv_txid)
        assert_equal(wallet_tx["confirmations"], 0)
        recv_wtxid = node1.getmempoolentry(recv_txid)["wtxid"]
        self.disconnect_nodes(0, 1)

        self.log.info("Create a block without the transaction")
        node1.bumpmocktime(6 * 60)
        self.mine_empty_block(node1, node1.mocktime)
        node1.syncwithvalidationinterfacequeue()

        self.log.info("Connect p2p who hasn't seen the tx")
        peer = node1.add_p2p_connection(P2PTxInvStore())

        self.log.info("Check that rebroadcast happens after 36 hours")
        with node1.assert_debug_log(['resubmit 1 unconfirmed transactions']):
            node1.bumpmocktime(RESEND_TIMER_LIMIT)
            node1.mockscheduler(60)
            peer.wait_for_broadcast([recv_wtxid])


if __name__ == '__main__':
    ResendWalletTransactionsTest(__file__).main()

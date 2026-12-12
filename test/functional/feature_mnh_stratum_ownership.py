#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Ownership matrix of the Stratum bridge's per-miner payout, end to end on a temporary mnhdevnet.

Two connections authorize two wallet addresses and each mines a block through the bridge, so each wallet holds the
coinbase of a block its own key paid. The matrix runs every key against the output it owns and one it does not:
A signs its own coinbase (complete, accepted by the node and confirmed), A signs B's coinbase (not complete, the
node refuses it), and the same with B. Fresh datadirs and ports of this test: the live mnhdevnet is never touched.

mnhdevnet here: -mnhdevnetgenesistime now, -mnhdevnetspacing 1 s and the regtest powLimit, so every block costs a
couple of hashes and the relative ASERT rule holds the target at the powLimit (its ease term is 0 far below the
14400 s clamp, and g - spacing moves the target by one part in 10^4 per block).
"""

import os
import time

from feature_mnh_stratum import MIN_PORT_OFFSET, stratum_of
from feature_mnh_stratum_payout import FeatureMnhStratumPayout, payout_of_job, shake
from test_framework.util import assert_equal, p2p_port

COINBASE_MATURITY = 100  # consensus rule, src/consensus/consensus.h
FEE = 0.001  # MNH: enough for the 16 KB SLH-DSA signature of one P2MR input, at 6 sat/vB
POW_LIMIT = "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"  # mnhregtest's, i.e. regtest's


class FeatureMnhStratumOwnership(FeatureMnhStratumPayout):
    def run_test(self):
        super().run_test()

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()  # the matrix signs with the wallet, so the node needs it (not -disablewallet)

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.chain = "mnhdevnet"
        # No default wallet: get_deterministic_priv_key returns regtest's WIF for every chain but mnhregtest, which
        # does not decode here. The matrix imports its own mr(slh()) descriptors.
        self.wallet_names = []
        self.genesis_time = int(time.time())
        self.extra_args = [["-rpcthreads=8",
                            "-mnhdevnetgenesistime=%d" % self.genesis_time,
                            "-mnhdevnetspacing=1",
                            "-mnhdevnetpowlimit=%s" % POW_LIMIT]]

    def cookie(self):
        return os.path.join(self.nodes[0].datadir_path, "mnhdevnet", ".cookie")

    def wallet_with_key(self, node, label, key):
        """A wallet whose descriptor carries the secret of this key (mr(slh(...))), imported at the
        genesis, so every output to the key's address is this wallet's."""
        name = node.createwallet("miner%s" % label)["name"]
        wallet = node.get_wallet_rpc(name)
        desc = "mr(slh(%s))" % key["seckey"]
        checksum = node.getdescriptorinfo(desc)["checksum"]
        imported = wallet.importdescriptors([{"desc": desc + "#" + checksum, "timestamp": 0}])
        assert imported[0]["success"], imported
        return wallet

    def coinbase_output(self, block):
        """Output 0 of the block's coinbase, as a prevtxs entry of signrawtransactionwithwallet."""
        out = block["tx"][0]["vout"][0]
        # The coinbase txid is tx 0's own "txid"; the amount comes back as a float for prevtxs.
        return {"txid": block["tx"][0]["txid"], "vout": 0, "scriptPubKey": out["scriptPubKey"]["hex"],
                "amount": float(out["value"])}

    def spend_raw(self, node, prev, address, value):
        # JSON amounts come back as Decimal; the fee is a float (see FEE).
        return node.createrawtransaction([{"txid": prev["txid"], "vout": prev["vout"]}],
                                         [{address: round(float(value) - FEE, 8)}])

    def run_checks(self):
        node = self.nodes[0]
        keys = {label: node.createslhdsakey(shake(label)) for label in ("A", "B", "G")}
        spent = []
        addr = {label: key["address"] for label, key in keys.items()}
        script = {label: key["scriptPubKey"] for label, key in keys.items()}
        wallets = {label: self.wallet_with_key(node, label, keys[label]) for label in ("A", "B")}

        self.log.info("a fresh tip, so the bridge starts out of initial block download")
        self.generatetoaddress(node, 1, addr["G"])

        port = p2p_port(MIN_PORT_OFFSET)
        proc, log_path = self.start_bridge("ownership", self.miner_args(port))
        self.wait_log(log_path, "listening on", proc)

        self.log.info("two connections, two addresses: each mines one block through the bridge")
        client_a, e1_a = self.connect_as(port)
        assert_equal(self.authorize(client_a, "%s.minerA" % addr["A"])["result"], True)
        job_a = client_a.wait_notify(lambda p: True)
        client_b, e1_b = self.connect_as(port)
        assert_equal(self.authorize(client_b, "%s.minerB" % addr["B"])["result"], True)
        job_b = client_b.wait_notify(lambda p: True)
        assert_equal(payout_of_job(job_b), script["B"])  # B's first job already pays B
        e2 = bytes.fromhex("00000001")
        height = node.getblockcount() + 1
        block_a = self.solve(node, client_a, job_a, e1_a, e2, height, script["A"])
        tip = node.getbestblockhash()
        job_b2 = client_b.wait_notify_after(1, lambda p: p[1] == stratum_of(tip).hex())
        height = node.getblockcount() + 1
        block_b = self.solve(node, client_b, job_b2, e1_b, e2, height, script["B"])

        self.log.info("%d more blocks, so both coinbases are mature", COINBASE_MATURITY + 1)
        self.generatetoaddress(node, COINBASE_MATURITY + 1, addr["G"])

        self.log.info("matrix: key A and key B, each against its own coinbase and the other's")
        own = {"A": self.coinbase_output(block_a), "B": self.coinbase_output(block_b)}
        for owner in ("A", "B"):
            other = "B" if owner == "A" else "A"
            wallet = wallets[owner]
            foreign, mine = own[other], own[owner]

            raw = self.spend_raw(node, foreign, addr[owner], foreign["amount"])
            signed = wallet.signrawtransactionwithwallet(raw, [foreign])
            assert signed["complete"] is False, (owner, other, signed)
            rejected = node.testmempoolaccept([signed["hex"]])[0]
            assert rejected["allowed"] is False, rejected
            self.log.info("key %s cannot spend %s's coinbase: %s", owner, other, rejected["reject-reason"])

            raw = self.spend_raw(node, mine, addr[owner], mine["amount"])
            signed = wallet.signrawtransactionwithwallet(raw, [mine])
            assert signed["complete"] is True, (owner, signed)
            txid = node.sendrawtransaction(signed["hex"])
            spent.append((wallet, txid))
            self.log.info("key %s spends its own coinbase: %s", owner, txid)

        self.log.info("both spends confirm, seen by the wallet that made them")
        self.generatetoaddress(node, 1, addr["G"])
        for wallet, txid in spent:
            assert wallet.gettransaction(txid)["confirmations"] >= 1, txid

        client_a.close()
        client_b.close()


if __name__ == "__main__":
    FeatureMnhStratumOwnership(__file__).main()

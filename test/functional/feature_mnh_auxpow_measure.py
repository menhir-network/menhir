#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
""" measurements (spec Do.5), on mnhregtest, 10,000 blocks each.

Aux: node 0 mines 10,000 aux blocks through the regtest parent (createauxblock, the parent block, submitauxblock), with
the smallest parent coinbase the proof allows (no padding). Plain: node 1 mines 10,000 blocks normally. Then a fresh
node syncs the headers of each chain. Pass criteria, checked here:
  - the headers sync of the aux chain takes at most 2x the time of the plain chain;
  - the index load (restart to RPC ready) of the aux datadir takes at most 2x the plain one.
The bytes of the headers messages are reported from getpeerinfo["bytesrecv_per_msg"]["headers"]. The validation time of
the worst allowed proof is measured by the unit test auxpow_worst_allowed_proof_validates_within_budget (budget 50 ms).
"""

import time

from feature_mnh_auxpow import AuxpowTest
from test_framework.test_node import TestNode
from test_framework.util import assert_equal, get_datadir_path, initialize_datadir

COUNT = 10000
REGTEST_ADDRESS = "bcrt1q846lk0m2x6el8hkkqexpmraqnzs65x6gfsqcqp"  # a -regtest P2WPKH address (the merged-mining fixture's parent payout)


class AuxpowMeasureTest(AuxpowTest):
    def set_test_params(self):
        super().set_test_params()
        self.extra_args = [["-rest"], []]

    def start_extra(self, index, extra_args, chain="mnhregtest"):
        initialize_datadir(self.options.tmpdir, index, chain, self.disable_autoconnect)
        node = TestNode(index, get_datadir_path(self.options.tmpdir, index), chain=chain, rpchost=None,
                        timewait=self.rpc_timeout, timeout_factor=self.options.timeout_factor,
                        binaries=self.get_binaries(), coverage_dir=None, cwd=self.options.tmpdir,
                        extra_args=extra_args, uses_wallet=False)
        return node

    def sync_timed(self, source, fresh):
        """Connects a fresh node to source and returns (seconds until its headers reach the source tip, headers bytes)."""
        target = source.getblockcount()
        fresh.start()
        fresh.wait_for_rpc_connection()
        t0 = time.monotonic()
        fresh.addnode(f"127.0.0.1:{source_port(source)}", "onetry")
        while fresh.getblockchaininfo()["headers"] < target:
            time.sleep(0.02)
            assert time.monotonic() - t0 < 900, "headers sync did not finish"
        elapsed = time.monotonic() - t0
        peers = fresh.getpeerinfo()
        headers_bytes = sum(p["bytesrecv_per_msg"].get("headers", 0) for p in peers)
        fresh.stop_node()
        return elapsed, headers_bytes

    def restart_timed(self, node):
        node.stop_node()
        t0 = time.monotonic()
        node.start()
        node.wait_for_rpc_connection()
        return time.monotonic() - t0

    def run_test(self):
        self.start_parent()
        try:
            self.run_measure()
        finally:
            self.parent.stop_node()

    def run_measure(self):
        aux_node = self.nodes[0]
        # MNH-101 r2 (review F6): the plain baseline is a -regtest chain, whose headers are the native 80 bytes; on mnhregtest every
        # block is an aux block, so the bound would compare aux against aux. Chunks keep each RPC well under its timeout.
        plain_node = self.start_extra(6, [], chain="regtest")  # 5 is the parent of AuxpowTest
        plain_node.start()
        plain_node.wait_for_rpc_connection()
        self.log.info(f"plain chain: {COUNT} native blocks on -regtest (node 5)")
        while plain_node.getblockcount() < COUNT:
            plain_node.generatetoaddress(min(500, COUNT - plain_node.getblockcount()), REGTEST_ADDRESS,
                                         called_by_framework=True)
        assert_equal(plain_node.getblockcount(), COUNT)
        self.disconnect_nodes(0, 1)

        self.log.info(f"aux chain: {COUNT} blocks on node 0, every block an aux block from height 1, no padding")
        mined = 0
        while aux_node.getblockcount() < COUNT:
            aux = self.create_aux(aux_node)
            proof_hex, _ = self.aux_proof(aux["hash"], padding=0)
            # null when accepted, as submitblock answers (MNH-11.2 r2; feature_mnh_auxpow.py asserts the same)
            assert_equal(aux_node.submitauxblock(aux["hash"], proof_hex), None)
            mined += 1
        assert_equal(aux_node.getblockcount(), COUNT)
        self.log.info(f"aux chain mined: {mined} blocks")

        self.log.info("headers sync of the plain chain")
        plain_fresh = self.start_extra(3, [], chain="regtest")
        plain_time, plain_bytes = self.sync_timed(plain_node, plain_fresh)
        self.log.info(f"plain headers: {plain_time:.2f} s, {plain_bytes} bytes")

        self.log.info("headers sync of the aux chain")
        aux_fresh = self.start_extra(2, ["-rest"])
        aux_time, aux_bytes = self.sync_timed(aux_node, aux_fresh)
        self.log.info(f"aux headers: {aux_time:.2f} s, {aux_bytes} bytes")
        assert aux_time <= 2 * plain_time, f"aux headers sync {aux_time:.2f} s > 2x plain {plain_time:.2f} s"

        self.log.info("index load: restart of the plain datadir and of the aux datadir")
        plain_load = self.restart_timed(plain_node)
        aux_load = self.restart_timed(aux_node)
        self.log.info(f"index load: plain {plain_load:.2f} s, aux {aux_load:.2f} s")
        assert aux_load <= 2 * plain_load, f"aux index load {aux_load:.2f} s > 2x plain {plain_load:.2f} s"
        self.log.info(f"RESULT headers_plain_s={plain_time:.2f} headers_aux_s={aux_time:.2f} "
                      f"bytes_plain={plain_bytes} bytes_aux={aux_bytes} "
                      f"load_plain_s={plain_load:.2f} load_aux_s={aux_load:.2f}")
        plain_node.stop_node()


def source_port(node):
    from test_framework.util import p2p_port
    return p2p_port(node.index)


if __name__ == "__main__":
    AuxpowMeasureTest(__file__).main()

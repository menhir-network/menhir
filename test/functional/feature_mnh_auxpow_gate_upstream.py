#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The redownload gate is a merged-mining rule: a chain without merged mining does not hold a peer back (N04).

Node 0 is the source: a regtest chain of CHAIN_LENGTH blocks, more than one headers message. Node 1 syncs it with -minimumchainwork at
the tip work, so each peer presyncs and redownloads. Its first peer is a holder: it answers its presync and one redownload message,
then stops answering, so it holds the redownload while it has an unanswered request. On a chain without merged mining (nAuxpowVersionBit
is 0) there is no gate: the honest peer connected meanwhile is served, and node 1 reaches the tip of the headers. With the gate on every
chain, the honest peer is held back until the holder's answer timeout, which the test does not wait for. A silent peer is not timed out either: the answer timeout applies to the gate holder, and on this
chain nobody holds the gate (N08).
"""

import time
from io import BytesIO

from feature_mnh_auxpow_presync import REDOWNLOAD_ANSWERS, Holder, Honest
from test_framework.messages import CBlockHeader, msg_headers
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

CHAIN_LENGTH = 2300  # more than one headers message: 2,000 headers, then the rest


class HeadersGateUpstreamTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "regtest"
        self.setup_clean_chain = True
        self.num_nodes = 3  # node 2 is the fresh node of the silent-peer case
        self.extra_args = [[], ["-debug=net"], ["-debug=net"]]

    def setup_network(self):
        # No connection between the nodes: node 1 gets the headers from its test peers only.
        self.setup_nodes()

    def run_test(self):
        source, syncing = self.nodes[0], self.nodes[1]
        self.generate(source, CHAIN_LENGTH, sync_fun=self.no_op)
        tip = source.getblockcount()
        assert_equal(tip, CHAIN_LENGTH)
        chainwork = source.getblockheader(source.getbestblockhash())["chainwork"]
        raw = [bytes.fromhex(source.getblockheader(source.getblockhash(h), False)) for h in range(tip + 1)]
        hash_heights = {source.getblockhash(h): h for h in range(tip + 1)}

        self.log.info("node 1 syncs with -minimumchainwork at the tip work: each peer presyncs, then redownloads")
        self.restart_node(1, ["-debug=net", f"-minimumchainwork={chainwork}"])
        holder = syncing.add_p2p_connection(Holder(raw, hash_heights, answers=REDOWNLOAD_ANSWERS, hold=True))
        holder.wait_until(lambda: holder.requests > REDOWNLOAD_ANSWERS, timeout=60)

        self.log.info("the holder keeps its redownload; an honest peer connected meanwhile is served on a chain without merged mining")
        honest = syncing.add_p2p_connection(Honest(raw, hash_heights))
        # An unconnecting announcement makes node 1 ask this peer for headers, which starts its own headers sync.
        announced = CBlockHeader()
        announced.deserialize(BytesIO(raw[tip]))
        honest.send_without_ping(msg_headers([announced]))
        self.wait_until(lambda: syncing.getblockchaininfo()["headers"] == tip, timeout=60)
        with open(syncing.debug_log_path, encoding="utf-8") as log:
            assert "held back with peer=" not in log.read(), "a peer was held back by the redownload gate on a chain without merged mining"
        honest.peer_disconnect()
        holder.peer_disconnect()
        self.silent_peer_without_merged_mining(raw, hash_heights, chainwork)

    def silent_peer_without_merged_mining(self, raw, hash_heights, chainwork):
        self.log.info("node 2: a silent peer on a chain without merged mining keeps its unanswered redownload request, and is not timed out")
        self.restart_node(2, ["-debug=net", f"-minimumchainwork={chainwork}"])
        silent = self.nodes[2]
        now = int(time.time())
        silent.setmocktime(now)
        peer = silent.add_p2p_connection(Holder(raw, hash_heights, answers=REDOWNLOAD_ANSWERS, hold=False))
        peer.wait_until(lambda: peer.requests > REDOWNLOAD_ANSWERS, timeout=120)
        self.wait_until(lambda: "Initial headers sync transition with peer=" in open(silent.debug_log_path, encoding="utf-8").read(), timeout=60)
        # The fourth request, sent at 'now', is unanswered for one bound.
        silent.setmocktime(now + 121)
        peer.sync_with_ping()
        time.sleep(1)
        with open(silent.debug_log_path, encoding="utf-8") as log:
            assert "Initial headers sync timed out with peer=" not in log.read(), "a silent redownload request was timed out on a chain without merged mining"
        assert peer.is_connected, "the silent peer was disconnected on a chain without merged mining"
        self.log.info("node 2: the silent peer was not timed out")


if __name__ == "__main__":
    HeadersGateUpstreamTest(__file__).main()

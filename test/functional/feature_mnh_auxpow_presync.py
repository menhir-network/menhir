#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A headers sync over AuxPoW headers through presync and redownload (DESIGN, merged mining, P2P).

Node 0 is the source: an mnhregtest chain of more than one headers message, with aux blocks mined through a regtest
parent (as feature_mnh_auxpow.py does). Node 1 has the same chain. Node 2 syncs with -minimumchainwork at the tip work,
so it presyncs and redownloads; node 3 syncs the same chain without the parameter.

A test peer serves node 2 the chain as a source would, then stops answering in the middle of the redownload: it holds
the redownload gate. Node 1 reaches REDOWNLOAD while the gate is held, so node 2 asks it for nothing until the test
disconnects the holder, and then node 1 is served. Each step is seen in node 2's debug log.
"""

import subprocess
import time

from feature_mnh_auxpow import AUX_START, AuxpowTest
from test_framework.messages import ser_compact_size, ser_uint256
from test_framework.p2p import P2PInterface
from test_framework.util import assert_equal

CHAIN_LENGTH = 2300  # more than one headers message: 2,000 headers, then the rest
REDOWNLOAD_ANSWERS = 3  # the holder answers presync (two messages) and one redownload message, then stops


class RawHeaders:
    """A headers message of raw entries: each is the 80-byte header, its AuxPoW proof if any, and the tx count."""
    msgtype = b"headers"

    def __init__(self, entries):
        self.entries = entries

    def serialize(self):
        return ser_compact_size(len(self.entries)) + b"".join(self.entries)


class GateHolder(P2PInterface):
    """Serves the source chain, from precomputed headers, in messages of at most 2,000 headers."""

    def __init__(self, raw_headers, hash_heights):
        super().__init__()
        self.raw_headers = raw_headers  # the wire bytes of each header, by height
        self.hash_heights = hash_heights  # display hex -> height
        self.requests = 0

    def serve(self, message):
        """The headers that follow the locator of a getheaders message, at most 2,000 of them."""
        start = 1
        for h in message.locator.vHave:
            height = self.hash_heights.get(ser_uint256(h)[::-1].hex())
            if height is not None:
                start = height + 1
                break
        tip = len(self.raw_headers) - 1
        return RawHeaders([self.raw_headers[h] + b"\x00" for h in range(start, min(tip, start + 1999) + 1)])

    def on_getheaders(self, message):
        self.requests += 1
        if self.requests > REDOWNLOAD_ANSWERS:
            return
        self.send_without_ping(self.serve(message))


class Honest(GateHolder):
    """An honest source: answers every getheaders."""

    def on_getheaders(self, message):
        self.requests += 1
        self.send_without_ping(self.serve(message))


class Holder(GateHolder):
    """A source that answers its first 'answers' getheaders at once. The rest are queued until answer_queued() when
    'hold' is set, and otherwise ignored (the peer still answers pings)."""

    def __init__(self, raw_headers, hash_heights, answers, hold):
        super().__init__(raw_headers, hash_heights)
        self.answers = answers
        self.hold = hold
        self.queued = []

    def on_getheaders(self, message):
        self.requests += 1
        if self.requests <= self.answers:
            self.send_without_ping(self.serve(message))
        elif self.hold:
            self.queued.append(message)

    def answer_queued(self):
        while self.queued:
            self.send_without_ping(self.serve(self.queued.pop(0)))


class AuxPowPresyncTest(AuxpowTest):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 4
        self.extra_args = [
            ["-rest"],
            ["-rest"],
            ["-rest", "-debug=net"],
            ["-rest", "-debug=net"],
        ]

    def setup_network(self):
        # The framework chains the nodes by default; this test connects them itself, as the scenario needs.
        self.setup_nodes()

    def run_test(self):
        self.start_parent()
        try:
            self.build_source()
            self.case_gate()
            self.case_without_parameter()
        finally:
            self.parent.stop_node()

    def log_contains(self, node, text):
        with open(node.debug_log_path, encoding="utf-8") as f:
            return text in f.read()

    def wait_log(self, node, text, what, timeout=180):
        """Waits for text in the debug log of node; fails naming what did not happen."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.log_contains(node, text):
                return
            time.sleep(0.5)
        raise AssertionError(f"{what}: '{text}' is not in the debug log of node {node.index}")

    def peak_rss_kb(self, node):
        """The resident set size of node, sampled now: ps reads one pid."""
        return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(node.process.pid)]).strip())

    def build_source(self):
        n0, n1 = self.nodes[0], self.nodes[1]
        self.log.info(f"node 0: {CHAIN_LENGTH} blocks, aux blocks at the activation height and after it, through the parent")
        self.mine_normal(n0, AUX_START - 1 - n0.getblockcount())
        self.aux_hashes = []
        for _ in range(3):
            aux = self.create_aux(n0)
            proof_hex, _ = self.aux_proof(aux["hash"])
            assert_equal(n0.submitauxblock(aux["hash"], proof_hex), None)
            self.aux_hashes.append(aux["hash"])
            self.mine_normal(n0, 400)
        self.mine_normal(n0, CHAIN_LENGTH - n0.getblockcount())
        assert_equal(n0.getblockcount(), CHAIN_LENGTH)
        self.log.info("node 1: the same chain, from node 0")
        self.connect_nodes(1, 0)
        self.wait_until(lambda: n1.getblockcount() == CHAIN_LENGTH, timeout=300)
        assert_equal(n1.getbestblockhash(), n0.getbestblockhash())
        self.raw_headers = [bytes.fromhex(n0.getblockheader(n0.getblockhash(h), False)) for h in range(CHAIN_LENGTH + 1)]
        self.hash_heights = {n0.getblockhash(h): h for h in range(CHAIN_LENGTH + 1)}

    def check_proofs(self, node):
        n0 = self.nodes[0]
        for aux_hash in self.aux_hashes:
            header_hex = node.getblockheader(aux_hash, False)
            assert_equal(header_hex, n0.getblockheader(aux_hash, False))
            assert len(bytes.fromhex(header_hex)) > 80  # the proof is in the header

    def case_gate(self):
        n0, n1, n2 = self.nodes[0], self.nodes[1], self.nodes[2]
        self.log.info("node 2 with -minimumchainwork at the tip work: presync, then redownload under the gate")
        chainwork = n0.getblockchaininfo()["chainwork"]
        self.restart_node(2, extra_args=["-rest", "-debug=net", f"-minimumchainwork={chainwork}"])
        self.peak_rss = self.peak_rss_kb(n2)
        holder = n2.add_p2p_connection(GateHolder(self.raw_headers, self.hash_heights))
        self.wait_until(lambda: holder.requests > REDOWNLOAD_ANSWERS, timeout=120)
        self.peak_rss = max(self.peak_rss, self.peak_rss_kb(n2))
        assert self.log_contains(n2, "Initial headers sync transition with peer="), "node 2 did not reach REDOWNLOAD"

        self.log.info("node 1 reaches REDOWNLOAD while the gate is held: it is held back, and asked for no headers")
        # Node 2 asks one peer at a time for headers, so node 1 is asked because it announces a new block (headers
        # announcement, then getheaders for the unknown parent), not because it is connected.
        self.connect_nodes(2, 1)
        self.mine_normal(n1, 1)
        self.wait_log(n2, "Initial headers sync held back with peer=", "node 1 was not held back while the gate was held")
        self.peak_rss = max(self.peak_rss, self.peak_rss_kb(n2))
        # A block mined by node 1 while it is held: its headers announcement reaches node 2, which ignores them.
        self.mine_normal(n1, 1)
        time.sleep(2)
        assert_equal(n2.getblockchaininfo()["headers"], 0)
        assert not self.log_contains(n2, "Initial headers sync resumed with peer="), "the gate was not held"

        self.log.info("the holder disconnects: the gate is free, node 1 resumes and syncs the headers with their proofs")
        holder.peer_disconnect()
        self.wait_log(n2, "Initial headers sync resumed with peer=", "node 1 was not resumed when the gate was freed")
        self.wait_until(lambda: n2.getblockchaininfo()["headers"] == n1.getblockchaininfo()["headers"], timeout=300)
        self.peak_rss = max(self.peak_rss, self.peak_rss_kb(n2))
        self.log.info(f"node 2: peak resident set size during the sampled sync: {self.peak_rss} kB")
        self.check_proofs(n2)
        assert not self.log_contains(n2, "Misbehaving"), "node 2 misbehaved on the sync"
        assert len(n2.getpeerinfo()) >= 1, "node 1 disconnected from node 2"

        self.log.info("the proofs survive a restart of node 2")
        self.restart_node(2, extra_args=["-rest", "-debug=net", f"-minimumchainwork={chainwork}"])
        self.check_proofs(n2)

    def case_without_parameter(self):
        n0, n3 = self.nodes[0], self.nodes[3]
        self.log.info("node 3 without -minimumchainwork: the same chain syncs as before, with no gate")
        self.connect_nodes(3, 0)
        self.wait_until(lambda: n3.getblockchaininfo()["headers"] == n0.getblockchaininfo()["headers"], timeout=300)
        self.check_proofs(n3)
        assert not self.log_contains(n3, "held back with peer="), "the gate applied without the parameter"


if __name__ == "__main__":
    AuxPowPresyncTest(__file__).main()

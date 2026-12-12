#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The REDOWNLOAD buffer of mnhregtest at its limit, measured on the running node (DESIGN, merged mining, P2P).

Node 0 syncs headers from one peer. The peer's chain has CHAIN_LENGTH = 7,141 AuxPoW headers, each proof at the wire
maximum (MAX_AUXPOW_SERIALIZED_SIZE, 9,818 bytes). The node runs with -minimumchainwork at the chain's work, so it
presyncs the 7,141 headers and then redownloads them. The peer answers its first 41 getheaders (21 presync messages,
then 20 redownload messages of 357 headers) and then goes silent. The node buffers 7,140 headers, releases the first
123 (7,140 minus redownload_buffer_size) and holds the other 7,017 until its response timer ends.

The held count is what node 0 logs after its last redownload message (src/headerssync.cpp,
PopHeadersReadyForAcceptance); the released count is the node's accepted headers (getblockchaininfo); the sent count is what
the peer sent in redownload, counted where each message is sent. The test asserts held + released == sent. It prints the
resident set size of the node, idle and at its peak, and asserts that the RSS the filled buffer adds lies between its
serialized proofs and RSS_UPPER_FACTOR times the unit heap figure.
"""

import re
import subprocess
import time

from feature_mnh_auxpow import CHAIN_ID, MAGIC, chain_root, dsha, expected_index
from test_framework.messages import (
    CBlockHeader,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    ser_compact_size,
    ser_uint256,
)
from test_framework.p2p import P2PInterface
from test_framework.script import CScript, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

REDOWNLOAD_BUFFER = 7017  # redownload_buffer_size of mnhregtest (src/kernel/chainparams.cpp, CMnhRegTestParams)
PROOF_BYTES = 9818  # MAX_AUXPOW_SERIALIZED_SIZE (src/primitives/auxpow.h): the largest proof a header may carry
PROOF_COINBASE_BYTES = 8192  # MAX_AUXPOW_PARENT_COINBASE_SIZE
PROOF_PARENT_BRANCH = 17  # MAX_AUXPOW_PARENT_MERKLE_BRANCH
PROOF_CHAIN_BRANCH = 30  # MAX_AUXPOW_CHAIN_MERKLE_BRANCH
HEADERS_PER_MESSAGE = 357  # 357 entries of 9,899 bytes (header, proof, tx count) reach HEADERS_MSG_SIZE_THRESHOLD
REDOWNLOAD_MESSAGES = 20
REDOWNLOADED = HEADERS_PER_MESSAGE * REDOWNLOAD_MESSAGES  # 7,140 headers sent in REDOWNLOAD
RELEASED = REDOWNLOADED - REDOWNLOAD_BUFFER  # 123 headers leave the buffer
CHAIN_LENGTH = REDOWNLOADED + 1  # presync reaches the minimum work at its last header
PRESYNC_MESSAGES = -(-CHAIN_LENGTH // HEADERS_PER_MESSAGE)  # 21: 20 full messages, then the last header alone
GETHEADERS_ANSWERED = PRESYNC_MESSAGES + REDOWNLOAD_MESSAGES  # 41; the request after them gets no answer
BITS = 0x207FFFFF  # powLimit of mnhregtest with fPowNoRetargeting (src/kernel/chainparams.cpp)
TARGET = 0x7FFFFF << (8 * (0x20 - 3))  # the target of BITS
GENESIS_TIME = 1795478400  # nTime of the mnhregtest genesis (src/kernel/chainparams.cpp)
SPACING = 600
PARENT_VERSION = 5 | (42 << 16)  # ParentVersion(5, 42) of src/test/auxpow_tests.cpp: another chain, no AuxPoW bit
AUX_VERSION = 4 | (1 << 8) | (CHAIN_ID << 16)  # AuxVersion(4, 0x4dd1): the AuxPoW bit and the chain ID
# The line the node logs once per redownload message, with the buffer after it (src/headerssync.cpp).
HOLD_LOG = re.compile(r"redownload buffer with peer=\d+: holds (\d+) headers, released (\d+) headers at height=")
# Bytes in memory of the 7,017 headers of mnhregtest's buffer, measured by test_bitcoin (src/test/auxpow_tests.cpp,
# auxpow_redownload_buffer_worst_case_bytes). Heap, not RSS.
UNIT_HEAP_BYTES = 72874304
# The RSS a filled buffer adds is at most this many times UNIT_HEAP_BYTES. Runs of this test added 1.19 to 1.30 times that
# figure (doc/menhir/measurements/MNH-99-redownload-buffer.md): RSS also counts allocator slack from the 3.5 MB message
# buffers and the released headers. 2.0 keeps half again above the largest of them; a figure ten times too large (about 12
# to 13 times the heap figure) is far above it.
RSS_UPPER_FACTOR = 2.0


def work(target):
    """GetBlockProof: the work of a header whose target is target."""
    return (1 << 256) // (target + 1)


def coinbase_of_size(script_sig, size):
    """A coinbase whose serialization with witness is size bytes: an OP_RETURN output pads it to that size."""
    pad = 0
    for _ in range(8):
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(0, 0xFFFFFFFF), script_sig, 0xFFFFFFFF)]
        tx.vout = [CTxOut(0, CScript([OP_RETURN, bytes(pad)]))]
        got = len(tx.serialize_with_witness())
        if got == size:
            return tx
        pad += size - got
    raise AssertionError(f"no coinbase of {size} bytes")


def mine_parent_header(merkle_root, height):
    """A parent header on merkle_root whose hash meets BITS. The target is half the hash space: two tries on average."""
    header = CBlockHeader()
    header.nVersion = PARENT_VERSION
    header.hashMerkleRoot = int.from_bytes(merkle_root, "little")
    header.nTime = GENESIS_TIME + SPACING * height
    header.nBits = BITS
    while int.from_bytes(dsha(header.serialize()), "little") > TARGET:
        header.nNonce += 1
    return header


def aux_proof(aux_hash, height):
    """The AuxPoW proof of the header whose hash, in internal byte order, is aux_hash: every field at its wire maximum."""
    index = expected_index(height, CHAIN_ID, PROOF_CHAIN_BRANCH)
    chain_branch = [dsha(b"chain" + i.to_bytes(4, "little")) for i in range(PROOF_CHAIN_BRANCH)]
    root = chain_root(aux_hash, chain_branch, index)
    commitment = MAGIC + root[::-1] + (1 << PROOF_CHAIN_BRANCH).to_bytes(4, "little") + height.to_bytes(4, "little")
    coinbase = coinbase_of_size(bytes(CScript([height])) + bytes(CScript([commitment])), PROOF_COINBASE_BYTES)
    parent_branch = [dsha(b"parent" + i.to_bytes(4, "little")) for i in range(PROOF_PARENT_BRANCH)]
    parent = mine_parent_header(chain_root(dsha(coinbase.serialize_without_witness()), parent_branch, 0), height)
    proof = (coinbase.serialize_with_witness()
             + bytes(32)  # hashBlock
             + ser_compact_size(PROOF_PARENT_BRANCH) + b"".join(parent_branch) + (0).to_bytes(4, "little")
             + ser_compact_size(PROOF_CHAIN_BRANCH) + b"".join(chain_branch) + index.to_bytes(4, "little")
             + parent.serialize())
    assert_equal(len(proof), PROOF_BYTES)
    return proof


def build_chain(genesis):
    """The headers 1 to CHAIN_LENGTH on genesis (internal byte order): each as the wire carries it, with its proof, and
    the display hash of each by height. Entry 0 is the genesis, which no message carries."""
    entries = [b""]
    heights = {}
    prev = genesis
    for height in range(1, CHAIN_LENGTH + 1):
        header = CBlockHeader()
        header.nVersion = AUX_VERSION
        header.hashPrevBlock = int.from_bytes(prev, "little")
        header.nTime = GENESIS_TIME + SPACING * height
        header.nBits = BITS
        header.nNonce = height
        raw = header.serialize()
        aux_hash = dsha(raw)
        entries.append(raw + aux_proof(aux_hash, height))
        heights[aux_hash[::-1].hex()] = height
        prev = aux_hash
    return entries, heights


class RawHeaders:
    """A headers message of raw entries: each is the 80-byte header, its proof, and the tx count."""
    msgtype = b"headers"

    def __init__(self, entries):
        self.entries = entries

    def serialize(self):
        return ser_compact_size(len(self.entries)) + b"".join(self.entries)


class RedownloadFeeder(P2PInterface):
    """Serves the chain from the locator of each getheaders, in messages of HEADERS_PER_MESSAGE headers. It answers the
    first GETHEADERS_ANSWERED requests and none after them, so the node keeps its buffer and asks for more."""

    def __init__(self, entries, heights):
        super().__init__()
        self.entries = entries
        self.heights = heights
        self.requests = 0
        self.messages = []  # (first, last) height of each headers message sent, in order

    def on_getheaders(self, message):
        self.requests += 1
        if self.requests > GETHEADERS_ANSWERED:
            return
        start = 1
        for h in message.locator.vHave:
            height = self.heights.get(ser_uint256(h)[::-1].hex())
            if height is not None:
                start = height + 1
                break
        end = min(start + HEADERS_PER_MESSAGE, CHAIN_LENGTH + 1)
        self.messages.append((start, end - 1))
        self.send_without_ping(RawHeaders([self.entries[k] + b"\x00" for k in range(start, end)]))


class RedownloadBufferTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-debug=net"]]

    def rss_kb(self):
        """The resident set size of node 0, sampled now: ps reads one pid."""
        return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(self.nodes[0].process.pid)]).strip())

    def log_contains(self, text):
        with open(self.nodes[0].debug_log_path, encoding="utf-8") as f:
            return text in f.read()

    def buffer_log(self):
        """(held, released) of each redownload message node 0 logged, in order (src/headerssync.cpp)."""
        with open(self.nodes[0].debug_log_path, encoding="utf-8") as f:
            return [(int(held), int(released)) for held, released in HOLD_LOG.findall(f.read())]

    def run_test(self):
        node = self.nodes[0]
        genesis_hex = node.getblockhash(0)
        entries, heights = build_chain(bytes.fromhex(genesis_hex)[::-1])
        heights[genesis_hex] = 0
        # The genesis work plus the work of every header: presync reaches it at the last header of the chain.
        minimum_work = (CHAIN_LENGTH + 1) * work(TARGET)
        self.restart_node(0, extra_args=["-debug=net", f"-minimumchainwork={minimum_work:064x}"])
        time.sleep(1)
        rss_idle = self.rss_kb()
        feeder = node.add_p2p_connection(RedownloadFeeder(entries, heights))
        peak = rss_idle
        deadline = time.time() + 300
        while True:
            peak = max(peak, self.rss_kb())
            if feeder.requests > GETHEADERS_ANSWERED:
                break
            assert time.time() < deadline, f"the node did not hold {REDOWNLOAD_BUFFER} headers: requests={feeder.requests}"
            time.sleep(0.2)
        requests = feeder.requests
        time.sleep(3)  # the buffer and the allocator settle, and the node has accepted the headers it released
        released = node.getblockchaininfo()["headers"]  # getblockchaininfo "headers": the accepted headers, src/rpc/blockchain.cpp
        rss_full = self.rss_kb()
        peak = max(peak, rss_full)

        # Sent: the headers the peer sent in REDOWNLOAD, that is the messages after the one that carried the last header
        # of the presync chain (counted where they are sent, in RedownloadFeeder.on_getheaders).
        presync_end = [i for i, (_, last) in enumerate(feeder.messages) if last == CHAIN_LENGTH]
        assert_equal(len(presync_end), 1)
        sent = sum(last - first + 1 for first, last in feeder.messages[presync_end[0] + 1:])
        # Held and released as the node logged them: the last redownload message states the buffer after it
        # (src/headerssync.cpp, PopHeadersReadyForAcceptance), and the releases of all messages add up to the accepted headers.
        logged = self.buffer_log()
        held = logged[-1][0]
        assert_equal(sum(released_now for _, released_now in logged), released)

        assert_equal(requests, GETHEADERS_ANSWERED + 1)
        assert_equal(len(feeder.messages), GETHEADERS_ANSWERED)
        assert_equal(sent, REDOWNLOADED)
        assert_equal(held, REDOWNLOAD_BUFFER)
        assert_equal(held + released, sent)
        assert self.log_contains("Initial headers sync transition with peer="), "node 0 did not reach REDOWNLOAD"
        assert not self.log_contains("Misbehaving"), "node 0 misbehaved on the sync"

        # The RSS the filled buffer adds: at least its serialized proofs, and at most RSS_UPPER_FACTOR times the heap
        # figure of the unit test. RSS also counts allocator slack and the released headers, so it is an upper bound.
        rss_added_kb = rss_full - rss_idle
        assert rss_added_kb * 1024 >= REDOWNLOAD_BUFFER * PROOF_BYTES, (
            f"RSS added {rss_added_kb} kB, below the {REDOWNLOAD_BUFFER * PROOF_BYTES} bytes of serialized proofs held")
        assert rss_added_kb * 1024 <= RSS_UPPER_FACTOR * UNIT_HEAP_BYTES, (
            f"RSS added {rss_added_kb} kB, above {RSS_UPPER_FACTOR} x the unit heap figure of {UNIT_HEAP_BYTES} bytes")

        self.log.info(f"held {held} (node log, src/headerssync.cpp), released {released} (getblockchaininfo headers), "
                      f"sent {sent} in redownload (peer)")
        self.log.info(f"serialized proofs held: {REDOWNLOAD_BUFFER * PROOF_BYTES} bytes (lower bound on memory)")
        self.log.info(f"heap in memory, unit test: {UNIT_HEAP_BYTES} bytes, upper bound {RSS_UPPER_FACTOR} x that")
        self.log.info(f"rss kB (upper bound, includes allocator slack and released headers): idle {rss_idle}, "
                      f"peak {peak}, buffer filled {rss_full}, added {rss_added_kb}")
        self.log.info(f"bytes per held header in RSS (upper bound): {rss_added_kb * 1024 / held:.0f}")


if __name__ == "__main__":
    RedownloadBufferTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Stratum v1 bridge with an unmodified-miner-style client on mnhregtest.

The client in this file has no import from the bridge: it parses mining.notify, builds the coinbase and the header
itself, searches nonces, and takes its targets from the consensus rules (compact bits, diff-1 target).

The payout is a P2MR output whose only leaf is OP_1 (leaf version 0xc0), so a matured coinbase can be spent without a
signature. The main flow puts two such spends into the template (merkle branch of length 2).

Since every bridge of this file is started with `--fixed-payout` (fixed mode: any user name, one payout script
for every coinbase), so the cases of run unchanged; the default per-miner mode is
`feature_mnh_stratum_payout.py`.

Asserted: BIP 34 height push for heights 1 to 17 and 128 (OP_N, one-byte push, sign byte); share above the share
target; stale job after a new tip; duplicate share; ntime at mintime - 1 and curtime + 7201 (accepted at mintime and
curtime + 7200); version bit outside the negotiated mask; malformed submit; unauthorized submit; the block's coinbase
(P2MR payout, value coinbasevalue, height, witness commitment, witness reserved value) and its transactions; a block
whose coinbase the fault hook corrupts (the node's reject reason is logged verbatim); vardiff up and down; a node
restart while a bridge runs (the bridge logs the error and resumes); start-up refusals (payout type, reserved port,
difficulty, port in use, upstream regtest, unreachable node); malformed requests of each shape; the line cap and the
RSS bound; an upper-case resubmission of an accepted share; BIP 310 version bits (rolled, outside the mask,
zero bits, a connection without configure), the configure log line, a second authorize in fixed mode that changes
nothing, three stale shares (an unknown id, the previous template's job with its age, and the job of the template
before the previous one, gone with an unknown age), and an older job
of the current tip, and the omitted field on a job version with a bit inside the negotiated mask (five
parameters, the header carries job.version);: a rolled ntime under the relative stall ease is refused, and the
template drops time from mutable;: the job's ntime range tops out at the template's maxtime when the member is
present, and a template without it keeps its range. Not covered: a required version bit cleared, because
getblocktemplate returns vbrequired 0 on this tree (src/rpc/mining.cpp:1040).

MNH_STRATUM_BRIDGE_LAUNCHER replaces the interpreter line that starts the bridge (used for coverage runs only).
"""

import hashlib
import importlib.util
import io
import json
import logging
import os
import re
import select
import shlex
import socket
import struct
import subprocess
import sys
import threading
import time

from test_framework.blocktools import get_witness_script
from test_framework.messages import (
    SEQUENCE_FINAL,
    CBlock,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port, rpc_port


def dsha(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def tagged(tag, data):
    h = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(h + h + data).digest()


LEAF = bytes([0x51])  # OP_1, the only leaf of the payout tree
LEAF_VERSION = 0xC0
CONTROL = bytes([LEAF_VERSION | 1])
ROOT = tagged("TapLeaf", bytes([LEAF_VERSION, len(LEAF)]) + LEAF)
PAYOUT = bytes([0x52, 0x20]) + ROOT  # P2MR scriptPubKey: OP_2 <32-byte root>
OTHER_PAYOUT = bytes([0x52, 0x20]) + bytes(range(32))  # another P2MR script: the payout changes in one check
NULLDATA_PAYOUT = bytes.fromhex("6a0401020304")  # OP_RETURN: the node decodes it with no address
P2WPKH = bytes([0x00, 0x14]) + bytes(20)
OP_RETURN_PAYOUT = bytes.fromhex("6a0401020304")
DIFF = 4.6e-10  # share difficulty: share target ~ 1.014 * 2^255, network target ~ 2^255 on mnhregtest
DIFF1 = 0xFFFF << 208
BAND_DIFF = DIFF / 4  # the band check: a step up from here stays under the block ceiling; DIFF is 1.2 % below it
PARENT_BASE_VERSION = 1  # MNH-101 r2: the version of a standalone job's parent (bridge PARENT_BASE_VERSION, CAuxPow::Check's bits clear)
FEE = 1000
MIN_PORT_OFFSET = 1  # p2p_port(n) and rpc_port(n) indexes used here are 1 to 9 (MAX_NODES is 12); node 0 uses 0
FAULT_REASON = "auxpow-merkle-branch"  # MNH-101 r2: the fault corrupts the standalone proof, so its coinbase misses the parent's root


VERSION_MASK = 0x1FFFE000  # BIP 310 rollable bits: the mask mining.configure answers
ROLLED_BITS = 0x00A5A000  # version bits the miner rolls in a share, inside the mask
STALL_ARGS = ["-mnhasert=21600", "-mnhasertrelative=1"]  # MNH-72: the relative rule, a 6 h half-life, the stall ease
FUTURE_LIMIT = 7200  # MAX_FUTURE_BLOCK_TIME: the top of the ntime range the bridge advertises


def target_from_bits(bits):
    exponent = bits >> 24
    mantissa = bits & 0x007FFFFF
    if exponent <= 3:
        return mantissa >> (8 * (3 - exponent))
    return mantissa << (8 * (exponent - 3))


def share_target(difficulty):
    return int(DIFF1 / difficulty)


def rebuilt_version(version, bits):
    """BIP 310: the header version is the job's version outside the mask and the miner's bits inside it."""
    return (version & ~VERSION_MASK) | (bits & VERSION_MASK)


def words_reversed(data):
    return b"".join(data[i:i + 4][::-1] for i in range(0, 32, 4))


def stratum_of(display_hex):
    """Stratum prevhash of a block hash: internal byte order with every 4-byte word reversed."""
    return words_reversed(bytes.fromhex(display_hex)[::-1])


def expected_push(height):
    """BIP 34 height push: CScript() << height. OP_1..OP_16, else a minimal CScriptNum data push."""
    if 1 <= height <= 16:
        return bytes([0x50 + height])
    data = bytearray()
    n = height
    while n:
        data.append(n & 0xFF)
        n >>= 8
    if data[-1] & 0x80:
        data.append(0)
    return bytes([len(data)]) + bytes(data)


def newest_job_of_tip(client, tip, settle=0.5):
    """The newest job of client on tip. A template of the same tip can follow the first one a moment later (its curtime
    moves, and the bridge sends a clean job with the new time), which makes the first one stale: the settle reads what
    arrives in the next half second, and the newest job is the one solved."""
    prev_hex = stratum_of(tip).hex()
    client.wait_notify(lambda p: p[1] == prev_hex)
    client.settle(settle)
    return parse_notify([p for p in client.jobs if p[1] == prev_hex][-1])


def parent_scriptsig(node, block_hash):
    """The scriptSig of the filler parent's coinbase, read from the proof the node stores with the block (the
    miner's extranonces are in the parent, which is what the proof carries; the block's own coinbase is the node's)."""
    proof = bytes.fromhex(node.getblockheader(block_hash, False))[80:]
    assert_equal(proof[4], 1)  # one input, legacy serialization: version (4), count (1), outpoint (36), then the scriptSig
    length = proof[41]
    return proof[42:42 + length]


def header_for(job, e1, e2, version, ntime, nonce):
    coinbase = bytes.fromhex(job["coinb1"]) + e1 + e2 + bytes.fromhex(job["coinb2"])
    root = dsha(coinbase)
    for step in job["branch"]:
        root = dsha(root + bytes.fromhex(step))
    return (struct.pack("<I", version) + words_reversed(bytes.fromhex(job["prevhash"])) + root
            + struct.pack("<I", ntime) + struct.pack("<I", job["bits"]) + struct.pack("<I", nonce))


def search(job, e1, e2, version, ntime, want):
    for nonce in range(1 << 24):
        if want(int.from_bytes(dsha(header_for(job, e1, e2, version, ntime, nonce)), "little")):
            return nonce
    raise AssertionError("no nonce found")


def parse_notify(params):
    job_id, prevhash, coinb1, coinb2, branch, version, bits, ntime, clean = params
    return {"id": job_id, "prevhash": prevhash, "coinb1": coinb1, "coinb2": coinb2, "branch": branch,
            "version": int(version, 16), "bits": int(bits, 16), "ntime": int(ntime, 16), "clean": clean}


def spend_tx(prev_txid, value_sat):
    tx = CTransaction()
    tx.version = 2
    tx.vin = [CTxIn(COutPoint(int(prev_txid, 16), 0), b"", SEQUENCE_FINAL)]
    tx.vout = [CTxOut(value_sat - FEE, PAYOUT)]
    tx.wit.vtxinwit = [CTxInWitness()]
    tx.wit.vtxinwit[0].scriptWitness.stack = [LEAF, CONTROL]
    return tx


class StratumClient:
    """Minimal Stratum v1 miner: line-delimited JSON over TCP."""

    def __init__(self, port, timeout=180):
        # At least the longest wait a caller passes (wait_notify_after(timeout=180) in feature_mnh_stratum_cap.py): the node's
        # longpoll answers a template change about a minute after the spend, which a 60 s socket raised before (MNH-101.3, N4).
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.buf = b""  # the bytes read from the socket and not yet taken as lines
        self.next_id = 1
        self.jobs = []
        self.difficulties = []

    def readline(self):
        """The next line from the bridge with its newline; b\"\" once the bridge has closed the connection and nothing
        is left. A timeout of the socket raises, and the bytes already read stay buffered for the next call."""
        while b"\n" not in self.buf:
            data = self.sock.recv(65536)
            if not data:
                line, self.buf = self.buf, b""
                return line
            self.buf += data
        line, _, self.buf = self.buf.partition(b"\n")
        return line + b"\n"

    def settle(self, seconds):
        """Takes every line the bridge sends within the next seconds, the buffered ones too."""
        deadline = time.monotonic() + seconds
        while True:
            if b"\n" in self.buf:
                self.pump()
                continue
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([self.sock], [], [], left)[0]:
                return
            data = self.sock.recv(65536)
            if not data:
                return
            self.buf += data

    def pump(self):
        line = self.readline()
        if not line:
            raise AssertionError("the bridge closed the connection")
        msg = json.loads(line)
        if msg.get("method") == "mining.notify":
            self.jobs.append(msg["params"])
        elif msg.get("method") == "mining.set_difficulty":
            self.difficulties.append(msg["params"][0])
        return msg

    def call(self, method, params):
        request_id = self.next_id
        self.next_id += 1
        self.sock.sendall((json.dumps({"id": request_id, "method": method, "params": params}) + "\n").encode())
        while True:
            msg = self.pump()
            if msg.get("id") == request_id:
                return msg

    def wait_notify(self, want, timeout=60):
        deadline = time.monotonic() + timeout
        while True:
            matches = [p for p in self.jobs if want(p)]
            if matches:
                return matches[-1]
            if time.monotonic() > deadline:
                raise AssertionError("no matching mining.notify within %d s" % timeout)
            self.pump()

    def wait_notify_after(self, count, want, timeout=60):
        """Like wait_notify, but only the jobs received after the first count of them."""
        deadline = time.monotonic() + timeout
        while True:
            matches = [p for p in self.jobs[count:] if want(p)]
            if matches:
                return matches[-1]
            if time.monotonic() > deadline:
                raise AssertionError("no matching mining.notify within %d s" % timeout)
            self.pump()

    def wait_new_difficulty(self, count, timeout=60):
        deadline = time.monotonic() + timeout
        while len(self.difficulties) <= count:
            if time.monotonic() > deadline:
                raise AssertionError("no mining.set_difficulty after %d within %d s" % (count, timeout))
            self.pump()
        return self.difficulties[count]

    def raw(self, line):
        """Sends one raw line and returns its reply; job and difficulty messages that arrive first are skipped."""
        self.sock.sendall(line + b"\n")
        while True:
            msg = self.pump()
            if "method" not in msg:
                return msg

    def submit(self, job_id, e2, ntime, nonce, bits=None, upper=False):
        """bits is the sixth parameter, the BIP 310 version bits; None leaves the parameter out."""
        def hexstr(value):
            return value.upper() if upper else value
        params = ["tester.1", job_id, hexstr(e2.hex()), hexstr("%08x" % ntime), hexstr("%08x" % nonce)]
        if bits is not None:
            params.append(hexstr("%08x" % bits))
        return self.call("mining.submit", params)

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


def join_payout_lookups():
    """Waits for the payout lookup threads the in-process bridge has started."""
    for thread in threading.enumerate():
        if thread.name == "payout":
            thread.join(60)


def expect_reject(reply, code, message):
    assert reply.get("result") is None, reply
    assert_equal(reply["error"][0], code)
    assert_equal(reply["error"][1], message)


def rss_kb(pid):
    """Resident set size of a process in KB, read with ps (macOS and Linux)."""
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, check=True).stdout
    return int(out.strip())


class FeatureMnhStratum(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.chain = "mnhregtest"
        # Each bridge long-polls getblocktemplate and holds one RPC thread for up to a minute; the framework sets two.
        self.extra_args = [["-rpcthreads=8"]]

    def run_test(self):
        self.bridge_procs = []
        try:
            self.run_checks()
        finally:
            for proc in self.bridge_procs:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=60)

    def run_checks(self):
        self.log.info("start-up refusals, unreachable node retries")
        self.refusals()
        self.log.info("16,384-byte line read; 16,385 bytes get line too long; a 64 MiB line keeps the RSS flat")
        self.line_length()
        self.rss_bound()
        self.log.info("BIP 34 heights 2..17 and 128: block-solving shares through the bridge")
        self.bip34_heights()
        self.log.info("main bridge: subscribe, configure, authorize, two spends in the template")
        self.main_flow()
        self.log.info("corrupted-coinbase hook: a second bridge with the fault enabled; the node rejects the block")
        self.fault_block()
        self.log.info("vardiff: paced shares inside the band keep the difficulty")
        self.vardiff_band()
        self.log.info("vardiff: four fast shares raise the difficulty")
        self.vardiff_check()
        self.log.info("vardiff: idle lowers the difficulty of a quiet connection")
        self.vardiff_idle()
        self.log.info("payout address: cached per script, decoded again when the script changes, retried with backoff")
        self.payout_lookup()
        self.log.info("template without mutable: the bridge keeps time mutable")
        self.template_without_mutable()
        self.log.info("node restart while a bridge runs: the bridge logs the error and sends a new job")
        self.restart_recovers()
        self.log.info("five-parameter mining.submit: the omitted version field leaves the job version in the header")
        self.omitted_version_field()
        self.log.info("a rolled ntime under the relative stall ease: time not mutable, ntime pinned to curtime")
        self.stall_ease_ntime()
        self.log.info("the job's ntime range tops out at the template's maxtime (BIP 23) when present")
        self.maxtime_ntime()

    def cookie(self):
        return os.path.join(self.nodes[0].datadir_path, "mnhregtest", ".cookie")

    def bridge_args(self, port, extra=()):
        return ["--cookie-file", self.cookie(), "--rpc-port", str(rpc_port(0)), "--fixed-payout", "--payout-script", PAYOUT.hex(),
                "--port", str(port)] + list(extra)

    def connect(self, port, configure=True):
        client = StratumClient(port)
        e1 = bytes.fromhex(client.call("mining.subscribe", ["tester/1.0"])["result"][1])
        if configure:
            client.call("mining.configure", [["version-rolling"], {"version-rolling.mask": "ffffffff"}])
        client.call("mining.authorize", ["tester.1", "x"])
        client.wait_new_difficulty(0)
        return client, e1

    def refusals(self):
        base = ["--cookie-file", self.cookie(), "--rpc-port", str(rpc_port(0))]
        payout = ["--fixed-payout", "--payout-script", PAYOUT.hex()]
        port = str(p2p_port(MIN_PORT_OFFSET + 6))
        self.refused("p2wpkh-payout", base + ["--fixed-payout", "--payout-script", P2WPKH.hex(), "--port", port],
                     "must be a P2MR scriptPubKey")
        self.refused("op-return-payout", base + ["--fixed-payout", "--payout-script", OP_RETURN_PAYOUT.hex(), "--port", port],
                     "OP_RETURN and every other")
        self.refused("payout-not-hex", base + ["--fixed-payout", "--payout-script", "zz", "--port", port], "is not hex")
        self.refused("reserved-port", base + payout + ["--port", "47000"], "reserved for devnets")
        self.refused("zero-difficulty", base + payout + ["--port", port, "--difficulty", "0"], "must be positive")
        self.refused("zero-start-difficulty", base + payout + ["--port", port, "--start-difficulty", "0"],
                     "must be positive")
        busy_port = p2p_port(MIN_PORT_OFFSET + 7)
        busy = socket.socket()
        busy.bind(("127.0.0.1", busy_port))
        busy.listen(1)
        try:
            self.refused("port-in-use", base + payout + ["--port", str(busy_port)], "cannot listen")
        finally:
            busy.close()
        self.upstream_regtest_refused()
        self.unreachable_node_retries()

    def bip34_heights(self):
        node = self.nodes[0]
        port = p2p_port(MIN_PORT_OFFSET)
        proc, log_path = self.start_bridge("bip34", self.bridge_args(port, ["--difficulty", repr(DIFF)]))
        self.wait_log(log_path, "listening on", proc)
        # The genesis tip is older than the IBD age limit: the bridge logs it and sends no job until a block is recent.
        self.wait_log(log_path, "node in initial block download: no new job sent", proc)
        client, e1 = self.connect(port)
        e2 = bytes.fromhex("00000003")
        self.generatetodescriptor(node, 1, "raw(%s)" % PAYOUT.hex())
        for height in range(2, 18):
            self.mine_via_bridge(node, client, e1, e2, height)
        self.generatetodescriptor(node, 127 - 17, "raw(%s)" % PAYOUT.hex())
        self.mine_via_bridge(node, client, e1, e2, 128)
        client.close()
        self.wait_log(log_path, "disconnected conn=", proc)
        proc.terminate()
        proc.wait(timeout=60)

    def mine_via_bridge(self, node, client, e1, e2, height):
        tip = node.getbestblockhash()
        assert_equal(node.getblockcount() + 1, height)
        job = newest_job_of_tip(client, tip)
        net = target_from_bits(job["bits"])
        nonce = search(job, e1, e2, job["version"], job["ntime"], lambda h: h <= net)
        assert_equal(client.submit(job["id"], e2, job["ntime"], nonce, bits=0)["result"], True)
        assert_equal(node.getblockcount(), height)
        block = node.getblock(node.getbestblockhash(), 2)
        coinbase = block["tx"][0]
        assert_equal(coinbase["vin"][0]["coinbase"].startswith(expected_push(height).hex()), True)
        assert_equal(parent_scriptsig(node, node.getbestblockhash()).endswith(e1 + e2), True)  # MNH-101 r2: in the parent
        assert_equal(coinbase["vout"][0]["scriptPubKey"]["hex"], PAYOUT.hex())

    def main_flow(self):
        node = self.nodes[0]
        spend_txids = self.send_spends(node)
        port = p2p_port(MIN_PORT_OFFSET)
        proc, log_path = self.start_bridge("main", self.bridge_args(port, ["--difficulty", repr(DIFF),
                                                                           "--stats-json", self.stats_path()]))
        self.wait_log(log_path, "listening on", proc)
        client = StratumClient(port)
        subscribed = client.call("mining.subscribe", ["tester/1.0"])["result"]
        e1 = bytes.fromhex(subscribed[1])
        assert_equal(len(e1), 4)
        assert_equal(subscribed[2], 4)
        configured = client.call("mining.configure", [["version-rolling"],
                                                      {"version-rolling.mask": "ffffffff",
                                                       "version-rolling.min-bit-count": 2}])["result"]
        assert_equal(configured["version-rolling"], True)
        assert_equal(configured["version-rolling.mask"], "1fffe000")
        assert_equal(client.call("mining.authorize", ["tester.1", "x"])["result"], True)
        client.wait_new_difficulty(0)
        client.wait_notify(lambda p: True)  # the first job arrived, so no later one can be this authorize's
        jobs_seen = len(client.jobs)
        assert_equal(client.call("mining.authorize", ["tester.1", "x"])["result"], True)  # fixed mode: a second
        client.call("mining.suggest_difficulty", [1])  # authorize changes nothing; this round trip on the same
        assert_equal(len(client.jobs), jobs_seen)  # connection would have queued the job after the reply first
        e2 = bytes.fromhex("00000001")

        self.log.info("protocol edges: unknown method, malformed line, empty line, suggest_difficulty")
        expect_reject(client.call("mining.nonsense", []), 20, "method not supported")
        client.sock.sendall(b"not json\n")
        expect_reject(client.pump(), 20, "malformed JSON")
        client.sock.sendall(b"\n")
        assert_equal(client.call("mining.suggest_difficulty", [1])["result"], True)
        expect_reject(client.call("mining.submit", ["tester.1", "1", "00", "00000000", "00000000"]), 20,
                      "malformed mining.submit")
        self.malformed_requests(client)
        reset = socket.create_connection(("127.0.0.1", port))
        reset.sendall(b'{"id": 1, "method": "mining.sub')
        reset.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        reset.close()
        self.log.info("submit before authorize, and an unknown configure extension")
        unauthorized = StratumClient(port)
        assert_equal(unauthorized.call("mining.configure", [["foo"], {}])["result"], {"foo": False})
        expect_reject(unauthorized.call("mining.submit", ["x", "1", "00000001", "00000000", "00000000"]), 24,
                      "Unauthorized worker")
        unauthorized.close()

        # MNH-101 r2: the parent carries no mempool transactions (its merkle root is its coinbase). The first job of the tip
        # is built after the spends reached the mempool, so its Menhir block holds them.
        tip = node.getbestblockhash()
        job = newest_job_of_tip(client, tip)
        height = node.getblockcount() + 1
        assert_equal(stratum_of(tip).hex(), job["prevhash"])
        template = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(template["height"], height)
        # MNH-101 r2: the job's Menhir block is createauxblock's, built without the template cooldown; getblocktemplate may
        # return a copy from before the spends. Its coinbase value, read before the third spend, is the one the block pays.
        template["coinbasevalue"] = node.createauxblock(node.decodescript(PAYOUT.hex())["address"])["coinbasevalue"]
        net = target_from_bits(job["bits"])
        share = share_target(DIFF)
        self.check_rejections_and_accepts(client, job, e1, e2, net, share, template)
        self.wait_log(log_path, "configure conn=1 extensions=version-rolling requested_mask=ffffffff "
                      "returned_mask=1fffe000 min_bit_count=2", proc)
        self.wait_log_re(log_path, r"configure conn=\d+ extensions=foo requested_mask=- returned_mask=- "
                         r"min_bit_count=-", proc)

        self.log.info("an older job of the current tip: a third spend changes the template, so the tip gets a newer "
                      "job with clean=false, and a share on the older job is still accepted")
        received = len(client.jobs)
        client.sock.settimeout(180)  # a template change reaches the miner a minute after the node's longpoll began
        self.send_third_spend(node)
        newer = parse_notify(client.wait_notify_after(
            received, lambda p: p[0] != job["id"] and p[1] == job["prevhash"], timeout=180))
        client.sock.settimeout(60)
        assert_equal(newer["clean"], False)
        older_e2 = bytes.fromhex("00000006")
        nonce = search(job, e1, older_e2, job["version"], job["ntime"], lambda h: net < h <= share)
        assert_equal(client.submit(job["id"], older_e2, job["ntime"], nonce, bits=0)["result"], True)

        self.log.info("a connection that never configured: version bits are refused, zero bits accepted")
        plain, plain_e1 = self.connect(port, configure=False)
        plain_job = parse_notify(plain.wait_notify(lambda p: True))
        assert_equal(plain_job["id"], newer["id"])
        plain_e2 = bytes.fromhex("00000007")
        nonce = search(plain_job, plain_e1, plain_e2, plain_job["version"], plain_job["ntime"],
                       lambda h: net < h <= share)
        expect_reject(plain.submit(plain_job["id"], plain_e2, plain_job["ntime"], nonce, bits=ROLLED_BITS), 20,
                      "version outside negotiated mask")
        self.wait_log(log_path, "reason=version outside negotiated mask bits=%08x vmask=00000000 job_version=%08x"
                      % (ROLLED_BITS, plain_job["version"]), proc)
        assert_equal(plain.submit(plain_job["id"], plain_e2, plain_job["ntime"], nonce, bits=0)["result"], True)
        plain.close()

        self.log.info("block-solving share on the older job with rolled bits: the node accepts the block, and its "
                      "header carries the rebuilt version (getblockheader)")
        rolled = rebuilt_version(job["version"], ROLLED_BITS)
        nonce = search(job, e1, e2, rolled, job["ntime"], lambda h: h <= net)
        assert_equal(client.submit(job["id"], e2, job["ntime"], nonce, bits=ROLLED_BITS)["result"], True)
        block_hash = node.getbestblockhash()
        self.check_block(node, block_hash, e1, e2, template, spend_txids, height, rolled)
        self.wait_log(log_path, "block accepted height=%d hash=%s submitauxblock=null" % (height, block_hash), proc)

        self.log.info("stale jobs after the new tip: code 21, counted as stale and not as rejected; the previous "
                      "template's job is still in the table and logs its age, the template before it is gone")
        old_prev = job["prevhash"]
        new_job = parse_notify(client.wait_notify(lambda p: p[8] is True and p[1] != old_prev))
        assert_equal(new_job["prevhash"] != job["prevhash"], True)
        expect_reject(client.submit("ff", e2, job["ntime"], 0, bits=0), 21, "Job not found (stale)")
        self.wait_log_re(log_path, r"share stale conn=\d+ job=ff seconds_since_retired=unknown", proc)
        expect_reject(client.submit(newer["id"], e2, newer["ntime"], 0, bits=0), 21, "Job not found (stale)")
        self.wait_log_re(log_path, r"share stale conn=\d+ job=%s seconds_since_retired=\d+\.\d" % newer["id"], proc)
        expect_reject(client.submit(job["id"], e2, job["ntime"], 0, bits=0), 21, "Job not found (stale)")
        self.wait_log_re(log_path, r"share stale conn=\d+ job=%s seconds_since_retired=unknown" % job["id"], proc)
        self.wait_stats(self.stats_path(), lambda s: any(c["shares_stale"] == 3 for c in s["connections"]))
        client.close()
        self.wait_log(log_path, "disconnected conn=", proc)
        proc.terminate()
        proc.wait(timeout=60)
        self.check_stats(self.stats_path())
        with open(log_path, encoding="utf-8") as f:
            assert "Traceback" not in f.read()

    def check_rejections_and_accepts(self, client, job, e1, e2, net, share, template):
        jid = job["id"]
        ntime = job["ntime"]
        version = job["version"]
        above = search(job, e1, e2, version, ntime, lambda h: h > share)
        self.log.info("share above the share target")
        expect_reject(client.submit(jid, e2, ntime, above, bits=0), 23, "Low difficulty share")

        self.log.info("share at the share target, not a block: accepted; the same share again: duplicate")
        ok = search(job, e1, e2, version, ntime, lambda h: net < h <= share)
        assert_equal(client.submit(jid, e2, ntime, ok, bits=0)["result"], True)
        expect_reject(client.submit(jid, e2, ntime, ok, bits=0), 22, "Duplicate share")
        self.check_case_duplicate(client, job, e1, net, share)

        self.log.info("ntime at mintime - 1 and curtime + 7201 rejected; mintime and curtime + 7200 accepted")
        mintime = template["mintime"]
        expect_reject(client.submit(jid, e2, mintime - 1, 0, bits=0), 20, "ntime out of range")
        expect_reject(client.submit(jid, e2, ntime + 7201, 0, bits=0), 20, "ntime out of range")
        # The edges use a second extranonce2 (MNH-101 r2): blocks mined within one second make mintime equal curtime, and then
        # the share at curtime above and the one at mintime would be the same header and the same share key.
        e2_edge = bytes.fromhex("00000002")
        for edge in (mintime, ntime + 7200):
            nonce = search(job, e1, e2_edge, version, edge, lambda h: net < h <= share)
            assert_equal(client.submit(jid, e2_edge, edge, nonce, bits=0)["result"], True)

        self.log.info("version bits outside the negotiated mask: bit 0, and the job's bit 29 that the miner cannot "
                      "roll: rejected; bits inside the mask: rolled into the header")
        expect_reject(client.submit(jid, e2, ntime, 0, bits=0x1), 20, "version outside negotiated mask")
        expect_reject(client.submit(jid, e2, ntime, 0, bits=version), 20, "version outside negotiated mask")
        rolled_bits = 1 << 13
        rolled = rebuilt_version(version, rolled_bits)
        nonce = search(job, e1, e2, rolled, ntime, lambda h: net < h <= share)
        assert_equal(client.submit(jid, e2, ntime, nonce, bits=rolled_bits)["result"], True)
        self.log.info("share without the version field: the job's version is used")
        nonce = search(job, e1, e2, version, ntime + 1, lambda h: net < h <= share)
        assert_equal(client.submit(jid, e2, ntime + 1, nonce)["result"], True)

    def malformed_requests(self, client):
        """Decoded lines that are not valid requests: malformed request with the request's id, connection open."""
        def request(request_id, method, params):
            return json.dumps({"id": request_id, "method": method, "params": params}).encode()

        def configure(request_id, options):
            return request(request_id, "mining.configure", [["version-rolling"], options])

        cases = [
            (b"123", None),
            (b"null", None),
            (b"[1,2]", None),
            (request(21, "mining.authorize", {"user": "x"}), 21),
            (request(22, "mining.authorize", "tester.1"), 22),
            (request(23, "mining.authorize", []), 23),
            (request(24, "mining.submit", [1]), 24),
            (request(25, "mining.submit", ["tester.1", ["1"], "00000001", "00000000", "00000000"]), 25),
            (request(26, "mining.configure", "version-rolling"), 26),
            (request(27, "mining.configure", [["version-rolling"], "mask"]), 27),
            (configure(28, {"version-rolling.mask": "zzzzzzzz"}), 28),
            (configure(29, {"version-rolling.mask": "1ffffffff"}), 29),
            (configure(30, {"version-rolling.mask": 5}), 30),
            (request(31, "mining.configure", [[["version-rolling"]], {}]), 31),
        ]
        for line, request_id in cases:
            reply = client.raw(line)
            assert_equal(reply["id"], request_id)
            expect_reject(reply, 20, "malformed request")
            assert_equal(client.call("mining.suggest_difficulty", [1])["result"], True)

    def check_case_duplicate(self, client, job, e1, net, share):
        """The same share resent with upper-case hex is a duplicate: the key is the parsed values, not the strings."""
        e2 = bytes.fromhex("0000000b")  # a letter in the hex, so the upper-case form differs from the lower-case one
        jid, ntime, version = job["id"], job["ntime"], job["version"]
        nonce = search(job, e1, e2, version, ntime, lambda h: net < h <= share)
        assert_equal(client.submit(jid, e2, ntime, nonce, bits=0)["result"], True)
        expect_reject(client.submit(jid, e2, ntime, nonce, bits=0, upper=True), 22, "Duplicate share")

    def line_length(self):
        """16,384 payload bytes are read and answered, LF or CRLF; 16,385 get line too long and EOF; the next
        connection works. The cap counts the payload without its terminator."""
        port = p2p_port(MIN_PORT_OFFSET + 9)
        proc, log_path = self.start_bridge("lines", self.bridge_args(port, ["--difficulty", repr(DIFF)]))
        self.wait_log(log_path, "listening on", proc)
        client = StratumClient(port)
        expect_reject(client.raw(b"x" * 16384), 20, "malformed JSON")
        expect_reject(client.raw(b"x" * 16384 + b"\r"), 20, "malformed JSON")  # CRLF: the CR is not payload
        assert_equal(client.call("mining.suggest_difficulty", [1])["result"], True)
        client.sock.sendall(b"x" * 16385 + b"\n")
        reply = client.pump()
        assert_equal(reply["id"], None)
        expect_reject(reply, 20, "line too long")
        assert_equal(client.readline(), b"")
        client.close()
        crlf = StratumClient(port)
        crlf.sock.sendall(b"x" * 16385 + b"\r\n")
        reply = crlf.pump()
        assert_equal(reply["id"], None)
        expect_reject(reply, 20, "line too long")
        assert_equal(crlf.readline(), b"")
        crlf.close()
        follow = StratumClient(port)
        assert_equal(len(follow.call("mining.subscribe", ["tester/1.0"])["result"][1]), 8)
        follow.close()
        self.wait_log(log_path, "disconnected conn=", proc)
        proc.terminate()
        proc.wait(timeout=60)

    def rss_bound(self):
        """A 64 MiB line without a newline does not grow the bridge's memory: the length cap ends the read first."""
        port = p2p_port(MIN_PORT_OFFSET + 10)
        proc, log_path = self.start_bridge("rss", self.bridge_args(port, ["--difficulty", repr(DIFF)]))
        self.wait_log(log_path, "listening on", proc)
        before = rss_kb(proc.pid)
        sock = socket.create_connection(("127.0.0.1", port), timeout=60)
        try:
            sock.sendall(b"x" * (64 << 20))
        except OSError:  # the bridge closed the connection at the length cap
            pass
        finally:
            sock.close()
        time.sleep(1)
        after = rss_kb(proc.pid)
        self.log.info("bridge RSS %d KB before, %d KB after a 64 MiB line", before, after)
        assert after - before <= 8 * 1024, (before, after)
        follow = StratumClient(port)
        assert_equal(len(follow.call("mining.subscribe", ["tester/1.0"])["result"][1]), 8)
        follow.close()
        self.wait_log(log_path, "disconnected conn=", proc)
        proc.terminate()
        proc.wait(timeout=60)

    def send_spends(self, node):
        txids = []
        for height in (1, 2):
            block = node.getblock(node.getblockhash(height), 2)
            value_sat = round(block["tx"][0]["vout"][0]["value"] * 100000000)
            tx = spend_tx(block["tx"][0]["txid"], value_sat)
            txids.append(node.sendrawtransaction(tx.serialize().hex()))
        assert_equal(sorted(node.getrawmempool()), sorted(txids))
        return txids

    def check_block(self, node, block_hash, e1, e2, template, spend_txids, height, version):
        block = node.getblock(block_hash, 2)
        assert_equal(block["height"], height)
        assert_equal(len(block["tx"]), 1 + len(spend_txids))
        assert_equal(sorted(tx["txid"] for tx in block["tx"][1:]), sorted(spend_txids))
        coinbase = block["tx"][0]
        out0 = coinbase["vout"][0]
        assert_equal(out0["scriptPubKey"]["hex"], PAYOUT.hex())
        assert_equal(round(out0["value"] * 100000000), template["coinbasevalue"])
        out1 = coinbase["vout"][1]
        # The commitment of the block's own transactions: getblocktemplate's can be a copy from before the spends (MNH-101 r2).
        raw_block = CBlock()
        raw_block.deserialize(io.BytesIO(bytes.fromhex(node.getblock(block_hash, 0))))
        assert_equal(out1["scriptPubKey"]["hex"], get_witness_script(raw_block.calc_witness_merkle_root(), 0).hex())
        assert_equal(round(out1["value"] * 100000000), 0)
        script_sig = coinbase["vin"][0]["coinbase"]
        assert_equal(script_sig.startswith(expected_push(height).hex()), True)
        assert_equal(parent_scriptsig(node, block_hash).endswith(e1 + e2), True)  # MNH-101 r2: in the parent
        assert_equal(coinbase["vin"][0]["txinwitness"], ["00" * 32])
        # The Menhir block keeps its own version, with the AuxPoW bit and this chain's ID; the rolled bits went to the parent
        # (MNH-101 r2), so the version argument is not the block's version.
        block_version = node.getblockheader(block_hash)["version"] & 0xFFFFFFFF
        assert_equal(block_version >> 16, 0x4DD1)  # mnhregtest's AuxPoW chain ID (src/kernel/chainparams.cpp)
        assert_equal((block_version >> 8) & 1, 1)

    def fault_block(self):
        node = self.nodes[0]
        port = p2p_port(MIN_PORT_OFFSET + 1)
        proc, log_path = self.start_bridge("fault", self.bridge_args(port, ["--difficulty", repr(DIFF)]),
                                           env={"MNH_STRATUM_FAULT": "corrupt-aux-proof"})
        self.wait_log(log_path, "listening on", proc)
        client, e1 = self.connect(port)
        e2 = bytes.fromhex("00000004")
        job = parse_notify(client.wait_notify(lambda p: True))
        tip_before = node.getbestblockhash()
        net = target_from_bits(job["bits"])
        nonce = search(job, e1, e2, job["version"], job["ntime"], lambda h: h <= net)
        expect_reject(client.submit(job["id"], e2, job["ntime"], nonce, bits=0), 20,
                      "block rejected by the node")
        self.wait_log(log_path, 'submitauxblock="%s"' % FAULT_REASON, proc)
        assert_equal(node.getbestblockhash(), tip_before)
        client.close()
        self.wait_log(log_path, "disconnected conn=", proc)
        proc.terminate()
        proc.wait(timeout=60)

    def vardiff_band(self):
        port = p2p_port(MIN_PORT_OFFSET + 2)
        # The share times are injected, so vardiff measures exactly the rate of these stamps, not the wall clock's. Shares
        # 1 to 4 are 10 ms apart, 100 per second: the target rate, inside the band. Shares 5 to 9 are 2.5 ms apart: at the
        # ninth, the window runs at 2.15 times the target, outside the band, and the step raises the difficulty by that.
        stamps = [0.01, 0.02, 0.03, 0.04, 0.0425, 0.045, 0.0475, 0.05, 0.0525]
        proc, log_path = self.start_bridge(
            "vardiff-band", self.bridge_args(port, ["--start-difficulty", repr(BAND_DIFF), "--share-rate", "100"]),
            env={"MNH_STRATUM_TEST_SHARE_TIMES": ",".join(repr(t) for t in stamps)})
        self.wait_log(log_path, "listening on", proc)
        client, e1 = self.connect(port)
        job = parse_notify(client.wait_notify(lambda p: True))
        net = target_from_bits(job["bits"])
        share = share_target(BAND_DIFF)
        e2 = bytes.fromhex("00000005")
        nonces = [search(job, e1, e2, job["version"], job["ntime"] + i, lambda h: net < h <= share)
                  for i in range(len(stamps))]
        count = len(client.difficulties)
        for i, nonce in enumerate(nonces):
            assert_equal(client.submit(job["id"], e2, job["ntime"] + i, nonce, bits=0)["result"], True)
            if i == 4:
                # The reply to share 5 comes after the vardiff pass of shares 1 to 4: none of them moved the difficulty.
                assert_equal(len(client.difficulties), count)
        raised = client.wait_new_difficulty(count, timeout=30)
        assert BAND_DIFF * 2 < raised <= BAND_DIFF * 4, (raised, BAND_DIFF)
        assert_equal(len(client.difficulties), count + 1)
        self.log.info("vardiff stepped from %g to %g on the injected rate", BAND_DIFF, raised)
        client.close()
        self.wait_log(log_path, "disconnected conn=1", proc)
        proc.terminate()
        proc.wait(timeout=60)

    def vardiff_check(self):
        port = p2p_port(MIN_PORT_OFFSET + 2)
        vardiff_stats = os.path.join(self.options.tmpdir, "vardiff-stats.json")
        # The four burst shares carry injected times (MNH_STRATUM_TEST_SHARE_TIMES), so the raise is measured on the
        # stamps, not the wall clock: a host under load cannot stretch the burst into a low measured rate, which once
        # quartered the difficulty and failed here with "assert raised > DIFF (1.15e-10)" (MNH-113.2). The hook also
        # turns the idle decay off; vardiff_idle covers the idle lowering on the wall clock.
        stamps = [0.001, 0.002, 0.003, 0.004]
        proc, log_path = self.start_bridge("vardiff", self.bridge_args(port, ["--start-difficulty", repr(DIFF),
                                                                              "--share-rate", "100", "--stats-json",
                                                                              vardiff_stats]),
                                           env={"MNH_STRATUM_TEST_SHARE_TIMES": ",".join(repr(t) for t in stamps)})
        self.wait_log(log_path, "listening on", proc)
        client, e1 = self.connect(port)
        job = parse_notify(client.wait_notify(lambda p: True))
        net = target_from_bits(job["bits"])
        share = share_target(DIFF)
        e2 = bytes.fromhex("00000002")
        nonces = [search(job, e1, e2, job["version"], job["ntime"] + i, lambda h: net < h <= share) for i in range(24)]
        count = len(client.difficulties)
        for i, nonce in enumerate(nonces[:4]):  # searched first; the stamps make the burst for the vardiff window
            assert_equal(client.submit(job["id"], e2, job["ntime"] + i, nonce, bits=0)["result"], True)
        raised = client.wait_new_difficulty(count, timeout=30)
        assert raised > DIFF, raised
        self.log.info("vardiff raised the difficulty from %g to %g", DIFF, raised)
        for i, nonce in enumerate(nonces[4:], start=4):
            assert_equal(client.submit(job["id"], e2, job["ntime"] + i, nonce, bits=0)["result"], True)
        assert_equal(len(client.difficulties), count + 1)
        stats = self.wait_stats(vardiff_stats, lambda data: data["totals"]["shares_accepted"] == 24)
        assert_equal(stats["connections"][0]["shares_accepted"], 24)
        client.close()
        self.wait_log(log_path, "disconnected conn=", proc)
        proc.terminate()
        proc.wait(timeout=60)

        # A configured start above the block difficulty is capped before the first job.
        proc, log_path = self.start_bridge("vardiff-ceiling", self.bridge_args(port, ["--start-difficulty", "1",
                                                                                      "--share-rate", "0.1"]))
        self.wait_log(log_path, "listening on", proc)
        with open(log_path, encoding="utf-8") as f:
            start_lines = [line for line in f if "listening on" in line]
        assert_equal(len(start_lines), 1)
        # The start line states the effective difficulty after the block ceiling, with the configured one beside it.
        assert "configured=1" in start_lines[0], start_lines[0]
        effective = float(re.search(r"vardiff from ([0-9.e+-]+)", start_lines[0]).group(1))
        client, _ = self.connect(port)
        job = parse_notify(client.wait_notify(lambda p: True))
        ceiling = DIFF1 / target_from_bits(job["bits"])
        assert client.difficulties[-1] <= ceiling, (client.difficulties[-1], ceiling)
        assert abs(effective - ceiling) <= ceiling * 1e-5, (effective, ceiling, start_lines[0])
        with open(log_path, encoding="utf-8") as f:
            capped = [line for line in f if "start difficulty capped" in line]
        assert_equal(len(capped), 1)
        assert "configured=1 " in capped[0], capped[0]
        client.close()
        self.wait_log(log_path, "disconnected conn=", proc)
        proc.terminate()
        proc.wait(timeout=60)

    def vardiff_idle(self):
        # The idle decay of a quiet connection, on the wall clock: no injected times here (the hook turns the idle
        # decay off), and this phase waits passively for the bridge's own clock, which a loaded host cannot disturb —
        # every wait below is a read of what the bridge sends on its own ticker.
        port = p2p_port(MIN_PORT_OFFSET + 2)
        proc, log_path = self.start_bridge("vardiff-idle", self.bridge_args(port, ["--start-difficulty", repr(DIFF),
                                                                                   "--share-rate", "100"]))
        self.wait_log(log_path, "listening on", proc)
        client, e1 = self.connect(port)
        job = parse_notify(client.wait_notify(lambda p: True))
        net = target_from_bits(job["bits"])
        share = share_target(DIFF)
        e2 = bytes.fromhex("00000007")
        nonce = search(job, e1, e2, job["version"], job["ntime"], lambda h: net < h <= share)
        count = len(client.difficulties)
        assert_equal(client.submit(job["id"], e2, job["ntime"], nonce, bits=0)["result"], True)
        lowered = client.wait_new_difficulty(count, timeout=60)
        assert lowered == DIFF / 4, (lowered, DIFF)
        self.log.info("vardiff lowered it to %g after idle", lowered)
        client.close()
        self.wait_log(log_path, "disconnected conn=", proc)
        proc.terminate()
        proc.wait(timeout=60)

    def template_without_mutable(self):
        """, AUD-20261204-9: a template without the mutable list is the upstream shape: the bridge keeps time mutable and its ntime
        range is [mintime, curtime + 7200]. The node's own template, with the member taken out, is the input: the bridge reads
        a real template. Runs in this process."""
        spec = importlib.util.spec_from_file_location(
            "stratum_bridge", os.path.join(self.config["environment"]["SRCDIR"], "contrib", "menhir", "stratum_bridge.py"))
        bridge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bridge)
        node = self.nodes[0]
        node.setmocktime(node.getblockheader(node.getbestblockhash())["time"] + 600)
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        assert "time" in tmpl["mutable"], tmpl["mutable"]
        del tmpl["mutable"]
        assert tmpl["curtime"] > tmpl["mintime"], tmpl
        job = bridge.Job("00", tmpl, PAYOUT)
        assert_equal(job.ntime_pinned, False)
        top = tmpl["curtime"] + bridge.FUTURE_LIMIT
        if "maxtime" in tmpl:
            top = min(top, tmpl["maxtime"])
        assert_equal(job.ntime_range, (tmpl["mintime"], top))
        node.setmocktime(0)

    def payout_lookup(self):
        """The bridge's payout address is decoded by the node, cached per script and decoded again when the script
        changes. Runs in this process against the real node; the bridge is loaded from the source tree."""
        spec = importlib.util.spec_from_file_location(
            "stratum_bridge", os.path.join(self.config["environment"]["SRCDIR"], "contrib", "menhir", "stratum_bridge.py"))
        bridge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bridge)
        # The bridge logs its warnings (no address, RPC error) through its logger: stderr would fail this test, so stdout.
        bridge.log.propagate = False
        bridge.log.addHandler(logging.StreamHandler(sys.stdout))
        node = self.nodes[0]
        args = bridge.parse_args(self.bridge_args(0, ["--stats-json", os.path.join(self.options.tmpdir, "payout.json")]))
        instance = bridge.Bridge(args, PAYOUT)
        instance.lookup_payout(PAYOUT)
        assert_equal(instance.stats()["payout_address"], node.decodescript(PAYOUT.hex())["address"])
        assert_equal(instance.payout_failures, 0)
        instance.start_payout_lookup(time.monotonic())  # cached: no lookup starts
        assert not instance.payout_busy
        # Another script: the stats show no address for it until its own lookup succeeds.
        instance.payout = OTHER_PAYOUT
        assert instance.stats()["payout_address"] is None
        instance.lookup_payout(OTHER_PAYOUT)
        assert_equal(instance.stats()["payout_address"], node.decodescript(OTHER_PAYOUT.hex())["address"])
        # The node answers with no address for an OP_RETURN script: the lookup fails, and the retry is due 1 s after
        # that failure, then 2 s after the second one.
        instance.payout = NULLDATA_PAYOUT
        instance.lookup_payout(NULLDATA_PAYOUT)
        assert instance.stats()["payout_address"] is None
        assert_equal(instance.payout_failures, 1)
        due = instance.payout_retry_at
        assert 0 < due - time.monotonic() <= 1.0, due - time.monotonic()
        instance.start_payout_lookup(due - 0.5)  # not due yet
        assert not instance.payout_busy
        instance.start_payout_lookup(due)
        join_payout_lookups()
        assert_equal(instance.payout_failures, 2)
        assert 0 < instance.payout_retry_at - time.monotonic() <= 2.0, instance.payout_retry_at - time.monotonic()

    def restart_recovers(self):
        port = p2p_port(MIN_PORT_OFFSET + 8)
        proc, log_path = self.start_bridge("restart", self.bridge_args(port, ["--difficulty", repr(DIFF)]))
        self.wait_log(log_path, "listening on", proc)
        client, _ = self.connect(port)
        old = client.wait_notify(lambda p: True)[0]
        idle = StratumClient(port)
        idle.call("mining.subscribe", ["idle/1.0"])  # subscribed, never authorized: no job is sent to it
        self.restart_node(0)
        self.wait_log(log_path, "node error", proc)
        new = client.wait_notify(lambda p: p[0] != old, timeout=120)
        assert new[0] != old
        idle.close()
        client.close()
        self.wait_log(log_path, "disconnected conn=", proc)
        proc.terminate()
        proc.wait(timeout=60)

    def omitted_version_field(self):
        """mining.submit with five parameters (no version field): the header the bridge submits carries job.version,
        and the block is accepted. Standalone the job's version is the parent's base version, PARENT_BASE_VERSION,
        and the Menhir block's own version is the node's: the header of the share is the parent, which the node stores with
        the block as its proof, so that is the version checked (getblockheader hex, last 80 bytes)."""
        node = self.nodes[0]
        port = p2p_port(MIN_PORT_OFFSET)
        proc, log_path = self.start_bridge("omit-field", self.bridge_args(port, ["--difficulty", repr(DIFF)]))
        self.wait_log(log_path, "listening on", proc)
        client, e1 = self.connect(port)
        e2 = bytes.fromhex("00000009")
        job = parse_notify(client.wait_notify(lambda p: True))
        assert_equal(job["version"], PARENT_BASE_VERSION)
        self.log.info("share without the version field on job version %08x: the job version is used" % job["version"])
        net = target_from_bits(job["bits"])
        tip_before = node.getbestblockhash()
        height = node.getblockcount() + 1
        nonce = search(job, e1, e2, job["version"], job["ntime"], lambda h: h <= net)
        assert_equal(client.submit(job["id"], e2, job["ntime"], nonce)["result"], True)
        block_hash = node.getbestblockhash()
        assert block_hash != tip_before, "the block of the share without a version field was not accepted"
        assert_equal(node.getblockcount(), height)
        parent_header = bytes.fromhex(node.getblockheader(block_hash, False))[-80:]
        assert_equal(struct.unpack("<I", parent_header[:4])[0], job["version"])
        self.wait_log(log_path, "submitauxblock=null", proc)
        client.close()
        self.wait_log(log_path, "disconnected conn=", proc)
        proc.terminate()
        proc.wait(timeout=60)

    def stall_ease_ntime(self):
        """Under the relative stall ease the bits of a candidate depend on its own time, and a
        Stratum v1 job fixes nBits. The template then leaves "time" out of mutable and the bridge pins the share's ntime
        to curtime, so a rolled block is refused before any submitblock. The same case runs on a chain without the
        relative rule, where the bits do not depend on the time and the rolled block is accepted."""
        node = self.nodes[0]
        assert_equal(node.getblocktemplate({"rules": ["segwit"]})["mutable"], ["time", "transactions", "prevblock"])
        self.rolled_ntime_case(node, relative=False)
        self.log.info("a fresh chain with -mnhasert=21600 -mnhasertrelative=1; 40 blocks one second apart")
        self.stop_node(0)
        self.cleanup_folder(node.chain_path)
        self.start_node(0, extra_args=self.extra_args[0] + STALL_ARGS)
        node = self.nodes[0]
        parent_time = self.mine_stall_chain(node)
        node.setmocktime(parent_time + 18000)  # 18,000 s past the high-water clock of the parent: the ease is active
        self.rolled_ntime_case(node, relative=True)
        # The advertised range [mintime, curtime + 7200] reaches the ease once curtime + 7200 is past m(P) + 14400.
        tip_time = node.getblockheader(node.getbestblockhash())["time"]
        flat = ["time", "transactions", "prevblock"]
        eased = ["transactions", "prevblock"]
        for offset, want in ((600, flat), (FUTURE_LIMIT, flat), (FUTURE_LIMIT + 1, eased), (18000, eased)):
            node.setmocktime(tip_time + offset)
            tmpl = node.getblocktemplate({"rules": ["segwit"]})
            assert_equal(tmpl["curtime"], tip_time + offset)
            assert_equal(tmpl["mutable"], want)

    def maxtime_ntime(self):
        """A template of a chain with the relative rule carries maxtime (BIP 23), the last
        time that keeps its bits, and the job's ntime range tops out there whenever the member is present. On a mutable
        template the node's maxtime is exactly curtime + 7200 (keeps the ease out of the whole range), so the
        member that moves a range down can only be shown with a maxtime below that: the node never serves one while
        time is mutable, and the range follows the member anyway. A template without the member (an upstream chain,
         item 3) keeps its range."""
        node = self.nodes[0]
        # A tip of its own, then the clock 600 s after it: time mutable again (the case of stall_ease_ntime is under
        # the ease, and getblocktemplate never moves a template's time backwards).
        self.generatetodescriptor(node, 1, "raw(6a)")
        tip_time = node.getblockheader(node.getbestblockhash())["time"]
        node.setmocktime(tip_time + 600)
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(tmpl["curtime"], tip_time + 600)
        assert "time" in tmpl["mutable"], tmpl["mutable"]
        assert_equal(tmpl["maxtime"], tmpl["curtime"] + FUTURE_LIMIT)
        spec = importlib.util.spec_from_file_location(
            "stratum_bridge", os.path.join(self.config["environment"]["SRCDIR"], "contrib", "menhir", "stratum_bridge.py"))
        bridge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bridge)
        job = bridge.Job("mnh80-full", tmpl, PAYOUT)
        assert_equal(job.ntime_range, (tmpl["mintime"], min(tmpl["curtime"] + FUTURE_LIMIT, tmpl["maxtime"])))
        # A maxtime below the roll range drives the range down whenever the member is present: a share past it never
        # reaches submitblock (the mutation of MNH-80 item 5: the bridge ignoring maxtime leaves the range up to
        # curtime + 7200).
        capped = dict(tmpl)
        capped["maxtime"] = tmpl["curtime"] + 60
        job = bridge.Job("mnh80-capped", capped, PAYOUT)
        assert_equal(job.ntime_range, (tmpl["mintime"], tmpl["curtime"] + 60))
        # A template without the member is the upstream shape: the range it has today, unchanged.
        upstream = dict(tmpl)
        del upstream["maxtime"]
        job = bridge.Job("mnh80-no-member", upstream, PAYOUT)
        assert_equal(job.ntime_range, (tmpl["mintime"], tmpl["curtime"] + FUTURE_LIMIT))

    def mine_stall_chain(self, node):
        """Forty blocks one second apart after the genesis, as the probe of AUD-20261202-2: the target leaves powLimit.
        The times only increase, so the tip's time is the high-water clock m(P) of the next block's parent."""
        now = node.getblockheader(node.getbestblockhash())["time"] + 1000
        for _ in range(40):
            now += 1
            node.setmocktime(now)
            self.generatetodescriptor(node, 1, "raw(%s)" % PAYOUT.hex())
        tip_time = node.getblockheader(node.getbestblockhash())["time"]
        assert_equal(tip_time, now)
        return tip_time

    def rolled_ntime_case(self, node, relative):
        """A miner on a bridge of node 0 with block-solving nonces at the job's bits. ntime curtime + 7201 is out of
        range on both chains. ntime curtime + 1 is inside the range the old template advertised: on the relative rule
        under the ease the bridge refuses it before any submitblock; the chain without the rule takes it as a block.
        Under the ease, curtime + 7000 is refused the same way, and curtime itself is accepted as the block."""
        port = p2p_port(MIN_PORT_OFFSET)
        name = "stall-relative" if relative else "stall-plain"
        proc, log_path = self.start_bridge(name, self.bridge_args(port, ["--difficulty", repr(DIFF)]))
        self.wait_log(log_path, "listening on", proc)
        client, e1 = self.connect(port)
        e2 = bytes.fromhex("0000000b")
        job = parse_notify(client.wait_notify(lambda p: True))
        curtime, net = job["ntime"], target_from_bits(job["bits"])
        template = node.getblocktemplate({"rules": ["segwit"]})  # the clock of the job: same bits, same mutable list
        assert_equal(job["bits"], int(template["bits"], 16))
        tip, height = node.getbestblockhash(), node.getblockcount()
        # out of range on both chains: the range check comes before the hash, so the nonce is not searched
        expect_reject(client.submit(job["id"], e2, curtime + FUTURE_LIMIT + 1, 0, bits=0), 20, "ntime out of range")
        rolled = curtime + 1
        nonce = search(job, e1, e2, job["version"], rolled, lambda h: h <= net)
        if relative:
            expect_reject(client.submit(job["id"], e2, rolled, nonce, bits=0), 20, "ntime out of range")
            assert_equal(node.getbestblockhash(), tip)
            with open(log_path, encoding="utf-8") as f:
                assert "submitauxblock" not in f.read(), "a rolled block reached submitauxblock"
            nonce = search(job, e1, e2, job["version"], curtime + 7000, lambda h: h <= net)
            expect_reject(client.submit(job["id"], e2, curtime + 7000, nonce, bits=0), 20, "ntime out of range")
            nonce = search(job, e1, e2, job["version"], curtime, lambda h: h <= net)
            assert_equal(client.submit(job["id"], e2, curtime, nonce, bits=0)["result"], True)
        else:
            assert_equal(client.submit(job["id"], e2, rolled, nonce, bits=0)["result"], True)
        assert_equal(node.getblockcount(), height + 1)
        block = node.getblockheader(node.getbestblockhash())
        # MNH-101 r2: the block's time is the node's (createauxblock, at the job's template time): the share's ntime moves the
        # parent header only, so the block time is checked against the job's curtime, not against the share.
        assert abs(block["time"] - curtime) <= 2, (block["time"], curtime)
        assert_equal(int(block["bits"], 16), job["bits"])
        # the template behind the job lists time only when no rolled time can reach the ease
        assert_equal("time" in template["mutable"], not relative)
        self.wait_log(log_path, "submitauxblock=null", proc)
        client.close()
        self.wait_log(log_path, "disconnected conn=", proc)
        proc.terminate()
        proc.wait(timeout=60)

    def check_stats(self, path):
        with open(path, encoding="utf-8") as f:
            stats = json.load(f)
        assert_equal(stats["payout_address"], self.nodes[0].decodescript(PAYOUT.hex())["address"])
        totals = stats["totals"]
        assert_equal(totals["blocks_accepted"], 1)
        assert_equal(totals["blocks_rejected"], 0)
        assert_equal(totals["shares_accepted"], 9)
        assert_equal(totals["shares_rejected"], 10)
        assert_equal(totals["shares_stale"], 3)  # the unknown id, the previous template's job, the older one

    def stats_path(self):
        return os.path.join(self.options.tmpdir, "stratum-main-stats.json")

    def send_third_spend(self, node):
        """A spend of the coinbase of height 3: a mempool change, so the template and the job change on the tip."""
        block = node.getblock(node.getblockhash(3), 2)
        value_sat = round(block["tx"][0]["vout"][0]["value"] * 100000000)
        txid = node.sendrawtransaction(spend_tx(block["tx"][0]["txid"], value_sat).serialize().hex())
        assert txid in node.getrawmempool()

    def wait_stats(self, path, want, timeout=30):
        """The stats file is rewritten every STATS_INTERVAL seconds; waits until it shows want(stats)."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                with open(path, encoding="utf-8") as f:
                    stats = json.load(f)
                if want(stats):
                    return stats
            except FileNotFoundError:
                pass
            if time.monotonic() > deadline:
                raise AssertionError("stats file did not show the condition within %d s" % timeout)
            time.sleep(0.5)

    def wait_log_re(self, log_path, pattern, proc, timeout=60):
        deadline = time.monotonic() + timeout
        while True:
            with open(log_path, encoding="utf-8") as f:
                if re.search(pattern, f.read()):
                    return
            if proc.poll() is not None:
                raise AssertionError("bridge exited (%d) before logging %r" % (proc.returncode, pattern))
            if time.monotonic() > deadline:
                raise AssertionError("bridge did not log %r within %d s" % (pattern, timeout))
            time.sleep(0.2)

    def start_bridge(self, name, args, env=None):
        log_path = os.path.join(self.options.tmpdir, "stratum-%s.log" % name)
        launcher = shlex.split(os.environ.get("MNH_STRATUM_BRIDGE_LAUNCHER", sys.executable))
        bridge = os.path.join(self.config["environment"]["SRCDIR"], "contrib", "menhir", "stratum_bridge.py")
        environment = dict(os.environ)
        environment.update(env or {})
        with open(log_path, "w", encoding="utf-8") as handle:
            proc = subprocess.Popen(launcher + [bridge] + args, stdout=handle, stderr=subprocess.STDOUT,
                                    env=environment)
        self.bridge_procs.append(proc)
        return proc, log_path

    def wait_log(self, log_path, text, proc, timeout=60):
        deadline = time.monotonic() + timeout
        while True:
            with open(log_path, encoding="utf-8") as f:
                if text in f.read():
                    return
            if proc.poll() is not None:
                raise AssertionError("bridge exited (%d) before logging %r" % (proc.returncode, text))
            if time.monotonic() > deadline:
                raise AssertionError("bridge did not log %r within %d s" % (text, timeout))
            time.sleep(0.2)

    def refused(self, name, args, message):
        proc, log_path = self.start_bridge(name, args)
        try:
            proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise AssertionError("%s: the bridge did not refuse to start" % name)
        with open(log_path, encoding="utf-8") as f:
            text = f.read()
        assert_equal(proc.returncode, 2)
        assert message in text, text

    def upstream_regtest_refused(self):
        datadir = os.path.join(self.options.tmpdir, "upstream-regtest")
        os.makedirs(datadir, exist_ok=True)
        rpcport = rpc_port(MIN_PORT_OFFSET + 3)
        build = self.config["environment"]["BUILDDIR"]
        upstream = subprocess.Popen([os.path.join(build, "bin", "menhird"), "-chain=regtest", "-datadir=" + datadir,
                                     "-rpcport=%d" % rpcport, "-port=%d" % p2p_port(MIN_PORT_OFFSET + 3),
                                     "-listen=0", "-noconnect", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            subprocess.run([os.path.join(build, "bin", "menhir-cli"), "-chain=regtest", "-datadir=" + datadir,
                            "-rpcport=%d" % rpcport, "-rpcwait", "-rpcwaittimeout=120", "getblockchaininfo"],
                           check=True, capture_output=True, timeout=180)
            cookie = os.path.join(datadir, "regtest", ".cookie")
            self.refused("upstream-regtest", ["--cookie-file", cookie, "--rpc-port", str(rpcport),
                                              "--fixed-payout", "--payout-script", PAYOUT.hex(),
                                              "--port", str(p2p_port(MIN_PORT_OFFSET + 5))],
                         "node chain is 'regtest'")
        finally:
            upstream.terminate()
            upstream.wait(timeout=120)

    def unreachable_node_retries(self):
        port = p2p_port(MIN_PORT_OFFSET + 4)
        proc, log_path = self.start_bridge("unreachable", ["--cookie-file", os.path.join(self.options.tmpdir, "none"),
                                                           "--rpc-port", str(rpc_port(MIN_PORT_OFFSET + 5)),
                                                           "--fixed-payout", "--payout-script", PAYOUT.hex(), "--port", str(port)])
        self.wait_log(log_path, "node unreachable", proc)
        deadline = time.monotonic() + 60
        while True:
            with open(log_path, encoding="utf-8") as f:
                if f.read().count("node unreachable") >= 2:
                    break
            if time.monotonic() > deadline:
                raise AssertionError("no second retry logged")
            time.sleep(0.5)
        assert proc.poll() is None
        with open(log_path, encoding="utf-8") as f:
            assert "listening on" not in f.read()
        proc.terminate()
        proc.wait(timeout=60)


if __name__ == "__main__":
    FeatureMnhStratum(__file__).main()

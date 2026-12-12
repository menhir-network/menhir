#!/usr/bin/env python3
"""Invalid flood against a Menhir node on mnhregtest (campaign test A3).

Honest nodes 0, 1 and 2 relay a chain 0 - 1 - 2. Node 3 is a discouragement probe outside that line: it has one
inbound slot and takes no part in any measurement of node 1. One framework peer attacks node 1 with six kinds of invalid
item, one kind per phase, each phase on fresh connections:

  1 transactions spending a real P2MR output, one signature byte of a valid SLH-DSA-SHA2-192s spend flipped;
  2a transactions whose signature element is 16,384 bytes (the P2MR element limit): the script fails on the size;
  2b the same spend with a 16,385-byte element: over the limit, refused before the script runs;
  3a blocks on the current tip with valid proof of work and an invalid-signature transaction;
  3b blocks with valid proof of work and a bad merkle root;
  3c blocks with valid proof of work and a 16,385-byte witness element.

Every window lasts --duration seconds. Node 0 mines a block every --block-interval seconds; the time node 2 takes to
have each block is the honest relay delay, and a window has at least MIN_BLOCKS of them. The baseline window has no
attacker. Two control windows, before and after the block phases, make the connections of a block attempt without an invalid block;
their mean CPU per attempt is the reference for the block CPU.

Transactions. Each kind is calibrated first: CAL_ITEMS items with the node's rejection log on. Every item the node logs
must be refused for the phase's reason. Items it drops without a log line are the recent-rejects filter hits
(txdownloadman_impl.cpp, AlreadyHaveTx, which logs nothing); they are counted and bounded by SILENT_LIMIT. The CPU window
has no logging and continues the same generator and seed: its items are the next items of that stream, of the same
construction and distinct from the calibration items (a repeated item would be dropped by the filter, unvalidated). The
node punishes a transaction that fails script verification under the consensus flags (phases 1 and 2a:
the connection is disconnected on its first transaction, with the reason logged); phase 2b is refused by the preflight and is
not punished, so it keeps the CPU bound per item and the connection.

Blocks. The attacker runs its own loop, independent of the honest mining. Each attempt reads node 1's tip, builds an
invalid block on it, connects, sends the block once the tip is still that tip, and waits for node 1 to disconnect the
peer. Net logging is on in the control windows and in the block windows alike, since logging belongs to a block attempt.
Every processed block is checked in the node's log, with node-side timestamps (-logtimemicros): the received line, the
misbehaviour with the phase's reason, and the disconnect. Block CPU per item is the window's excess CPU minus the
mean control CPU per attempt times the attempts, divided by the blocks processed.

Discouragement. A loopback peer is disconnected but never discouraged (net_processing.cpp, IsLocal branch), so the block
phases attack from the host's LAN address when there is one. The probe checks what the discouragement does: after an
invalid block from the LAN address, a second connection from that address is refused at accept ("dropped (discouraged)"
in net.cpp), while a loopback connection is accepted. Without the Discourage call the refusal does not happen.

Pass lines: honest relay under MAX_RELAY_DELAY in every window; node 1 CPU per invalid item under CPU_BOUND_MS; every
calibrated transaction refused for its reason; every processed block disconnected with its reason in the log; the block
attack at MIN_ATTACK_RATE attempts per second; a discouraged LAN address refused on reconnect (NOT VERIFIED without a LAN
address, since loopback is never discouraged).
"""

import hashlib
import itertools
import json
import math
import os
import random
import re
import socket
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, wrap_with_filler_parent
from test_framework.messages import CTxInWitness, msg_block, msg_ping, tx_from_hex
from test_framework.netutil import bind_ephemeral_port
from test_framework.p2p import P2PInterface
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import JSONRPCException, assert_equal, p2p_port

LEAF_VER = 0xC0
CONTROL = bytes([LEAF_VER | 1])  # control block of a tree with one leaf and no path
FEE = 100_000  # satoshi, paid by every spend below
SIG_SIZE = 16_224  # SLH-DSA-SHA2-192s signature, sighash DEFAULT
ELEMENT_LIMIT = 16_384  # P2MR stack element limit (MAX_P2MR_ELEMENT_SIZE)
BATCH = 32  # transactions per batch; each batch ends with a ping
WINDOW = 4  # batches in flight; the attacker waits for the oldest pong before it sends more
FLOOD_NONCE_BASE = 10**9  # ping nonces of the flood, apart from the nonces of the framework's sync_with_ping
RELAY_TIMEOUT = 10  # seconds the node may take to punish a block, or node 2 to get an honest one, before it counts as lost
MAX_RELAY_DELAY = 2.0  # seconds; pass line
MIN_BLOCKS = 20  # honest blocks per window, for the median and the max
CPU_BOUND_MS = 10.0  # node 1 CPU per invalid item, ms; a regression guard, see doc/menhir/invalid-flood-a3.md
CAL_ITEMS = 2048  # transactions of each calibration window: the first items of the generator's stream
SILENT_LIMIT = 0.001  # share of the calibration items the node may drop without a log line
MIN_ATTACK_RATE = 2.0  # block attempts per second: four times the 0.5/s of one attempt per honest block (--block-interval 2)
POLL = 0.002  # the attacker's disconnect poll; the framework's default 0.05 s would cap the attempt rate
PROBE_MAXCONNECTIONS = 12  # 12 - 11 automatic outbound slots (8 full relay, 2 block relay, 1 feeler) = 1 inbound slot
# One inbound slot gives 0 full-relay inbound slots at the default 50 %: every inbound peer would be dropped after its
# version message (MaybeDisconnectForTxRelayCapacity). 100 % makes the one slot a full-relay slot.
PROBE_ARGS = [f"-maxconnections={PROBE_MAXCONNECTIONS}", "-inboundrelaypercent=100"]
PROBE_INDEX = 1_000_000  # item index of the probe's block, beyond every attack index of a window
KEY_SEED = hashlib.shake_256(b"MNH-57.3 invalid flood, key A").digest(72)
HOSTILE_EXTRA_CONNECTIONS = 24  # node 1 -maxconnections above the hostile peers: honest links, outbound, the probe slot
HOSTILE_HONEST_MARGIN = 2  # honest transactions precreated beyond the cycles of a window
HOSTILE_OBS_TIMEOUT = 120  # CTO decision #4575: the cap of an honest observation; a longer one is censored and counted at the cap
PUNISHED_TX_KINDS = ("tx_sig", "tx_elem")  # MNH-10.1: refused under consensus flags, the peer is disconnected on the first one
PUNISH_CONNECTIONS = 16  # connections per punished kind, one invalid transaction each
HOSTILE_PASS_COUNT = 8  # MNH-10.1 short default: N = 8, 60 s, a block and a transaction every 2 s
HOSTILE_PASS_DURATION = 60
HOSTILE_PASS_CYCLE = 2
HOSTILE_P99_BLOCK_MS = 2000
HOSTILE_P99_TX_MS = 5000

# MNH-10.1 round 3, CTO #4609: the pooled flood gate. The procedure, fixed before any run:
#  1. Exactly POOLED_RUNS runs, launched as one batch, one after another, each through port-run. Every run counts, except a
#     run excluded for one of the two reasons of rule 2; an excluded run is replaced by the next run of the batch and listed
#     in the report.
#  2. A run is excluded only for: (a) the 1-minute load average (os.getloadavg()[0]) at its start is HOST_LOAD_LIMIT or more
#     (the "below 18" load rule of the flood measurement specs); (b) a harness error before the first honest transaction
#     is sent. Each exclusion is printed in the run's own log and written to its JSON with its reason.
#  3. Within each run the phases alternate: N=0, N=8, N=0, N=8, each POOLED_WINDOW_DURATION seconds. One block and one honest
#     transaction every HOSTILE_PASS_CYCLE seconds; the honest transaction is sent half a cycle after the block.
#  4. Hard checks, per window: in an N=8 window all N=8 attackers are disconnected; the block p99 is below HOSTILE_P99_BLOCK_MS;
#     no honest transaction reaches the cap (HOSTILE_OBS_TIMEOUT). A failed check fails the run, which then counts.
#  5. Per run: the ratio of the median N=8 transaction latency to the median N=0 one is printed. If any counted run is above
#     POOLED_RATIO_STOP, the pooled result is not reported as a pass: the operator stops and reports.
#  6. Pooled over the counted runs (all N=0 transaction latencies, all N=8 ones): the median of N=8 is at most
#     POOLED_MEDIAN_LIMIT times the median of N=0, and the p90 of N=8 is at most POOLED_P90_LIMIT times the p90 of N=0.
#     `feature_mnh_invalid_flood.py --pool-gate RUN.json ...` computes it from the run files and prints the table.
POOLED_RUNS = 5
POOLED_ARMS = ("N0", "N8", "N0", "N8")
POOLED_HOSTILE = 8
POOLED_WINDOW_DURATION = 60
HOST_LOAD_LIMIT = 18.0
POOLED_RATIO_STOP = 1.5
POOLED_MEDIAN_LIMIT = 1.20
POOLED_P90_LIMIT = 1.25


def single_run_stop_ok(base_median_ms, hostile_median_ms):
    """One run stops only when the median of its N=8 transactions is above POOLED_RATIO_STOP times the
    median of its own N=0 transactions. The median and p90 acceptance is the pooled gate (pool_gate), not one run."""
    return hostile_median_ms <= POOLED_RATIO_STOP * base_median_ms

# The reason the node gives for each kind: a ScriptErrorString, or a block reject reason.
REASON_SIG = "SLH-DSA signature verification failed"
REASON_SIG_SIZE = "SLH-DSA signature has an invalid size"
REASON_PUSH = "Push value size limit exceeded"
REASON_MERKLE = "bad-txnmrklroot"

# name, item kind, reason
PHASES = [
    ("1 transactions, invalid signature", "tx_sig", REASON_SIG),
    ("2a transactions, 16,384-byte element", "tx_elem", REASON_SIG_SIZE),
    ("2b transactions, 16,385-byte element", "tx_over", REASON_PUSH),
    ("3a blocks, invalid signature", "blk_sig", REASON_SIG),
    ("3b blocks, bad merkle root", "blk_root", REASON_MERKLE),
    ("3c blocks, 16,385-byte element", "blk_over", REASON_PUSH),
]
TX_KINDS = ("tx_sig", "tx_elem", "tx_over")

RE_TS = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6})Z ")
RE_RECEIVED = re.compile(r"received: block \(\d+ bytes\) peer=(\d+)")
RE_MISBEHAVING = re.compile(r"Misbehaving: peer=(\d+)(?:: (.*))?$")
RE_DISCOURAGED = re.compile(r"Disconnecting and discouraging peer (\d+)!")
RE_LOCAL = re.compile(r"Warning: disconnecting but not discouraging local peer (\d+)!")


def set_witness(tx, stack):
    witness = CTxInWitness()
    witness.scriptWitness.stack = list(stack)
    tx.wit.vtxinwit = [witness]
    return tx


def cpu_seconds(pid):
    """User and system CPU time of a process so far, from ps (format [dd-][hh:]mm:ss.cc)."""
    text = subprocess.run(["ps", "-o", "time=", "-p", str(pid)], capture_output=True, text=True, check=True).stdout
    text = text.strip()
    days = 0
    if "-" in text:
        days_text, text = text.split("-", 1)
        days = int(days_text)
    seconds = 0.0
    for part in text.split(":"):
        seconds = seconds * 60 + float(part)
    return days * 86400 + seconds


def tcp_self_connect(address):
    """True when a listening socket on address accepts a TCP connection that carries one byte each way. A per-app filter
    can accept a route and still kill every accepted socket on it, so the route probe alone is not enough (F1)."""
    try:
        server, _ = bind_ephemeral_port(
            lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM), address)
        with server:
            server.settimeout(5)
            server.listen(1)
            port = server.getsockname()[1]
            with socket.create_connection((address, port), timeout=5) as client:
                conn, _ = server.accept()
                with conn:
                    conn.settimeout(5)
                    client.sendall(b"x")
                    if conn.recv(1) != b"x":
                        return False
                    conn.sendall(b"y")
                    return client.recv(1) == b"y"
    except OSError:
        return False


def lan_address(tcp_check=tcp_self_connect):
    """A non-loopback IPv4 address of this host that passes the TCP self-connect, or None. The candidates are the source
    address of a UDP route probe (a connect() sends nothing) and the host's own IPv4 names, for a host with no default
    route. The TCP check proves that a connection on the address completes and carries data."""
    candidates = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))
        candidates.append(sock.getsockname()[0])
    except OSError:
        pass
    finally:
        sock.close()
    try:
        candidates += [info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)]
    except OSError:
        pass
    for address in candidates:
        if not address.startswith("127.") and tcp_check(address):
            return address
    return None


def read_log(node, log_start):
    with open(node.debug_log_path, "rb") as f:
        f.seek(log_start)
        return f.read().decode(errors="replace").splitlines()


def stamp(line):
    """The node-side time of a log line written with -logtimemicros, in seconds, or None."""
    match = RE_TS.match(line)
    return datetime.fromisoformat(match.group(1)).timestamp() if match else None


def parse_block_log(lines, reason):
    """Per peer id: the time of its received block, the peers whose block was refused for reason (the node logs the
    reason between the received line and the misbehaviour of the same block, in the same message thread), its
    misbehaviour line, and its disconnect (time, branch)."""
    received, misbehaving, disconnected, reasoned = {}, {}, {}, set()
    current = None
    for line in lines:
        ts = stamp(line)
        if ts is None:
            continue
        match = RE_RECEIVED.search(line)
        if match:
            current = int(match.group(1))
            received[current] = ts
            continue
        if current is not None and reason in line:
            reasoned.add(current)
        match = RE_MISBEHAVING.search(line)
        if match:
            misbehaving[int(match.group(1))] = match.group(2) or ""
        match = RE_DISCOURAGED.search(line)
        if match:
            disconnected[int(match.group(1))] = (ts, "discouraging")
        match = RE_LOCAL.search(line)
        if match:
            disconnected[int(match.group(1))] = (ts, "local")
    return received, misbehaving, disconnected, reasoned


def wait_disconnected(p2p, timeout):
    try:
        p2p.wait_until(lambda: not p2p.is_connected, timeout=timeout, check_connected=False, check_interval=POLL)
        return True
    except AssertionError:
        return False


class RawTx:
    """A tx message built from its serialized bytes, so that a flood item costs one copy and one byte change."""

    msgtype = b"tx"

    def __init__(self, data):
        self.data = data

    def serialize(self):
        return self.data

    def __repr__(self):
        return "RawTx(%d bytes)" % len(self.data)


class AttackPeer(P2PInterface):
    """The framework peer. A Menhir node announces its offer board to every peer, so the three offer messages need a
    handler; the attacker accepts them and does nothing with them. It also keeps every pong nonce: last_message holds
    only the latest pong, and the flood waits for pongs that arrive in a burst."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.pong_nonces = set()

    def on_pong(self, message):
        self.pong_nonces.add(message.nonce)

    def on_sendmnhoffer(self, message):
        pass

    def on_getmnhoffers(self, message):
        pass

    def on_mnhoffer(self, message):
        pass


class Flood(threading.Thread):
    """Sends transactions on one connection until the deadline, the item limit or a disconnect. Each batch ends with a
    ping and up to WINDOW batches are in flight, so the node keeps its own pace: the attacker never queues more than
    WINDOW batches in the socket, and a pong proves that the node has processed every item sent before its ping."""

    def __init__(self, p2p, make_item, *, deadline=None, max_items=None):
        super().__init__(daemon=True)
        self.p2p = p2p
        self.make_item = make_item
        self.deadline = deadline
        self.max_items = max_items
        self.sent = 0  # transactions written to the socket
        self.acked = 0  # transactions the node had processed when the pong for their batch came back
        self.error = None

    def more(self):
        return (self.p2p.is_connected
                and (self.deadline is None or time.monotonic() < self.deadline)
                and (self.max_items is None or self.sent < self.max_items))

    def wait_for_pong(self, nonce):
        self.p2p.wait_until(lambda: nonce in self.p2p.pong_nonces, timeout=60)

    def run(self):
        in_flight = []
        nonce = FLOOD_NONCE_BASE
        try:
            while self.more():
                if len(in_flight) == WINDOW:
                    self.wait_for_pong(in_flight.pop(0))
                    self.acked += BATCH
                for _ in range(BATCH):
                    self.p2p.send_without_ping(self.make_item())
                self.sent += BATCH
                nonce += 1
                self.p2p.send_without_ping(msg_ping(nonce))
                in_flight.append(nonce)
            for pending in in_flight:
                self.wait_for_pong(pending)
                self.acked += BATCH
        except Exception as e:  # a disconnect is the end of the flood, not an error
            if self.p2p.is_connected:
                self.error = repr(e)


class BlockAttacker(threading.Thread):
    """Attempts on node 1 from addr, one after another, until the deadline. An attempt reads the tip and its header,
    builds the block (kind set), connects, reads the peer list, checks the tip again and then either sends the block and
    waits for the node to disconnect the peer, or, for the control (kind None), closes the connection itself. A tip that
    moved before the block was sent is not sent (stale_before). A block that is not disconnected while its tip still
    stands is an error: it was on the tip and the node did not punish it. A block still disconnected after its tip moved
    is counted (stale_after): the node may not validate a block that is no longer on its tip."""

    def __init__(self, test, kind, addr, deadline, rng, counter):
        super().__init__(daemon=True)
        self.test = test
        self.kind = kind
        self.addr = addr
        self.deadline = deadline
        self.rng = rng
        self.counter = counter
        self.attempts = 0
        self.stale_before = 0
        self.stale_after = 0
        self.sent = []  # peer ids sent a block
        self.processed = []  # peer ids the node disconnected after a block
        self.error = None

    def run(self):
        node = self.test.nodes[1]
        try:
            while time.monotonic() < self.deadline:
                before = {p["id"] for p in node.getpeerinfo()}
                p2p = node.add_p2p_connection(AttackPeer(), dstaddr=self.addr)
                peer = [p["id"] for p in node.getpeerinfo() if p["id"] not in before]
                assert_equal(len(peer), 1)
                self.attempts += 1
                # The tip is read after the connection, so the block is built on the tip the node has now; the window
                # in which a new honest block can make it stale is the time to build it, not the time to connect.
                tip = node.getbestblockhash()
                header = node.getblockheader(tip)
                block = None
                if self.kind is not None:
                    block = self.test.make_block(self.kind, tip, header["time"], header["height"] + 1,
                                                 next(self.counter), self.rng)
                if block is not None and node.getbestblockhash() == tip:
                    self.sent.append(peer[0])
                    p2p.send_without_ping(msg_block(block))
                    if wait_disconnected(p2p, RELAY_TIMEOUT):
                        self.processed.append(peer[0])
                    else:
                        p2p.peer_disconnect()
                        if node.getbestblockhash() == tip:
                            raise AssertionError(f"peer {peer[0]}: a block on the tip was not punished")
                        self.stale_after += 1
                else:
                    if block is not None:
                        self.stale_before += 1
                    p2p.peer_disconnect()
                    if not wait_disconnected(p2p, RELAY_TIMEOUT):
                        raise AssertionError(f"peer {peer[0]}: the control connection did not close")
                node.p2ps.remove(p2p)
        except Exception as e:
            self.error = repr(e)



def cpu_of(text):
    minutes, seconds = text.split(":")
    return int(minutes) * 60 + float(seconds)


def cpu_cores(samples):
    """Node CPU in cores between consecutive ps -M samples: the STIME and UTIME of every thread, summed per sample.
    Returns (median, max), or (None, None) with fewer than two samples."""
    totals = []
    for sample in samples:
        total = 0.0
        for line in sample["ps"].split("\n")[1:]:
            times = re.findall(r"\d+:\d\d\.\d\d", line)
            if len(times) >= 2:
                total += cpu_of(times[0]) + cpu_of(times[1])
        totals.append((sample["t"], total))
    cores = [(b[1] - a[1]) / (b[0] - a[0]) for a, b in zip(totals, totals[1:]) if b[0] > a[0]]
    if not cores:
        return None, None
    return statistics.median(cores), max(cores)


class DropWatcher(threading.Thread):
    """Records the monotonic time at which the node dropped each connection (polled every 5 ms)."""

    def __init__(self, peers, deadline):
        super().__init__(daemon=True)
        self.peers = peers
        self.deadline = deadline
        self.dropped = {}

    def run(self):
        while len(self.dropped) < len(self.peers) and time.monotonic() < self.deadline:
            now = time.monotonic()
            for i, p2p in enumerate(self.peers):
                if i not in self.dropped and not p2p.is_connected:
                    self.dropped[i] = now
            time.sleep(0.005)

    def last_drop(self, start):
        """Seconds from start to the last dropped connection, or None when some connection was not dropped."""
        if len(self.dropped) < len(self.peers):
            return None
        return max(self.dropped.values(), default=start) - start


class HostileSampler(threading.Thread):
    """Once a second until the deadline: the node's ps -M (raw, parsed after the run) and the attacker's items sent and
    acknowledged so far, per connection."""

    def __init__(self, pid, deadline, floods):
        super().__init__(daemon=True)
        self.pid = pid
        self.deadline = deadline
        self.floods = floods
        self.samples = []

    def run(self):
        while True:
            start = time.monotonic()
            if start >= self.deadline:
                break
            out = subprocess.run(["ps", "-M", "-p", str(self.pid)], capture_output=True, text=True).stdout
            self.samples.append({"t": start, "ps": out, "sent": [f.sent for f in self.floods],
                                 "acked": [f.acked for f in self.floods]})
            time.sleep(max(0.0, 1.0 - (time.monotonic() - start)))


def nearest_rank(values, share):
    ordered = sorted(values)
    return ordered[max(1, math.ceil(share * len(ordered))) - 1]


class HonestObserver(threading.Thread):
    """Polls one node every 2 ms for its tip and its mempool, and stamps when each expected block (as the tip) and
    transaction (in the mempool) is first seen. Expectations are added while it runs; it ends after close once every
    expectation is seen, or HOSTILE_OBS_TIMEOUT has passed since it was made."""

    def __init__(self, node):
        super().__init__(daemon=True)
        self.node = node
        self.lock = threading.Lock()
        self.blocks, self.block_order = {}, []  # hash -> [sent, seen or None]
        self.txs, self.tx_order = {}, []  # txid -> [sent, seen or None]
        self.closing = threading.Event()
        self.error = None

    def _expect(self, table, order, key, sent):
        with self.lock:
            table[key] = [sent, None]
            order.append(key)

    def expect_block(self, block_hash, sent):
        self._expect(self.blocks, self.block_order, block_hash, sent)

    def expect_tx(self, txid, sent):
        self._expect(self.txs, self.tx_order, txid, sent)

    def _open(self, now):
        return any(entry[1] is None and now - entry[0] <= HOSTILE_OBS_TIMEOUT
                   for entry in list(self.blocks.values()) + list(self.txs.values()))

    def run(self):
        try:
            while True:
                tip = self.node.getbestblockhash()
                pool = set(self.node.getrawmempool())
                now = time.monotonic()
                with self.lock:
                    if tip in self.blocks and self.blocks[tip][1] is None:
                        self.blocks[tip][1] = now
                    for txid, entry in self.txs.items():
                        if entry[1] is None and txid in pool:
                            entry[1] = now
                    still_open = self._open(now)
                if self.closing.is_set() and not still_open:
                    return
                time.sleep(0.002)
        except Exception as e:
            self.error = repr(e)

    def close(self):
        self.closing.set()

    def results(self):
        """The block and transaction latencies in seconds, in expectation order; None where not seen within the cap."""
        def value(entry):
            return None if entry[1] is None else entry[1] - entry[0]
        return ([value(self.blocks[k]) for k in self.block_order], [value(self.txs[k]) for k in self.tx_order])


class ReconnectPeer(AttackPeer):
    """An attacker connection that records whether its TCP connection was made: a connection the node refuses is closed."""
    saw_connection = False

    def connection_made(self, transport):
        self.saw_connection = True
        super().connection_made(transport)


class Reconnector(threading.Thread):
    """ reconnecting attacker (--reconnect): from one address, a new connection as soon as the node drops the last
    one, until the deadline. Each connection floods invalid-signature transactions until the node drops it. An attempt is a
    connection made; a success is one whose handshake completes (a connection refused at accept closes before it)."""

    def __init__(self, test, addr, deadline, counter):
        super().__init__(daemon=True)
        self.test = test
        self.addr = addr
        self.deadline = deadline
        self.counter = counter
        self.attempts = 0
        self.successes = 0
        self.sent = 0
        self.acked = 0
        self.drops = []  # monotonic time at which the node dropped a successful connection
        self.connected_at_end = 0
        self.error = None

    @staticmethod
    def handshake(p2p, timeout=5):
        """True when the node answers with VERACK; False when it closes the connection first (a refusal at accept)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if "verack" in p2p.last_message:
                return True
            if p2p.saw_connection and not p2p.is_connected:
                return False
            time.sleep(POLL)
        return False

    def run(self):
        node = self.test.nodes[1]
        try:
            while time.monotonic() < self.deadline:
                before = {p["id"] for p in node.getpeerinfo()}
                self.attempts += 1
                p2p = node.add_p2p_connection(ReconnectPeer(), dstaddr=self.addr, expect_success=False)
                if not self.handshake(p2p):
                    p2p.peer_disconnect()  # refused at accept, or closed during the handshake
                    node.p2ps.remove(p2p)
                    continue
                self.successes += 1
                assert_equal(len([p["id"] for p in node.getpeerinfo() if p["id"] not in before]), 1)
                flood = Flood(p2p, lambda: self.test.flood_item("tx_sig", next(self.counter), None), deadline=self.deadline)
                flood.start()
                while p2p.is_connected and time.monotonic() < self.deadline:
                    time.sleep(POLL)
                flood.join(timeout=120)
                self.sent += flood.sent
                self.acked += flood.acked
                if flood.error:
                    self.error = flood.error
                if p2p.is_connected:
                    self.connected_at_end += 1
                    break
                self.drops.append(time.monotonic())
                node.p2ps.remove(p2p)
        except Exception as e:
            self.error = repr(e)


class MnhInvalidFloodTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 4
        self.extra_args = [[], ["-logtimemicros=1"], [], PROBE_ARGS]

    def add_options(self, parser):
        parser.add_argument("--seed", type=int, default=1,
                            help="seeds the flipped signature bytes and the random witness data")
        parser.add_argument("--duration", type=float, default=40,
                            help="seconds per window; the baseline and control windows last as long (the measurement uses 300)")
        parser.add_argument("--block-interval", type=float, default=2,
                            help="seconds between the honest blocks node 0 mines")
        parser.add_argument("--hostile", type=int, default=None,
                            help="hostile measurement with N loopback peers (step 1) instead of the phases")
        parser.add_argument("--out", default=None, help="JSON file for the hostile measurement")
        parser.add_argument("--lan-fixture", choices=["tcp-fail"], default=None,
                            help="test fixture: tcp-fail makes the LAN TCP self-connect fail (NOT VERIFIED path)")
        parser.add_argument("--reconnect", choices=["loopback", "lan"], default=None,
                            help="reconnecting attacker from loopback or the LAN address, for --duration")
        parser.add_argument("--pooled-run", type=int, default=None, dest="pooled_run",
                            help="pooled flood gate: run K of the batch (N=0, N=8, N=0, N=8 windows; see POOLED_RUNS)")
        parser.add_argument("--worst-case", action="store_true", dest="worst_case",
                            help="worst case per peer: 24-input transaction (23 valid, 1 invalid), 20 fresh peers")

    def setup_network(self):
        check = (lambda address: False) if self.options.lan_fixture == "tcp-fail" else tcp_self_connect
        self.lan = lan_address(check)
        self.log.info("LAN address: %s", self.lan or "none that accepts TCP (LAN cases NOT VERIFIED)")
        connections = self.options.hostile if self.options.hostile is not None else (POOLED_HOSTILE if self.options.pooled_run is not None else 1)
        if self.options.hostile is not None or self.options.reconnect is not None or self.options.worst_case or self.options.pooled_run is not None:
            # Hostile, reconnect and worst-case runs: the peers come from loopback (or the LAN address, for a reconnect lan run);
            # node 1 takes them all, with the inbound relay share at 100 % so that no tx-relaying inbound peer is evicted.
            bind = [f"-bind={self.lan}:{p2p_port(1)}", f"-v1allow={self.lan}/32"] if self.options.reconnect == "lan" and self.lan is not None else []
            self.extra_args[1] = ["-logtimemicros=1", f"-maxconnections={connections + HOSTILE_EXTRA_CONNECTIONS}",
                                  "-inboundrelaypercent=100"] + bind
            return super().setup_network()
        # Node 1 and the probe node 3 also listen on the host's LAN address, where the block attacks and the probe come
        # from. Their menhir.conf already binds loopback, where the honest nodes connect, and a second loopback bind is a
        # duplicate. Without a LAN address the framework's loopback-only default stays.
        if self.lan is not None:
            # MNH-79: the LAN peers are cleartext (v1) from a non-loopback address, which a Menhir node refuses unless -v1allow.
            self.extra_args[1] = ["-logtimemicros=1", f"-bind={self.lan}:{p2p_port(1)}", f"-v1allow={self.lan}/32"]
            self.extra_args[3] = PROBE_ARGS + [f"-bind={self.lan}:{p2p_port(3)}", f"-v1allow={self.lan}/32"]
        super().setup_network()

    def coinbase_utxo(self, node, height):
        """Output 0 of the coinbase at height, as a prevtxs entry."""
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        out = cb["vout"][0]
        return {"txid": cb["txid"], "vout": 0, "scriptPubKey": out["scriptPubKey"]["hex"], "amount": float(out["value"])}

    def invalid_tx(self, kind, i, rng):
        """The transaction for item i of a kind, as a framework object (preflight and block items)."""
        if kind in ("tx_sig", "blk_sig"):
            assert i < SIG_SIZE * 255, "out of distinct byte flips"
            sig = bytearray(self.base_sig)
            sig[self.positions[i % SIG_SIZE]] ^= 1 + (i // SIG_SIZE) % 255
            return set_witness(tx_from_hex(self.base_hex), [bytes(sig), self.leaf, CONTROL])
        size = ELEMENT_LIMIT if kind == "tx_elem" else ELEMENT_LIMIT + 1
        return set_witness(tx_from_hex(self.spend2_raw), [rng.randbytes(size), self.leaf, CONTROL])

    def flood_item(self, kind, i, rng):
        """Item i of a transaction kind, as bytes. Every item differs from every other one in its witness."""
        if kind == "tx_sig":
            assert i < SIG_SIZE * 255, "out of distinct byte flips"
            item = bytearray(self.base_bytes)
            item[self.sig_offset + self.positions[i % SIG_SIZE]] ^= 1 + (i // SIG_SIZE) % 255
            return RawTx(bytes(item))
        template, offset, size = self.element_templates[kind]
        item = bytearray(template)
        item[offset:offset + size] = rng.randbytes(size)
        return RawTx(bytes(item))

    def element_template(self, size):
        """The spend of spend2 with a zero element of size bytes: its serialization and the element's offset."""
        data = set_witness(tx_from_hex(self.spend2_raw), [bytes(size), self.leaf, CONTROL]).serialize()
        return bytearray(data), data.index(bytes(size)), size

    def make_block(self, kind, tip_hash, tip_time, height, i, rng):
        """A block on tip_hash with valid proof of work and the invalid item of its kind."""
        txs = [] if kind == "blk_root" else [self.invalid_tx(kind, i, rng)]
        coinbase = create_coinbase(height, script_pubkey=CScript(self.spk), fees=FEE * len(txs))
        block = create_block(hashprev=int(tip_hash, 16), coinbase=coinbase, ntime=tip_time + 1, txlist=txs)
        add_witness_commitment(block)
        if kind == "blk_root":
            block.hashMerkleRoot = rng.getrandbits(256)  # not the root of the transactions; solved below
        wrap_with_filler_parent(block)
        return block

    def preflight(self):
        """Each kind is refused for the reason its phase counts on, before any phase runs. A kind refused for another
        reason would measure another check."""
        node1 = self.nodes[1]
        base = node1.testmempoolaccept([self.base_hex])[0]
        assert base["allowed"], base  # the unflipped spend is valid: the flip is what makes the others invalid
        for kind, reason in (("tx_sig", REASON_SIG), ("tx_elem", REASON_SIG_SIZE), ("tx_over", REASON_PUSH)):
            result = node1.testmempoolaccept([self.invalid_tx(kind, 0, random.Random(0)).serialize().hex()])[0]
            assert not result["allowed"] and reason in result["reject-reason"], (kind, result)
        # The node keeps the hash of a refused block as invalid. The preflight blocks sit on the first tip only and
        # the attack blocks sit on later tips, so they never meet.
        tip = node1.getbestblockhash()
        header = node1.getblockheader(tip)
        for kind, reason in (("blk_sig", REASON_SIG), ("blk_root", REASON_MERKLE), ("blk_over", REASON_PUSH)):
            block = self.make_block(kind, tip, header["time"], header["height"] + 1, 0, random.Random(1))
            result = node1.submitblock(block.serialize().hex())
            assert reason in result, (kind, result)
            assert_equal(node1.getbestblockhash(), tip)

    def settled_lines(self, log_start, marker):
        """The node writes its log asynchronously: poll until the lines containing marker stop growing for a second."""
        deadline = time.monotonic() + 60
        count, since = -1, time.monotonic()
        while True:
            lines = read_log(self.nodes[1], log_start)
            now_count = sum(marker in line for line in lines)
            if now_count != count:
                count, since = now_count, time.monotonic()
            if time.monotonic() - since >= 1 or time.monotonic() > deadline:
                return lines
            time.sleep(0.05)

    def calibrate(self, name, reason, make_item):
        """The first CAL_ITEMS items of the stream, sent with the rejection log on. Every logged refusal must give the
        phase's reason; the items dropped without a log line are counted and bounded."""
        node1 = self.nodes[1]
        p2p = node1.add_p2p_connection(AttackPeer())
        node1.logging(["mempoolrej"], [])
        log_start = node1.debug_log_size(mode="rb")
        try:
            worker = Flood(p2p, make_item, max_items=CAL_ITEMS)
            worker.start()
            worker.join(timeout=300)
            assert not worker.is_alive(), f"{name}: calibration flood did not stop"
        finally:
            node1.logging([], ["mempoolrej"])
            p2p.peer_disconnect()
        assert worker.error is None, f"{name}: {worker.error}"
        assert_equal(worker.sent, CAL_ITEMS)
        assert_equal(worker.acked, CAL_ITEMS)
        lines = self.settled_lines(log_start, "was not accepted:")
        refused = [line for line in lines if "was not accepted:" in line]
        other = [line for line in refused if reason not in line]
        assert not other, f"{name}: {len(other)} of {len(refused)} refusals give another reason, first: {other[0]!r}"
        silent = CAL_ITEMS - len(refused)
        assert silent <= SILENT_LIMIT * CAL_ITEMS, f"{name}: {silent} of {CAL_ITEMS} items dropped without a log line"
        return {"refused": len(refused), "silent": silent}

    def window(self, duration, make_side=None):
        """Mines one block on node 0 every block interval for duration seconds and times each block to node 2. The side
        thread (make_side(deadline)) runs alongside the mining; its CPU and the node's are in the window."""
        node0, node1, node2 = self.nodes[0], self.nodes[1], self.nodes[2]
        interval = self.options.block_interval
        ticks = int(duration // interval)
        pid = node1.process.pid
        cpu_start = cpu_seconds(pid)
        start = time.monotonic()
        side = make_side(start + duration) if make_side else None
        if side:
            side.start()
        delays = []
        for k in range(ticks):
            time.sleep(max(0, start + k * interval - time.monotonic()))
            mined = self.generatetoaddress(node0, 1, self.address, sync_fun=self.no_op)[0]
            t_mined = time.monotonic()
            while node2.getbestblockhash() != mined and time.monotonic() - t_mined < RELAY_TIMEOUT:
                time.sleep(0.001)
            arrived = node2.getbestblockhash() == mined
            delays.append(time.monotonic() - t_mined if arrived else math.inf)
        time.sleep(max(0, start + duration - time.monotonic()))
        if side:
            side.join(timeout=300)
            assert not side.is_alive(), "the attacker did not stop"
        elapsed = time.monotonic() - start
        return {"delays": delays, "cpu": cpu_seconds(pid) - cpu_start, "elapsed": elapsed, "side": side}

    def block_window(self, duration, kind, addr, rng, counter):
        """A window of block attempts with net logging on, as a block attempt needs it (kind None: the control)."""
        node1 = self.nodes[1]
        node1.logging(["net"], [])
        log_start = node1.debug_log_size(mode="rb")
        try:
            win = self.window(duration, make_side=lambda deadline: BlockAttacker(self, kind, addr, deadline, rng, counter))
        finally:
            node1.logging([], ["net"])
        win["log_start"] = log_start
        return win

    def verify_blocks(self, name, reason, side, log_start, addr):
        """Each processed block, in the node's log: the received line, the misbehaviour with the phase's reason, and the
        disconnect of the branch its address takes. Returns the node-side time from the received line to the disconnect."""
        expected = set(side.processed)
        deadline = time.monotonic() + 30
        while True:
            received, misbehaving, disconnected, reasoned = parse_block_log(read_log(self.nodes[1], log_start), reason)
            if all(peer in disconnected for peer in expected) or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        branch = "discouraging" if addr != "127.0.0.1" else "local"
        for peer in side.processed:
            assert peer in received, f"{name}: peer {peer}: no received line"
            assert peer in reasoned, f"{name}: peer {peer}: the block was not refused for {reason!r} in the log"
            assert peer in misbehaving, f"{name}: peer {peer}: no misbehaviour line"
            assert disconnected.get(peer, (None, None))[1] == branch, f"{name}: peer {peer}: no {branch} disconnect"
        latencies = [1000 * (disconnected[peer][0] - received[peer]) for peer in side.processed]
        assert latencies and min(latencies) >= 0, f"{name}: node-side latency {latencies[:3]}"
        return latencies

    def wait_for_line(self, node, log_start, text, timeout=30):
        deadline = time.monotonic() + timeout
        while True:
            if any(text in line for line in read_log(node, log_start)):
                return True
            if time.monotonic() > deadline:
                return False
            time.sleep(0.05)

    def probe_discouragement(self):
        """Node 3 has one inbound slot. A peer that sends an invalid block from the LAN address is discouraged; a second
        connection from that address is then refused at accept ("dropped (discouraged)"), while a loopback connection is
        accepted. With the Discourage call removed the second connection is accepted and this check fails."""
        if self.lan is None:
            self.log.info("discouragement probe: NOT VERIFIED, no non-loopback IPv4 address that accepts TCP on this host")
            return
        node3 = self.nodes[3]
        port = p2p_port(3)
        self.sync_all()
        tip = node3.getbestblockhash()
        header = node3.getblockheader(tip)
        # Not the preflight's block: the honest nodes learn the preflight blocks, so a block with the same hash would be
        # refused as duplicate-invalid, which is not punished. Index PROBE_INDEX makes a new hash.
        block = self.make_block("blk_sig", tip, header["time"], header["height"] + 1, PROBE_INDEX, random.Random(7))
        log_start = node3.debug_log_size(mode="rb")
        node3.logging(["net"], [])
        try:
            before = {p["id"] for p in node3.getpeerinfo()}
            attacker = node3.add_p2p_connection(AttackPeer(), dstaddr=self.lan, dstport=port)
            peer = [p["id"] for p in node3.getpeerinfo() if p["id"] not in before]
            assert_equal(len(peer), 1)
            attacker.send_without_ping(msg_block(block))
            attacker.wait_for_disconnect(timeout=RELAY_TIMEOUT)
            assert self.wait_for_line(node3, log_start, f"Disconnecting and discouraging peer {peer[0]}!"), \
                "the first peer was not discouraged"
            # The second connection from the same address: refused at accept, or accepted (the mutation).
            sock = socket.create_connection((self.lan, port), timeout=5, source_address=(self.lan, 0))
            local_port = sock.getsockname()[1]
            try:
                refused = sock.recv(1) == b""
            except ConnectionResetError:
                refused = True
            except TimeoutError:
                refused = False
            finally:
                sock.close()
            dropped = self.wait_for_line(node3, log_start, f"connection from {self.lan}:{local_port} dropped (discouraged)", timeout=10)
            assert refused and dropped, f"discouraged address {self.lan} was not refused on reconnect (refused={refused}, logged={dropped})"
            deadline = time.monotonic() + 30  # the one inbound slot must be free for the loopback connection
            while any(p["inbound"] for p in node3.getpeerinfo()):
                assert time.monotonic() < deadline, "the probe connection did not leave node 3"
                time.sleep(0.05)
            loop = node3.add_p2p_connection(AttackPeer())  # 127.0.0.1: not discouraged, so accepted
            assert loop.is_connected
            loop.peer_disconnect()
            self.log.info("discouragement probe: %s discouraged; reconnect from it refused (logged as dropped, discouraged); loopback accepted", self.lan)
        finally:
            node3.logging([], ["net"])

    def mature_honest_coins(self, count):
        """Mines until the coinbases of the next count honest transactions are mature (height <= tip - 100)."""
        node0 = self.nodes[0]
        missing = self.honest_next_height + count + 100 - node0.getblockcount()
        if missing > 0:
            self.generatetoaddress(node0, missing, self.address)

    def honest_txs(self, count):
        """Honest transactions, precreated and signed: each spends the coinbase of a height that no earlier call used, to the
        test key. A second measurement in the same run would otherwise re-create transactions that are already mined."""
        node0 = self.nodes[0]
        first = self.honest_next_height
        self.honest_next_height += count
        txs = []
        for j in range(count):
            assert first + j <= node0.getblockcount() - 100, "honest coinbase not mature"
            prev = self.coinbase_utxo(node0, first + j)
            raw = node0.createrawtransaction([{"txid": prev["txid"], "vout": 0}], [{self.address: round(prev["amount"] - 0.001, 8)}])
            signed = node0.signrawtransactionwithkey(raw, [f"slh:{self.key['seckey']}"], [prev])
            assert signed["complete"], signed
            txs.append(signed["hex"])
        return txs

    def wait_for_tip(self, node, block_hash, t0):
        """Seconds from t0 until node's tip is block_hash, or None after HOSTILE_OBS_TIMEOUT (a failure)."""
        while True:
            if node.getbestblockhash() == block_hash:
                return time.monotonic() - t0
            if time.monotonic() - t0 > HOSTILE_OBS_TIMEOUT:
                return None
            time.sleep(0.002)

    def wait_for_mempool(self, node, txid, t0):
        """Seconds from t0 until node has txid in its mempool, or None after HOSTILE_OBS_TIMEOUT (a failure)."""
        while True:
            try:
                node.getmempoolentry(txid)
                return time.monotonic() - t0
            except JSONRPCException:
                pass
            if time.monotonic() - t0 > HOSTILE_OBS_TIMEOUT:
                return None
            time.sleep(0.002)

    def honest_schedule(self, honest, cycles, cycle, start):
        """Node 0 mines an empty block at start + k * cycle and sends honest[k] half a cycle later, whatever the
        observations say. Node 2 is watched by a HonestObserver thread, so a slow relay cannot stretch the schedule: the attack
        window covers all the honest transactions. Returns the block and transaction latencies (seconds, None at the cap)."""
        node0, node2 = self.nodes[0], self.nodes[2]
        observer = HonestObserver(node2)
        observer.start()
        for k in range(cycles):
            time.sleep(max(0.0, start + k * cycle - time.monotonic()))
            mined = node0.generateblock(self.address, [], called_by_framework=True)["hash"]  # no framework sync: the relay timing is node 2's
            observer.expect_block(mined, time.monotonic())
            time.sleep(max(0.0, start + k * cycle + cycle / 2 - time.monotonic()))
            txid = node0.sendrawtransaction(honest[k])
            self.first_honest_sent = True
            observer.expect_tx(txid, time.monotonic())
        observer.close()
        observer.join(timeout=HOSTILE_OBS_TIMEOUT + 30)
        assert observer.error is None and not observer.is_alive(), f"honest observation: {observer.error or 'still running'}"
        return observer.results()

    def hostile_measurement(self, count, duration, cycle, logging=False):
        """The hostile measurement. count loopback peers send invalid-signature transactions to node 1 as fast as
        each connection allows; node 0 mines one block per cycle and sends one honest transaction per cycle (half a cycle
        after the block); node 2, the far honest node, times both. Honest blocks are empty (generateblock with no
        transactions), so the honest transactions stay in the mempools. Node 1's CPU is sampled every second. With logging,
        node 1's log gives the transactions processed per connection and the connections disconnected."""
        node0, node1 = self.nodes[0], self.nodes[1]
        cycles = int(duration // cycle)
        # Honest transactions spend the coinbases of heights 2 to cycles + 3: mature at a tip of 181 (height <= 81).
        self.generatetoaddress(node0, 60, self.address)
        self.sync_all()
        self.mature_honest_coins(cycles + HOSTILE_HONEST_MARGIN)
        honest = self.honest_txs(cycles + HOSTILE_HONEST_MARGIN)
        self.sync_all()
        counter = itertools.count()

        def make_item():
            return self.flood_item("tx_sig", next(counter), None)

        if not logging:
            # Production logging for a measurement: no debug category on the three honest nodes and the attacked node
            # (the framework starts nodes with -debug -loglevel=trace; A3's CPU windows used logging([], [...]) the same way).
            for node in self.nodes[:3]:
                node.logging([], ["all"])
        peers, ids = [], []
        for _ in range(count):
            before = {p["id"] for p in node1.getpeerinfo()}
            p2p = node1.add_p2p_connection(AttackPeer())
            peer = [p["id"] for p in node1.getpeerinfo() if p["id"] not in before]
            assert_equal(len(peer), 1)
            peers.append(p2p)
            ids.append(peer[0])
        if logging:
            node1.logging(["mempoolrej", "net"], [])
        log_start = node1.debug_log_size(mode="rb")
        start = time.monotonic()
        end = start + duration
        floods = [Flood(p2p, make_item, deadline=end) for p2p in peers]
        for flood in floods:
            flood.start()
        sampler = HostileSampler(node1.process.pid, end, floods)
        sampler.start()
        watcher = DropWatcher(peers, end)
        watcher.start()
        load = os.getloadavg()
        block_obs, tx_obs = self.honest_schedule(honest, cycles, cycle, start)
        time.sleep(max(0.0, end - time.monotonic()))
        for flood in floods:
            flood.join(timeout=120)
        sampler.join(timeout=120)
        if logging:
            node1.logging([], ["mempoolrej", "net"])
        processed = disconnected = None
        if logging:
            lines = self.settled_lines(log_start, "was not accepted:")
            processed = [sum(1 for line in lines if f"peer={pid} was not accepted:" in line) for pid in ids]
            disconnected = sum(1 for pid in ids if any(f"disconnecting but not discouraging local peer {pid}!" in line
                                                       or f"discouraging peer {pid}!" in line for line in lines))
        connected_at_end = sum(1 for p2p in peers if p2p.is_connected)
        sent = sum(flood.sent for flood in floods)
        acked = sum(flood.acked for flood in floods)

        def summary(obs):
            values = [x if x is not None else HOSTILE_OBS_TIMEOUT for x in obs]
            done = [x for x in obs if x is not None]
            return {"count": len(obs), "failures": len(obs) - len(done),
                    "median_ms": 1000 * statistics.median(values), "p90_ms": 1000 * nearest_rank(values, 0.9),
                    "p99_ms": 1000 * nearest_rank(values, 0.99), "max_ms": 1000 * max(values),
                    "cap_share": (len(obs) - len(done)) / len(obs)}

        cores_median, cores_max = cpu_cores(sampler.samples)
        last_drop = watcher.last_drop(start)
        return {"hostile": count, "duration": duration, "cycle": cycle, "seed": self.options.seed,
                "logging": logging, "last_drop_s": last_drop, "cpu_cores_median": cores_median, "cpu_cores_max": cores_max,
                "load_average_start": load, "load_average_end": os.getloadavg(),
                "node_pid": node1.process.pid, "blocks": summary(block_obs), "txs": summary(tx_obs),
                "block_obs": block_obs, "tx_obs": tx_obs, "sent": sent, "acked": acked, "acked_per_s": acked / duration,
                "sent_per_connection_per_s": [f.sent / duration for f in floods],
                "acked_per_connection": [f.acked for f in floods], "connected_at_end": connected_at_end,
                "disconnected": disconnected, "processed_per_peer": processed,
                "flood_errors": [flood.error for flood in floods if flood.error], "samples": sampler.samples}

    def reconnect_measurement(self, addr, duration, cycle):
        """ reconnecting attacker: the Reconnector from addr for duration seconds, with the honest measurement of
        hostile_measurement (node 0 mines and sends, node 2 times). Node 1's logging is off, as in the hostile measurement, so
        the transactions the node processed are the acknowledged ones (a lower bound: a pong is needed)."""
        node0, node1 = self.nodes[0], self.nodes[1]
        cycles = int(duration // cycle)
        self.generatetoaddress(node0, 60, self.address)
        self.sync_all()
        self.mature_honest_coins(cycles + HOSTILE_HONEST_MARGIN)
        honest = self.honest_txs(cycles + HOSTILE_HONEST_MARGIN)
        self.sync_all()
        counter = itertools.count()
        for node in self.nodes[:3]:
            node.logging([], ["all"])
        start = time.monotonic()
        end = start + duration
        attacker = Reconnector(self, addr, end, counter)
        sampler = HostileSampler(node1.process.pid, end, [attacker])
        attacker.start()
        sampler.start()
        block_obs, tx_obs = self.honest_schedule(honest, cycles, cycle, start)
        time.sleep(max(0.0, end - time.monotonic()))
        attacker.join(timeout=120)
        sampler.join(timeout=120)

        def summary(obs):
            values = [x if x is not None else HOSTILE_OBS_TIMEOUT for x in obs]
            done = [x for x in obs if x is not None]
            return {"count": len(obs), "failures": len(obs) - len(done),
                    "median_ms": 1000 * statistics.median(values), "p90_ms": 1000 * nearest_rank(values, 0.9),
                    "p99_ms": 1000 * nearest_rank(values, 0.99), "max_ms": 1000 * max(values),
                    "cap_share": (len(obs) - len(done)) / len(obs)}

        cores_median, cores_max = cpu_cores(sampler.samples)
        drops = [t - start for t in attacker.drops]
        return {"mode": "reconnect", "address": addr, "duration": duration, "cycle": cycle, "seed": self.options.seed,
                "attempts": attacker.attempts, "successes": attacker.successes,
                "refused": attacker.attempts - attacker.successes, "drops": len(attacker.drops),
                "connected_at_end": attacker.connected_at_end, "sent": attacker.sent, "acked": attacker.acked,
                "acked_per_s": attacker.acked / duration, "last_drop_s": max(drops) if drops else None,
                "cpu_cores_median": cores_median, "cpu_cores_max": cores_max, "blocks": summary(block_obs),
                "txs": summary(tx_obs), "block_obs": block_obs, "tx_obs": tx_obs, "node_pid": node1.process.pid,
                "flood_error": attacker.error}

    def run_reconnect(self):
        opts = self.options
        if opts.reconnect == "lan" and self.lan is None:
            raise AssertionError("reconnect lan: NOT VERIFIED, no LAN address that accepts TCP on this host")
        addr = self.lan if opts.reconnect == "lan" else "127.0.0.1"
        result = self.reconnect_measurement(addr, opts.duration, opts.block_interval)
        self.log.info("reconnect %s (%s) | attempts %d, successes %d, refused %d | drops %d, connected at end %d | sent %d, acked %d (%.1f/s) | cpu median %s max %s cores | last drop %s s | blocks %s | txs %s | error %s",
                      opts.reconnect, addr, result["attempts"], result["successes"], result["refused"], result["drops"],
                      result["connected_at_end"], result["sent"], result["acked"], result["acked_per_s"],
                      result["cpu_cores_median"], result["cpu_cores_max"], result["last_drop_s"], result["blocks"],
                      result["txs"], result["flood_error"])
        if opts.out:
            with open(opts.out, "w") as f:
                json.dump(result, f)

    def run_worst_case(self):
        """ worst case per peer: one transaction of 24 inputs (23 valid signatures, input 23 invalid), sent by 20 fresh
        loopback peers one after another. Repetition r flips byte 1000 + r of input 23's signature, so no repetition is a
        recent reject. Node 1's CPU over the 20 connections (ps -o time=, 10 ms resolution)."""
        opts = self.options
        node0, node1 = self.nodes[0], self.nodes[1]
        inputs, reps = 24, 20
        self.generatetoaddress(node0, max(0, 2 + inputs + 100 - node0.getblockcount()), self.address)
        prevs = [self.coinbase_utxo(node0, height) for height in range(2, 2 + inputs)]
        raw = node0.createrawtransaction([{"txid": p["txid"], "vout": 0} for p in prevs],
                                         [{self.address: round(sum(p["amount"] for p in prevs) - 0.001, 8)}])
        signed = node0.signrawtransactionwithkey(raw, [f"slh:{self.key['seckey']}"], prevs)
        assert signed["complete"], signed
        base = tx_from_hex(signed["hex"])
        stacks = [bytes(base.wit.vtxinwit[i].scriptWitness.stack[0]) for i in range(inputs)]
        assert all(len(s) == SIG_SIZE for s in stacks)
        self.sync_all()
        cpu_start = cpu_seconds(node1.process.pid)
        per_rep_cpu, seconds, dropped = [], [], []
        for rep in range(reps):
            tx = tx_from_hex(signed["hex"])
            sig = bytearray(stacks[-1])
            sig[1000 + rep] ^= 0x01
            tx.wit.vtxinwit[inputs - 1].scriptWitness.stack = [bytes(sig), self.leaf, CONTROL]
            p2p = node1.add_p2p_connection(AttackPeer())
            cpu0 = cpu_seconds(node1.process.pid)
            t0 = time.monotonic()
            p2p.send_without_ping(RawTx(tx.serialize()))
            dropped.append(wait_disconnected(p2p, RELAY_TIMEOUT))
            seconds.append(time.monotonic() - t0)
            per_rep_cpu.append(cpu_seconds(node1.process.pid) - cpu0)
            node1.p2ps.remove(p2p)
        cpu_total = cpu_seconds(node1.process.pid) - cpu_start
        result = {"mode": "worst-case", "inputs": inputs, "failing_input": inputs - 1, "repetitions": reps,
                  "dropped": sum(dropped), "cpu_total_s": cpu_total, "cpu_per_peer_s": cpu_total / reps,
                  "rep_seconds": seconds, "rep_cpu_s": per_rep_cpu, "node_pid": node1.process.pid}
        self.log.info("worst case: %d inputs (%d valid, input %d invalid) | %d of %d peers dropped | node CPU %.2f s total, %.3f s per peer | rep wall median %.3f s, max %.3f s | rep CPU (10 ms resolution) median %.2f s, max %.2f s",
                      inputs, inputs - 1, inputs - 1, sum(dropped), reps, cpu_total, cpu_total / reps, statistics.median(seconds),
                      max(seconds), statistics.median(per_rep_cpu), max(per_rep_cpu))
        assert all(dropped), f"worst case: {reps - sum(dropped)} connections not dropped"
        if opts.out:
            with open(opts.out, "w") as f:
                json.dump(result, f)

    def write_pooled_record(self, index, excluded=None, error=None, load=None, windows=None):
        """The JSON of one pooled run: its windows, its exclusion (with the reason) or its error."""
        record = {"run": index, "excluded": excluded is not None, "reason": excluded, "error": error,
                  "load_start": list(load) if load is not None else None, "windows": windows or [], "seed": self.options.seed}
        if self.options.out:
            with open(self.options.out, "w") as f:
                json.dump(record, f)
        return record

    def run_pooled(self, index):
        """ pooled flood gate, one run: the windows N=0, N=8, N=0, N=8 (procedure in the module comment)."""
        windows = self.pooled_windows = []
        load = os.getloadavg()
        for arm in POOLED_ARMS:
            hostile = 0 if arm == "N0" else POOLED_HOSTILE
            result = self.hostile_measurement(hostile, POOLED_WINDOW_DURATION, HOSTILE_PASS_CYCLE)
            window = {"arm": arm, "hostile": hostile, "connected_at_end": result["connected_at_end"],
                      "disconnected": hostile - result["connected_at_end"], "blocks": result["blocks"], "txs": result["txs"],
                      "block_obs": result["block_obs"], "tx_obs": result["tx_obs"]}
            windows.append(window)
            self.log.info("pooled run %d | window %d %s | txs median %.1f ms, p90 %.1f ms, at cap %d | blocks p99 %.1f ms | disconnected %d of %d",
                          index, len(windows), arm, result["txs"]["median_ms"], result["txs"]["p90_ms"], result["txs"]["failures"],
                          result["blocks"]["p99_ms"], window["disconnected"], hostile)
        self.write_pooled_record(index, windows=windows, load=load)
        failures = []
        for window in windows:
            if window["hostile"] and window["disconnected"] != window["hostile"]:
                failures.append(f"{window['arm']}: {window['disconnected']} of {window['hostile']} attackers disconnected")
            if window["blocks"]["p99_ms"] >= HOSTILE_P99_BLOCK_MS:
                failures.append(f"{window['arm']}: block p99 {window['blocks']['p99_ms']:.1f} ms")
            if window["txs"]["failures"]:
                failures.append(f"{window['arm']}: {window['txs']['failures']} honest transactions at the cap")
        n0 = [x for w in windows if w["arm"] == "N0" for x in w["tx_obs"] if x is not None]
        n8 = [x for w in windows if w["arm"] == "N8" for x in w["tx_obs"] if x is not None]
        self.log.info("pooled run %d | median N=8 / N=0 = %.3f (stop above %.1f)", index,
                      statistics.median(n8) / statistics.median(n0), POOLED_RATIO_STOP)
        assert not failures, f"pooled run {index}: " + "; ".join(failures)

    def run_hostile(self, count):
        """--hostile N: the measurement on its own, written to --out (no phases)."""
        opts = self.options
        result = self.hostile_measurement(count, opts.duration, opts.block_interval)
        self.log.info("hostile %d | blocks %s | txs %s | sent %d acked %d (%.0f/s) | connected at end %d/%d | errors %d",
                      count, result["blocks"], result["txs"], result["sent"], result["acked"], result["acked_per_s"],
                      result["connected_at_end"], count, len(result["flood_errors"]))
        if opts.out:
            with open(opts.out, "w") as f:
                json.dump(result, f)

    def hostile_pass_line(self):
        """ pass line at the short default: N = 8, 60 s, a block and a transaction every 2 s, with the node's log on.
        Hard checks of this one run (CTO): every connection disconnected after its one invalid transaction, which the
        node processed alone; blocks: none unrelayed within HOSTILE_OBS_TIMEOUT, and p99 under HOSTILE_P99_BLOCK_MS (absolute);
        honest transactions: none at the cap (HOSTILE_OBS_TIMEOUT). One run stops only when the median of its N = 8 transaction
        latencies is above POOLED_RATIO_STOP times the median of its N = 0 ones (single_run_stop_ok). The median and p90
        acceptance is the pooled five-run gate (--pool-gate), not this run. The node CPU and the time of the last drop are
        reported, not gated."""
        base = self.hostile_measurement(0, HOSTILE_PASS_DURATION, HOSTILE_PASS_CYCLE, logging=True)
        result = self.hostile_measurement(HOSTILE_PASS_COUNT, HOSTILE_PASS_DURATION, HOSTILE_PASS_CYCLE, logging=True)
        blocks, txs, base_txs = result["blocks"], result["txs"], base["txs"]
        ok_stop = single_run_stop_ok(base_txs["median_ms"], txs["median_ms"])
        self.log.info("hostile pass line | N %d, %d s | blocks %d, p99 %.1f ms, failures %d | txs median %.1f ms (N=0 %.1f ms, "
                      "ratio %.3f, stop above %.1f), p90 %.1f ms (N=0 %.1f ms), at cap %d | disconnected %d of %d | "
                      "processed per peer %s | node CPU %.2f cores (N=0 %.2f) | last drop %s s",
                      HOSTILE_PASS_COUNT, HOSTILE_PASS_DURATION, blocks["count"], blocks["p99_ms"], blocks["failures"],
                      txs["median_ms"], base_txs["median_ms"], txs["median_ms"] / base_txs["median_ms"], POOLED_RATIO_STOP,
                      txs["p90_ms"], base_txs["p90_ms"], txs["failures"], result["disconnected"], HOSTILE_PASS_COUNT,
                      sorted(set(result["processed_per_peer"])), result["cpu_cores_median"] or 0, base["cpu_cores_median"] or 0,
                      None if result["last_drop_s"] is None else round(result["last_drop_s"], 2))
        assert blocks["count"] >= 20 and txs["count"] >= 20, f"hostile: {blocks['count']} blocks, {txs['count']} txs, need 20"
        assert blocks["failures"] == 0, f"hostile: {blocks['failures']} blocks not relayed within {HOSTILE_OBS_TIMEOUT} s"
        assert blocks["p99_ms"] < HOSTILE_P99_BLOCK_MS, f"hostile: block relay p99 {blocks['p99_ms']:.1f} ms"
        assert txs["failures"] == 0, f"hostile: {txs['failures']} honest transactions at the cap of {HOSTILE_OBS_TIMEOUT} s"
        assert ok_stop, (f"hostile: tx median {txs['median_ms']:.1f} ms is above {POOLED_RATIO_STOP} x the N=0 median "
                         f"{base_txs['median_ms']:.1f} ms: stop and report")
        assert result["disconnected"] == HOSTILE_PASS_COUNT and result["connected_at_end"] == 0, "hostile: a connection survived"
        assert all(n == 1 for n in result["processed_per_peer"]), f"hostile: processed per peer {result['processed_per_peer']}"

    def punish_per_connection(self, name, reason, make_item, count):
        """Each connection sends one invalid transaction, refused under consensus flags. The node disconnects that
        connection alone (loopback is never discouraged), logs the punishment and the reason, and processes exactly one
        transaction from each connection."""
        node1 = self.nodes[1]
        node1.logging(["mempoolrej", "net"], [])
        log_start = node1.debug_log_size(mode="rb")
        ids = []
        try:
            for _ in range(count):
                before = {p["id"] for p in node1.getpeerinfo()}
                p2p = node1.add_p2p_connection(AttackPeer())
                peer = [p["id"] for p in node1.getpeerinfo() if p["id"] not in before]
                assert_equal(len(peer), 1)
                p2p.send_without_ping(make_item())
                assert wait_disconnected(p2p, RELAY_TIMEOUT), f"{name}: peer {peer[0]} was not disconnected"
                node1.p2ps.remove(p2p)
                ids.append(peer[0])
        finally:
            node1.logging([], ["mempoolrej", "net"])
        lines = self.settled_lines(log_start, "was not accepted:")
        for pid in ids:
            refused = [line for line in lines if f"peer={pid} was not accepted:" in line]
            assert_equal(len(refused), 1)  # processed per peer id = 1
            assert reason in refused[0], f"{name}: peer {pid}: refused for another reason: {refused[0]!r}"
            punished = [line for line in lines if f"Misbehaving: peer={pid}: invalid-consensus-script (" in line]
            assert len(punished) == 1 and reason in punished[0], f"{name}: peer {pid}: no punishment line with the reason"
            assert any(f"disconnecting but not discouraging local peer {pid}!" in line for line in lines), \
                f"{name}: peer {pid}: no disconnect line"
        self.log.info("%s | %d connections, one invalid transaction each: all disconnected with the reason logged", name, count)
        return {"phase": name, "sent": count, "items": count, "rate": None, "disconnected": count,
                "cpu_ms_per_item": None, "delay": []}

    def check_delays(self, name, delays):
        assert len(delays) >= MIN_BLOCKS, f"{name}: {len(delays)} blocks, need {MIN_BLOCKS}"
        assert max(delays) < MAX_RELAY_DELAY, f"{name}: honest block relay took {max(delays):.3f} s"

    def control_window(self, name, addr, base_rate):
        """A control window: the connections of a block attempt, no invalid block. Returns its CPU per attempt (s)."""
        opts = self.options
        control = self.block_window(opts.duration, None, addr, random.Random(opts.seed), itertools.count())
        assert control["side"].error is None, f"{name}: {control['side'].error}"
        self.check_delays(name, control["delays"])
        attempts = control["side"].attempts
        per_attempt = (control["cpu"] - base_rate * control["elapsed"]) / attempts
        self.log.info("%s | attempts %d (%.1f/s) | CPU per attempt %.3f ms | delay median %.1f ms, max %.1f ms", name,
                      attempts, attempts / control["elapsed"], 1000 * per_attempt,
                      1000 * statistics.median(control["delays"]), 1000 * max(control["delays"]))
        return per_attempt

    def run_test(self):
        opts = self.options
        if opts.pooled_run is None:
            return self.run_test_inner()
        self.first_honest_sent = False
        self.pooled_error = None
        load = os.getloadavg()
        if load[0] >= HOST_LOAD_LIMIT:
            self.log.info("pooled run %d EXCLUDED: 1-minute load average %.2f at the start (limit %.1f)", opts.pooled_run, load[0], HOST_LOAD_LIMIT)
            self.write_pooled_record(opts.pooled_run, excluded=f"load average {load[0]:.2f} at the start, limit {HOST_LOAD_LIMIT}", load=load)
            return
        try:
            self.run_test_inner()
        except Exception as e:
            reason = "harness error before the first honest transaction" if not self.first_honest_sent else None
            self.log.info("pooled run %d error: %r (%s)", opts.pooled_run, e, reason or "after the first honest transaction: the run counts")
            self.write_pooled_record(opts.pooled_run, excluded=reason, error=repr(e), load=load,
                                     windows=getattr(self, "pooled_windows", []))
            raise

    def run_test_inner(self):
        opts = self.options
        node1 = self.nodes[1]
        assert opts.duration >= MIN_BLOCKS * opts.block_interval, "a window needs at least 20 honest blocks"
        assert CAL_ITEMS % BATCH == 0
        addr = self.lan or "127.0.0.1"
        self.log.info("block attacks from %s", self.lan or "127.0.0.1 (no non-loopback IPv4 address on this host)")
        rng = random.Random(opts.seed)
        self.positions = list(range(SIG_SIZE))
        rng.shuffle(self.positions)
        self.honest_next_height = 2  # the next coinbase height an honest transaction spends (honest_txs)

        key = self.nodes[0].createslhdsakey(KEY_SEED.hex())
        self.address = key["address"]
        self.key = key
        self.spk = bytes.fromhex(key["scriptPubKey"])
        self.leaf = bytes.fromhex(key["leaf_script"])
        self.generatetoaddress(self.nodes[0], 121, self.address)
        prev = self.coinbase_utxo(self.nodes[0], 1)
        raw = self.nodes[0].createrawtransaction([{"txid": prev["txid"], "vout": 0}], [{self.address: 49.999}])
        signed = self.nodes[0].signrawtransactionwithkey(raw, [f"slh:{key['seckey']}"], [prev])
        assert signed["complete"], signed
        self.base_hex = signed["hex"]
        self.base_bytes = bytes.fromhex(self.base_hex)
        self.base_sig = tx_from_hex(self.base_hex).wit.vtxinwit[0].scriptWitness.stack[0]
        assert_equal(len(self.base_sig), SIG_SIZE)
        self.sig_offset = self.base_bytes.index(self.base_sig)
        prev2 = self.coinbase_utxo(self.nodes[0], 2)
        self.spend2_raw = self.nodes[0].createrawtransaction([{"txid": prev2["txid"], "vout": 0}], [{self.address: 49.999}])
        self.element_templates = {
            "tx_elem": self.element_template(ELEMENT_LIMIT),
            "tx_over": self.element_template(ELEMENT_LIMIT + 1),
        }
        self.sync_all()
        if opts.hostile is not None:
            self.run_hostile(opts.hostile)
            return
        if opts.pooled_run is not None:
            self.run_pooled(opts.pooled_run)
            return
        if opts.reconnect is not None:
            self.run_reconnect()
            return
        if opts.worst_case:
            self.run_worst_case()
            return
        self.preflight()
        self.sync_all()
        self.probe_discouragement()

        self.log.info("baseline: %s s, no attacker", opts.duration)
        baseline = self.window(opts.duration)
        self.check_delays("baseline", baseline["delays"])
        base_rate = baseline["cpu"] / baseline["elapsed"]
        self.log.info("baseline | blocks %d | delay median %.1f ms, max %.1f ms", len(baseline["delays"]),
                      1000 * statistics.median(baseline["delays"]), 1000 * max(baseline["delays"]))
        self.log.info("baseline CPU of node 1: %.2f s per %.1f s window", baseline["cpu"], baseline["elapsed"])

        controls = [self.control_window("control A (before the block phases)", addr, base_rate)]
        rows, blocks = [], []
        for index, (name, kind, reason) in enumerate(PHASES, start=1):
            phase_rng = random.Random(opts.seed * 100 + index)
            counter = itertools.count()
            self.log.info("%s: load average %.2f %.2f %.2f at the start", name, *os.getloadavg())
            if kind in PUNISHED_TX_KINDS:
                def make_item(kind=kind, counter=counter, phase_rng=phase_rng):
                    return self.flood_item(kind, next(counter), phase_rng)

                rows.append(self.punish_per_connection(name, reason, make_item, PUNISH_CONNECTIONS))
            elif kind in TX_KINDS:
                def make_item(kind=kind, counter=counter, phase_rng=phase_rng):
                    return self.flood_item(kind, next(counter), phase_rng)

                cal = self.calibrate(name, reason, make_item)
                self.log.info("%s | calibration: %d items, %d refused for the reason, %d dropped without a log line "
                              "(recent-rejects filter hits)", name, CAL_ITEMS, cal["refused"], cal["silent"])
                p2p = node1.add_p2p_connection(AttackPeer())
                win = self.window(opts.duration, make_side=lambda deadline, p2p=p2p, make_item=make_item:
                                  Flood(p2p, make_item, deadline=deadline))
                worker = win["side"]
                stayed = p2p.is_connected
                p2p.peer_disconnect()
                assert worker.error is None, f"{name}: {worker.error}"
                items, sent = worker.acked, worker.sent
                assert items > 0, f"{name}: no transaction was processed"
                # MNH-10.1: refused by the preflight (a consensus-limit violation), so the connection is not punished.
                assert stayed, f"{name}: a refusal by the preflight disconnected the peer"
                disconnects = 0
                excess = win["cpu"] - base_rate * win["elapsed"]
                per_item_ms = 1000 * excess / items
                assert per_item_ms <= CPU_BOUND_MS, f"{name}: {per_item_ms:.2f} ms of CPU per item > {CPU_BOUND_MS} ms"
                self.check_delays(name, win["delays"])
                rate = sent / win["elapsed"]
                self.log.info("%s | sent %d acknowledged %d | rate %.0f/s | disconnected %d | CPU per acknowledged item "
                              "%.3f ms | delay median %.1f ms, max %.1f ms", name, sent, items, rate, disconnects,
                              per_item_ms, 1000 * statistics.median(win["delays"]), 1000 * max(win["delays"]))
                rows.append({"phase": name, "sent": sent, "items": items, "rate": rate, "disconnected": disconnects,
                             "cpu_ms_per_item": per_item_ms, "delay": win["delays"]})
            else:
                win = self.block_window(opts.duration, kind, addr, phase_rng, counter)
                side = win["side"]
                assert side.error is None, f"{name}: {side.error}"
                assert side.processed, f"{name}: no block was processed"
                latencies = self.verify_blocks(name, reason, side, win["log_start"], addr)
                rate = side.attempts / win["elapsed"]
                assert rate >= MIN_ATTACK_RATE, f"{name}: {rate:.1f} attempts/s < {MIN_ATTACK_RATE}"
                self.check_delays(name, win["delays"])
                excess = win["cpu"] - base_rate * win["elapsed"]
                self.log.info("%s | attempts %d (%.1f/s) | processed %d | stale before send %d | stale after send %d | "
                              "raw CPU per attempt %.3f ms | delay median %.1f ms, max %.1f ms | node-side disconnect "
                              "median %.1f ms, max %.1f ms", name, side.attempts, rate, len(side.processed),
                              side.stale_before, side.stale_after, 1000 * excess / side.attempts,
                              1000 * statistics.median(win["delays"]), 1000 * max(win["delays"]),
                              statistics.median(latencies), max(latencies))
                blocks.append({"phase": name, "attempts": side.attempts, "processed": len(side.processed), "rate": rate,
                               "excess": excess, "delay": win["delays"], "latencies": latencies})
        controls.append(self.control_window("control B (after the block phases)", addr, base_rate))
        control_per_attempt = statistics.mean(controls)
        self.log.info("control CPU per attempt: A %.3f ms, B %.3f ms, mean %.3f ms (spread %.3f ms)",
                      1000 * controls[0], 1000 * controls[1], 1000 * control_per_attempt,
                      1000 * abs(controls[0] - controls[1]))
        for block in blocks:
            net = block["excess"] - control_per_attempt * block["attempts"]
            per_item_ms = 1000 * net / block["processed"]
            assert per_item_ms <= CPU_BOUND_MS, f"{block['phase']}: {per_item_ms:.2f} ms of CPU per item > {CPU_BOUND_MS} ms"
            self.log.info("%s | CPU per processed block, net of the control: %.3f ms | disconnected %d of %d attempts",
                          block["phase"], per_item_ms, block["processed"], block["attempts"])
            rows.append({"phase": block["phase"], "sent": block["attempts"], "items": block["processed"],
                         "rate": block["rate"], "disconnected": block["processed"], "cpu_ms_per_item": per_item_ms,
                         "delay": block["delay"], "latencies": block["latencies"]})
        measured = [row for row in rows if row["cpu_ms_per_item"] is not None]
        worst = max(measured, key=lambda row: row["cpu_ms_per_item"])
        self.log.info("worst item kind by CPU per item: %s (%.3f ms)", worst["phase"], worst["cpu_ms_per_item"])
        self.hostile_pass_line()


def pool_gate(paths):
    """ pooled flood gate (CTO; procedure in the module comment): the table and the verdict over the run files.
    Returns 0 for a pass, 1 for a fail, 2 when the counted runs are not five, 3 when a run is above POOLED_RATIO_STOP."""
    runs = sorted((json.load(open(path)) for path in paths), key=lambda run: run["run"])
    rows, failures, ratios, n0_all, n8_all = [], [], [], [], []
    counted = [run for run in runs if not run["excluded"]]
    for run in runs:
        if run["excluded"]:
            rows.append(f"run {run['run']}: EXCLUDED ({run['reason']})")
    if len(counted) != POOLED_RUNS:
        print("\n".join(rows) + f"\nNOT DECIDED: {len(counted)} counted runs, {POOLED_RUNS} needed")
        return 2
    for run in counted:
        if run.get("error"):
            failures.append(f"run {run['run']}: error {run['error']}")
            rows.append(f"run {run['run']}: FAILED ({run['error']})")
            continue
        n0 = [x if x is not None else HOSTILE_OBS_TIMEOUT for w in run["windows"] if w["arm"] == "N0" for x in w["tx_obs"]]
        n8 = [x if x is not None else HOSTILE_OBS_TIMEOUT for w in run["windows"] if w["arm"] == "N8" for x in w["tx_obs"]]
        for w in run["windows"]:
            if w["hostile"] and w["disconnected"] != w["hostile"]:
                failures.append(f"run {run['run']} {w['arm']}: {w['disconnected']} of {w['hostile']} attackers disconnected")
            if w["blocks"]["p99_ms"] >= HOSTILE_P99_BLOCK_MS:
                failures.append(f"run {run['run']} {w['arm']}: block p99 {w['blocks']['p99_ms']:.1f} ms")
            if w["txs"]["failures"]:
                failures.append(f"run {run['run']} {w['arm']}: {w['txs']['failures']} honest transactions at the cap")
        ratio = statistics.median(n8) / statistics.median(n0)
        ratios.append(ratio)
        n0_all += n0
        n8_all += n8
        rows.append(f"run {run['run']}: N=0 median {statistics.median(n0):.1f} p90 {nearest_rank(sorted(n0), 0.9):.1f} s | "
                    f"N=8 median {statistics.median(n8):.1f} p90 {nearest_rank(sorted(n8), 0.9):.1f} s | median ratio {ratio:.3f}")
    print("\n".join(rows))
    if failures:
        print("HARD CHECKS FAILED:\n" + "\n".join(failures))
    if any(run.get("error") for run in counted) or failures:
        print("VERDICT: FAIL (a counted run did not pass its hard checks)")
        return 1
    median_ratio = statistics.median(n8_all) / statistics.median(n0_all)
    p90_ratio = nearest_rank(sorted(n8_all), 0.9) / nearest_rank(sorted(n0_all), 0.9)
    print(f"pooled: N=0 median {statistics.median(n0_all):.1f} s, N=8 median {statistics.median(n8_all):.1f} s, "
          f"median ratio {median_ratio:.3f} (limit {POOLED_MEDIAN_LIMIT:.2f}); p90 ratio {p90_ratio:.3f} (limit {POOLED_P90_LIMIT:.2f}); "
          f"per-run median ratios {', '.join(f'{r:.3f}' for r in ratios)}")
    if any(r > POOLED_RATIO_STOP for r in ratios):
        print(f"VERDICT: STOP (a run is above {POOLED_RATIO_STOP:.1f}x on the median: report it, do not pass the pool)")
        return 3
    if median_ratio <= POOLED_MEDIAN_LIMIT and p90_ratio <= POOLED_P90_LIMIT:
        print("VERDICT: PASS")
        return 0
    print("VERDICT: FAIL (pooled gate)")
    return 1


if __name__ == '__main__':
    if "--pool-gate" in sys.argv:
        sys.exit(pool_gate(sys.argv[sys.argv.index("--pool-gate") + 1:]))
    MnhInvalidFloodTest(__file__).main()

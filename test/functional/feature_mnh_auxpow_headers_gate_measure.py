#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The cost of the headers-sync gate bound, in numbers. Not run by test_runner.py.

Round 2 (review of bf2b5e22d7): the relay endpoint is the processing of the response, not its arrival; the holders answer
their presync and their first REDOWNLOAD request 119 s after each was sent; the 1 s steps across the bound are a separate run.

Part relay: one REDOWNLOAD headers message with real-shaped AuxPoW proofs, served by node 0 (or node 1) to a fresh node 2
over a TCP relay with a rate limit (one piece of capacity: next_free = max(now, next_free) + piece / rate) and a fixed one-way
delay of 50 ms (100 ms RTT). The proofs have the measured median parent coinbase (401 bytes, doc/menhir/measurements/
auxpow-coinbase-size) on node 0, and the largest measured one (2,244 bytes) on node 1, whose messages the 3.5 MB threshold
cuts. Each parent has a merkle branch of depth 12 and an empty chain branch. The parent block is synthetic: its sibling hashes
come from a fixed seed, and the node checks only the merkle path, the parent's proof of work and the coinbase's position,
never the parent's transactions. Three times are reported for the response (a non-final message, so the node sends its next
REDOWNLOAD request after processing it): the transfer complete (the 'received: headers' line of node 2, and the relay's last
write), the processed time (the relay's arrival of that next request, sent from the last step of ProcessHeadersMessage for a
buffered message: src/net_processing.cpp:3656 and the return at :3668), and the difference, the processing part.

Part stack: k holders on mock time. Each answers its two presync requests and its first REDOWNLOAD request answers_s after
each was sent (--measure-presync-s, 119 s; the first REDOWNLOAD request answer at --measure-answers), and withholds the next
REDOWNLOAD request. Then the honest peer, held back while holder 1 holds the gate. The script imposes that schedule; the
order in which the node grants the gate afterwards is the node's (src/net.cpp:3384 shuffles the peers of each pass).

Part steps: one holder, mock time advanced in 1 s steps across the bound of its second REDOWNLOAD request; its reply comes
one second after the bound. --measure-steps ping runs a send pass (a ping round trip) at every step, as the stack part does;
noping sends the reply without one at its mock time.

Run through the port wrapper, from the worktree of the ticket:
  sh ~/menhir/.git/port-run.sh <window> build/test/functional/feature_mnh_auxpow_headers_gate_measure.py --measure-part relay --measure-results <file>
"""

import asyncio
import hashlib
import json
import os
import re
import statistics
import struct
import threading
import time
from collections import deque
from datetime import datetime, timezone

from feature_mnh_auxpow import AUXPOW_BIT, CHAIN_ID, MAGIC, MAX_HEADERS_BYTES, SEED, AuxpowTest
from feature_mnh_auxpow_presync import GateHolder, Honest, RawHeaders
from test_framework.messages import ser_compact_size
from test_framework.util import assert_equal, p2p_port

CHAIN_LENGTH = 2300  # more than one headers message: 2,000 headers, then the rest
MEDIAN_COINBASE = 401  # bytes: median parent coinbase of doc/menhir/measurements/auxpow-coinbase-size (one week, every block)
LARGEST_COINBASE = 2244  # bytes: largest parent coinbase of the same measurement (year sample, every 40th block)
BRANCH_DEPTH = 12  # parent merkle branch: the coinbase sits in a parent block of up to 4,096 transactions
PRESYNC_REQUESTS = 2  # a holder's presync: two getheaders, answered at once
REDOWNLOAD_REQUESTS = 4  # a holder's first REDOWNLOAD getheaders is its third request, the withheld second one its fourth
RUNS = 5
TRIALS = 20  # stack runs per answer time and k: the node grants the gate in an order it does not fix
ONE_WAY_DELAY_S = 0.05  # each direction of the relay
TIMER_MARGIN_S = 0.004  # the relay sleeps to this margin before a piece is due, then yields
BURST_BYTES = 4096  # token bucket: capacity, and the size of each write
RELAY_INDEX = 10  # p2p_port(10) is the relay's port: no node of this test uses it
HELD_BACK = "Initial headers sync held back with peer="
TIMED_OUT = "Initial headers sync timed out with peer="
IGNORED = "Ignoring headers from peer="
RESUMED = "Initial headers sync resumed with peer="
LINE_TIME = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?)Z? ")
RECV_HEADERS = re.compile(r"received: headers \((\d+) bytes\)")


def dsha(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def compact_target(bits):
    exponent, mantissa = bits >> 24, bits & 0x7FFFFF
    return mantissa >> (8 * (3 - exponent)) if exponent <= 3 else mantissa << (8 * (exponent - 3))


# Siblings of the synthetic parent block's merkle tree, from a fixed seed (no real transactions behind them).
SIBLINGS = [hashlib.sha256(b"MNH-98.1 synthetic parent branch %d" % i).digest() for i in range(BRANCH_DEPTH)]


def push_data(data):
    if len(data) <= 75:
        return bytes([len(data)]) + data
    if len(data) <= 255:
        return b"\x4c" + bytes([len(data)]) + data
    return b"\x4d" + struct.pack("<H", len(data)) + data


def coinbase_bytes(aux_hash_hex, pad, extra):
    """The parent coinbase, without witness: scriptSig = magic || aux hash || tree size 1 || nonce 0 || 8 bytes of room,
    then 'extra' zero bytes; one output of value 0 whose OP_RETURN carries 'pad' zero bytes."""
    script_sig = MAGIC + bytes.fromhex(aux_hash_hex) + struct.pack("<II", 1, 0) + bytes(8) + bytes(extra)
    script_pubkey = b"\x6a" + push_data(bytes(pad))
    return (struct.pack("<i", 1) + b"\x01" + bytes(32) + struct.pack("<I", 0xFFFFFFFF)
            + ser_compact_size(len(script_sig)) + script_sig + struct.pack("<I", 0xFFFFFFFF)
            + b"\x01" + struct.pack("<q", 0) + ser_compact_size(len(script_pubkey)) + script_pubkey
            + struct.pack("<I", 0))


def coinbase_of_size(aux_hash_hex, size):
    """The coinbase of exactly 'size' bytes: the largest OP_RETURN padding that fits, then zero bytes in the scriptSig."""
    lo, hi = 0, size
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(coinbase_bytes(aux_hash_hex, mid, 0)) <= size:
            lo = mid
        else:
            hi = mid - 1
    coinbase = coinbase_bytes(aux_hash_hex, lo, size - len(coinbase_bytes(aux_hash_hex, lo, 0)))
    assert_equal(len(coinbase), size)
    return coinbase


def make_proof(aux_hash_hex, bits, coinbase_size):
    """The AuxPoW proof of aux_hash_hex (AuxPoW layout) for a block with nBits = bits: a synthetic parent block whose
    coinbase commits to the aux hash, with a merkle branch of BRANCH_DEPTH hashes and an empty chain branch."""
    coinbase = coinbase_of_size(aux_hash_hex, coinbase_size)
    root = dsha(coinbase)
    for sibling in SIBLINGS:
        root = dsha(root + sibling)  # the coinbase is the first transaction: every step hashes it on the left
    target = compact_target(bits)
    nonce = 0
    while True:
        parent = struct.pack("<i", 1) + bytes(32) + root + struct.pack("<III", int(time.time()), bits, nonce)
        if int.from_bytes(dsha(parent), "little") <= target:
            break
        nonce += 1
    proof = (coinbase + bytes(32) + ser_compact_size(BRANCH_DEPTH) + b"".join(SIBLINGS) + struct.pack("<i", 0)
             + ser_compact_size(0) + struct.pack("<i", 0) + parent)
    return proof.hex()


def read_compact(buf, offset):
    first = buf[offset]
    if first < 0xFD:
        return first
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
    return int.from_bytes(buf[offset + 1:offset + 1 + size], "little")


class FrameParser:
    """Splits one direction of a P2P byte stream into messages. 'end' is the stream offset after the message."""

    def __init__(self):
        self.buf = bytearray()
        self.consumed = 0

    def feed(self, data):
        self.buf += data
        out = []
        while len(self.buf) >= 24:
            length = int.from_bytes(self.buf[16:20], "little")
            total = 24 + length
            if len(self.buf) < total:
                break
            command = bytes(self.buf[4:16]).rstrip(b"\0").decode("ascii", "replace")
            message = {"cmd": command, "length": length, "count": None, "head": b""}
            if command == "headers":
                message["count"] = read_compact(self.buf, 24)
                message["head"] = bytes(self.buf[24:24 + 89])  # the count (up to 9 bytes), then the first header
            self.consumed += total
            message["end"] = self.consumed
            out.append(message)
            del self.buf[:total]
        return out


class ShapedRelay:
    """A TCP relay between two nodes. Each direction has a token bucket of rate_bps and a fixed one-way delay. It records each
    P2P message when its last byte is written to the far side ('t_out'); 't_in' is when the relay read that byte."""

    def __init__(self, listen_port, target_port, rate_bps, delay_s=ONE_WAY_DELAY_S, burst=BURST_BYTES):
        self.listen_port = listen_port
        self.target_port = target_port
        self.rate = rate_bps / 8  # bytes per second
        self.delay = delay_s
        self.burst = burst
        self.events = []
        self._loop = None
        self._server = None
        self._thread = None
        self._ready = threading.Event()

    def start(self):
        self._thread = threading.Thread(target=self._thread_main, name="mnh-98.1-relay", daemon=True)
        self._thread.start()
        if not self._ready.wait(10):
            raise AssertionError("relay did not start")

    def _thread_main(self):
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        self._server = self._loop.run_until_complete(asyncio.start_server(self._handle, "127.0.0.1", self.listen_port))
        self._ready.set()
        self._loop.run_forever()
        self._loop.close()

    def stop(self):
        async def shutdown():
            self._server.close()
            current = asyncio.current_task()
            for task in asyncio.all_tasks():
                if task is not current:
                    task.cancel()
        asyncio.run_coroutine_threadsafe(shutdown(), self._loop).result(10)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(10)

    async def _handle(self, client_reader, client_writer):
        try:
            server_reader, server_writer = await asyncio.open_connection("127.0.0.1", self.target_port)
        except OSError:
            client_writer.close()
            return
        await asyncio.gather(self._pipe(client_reader, server_writer, "B>A"),
                             self._pipe(server_reader, client_writer, "A>B"), return_exceptions=True)

    async def _pipe(self, reader, writer, direction):
        loop = asyncio.get_running_loop()
        queue = asyncio.Queue()
        pending = deque()
        parser = FrameParser()

        async def send():
            # One rate limit with the capacity of one piece. A piece leaves once it has arrived, the one-way delay has passed,
            # and the link has carried the piece before it. After a late wake-up the link is free from the wake-up on, so
            # overdue pieces are not written back to back: next_free = max(now, next_free) + piece / rate.
            next_free, written = loop.time(), 0
            while True:
                item = await queue.get()
                if item is None:
                    break
                arrived, piece = item
                start = max(arrived + self.delay, next_free)
                wait = start - loop.time()
                if wait > TIMER_MARGIN_S:
                    await asyncio.sleep(wait - TIMER_MARGIN_S)  # asyncio timers wake up about 1.5 ms late (measured in round 1)
                while loop.time() < start:
                    await asyncio.sleep(0)  # the last margin: yield to the loop until the piece is due
                next_free = max(loop.time(), next_free) + len(piece) / self.rate
                writer.write(piece)
                await writer.drain()
                written += len(piece)
                while pending and pending[0]["end"] <= written:
                    message = pending.popleft()
                    message["t_out"] = loop.time()
                    del message["end"]
                    self.events.append(message)

        sender = asyncio.ensure_future(send())
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                arrived = loop.time()
                for message in parser.feed(data):
                    message["dir"] = direction
                    message["t_in"] = arrived
                    pending.append(message)
                for i in range(0, len(data), BURST_BYTES):
                    queue.put_nowait((arrived, data[i:i + BURST_BYTES]))
        except (ConnectionError, OSError):
            pass
        finally:
            queue.put_nowait(None)
            try:
                await sender
            except (ConnectionError, OSError):
                pass
            writer.close()


def parse_log(path):
    """The events of a node's debug log, in order: ('recv', time, payload bytes) for each headers message received,
    ('transition', time) and ('getheaders', time) for each 'more getheaders' request. Times need -logtimemicros."""
    events = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = LINE_TIME.match(line)
            if not m:
                continue
            when = datetime.fromisoformat(m.group(1)).replace(tzinfo=timezone.utc).timestamp()
            if "received: headers (" in line:
                events.append(("recv", when, int(RECV_HEADERS.search(line).group(1))))
            elif "Initial headers sync transition with peer=" in line:
                events.append(("transition", when))
            elif "more getheaders (from" in line:
                events.append(("getheaders", when))
    return events


def redownload_indexes(events):
    """Indexes of the transition, of the first REDOWNLOAD request after it, of its response, and of the next request the node
    sends after that response (the next getheaders, the node's processing done), or None until they are logged."""
    t = next((i for i, e in enumerate(events) if e[0] == "transition"), None)
    if t is None:
        return None
    req = next((i for i in range(t + 1, len(events)) if events[i][0] == "getheaders"), None)
    if req is None:
        return None
    resp = next((i for i in range(req + 1, len(events)) if events[i][0] == "recv"), None)
    if resp is None:
        return None
    nxt = next((i for i in range(resp + 1, len(events)) if events[i][0] == "getheaders"), None)
    if nxt is None:
        return None
    return t, req, resp, nxt


def stats(values):
    return {"mean": round(statistics.mean(values), 2), "min": min(values), "median": statistics.median(values),
            "max": max(values), "stdev": round(statistics.stdev(values), 2)}


class ScheduledHolder(GateHolder):
    """Queues every getheaders it receives. answer_first() answers the oldest one; the script decides when, and what stays
    unanswered."""

    def __init__(self, raw_headers, hash_heights):
        super().__init__(raw_headers, hash_heights)
        self.pending = []

    def on_getheaders(self, message):
        self.requests += 1
        self.pending.append(message)

    def answer_first(self):
        self.send_without_ping(self.serve(self.pending.pop(0)))


class HeadersGateMeasureTest(AuxpowTest):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [["-rest"], ["-rest"], ["-rest"]]

    def setup_network(self):
        # No connections at the start: each measurement connects the nodes it needs.
        self.setup_nodes()

    def add_options(self, parser):
        parser.add_argument("--measure-part", choices=["all", "relay", "stack", "steps"], default="all",
                            help="which measurement to run")
        parser.add_argument("--measure-bound", type=int, default=120,
                            help="the REDOWNLOAD bound the binary was built with, in seconds")
        parser.add_argument("--measure-answers", default="119",
                            help="comma-separated seconds after which the first holder answers its first REDOWNLOAD getheaders")
        parser.add_argument("--measure-presync-s", type=int, default=119,
                            help="seconds after which a holder answers each presync request (0: the round 1 schedule)")
        parser.add_argument("--measure-steps", choices=["ping", "noping"], default="ping",
                            help="steps part: whether a send pass runs at the mock time of the reply")
        parser.add_argument("--measure-rates", default="1,5", help="comma-separated link rates in Mbit/s of the relay part")
        parser.add_argument("--measure-runs", type=int, default=RUNS, help="relay runs per chain and rate")
        parser.add_argument("--measure-results", default="", help="write the results as JSON to this path")

    def run_test(self):
        opts = self.options
        self.results = {
            "params": {"chain_length": CHAIN_LENGTH, "median_coinbase_bytes": MEDIAN_COINBASE,
                       "largest_coinbase_bytes": LARGEST_COINBASE, "branch_depth": BRANCH_DEPTH,
                       "one_way_delay_s": ONE_WAY_DELAY_S, "rates_mbit": opts.measure_rates, "runs": opts.measure_runs,
                       "headers_threshold_bytes": MAX_HEADERS_BYTES, "bound_s": opts.measure_bound,
                       "answers_s": opts.measure_answers, "presync_s": opts.measure_presync_s,
                       "steps": opts.measure_steps},
            "relay": [], "stack": [], "steps": [],
        }
        self.set_aside_count = 0
        raw0, hashes0 = self.build_chain(self.nodes[0], MEDIAN_COINBASE)
        chainwork0 = self.nodes[0].getblockchaininfo()["chainwork"]
        if opts.measure_part in ("all", "relay"):
            raw1, _ = self.build_chain(self.nodes[1], LARGEST_COINBASE)
            for name, source, raw, coinbase in (("median", self.nodes[0], raw0, MEDIAN_COINBASE),
                                                ("largest", self.nodes[1], raw1, LARGEST_COINBASE)):
                for rate in [int(r) for r in opts.measure_rates.split(",")]:
                    for run in range(1, opts.measure_runs + 1):
                        row = self.relay_run(name, source, raw, coinbase, rate, run)
                        self.results["relay"].append(row)
                        self.save()
                        self.log.info(f"relay {name} {rate} Mbit/s run {run}: {row['headers_in_response']} headers, "
                                      f"{row['payload_bytes_log']} payload bytes, transfer complete {row['transfer_complete_log_s']} s "
                                      f"(relay {row['transfer_complete_relay_s']} s), processed {row['processed_relay_s']} s, "
                                      f"processing {row['processing_relay_s']} s (log {row['processing_log_s']} s), "
                                      f"arithmetic {row['arithmetic_seconds']} s")
        if opts.measure_part in ("all", "stack"):
            for answer in [int(a) for a in opts.measure_answers.split(",")]:
                for trial in range(1, TRIALS + 1):
                    for k in (1, 2, 3):
                        row = self.stack_run(k, answer, opts.measure_bound, raw0, hashes0, chainwork0, trial,
                                             opts.measure_presync_s)
                        self.results["stack"].append(row)
                        self.save()
                        self.log.info(f"stack k={k} answer={answer} bound={opts.measure_bound} presync={opts.measure_presync_s} "
                                      f"trial={trial}: honest delay {row['honest_delay_s']} s, timed out lines "
                                      f"{row['timed_out_lines']}, grants {row['grants']}, marked failed "
                                      f"{row['all_marked_failed']}, no re-presync {row['no_represync']}")
        if opts.measure_part == "steps":
            row = self.step_run(opts.measure_bound, opts.measure_steps == "ping", raw0, hashes0, chainwork0,
                                opts.measure_presync_s)
            self.results["steps"].append(row)
            self.save()
            self.log.info(f"steps bound={opts.measure_bound} steps={opts.measure_steps}: timed out at mock "
                          f"{row['timed_out_at_mock_s']} s, reply at {row['reply_mock_s']} s, ignored lines {row['ignored_lines']}")
        self.save()

    def save(self):
        if self.options.measure_results:
            with open(self.options.measure_results, "w", encoding="utf-8") as f:
                json.dump(self.results, f, indent=1)

    def build_chain(self, node, coinbase_size):
        """CHAIN_LENGTH aux blocks on node, each with a proof of the given parent coinbase size. Returns the raw headers
        (with their proofs) by height, and the heights by display hash."""
        address = node.createslhdsakey(SEED.hex())["address"]
        for _ in range(CHAIN_LENGTH):
            aux = node.createauxblock(address)
            proof_hex = make_proof(aux["hash"], int(aux["bits"], 16), coinbase_size)
            assert_equal(node.submitauxblock(aux["hash"], proof_hex), None)
        assert_equal(node.getblockcount(), CHAIN_LENGTH)
        raw = [bytes.fromhex(node.getblockheader(node.getblockhash(h), False)) for h in range(CHAIN_LENGTH + 1)]
        hashes = {node.getblockhash(h): h for h in range(CHAIN_LENGTH + 1)}
        self.log.info(f"node {node.index}: {CHAIN_LENGTH} aux blocks, parent coinbase {coinbase_size} bytes, "
                      f"header sizes {min(len(r) for r in raw[1:])}-{max(len(r) for r in raw[1:])} bytes")
        return raw, hashes

    def fresh_node(self, index, chainwork):
        """Node index restarted from genesis, with -minimumchainwork at the source's work and the net log with micro seconds."""
        node = self.nodes[index]
        if node.running:
            node.stop_node()
        # The chain directory is set aside, not deleted: the framework's lint forbids removing directory trees.
        chain_dir = os.path.dirname(node.debug_log_path)
        os.rename(chain_dir, f"{chain_dir}.set-aside-{self.set_aside_count}")
        self.set_aside_count += 1
        self.start_node(index, extra_args=["-rest", "-debug=net", "-logtimemicros=1", f"-minimumchainwork={chainwork}"])
        return node

    def relay_run(self, name, source, raw, coinbase, rate_mbit, run):
        chainwork = source.getblockchaininfo()["chainwork"]
        node = self.fresh_node(2, chainwork)
        listen = p2p_port(RELAY_INDEX)
        relay = ShapedRelay(listen, p2p_port(source.index), rate_mbit * 1_000_000)
        relay.start()
        try:
            node.addnode(f"127.0.0.1:{listen}", "onetry")
            self.wait_until(lambda: redownload_indexes(parse_log(node.debug_log_path)) is not None, timeout=1800)
            time.sleep(0.5)  # the relay records a message when its write to the node completes, 50 ms after it was read
        finally:
            node.stop_node()
            relay.stop()
        log_events = parse_log(node.debug_log_path)
        t, req, resp, nxt = redownload_indexes(log_events)
        before = sum(1 for e in log_events[:t] if e[0] == "recv")  # the transition is on the last headers message before it
        assert_equal(sum(1 for e in log_events[:resp + 1] if e[0] == "recv"), before + 1)
        headers_in = [e for e in relay.events if e["dir"] == "A>B" and e["cmd"] == "headers"]
        getheaders_out = [e for e in relay.events if e["dir"] == "B>A" and e["cmd"] == "getheaders"]
        assert len(headers_in) >= before + 1, "the relay did not record the response"
        trigger, response = headers_in[before - 1], headers_in[before]
        request = next(e for e in getheaders_out if e["t_in"] >= trigger["t_out"])
        next_request = next(e for e in getheaders_out if e["t_in"] > response["t_out"])  # the node's next request: after processing
        payload = log_events[resp][2]
        assert_equal(payload, response["length"])
        count = response["count"]
        head = response["head"][len(ser_compact_size(count)):]
        assert_equal(head[:80], raw[1][:80])  # the response starts at height 1, the first header after genesis
        sizes = [len(raw[h]) + 1 for h in range(1, count + 1)]  # bytes of each header in the message: the header, its proof, the tx count
        assert_equal(len(ser_compact_size(count)) + sum(sizes), payload)
        return {
            "case": name, "coinbase_bytes": coinbase, "rate_mbit": rate_mbit, "run": run,
            "headers_in_response": count, "cut_by_threshold": count < 2000,
            "payload_bytes_log": payload, "wire_bytes_relay": response["length"] + 24,
            "transfer_complete_log_s": round(log_events[resp][1] - log_events[req][1], 4),
            "transfer_complete_relay_s": round(response["t_out"] - request["t_in"], 4),
            "processed_relay_s": round(next_request["t_in"] - request["t_in"], 4),
            "processing_relay_s": round(next_request["t_in"] - response["t_out"], 4),
            "processing_log_s": round(log_events[nxt][1] - log_events[resp][1], 4),
            "arithmetic_seconds": round((payload + 24) * 8 / (rate_mbit * 1_000_000) + 2 * ONE_WAY_DELAY_S, 4),
            "per_header_bytes": stats(sizes),
        }

    def stack_run(self, k, answer_s, bound, raw, hashes, chainwork, trial, presync_s):
        node = self.fresh_node(2, chainwork)
        t0 = int(time.time())
        node.setmocktime(t0)
        probe = unconnecting_probe()
        holders, ids = [], []
        trigger = RawHeaders([raw[-1] + b"\x00"])  # a header the node knows: a peer that sends it is asked for its headers
        for i in range(k):
            holder = node.add_p2p_connection(ScheduledHolder(raw, hashes))
            holders.append(holder)
            ids.append(max(p["id"] for p in node.getpeerinfo()))
            if i:
                holder.send_without_ping(trigger)  # the first holder is asked at once; the others need the trigger
            self.wait_until(lambda: len(holder.pending) == 1, timeout=60)  # its first presync request
        # Presync: each holder answers its first presync request presync_s seconds after it was sent, and its second one
        # presync_s seconds after that. Holder 1 then has the gate; the others and the honest peer are held back.
        node.setmocktime(t0 + presync_s)
        for holder in holders:
            holder.answer_first()
            self.wait_until(lambda: holder.requests == PRESYNC_REQUESTS, timeout=60)
            ping_all([holder])
        t2 = t0 + 2 * presync_s
        node.setmocktime(t2)
        holders[0].answer_first()  # the second presync request: the sync reaches REDOWNLOAD and holder 1 takes the gate
        self.wait_until(lambda: holders[0].requests == PRESYNC_REQUESTS + 1, timeout=60)
        ping_all([holders[0]])
        for i, holder in enumerate(holders[1:], start=1):
            holder.answer_first()
            self.wait_until(lambda: count_in_log(node, HELD_BACK) == i, timeout=60)
        honest = node.add_p2p_connection(Honest(raw, hashes))
        honest_id = max(p["id"] for p in node.getpeerinfo())
        honest.send_without_ping(RawHeaders([raw[-1] + b"\x00"]))  # the header the honest peer offers: it starts its sync
        self.wait_until(lambda: count_in_log(node, f"{HELD_BACK}{honest_id}:") == 1, timeout=60)
        assert_equal(honest.requests, PRESYNC_REQUESTS)  # held back at t2: its presync is answered at once
        everyone = holders + [honest]
        now = t2
        gate = ids[0]
        grants, releases, marked, no_represync = [("holder 1", t2 - t0)], [], [], []
        granted = 0  # 'resumed' lines seen: one per grant after the first
        while True:
            holder = holders[ids.index(gate)]
            self.wait_until(lambda: len(holder.pending) == 1, timeout=120)  # its first REDOWNLOAD request
            request_at = now
            if answer_s <= bound:
                now = request_at + answer_s
                node.setmocktime(now)
                ping_all(everyone)
                holder.answer_first()
                self.wait_until(lambda: holder.requests == REDOWNLOAD_REQUESTS, timeout=60)  # the withheld second request
                release_at = now + bound + 1  # 'more than bound' whole seconds after the withheld request
            else:
                release_at = request_at + bound + 1  # not answered in time: released with its first request unanswered
            now = release_at
            node.setmocktime(now)
            ping_all(everyone)
            releases.append((f"holder {ids.index(gate) + 1}", now - t0))
            self.wait_until(lambda: count_in_log(node, TIMED_OUT) == len(releases), timeout=60)
            # The released holder is marked failed: a full probe from it is ignored, and it is sent no getheaders.
            requests_before = holder.requests
            holder.send_without_ping(probe)
            self.wait_until(lambda: count_in_log(node, f"{IGNORED}{gate}:") >= 1, timeout=60)
            holder.sync_with_ping()
            marked.append(count_in_log(node, f"{IGNORED}{gate}:") >= 1)
            no_represync.append(holder.requests == requests_before)
            # The node grants the gate to a waiting peer in an order it does not fix (it shuffles its peers on every pass,
            # net.cpp), so the next grant is to a holder or to the honest peer, which ends the scenario.
            self.wait_until(lambda: len(resumed_peers(node)) > granted, timeout=60)
            nxt = resumed_peers(node)[granted]  # the first grant after this release: the node may grant again later in the pass
            granted += 1
            if nxt == honest_id:
                grants.append(("honest", now - t0))
                break
            gate = nxt
            grants.append((f"holder {ids.index(nxt) + 1}", now - t0))
        self.wait_until(lambda: node.getblockchaininfo()["headers"] == len(raw) - 1, timeout=120)
        return {
            "trial": trial, "k": k, "answer_s": answer_s, "bound_s": bound, "presync_s": presync_s,
            "honest_held_back_s": t2 - t0, "honest_delay_s": now - t2,
            "timed_out_lines": count_in_log(node, TIMED_OUT), "grants": grants, "releases": releases,
            "all_marked_failed": all(marked), "no_represync": all(no_represync),
            "per_holder_s": (answer_s + bound + 1) if answer_s <= bound else (bound + 1),
            "prediction_fifo_s": k * ((answer_s + bound + 1) if answer_s <= bound else (bound + 1)),
            "prediction_spec_s": k * ((2 - 1) * 119 + 120),  # the spec's formula: for answer 119 and bound 120 only
        }

    def step_run(self, bound, ping_before_reply, raw, hashes, chainwork, presync_s):
        """One holder, mock time in 1 s steps from its second REDOWNLOAD request to one second past the bound. The reply to that
        request is sent one second after the bound, after a send pass at that mock time when ping_before_reply."""
        node = self.fresh_node(2, chainwork)
        t0 = int(time.time())
        node.setmocktime(t0)
        holder = node.add_p2p_connection(ScheduledHolder(raw, hashes))
        holder_id = max(p["id"] for p in node.getpeerinfo())
        self.wait_until(lambda: len(holder.pending) == 1, timeout=60)
        node.setmocktime(t0 + presync_s)
        holder.answer_first()
        self.wait_until(lambda: holder.requests == PRESYNC_REQUESTS, timeout=60)
        t2 = t0 + 2 * presync_s
        node.setmocktime(t2)
        holder.answer_first()
        self.wait_until(lambda: holder.requests == PRESYNC_REQUESTS + 1, timeout=60)
        r2_request = t2 + bound - 1  # the first REDOWNLOAD request, answered inside the bound
        node.setmocktime(r2_request)
        ping_all([holder])
        holder.answer_first()
        self.wait_until(lambda: holder.requests == REDOWNLOAD_REQUESTS, timeout=60)  # the second request, now withheld
        reply_at = r2_request + bound + 1  # one second after the bound
        steps = []
        for t in range(r2_request + 1, reply_at + 2):
            node.setmocktime(t)
            if t == reply_at:
                if ping_before_reply:
                    ping_all([holder])
                holder.answer_first()  # the reply to the second request
            ping_all([holder])
            steps.append({"mock_s": t - t0, "timed_out_lines": count_in_log(node, f"{TIMED_OUT}{holder_id}:")})
        with open(node.debug_log_path, encoding="utf-8") as f:
            lines = [line.rstrip("\n") for line in f if f"peer={holder_id}" in line and any(x in line for x in (
                "timed out", "Ignoring headers", "more getheaders", "held back", "resumed"))]
        return {
            "bound_s": bound, "ping_before_reply": ping_before_reply, "presync_s": presync_s, "holder_peer": holder_id,
            "second_request_mock_s": r2_request - t0, "reply_mock_s": reply_at - t0, "steps": steps,
            "timed_out_at_mock_s": next((s["mock_s"] for s in steps if s["timed_out_lines"] >= 1), None),
            "ignored_lines": count_in_log(node, f"{IGNORED}{holder_id}:"),
            "log_lines": lines,
        }


PROBE_BITS = 0x207FFFFF  # the nBits of mnhregtest (its powLimit)


def unconnecting_probe():
    """A headers entry whose block does not connect to the chain: its header has a made-up previous hash, and its AuxPoW
    proof is valid, so the node checks the proof and then refuses the header as not connecting. A peer whose
    headers sync failed has that header ignored, with no getheaders sent back."""
    header = (struct.pack("<i", (CHAIN_ID << 16) | (1 << AUXPOW_BIT) | 1)  # nVersion: chain ID, bit 8, base version 1
              + hashlib.sha256(b"MNH-98.1 unconnecting probe").digest() + bytes(32)
              + struct.pack("<III", int(time.time()), PROBE_BITS, 0))
    proof = bytes.fromhex(make_proof(dsha(header)[::-1].hex(), PROBE_BITS, MEDIAN_COINBASE))
    return RawHeaders([header + proof + b"\x00"])


def resumed_peers(node):
    """The peer ids of the grants of the redownload gate after the first one, in the order the node logged them."""
    with open(node.debug_log_path, encoding="utf-8") as f:
        return [int(m) for m in re.findall(re.escape(RESUMED) + r"(\d+):", f.read())]


def count_in_log(node, text):
    with open(node.debug_log_path, encoding="utf-8") as f:
        return f.read().count(text)


def ping_all(peers):
    for peer in peers:
        peer.sync_with_ping()


if __name__ == "__main__":
    HeadersGateMeasureTest(__file__).main()

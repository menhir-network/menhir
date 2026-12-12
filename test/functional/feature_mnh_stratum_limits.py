#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The internet-facing limits of the Stratum bridge on mnhregtest: the total connection cap, the per-source-address
cap, the handshake deadline, the request-idle deadline, the drain before the line-too-long close and the thread-spawn
safety net.

The total cap and both deadlines run through the real socket accept path of running bridges. The per-address rule
and the thread-spawn safety net run at the accept hook of a real server: this host has a single usable loopback
source address, so the hook is called with fabricated source addresses, the two ends of real socket pairs carrying
the bytes.

Asserted: connection N+1 is closed at accept with one log line naming the cap, and a slot freed by a disconnect is
reusable; a connection from another source address is still accepted; a connection that completes mining.subscribe
and mining.authorize inside the deadline is never closed by it; a connection that keeps submitting keeps its
connection, and an authorized silent connection is closed one idle timeout after its last request line, with a log
line each; an over-long CRLF line sent without a half-close gets a clean EOF because its unread LF is drained before
the close; a connection thread that fails to start releases its reserved slot and re-raises, so repeated spawn
failures leak no slot.

Already shipped, covered elsewhere: the 64 MiB RSS bound (feature_mnh_stratum.py, rss_bound) and the payout limit
of 8 (feature_mnh_stratum_payout.py and feature_mnh_stratum_cap.py, where the refusal reasons are pinned).
"""

import importlib.util
import json
import logging
import os
import socket
import threading
import time
from unittest import mock

from feature_mnh_stratum import MIN_PORT_OFFSET, PAYOUT
from feature_mnh_stratum_payout import FeatureMnhStratumPayout, shake
from test_framework.util import assert_equal, assert_raises_message, p2p_port, rpc_port

PEER_ONE = "198.51.100.1"  # fabricated source addresses for the accept-hook phase
PEER_TWO = "198.51.100.2"
PEER_THREE = "198.51.100.3"


def expect_eof(sock, within=15):
    """The peer closed the connection: recv returns b"" well inside the bound (a refusal answers with a bare
    close; a deadline answers after about the configured seconds)."""
    sock.settimeout(within)
    started = time.monotonic()
    assert_equal(sock.recv(1), b"")
    return time.monotonic() - started


class FeatureMnhStratumLimits(FeatureMnhStratumPayout):
    def set_test_params(self):
        super().set_test_params()

    def run_test(self):
        super().run_test()

    def log_count(self, log_path, text):
        with open(log_path, encoding="utf-8") as f:
            return f.read().count(text)

    def run_checks(self):
        node = self.nodes[0]
        # A fresh tip, so the bridges leave initial block download and send jobs.
        self.generatetodescriptor(node, 1, "raw(%s)" % node.createslhdsakey(shake("limits0"))["scriptPubKey"])

        self.limit_refusals()
        self.deadlines()
        self.total_cap()
        self.per_address_cap()
        self.thread_spawn_safety_net()

    def limit_refusals(self):
        """Start-up refusals of the new options: non-positive caps and non-finite or non-positive timeouts."""
        port = str(p2p_port(MIN_PORT_OFFSET + 8))
        usage = ["--cookie-file", self.cookie(), "--rpc-port", str(rpc_port(0)), "--port", port,
                 "--fixed-payout", "--payout-script", PAYOUT.hex()]
        self.refused("cap-zero", usage + ["--max-connections", "0"], "connection limits must be positive")
        self.refused("per-ip-negative", usage + ["--max-connections-per-ip", "-1"],
                     "connection limits must be positive")
        self.refused("handshake-timeout-zero", usage + ["--handshake-timeout", "0"],
                     "timeouts must be finite and positive")
        self.refused("idle-timeout-nan", usage + ["--idle-timeout", "nan"],
                     "timeouts must be finite and positive")
        self.refused("max-payouts-range", usage + ["--max-payouts", "9"],
                     "must be between 1 and 8")

    def deadlines(self):
        """Through a running bridge, real sockets: a silent new connection is closed at the handshake deadline; a
        connection handshaked inside the deadline and then submitting every second stays open past both deadlines;
        the same connection, silent, is closed one idle timeout after its last request line."""
        port = p2p_port(MIN_PORT_OFFSET + 1)
        proc, log_path = self.start_bridge("limits", [
            "--cookie-file", self.cookie(), "--rpc-port", str(rpc_port(0)), "--port", str(port),
            "--fixed-payout", "--payout-script", PAYOUT.hex(),
            "--max-connections", "8", "--handshake-timeout", "3", "--idle-timeout", "3"])
        self.wait_log(log_path, "listening on", proc)

        self.log.info("a connection that never handshakes is closed at the handshake deadline")
        raw = socket.create_connection(("127.0.0.1", port), timeout=15)
        waited = expect_eof(raw)
        assert waited >= 2.0, "closed %.2f s in, before the 3 s handshake deadline" % waited
        raw.close()
        self.wait_log(log_path, "handshake timeout", proc)

        self.log.info("an over-long CRLF line without a half-close gets 'line too long' and a clean EOF: its LF is drained")
        sock = socket.create_connection(("127.0.0.1", port), timeout=15)
        # The read loop stops at MAX_LINE + 2 (16385 x's and the CR), leaving the LF unread unless the bridge drains
        # it. Closing with that LF unread sends a RST instead of a FIN on macOS and Linux alike.
        sock.sendall(b"x" * 16385 + b"\r\n")
        received = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            received += chunk
        sock.close()
        assert b"line too long" in received

        self.log.info("an over-long line with 128 KiB in flight and a half-close is drained to the peer's EOF")
        sock = socket.create_connection(("127.0.0.1", port), timeout=15)
        sock.sendall(b"x" * 16385 + b"\n" + b"y" * (1 << 17))  # the over-long line plus a payload in flight
        sock.shutdown(socket.SHUT_WR)  # the drain then reads to the peer's EOF, not to an idle socket
        received = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            received += chunk
        sock.close()
        assert b"line too long" in received

        self.log.info("two pipelined requests in one segment are both answered")
        pipe = socket.create_connection(("127.0.0.1", port), timeout=15)
        requests = [json.dumps({"id": 101, "method": "mining.subscribe", "params": []}),
                    json.dumps({"id": 102, "method": "mining.authorize", "params": ["pipe", "x"]})]
        pipe.sendall(("\n".join(requests) + "\n").encode())
        received = b""
        while b'"id":101' not in received or b'"id":102' not in received:
            chunk = pipe.recv(65536)
            if not chunk:
                break
            received += chunk
        assert b'"id":101' in received and b'"id":102' in received, received
        pipe.close()

        self.log.info("a handshaked connection submitting every second outlives both deadlines")
        miner, _ = self.connect_as(port)
        assert_equal(self.authorize(miner, "worker")["result"], True)
        miner.wait_notify(lambda p: True)
        for i in range(7):
            time.sleep(1.0)
            if i % 2:
                assert_equal(miner.call("mining.suggest_difficulty", [1.0])["result"], True)
            else:
                # a share on a job the bridge does not hold: a served mining.submit that cannot solve a block
                reply = miner.submit("stale-job", bytes(4), 0, i + 1, bits=0)
                assert_equal(reply["error"], [21, "Job not found (stale)", None])
        assert proc.poll() is None

        self.log.info("the same connection, silent, is closed one idle timeout after its last request line")
        waited = expect_eof(miner.sock)
        assert waited >= 2.0, "closed %.2f s after the last line, inside the 3 s idle timeout" % waited
        self.wait_log(log_path, "idle timeout", proc)
        miner.close()
        proc.terminate()
        proc.wait(timeout=60)

    def total_cap(self):
        """Through the real accept path: connection N+1 is closed at accept with one log line naming the cap, and a
        slot freed by a disconnect is reusable at the cap."""
        port = p2p_port(MIN_PORT_OFFSET + 2)
        proc, log_path = self.start_bridge("caps", [
            "--cookie-file", self.cookie(), "--rpc-port", str(rpc_port(0)), "--port", str(port),
            "--fixed-payout", "--payout-script", PAYOUT.hex(),
            "--max-connections", "3", "--max-connections-per-ip", "8",
            "--handshake-timeout", "30", "--idle-timeout", "30"])
        self.wait_log(log_path, "listening on", proc)

        self.log.info("three connections open; the fourth is closed at accept before any thread works for it")
        held = []
        for i in range(3):
            client, _ = self.connect_as(port)
            assert_equal(self.authorize(client, "worker%d" % i)["result"], True)
            held.append(client)
        refused = socket.create_connection(("127.0.0.1", port), timeout=15)
        expect_eof(refused)
        refused.close()
        self.wait_log(log_path, "max connections cap 3 reached", proc)

        self.log.info("a freed slot is reusable: a new connection takes it and transacts, the next is refused")
        disconnected = self.log_count(log_path, "disconnected conn=")
        held[0].close()
        self.wait_until(lambda: self.log_count(log_path, "disconnected conn=") == disconnected + 1, timeout=30)
        replacement, _ = self.connect_as(port)
        assert_equal(self.authorize(replacement, "worker3")["result"], True)
        refused = socket.create_connection(("127.0.0.1", port), timeout=15)
        expect_eof(refused)
        refused.close()
        self.wait_log(log_path, "max connections cap 3 reached", proc)
        for client in held[1:] + [replacement]:
            client.close()
        proc.terminate()
        proc.wait(timeout=60)

    def in_process_server(self):
        """A StratumServer of the shipped module with caps 3 total and 2 per address, for accept-hook checks over
        socket pairs. The caller closes the server."""
        path = os.path.join(self.config["environment"]["SRCDIR"], "contrib", "menhir", "stratum_bridge.py")
        spec = importlib.util.spec_from_file_location("stratum_bridge_limits", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.log.propagate = False  # as in_process_bridge: no stderr noise from the in-process server
        module.log.addHandler(logging.NullHandler())
        instance = module.Bridge(module.parse_args([
            "--cookie-file", self.cookie(), "--rpc-port", str(rpc_port(0)),
            "--max-connections", "3", "--max-connections-per-ip", "2",
            "--handshake-timeout", "10", "--idle-timeout", "10"]), None)
        while True:
            server = module.StratumServer(("127.0.0.1", 0), instance)
            if not 47000 <= server.server_address[1] <= 47999:
                return module, server
            server.server_close()  # the reserved devnet range: take another ephemeral port

    def per_address_cap(self):
        """At the server's accept hook with two source addresses (this host has one loopback source address): at
        most N open connections from one address, the next is closed at accept, another address is still accepted;
        the total cap binds across addresses; freed slots are reusable."""
        _, server = self.in_process_server()

        def hook(address):
            """One connection through the real accept hook, socket bytes over a socket pair."""
            request, peer = socket.socketpair()
            server.process_request(request, address)
            return peer

        self.log.info("two connections from one address open; the third is closed at accept")
        first, second = hook((PEER_ONE, 4001)), hook((PEER_ONE, 4002))
        self.wait_until(lambda: len(server.accepted_at) == 2, timeout=30)
        refused = hook((PEER_ONE, 4003))
        expect_eof(refused)
        refused.close()
        assert_equal(len(server.accepted_at), 2)

        self.log.info("another source address is still accepted, up to the total cap")
        other = hook((PEER_TWO, 5001))
        self.wait_until(lambda: len(server.accepted_at) == 3, timeout=30)
        refused = hook((PEER_THREE, 6001))
        expect_eof(refused)
        refused.close()
        assert_equal(len(server.accepted_at), 3)

        self.log.info("a disconnect frees the slot for its address and for the total")
        first.close()
        self.wait_until(lambda: len(server.accepted_at) == 2, timeout=30)
        reuse = hook((PEER_ONE, 4004))
        self.wait_until(lambda: len(server.accepted_at) == 3, timeout=30)

        for peer in (second, other, reuse):
            peer.close()
        self.wait_until(lambda: len(server.accepted_at) == 0, timeout=30)
        server.server_close()

    def thread_spawn_safety_net(self):
        """At the accept hook of an in-process server: Thread.start failing after the slot reservation (the OS cannot
        start the connection thread) releases the slot and re-raises. More consecutive failures than either cap leak
        no slot, and the next healthy connection is served."""
        _, server = self.in_process_server()
        try:
            self.log.info("thread-start failures after the slot reservation release the slot and re-raise")
            with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
                for index in range(4):  # past max_connections (3) and max_connections_per_ip (2)
                    request, peer = socket.socketpair()
                    try:
                        assert_raises_message(RuntimeError, "can't start new thread",
                                              server.process_request, request, (PEER_ONE, 7000 + index))
                        assert_equal(len(server.accepted_at), 0)
                        assert_equal(dict(server.address_counts), {})
                    finally:
                        request.close()
                        peer.close()

            self.log.info("after the failed starts, a healthy connection takes a slot and transacts")
            request, peer = socket.socketpair()
            peer.settimeout(15)
            try:
                server.process_request(request, (PEER_ONE, 7010))
                self.wait_until(lambda: len(server.accepted_at) == 1, timeout=30)
                peer.sendall(b'{"id": 1, "method": "mining.subscribe", "params": []}\n')
                assert b'"id":1' in peer.recv(65536)
            finally:
                request.close()
                peer.close()
            self.wait_until(lambda: len(server.accepted_at) == 0, timeout=30)
            assert_equal(dict(server.address_counts), {})
        finally:
            server.server_close()

if __name__ == "__main__":
    FeatureMnhStratumLimits(__file__).main()

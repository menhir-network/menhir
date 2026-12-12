# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Client side of the testnet faucet for the functional tests: the faucet process started from the source
tree, HTTP requests as a browser sends them, and the hashcash solution the page computes."""

import hashlib
import http.client
import itertools
import json
import os
import re
import socket
import subprocess
import sys
import urllib.parse

from test_framework.netutil import bind_ephemeral_port

FAUCET = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "..", "contrib", "menhir", "faucet", "faucet.py")
TXID_RE = re.compile(r"Transaction <code>([0-9a-f]{64})</code>")


def meets(challenge_id, nonce, bits):
    digest = hashlib.sha256(("%s:%s" % (challenge_id, nonce)).encode("ascii")).digest()
    return int.from_bytes(digest, "big") >> (256 - bits) == 0


def solve(challenge_id, bits):
    """The first nonce that the page's script finds too."""
    return next("%x" % n for n in itertools.count() if meets(challenge_id, "%x" % n, bits))


def unsolved(challenge_id, bits):
    return next("%x" % n for n in itertools.count() if not meets(challenge_id, "%x" % n, bits))


def exchange(port, method, path, body=None, headers=(), timeout=120):
    """One request. headers is a list of (name, value) pairs, so a name may repeat. Returns (status, headers, text)."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.putrequest(method, path)
        for name, value in headers:
            connection.putheader(name, value)
        data = None
        if body is not None:
            data = body.encode("utf-8")
            connection.putheader("Content-Length", str(len(data)))
        connection.endheaders(data)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read().decode("utf-8")
    finally:
        connection.close()


def get_challenge(port):
    return json.loads(exchange(port, "GET", "/challenge")[2])


def post_payment(port, address, forwarded=(), challenge=None, nonce=None):
    """A form post as the page sends it: a challenge fetched and solved unless one is given. forwarded is a list of
    X-Forwarded-For header lines (a bare string is one line)."""
    if isinstance(forwarded, str):
        forwarded = [forwarded]
    if challenge is None:
        challenge = get_challenge(port)
    if nonce is None:
        nonce = solve(challenge["id"], challenge["bits"])
    body = urllib.parse.urlencode({"address": address, "challenge": challenge["id"], "nonce": nonce})
    headers = [("Content-Type", "application/x-www-form-urlencoded")]
    headers += [("X-Forwarded-For", value) for value in forwarded]
    return exchange(port, "POST", "/request", body, headers)


def start_faucet(test, log_path, *args):
    """Starts the faucet on a free loopback port and waits until its page answers. Returns (port, process)."""
    sock, port = bind_ephemeral_port(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM), "127.0.0.1")
    sock.close()
    with open(log_path, "w", encoding="utf-8") as log:
        proc = subprocess.Popen([sys.executable, FAUCET, "--port", str(port)] + list(args), stdout=log, stderr=subprocess.STDOUT)

    def up():
        assert proc.poll() is None, "faucet exited: see %s" % log_path
        try:
            return exchange(port, "GET", "/", timeout=5)[0] == 200
        except OSError:
            return False

    test.wait_until(up, timeout=60)
    return port, proc


def run_expecting_refusal(test, log_path, *args):
    """Runs the faucet with arguments that must stop it at start-up. Returns (exit code, log text)."""
    with open(log_path, "w", encoding="utf-8") as log:
        proc = subprocess.Popen([sys.executable, FAUCET] + list(args), stdout=log, stderr=subprocess.STDOUT)
    try:
        code = proc.wait(timeout=60)
    finally:
        proc.kill()  # a faucet that did not stop must not outlive the test; on an exited process this does nothing
        proc.wait()
    with open(log_path, encoding="utf-8") as log:
        return code, log.read()


def stop_faucet(proc):
    proc.terminate()
    try:
        proc.wait(timeout=30)
    finally:
        proc.kill()  # no-op once the faucet has exited
        proc.wait()

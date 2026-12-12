#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Copies of a private descriptor on the RPC path (HIGH-1, MEDIUM-2, MEDIUM-3, MEDIUM-4, LOW-3).

Node 0 runs with a test-only shim (test/functional/data/secret_free_trace.c, loaded with DYLD_INSERT_LIBRARIES on
macOS). The shim writes a backtrace for every free or realloc of a heap block that still holds 40 characters of
the MASTER of a wallet. A copy that is released without being wiped is therefore traced, with the code that released
it. Each scenario below is an RPC path that carries a MASTER in its request or its reply; the test counts the traces
each one writes and requires none:

  listdescriptors true, named, in a batch (the framework runs with -rpcdoccheck, so the result is checked as well);
  a reply that follows a secret reply on the same connection (its growth releases the send buffer);
  importdescriptors of another wallet's MASTER: positional, named, in a batch, and with the body in two socket writes;
  the args path (r3); the two named-argument error paths (r3); two clients that go away: with a half-received request, and
  with an unsent reply (r3, LOW-C); a client that goes away with a request held by the send throttle.

The MASTERs come from node 1 (a restore of node 0's wallet and the wallet the import is taken from), which is not
traced. macOS only: the shim is a macOS interposer.
"""

import os
import re
import subprocess
import sys
import time
import urllib.parse
import base64
import http.client
import json
import socket
import struct

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, assert_raises_rpc_error

PASSPHRASE = "secret copies "
# A listdescriptors batch large enough that the reply does not fit the socket buffers (MNH-81 r3, LOW-C).
LIST_CALLS = 4000
LIST_WAIT = 3
# A reply larger than the send throttle (MAX_BODY_SIZE, 32 MiB): while most of it is still unsent, the throttle holds a complete
# request that follows it, and the requests behind that one wait in the receive buffer (MNH-81.1).
THROTTLE_REPLY = 40 * 1024 * 1024
TRACE_FILE_ENV = "SECRET_TRACE_FILE"
MARKERS_ENV = "SECRET_TRACE_MARKERS"
PRELOAD_ENV = "DYLD_INSERT_LIBRARIES"


class WalletMNHSecretCopiesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-fallbackfee=0.0001"], ["-fallbackfee=0.0001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        if sys.platform != "darwin":
            raise SkipTest("the free trace is a macOS interposer (DYLD_INSERT_LIBRARIES)")

    def trace_count(self, path):
        if not os.path.exists(path):
            return 0
        with open(path, encoding="utf-8", errors="replace") as trace:
            return sum(1 for line in trace if line.startswith("==="))

    def build_shim(self):
        src = os.path.join(self.config["environment"]["SRCDIR"], "test", "functional", "data", "secret_free_trace.c")
        lib = os.path.join(self.options.tmpdir, "secret_free_trace.dylib")
        subprocess.run(["cc", "-dynamiclib", "-O1", "-o", lib, src], check=True)
        return lib

    def master_of(self, descriptor):
        return re.search(r"slh\((\w+)/", descriptor).group(1)

    def start_traced_node0(self, lib, markers):
        self.trace_path = os.path.join(self.options.tmpdir, "secret-trace.txt")
        os.environ[TRACE_FILE_ENV] = self.trace_path
        os.environ[MARKERS_ENV] = ",".join(markers)
        os.environ[PRELOAD_ENV] = lib
        try:
            self.restart_node(0)
        finally:
            for name in (TRACE_FILE_ENV, MARKERS_ENV, PRELOAD_ENV):
                os.environ.pop(name, None)
        self.connect_nodes(0, 1)
        if "x" not in self.nodes[0].listwallets():
            self.nodes[0].loadwallet("x")

    def post_split(self, node, wallet, head, tail):
        """POSTs one JSON-RPC request whose body arrives in two sends, 0.5 s apart."""
        url = urllib.parse.urlparse(node.url)
        auth = base64.b64encode(("%s:%s" % (urllib.parse.unquote(url.username), urllib.parse.unquote(url.password))).encode()).decode()
        conn = http.client.HTTPConnection(url.hostname, url.port, timeout=600)
        conn.putrequest("POST", "/wallet/%s" % wallet)
        conn.putheader("Authorization", "Basic " + auth)
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(len(head) + len(tail)))
        conn.endheaders()
        conn.send(head)
        time.sleep(0.5)
        conn.send(tail)
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response.status, data

    def measure(self, results, name, action, settle=1):
        before = self.trace_count(self.trace_path)
        action()
        time.sleep(settle)
        traced = self.trace_count(self.trace_path) - before
        self.log.info("scenario %s: %d copies traced", name, traced)
        results[name] = traced

    def raw_post(self, node, wallet, payload):
        """The bytes of one POST of a JSON-RPC payload to a wallet of the node."""
        url = urllib.parse.urlparse(node.url)
        auth = base64.b64encode(("%s:%s" % (urllib.parse.unquote(url.username), urllib.parse.unquote(url.password))).encode()).decode()
        head = ("POST /wallet/%s HTTP/1.1\r\nHost: %s:%d\r\nAuthorization: Basic %s\r\nContent-Type: application/json\r\n"
                "Content-Length: %d\r\n\r\n" % (wallet, url.hostname, url.port, auth, len(payload)))
        return head.encode() + payload

    def send_and_drop(self, node, chunks, wait, rcvbuf=None, read_first=0, hold=0, reset=False):
        """Sends the chunks on one connection, then closes it without reading the reply: after `wait` seconds, or once the first
        `read_first` bytes of the reply have arrived and `hold` more seconds have passed (the server has begun writing it, and the
        rest waits in its send buffer). With `reset`, the close sends a RST instead of a FIN."""
        url = urllib.parse.urlparse(node.url)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(600)
        if rcvbuf is not None:
            # A small receive buffer: the socket takes only a part of the reply, the rest stays in the server's send buffer.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        sock.connect((url.hostname, url.port))
        for chunk in chunks:
            sock.sendall(chunk)
        if read_first:
            assert sock.recv(read_first)
            time.sleep(hold)
        else:
            time.sleep(wait)
        if reset:
            # While the send buffer holds data the server polls for writability only, so a FIN is not noticed until it writes;
            # a RST is an error that the poll reports at once.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.close()

    def run_test(self):
        lib = self.build_shim()
        node0, node1 = self.nodes

        self.log.info("Wallet x (a seed, encrypted) on node 0, and its MASTER read on node 1 from a restored copy")
        x = node0.get_wallet_rpc(node0.createwallet(wallet_name="x", passphrase=PASSPHRASE)["name"])
        backup = str(node0.datadir_path / "x.bak")
        x.backupwallet(backup)
        restored = node1.get_wallet_rpc(node1.restorewallet("xcopy", backup)["name"])
        restored.walletpassphrase(PASSPHRASE, 60)
        master_x = self.master_of(restored.listdescriptors(True)["descriptors"][0]["desc"])
        restored.walletlock()
        node1.unloadwallet("xcopy")

        self.log.info("Wallet src (a seed) on node 1: the MASTER that the imports carry")
        src = node1.get_wallet_rpc(node1.createwallet(wallet_name="src")["name"])
        desc_src = [d["desc"] for d in src.listdescriptors(True)["descriptors"] if d.get("active") and not d.get("internal")][0]
        master_src = self.master_of(desc_src)
        req = {"desc": desc_src, "timestamp": "now", "range": [0, 1]}

        markers = [master_x[20:60], master_src[20:60]]
        self.start_traced_node0(lib, markers)
        self.log.info("Node 0 runs traced; markers from both MASTERs: %s", markers)
        x = node0.get_wallet_rpc("x")

        results = {}

        def list_positional():
            x.walletpassphrase(PASSPHRASE, 600)
            x.listdescriptors(True)
            x.walletlock()

        def list_named():
            x.walletpassphrase(PASSPHRASE, 600)
            x.listdescriptors(private=True)
            x.walletlock()

        def list_batch():
            x.walletpassphrase(PASSPHRASE, 600)
            x.batch([x.listdescriptors.get_request(True), x.getwalletinfo.get_request()])
            x.walletlock()

        def list_then_help():
            x.walletpassphrase(PASSPHRASE, 600)
            x.listdescriptors(True)
            x.walletlock()
            x.help()

        def import_positional():
            w = node0.get_wallet_rpc(node0.createwallet(wallet_name="lk_pos", passphrase=PASSPHRASE)["name"])
            w.walletpassphrase(PASSPHRASE, 600)
            assert w.importdescriptors([req])[0]["success"]
            w.walletlock()

        def import_named():
            w = node0.get_wallet_rpc(node0.createwallet(wallet_name="lk_named", passphrase=PASSPHRASE)["name"])
            w.walletpassphrase(PASSPHRASE, 600)
            assert w.importdescriptors(requests=[req])[0]["success"]
            w.walletlock()

        def import_batch():
            w = node0.get_wallet_rpc(node0.createwallet(wallet_name="lk_batch", passphrase=PASSPHRASE)["name"])
            w.walletpassphrase(PASSPHRASE, 600)
            replies = w.batch([w.importdescriptors.get_request([req]), w.getwalletinfo.get_request()])
            assert replies[0]["result"][0]["success"], replies
            w.walletlock()

        def import_args_path():
            w = node0.get_wallet_rpc(node0.createwallet(wallet_name="lk_args", passphrase=PASSPHRASE)["name"])
            w.walletpassphrase(PASSPHRASE, 600)
            assert w.importdescriptors(args=[], requests=[req])[0]["success"]
            w.walletlock()

        def error_named_unknown():
            w = node0.get_wallet_rpc(node0.createwallet(wallet_name="lk_err", passphrase=PASSPHRASE)["name"])
            w.walletpassphrase(PASSPHRASE, 600)
            assert_raises_rpc_error(-8, "Unknown named parameter", w.importdescriptors, requests=[req], bogus=1)
            w.walletlock()

        def error_named_args_unknown():
            w = node0.get_wallet_rpc(node0.createwallet(wallet_name="lk_err_args", passphrase=PASSPHRASE)["name"])
            w.walletpassphrase(PASSPHRASE, 600)
            assert_raises_rpc_error(-8, "Unknown named parameter", w.importdescriptors, args=[[req]], bogus=1)
            w.walletlock()

        def drop_half_received_import():
            w = node0.get_wallet_rpc(node0.createwallet(wallet_name="lk_half", passphrase=PASSPHRASE)["name"])
            w.walletpassphrase(PASSPHRASE, 600)
            body = json.dumps({"jsonrpc": "1.0", "id": "half", "method": "importdescriptors", "params": [[req]]}).encode()
            raw = self.raw_post(node0, "lk_half", body)
            # The head and the first half of the body, then the client goes away: the request is never complete.
            self.send_and_drop(node0, [raw[: len(raw) - len(body) + len(body) // 2]], wait=1)
            w.walletlock()

        def big_list_batch():
            calls = [{"jsonrpc": "1.0", "id": "unlock", "method": "walletpassphrase", "params": [PASSPHRASE, 600]}]
            calls += [{"jsonrpc": "1.0", "id": i, "method": "listdescriptors", "params": [True]} for i in range(LIST_CALLS)]
            return self.raw_post(node0, "x", json.dumps(calls).encode())

        def drop_unsent_reply():
            # A large reply: the client reads its first byte, so the server has begun writing it, then goes away. The rest of the
            # reply waits in the server's send buffer.
            self.send_and_drop(node0, [big_list_batch()], wait=LIST_WAIT, rcvbuf=4096, read_first=1)

        def drop_request_held_by_throttle():
            # A reply above the send throttle, of which the client reads only the first byte, then a complete request (the ping)
            # that the throttle holds, then an import behind it: the import stays unparsed in the receive buffer. The reply holds no
            # secret, so the trace counts only the import's bytes. The client resets the connection there; the import must never run.
            w = node0.get_wallet_rpc(node0.createwallet(wallet_name="lk_held", passphrase=PASSPHRASE)["name"])
            w.walletpassphrase(PASSPHRASE, 600)
            descriptors_before = len(w.listdescriptors()["descriptors"])
            one_reply = len(json.dumps({"result": node0.help("importdescriptors"), "error": None, "id": 0}, separators=(",", ":")))
            calls = [{"jsonrpc": "1.0", "id": i, "method": "help", "params": ["importdescriptors"]}
                     for i in range(THROTTLE_REPLY // one_reply + 1)]
            big = self.raw_post(node0, "lk_held", json.dumps(calls).encode())
            ping = self.raw_post(node0, "lk_held", json.dumps({"jsonrpc": "1.0", "id": "ping", "method": "getblockcount",
                                                              "params": []}).encode())
            imp = self.raw_post(node0, "lk_held", json.dumps({"jsonrpc": "1.0", "id": "imp", "method": "importdescriptors",
                                                              "params": [[req]]}).encode())
            self.send_and_drop(node0, [big + ping + imp], wait=0, rcvbuf=4096, read_first=1, hold=2, reset=True)
            time.sleep(2)
            assert_equal(len(w.listdescriptors()["descriptors"]), descriptors_before)
            w.walletlock()

        def import_body_in_two_sends():
            w = node0.get_wallet_rpc(node0.createwallet(wallet_name="lk_split", passphrase=PASSPHRASE)["name"])
            w.walletpassphrase(PASSPHRASE, 600)
            head = ('{"jsonrpc":"1.0","id":"split","method":"importdescriptors","params":[[{"desc":"%s",'
                    '"timestamp":"now","range":[0,1]}]]' % desc_src).encode()
            tail = b" " * 90000 + b"}"
            status, data = self.post_split(node0, "lk_split", head, tail)
            assert status == 200 and b'"success":true' in data, (status, data[:200])
            w.walletlock()

        self.measure(results, "listdescriptors true (positional, -rpcdoccheck)", list_positional)
        self.measure(results, "listdescriptors private=true (named)", list_named)
        self.measure(results, "batch [listdescriptors true, getwalletinfo]", list_batch)
        self.measure(results, "listdescriptors true, then help on the same connection", list_then_help)
        self.measure(results, "importdescriptors (positional, unlocked)", import_positional)
        self.measure(results, "importdescriptors (named, unlocked)", import_named)
        self.measure(results, "batch [importdescriptors, getwalletinfo]", import_batch)
        self.measure(results, "importdescriptors with the body in two sends", import_body_in_two_sends)
        self.measure(results, "named args=[] (the args path)", import_args_path)
        self.measure(results, "named + unknown param (error path)", error_named_unknown)
        self.measure(results, "named args=[...] + unknown param (error path)", error_named_args_unknown)
        self.measure(results, "disconnect with a half-received importdescriptors body", drop_half_received_import, settle=2)
        self.measure(results, "disconnect with an unsent reply", drop_unsent_reply, settle=2)
        self.measure(results, "disconnect with a request held by the send throttle", drop_request_held_by_throttle, settle=2)

        leaking = {name: n for name, n in results.items() if n}
        self.log.info("copies traced per scenario: %s", results)
        assert_equal(leaking, {})


if __name__ == "__main__":
    WalletMNHSecretCopiesTest(__file__).main()

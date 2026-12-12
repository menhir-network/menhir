#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Per-miner payout of the Stratum bridge: each connection pays the block it solves to its own address.

Two connections authorize two different P2MR addresses and each mines a block; every coinbase pays the address of
the connection that solved it, also when the bridge's current job belongs to another payout (what counts is the job
the submit names). A share that names a job the bridge never sent to that connection is code 21, so no connection
can build a block paying another miner.

A refused user name answers code 24 with the reason that names the cause, sends no job and leaves the connection
unauthorized: garbage or a name whose prefix is not this chain's -> not an address for this chain; a base58 name
whose checksum fails -> bad checksum; a name whose output this chain cannot pay (PQ-only) -> not a P2MR
address; the node down -> node unavailable. A valid name whose scriptPubKey is not P2MR cannot exist on the chains
the bridge runs: marks every non-P2MR output unpayable, so validateaddress reports it unpayable instead of
valid; that arm of payout_of has no node that can produce it and no shipped test can reach it.

Fixed mode stays behind --fixed-payout (feature_mnh_stratum.py is today's test run with that flag); --payout-script
alone and --fixed-payout alone are start-up refusals. The statistics carry one payout_address per connection, a
null top-level payout_address in this mode, the WORKER part of the user name, and null for a connection that has no
accepted address. A second authorize moves the payout of every job sent after it, and a refused one leaves the
connection unauthorized.

The job table of: 8 live payouts at the default limit  keep a valid job across two new tips (the reviewer's
live_40 scenario as a shipped case), and with --max-payouts 8 (the default) the ninth distinct payout is refused with
exactly [24, "payout limit reached: at most 8 payouts", null], a disconnect frees its slot, and a failed re-authorize releases the
payout of its connection. An out-of-range ntime is the presence probe: code 20 while the bridge holds the job,
code 21 once it is gone. a payout counts as in use while at least one authorized, connected miner holds it. With two connections
on one payout, the second holder's switch to a fresh payout at the limit is refused with the exact error and the
connection is left unauthorized while the other holder keeps its payout and its current job (presence probe and an
accepted share on it), the in-use count stays at 8, and the last holder disconnecting frees the payout for a fresh
one. The limit check and the commit of an authorization run under the same lock: fifty rounds of two concurrent
authorizations of distinct new payouts with one free slot, each round paused between the check and the commit,
give exactly one acceptance. A payout that stops being in use (a failed re-authorization, the last holder
disconnecting) leaves the job table at that moment, not at the next template.

 (review-r3 MEDIUM): with --max-payouts 8 and the table full of eight distinct payouts, each held by
exactly one connection, that sole holder re-authorizes to a fresh ninth payout: accepted, because its own
connection was the only holder of the old one. The in-use count stays 8, the statistics lose the old payout and
carry the new one, the first mining.notify after its authorize reply already carries the new address (nothing of
the old payout in between: the reply is the boundary between the jobs of the old payout and the jobs of the new
one), the connection's next job builds a coinbase paying the new address, and a fresh tenth payout is still
refused with the exact limit error.
"""

import hashlib
import importlib.util
import json
import os
import socket
import sys
import threading
import time

from feature_mnh_stratum import (
    DIFF,
    MIN_PORT_OFFSET,
    FeatureMnhStratum,
    StratumClient,
    expect_reject,
    parse_notify,
    rebuilt_version,
    search,
    share_target,
    stratum_of,
    target_from_bits,
)
from test_framework.segwit_addr import encode_segwit_address
from test_framework.util import assert_equal, p2p_port, rpc_port

BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
GARBAGE = "not an address at all!"  # neither bech32 nor base58 can decode it


def limit_reason(limit):
    """The refusal of a payout beyond the limit: the reason names the limit (decision)."""
    return "payout limit reached: at most %d payouts" % limit

REFUSALS = {  # name built below -> the reason of the bridge, from the node's own error string
    "garbage": "not an address for this chain",
    "wrong chain": "not an address for this chain",
    "bad checksum": "bad checksum",
    "not payable": "not a P2MR address",
}


def shake(label):
    """A 72-byte seed of createslhdsakey, one per label."""
    return hashlib.shake_256(b"MNH-71 " + label.encode()).digest(72).hex()


def base58check(payload):
    """A base58check name: payload, then the 4 bytes Bitcoin checks it with, in Bitcoin's base58 alphabet."""
    data = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    number, digits = int.from_bytes(data, "big"), ""
    while number:
        number, rem = divmod(number, 58)
        digits = BASE58[rem] + digits
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + digits


def wrong_chain_name():
    """A mainnet-style P2PKH name (version 0x00, hash160 of zeros): it decodes, its checksum is right, its prefix
    is not this chain's."""
    return base58check(b"\x00" + bytes(20))


def bad_checksum_name():
    """That name with one body character changed: the encoding decodes, the checksum does not verify."""
    name = wrong_chain_name()
    return name[:3] + ("A" if name[3] != "A" else "B") + name[4:]


def payout_of_job(params):
    """The payout script of a mining.notify: the first output of coinb2 (0x02 outputs, 8 value bytes, 1 length)."""
    coinb2 = bytes.fromhex(params[3])
    assert coinb2[4] in (0x01, 0x02), coinb2[4]  # one output standalone (MNH-101 r2), two merged: the payout is the first
    return coinb2[14:14 + coinb2[13]].hex()


def pause_after_check(check_line, other_done):
    """Trace hook of concurrent_authorize: on the first line of Bridge.authorize after its limit
    check, before this thread can commit the authorization, wait for the other thread's authorization to finish,
    unless this thread already holds the bridge lock (then the other thread is blocked at the lock and cannot
    reach a commit while this one pauses). The wait pins the contract: outside the lock the other authorization
    completes too and both are accepted; under the lock it cannot."""
    def hook(frame, event, arg):
        if event == "line" and frame.f_code.co_name == "authorize" and frame.f_lineno > check_line:
            sys.settrace(None)  # the pause happens once per authorization
            try:
                held = frame.f_locals["self"].lock._is_owned()
            except (AttributeError, KeyError):
                held = False
            if not held:
                other_done.wait(1.0)  # the check ran outside the lock: let the other authorization finish
        return hook
    return hook


class FeatureMnhStratumPayout(FeatureMnhStratum):
    def set_test_params(self):
        super().set_test_params()  # mnhregtest and one node, as the parent sets them
        self.bridge_procs = []  # so a run through --test_methods can start bridges too

    def run_test(self):
        super().run_test()  # the parent's bridge cleanup around run_checks

    def miner_args(self, port, extra=()):
        """Per-miner mode: no payout option at all (the default of the contract)."""
        return ["--cookie-file", self.cookie(), "--rpc-port", str(rpc_port(0)), "--port", str(port),
                "--difficulty", repr(DIFF), "--stats-json", self.stats_path()] + list(extra)

    def per_miner_args(self, port, extra=()):
        """Per-miner mode without the statistics file: a bridge of the job-table cases writes none."""
        return ["--cookie-file", self.cookie(), "--rpc-port", str(rpc_port(0)), "--port", str(port),
                "--difficulty", repr(DIFF)] + list(extra)

    def connect_as(self, port):
        client = StratumClient(port)
        e1 = bytes.fromhex(client.call("mining.subscribe", ["mnh71/1.0"])["result"][1])
        client.call("mining.configure", [["version-rolling"], {"version-rolling.mask": "ffffffff"}])
        return client, e1

    def authorize(self, client, username):
        return client.call("mining.authorize", [username, "x"])

    def refused_name(self, client, username, reason):
        reply = self.authorize(client, username)
        assert_equal(reply["result"], False)
        assert_equal(reply["error"][0], 24)
        assert_equal(reply["error"][1], reason)

    def solve(self, node, client, params, e1, e2, height, want_script):
        """One block solved by client on the job named by params: its coinbase must pay want_script."""
        job = parse_notify(params)
        version = rebuilt_version(job["version"], 0)  # version bits 0 inside the negotiated mask
        nonce = search(job, e1, e2, version, job["ntime"],
                       lambda h: h <= target_from_bits(job["bits"]))
        reply = client.submit(job["id"], e2, job["ntime"], nonce, bits=0)
        assert_equal(reply["result"], True)
        assert_equal(node.getblockcount(), height)
        block = node.getblock(node.getbestblockhash(), 2)
        assert_equal(block["tx"][0]["vout"][0]["scriptPubKey"]["hex"], want_script)
        return block

    def run_checks(self):
        node = self.nodes[0]
        keys = {label: node.createslhdsakey(shake(label)) for label in ("A", "B", "C")}
        hrp = keys["A"]["address"].rsplit("1", 1)[0]
        addr = {label: key["address"] for label, key in keys.items()}
        script = {label: key["scriptPubKey"] for label, key in keys.items()}
        names = {"garbage": GARBAGE, "wrong chain": wrong_chain_name(),
                 "bad checksum": bad_checksum_name(),
                 "not payable": encode_segwit_address(hrp, 1, hashlib.sha256(b"MNH-71 taproot").digest())}
        port = p2p_port(MIN_PORT_OFFSET)

        self.log.info("start-up refusals: the two payout options go together")
        usage = ["--cookie-file", self.cookie(), "--rpc-port", str(rpc_port(0)), "--port", str(port)]
        self.refused("payout-script-alone", usage + ["--payout-script", script["A"]],
                     "must be given together")
        self.refused("fixed-payout-alone", usage + ["--fixed-payout"], "must be given together")

        self.log.info("the node's own error decides which of the four reasons each name gets")
        for label, name in names.items():
            info = node.validateaddress(name)
            assert info["isvalid"] is False, (label, name, info)
            want = REFUSALS[label]
            assert ("checksum" in info["error"]) == (want == "bad checksum"), (label, info)
            assert ("payable" in info["error"]) == (want == "not a P2MR address"), (label, info)
            self.log.info("%s -> node says %r", label, info["error"])

        self.log.info("a fresh tip, so the bridge starts out of initial block download")
        self.generatetodescriptor(node, 1, "raw(%s)" % script["A"])

        proc, log_path = self.start_bridge("per-miner", self.miner_args(port))
        self.wait_log(log_path, "listening on", proc)

        self.log.info("every refused name: no job, and a submit rejected as an unauthorized worker")
        refused, _ = self.connect_as(port)
        for label in ("garbage", "wrong chain", "bad checksum", "not payable"):
            self.refused_name(refused, names[label], REFUSALS[label])
        assert_equal(refused.jobs, [])
        expect_reject(refused.submit("1", bytes.fromhex("00000001"), 0, 0, bits=0), 24, "Unauthorized worker")

        self.log.info("connection A and connection B authorize; a share of A naming B's job is code 21")
        client_a, e1_a = self.connect_as(port)
        assert_equal(self.authorize(client_a, "%s.minerA" % addr["A"])["result"], True)
        job_a = client_a.wait_notify(lambda p: True)
        client_b, e1_b = self.connect_as(port)
        assert_equal(self.authorize(client_b, "%s.minerB" % addr["B"])["result"], True)
        job_b = client_b.wait_notify(lambda p: True)
        assert payout_of_job(job_a) == script["A"]
        assert payout_of_job(job_b) == script["B"]
        e2 = bytes.fromhex("00000001")
        expect_reject(client_a.submit(job_b[0], e2, parse_notify(job_b)["ntime"], 0, bits=0),
                      21, "Job not found (stale)")
        self.wait_log_re(log_path, "not sent to this connection", proc)

        self.log.info("A solves a block on its own job while the bridge's current job is B's")
        height = node.getblockcount() + 1
        self.solve(node, client_a, job_a, e1_a, e2, height, script["A"])
        tip = node.getbestblockhash()

        self.log.info("the new template builds one job per payout in use; B solves on its own")
        job_a2 = client_a.wait_notify_after(1, lambda p: p[1] == stratum_of(tip).hex())
        job_b2 = client_b.wait_notify_after(1, lambda p: p[1] == stratum_of(tip).hex())
        assert payout_of_job(job_a2) == script["A"]
        assert payout_of_job(job_b2) == script["B"]
        height = node.getblockcount() + 1
        self.solve(node, client_b, job_b2, e1_b, e2, height, script["B"])

        self.log.info("statistics: a payout_address per connection, null at the top, WORKER split off")
        expected = self.wait_stats(self.stats_path(), self.stats_show(addr, 1), timeout=30)
        totals = expected["totals"]
        assert_equal(totals["blocks_accepted"], 2)
        assert_equal(totals["shares_accepted"], 2)
        assert_equal(totals["shares_rejected"], 1)  # the one submit of the refused connection
        assert_equal(totals["shares_stale"], 1)  # the cross-payout share of A, counted stale
        self.log.info("stats: %s", totals)

        self.log.info("A authorizes again with another address: the jobs after it pay that address")
        seen_a = len(client_a.jobs)
        seen_b = len(client_b.jobs)
        assert_equal(self.authorize(client_a, "%s.minerC" % addr["C"])["result"], True)
        job_c = client_a.wait_notify_after(seen_a, lambda p: payout_of_job(p) == script["C"])
        assert_equal(payout_of_job(client_b.jobs[seen_b - 1]), script["B"])  # B keeps its own payout
        height = node.getblockcount() + 1
        self.solve(node, client_a, job_c, e1_a, e2, height, script["C"])

        self.log.info("a refused authorize leaves the connection unauthorized")
        self.refused_name(client_a, GARBAGE, REFUSALS["garbage"])
        expect_reject(client_a.submit(job_c[0], e2, parse_notify(job_c)["ntime"], 0, bits=0),
                      24, "Unauthorized worker")

        self.log.info("the node down: the reason is node unavailable, and the bridge resumes with the node")
        self.stop_node(0)
        self.wait_log(log_path, "node error", proc)
        down, _ = self.connect_as(port)
        self.refused_name(down, addr["B"], "node unavailable")
        down.close()
        self.start_node(0)
        self.generatetodescriptor(node, 1, "raw(%s)" % script["A"])
        new_tip = node.getbestblockhash()
        client_b.sock.settimeout(120)  # the long-poll of the bridge wakes with the new template after the restart
        client_b.wait_notify(lambda p: p[1] == stratum_of(new_tip).hex(), timeout=120)
        client_b.sock.settimeout(60)
        self.wait_log(log_path, "new job", proc)

        refused.close()
        client_a.close()
        client_b.close()

        self.job_table_in_process()
        self.live_payout_jobs()
        self.shared_payout_bound()
        self.sole_holder_switch()
        self.concurrent_authorize()
        self.jobs_leave_on_release()

    def job_table_in_process(self):
        """The two guards of job_for and job reuse, in-process against the real node's own template and answer: no stub node, no invented data; the connection is a socket pair, authorize runs the real
        validateaddress through the real cookie."""
        self.log.info("in-process: job_for answers nothing before a template and with a null payout, then reuses")
        node = self.nodes[0]
        spec = importlib.util.spec_from_file_location(
            "stratum_bridge", os.path.join(self.config["environment"]["SRCDIR"], "contrib", "menhir",
                                           "stratum_bridge.py"))
        bridge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bridge)
        bridge.log.propagate = False  # this instance logs through its own logger: stderr would fail the test
        key = node.createslhdsakey(shake("in-process"))
        payout = bytes.fromhex(key["scriptPubKey"])
        instance = bridge.Bridge(bridge.parse_args(["--cookie-file", self.cookie(),
                                                    "--rpc-port", str(rpc_port(0))]), None)
        assert instance.job_for(None) is None  # no payout, no job
        assert instance.job_for(payout) is None  # no template yet, no job
        instance.on_template(node.getblocktemplate({"rules": ["segwit"]}))
        left, right = socket.socketpair()
        conn = instance.open_connection(left, ("127.0.0.1", 0))
        conn.subscribed = True  # a real client subscribes before it authorizes
        instance.authorize(conn, 1, key["address"])
        built = instance.next_job_id
        first = instance.job_for(payout)
        assert first is not None and first.payout == payout
        assert instance.job_for(payout) is first  # the job of the payout is reused while the template holds
        assert instance.next_job_id == built  # and no second job was built
        left.close()
        right.close()

    def probe_job(self, client, params, nonce):
        """The reviewer's presence probe (live_40.py): an out-of-range ntime on the job answers code 20 while the
        bridge holds the job and code 21 once it is gone."""
        job = parse_notify(params)
        reply = client.submit(job["id"], bytes.fromhex("00000001"), 0, nonce, bits=0)
        assert reply.get("error") is not None, reply
        return reply["error"][0]

    def live_payout_jobs(self):
        """the job table never evicts the current job of a payout a connected miner uses. With the
        default limit 8 live payouts keep a valid job across two new tips; with --max-payouts 8 the ninth distinct
        payout is refused with the exact error, a disconnect frees a slot, and a failed re-authorize releases the
        payout of its connection."""
        node = self.nodes[0]
        self.log.info("8 live payouts at the default limit: every connection keeps a valid job across two tips")  # port-lease: not-a-bind: decision #6060 in a log line, not a port
        self.generatetodescriptor(node, 1, "raw(%s)" % node.createslhdsakey(shake("live0"))["scriptPubKey"])
        live_keys = [node.createslhdsakey(shake("live%d" % i)) for i in range(8)]
        # Index 12 is MAX_NODES: the block of this portseed ends at 11, and 12 is node 0 of the next test's block.
        live_port = p2p_port(MIN_PORT_OFFSET + 2)
        live_proc, live_log = self.start_bridge("live8", self.per_miner_args(live_port))
        self.wait_log(live_log, "listening on", live_proc)
        live = []
        for i, key in enumerate(live_keys):
            client, _ = self.connect_as(live_port)
            assert_equal(self.authorize(client, "%s.live%d" % (key["address"], i))["result"], True)
            live.append(client)
        first_jobs = [client.wait_notify(lambda p: True) for client in live]
        codes = [self.probe_job(client, params, i)
                 for i, (client, params) in enumerate(zip(live, first_jobs))]
        self.log.info("8 connected, first-template probes: %s", codes)
        assert_equal(codes, [20] * 8)  # the earliest payouts answer 21 when the table evicts their job
        for round_number in (1, 2):
            self.generatetodescriptor(node, 1, "raw(%s)" % node.createslhdsakey(shake("live0"))["scriptPubKey"])
            tip = node.getbestblockhash()
            current = [client.wait_notify(lambda p: p[1] == stratum_of(tip).hex()) for client in live]
            codes = [self.probe_job(client, params, 8 + round_number * 8 + i)
                     for i, (client, params) in enumerate(zip(live, current))]
            self.log.info("new tip %d: %d notifications, probes %s", round_number, len(current), codes)
            assert_equal(codes, [20] * 8)
            if round_number == 1:
                # The job of the previous template is kept for the shares in flight: its rejection names an age.
                job_id = parse_notify(first_jobs[0])["id"]
                assert_equal(live[0].submit(job_id, bytes.fromhex("00000001"), 0, 99, bits=0)["error"][0], 21)
                self.wait_log_re(live_log, r"share stale conn=\d+ job=%s seconds_since_retired=\d" % job_id,
                                 live_proc)
        for client in live:
            client.close()
        self.wait_log_re(live_log, r"disconnected conn=8", live_proc)

        self.log.info("--max-payouts 8: the ninth payout refused, a disconnect frees a slot, a failed "
                      "re-authorize releases")
        limit_port = p2p_port(MIN_PORT_OFFSET + 10)
        limit_proc, limit_log = self.start_bridge(
            "limit8", self.per_miner_args(limit_port, extra=["--max-payouts", "8", "--max-connections-per-ip", "16"]))
        self.wait_log(limit_log, "listening on", limit_proc)
        limit_keys = [node.createslhdsakey(shake("limit%d" % i)) for i in range(11)]
        limited = []
        for i in range(8):
            client, _ = self.connect_as(limit_port)
            assert_equal(self.authorize(client, limit_keys[i]["address"])["result"], True)
            limited.append(client)
        limited_jobs = [client.wait_notify(lambda p: True) for client in limited]
        ninth, _ = self.connect_as(limit_port)
        reply = self.authorize(ninth, limit_keys[8]["address"])
        assert_equal(reply["result"], False)
        assert_equal(reply["error"], [24, limit_reason(8), None])
        assert_equal(ninth.jobs, [])  # a refused payout gets no job
        codes = [self.probe_job(client, params, 100 + i)
                 for i, (client, params) in enumerate(zip(limited, limited_jobs))]
        self.log.info("ninth refused, the first eight keep their jobs: %s", codes)
        assert_equal(codes, [20] * 8)
        limited[7].close()  # a disconnected payout frees its slot
        self.wait_log_re(limit_log, r"disconnected conn=", limit_proc)
        assert_equal(self.authorize(ninth, limit_keys[8]["address"])["result"], True)
        ninth.wait_notify(lambda p: True)
        reply = self.authorize(limited[0], GARBAGE)  # a failed re-authorize releases the payout it held
        assert_equal(reply["result"], False)
        assert_equal(reply["error"][1], REFUSALS["garbage"])
        tenth, _ = self.connect_as(limit_port)
        reply = self.authorize(tenth, limit_keys[9]["address"])
        assert_equal(reply["result"], True)  # the released payout makes room for this one
        tenth.wait_notify(lambda p: True)
        eleventh, _ = self.connect_as(limit_port)
        reply = self.authorize(eleventh, limit_keys[10]["address"])
        assert_equal(reply["result"], False)  # and the limit holds again at eight distinct payouts
        assert_equal(reply["error"], [24, limit_reason(8), None])
        eleventh.close()
        live_b = limited[1:7] + [ninth, tenth]
        for round_number in (1, 2):
            self.generatetodescriptor(node, 1, "raw(%s)" % node.createslhdsakey(shake("live0"))["scriptPubKey"])
            tip = node.getbestblockhash()
            current = [client.wait_notify(lambda p: p[1] == stratum_of(tip).hex()) for client in live_b]
            codes = [self.probe_job(client, params, 200 + round_number * 10 + i)
                     for i, (client, params) in enumerate(zip(live_b, current))]
            self.log.info("limit8 new tip %d: %d notifications, probes %s", round_number, len(current), codes)
            assert_equal(codes, [20] * len(live_b))
        tenth.close()
        ninth.close()
        limited[0].close()
        for client in limited[1:7]:
            client.close()
        self.wait_log_re(limit_log, r"disconnected conn=", limit_proc)

    def r3_keys(self, node, label, count):
        """count distinct P2MR keys of the real node, one seed per label."""
        return [node.createslhdsakey(shake("%s%d" % (label, i))) for i in range(count)]

    def in_process_bridge(self, extra=()):
        """A Bridge of the shipped module against the real node (its cookie, its own getblocktemplate): no stub,
        no invented RPC answer (specs/_common.md)."""
        path = os.path.join(self.config["environment"]["SRCDIR"], "contrib", "menhir", "stratum_bridge.py")
        spec = importlib.util.spec_from_file_location("stratum_bridge", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.log.propagate = False  # this instance logs through its own logger: stderr would fail the test
        return module.Bridge(module.parse_args(["--cookie-file", self.cookie(),
                                                "--rpc-port", str(rpc_port(0))] + list(extra)), None)

    def in_process_conn(self, instance):
        """A connection of the in-process bridge over a socket pair, subscribed like a real client."""
        left, right = socket.socketpair()
        conn = instance.open_connection(left, ("127.0.0.1", 0))
        conn.subscribed = True
        return conn, left, right

    def shared_payout_bound(self):
        """, contract 1: a payout is in use while at least one authorized, connected miner holds it.
        With --max-payouts 8 and a payout shared by two connections, the second holder's switch to a 9th
        distinct payout is refused with the exact error and the connection is left unauthorized; the first
        holder keeps its payout and its current job (presence probe and an accepted share on it); the in-use
        count is 8. When the first holder disconnects the shared payout has no holder anymore and a fresh
        payout fits."""
        node = self.nodes[0]
        self.log.info("r3: --max-payouts 8, a shared payout; the second holder's switch to a 9th is refused")
        keys = self.r3_keys(node, "shared", 10)
        self.generatetodescriptor(node, 1, "raw(%s)" % keys[0]["scriptPubKey"])
        port = p2p_port(MIN_PORT_OFFSET + 9)  # the other bridges of this run use offsets +0, +1, +2 and +10
        stats = os.path.join(self.options.tmpdir, "stratum-shared-stats.json")
        proc, log_path = self.start_bridge(
            "shared8", ["--cookie-file", self.cookie(), "--rpc-port", str(rpc_port(0)), "--port", str(port),
                        "--difficulty", repr(DIFF), "--max-payouts", "8", "--stats-json", stats,
                        "--max-connections-per-ip", "16", "--handshake-timeout", "120"])
        try:
            self.wait_log(log_path, "listening on", proc)
            holders = []
            e1s = []
            for i in range(8):
                client, e1 = self.connect_as(port)
                assert_equal(self.authorize(client, keys[i]["address"])["result"], True)
                holders.append(client)
                e1s.append(e1)
            first_jobs = [client.wait_notify(lambda p: True) for client in holders]
            tip_before = node.getbestblockhash()

            # a second connection shares payout 0: nine connections, eight distinct payouts
            second, _ = self.connect_as(port)
            assert_equal(self.authorize(second, keys[0]["address"])["result"], True)
            shared_job = second.wait_notify(lambda p: True)
            assert_equal(payout_of_job(shared_job), keys[0]["scriptPubKey"])

            # the shared holder switches to a 9th distinct payout: refused, exactly, and unauthorized after it
            reply = self.authorize(second, keys[8]["address"])
            assert_equal(reply["result"], False)
            assert_equal(reply["error"], [24, limit_reason(8), None])
            expect_reject(second.submit(shared_job[0], bytes.fromhex("00000001"), 0, 0, bits=0),
                          24, "Unauthorized worker")

            # the first holder keeps its payout and its current job: presence probe, then an accepted share
            assert_equal(self.probe_job(holders[0], first_jobs[0], 501), 20)
            params = parse_notify(first_jobs[0])
            network = target_from_bits(params["bits"])
            nonce = search(params, e1s[0], bytes.fromhex("00000001"), rebuilt_version(params["version"], 0),
                           params["ntime"], lambda h: network < h <= share_target(DIFF))
            reply = holders[0].submit(params["id"], bytes.fromhex("00000001"), params["ntime"], nonce, bits=0)
            assert_equal(reply["result"], True)
            assert_equal(node.getbestblockhash(), tip_before)  # a share, not a block: the tip is unchanged

            # the in-use count is 8: eight distinct non-null payout_address, the refused connection null
            def eight_in_use(show):
                held = {c["payout_address"] for c in show["connections"] if c["payout_address"]}
                return (len(held) == 8 and len(show["connections"]) == 9
                        and any(c["payout_address"] is None for c in show["connections"]))
            show = self.wait_stats(stats, eight_in_use, timeout=30)
            self.log.info("in-use payouts after the refused switch: %d",
                          len({c["payout_address"] for c in show["connections"] if c["payout_address"]}))

            # the first holder disconnects: the shared payout is free and a fresh payout fits
            holders[0].close()
            self.wait_log_re(log_path, r"disconnected conn=", proc)
            fresh, _ = self.connect_as(port)
            assert_equal(self.authorize(fresh, keys[9]["address"])["result"], True)
            fresh.wait_notify(lambda p: True)
            last, _ = self.connect_as(port)
            reply = self.authorize(last, keys[8]["address"])
            assert_equal(reply["result"], False)  # the limit holds again at eight distinct payouts
            assert_equal(reply["error"], [24, limit_reason(8), None])
            last.close()
            fresh.close()
            second.close()
            for client in holders[1:]:
                client.close()
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=60)

    def sole_holder_switch(self):
        """with --max-payouts 8 and the table full of eight distinct payouts, each
        held by exactly one connection, that sole holder re-authorizing to a fresh ninth payout is accepted —
        only another connection's hold keeps the old payout in use — and the in-use count stays 8: the
        statistics lose the old payout and carry the new one, the first mining.notify after its authorize
        reply pays the new address (nothing of the old payout in between), the connection's next job builds a
        coinbase paying the new address (the block solved on it really pays it), and a fresh tenth payout is
        still refused with the exact limit error."""
        node = self.nodes[0]
        keys = self.r3_keys(node, "switch", 10)
        self.generatetodescriptor(node, 1, "raw(%s)" % keys[0]["scriptPubKey"])
        port = p2p_port(MIN_PORT_OFFSET + 1)  # the other bridges of this run use offsets +0, +2, +9 and +10
        stats = os.path.join(self.options.tmpdir, "stratum-switch-stats.json")
        proc, log_path = self.start_bridge(
            "switch8", ["--cookie-file", self.cookie(), "--rpc-port", str(rpc_port(0)), "--port", str(port),
                        "--difficulty", repr(DIFF), "--max-payouts", "8", "--stats-json", stats,
                        "--max-connections-per-ip", "16"])
        try:
            self.wait_log(log_path, "listening on", proc)
            holders = []
            e1s = []
            for i in range(8):
                client, e1 = self.connect_as(port)
                assert_equal(self.authorize(client, keys[i]["address"])["result"], True)
                holders.append(client)
                e1s.append(e1)
            first_jobs = [client.wait_notify(lambda p: True) for client in holders]
            for i, params in enumerate(first_jobs):
                assert_equal(payout_of_job(params), keys[i]["scriptPubKey"])  # eight distinct, one each

            # the sole holder of payout 0 switches to a fresh ninth payout: accepted with the table full
            switcher = holders[0]
            assert_equal(self.authorize(switcher, keys[8]["address"])["result"], True)

            # The reply is read only after every earlier line of the stream, so the jobs below `seen` were
            # sent before it (while the connection still held the old payout, and they may pay it); the
            # first mining.notify sent after the reply must already pay the new script, with no job of the
            # old payout in between: a bridge that answers the switch and then sends an old-payout job
            # before the new one fails here (the last matching job, which wait_notify_after returns, does not).
            seen = len(switcher.jobs)
            deadline = time.monotonic() + 60
            while len(switcher.jobs) == seen:
                assert time.monotonic() < deadline, "no mining.notify after the authorize reply within 60 s"
                switcher.pump()
            fresh_job = switcher.jobs[seen]
            assert_equal(payout_of_job(fresh_job), keys[8]["scriptPubKey"])
            for params in switcher.jobs[seen:]:
                assert payout_of_job(params) != keys[0]["scriptPubKey"], "a job of the old payout after the reply"
            height = node.getblockcount() + 1
            self.solve(node, switcher, fresh_job, e1s[0], bytes.fromhex("00000001"),
                       height, keys[8]["scriptPubKey"])

            # the in-use count stays 8: the stats carry the new payout and no longer the old one
            def switched(show):
                held = {c["payout_address"] for c in show["connections"] if c["payout_address"]}
                return (len(show["connections"]) == 8 and len(held) == 8
                        and keys[8]["address"] in held and keys[0]["address"] not in held)
            show = self.wait_stats(stats, switched, timeout=30)
            held = {c["payout_address"] for c in show["connections"] if c["payout_address"]}
            self.log.info("after the sole-holder switch: in-use payouts %d, old payout in stats %s, new payout "
                          "in stats %s", len(held), keys[0]["address"] in held, keys[8]["address"] in held)

            # and the count really is 8: a fresh tenth payout does not fit either
            tenth, _ = self.connect_as(port)
            reply = self.authorize(tenth, keys[9]["address"])
            assert_equal(reply["result"], False)
            assert_equal(reply["error"], [24, limit_reason(8), None])
            tenth.close()
            switcher.close()
            for client in holders[1:]:
                client.close()
            self.wait_log_re(log_path, r"disconnected conn=", proc)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=60)

    def concurrent_authorize(self):
        """, contract 2: the limit check and the commit of an authorization happen under the same
        lock. With one free slot, two threads authorizing two distinct new payouts at the same time give
        exactly one true and one refusal; fifty rounds in one run, every one of them with exactly one. Each
        round pauses the traced authorization right after its limit check (pause_after_check) so the other
        authorization finishes inside that window: outside the lock both would be accepted."""
        node = self.nodes[0]
        instance = self.in_process_bridge(["--max-payouts", "4"])
        bridge_path = os.path.join(self.config["environment"]["SRCDIR"], "contrib", "menhir", "stratum_bridge.py")
        with open(bridge_path, encoding="utf-8") as handle:
            source = handle.read().splitlines()
        check_line = next(i for i, line in enumerate(source, 1)
                          if "self.payout_slot_free(conn, script)" in line)
        keys = self.r3_keys(node, "race", 3 + 100)
        self.generatetodescriptor(node, 1, "raw(%s)" % keys[0]["scriptPubKey"])
        instance.on_template(node.getblocktemplate({"rules": ["segwit"]}))
        opened = [self.in_process_conn(instance) for _ in range(3)]
        for i, (conn, _, _) in enumerate(opened):
            instance.authorize(conn, 1 + i, keys[i]["address"])
            assert conn.payout is not None
        assert_equal(len(instance.payouts_in_use()), 3)  # one free slot at --max-payouts 4
        try:
            for round_number in range(50):
                barrier = threading.Barrier(2)
                done = [threading.Event(), threading.Event()]
                replies = {}
                round_socks = []

                def one(slot):
                    left, right = socket.socketpair()
                    right.settimeout(60)
                    conn = instance.open_connection(left, ("127.0.0.1", 0))
                    conn.subscribed = True
                    round_socks.append((conn, left, right))
                    try:
                        barrier.wait(timeout=30)
                        if slot == 0:
                            sys.settrace(pause_after_check(check_line, done[1 - slot]))
                        instance.authorize(conn, 1000 + round_number * 2 + slot,
                                            keys[3 + round_number * 2 + slot]["address"])
                        data = b""
                        while b"\n" not in data:
                            chunk = right.recv(4096)
                            if not chunk:
                                break
                            data += chunk
                        assert data, "the bridge sent no reply"
                        replies[slot] = json.loads(data.split(b"\n", 1)[0])
                    except Exception as error:  # noqa: BLE001 - the asserts below report it
                        replies[slot] = {"thread_error": repr(error)}
                    finally:
                        sys.settrace(None)
                        done[slot].set()

                threads = [threading.Thread(target=one, args=(slot,)) for slot in (0, 1)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(90)
                assert_equal(len(replies), 2)
                for slot in (0, 1):
                    assert "thread_error" not in replies[slot], replies[slot]
                results = [replies[0]["result"], replies[1]["result"]]
                assert_equal(sum(result is True for result in results), 1)  # exactly one accepted
                assert_equal([reply["error"] for reply in (replies[0], replies[1])
                              if reply["result"] is False][0], [24, limit_reason(4), None])
                assert_equal(len(instance.payouts_in_use()), 4)  # never above max_payouts
                for conn, left, right in round_socks:
                    instance.close_connection(conn)
                    left.close()
                    right.close()
                assert_equal(len(instance.payouts_in_use()), 3)  # both round connections are gone again
        finally:
            for conn, left, right in opened:
                instance.close_connection(conn)
                left.close()
                right.close()

    def jobs_leave_on_release(self):
        """, contract 3: when a payout stops being in use its jobs leave the table at that moment,
        not at the next template: the last holder disconnecting, or a re-authorization that fails. A shared
        payout whose other holder stays keeps its job."""
        node = self.nodes[0]
        instance = self.in_process_bridge()
        key_a = node.createslhdsakey(shake("releaseA"))
        key_c = node.createslhdsakey(shake("releaseC"))
        self.generatetodescriptor(node, 1, "raw(%s)" % key_a["scriptPubKey"])
        instance.on_template(node.getblocktemplate({"rules": ["segwit"]}))

        self.log.info("r3: a shared payout survives the first disconnect and leaves with the last holder")
        a_conn, a_left, a_right = self.in_process_conn(instance)
        instance.authorize(a_conn, 1, key_a["address"])
        assert_equal(len(instance.jobs), 1)
        b_conn, b_left, b_right = self.in_process_conn(instance)
        instance.authorize(b_conn, 2, key_a["address"])  # shares the payout; the job is reused
        assert_equal(len(instance.jobs), 1)
        instance.close_connection(a_conn)
        assert_equal(len(instance.jobs), 1)  # the sharer still holds it: the job stays
        instance.close_connection(b_conn)
        assert_equal(len(instance.jobs), 0)  # the last holder is gone: the job leaves now, not next template
        for sock in (a_left, a_right, b_left, b_right):
            sock.close()

        self.log.info("r3: a failed re-authorization leaves no job for its payout, immediately")
        c_conn, c_left, c_right = self.in_process_conn(instance)
        instance.authorize(c_conn, 3, key_c["address"])
        assert_equal(len(instance.jobs), 1)
        instance.authorize(c_conn, 4, GARBAGE)
        assert c_conn.authorized is False
        assert_equal(len(instance.jobs), 0)  # the reviewer's 1 0 -> 0 0
        assert_equal(instance.payouts_in_use(), [])
        instance.close_connection(c_conn)
        c_left.close()
        c_right.close()

    def stats_show(self, addresses, blocks_each):
        """The condition wait_stats waits for: both payouts of the two connections, one block each, no top-level
        address (per-miner mode), and a connection with no accepted address."""
        def show(stats):
            if stats["payout_address"] is not None:
                return False
            by_address = {c["payout_address"]: c for c in stats["connections"] if c["payout_address"]}
            a = by_address.get(addresses["A"])
            b = by_address.get(addresses["B"])
            unauthorized = [c for c in stats["connections"] if c["payout_address"] is None]
            return bool(a and b and a["blocks"] == blocks_each and b["blocks"] == blocks_each
                        and a["worker"] == "minerA" and b["worker"] == "minerB"
                        and len(stats["connections"]) == 3
                        and any(c["worker"] == "" for c in unauthorized))
        return show


if __name__ == "__main__":
    FeatureMnhStratumPayout(__file__).main()

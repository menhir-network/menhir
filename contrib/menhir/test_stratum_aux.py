#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Unit tests of the merged-mining mode of the Stratum bridge: the parent payout parser, the refusals of run
that come before any node is contacted, the routing of a share to the parent and to the aux chain (route_block and the
submit path), and the header of a real block. The submit path runs the bridge's own RPC objects against an in-process
JSON-RPC listener on loopback. That listener answers only with the recorded node answers of
contrib/menhir/test-fixtures/merged-mining-routing.json and journals every call. The live run is
contrib/menhir/campaign/merged_mining_e2e.py."""

import base64
import collections
import http.server
import itertools
import json
import logging
import os
import random
import re
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

import stratum_bridge as bridge


class _LoopbackHTTPServer(http.server.ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer.server_bind does a reverse lookup (socket.getfqdn) that stalls on hosts with mDNS (MNH-57.14.1 review r1).
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "localhost", self.server_address[1]

PARENT_P2WPKH = "0014" + "11" * 20
BASE_ARGS = ["--cookie-file", "parent.cookie", "--rpc-port", "18443"]  # port-lease: not-a-bind (parse-only: run() raises its argument checks before any socket)
AUX_ARGS = ["--aux-cookie-file", "aux.cookie", "--aux-rpc-port", "29448", "--aux-address", "mnhrt1example"]  # port-lease: not-a-bind (parse-only: no socket)


class ParentPayoutTest(unittest.TestCase):
    def test_a_spendable_script_is_paid(self):
        self.assertEqual(bridge.parse_parent_payout(PARENT_P2WPKH), bytes.fromhex(PARENT_P2WPKH))

    def test_op_return_is_refused(self):
        with self.assertRaisesRegex(bridge.FatalError, "OP_RETURN"):
            bridge.parse_parent_payout("6a0401020304")

    def test_empty_is_refused(self):
        with self.assertRaisesRegex(bridge.FatalError, "spendable"):
            bridge.parse_parent_payout("")

    def test_non_hex_is_refused(self):
        with self.assertRaisesRegex(bridge.FatalError, "not hex"):
            bridge.parse_parent_payout("zz")


class MergedStartupTest(unittest.TestCase):
    def run_with(self, argv):
        return bridge.run(bridge.parse_args(argv))

    def test_every_aux_option_is_needed(self):
        with self.assertRaisesRegex(bridge.FatalError, "merged mining needs"):
            self.run_with(BASE_ARGS + ["--aux-cookie-file", "aux.cookie", "--fixed-payout",
                                       "--payout-script", PARENT_P2WPKH])

    def test_aux_options_need_the_aux_cookie(self):
        with self.assertRaisesRegex(bridge.FatalError, "need --aux-cookie-file"):
            self.run_with(BASE_ARGS + ["--aux-rpc-port", "29448", "--aux-address", "mnhrt1example"])  # port-lease: not-a-bind (argument check of run(), no socket)

    def test_merged_mining_needs_the_fixed_payout(self):
        with self.assertRaisesRegex(bridge.FatalError, "merged mining needs"):
            self.run_with(BASE_ARGS + AUX_ARGS)

    def test_an_op_return_parent_payout_is_refused(self):
        with self.assertRaisesRegex(bridge.FatalError, "OP_RETURN"):
            self.run_with(BASE_ARGS + AUX_ARGS + ["--fixed-payout", "--payout-script", "6a0401020304"])

    def test_the_per_miner_mode_still_needs_a_p2mr_payout(self):
        with self.assertRaisesRegex(bridge.FatalError, "must be a P2MR"):
            self.run_with(BASE_ARGS + ["--fixed-payout", "--payout-script", PARENT_P2WPKH])

    def test_the_fixed_payout_needs_its_script(self):
        with self.assertRaisesRegex(bridge.FatalError, "must be given together"):
            self.run_with(BASE_ARGS + ["--fixed-payout"])

    def test_the_start_difficulty_must_be_positive(self):
        with self.assertRaisesRegex(bridge.FatalError, "must be positive"):
            self.run_with(BASE_ARGS + ["--start-difficulty", "0"])

    def test_a_p2mr_payout_of_the_menhir_chain_is_returned(self):
        script = "5220" + "11" * 32
        self.assertEqual(bridge.parse_payout(script), bytes.fromhex(script))

    def test_a_payout_that_is_not_hex_is_refused(self):
        with self.assertRaisesRegex(bridge.FatalError, "not hex"):
            bridge.parse_payout("zz")

    def test_aux_options_parse(self):
        args = bridge.parse_args(BASE_ARGS + AUX_ARGS)
        self.assertEqual((args.aux_cookie_file, args.aux_rpc_host, args.aux_rpc_port, args.aux_address),
                         ("aux.cookie", "127.0.0.1", 29448, "mnhrt1example"))



# Routing (MNH-57.14, MNH-57.14.1). The header of the routing tests is the recorded block 1 of the parent chain, with
# its own version, previous block, nBits and time; only the nonce varies, and the coinbase merkle root of the submit
# tests is the bridge's own. The aux target of each case is derived from the hash of the header: a compact target at or
# above the hash (met) or one strictly below it (not met). The parent target is the target of the recorded nBits.
FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test-fixtures", "merged-mining-routing.json")
with open(FIXTURE, encoding="utf-8") as fixture_file:
    FIX = json.load(fixture_file)
BLOCK1 = bytes.fromhex(FIX["parent"]["block_1"]["header"])
REAL_NONCE = struct.unpack("<I", BLOCK1[76:80])[0]
PARENT_TARGET = bridge.target_from_bits(struct.unpack("<I", BLOCK1[72:76])[0])
TEMPLATE = FIX["parent"]["getblocktemplate"]
PAYOUT = bytes.fromhex(FIX["parent"]["payout_script"])
AUX = FIX["aux"]["createauxblock"]
AUX_ADDRESS = FIX["aux"]["address"]
EXTRANONCE2 = bytes(4)
MAGIC_EXTRANONCE2 = bytes.fromhex("fabe6d6d")  # MNH-101.3 (N3): the merged-mining magic as an extranonce2
SEARCH = 1 << 22


def hash_of(header):
    return int.from_bytes(bridge.dsha256(header), "little")


def bits_for(value, at_least):
    """The compact nBits of a target at or above value (at_least) or strictly below it: the mantissa is the top three
    bytes of value, rounded up or down. Each test checks the target that bridge.target_from_bits gives for it."""
    exponent = max(3, (value.bit_length() + 7) // 8)
    while True:
        shift = 8 * (exponent - 3)
        mantissa = value >> shift
        if at_least and mantissa << shift != value:
            mantissa += 1
        elif not at_least and mantissa << shift == value:
            mantissa -= 1
        if mantissa < 0x800000:
            return (exponent << 24) | mantissa
        exponent += 1


def block1_with_nonce(nonce):
    return BLOCK1[:76] + struct.pack("<I", nonce)


def routed_header(parent_met):
    """The recorded block 1 with the first nonce, from its own, whose hash is at or below the parent target iff
    parent_met."""
    for nonce in itertools.chain([REAL_NONCE], range(SEARCH)):
        header = block1_with_nonce(nonce)
        if (hash_of(header) <= PARENT_TARGET) == parent_met:
            return header
    raise AssertionError("no nonce in 2^22 tries meets the case")


class HeaderVectorTest(unittest.TestCase):
    def test_block_1_hash_is_the_double_sha256_of_its_header(self):
        self.assertEqual(bridge.dsha256(BLOCK1)[::-1].hex(), FIX["parent"]["block_1"]["hash"])

    def test_the_template_builds_on_block_1_in_the_header_byte_order(self):
        self.assertEqual(TEMPLATE["previousblockhash"], FIX["parent"]["block_1"]["hash"])
        job = bridge.Job("1", TEMPLATE, PAYOUT, None)
        self.assertEqual(job.prevhash_internal, bridge.dsha256(BLOCK1))
        self.assertEqual(job.bits, struct.unpack("<I", BLOCK1[72:76])[0])
        self.assertEqual(job.version, struct.unpack("<I", BLOCK1[0:4])[0])


class RoutingTest(unittest.TestCase):
    def assert_routed(self, parent_met, aux_met, expected):
        header = routed_header(parent_met)
        hash_int = hash_of(header)
        aux_target = None if aux_met is None else bridge.target_from_bits(bits_for(hash_int, aux_met))
        # the case is the one named: each target is met or not as the case says, then the routing of the helper
        self.assertEqual(hash_int <= PARENT_TARGET, parent_met)
        if aux_met is not None:
            self.assertEqual(hash_int <= aux_target, aux_met)
        # the share itself is valid: its hash meets the share target of a difficulty far below the ceiling
        self.assertLessEqual(hash_int, bridge.share_target(1e-12))
        self.assertEqual(bridge.route_block(hash_int, PARENT_TARGET, aux_target), expected)

    def test_share_only_goes_nowhere(self):
        self.assert_routed(False, False, (False, False))

    def test_aux_target_met_parent_not_submits_only_aux(self):
        self.assert_routed(False, True, (False, True))

    def test_parent_target_met_aux_not_submits_only_parent(self):
        self.assert_routed(True, False, (True, False))

    def test_both_targets_met_submits_both(self):
        self.assert_routed(True, True, (True, True))

    def test_without_merged_mining_only_the_parent_is_considered(self):
        self.assert_routed(True, None, (True, False))


class Recorder:
    """An in-process JSON-RPC listener on 127.0.0.1 standing for one node. It checks the cookie the bridge's RpcClient
    sends, answers each method with its recorded answer and fails every other method, and journals every call as
    (node, method, params), so the order of the calls of both nodes is kept."""

    def __init__(self, name, answers, journal, cookie):
        self.name = name
        self.answers = answers
        self.journal = journal
        self.auth = "Basic " + base64.b64encode(cookie.encode()).decode()
        self.server = _LoopbackHTTPServer(("127.0.0.1", 0), self.handler())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def port(self):
        return self.server.server_address[1]

    def start(self):
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def handler(self):
        recorder = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.headers.get("Authorization") != recorder.auth:
                    reply = {"result": None, "error": {"code": -32600, "message": "bad cookie"}, "id": request["id"]}
                else:
                    recorder.journal.append((recorder.name, request["method"], request["params"]))
                    if request["method"] in recorder.answers:
                        reply = {"result": recorder.answers[request["method"]], "error": None, "id": request["id"]}
                    else:
                        reply = {"result": None, "error": {"code": -32601, "message": "no recorded answer"},
                                 "id": request["id"]}
                data = json.dumps(reply).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, fmt, *args):
                pass

        return Handler


def search_submit(probe, extranonce1, parent_met, extranonce2=None):
    """The first nonce whose share header, built by the bridge's own Job from the template, is at or below the parent
    target iff parent_met. The header is the one submit builds: same coinbase, same merkle root, same ntime."""
    target = bridge.target_from_bits(probe.bits)
    ntime = TEMPLATE["curtime"]
    extranonce2 = EXTRANONCE2 if extranonce2 is None else extranonce2
    for nonce in range(SEARCH):
        header = probe.header(probe.version, probe.merkle_root(probe.coinbase(extranonce1, extranonce2)), ntime, nonce)
        hash_int = hash_of(header)
        if (hash_int <= target) == parent_met:
            return nonce, hash_int, header
    raise AssertionError("no nonce in 2^22 tries meets the case")


class SubmitRoutingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.journal = []
        self.recorders = []

    def tearDown(self):
        for recorder in self.recorders:
            recorder.stop()

    def start_node(self, name, answers):
        cookie = "__cookie__:%s-test" % name
        path = os.path.join(self.tmp.name, name + ".cookie")
        with open(path, "w", encoding="utf-8") as cookie_file:
            cookie_file.write(cookie)
        recorder = Recorder(name, answers, self.journal, cookie)
        recorder.start()
        self.recorders.append(recorder)
        return recorder, path

    def read_until(self, replies, done):
        seen = []
        while True:
            line = replies.readline()
            self.assertTrue(line, "the bridge closed the connection")
            seen.append(json.loads(line))
            if done(seen[-1]):
                return seen

    def submit_case(self, parent_met, aux_met, expected, difficulty="1e-12", parent_answer=None, accepted=True,
                    reason=None, extranonce2=None):
        probe = bridge.Job("probe", TEMPLATE, PAYOUT, AUX)
        # the first connection of a bridge gets extranonce1 = its connection id, 1
        extranonce1 = struct.pack(">I", 1)
        extranonce2 = EXTRANONCE2 if extranonce2 is None else extranonce2
        nonce, hash_int, header = search_submit(probe, extranonce1, parent_met, extranonce2)
        aux_bits = bits_for(hash_int, aux_met)
        self.assertEqual(hash_int <= bridge.target_from_bits(aux_bits), aux_met)
        self.assertEqual(hash_int <= bridge.target_from_bits(probe.bits), parent_met)
        if reason == "Low difficulty share":
            self.assertGreater(hash_int, bridge.share_target(float(difficulty)))

        parent, parent_cookie = self.start_node("parent", {"submitblock": parent_answer})
        aux, aux_cookie = self.start_node("aux", {"createauxblock": dict(AUX, bits="%08x" % aux_bits),
                                                  "submitauxblock": None})
        args = bridge.parse_args(["--cookie-file", parent_cookie, "--rpc-port", str(parent.port),
                                  "--aux-cookie-file", aux_cookie, "--aux-rpc-port", str(aux.port),
                                  "--aux-address", AUX_ADDRESS, "--fixed-payout", "--payout-script", PAYOUT.hex(),
                                  "--difficulty", difficulty])
        b = bridge.Bridge(args, PAYOUT)
        sock, peer = socket.socketpair()
        self.addCleanup(sock.close)
        self.addCleanup(peer.close)
        peer.settimeout(10)
        replies = peer.makefile("rb")
        conn = b.open_connection(sock, ("127.0.0.1", 0))

        b.dispatch(conn, {"id": 1, "method": "mining.subscribe", "params": ["cpuminer/2.5.1"]})
        subscribed = self.read_until(replies, lambda m: m.get("id") == 1)[-1]
        self.assertEqual(subscribed["result"][1], extranonce1.hex())
        b.on_template(TEMPLATE)
        b.dispatch(conn, {"id": 2, "method": "mining.authorize", "params": ["bench.worker", "x"]})
        notify = self.read_until(replies, lambda m: m.get("method") == "mining.notify")[-1]
        job_id = notify["params"][0]
        self.assertEqual(job_id, "1")
        job = b.jobs[job_id]
        self.assertEqual(job.aux_target, bridge.target_from_bits(aux_bits))

        b.dispatch(conn, {"id": 3, "method": "mining.submit",
                          "params": ["bench.worker", job_id, extranonce2.hex(), "%08x" % TEMPLATE["curtime"],
                                     "%08x" % nonce]})
        answer = self.read_until(replies, lambda m: m.get("id") == 3)[-1]
        if accepted:
            self.assertIs(answer["result"], True, answer)
        else:
            self.assertIsNone(answer["result"], answer)
            self.assertEqual(answer["error"][1], reason, answer)

        submitted = [(node, method) for node, method, _ in self.journal if method != "createauxblock"]
        self.assertEqual(submitted, expected)
        for node, method, params in self.journal:
            if method == "submitblock":
                self.assertEqual(params[0][:160], header.hex())
            if method == "submitauxblock":
                self.assertEqual(params[0], AUX["hash"])

    def test_share_only_submits_to_neither_node(self):
        self.submit_case(False, False, [])

    def test_aux_target_met_parent_not_submits_only_the_aux_node(self):
        self.submit_case(False, True, [("aux", "submitauxblock")])

    def test_parent_target_met_aux_not_submits_only_the_parent_node(self):
        self.submit_case(True, False, [("parent", "submitblock")])

    def test_both_targets_met_submits_to_both_aux_first(self):
        self.submit_case(True, True, [("aux", "submitauxblock"), ("parent", "submitblock")])

    def test_both_targets_met_refused_by_the_parent_still_submits_to_aux_and_refuses_the_share(self):
        self.submit_case(True, True, [("aux", "submitauxblock"), ("parent", "submitblock")],
                         parent_answer=FIX["parent"]["refusal_of_block_1"]["answer"], accepted=False,
                         reason="block rejected by the node")

    def test_share_below_its_target_with_no_block_goes_nowhere(self):
        self.submit_case(False, False, [], difficulty="1", accepted=False, reason="Low difficulty share")
    def test_merged_parent_block_with_the_magic_in_extranonce2_reaches_the_parent_only(self):
        # MNH-101.3 (N3): a repeated magic voids only the aux proof; the parent block is valid and goes to submitblock
        self.submit_case(True, False, [("parent", "submitblock")], extranonce2=MAGIC_EXTRANONCE2)

    def test_merged_block_with_the_magic_and_both_targets_met_submits_the_parent_only(self):
        self.submit_case(True, True, [("parent", "submitblock")], extranonce2=MAGIC_EXTRANONCE2)

    def test_merged_aux_only_share_with_the_magic_submits_nothing_and_is_credited(self):
        self.submit_case(False, True, [], extranonce2=MAGIC_EXTRANONCE2)


# MNH-101 round 2 (decision #6026): standalone mode. The parent of a standalone job is a filler (CAuxPow::Check in
# src/auxpow.cpp): its coinbase commits to one createauxblock result, the share is judged on the parent header, and a
# share that meets the Menhir target goes to the Menhir node as submitauxblock with the parent as its proof. The aux
# result is the recorded createauxblock answer of the fixture (a mnhregtest node); the payout is its scriptPubKey.
MENHIR_AUX = FIX["aux"]["createauxblock"]
MENHIR_PAYOUT = bytes.fromhex(FIX["aux"]["scriptPubKey"])
MENHIR_CHAIN_IDS = (0x4D5E, 0x4D7E, 0x4DD1)  # main, test, mnhdevnet and mnhregtest (src/kernel/chainparams.cpp)
MENHIR_AUX_TARGET = int(MENHIR_AUX["hash"], 16)  # the Menhir block hash as a number: the order of every target here
MINER_E1 = bytes.fromhex("01000000")
MINER_E2 = bytes.fromhex("00000007")


def filler_coinbase_by_hand(commit, extranonce1, extranonce2, payout):
    """The filler coinbase written from the layout of src/auxpow.cpp, without the bridge's code: legacy serialization,
    one null input with sequence 0xffffffff, a scriptSig of magic, commitment, tree size 1, nonce 0 and the extranonce,
    one output of value 0 paying payout, locktime 0."""
    script = bytes.fromhex("fabe6d6d") + commit + struct.pack("<II", 1, 0) + extranonce1 + extranonce2
    return (struct.pack("<I", 1) + b"\x01" + bytes(32) + b"\xff" * 4 + bytes([len(script)]) + script + b"\xff" * 4
            + b"\x01" + bytes(8) + bytes([len(payout)]) + payout + bytes(4))


class StandaloneLayoutTest(unittest.TestCase):
    def job(self):
        return bridge.FillerJob("s1", MENHIR_AUX, TEMPLATE, MENHIR_PAYOUT)

    def test_the_coinbase_commits_to_the_menhir_hash_and_carries_both_extranonces(self):
        commit = bytes.fromhex(MENHIR_AUX["hash"])
        self.assertEqual(self.job().coinbase(MINER_E1, MINER_E2), filler_coinbase_by_hand(commit, MINER_E1, MINER_E2, MENHIR_PAYOUT))

    def test_the_parent_is_the_filler_header_on_the_menhir_tip_with_the_menhir_bits(self):
        judged = bridge.judge_share(self.job(), bridge.SERVER_VERSION_MASK, MINER_E1, MINER_E2, TEMPLATE["curtime"], 5, None, 1e-12)
        merkle = bridge.dsha256(self.job().coinbase(MINER_E1, MINER_E2))
        self.assertEqual(judged.header, struct.pack("<I", bridge.PARENT_BASE_VERSION)
                         + bytes.fromhex(MENHIR_AUX["previousblockhash"])[::-1]
                         + merkle + struct.pack("<III", TEMPLATE["curtime"], int(MENHIR_AUX["bits"], 16), 5))
        self.assertEqual(judged.hash_int, int.from_bytes(bridge.dsha256(judged.header), "little"))

    def test_the_notify_names_the_filler_version_and_the_menhir_bits_with_no_branch(self):
        params = self.job().notify_params(True)
        self.assertEqual(params[5], "00000001")
        self.assertEqual(params[6], MENHIR_AUX["bits"])
        self.assertEqual(params[4], [])

    def test_the_proof_is_the_coinbase_then_the_empty_branches_then_the_parent_header(self):
        judged = bridge.judge_share(self.job(), bridge.SERVER_VERSION_MASK, MINER_E1, MINER_E2, TEMPLATE["curtime"], 5, None, 1e-12)
        proof = bridge.filler_proof(judged.coinbase, judged.header)
        n = len(judged.coinbase)
        self.assertEqual(proof[:n], judged.coinbase)
        self.assertEqual(proof[n:n + 32], bytes(32))  # hashBlock
        self.assertEqual(proof[n + 32:n + 33], b"\x00")  # empty parent branch
        self.assertEqual(proof[n + 33:n + 37], bytes(4))  # nIndex 0
        self.assertEqual(proof[n + 37:n + 38], b"\x00")  # empty chain branch
        self.assertEqual(proof[n + 38:n + 42], bytes(4))  # nChainIndex 0
        self.assertEqual(proof[n + 42:], judged.header)

    def test_extranonce1_is_part_of_the_parent_so_two_miners_never_share_one(self):
        first = bridge.judge_share(self.job(), bridge.SERVER_VERSION_MASK, MINER_E1, MINER_E2, TEMPLATE["curtime"], 9, None, 1e-12)
        second = bridge.judge_share(self.job(), bridge.SERVER_VERSION_MASK, bytes.fromhex("02000000"), MINER_E2, TEMPLATE["curtime"], 9, None, 1e-12)
        self.assertNotEqual(first.coinbase, second.coinbase)
        self.assertNotEqual(first.header, second.header)
        self.assertNotEqual(first.hash_int, second.hash_int)

    def test_the_parent_output_pays_the_payout_with_value_zero(self):
        self.assertTrue(self.job().coinbase(MINER_E1, MINER_E2).endswith(
            bytes(8) + bytes([len(MENHIR_PAYOUT)]) + MENHIR_PAYOUT + bytes(4)))


class VersionGuardTest(unittest.TestCase):
    def test_a_parent_version_with_each_menhir_chain_id_is_refused(self):
        for chain_id in MENHIR_CHAIN_IDS:
            version = (chain_id << 16) | bridge.PARENT_BASE_VERSION
            self.assertEqual(bridge.auxpow_version_refusal(version, chain_id), "auxpow-parent-chain-id", hex(chain_id))

    def test_a_parent_version_with_bit_8_is_refused(self):
        self.assertEqual(bridge.auxpow_version_refusal(bridge.PARENT_BASE_VERSION | (1 << 8), 0x4DD1),
                         "auxpow-parent-has-auxpow")

    def test_the_chain_id_reason_comes_first_as_in_the_node(self):
        version = (0x4DD1 << 16) | (1 << 8) | bridge.PARENT_BASE_VERSION
        self.assertEqual(bridge.auxpow_version_refusal(version, 0x4DD1), "auxpow-parent-chain-id")

    def test_a_legal_rolled_version_is_accepted(self):
        rolled = bridge.PARENT_BASE_VERSION | (0x12345678 & bridge.SERVER_VERSION_MASK)
        self.assertIsNone(bridge.auxpow_version_refusal(rolled, 0x4DD1))


class ServerMaskTest(unittest.TestCase):
    def test_the_server_mask_never_offers_bit_8_or_bits_29_to_31(self):
        self.assertEqual(bridge.SERVER_VERSION_MASK, 0x1FFFE000)
        self.assertEqual(bridge.SERVER_VERSION_MASK & ((1 << 8) | 0xE0000000), 0)

    def test_no_version_rolled_within_the_server_mask_reaches_a_menhir_chain_id(self):
        highest = (bridge.SERVER_VERSION_MASK | bridge.PARENT_BASE_VERSION) >> 16
        self.assertLess(highest, min(MENHIR_CHAIN_IDS))
        self.assertEqual(bridge.PARENT_BASE_VERSION & (1 << 30), 0)
        for chain_id in MENHIR_CHAIN_IDS:
            self.assertNotEqual((chain_id << 16) & (1 << 30), 0, hex(chain_id))

    def test_the_negotiated_mask_is_the_client_mask_within_the_server_mask(self):
        self.assertEqual(bridge.negotiate_version_mask(0xFFFFFFFF), bridge.SERVER_VERSION_MASK)
        self.assertEqual(bridge.negotiate_version_mask(0x00000000), 0)
        self.assertEqual(bridge.negotiate_version_mask(0x40000100), 0)


class StandaloneShareTest(unittest.TestCase):
    def job(self):
        return bridge.FillerJob("s2", MENHIR_AUX, TEMPLATE, MENHIR_PAYOUT)

    def nonce_with_parent_hash(self, below_menhir_target):
        """The first nonce whose parent hash is below the Menhir target (or at or above it), with its judgement."""
        for nonce in range(1 << 16):
            judged = bridge.judge_share(self.job(), bridge.SERVER_VERSION_MASK, MINER_E1, MINER_E2,
                                        TEMPLATE["curtime"], nonce, None, 1e-12)
            if (judged.hash_int < MENHIR_AUX_TARGET) == below_menhir_target:
                return nonce, judged
        raise AssertionError("no nonce in 2^16 tries")

    def test_a_parent_hash_below_the_share_target_is_accepted_though_the_menhir_hash_is_above_it(self):
        nonce, judged = self.nonce_with_parent_hash(True)
        target = (judged.hash_int + MENHIR_AUX_TARGET) // 2  # the parent hash below it, the Menhir hash above it
        self.assertLess(judged.hash_int, target)
        self.assertLess(target, MENHIR_AUX_TARGET)
        accepted = bridge.judge_share(self.job(), bridge.SERVER_VERSION_MASK, MINER_E1, MINER_E2, TEMPLATE["curtime"],
                                      nonce, None, bridge.DIFF1 / target)
        self.assertTrue(accepted.share_ok)

    def test_a_parent_hash_above_the_share_target_is_refused_though_the_menhir_hash_is_below_it(self):
        nonce, judged = self.nonce_with_parent_hash(False)
        target = (MENHIR_AUX_TARGET + judged.hash_int) // 2  # the Menhir hash below it, the parent hash above it
        self.assertGreater(judged.hash_int, target)
        self.assertLess(MENHIR_AUX_TARGET, target)
        refused = bridge.judge_share(self.job(), bridge.SERVER_VERSION_MASK, MINER_E1, MINER_E2, TEMPLATE["curtime"],
                                     nonce, None, bridge.DIFF1 / target)
        self.assertFalse(refused.share_ok)

    def test_a_standalone_share_is_never_a_parent_block(self):
        for nonce in range(64):
            judged = bridge.judge_share(self.job(), bridge.SERVER_VERSION_MASK, MINER_E1, MINER_E2,
                                        TEMPLATE["curtime"], nonce, None, 1e-12)
            self.assertFalse(judged.is_block)


class StandaloneSubmitTest(unittest.TestCase):
    """The standalone submit path against the recorded node: a parent version the node would refuse is never
    sent (the pre-submit guard), and a legal one goes to the Menhir node as submitauxblock with the filler proof."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.journal = []
        self.recorders = []
        self.addCleanup(self.stop_recorders)

    def stop_recorders(self):
        for recorder in self.recorders:
            recorder.stop()

    def bridge_on_node(self):
        cookie = "__cookie__:standalone-test"
        path = os.path.join(self.tmp.name, "node.cookie")
        with open(path, "w", encoding="utf-8") as cookie_file:
            cookie_file.write(cookie)
        node = Recorder("node", {"createauxblock": AUX, "submitauxblock": None}, self.journal, cookie)
        node.start()
        self.recorders.append(node)
        args = bridge.parse_args(["--cookie-file", path, "--rpc-port", str(node.port), "--fixed-payout",
                                  "--payout-script", MENHIR_PAYOUT.hex()])
        return bridge.Bridge(args, MENHIR_PAYOUT)

    def judged_share(self):
        job = bridge.FillerJob("s9", MENHIR_AUX, TEMPLATE, MENHIR_PAYOUT)
        return job, bridge.judge_share(job, bridge.SERVER_VERSION_MASK, MINER_E1, MINER_E2, TEMPLATE["curtime"], 3, None, 1e-12)

    def test_a_parent_version_the_node_would_refuse_is_never_sent(self):
        b = self.bridge_on_node()
        job, judged = self.judged_share()
        colliding = (0x4DD1 << 16) | bridge.PARENT_BASE_VERSION
        self.assertEqual(b.submit_aux(job, judged.header, judged.coinbase, colliding), "auxpow-parent-chain-id")
        self.assertEqual([method for _, method, _ in self.journal if method == "submitauxblock"], [])

    def test_a_legal_parent_goes_to_the_menhir_node_as_submitauxblock_with_the_filler_proof(self):
        b = self.bridge_on_node()
        job, judged = self.judged_share()
        self.assertIsNone(b.submit_aux(job, judged.header, judged.coinbase, judged.version))
        calls = [(node, method, params) for node, method, params in self.journal if method == "submitauxblock"]
        self.assertEqual(len(calls), 1, self.journal)
        self.assertEqual(calls[0][0], "node")
        self.assertEqual(calls[0][2][0], MENHIR_AUX["hash"])
        self.assertEqual(calls[0][2][1], bridge.filler_proof(judged.coinbase, judged.header).hex())
        self.assertEqual(b.totals["blocks_accepted"], 1)


class FillerLayoutPinTest(unittest.TestCase):
    """The bridge's parent builders are one definition with the node's filler: with the extranonces zero,
    filler_coinbase is the coinbase AttachFillerAuxPow writes, and the functional test checks the bytes against the node."""

    def test_the_filler_functions_are_the_job_coinbase_and_header(self):
        commit = bytes.fromhex(MENHIR_AUX["hash"])
        job = bridge.FillerJob("p1", MENHIR_AUX, TEMPLATE, MENHIR_PAYOUT)
        self.assertEqual(bridge.filler_coinbase(commit, MINER_E1, MINER_E2, MENHIR_PAYOUT), job.coinbase(MINER_E1, MINER_E2))
        merkle = bridge.dsha256(job.coinbase(MINER_E1, MINER_E2))
        self.assertEqual(bridge.filler_parent_header(bridge.PARENT_BASE_VERSION, job.prevhash_internal, merkle,
                                                     TEMPLATE["curtime"], job.bits, 7),
                         job.header(bridge.PARENT_BASE_VERSION, merkle, TEMPLATE["curtime"], 7))

    def test_the_room_of_the_layout_is_eight_bytes_zero_for_the_node(self):
        coinbase = bridge.filler_coinbase(bytes(32), bytes(4), bytes(4), b"")
        self.assertEqual(len(coinbase), 4 + 1 + 36 + 1 + 52 + 4 + 1 + 8 + 1 + 4)
        self.assertEqual(coinbase[41:42], bytes([52]))  # the scriptSig length: magic 4, commitment 32, tree 4, nonce 4, room 8


class StandaloneRpcTest(unittest.TestCase):
    """The node's answers that the standalone bridge acts on: a payout script the node gives no address
    is refused at start-up, and a createauxblock the node refuses sends no job. The recorder answers a method it has no
    recorded answer for with the JSON-RPC error of the node, so the RpcClient's error path runs."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.journal = []
        self.recorders = []
        self.addCleanup(self.stop_recorders)

    def stop_recorders(self):
        for recorder in self.recorders:
            recorder.stop()

    def bridge_with(self, answers):
        cookie = "__cookie__:standalone-rpc-test"
        path = os.path.join(self.tmp.name, "node.cookie")
        with open(path, "w", encoding="utf-8") as cookie_file:
            cookie_file.write(cookie)
        node = Recorder("node", answers, self.journal, cookie)
        node.start()
        self.recorders.append(node)
        args = bridge.parse_args(["--cookie-file", path, "--rpc-port", str(node.port), "--fixed-payout",
                                  "--payout-script", MENHIR_PAYOUT.hex()])
        return bridge.Bridge(args, MENHIR_PAYOUT)

    def test_a_payout_script_the_node_gives_no_address_is_refused_at_start_up(self):
        b = self.bridge_with({"decodescript": {"type": "nulldata", "asm": "OP_RETURN 01020304"}})
        with self.assertRaisesRegex(bridge.FatalError, "has no address on this chain"):
            b.script_address(bytes.fromhex("6a0401020304"))

    def test_a_createauxblock_the_node_refuses_sends_no_job(self):
        b = self.bridge_with({})
        b.address_of[MENHIR_PAYOUT] = FIX["aux"]["address"]
        b.template = TEMPLATE
        b.template_sig = (TEMPLATE["previousblockhash"], TEMPLATE["curtime"], ())
        b.template_seq = 1
        self.assertIsNone(b.job_for(MENHIR_PAYOUT))
        self.assertEqual([method for _, method, _ in self.journal], ["createauxblock"])
        self.assertEqual(self.journal[0][2], [FIX["aux"]["address"]])


class PayoutCapTest(unittest.TestCase):
    """The standalone payout cap is half the aux blocks the node keeps per tip (decision): each payout keeps its
    current and its previous template's aux block, and the node's cache holds MAX_AUXBLOCKS_PER_TIP of them. The constant
    is read from src/rpc/mining.cpp, so the cap follows the node and not a copy of it."""

    def test_the_payout_cap_is_half_the_node_aux_block_cache_per_tip(self):
        mining_cpp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src", "rpc", "mining.cpp")
        with open(mining_cpp, encoding="utf-8") as source:
            found = re.search(r"MAX_AUXBLOCKS_PER_TIP\{(\d+)\}", source.read())
        self.assertIsNotNone(found, "MAX_AUXBLOCKS_PER_TIP is not defined as a braced literal in mining.cpp")
        self.assertEqual(bridge.NODE_AUX_BLOCKS_PER_TIP, int(found.group(1)))
        self.assertEqual(bridge.MAX_PAYOUTS, int(found.group(1)) // 2)


class ExtranonceMagicTest(unittest.TestCase):
    """(F5): a submit whose extranonce2 makes the merged-mining magic start a second time in the parent scriptSig is
    refused at submit with a stratum error, before the node is called. CAuxPow::Check refuses such a proof (auxpow-magic-twice),
    so a block carrying it would be lost. The plain case puts the magic in extranonce2; the boundary case straddles the two
    extranonces (the last two bytes of extranonce1 and the first two of extranonce2). The control splits the magic by a byte."""

    REASON = "extranonce2 repeats the merged-mining magic in the parent scriptSig"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.journal = []
        self.recorders = []
        self.addCleanup(self.stop_recorders)

    def stop_recorders(self):
        for recorder in self.recorders:
            recorder.stop()

    def submit(self, extranonce1, extranonce2):
        cookie = "__cookie__:magic-test"
        path = os.path.join(self.tmp.name, "node.cookie")
        with open(path, "w", encoding="utf-8") as cookie_file:
            cookie_file.write(cookie)
        node = Recorder("node", {"createauxblock": AUX, "submitauxblock": None}, self.journal, cookie)
        node.start()
        self.recorders.append(node)
        args = bridge.parse_args(["--cookie-file", path, "--rpc-port", str(node.port), "--fixed-payout",
                                  "--payout-script", MENHIR_PAYOUT.hex()])
        b = bridge.Bridge(args, MENHIR_PAYOUT)
        job = bridge.FillerJob("magic", MENHIR_AUX, TEMPLATE, MENHIR_PAYOUT)
        b.jobs[job.id] = job
        b.current = job
        mine, theirs = socket.socketpair()
        self.addCleanup(mine.close)
        self.addCleanup(theirs.close)
        conn = b.open_connection(mine, ("192.0.2.200", 50000))
        conn.subscribed = True
        conn.authorized = True
        conn.started = True
        conn.extranonce1 = extranonce1
        conn.job_diffs[job.id] = 1e-12
        b.dispatch(conn, {"id": 9, "method": "mining.submit", "params": ["w", job.id, extranonce2.hex(),
                                                                      "%08x" % TEMPLATE["curtime"], "00000000"]})
        theirs.settimeout(10)
        reply = json.loads(theirs.recv(65536).split(b"\n")[0])
        return reply, self.journal

    def test_the_plain_repeat_in_extranonce2_is_refused_before_the_node(self):
        reply, journal = self.submit(bytes.fromhex("00000001"), bytes.fromhex("fabe6d6d"))
        self.assertIsNone(reply["result"], reply)
        self.assertEqual(reply["error"][0], 20, reply)
        self.assertEqual(reply["error"][1], self.REASON, reply)
        self.assertEqual([m for m in journal if m[1] != "createauxblock"], [], "the node was called for the refused share")

    def test_the_boundary_repeat_across_the_extranonces_is_refused_before_the_node(self):
        reply, journal = self.submit(bytes.fromhex("0000fabe"), bytes.fromhex("6d6d0000"))
        self.assertIsNone(reply["result"], reply)
        self.assertEqual(reply["error"][1], self.REASON, reply)
        self.assertEqual([m for m in journal if m[1] != "createauxblock"], [], "the node was called for the refused share")

    def test_the_magic_split_by_one_byte_is_not_a_repeat(self):
        reply, _ = self.submit(bytes.fromhex("00000001"), bytes.fromhex("fabe6d00"))
        self.assertNotEqual(reply.get("error") and reply["error"][1], self.REASON, reply)


class NodeAuxFifo:
    """The node's aux blocks of one tip (src/rpc/mining.cpp:1334-1346): a hash it does not hold is appended, the oldest is
    dropped past MAX_AUXBLOCKS_PER_TIP = 16, a repeated hash is not appended again, and a new tip clears the list. The
    model that the bridge's AuxFifo is checked against (N1)."""

    def __init__(self):
        self.tip = None
        self.order = collections.deque()

    def create(self, tip, aux_hash):
        """The hash this call evicts, or None."""
        if tip != self.tip:
            self.tip = tip
            self.order.clear()
        if aux_hash not in self.order:
            self.order.append(aux_hash)
        if len(self.order) > 16:
            return self.order.popleft()
        return None

    def next_eviction(self):
        return self.order[0] if len(self.order) >= 16 else None


BOUND_S = 30.0  # decision #6121 (#6188): the wait a joining miner gets, the only exception being a logged third mark
JOB_LATENCY_S = 1.0  # MNH-101.3 round 3: upper bound of the latency from a rebuild to the job it gives (measured, far below)


class AuxFifoTest(unittest.TestCase):
    TIP = "11" * 32
    OTHER_TIP = "22" * 32
    PAYOUT_A = bytes([0x52, 0x20]) + bytes(32)
    PAYOUT_B = bytes([0x52, 0x20]) + bytes([1]) * 32

    def test_the_predicted_eviction_is_the_nodes_for_zero_to_twenty_calls(self):
        for calls in range(21):
            node, fifo = NodeAuxFifo(), bridge.AuxFifo()
            for i in range(calls):
                aux_hash = "%064x" % (i + 1)
                predicted = fifo.front_if_full(self.TIP)
                evicted = node.create(self.TIP, aux_hash)
                self.assertEqual(predicted[0] if predicted else None, evicted, "call %d of %d" % (i + 1, calls))
                self.assertEqual(fifo.record(self.TIP, aux_hash, str(i + 1), self.PAYOUT_A), "appended")
            predicted = fifo.front_if_full(self.TIP)
            self.assertEqual(predicted[0] if predicted else None, node.next_eviction(), "after %d calls" % calls)

    def test_a_full_list_predicts_nothing_on_another_tip(self):
        fifo = bridge.AuxFifo()
        for i in range(16):
            fifo.record(self.TIP, "%064x" % (i + 1), str(i + 1), self.PAYOUT_A)
        self.assertIsNotNone(fifo.front_if_full(self.TIP))
        self.assertIsNone(fifo.front_if_full(self.OTHER_TIP))

    def test_record_tells_a_new_block_a_repeat_and_another_payouts_block(self):
        fifo = bridge.AuxFifo()
        self.assertEqual(fifo.record(self.TIP, "aa" * 32, "1", self.PAYOUT_A), "appended")
        self.assertEqual(fifo.record(self.TIP, "aa" * 32, "2", self.PAYOUT_A), "repeated")
        self.assertEqual(fifo.record(self.TIP, "bb" * 32, "3", self.PAYOUT_B), "appended")
        self.assertEqual(fifo.record(self.TIP, "aa" * 32, "4", self.PAYOUT_B), "unexpected")
        self.assertEqual(len(fifo.blocks), 2)

    def test_a_new_tip_clears_the_list(self):
        fifo = bridge.AuxFifo()
        fifo.record(self.TIP, "aa" * 32, "1", self.PAYOUT_A)
        self.assertEqual(fifo.record(self.OTHER_TIP, "aa" * 32, "2", self.PAYOUT_A), "appended")
        self.assertEqual(list(fifo.blocks), [("aa" * 32, "2", self.PAYOUT_A)])


class AuxDeferralTest(unittest.TestCase):
    """N1: a createauxblock that would evict a block of a live job is not called, and the payout's job comes
    with a later template. The node is a recorder: its createauxblock answer is the fixture's, and its journal keeps every
    call, so a call that is not made shows as an empty journal."""

    TIP = MENHIR_AUX["previousblockhash"]
    NEW = bytes([0x52, 0x20]) + bytes([0xEE]) * 32

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.journal = []
        cookie = "__cookie__:deferral-test"
        path = os.path.join(self.tmp.name, "node.cookie")
        with open(path, "w", encoding="utf-8") as cookie_file:
            cookie_file.write(cookie)
        self.node = Recorder("node", {"createauxblock": MENHIR_AUX}, self.journal, cookie)
        self.node.start()
        self.addCleanup(self.node.stop)
        args = bridge.parse_args(["--cookie-file", path, "--rpc-port", str(self.node.port)])
        self.bridge = bridge.Bridge(args, None)
        self.bridge.address_of[self.NEW] = FIX["aux"]["address"]

    def fill(self, front_live=True, count=16):
        """The bridge after count createauxblock calls on TIP, of one template: the list holds their blocks and every job is
        of the current template, except that with front_live False the oldest job is of a template no job keeps live."""
        b = self.bridge
        tmpl = dict(TEMPLATE, previousblockhash=self.TIP)
        b.template = tmpl
        b.height = tmpl["height"]
        b.template_seq = 2
        b.template_sig = (self.TIP, tmpl["curtime"], ())
        for i in range(count):
            job_id = "%x" % (i + 1)
            payout = bytes([0x52, 0x20]) + bytes([i + 1]) * 32
            aux = dict(MENHIR_AUX, hash="%064x" % (i + 1))
            job = bridge.FillerJob(job_id, aux, tmpl, payout)
            job.sig = b.template_sig
            job.tmpl_seq = 0 if (i == 0 and not front_live) else 2
            b.jobs[job_id] = job
            b.aux_fifo.record(self.TIP, aux["hash"], job_id, payout)
        return b

    def test_a_call_that_would_evict_a_live_block_is_not_made(self):
        b = self.fill(front_live=True)
        with self.assertLogs("stratum_bridge", level="INFO") as logs:
            self.assertIsNone(b.job_for(self.NEW))
        self.assertEqual([method for _, method, _ in self.journal], [])
        deferred = [line for line in logs.output if "aux block deferred" in line]
        self.assertEqual(len(deferred), 1, logs.output)
        self.assertIn("payout=%s" % self.NEW.hex(), deferred[0])
        self.assertIn("tip_height=%d" % (TEMPLATE["height"] - 1), deferred[0])

    def test_a_call_that_evicts_no_live_block_is_made(self):
        b = self.fill(front_live=False)
        job = b.job_for(self.NEW)
        self.assertIsNotNone(job)
        self.assertEqual([method for _, method, _ in self.journal], ["createauxblock"])
        self.assertEqual(job.aux["hash"], MENHIR_AUX["hash"])

    def test_a_list_short_of_the_node_limit_evicts_nothing(self):
        b = self.fill(front_live=True, count=15)
        self.assertIsNotNone(b.job_for(self.NEW))
        self.assertEqual([method for _, method, _ in self.journal], ["createauxblock"])

    def test_the_deferred_payout_gets_its_job_with_a_later_template(self):
        b = self.fill(front_live=True)
        self.assertIsNone(b.job_for(self.NEW))
        # a later template: the template of the oldest block is no longer the current or the previous one
        b.template_seq = 4
        b.template_sig = (self.TIP, b.template["curtime"] + 1, ())
        self.assertIsNotNone(b.job_for(self.NEW))
        self.assertEqual([method for _, method, _ in self.journal], ["createauxblock"])

    def test_another_payouts_block_is_warned_once_per_tip(self):
        b = self.fill(front_live=True, count=1)
        other = bytes([0x52, 0x20]) + bytes([0x77]) * 32
        b.address_of[other] = FIX["aux"]["address"]
        b.aux_fifo.record(self.TIP, MENHIR_AUX["hash"], "9", other)  # the node will return this block to NEW
        second = bytes([0x52, 0x20]) + bytes([0x78]) * 32
        b.address_of[second] = FIX["aux"]["address"]
        with self.assertLogs("stratum_bridge", level="WARNING") as logs:
            self.assertIsNotNone(b.job_for(self.NEW))
            self.assertIsNotNone(b.job_for(second))
        shared = [line for line in logs.output if "shares the node" in line]
        self.assertEqual(len(shared), 1, logs.output)


class QuietTipSweepModelClock:
    t = 1000.0

    def __call__(self):
        return self.t


class QuietTipSweepNode:
    """The node of the sweep: getblocktemplate answers the fixture's template on the tip with a later curtime, and
    createauxblock keeps the node's FIFO of src/rpc/mining.cpp:1334-1346 (sixteen blocks per tip). A createauxblock that
    evicts the block of a job a connected miner can still submit on is recorded as a violation."""

    def __init__(self, b, clock):
        self.b = b
        self.clock = clock
        self.order = collections.deque()
        self.owner = {}
        self.n = 0
        self.curtime = 2_000_000_000
        self.txs = []
        self.violations = []

    def call(self, method, params=None, timeout=None):
        if method == "getblocktemplate":
            self.curtime = max(self.curtime + 1, 2_000_000_000 + int(self.clock.t))
            return dict(TEMPLATE, previousblockhash=MENHIR_AUX["previousblockhash"], curtime=self.curtime,
                        transactions=[{"txid": t, "data": "", "hash": t} for t in self.txs])
        if method == "createauxblock":
            self.n += 1
            h = "%064x" % self.n
            if len(self.order) >= 16:
                victim = self.order[0]
                job = self.b.jobs.get(self.owner.get(victim))
                connected = {c.payout for c in self.b.conns.values()}
                if job is not None and not job.stale and job.payout in connected and job.tmpl_seq + 1 >= self.b.template_seq:
                    self.violations.append(victim)
            self.order.append(h)
            while len(self.order) > 16:
                self.order.popleft()
            return dict(MENHIR_AUX, hash=h)
        raise AssertionError(method)


class QuietTipSweepSocket:
    def sendall(self, data):
        pass


def quiet_tip_sweep_run(seed, churn_steps, quiet_steps, p_mempool):
    """One run of the sweep on a model clock: random joins and leaves under the cap, mempool changes, then a quiet tip.
    The forced rebuild runs at its deadline. Returns the served joins' waits and the bridge's warnings of this run."""
    rnd = random.Random(seed)
    clock = QuietTipSweepModelClock()
    lg = logging.getLogger("stratum_bridge")
    handler = _ListHandler()
    old = (lg.handlers, lg.level, lg.propagate)
    lg.handlers, lg.propagate = [handler], False
    lg.setLevel(logging.INFO)  # setLevel, not the attribute: it clears the logger's cache of enabled levels
    try:
        with mock.patch.object(bridge, "time", types.SimpleNamespace(monotonic=clock, time=time.time, sleep=time.sleep)):
            args = bridge.parse_args(["--cookie-file", "/dev/null", "--rpc-port", "1"])
            b = bridge.Bridge(args, None)
            node = QuietTipSweepNode(b, clock)
            b.rpc = node
            payouts = [bytes([0x52, 0x20]) + bytes([i + 1]) * 32 for i in range(40)]
            for p in payouts:
                b.address_of[p] = "addr"
            b.on_template(node.call("getblocktemplate"))
            conns, joiners = {}, {}

            def join(p):
                with b.lock:
                    if not b.payout_slot_free(None, p):
                        return
                c = b.open_connection(QuietTipSweepSocket(), ("192.0.2.1", 1))
                c.subscribed = c.authorized = True
                c.payout = p
                conns[c.id] = c
                b.start_work(c)
                if p not in b.payout_jobs:
                    joiners[p] = clock.t

            def leave():
                if conns:
                    c = conns.pop(rnd.choice(list(conns)))
                    b.close_connection(c)
                    joiners.pop(c.payout, None)

            for p in payouts[:8]:
                join(p)
            for step in range(churn_steps + quiet_steps):
                r = rnd.random() if step < churn_steps else 1.0
                if r < 0.3:
                    leave()
                elif r < 0.6:
                    free = [p for p in payouts if p not in {c.payout for c in conns.values()}]
                    join(rnd.choice(free))
                elif r < 0.6 + p_mempool:
                    node.txs.append("%064x" % rnd.getrandbits(256))
                    b.on_template(node.call("getblocktemplate"))
                end = clock.t + rnd.choice([0.5, 1, 3, 10, 30])
                while b.deferrals.deadline is not None and b.deferrals.deadline <= end:
                    clock.t = max(clock.t, b.deferrals.deadline)
                    b.rebuild_if_due()
                clock.t = end
    finally:
        lg.handlers, lg.propagate = old[0], old[2]
        lg.setLevel(old[1])
    served = []
    for t, m in handler.lines:
        if "deferred join served" in m:
            served.append(float(re.search(r"waited=([0-9.]+)", m).group(1)))
    warned = [m for t, m in handler.lines if "above 30 s" in m]
    return {"served": served, "warned": warned, "violations": node.violations,
            "deferred": sum(1 for t, m in handler.lines if "aux block deferred" in m),
            "blocked": sum(1 for t, m in handler.lines if "deferral rebuild left" in m)}


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append((record.created, record.getMessage()))


class QuietTipSweepTest(unittest.TestCase):
    """over 300 seeds of churn under the
    cap followed by a quiet tip, every served joiner waits at most BOUND_S, unless the bridge logged a third mark ("above
    30 s"). No createauxblock evicts a block of a live job. The clock and the node are models; the bridge is the real class."""

    SEEDS = 300

    def sweep(self, churn_steps, quiet_steps, p_mempool):
        counts = collections.Counter()
        for seed in range(self.SEEDS):
            r = quiet_tip_sweep_run(seed, churn_steps, quiet_steps, p_mempool)
            counts["runs"] += 1
            counts["violations"] += len(r["violations"])
            counts["deferrals"] += r["deferred"]
            counts["blocked_rebuilds"] += r["blocked"]
            counts["joiners_served"] += len(r["served"])
            counts["served_within_bound"] += sum(1 for w in r["served"] if w <= BOUND_S)
            counts["above_bound"] += sum(1 for w in r["served"] if w > BOUND_S)
            counts["above_bound_without_a_logged_third_mark"] += sum(1 for w in r["served"] if w > BOUND_S) and not r["warned"]
            self.assertEqual(r["violations"], [], "seed %d: a createauxblock evicted a live job's block" % seed)
            if any(w > BOUND_S for w in r["served"]):
                self.assertTrue(r["warned"], "seed %d: a joiner waited above %d s without the logged third mark: %s"
                                % (seed, BOUND_S, r["served"]))
        print("\nquiet-tip sweep churn=%d quiet=%d p_mempool=%.2f: %s" % (churn_steps, quiet_steps, p_mempool, dict(counts)),
              file=sys.stderr)
        return counts

    def test_every_served_joiner_is_within_the_bound_unless_a_third_mark_is_logged(self):
        self.sweep(40, 30, 0.0)
        self.sweep(40, 30, 0.15)


class DeferralTimerTest(unittest.TestCase):
    """the forced rebuild that a deferred join waits for. The clock is passed in, so the
    timer is tested without sleeps."""

    A = bytes([0x52, 0x20]) + bytes([0xA1]) * 32
    B = bytes([0x52, 0x20]) + bytes([0xB2]) * 32
    def test_the_timer_starts_at_the_first_deferral(self):
        timer = bridge.DeferralTimer()
        self.assertIsNone(timer.deadline)
        self.assertTrue(timer.defer(self.A, 100.0))
        self.assertEqual(timer.deadline, 100.0 + bridge.REBUILD_AFTER_S)

    def test_later_deferrals_do_not_stack(self):
        timer = bridge.DeferralTimer()
        timer.defer(self.A, 100.0)
        self.assertFalse(timer.defer(self.B, 110.0))
        self.assertFalse(timer.defer(self.A, 111.0))
        self.assertEqual(timer.deadline, 100.0 + bridge.REBUILD_AFTER_S)
        self.assertEqual(timer.started, {self.A: 100.0, self.B: 110.0})

    def test_the_timer_is_cancelled_when_no_deferral_remains(self):
        timer = bridge.DeferralTimer()
        timer.defer(self.A, 100.0)
        timer.defer(self.B, 110.0)
        self.assertEqual(timer.release(self.A, 120.0), 20.0)
        self.assertEqual(timer.deadline, 100.0 + bridge.REBUILD_AFTER_S)
        self.assertEqual(timer.release(self.B, 121.0), 11.0)
        self.assertIsNone(timer.deadline)
        self.assertFalse(timer.due(10_000.0))
        self.assertIsNone(timer.release(self.A, 122.0))

    def test_due_exactly_at_the_deadline(self):
        timer = bridge.DeferralTimer()
        timer.defer(self.A, 100.0)
        self.assertFalse(timer.due(100.0 + bridge.REBUILD_AFTER_S - 0.1))
        self.assertTrue(timer.due(100.0 + bridge.REBUILD_AFTER_S))

    def test_a_rebuild_that_leaves_deferrals_rearms_one_period_after_it(self):
        period = bridge.REBUILD_AFTER_S
        timer = bridge.DeferralTimer()
        timer.defer(self.A, 100.0)
        timer.rearm(100.0 + period + 0.2)
        self.assertEqual(timer.deadline, 100.0 + period + 0.2 + period)
        timer.rearm(100.0 + 3 * period)  # a rebuild that came late schedules from its own time, not into the past
        self.assertEqual(timer.deadline, 100.0 + 4 * period)

    def test_the_rearm_after_a_rebuild_that_defers_another_payout_is_one_period_after_the_rebuild(self):
        # MNH-101.3 round 3 (review finding 2): the rebuild releases the last deferral and defers B in the same pass
        period = bridge.REBUILD_AFTER_S
        timer = bridge.DeferralTimer()
        timer.defer(self.A, 0.0)
        timer.release(self.A, period)
        self.assertTrue(timer.defer(self.B, period))  # B arms a mark of its own, one period after the rebuild
        timer.rearm(period)  # rebuild_if_due: deferrals are left after the template
        self.assertEqual(timer.deadline, period + period)
        self.assertEqual(timer.started, {self.B: period})

    def test_two_marks_and_the_job_latency_stay_inside_the_bound(self):
        # The joiner of the blocked state is served at its second mark: two periods, then the job (JOB_LATENCY_S upper bound,
        # measured by feature_mnh_stratum_churn.py: the job comes within a fraction of a second of its rebuild).
        self.assertLess(2 * bridge.REBUILD_AFTER_S + JOB_LATENCY_S, BOUND_S)

    def test_a_rebuild_with_nothing_pending_cancels_the_timer(self):
        timer = bridge.DeferralTimer()
        timer.defer(self.A, 100.0)
        timer.release(self.A, 101.0)
        timer.rearm(125.0)
        self.assertIsNone(timer.deadline)

    def test_payouts_that_are_no_longer_in_use_leave_the_timer(self):
        timer = bridge.DeferralTimer()
        timer.defer(self.A, 100.0)
        timer.defer(self.B, 110.0)
        timer.discard({self.B})
        self.assertEqual(timer.started, {self.B: 110.0})
        self.assertEqual(timer.deadline, 100.0 + bridge.REBUILD_AFTER_S)
        timer.discard(set())
        self.assertIsNone(timer.deadline)

    def test_a_requeued_payout_keeps_the_kind_it_was_first_queued_with(self):
        # MNH-101.5 (#6277): a payout requeued as the other kind keeps the kind of its first deferral, and its start
        timer = bridge.DeferralTimer()
        timer.defer(self.A, 100.0, "join")
        timer.defer(self.A, 105.0, "refresh")  # requeued as a refresh: it stays a join
        self.assertEqual(timer.kinds, {self.A: "join"})
        self.assertEqual(timer.started, {self.A: 100.0})
        timer.defer(self.B, 106.0, "refresh")  # the other way round: a refresh requeued as a join stays a refresh
        timer.defer(self.B, 107.0, "join")
        self.assertEqual(timer.kinds, {self.A: "join", self.B: "refresh"})
        self.assertEqual(timer.counts(), (1, 1))
        self.assertEqual(timer.release(self.A, 110.0), 10.0)  # the wait counts from the first deferral


class ForcedRebuildTest(unittest.TestCase):
    """while a join is deferred the bridge rebuilds the template REBUILD_AFTER_S after the
    deferral started, with a plain getblocktemplate, and the deferred payout gets its job with that template under the same
    eviction rule. The node answers getblocktemplate with the fixture's template on this tip, at a later curtime."""

    TIP = MENHIR_AUX["previousblockhash"]
    NEW = bytes([0x52, 0x20]) + bytes([0xEE]) * 32
    FRONT = bytes([0x52, 0x20]) + bytes([1]) * 32  # the payout of job "1", the oldest block of the node's FIFO

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.journal = []
        cookie = "__cookie__:forced-rebuild-test"
        path = os.path.join(self.tmp.name, "node.cookie")
        with open(path, "w", encoding="utf-8") as cookie_file:
            cookie_file.write(cookie)
        later = dict(TEMPLATE, previousblockhash=self.TIP, curtime=TEMPLATE["curtime"] + 30)
        self.node = Recorder("node", {"createauxblock": MENHIR_AUX, "getblocktemplate": later}, self.journal, cookie)
        self.node.start()
        self.addCleanup(self.node.stop)
        args = bridge.parse_args(["--cookie-file", path, "--rpc-port", str(self.node.port)])
        self.bridge = bridge.Bridge(args, None)

    def connect(self, b, payout):
        mine, theirs = socket.socketpair()
        self.addCleanup(mine.close)
        self.addCleanup(theirs.close)
        conn = b.open_connection(mine, ("192.0.2.9", 4000))
        conn.subscribed = conn.authorized = conn.started = True
        conn.payout = payout
        return conn

    def fill(self, oldest_tmpl, newer_tmpl):
        """The bridge after 16 createauxblock calls on TIP: the first eight blocks belong to jobs of template oldest_tmpl,
        the other eight to jobs of template newer_tmpl; the current template is the second one (template_seq 2)."""
        b = self.bridge
        tmpl = dict(TEMPLATE, previousblockhash=self.TIP)
        b.template = tmpl
        b.height = tmpl["height"]
        b.template_seq = 2
        b.template_sig = (self.TIP, TEMPLATE["curtime"], ())
        for i in range(16):
            job_id = "%x" % (i + 1)
            payout = bytes([0x52, 0x20]) + bytes([i + 1]) * 32
            aux = dict(MENHIR_AUX, hash="%064x" % (i + 1))
            job = bridge.FillerJob(job_id, aux, tmpl, payout)
            job.sig = b.template_sig
            job.tmpl_seq = oldest_tmpl if i < 8 else newer_tmpl
            b.jobs[job_id] = job
            b.address_of[payout] = FIX["aux"]["address"]
            b.aux_fifo.record(self.TIP, aux["hash"], job_id, payout)
        b.address_of[self.NEW] = FIX["aux"]["address"]
        b.current = job  # the current job of the tip: a rebuild on the same tip is not a new tip (retire_jobs_if_new_tip)
        return b

    def test_no_deferral_means_no_rebuild(self):
        b = self.fill(1, 2)
        self.assertIsNone(b.deferrals.deadline)
        self.assertFalse(b.rebuild_if_due(now=10 ** 9))
        self.assertEqual(self.journal, [])

    def test_the_deferred_join_gets_its_job_from_the_forced_rebuild(self):
        b = self.fill(1, 2)  # the oldest block belongs to a template that the rebuild no longer keeps live
        self.connect(b, self.NEW)
        self.assertIsNone(b.job_for(self.NEW))
        deadline = b.deferrals.deadline
        self.assertIsNotNone(deadline)
        self.assertFalse(b.rebuild_if_due(now=deadline - 0.5))
        with self.assertLogs("stratum_bridge", level="INFO") as logs:
            self.assertTrue(b.rebuild_if_due(now=deadline))
        self.assertEqual([method for _, method, _ in self.journal], ["getblocktemplate", "createauxblock"])
        self.assertIsNotNone(b.payout_jobs.get(self.NEW))
        self.assertIsNone(b.deferrals.deadline)
        self.assertTrue(any("deferred join served payout=%s" % self.NEW.hex() in line for line in logs.output), logs.output)

    def test_a_rebuild_that_would_still_evict_a_live_block_is_named_and_retried(self):
        b = self.fill(2, 2)  # all sixteen blocks on the previous template: the next rebuild would evict a live one
        self.connect(b, self.FRONT)
        self.connect(b, self.NEW)
        self.assertIsNone(b.job_for(self.NEW))
        deadline = b.deferrals.deadline
        before = time.monotonic()
        with self.assertLogs("stratum_bridge", level="WARNING") as logs:
            self.assertTrue(b.rebuild_if_due(now=deadline))
        self.assertEqual([method for _, method, _ in self.journal], ["getblocktemplate"])
        # the next mark is one period after this rebuild (the rebuild's own time, not the deadline it was due at)
        self.assertGreaterEqual(b.deferrals.deadline, before + bridge.REBUILD_AFTER_S)
        self.assertLessEqual(b.deferrals.deadline, time.monotonic() + bridge.REBUILD_AFTER_S)
        self.assertIn(self.NEW, b.deferrals.started)
        self.assertTrue(any("would evict aux block" in line and "retry at the next" in line for line in logs.output), logs.output)

    def test_the_timer_is_cancelled_when_the_deferred_join_gets_its_job(self):
        b = self.fill(1, 2)
        self.connect(b, self.NEW)
        self.assertIsNone(b.job_for(self.NEW))
        self.assertIsNotNone(b.deferrals.deadline)
        b.jobs["1"].tmpl_seq = 0  # the oldest block is dead now, so the join needs no rebuild
        with self.assertLogs("stratum_bridge", level="INFO") as logs:
            self.assertIsNotNone(b.job_for(self.NEW))
        self.assertIsNone(b.deferrals.deadline)
        self.assertEqual(b.deferrals.started, {})
        self.assertTrue(any("deferred join served" in line for line in logs.output), logs.output)

    def test_a_join_and_a_refresh_are_logged_apart(self):
        # MNH-101.3 round 3 (review finding 4): a miner that keeps a live job and is refreshed by a rebuild logs a refresh,
        # a payout with no job on the tip logs a join
        b = self.fill(1, 2)  # FRONT's job "1" is of the older template: live at the first rebuild, dead at the second
        b.jobs["1"].sig = None  # the job of FRONT is not the one of the current template: FRONT needs a new job
        b.payout_jobs[self.FRONT] = b.jobs["1"]
        self.connect(b, self.FRONT)
        self.connect(b, self.NEW)
        self.assertIsNone(b.job_for(self.FRONT))
        self.assertIsNone(b.job_for(self.NEW))
        self.assertEqual(b.deferrals.kinds, {self.FRONT: "refresh", self.NEW: "join"})
        with self.assertLogs("stratum_bridge", level="INFO") as logs:
            self.assertTrue(b.rebuild_if_due(now=b.deferrals.deadline))
        self.assertTrue(any("deferred refresh served payout=%s" % self.FRONT.hex() in line for line in logs.output), logs.output)
        self.assertTrue(any("deferred join served payout=%s" % self.NEW.hex() in line for line in logs.output), logs.output)
        self.assertFalse(any("deferred join served payout=%s" % self.FRONT.hex() in line for line in logs.output), logs.output)
        self.assertFalse(any("deferred refresh served payout=%s" % self.NEW.hex() in line for line in logs.output), logs.output)

    def test_the_warnings_count_joins_and_refreshes_apart(self):
        b = self.fill(2, 2)  # every block live: the rebuild is blocked for both payouts
        b.jobs["1"].sig = None
        b.payout_jobs[self.FRONT] = b.jobs["1"]
        self.connect(b, self.FRONT)
        self.connect(b, self.NEW)
        self.assertIsNone(b.job_for(self.FRONT))
        self.assertIsNone(b.job_for(self.NEW))
        with self.assertLogs("stratum_bridge", level="INFO") as logs:
            self.assertTrue(b.rebuild_if_due(now=b.deferrals.deadline))
        self.assertTrue(any("1 join(s) and 1 refresh(es) were waiting" in line for line in logs.output), logs.output)
        self.assertTrue(any("left 1 join(s) and 1 refresh(es) deferred" in line for line in logs.output), logs.output)

    def test_a_join_that_waits_past_the_bound_is_logged_with_its_reason(self):
        # MNH-101.3 round 3 (contract 1): the third mark, the only exception to the 30 s bound, is logged at the rebuild that
        # still leaves the join deferred, with the state that blocks it
        b = self.fill(2, 2)
        self.connect(b, self.NEW)
        self.assertIsNone(b.job_for(self.NEW))
        deadline = b.deferrals.deadline
        b.deferrals.started[self.NEW] = deadline - bridge.REBUILD_AFTER_S - 45.0  # the join has waited 45 s by this mark
        with self.assertLogs("stratum_bridge", level="WARNING") as logs:
            self.assertTrue(b.rebuild_if_due(now=deadline))
        late = [line for line in logs.output if "deferred join waited" in line and "above 30 s" in line]
        self.assertEqual(len(late), 1, logs.output)
        self.assertIn("its rebuild marks were missed: blocked by churn (createauxblock would evict aux block", late[0])

    def test_a_join_served_after_the_bound_is_logged_as_late(self):
        b = self.fill(1, 2)  # the oldest block is dead at the mark: the join is served there
        self.connect(b, self.NEW)
        self.assertIsNone(b.job_for(self.NEW))
        b.deferrals.started[self.NEW] -= 40.0  # the join has waited 40 s when it gets its job
        b.jobs["1"].tmpl_seq = 0
        with self.assertLogs("stratum_bridge", level="INFO") as logs:
            self.assertIsNotNone(b.job_for(self.NEW))
        late = [line for line in logs.output if "deferred join waited" in line and "above 30 s" in line]
        self.assertEqual(len(late), 1, logs.output)
        self.assertIn("no rebuild mark missed it: the rebuild came late", late[0])
        self.assertNotIn("churn", late[0])
        self.assertTrue(any("deferred join served payout=%s" % self.NEW.hex() in line for line in logs.output), logs.output)

    def test_two_deferrals_arm_one_timer(self):
        b = self.fill(1, 2)
        other = bytes([0x52, 0x20]) + bytes([0xDD]) * 32
        self.connect(b, self.NEW)
        self.connect(b, other)
        self.assertIsNone(b.job_for(self.NEW))
        first = b.deferrals.started[self.NEW]
        self.assertIsNone(b.job_for(other))
        self.assertEqual(b.deferrals.deadline, first + bridge.REBUILD_AFTER_S)
        self.assertEqual(len(b.deferrals.started), 2)

    def test_a_join_requeued_as_a_refresh_is_served_and_logged_as_a_join(self):
        # MNH-101.5 (#6277): NEW is queued as a join. Later a job of NEW on the previous template is live, which would queue it
        # as a refresh; the forced rebuild serves it, and the log says join, the kind it was first queued with
        b = self.fill(2, 2)  # the front block is live at the first mark: the join stays deferred
        self.connect(b, self.NEW)
        self.assertIsNone(b.job_for(self.NEW))
        self.assertEqual(b.deferrals.kinds, {self.NEW: "join"})
        old = bridge.FillerJob("f", MENHIR_AUX, b.template, self.NEW)
        old.sig = None  # not the signature of the current template
        old.tmpl_seq = b.template_seq - 1  # one template behind: still live
        b.jobs["f"] = old
        b.payout_jobs[self.NEW] = old
        self.assertIsNone(b.job_for(self.NEW))
        self.assertEqual(b.deferrals.kinds, {self.NEW: "join"})
        b.jobs["1"].tmpl_seq = 0  # the oldest block is dead at the mark: the forced rebuild serves the join
        with self.assertLogs("stratum_bridge", level="INFO") as logs:
            self.assertTrue(b.rebuild_if_due(now=b.deferrals.deadline))
        self.assertTrue(any("deferred join served payout=%s" % self.NEW.hex() in line for line in logs.output), logs.output)
        self.assertFalse(any("deferred refresh served" in line for line in logs.output), logs.output)

    def test_a_join_served_late_after_churn_names_the_churn_and_the_block_it_kept(self):
        # MNH-101.5: the warning of a join served past the bound names the marks that missed it. The first mark is blocked by
        # churn (the eviction rule keeps a live block); the second mark serves the join
        b = self.fill(2, 2)  # every block is live
        self.connect(b, self.FRONT)  # the owner of the oldest block stays connected: its job keeps that block live
        self.connect(b, self.NEW)
        self.assertIsNone(b.job_for(self.NEW))
        with self.assertLogs("stratum_bridge", level="WARNING"):
            self.assertTrue(b.rebuild_if_due(now=b.deferrals.deadline))  # blocked: the join stays deferred
        self.node.answers["getblocktemplate"] = dict(TEMPLATE, previousblockhash=self.TIP, curtime=TEMPLATE["curtime"] + 60)  # a new curtime
        b.jobs["1"].tmpl_seq = 0  # the oldest block is dead at the second mark
        b.deferrals.started[self.NEW] -= 40.0  # the join has waited 40 s by then
        with self.assertLogs("stratum_bridge", level="WARNING") as logs:
            self.assertTrue(b.rebuild_if_due(now=b.deferrals.deadline))
        late = [line for line in logs.output if "deferred join waited" in line and "above 30 s" in line]
        self.assertEqual(len(late), 1, logs.output)
        self.assertIn("its rebuild marks were missed: blocked by churn (createauxblock would evict aux block", late[0])
        self.assertNotIn("getblocktemplate failed", late[0])

    def test_a_join_served_late_after_a_failed_rebuild_names_the_failure_not_churn(self):
        # MNH-101.5: the node has no answer to getblocktemplate at the first mark, so that rebuild fails and misses the mark;
        # the second mark serves the join, and its warning names the failed rebuild with its error, not churn
        b = self.fill(2, 2)  # every block is live: the join is deferred
        self.connect(b, self.NEW)
        self.assertIsNone(b.job_for(self.NEW))
        template = self.node.answers.pop("getblocktemplate")
        with self.assertLogs("stratum_bridge", level="WARNING") as logs:
            self.assertTrue(b.rebuild_if_due(now=b.deferrals.deadline))
        self.assertTrue(any("deferral rebuild failed" in line for line in logs.output), logs.output)
        self.node.answers["getblocktemplate"] = template  # the second mark gets its template
        b.jobs["1"].tmpl_seq = 0  # the oldest block is dead at the second mark
        b.deferrals.started[self.NEW] -= 40.0  # the join has waited 40 s by then
        with self.assertLogs("stratum_bridge", level="WARNING") as logs:
            self.assertTrue(b.rebuild_if_due(now=b.deferrals.deadline))
        late = [line for line in logs.output if "deferred join waited" in line and "above 30 s" in line]
        self.assertEqual(len(late), 1, logs.output)
        self.assertIn("its rebuild marks were missed: the rebuild getblocktemplate failed (", late[0])
        self.assertIn("no recorded answer", late[0])
        self.assertNotIn("churn", late[0])

    def test_an_overdue_join_is_logged_at_each_failed_rebuild_mark(self):
        # MNH-101.5 round 2 (review 2): a node whose getblocktemplate keeps failing hides no overdue join. Each failed mark
        # logs the join's wait past 30 s, as a successful mark does; a cause that repeats at a later mark is counted, not
        # listed again, so the line stays short through a long outage
        b = self.fill(2, 2)  # every block is live
        self.connect(b, self.NEW)
        self.assertIsNone(b.job_for(self.NEW))
        self.node.answers.pop("getblocktemplate")  # the node has no answer: every rebuild fails
        b.deferrals.started[self.NEW] -= 40.0  # the join has waited 40 s at the first mark
        with self.assertLogs("stratum_bridge", level="WARNING") as logs:
            self.assertTrue(b.rebuild_if_due(now=b.deferrals.deadline))
        late = [line for line in logs.output if "deferred join waited" in line and "above 30 s" in line]
        self.assertEqual(len(late), 1, logs.output)
        self.assertIn("its rebuild marks were missed: the rebuild getblocktemplate failed (", late[0])
        self.assertIn("no recorded answer", late[0])
        self.assertIn("the rebuild at this mark left it deferred", late[0])
        self.assertIn(self.NEW, b.deferrals.started)
        with self.assertLogs("stratum_bridge", level="WARNING") as logs:
            self.assertTrue(b.rebuild_if_due(now=b.deferrals.deadline))  # the next mark fails too
        late = [line for line in logs.output if "deferred join waited" in line and "above 30 s" in line]
        self.assertEqual(len(late), 1, logs.output)
        self.assertIn("the rebuild getblocktemplate failed (", late[0])
        self.assertIn("at 2 marks", late[0])
        self.assertNotIn("churn", late[0])


if __name__ == "__main__":
    unittest.main()

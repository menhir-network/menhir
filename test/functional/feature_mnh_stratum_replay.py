#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Replay of a recorded LV07 Stratum session through the bridge's own message handling, on the standalone aux mode
of AuxPoW-only chains.

contrib/menhir/test-fixtures/lv07-stratum-wire-2026-11-30.log is the wire log of a real ASIC (BM1366, AxeOS fork "Lucky
Miner" 1.0.0) on mnhdevnet, with NATIVE headers: "->" is the miner, "<-" the bridge. It cannot be re-recorded here, so this
test keeps the checks of the wire protocol and retires the checks of the native job and share hashes (RETIRED below). The
miner's requests go to Bridge.dispatch in the recorded order, over one end of a socket pair; the bridge's messages are
read from the other end.

Kept, against the standalone aux mode (a FillerJob on the createauxblock answer of the fixture, a mnhregtest node):
  - the handshake replies of subscribe, configure, suggest_difficulty and authorize, as recorded; the version-rolling mask
    that mining.configure returns is the server mask 1fffe000, whatever the miner asked (BIP 310 negotiation);
  - the set_difficulty of the handshake, capped at the block ceiling of the job;
  - the framing of mining.notify: nine parameters, the job id, hex fields of the right size, the parent version, the bits;
  - one line answers each mining.submit, with its id, as a result or as an error with a code;
  - every block goes as submitauxblock, never as submitblock, and its proof commits to the Menhir block; the parent carries
    the base version with the submitted bits rolled inside the negotiated mask (version-rolling negotiation on the parent);
  - test_vardiff_ignores_shares_from_a_previous_job_difficulty, test_new_job_and_idle_enforce_block_ceiling and
    test_required_bits_are_checked_on_the_rebuilt_version: the vbrequired check runs before any hash is judged, and the
    version it logs is the parent's base version.

RETIRED. The old line numbers are those of this file before (42c1da56ca); each reason is the native header:
  - test_recorded_session, old lines 176-177: the native Job rebuilt from the recorded notify reproduces the recorded coinb1,
    coinb2 and notify. A standalone job commits its coinbase to a Menhir block hash and its prevhash is the aux tip; the
    recording has the native coinbase and prevhash.
  - test_recorded_session, old lines 178-182: the exact comparison of all six handshake messages with the recording. The
    replies, the mask and the set_difficulty are still compared exactly; the notify is compared as framing (above).
  - test_recorded_session, old line 193: every submit is accepted. Whether a share is accepted depends on the hash of the
    native header; a standalone share is judged on the hash of its parent.
  - test_recorded_session, old lines 195-196: one block per block-solving share, in the order of the recording. Which
    shares solve the aux target depends on the native hashes.
  - test_recorded_session, old lines 199-201: the header version of each block is the rebuilt version. The rolled version
    goes to the parent, not to the Menhir header; the parent check above replaces it.
  - test_recorded_session, old lines 202-207, and SHARE_DIFFICULTIES and TOLERANCE (old lines 42-44): the difficulty of each
    native block header against the independent check of
  - test_required_bits_are_checked_on_the_rebuilt_version, old lines 258 and 265: the logged job version is 20000000, the
    native template's; it is now 00000001, the parent's base version. The reason and the rest of the check are unchanged.

Stubbed: the node. StubNode answers submitauxblock with null (accepted) and keeps the proof. submitblock is refused: a
standalone block is never a native block. Any other RPC call is a test error. No network, no node.
Each of the eight replies is accepted, or refused as stale (21) or as low difficulty (23): none is refused for its version
(20, "version outside negotiated mask"). The regression, which refuses every rolled share, makes each reply 20: the
replay is red there (F4).
"""

import hashlib
import importlib.util
import json
import os
import re
import socket
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))  # realpath: build/ holds symlinks to the sources
CONTRIB = os.path.join(HERE, "..", "..", "contrib", "menhir")
FIXTURE = os.path.join(CONTRIB, "test-fixtures", "lv07-stratum-wire-2026-11-30.log")
BRIDGE = os.path.join(CONTRIB, "stratum_bridge.py")
RECORDED = re.compile(r"^\S+ \S+ (->|<-) (\{.*\})$")
PEER = ("192.0.2.238", 57791)
DIFF1 = 0xFFFF << 208
VERSION_MASK = 0x1FFFE000  # BIP 310 rollable bits
JOB_VERSION_BIT = 0x20000000  # bit 29 of the job's version: outside the mask, so the miner cannot roll it
AUX_FIXTURE = os.path.join(CONTRIB, "test-fixtures", "merged-mining-routing.json")  # the createauxblock answer of mnhregtest
SERVER_MASK_HEX = "1fffe000"  # the version-rolling mask mining.configure returns: the server mask (MNH-101 r2)
AUX_MAGIC = bytes.fromhex("fabe6d6d")  # the merged-mining magic of the parent coinbase (src/auxpow.cpp)


def dsha(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def words_reversed(data):
    return b"".join(data[i:i + 4][::-1] for i in range(0, 32, 4))


def load_bridge():
    spec = importlib.util.spec_from_file_location("stratum_bridge", BRIDGE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def recorded_messages():
    """The messages of the fixture: (from the miner, from the bridge), each list in recorded order."""
    from_miner, from_bridge = [], []
    with open(FIXTURE, encoding="utf-8") as f:
        for line in f:
            match = RECORDED.match(line.rstrip("\n"))
            if match:
                (from_miner if match.group(1) == "->" else from_bridge).append(json.loads(match.group(2)))
    return from_miner, from_bridge


def drain(sock):
    """Every message the bridge has written to the socket so far, decoded."""
    sock.setblocking(False)
    data = bytearray()
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    except BlockingIOError:
        pass
    finally:
        sock.setblocking(True)
    return [json.loads(line) for line in bytes(data).split(b"\n") if line]


class StubNode:
    """The node's RPC for the standalone mode: submitauxblock is accepted (null) and its proof kept as (hash, proof). A
    submitblock is refused, since a standalone block is never a native block; any other call is a test error."""

    def __init__(self):
        self.proofs = []

    def call(self, method, params=None, timeout=None):
        if method == "submitauxblock":
            self.proofs.append((params[0], bytes.fromhex(params[1])))
            return None
        raise AssertionError("unexpected RPC call: %s" % method)


class Session:
    """A fresh standalone bridge with job 2 of the recording: a FillerJob on the createauxblock answer of the fixture, with the
    payout of the recorded coinbase as the fixed payout. The recorded handshake is replayed on connection 1."""

    def __init__(self):
        self.bridge_mod = load_bridge()
        self.from_miner, self.from_bridge = recorded_messages()
        self.notify = next(m["params"] for m in self.from_bridge if m.get("method") == "mining.notify")
        job_id, prevhash, coinb1, coinb2, branch, version, bits, ntime, _clean = self.notify
        assert branch == [], "the recorded job has no merkle branch: a coinbase-only template"

        coinb1_b, coinb2_b = bytes.fromhex(coinb1), bytes.fromhex(coinb2)
        assert (coinb1_b[42], coinb2_b[4], coinb2_b[13], coinb2_b[56]) == (1, 2, 0x22, 0x26), "coinbase layout"
        payout = coinb2_b[14:48]  # the P2MR output of coinb2

        # The job is the standalone filler parent on the fixture's createauxblock answer (MNH-101 r3). The recorded ntime is
        # the curtime and the mintime of the job, as every recorded submit carries it.
        with open(AUX_FIXTURE, encoding="utf-8") as aux_file:
            aux = json.load(aux_file)["aux"]["createauxblock"]
        template = {"curtime": int(ntime, 16), "mintime": int(ntime, 16)}
        args = self.bridge_mod.parse_args(["--cookie-file", "unused", "--rpc-port", "1",
                                           "--payout-script", payout.hex(), "--difficulty", "1000"])
        self.bridge = self.bridge_mod.Bridge(args, payout)
        self.node = StubNode()
        self.bridge.rpc = self.node  # standalone: the Menhir node is the aux node
        self.bridge.fault = ""
        self.job = self.bridge_mod.FillerJob(job_id, aux, template, payout)
        self.bridge.jobs[self.job.id] = self.job
        self.bridge.current = self.job

        self.bridge_end, self.miner_end = socket.socketpair()
        self.conn = self.bridge.open_connection(self.bridge_end, PEER)
        self.handshake = []
        for request in self.from_miner:
            if request.get("method") != "mining.submit":
                self.bridge.dispatch(self.conn, request)
                self.handshake += drain(self.miner_end)

    def close(self):
        self.bridge_end.close()
        self.miner_end.close()

    def send(self, request):
        """Dispatches one miner request and returns the messages the bridge wrote in answer."""
        self.bridge.dispatch(self.conn, request)
        return drain(self.miner_end)

    def submits(self):
        return [m for m in self.from_miner if m.get("method") == "mining.submit"]


class RecordedSession(unittest.TestCase):
    def open_session(self):
        session = Session()
        self.addCleanup(session.close)
        return session

    def test_recorded_session(self):
        session = self.open_session()
        # The handshake: the replies of subscribe, configure, suggest_difficulty and authorize as recorded, the set_difficulty
        # capped at the block ceiling of the job, and the notify as a message of the wire (see the top of this file).
        expected = session.from_bridge[:6]
        # The recorded fixed difficulty exceeds this job's block difficulty; the bridge now caps it.
        ceiling = session.bridge.difficulty_ceiling()
        expected[4] = {**expected[4], "params": [ceiling]}
        got = session.handshake
        self.assertEqual(len(got), 6, got)
        self.assertEqual(got[:4], expected[:4], "the handshake replies differ from the recording")
        # BIP 310 negotiation: mining.configure returns the server mask, whatever the miner asked for (ffffffff).
        self.assertEqual(got[1]["result"].get("version-rolling.mask"), SERVER_MASK_HEX,
                         "mining.configure does not return the server mask")
        self.assertEqual(got[4], expected[4], "the set_difficulty of the handshake differs from the recording")
        self.assertEqual(got[5]["method"], "mining.notify", got[5])
        params = got[5]["params"]
        self.assertEqual(len(params), 9, params)
        job_id, prevhash, coinb1, coinb2, branch, version, bits, ntime, clean = params
        self.assertEqual((job_id, branch, version, clean), (session.job.id, [], "%08x" % session.job.version, True))
        for field, size in ((prevhash, 32), (bits, 4), (ntime, 4), (coinb1, None), (coinb2, None)):
            self.assertIsInstance(field, str)
            raw = bytes.fromhex(field)
            if size is not None:
                self.assertEqual(len(raw), size, field)

        submits = session.submits()
        for request in submits:
            sent = session.send(request)
            # Framing: one line answers each mining.submit, with its id, as a result or as an error with a code.
            self.assertEqual(len(sent), 1, sent)
            reply = sent[0]
            self.assertEqual(reply["id"], request["id"], reply)
            if reply["error"] is None:
                self.assertIs(reply["result"], True, reply)
            else:
                self.assertIsNone(reply["result"], reply)
                # MNH-101 r4 (F4): a recorded submit is never refused for its version bits: stale (21) or low difficulty (23).
                self.assertIn(reply["error"][0], (21, 23), reply)

        # Version-rolling negotiation on the parent (MNH-101 r3): each block goes as submitauxblock, its proof commits to the
        # Menhir block, and its parent carries the base version with the submitted bits rolled inside the negotiated mask.
        allowed = {(session.job.version & ~VERSION_MASK) | (int(r["params"][5], 16) & VERSION_MASK) for r in submits}
        for block_hash, proof in session.node.proofs:
            self.assertEqual(block_hash, session.job.aux["hash"])
            self.assertIn(AUX_MAGIC + bytes.fromhex(block_hash), proof, "the proof does not commit to the Menhir block")
            parent_version = struct.unpack("<I", proof[-80:][:4])[0]
            self.assertIn(parent_version, allowed, "the parent version %08x is not a rolled version" % parent_version)
        print("standalone blocks sent as submitauxblock: %d of %d submits" % (len(session.node.proofs), len(submits)))

    def test_vardiff_ignores_shares_from_a_previous_job_difficulty(self):
        session = self.open_session()
        bridge, conn = session.bridge, session.conn
        bridge.args.difficulty = None
        old = conn.difficulty / 16
        conn.difficulty = old
        for now in (0, 1, 2, 3):
            bridge.vardiff_on_share(conn, now, old)
        raised = conn.difficulty
        self.assertGreater(raised, old)
        self.assertFalse(conn.share_times)
        for now in range(4, 24):
            bridge.vardiff_on_share(conn, now, old)
        self.assertEqual(conn.difficulty, raised)
        self.assertFalse(conn.share_times)

    def test_new_job_and_idle_enforce_block_ceiling(self):
        session = self.open_session()
        bridge, conn = session.bridge, session.conn
        ceiling = session.bridge.difficulty_ceiling()
        target = session.bridge_mod.target_from_bits(session.job.bits)
        numerator, denominator = ceiling.as_integer_ratio()
        self.assertLessEqual(numerator * target, DIFF1 * denominator)
        self.assertGreater(ceiling, (DIFF1 / target) * (1 - 1e-15))
        conn.difficulty = ceiling * 8
        conn.share_times.extend((1, 2, 3))
        bridge.send_job(conn, session.job, True)
        messages = drain(session.miner_end)
        # The handshake already gave the miner this ceiling: set_difficulty is not sent again, only the job.
        self.assertEqual(conn.difficulty, ceiling)
        self.assertEqual([m["method"] for m in messages], ["mining.notify"])
        self.assertFalse(conn.share_times)

        bridge.args.difficulty = None
        conn.difficulty = ceiling * 8
        conn.share_times.extend((1, 2, 3))
        conn.last_change = conn.last_share = 0
        bridge.vardiff_tick()
        self.assertEqual(conn.difficulty, ceiling)
        self.assertFalse(conn.share_times)

    def test_required_bits_are_checked_on_the_rebuilt_version(self):
        session = self.open_session()
        session.job.vbrequired = 1 << 13  # bit 13 is inside the mask: the miner must roll it
        first = session.submits()[0]
        cleared = dict(first, id=101, params=first["params"][:5] + ["00000000"])
        with self.assertLogs("stratum_bridge", level="INFO") as logs:
            reply = session.send(cleared)[0]
        self.assertEqual(reply["error"], [20, "required version bits cleared", None])
        self.assertIn("reason=required version bits cleared bits=00000000 vmask=1fffe000 job_version=00000001",
                      "\n".join(logs.output))

        absent = dict(first, id=102, params=first["params"][:5])
        with self.assertLogs("stratum_bridge", level="INFO") as logs:
            reply = session.send(absent)[0]
        self.assertEqual(reply["error"], [20, "required version bits cleared", None])
        self.assertIn("reason=required version bits cleared bits=- vmask=1fffe000 job_version=00000001",
                      "\n".join(logs.output))

        rolled = dict(first, id=103, params=first["params"][:5] + ["00002000"])
        reply = session.send(rolled)[0]
        self.assertNotEqual(reply["error"] and reply["error"][1], "required version bits cleared", reply)


# test_runner counts a test as passed only with an empty stderr: unittest reports to stdout.
if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], testRunner=unittest.TextTestRunner(stream=sys.stdout))

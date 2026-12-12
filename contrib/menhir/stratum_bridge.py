#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Stratum v1 bridge for unmodified SHA-256 miners on Menhir chains.

The bridge reads block templates from one node over JSON-RPC (cookie file), builds the coinbase itself and serves
Stratum v1 with BIP 310 version rolling. The payout is a P2MR output: ckpool and public-pool build the payout from a
Bitcoin address and cannot pay a raw P2MR script unpatched. Python standard library only.

Payout modes: per-miner is the default. mining.authorize carries ADDRESS or ADDRESS.WORKER (split at the
first '.'), the address is checked with validateaddress on the node the bridge reads templates from (valid for that
chain, scriptPubKey P2MR) and every job of the connection pays that script; a refused name answers result false with
error [24, "<reason>", null] naming the cause (not an address for this chain / bad checksum / not a P2MR address /
node unavailable / payout limit reached), leaves the connection unauthorized with no job, and a second authorize wins
for the jobs sent after it. At most MAX_PAYOUTS = 8 distinct payouts are in use (half of the node's
MAX_AUXBLOCKS_PER_TIP, so the current and the previous template's aux block of every payout fit in its cache): a payout counts as held while
at least one authorized, connected connection holds it, an authorize that would add the next distinct one is refused
with "payout limit reached: at most 8 payouts",
a connection whose authorize fails releases the payout it held, the limit check and the commit of an authorization run
under the same lock, and a release (a failed authorize, the last holder disconnecting) takes the payout's jobs out of
the table at that moment; the job table only ever holds the current job of each payout in use plus the previous
template's jobs for the shares in flight (2 x max_payouts jobs at most), so no connected miner loses its current job.
For the tests the limit is settable with the hidden option --max-payouts N (default 8; a larger N is refused at
start-up).
Fixed mode, one script for every coinbase with any user name, only behind --fixed-payout with --payout-script; either
option alone is a usage error at start-up.

  stratum_bridge.py --cookie-file DATADIR/mnhregtest/.cookie --rpc-port 29443 \
      [--fixed-payout --payout-script 5220<32-byte P2MR root>] [--bind 127.0.0.1] [--port 3333] \
      [--difficulty D | --start-difficulty D] [--share-rate 0.1] [--stats-json FILE]
      [--aux-cookie-file AUX/mnhregtest/.cookie --aux-rpc-port AUXPORT --aux-address P2MR_ADDRESS] (merged mining)

Standalone mining: without --aux-cookie-file the node is the Menhir chain itself. Each
payout gets its own createauxblock result (the address of its user name, or the address of --payout-script in fixed mode);
the bridge builds the filler parent of that block and judges every share on the parent header, the version rolled on the
parent within SERVER_VERSION_MASK. A share that meets the Menhir target goes to the node as submitauxblock with the parent as
its proof, never as submitblock. The parent coinbase carries both extranonces after the commitment, so two miners on one
job never share a parent.

Merged mining: the primary node is the parent, upstream regtest, and the aux node is a Menhir chain. Each
template of the parent carries the aux block that createauxblock returns on the aux node (paying --aux-address, a P2MR
address of the aux chain), committed in the parent coinbase after the magic fa be 6d 6d. A share that meets the aux
target goes to the aux node as submitauxblock with the parent header as proof; a share that meets the parent target goes
to the parent as submitblock. One share can be both. Merged mining needs --fixed-payout with --payout-script, which is
the parent's coinbase script here (any script but OP_RETURN); per-miner mode is refused with it.

Logs go to stderr: one line per share (accepted, or rejected with the reason) and per block (the node's submitblock
result verbatim). MNH_STRATUM_FAULT=corrupt-coinbase is a test hook: the coinbase of a block-solving share is changed
after the header is fixed, so the node must reject the block.
MNH_STRATUM_TEST_SHARE_TIMES=t1,t2,... is a test hook: the vardiff clock of the n-th accepted share of a connection is tn
(seconds), so the measured share rate is exact; without it vardiff reads the wall clock. With the hook set the idle
decay is off too: the test drives the whole vardiff clock, so a wall-clock stall of the test cannot read as idle.

Encodings on the wire (the Stratum convention of ckpool and cpuminer):
  version, ntime, nbits and nonce are 8 hex digits of the 32-bit integer (big-endian text);
  extranonce1 and extranonce2 are raw bytes in hex;
  prevhash is the internal byte order with every 4-byte word reversed;
  coinb1, coinb2 and the merkle branch are raw bytes in hex, merkle branch in internal byte order.
"""

import argparse
import base64
import collections
import hashlib
import http.client
import json
import logging
import math
import os
import re
import signal
import select
import socketserver
import struct
import sys
import threading
import time

ALLOWED_CHAINS = ("mnhregtest", "mnhdevnet", "test")
RETRY_SECONDS = 5
TEMPLATE_TIMEOUT = 30
LONGPOLL_TIMEOUT = 600  # the mid-tip refresh on a quiet mempool, see template_loop (MNH-101.3)
FUTURE_LIMIT = 7200  # consensus future-time limit, seconds
SERVER_VERSION_MASK = 0x1FFFE000  # BIP 310 rollable bits offered to miners: 13-28; never bit 8 (AuxPoW) nor 29-31 (MNH-101 r2)
VERSION_MASK = SERVER_VERSION_MASK
AUX_VERSION_BIT = 8  # nAuxpowVersionBit of every Menhir chain (src/kernel/chainparams.cpp)
PARENT_BASE_VERSION = 1  # the version of a standalone parent: bit 8 and the bits of every chain ID clear (CAuxPow::Check)
DIFF1 = 0xFFFF << 208  # 0x00000000ffff0000...0000
MIN_DIFFICULTY = 1e-12
RESERVED_PORTS = range(47000, 48000)
EXTRANONCE1_SIZE = 4
EXTRANONCE2_SIZE = 4
MAX_JOBS = 32  # jobs a single connection remembers for its own shares (the table is bounded by 2 x max_payouts)
MAX_PAYOUTS = 8  # distinct payouts in use (#4866, #6060): half of the node's MAX_AUXBLOCKS_PER_TIP; the hidden --max-payouts may lower it
NODE_AUX_BLOCKS_PER_TIP = 16  # MAX_AUXBLOCKS_PER_TIP of src/rpc/mining.cpp: the node's FIFO of aux blocks per tip (MNH-101.3)
REBUILD_AFTER_S = 14.0  # MNH-101.3 round 3 (#6121, #6188): the forced rebuild comes this long after a deferral and at every
# further mark while deferrals remain; two marks and the job latency stay inside DEFERRAL_BOUND_S (review r2 finding 1).
DEFERRAL_BOUND_S = 30  # decision #6121 (#6188): the wait of a joining miner; the only exception is a logged third mark
STATS_INTERVAL = 5
PAYOUT_BACKOFF_CAP = 60  # seconds: the longest wait between two tries to decode the payout address
ERR_OTHER = 20
ERR_STALE = 21
ERR_DUPLICATE = 22
ERR_LOW_DIFFICULTY = 23
ERR_UNAUTHORIZED = 24
RPC_ERRORS = (OSError, ValueError, http.client.HTTPException)
MAX_LINE = 16384  # request line cap, newline excluded: a longer line gets "line too long" and the connection closes  # port-lease: not-a-bind (a byte cap of a request line, not a port)
DRAIN_MAX = 1 << 18  # bytes read after "line too long" before the close: what one flight already put in flight, not a streaming peer
AUX_MAGIC = bytes.fromhex("fabe6d6d")  # the merged-mining magic of the parent coinbase (src/auxpow.cpp, MNH-57.14)
MASK_HEX = re.compile(r"[0-9a-fA-F]{1,8}")  # version-rolling mask: 1 to 8 hex digits, so at most 0xffffffff

log = logging.getLogger("stratum_bridge")


class FatalError(Exception):
    """Start-up refusal: the bridge exits with this message."""


class JobError(Exception):
    """The template cannot become a job: no job is sent."""


class RpcError(Exception):
    """The node answered with a JSON-RPC error object."""


class AuxDeferred(Exception):
    """A job waits: its createauxblock would evict a block that a live job still needs (N1)."""


class MalformedRequest(Exception):
    """A decoded message that is not a valid Stratum request: the reply is "malformed request"."""


def dsha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def varint(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def height_push(height):
    """CScript() << height: OP_1 to OP_16 for 1..16, else a minimal CScriptNum data push (BIP 34)."""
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


def is_p2mr(script):
    """P2MR scriptPubKey: OP_2 followed by a 32-byte push (src/script/script.cpp IsPayToMerkleRoot)."""
    return len(script) == 34 and script[0] == 0x52 and script[1] == 0x20


def target_from_bits(bits):
    exponent = bits >> 24
    mantissa = bits & 0x007FFFFF
    if exponent <= 3:
        return mantissa >> (8 * (3 - exponent))
    return mantissa << (8 * (exponent - 3))


def route_block(hash_int, parent_target, aux_target):
    """The nodes a share is sent to. The parent takes the share when its header hash meets the parent target
    (submitblock); the aux chain takes it when the hash meets the aux target (submitauxblock). The two targets are
    independent, so a share can be neither, one or both. aux_target is None without merged mining, and parent_target is
    None for a standalone job (the parent is a filler, there is no parent node). Returns (parent, aux)."""
    return parent_target is not None and hash_int <= parent_target, aux_target is not None and hash_int <= aux_target


def share_target(difficulty):
    return int(DIFF1 / difficulty)


def vardiff_step(share_times, difficulty, share_diff, now, share_rate, ceiling):
    """Update the rate window using only shares mined at the current difficulty."""
    if share_diff != difficulty:
        return None
    share_times.append(now)
    if len(share_times) < 4:
        return None
    span = max(now - share_times[0], 1e-6)
    rate = (len(share_times) - 1) / span
    ratio = rate / share_rate
    if 0.5 <= ratio <= 2.0:
        return None
    new = min(ceiling, max(MIN_DIFFICULTY, difficulty * min(4.0, max(0.25, ratio))))
    share_times.clear()
    return new, rate


def stratum_prevhash(display_hex):
    internal = bytes.fromhex(display_hex)[::-1]
    return b"".join(internal[i:i + 4][::-1] for i in range(0, 32, 4))


def merkle_branch(hashes):
    """Steps that fold the coinbase (leaf 0) into the merkle root; hashes are in internal byte order."""
    steps = []
    level = [None] + list(hashes)
    while len(level) > 1:
        steps.append(level[1])
        if len(level) % 2:
            level.append(level[-1])
        level = [None] + [dsha256(level[i] + level[i + 1]) for i in range(2, len(level), 2)]
    return steps


def parse_hex(value, nbytes):
    if not isinstance(value, str) or len(value) != 2 * nbytes:
        raise ValueError("expected %d hex digits" % (2 * nbytes))
    return bytes.fromhex(value)


def parse_mask(value):
    if not isinstance(value, str) or not MASK_HEX.fullmatch(value):
        raise MalformedRequest()
    return int(value, 16)


def version_detail(bits, vmask, job_version):
    """The fields a version-bits rejection logs, in hex: the submitted bits ("-" when absent), conn.vmask, job version."""
    shown = "-" if bits is None else "%08x" % bits
    return "bits=%s vmask=%08x job_version=%08x" % (shown, vmask, job_version & 0xFFFFFFFF)


def split_username(name):
    """The user name of per-miner mode: ADDRESS and WORKER, split at the first dot; no dot, no WORKER."""
    address, _, worker = name.partition(".")
    return address, worker


def address_reason(error_text):
    """The wire reason for an address the node refused: the cause the node's own message names."""
    if "checksum" in error_text:
        return "bad checksum"
    if "payable" in error_text:
        return "not a P2MR address"
    return "not an address for this chain"


def witness_tx(coinbase):
    """The coinbase with its segwit marker and flag and its witness: one 32-byte reserved value of zeros."""
    return coinbase[:4] + b"\x00\x01" + coinbase[4:-4] + b"\x01\x20" + b"\x00" * 32 + coinbase[-4:]


def repeats_magic(prefix, extranonce1, extranonce2):
    """(F5): True when the merged-mining magic starts a second time in the parent scriptSig from the first byte after
    prefix on, the extranonces included, so across their boundary too. CAuxPow::Check refuses a scriptSig with the magic
    twice (src/auxpow.cpp, auxpow-magic-twice). The prefix's own magic starts before its last three bytes, so it is not counted.
    An aux hash or commitment that itself contains the magic makes a job unacceptable (about 37 x 2^-32 per aux block); the
    bridge has no guard for it."""
    tail = prefix + extranonce1 + extranonce2
    return AUX_MAGIC in tail[max(0, len(prefix) - len(AUX_MAGIC) + 1):]


def auxpow_proof(job, header, coinbase):
    """The serialized CAuxPow of a share that solves an aux block (src/primitives/auxpow.h, in Namecoin's
    field order): the parent coinbase with its witness, hashBlock (zero), the coinbase's merkle branch in the parent
    block (index 0: the job's stratum branch), nIndex (zero), an empty chain branch, nChainIndex (zero) and the parent
    header. One aux chain makes its own root: the tree has size 1 and the chain branch is empty."""
    return (witness_tx(coinbase) + b"\x00" * 32 + varint(len(job.branch)) + b"".join(job.branch)
            + struct.pack("<i", 0) + varint(0) + struct.pack("<i", 0) + header)


def auxpow_version_refusal(version, chain_id):
    """The two predicates of CAuxPow::Check on a parent's version, in its order (src/auxpow.cpp:73-80): the parent's chain
    ID, nVersion / 65536, must differ from ours, and bit AUX_VERSION_BIT must be clear. None when both hold."""
    if (version & 0xFFFFFFFF) >> 16 == chain_id:
        return "auxpow-parent-chain-id"
    if version & (1 << AUX_VERSION_BIT):
        return "auxpow-parent-has-auxpow"
    return None


def negotiate_version_mask(client_mask):
    """BIP 310: the mask returned to the miner is the client's AND the server's, and the server's is fixed."""
    return client_mask & SERVER_VERSION_MASK


def filler_proof(coinbase, header):
    """The serialized CAuxPow of a standalone parent (src/primitives/auxpow.h): the coinbase (legacy: it has no witness),
    hashBlock (zero), an empty parent branch with nIndex 0, an empty chain branch with nChainIndex 0, then the header."""
    return coinbase + bytes(32) + varint(0) + struct.pack("<i", 0) + varint(0) + struct.pack("<i", 0) + header


def filler_coinbase(commitment, extranonce1, extranonce2, payout):
    """The coinbase of a standalone parent: the layout of AttachFillerAuxPow in src/auxpow.cpp, with the eight
    bytes of room of that layout filled by the two extranonces (zero for the node). Legacy serialization: one null input,
    sequence 0xffffffff, a scriptSig of the magic, the Menhir hash in coinbase byte order, tree size 1 and nonce 0, the room;
    one output of value 0 paying payout; locktime 0. The functional test pins this function to the node's own bytes."""
    scriptsig = AUX_MAGIC + commitment + struct.pack("<II", 1, 0) + extranonce1 + extranonce2
    return (struct.pack("<I", 1) + b"\x01" + bytes(32) + b"\xff" * 4 + varint(len(scriptsig)) + scriptsig
            + b"\xff" * 4 + b"\x01" + bytes(8) + varint(len(payout)) + payout + bytes(4))


def filler_parent_header(version, prev_internal, merkle_root, ntime, bits, nonce):
    """The 80-byte header of a standalone parent: the fields in their wire order, prevhash in internal byte order."""
    return struct.pack("<I", version) + prev_internal + merkle_root + struct.pack("<III", ntime, bits, nonce)


class AuxFifo:
    """The aux blocks of one tip in the order the node keeps them (src/rpc/mining.cpp, g_auxblocks_order): a hash the node
    does not hold yet is appended, the oldest is dropped past NODE_AUX_BLOCKS_PER_TIP, a repeated hash is not appended
    again, and a new tip clears the list. The bridge is the node's only createauxblock client (N2), so this list is the
    node's own: before a call it names the block the call would evict (N1)."""

    def __init__(self):
        self.tip = None
        self.blocks = collections.deque()  # (aux hash, job id, payout script), oldest first
        self.warned = False  # the unexpected-block warning is logged for this tip

    def front_if_full(self, tip):
        """The block a createauxblock on tip would evict, or None: a list short of NODE_AUX_BLOCKS_PER_TIP evicts nothing,
        and a call on another tip clears the node's list instead."""
        if tip != self.tip or len(self.blocks) < NODE_AUX_BLOCKS_PER_TIP:
            return None
        return self.blocks[0]

    def record(self, tip, aux_hash, job_id, payout):
        """Mirrors one createauxblock result. Returns "appended" for a block the node does not hold yet; "repeated" when the
        hash is the payout's own latest block, which the node keeps as it is; "unexpected" when the hash is another block of
        this tip: the node returned a block this bridge did not get in its own order, so another client shares the node."""
        if tip != self.tip:
            self.tip = tip
            self.blocks.clear()
            self.warned = False
        if all(entry[0] != aux_hash for entry in self.blocks):
            self.blocks.append((aux_hash, job_id, payout))
            while len(self.blocks) > NODE_AUX_BLOCKS_PER_TIP:
                self.blocks.popleft()
            return "appended"
        own = [entry for entry in self.blocks if entry[2] == payout]
        if own and own[-1][0] == aux_hash:
            return "repeated"
        return "unexpected"


def describe_misses(causes):
    """The part of a deferred join's warning that names the rebuild marks which missed it: the cause of each
    mark (churn that blocked the rebuild, or a rebuild whose getblocktemplate failed), or that no mark missed it. A cause
    that several marks share is named once, with the count of marks, so a long outage keeps the line short."""
    if not causes:
        return "no rebuild mark missed it: the rebuild came late"
    counts = collections.Counter(causes)
    return "its rebuild marks were missed: %s" % "; ".join(
        cause if n == 1 else "%s at %d marks" % (cause, n) for cause, n in counts.items())


class DeferralTimer:
    """The forced rebuild that a deferred join waits for. The first deferral arms
    one deadline, REBUILD_AFTER_S later the bridge rebuilds the template. A rebuild that leaves deferrals pending arms the next
    one REBUILD_AFTER_S after itself, so two marks and the job latency stay inside DEFERRAL_BOUND_S. Deferrals do not stack
    (one deadline serves them all), and the deadline is cancelled when no deferral remains. A deferral is a join (the payout
    had no job on the tip) or a refresh (a miner whose live job of the previous template stays live while it waits). The
    caller passes the clock (time.monotonic in the bridge), so the rules are tested without sleeps."""

    def __init__(self):
        self.started = {}  # payout script -> monotonic time its deferral started, for each payout still deferred
        self.kinds = {}  # payout script -> "join" or "refresh", for each payout still deferred
        self.missed = {}  # payout script -> the causes of the rebuild marks that missed it, while it is deferred (MNH-101.5)
        self.deadline = None  # monotonic time of the next forced rebuild; None while no deferral is pending

    def defer(self, payout, now, kind="join"):
        """Records a deferral. Returns True when it armed the timer, which only the first deferral does."""
        if payout in self.started:
            return False
        self.started[payout] = now
        self.kinds[payout] = kind
        self.missed[payout] = []
        if self.deadline is None:
            self.deadline = now + REBUILD_AFTER_S
            return True
        return False

    def release(self, payout, now):
        """The payout got its job, or no longer needs one. Returns the seconds it waited, or None when it was not deferred.
        With no deferral left, the timer is cancelled."""
        started = self.started.pop(payout, None)
        self.kinds.pop(payout, None)
        self.missed.pop(payout, None)
        if not self.started:
            self.deadline = None
        return None if started is None else now - started

    def discard(self, in_use):
        """Drops the deferrals of the payouts that no connection holds any more."""
        for payout in [p for p in self.started if p not in in_use]:
            del self.started[payout]
            self.kinds.pop(payout, None)
            self.missed.pop(payout, None)
        if not self.started:
            self.deadline = None

    def miss(self, cause):
        """A rebuild mark that left the deferred payouts waiting, with its cause. The causes are kept per payout, so
        the warning of a join served late names the marks that missed it."""
        for payout in self.started:
            self.missed.setdefault(payout, []).append(cause)

    def due(self, now):
        return self.deadline is not None and now >= self.deadline

    def rearm(self, now):
        """After a forced rebuild: with deferrals still pending, the next rebuild is REBUILD_AFTER_S after this one, whatever
        an earlier deferral of the same pass armed; with none pending, the timer is cancelled."""
        self.deadline = now + REBUILD_AFTER_S if self.started else None

    def counts(self):
        """The pending deferrals as (joins, refreshes)."""
        joins = sum(1 for kind in self.kinds.values() if kind == "join")
        return joins, len(self.kinds) - joins


class RpcClient:
    def __init__(self, host, port, cookie_file):
        self.host = host
        self.port = port
        self.cookie_file = cookie_file

    def call(self, method, params=None, timeout=TEMPLATE_TIMEOUT):
        with open(self.cookie_file, encoding="utf-8") as f:
            user, _, password = f.read().strip().partition(":")
        auth = base64.b64encode(("%s:%s" % (user, password)).encode()).decode()
        body = json.dumps({"jsonrpc": "1.0", "id": "stratum", "method": method, "params": params or []})
        conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        try:
            conn.request("POST", "/", body, {"Authorization": "Basic " + auth, "Content-Type": "application/json"})
            reply = json.loads(conn.getresponse().read().decode())
        finally:
            conn.close()
        if reply.get("error"):
            raise RpcError(reply["error"])
        return reply["result"]


class Job:
    """One template turned into the parts a miner needs: notify fields, coinbase and merkle branch."""

    def __init__(self, job_id, tmpl, payout, aux=None):
        self.id = job_id
        self.payout = payout  # the script this job's coinbase pays (MNH-71)
        self.aux = aux  # MNH-57.14: the createauxblock result this job commits to, or None
        self.aux_prev = None if aux is None else aux["previousblockhash"]
        self.aux_target = None if aux is None else target_from_bits(int(aux["bits"], 16))
        self.stale = False
        self.retired_at = None  # time.monotonic() when the job was marked stale
        self.coinbasevalue = tmpl["coinbasevalue"]
        self.prev = tmpl["previousblockhash"]
        self.prevhash_internal = bytes.fromhex(self.prev)[::-1]
        self.prevhash_stratum = stratum_prevhash(self.prev)
        self.height = tmpl["height"]
        self.version = tmpl["version"]
        self.vbrequired = tmpl.get("vbrequired", 0)
        self.bits = int(tmpl["bits"], 16)
        self.curtime = tmpl["curtime"]
        self.mintime = tmpl["mintime"]
        # MNH-72: getblocktemplate leaves "time" out of mutable while the relative stall ease can make the bits depend
        # on the block time. A Stratum v1 job fixes nBits, so then the share's ntime is pinned to curtime, the time the
        # bits were computed for. A template without the list is the upstream shape: time is mutable, range unchanged.
        self.ntime_pinned = "time" not in tmpl.get("mutable", ["time"])
        if self.ntime_pinned:
            self.ntime_range = (self.curtime, self.curtime)
        else:
            self.ntime_range = (self.mintime, self.curtime + FUTURE_LIMIT)
        # MNH-80 (BIP 23): a template of the relative rule carries maxtime, the last block time that keeps its bits,
        # and no share's ntime may go past it. A template without the member (an upstream chain, item 3) keeps its
        # range as it is.
        if "maxtime" in tmpl:
            self.ntime_range = (self.ntime_range[0], min(self.ntime_range[1], tmpl["maxtime"]))
        self.txids = tuple(t["txid"] for t in tmpl["transactions"])
        self.txs = [bytes.fromhex(t["data"]) for t in tmpl["transactions"]]
        self.branch = merkle_branch([bytes.fromhex(txid)[::-1] for txid in self.txids])
        commitment = bytes.fromhex(tmpl["default_witness_commitment"])
        prefix = height_push(self.height) + b"".join(bytes.fromhex(v) for v in tmpl["coinbaseaux"].values())
        if aux is not None:
            # MNH-57.14: the aux commitment after the magic: the aux hash in coinbase byte order (the display hex of
            # createauxblock), tree size 1 and nonce 0, 44 bytes in all (src/auxpow.cpp, CAuxPow::Check).
            prefix += AUX_MAGIC + bytes.fromhex(aux["hash"]) + struct.pack("<II", 1, 0)
        self.scriptsig_prefix = prefix  # the scriptSig up to the extranonces (repeats_magic)
        scriptsig_len = len(prefix) + EXTRANONCE1_SIZE + EXTRANONCE2_SIZE
        if not 2 <= scriptsig_len <= 100:
            raise JobError("coinbase scriptSig would be %d bytes, outside 2..100" % scriptsig_len)
        self.coinb1 = (struct.pack("<I", 2) + b"\x01" + b"\x00" * 32 + b"\xff" * 4
                       + varint(scriptsig_len) + prefix)
        self.coinb2 = (b"\xff" * 4 + b"\x02" + struct.pack("<Q", tmpl["coinbasevalue"])
                       + varint(len(payout)) + payout
                       + b"\x00" * 8 + varint(len(commitment)) + commitment + b"\x00" * 4)

    def notify_params(self, clean):
        return [self.id, self.prevhash_stratum.hex(), self.coinb1.hex(), self.coinb2.hex(),
                [step.hex() for step in self.branch], "%08x" % self.version, "%08x" % self.bits,
                "%08x" % self.curtime, clean]

    def coinbase(self, extranonce1, extranonce2):
        """Coinbase without witness: what the txid and the merkle root commit to."""
        return self.coinb1 + extranonce1 + extranonce2 + self.coinb2

    def merkle_root(self, coinbase):
        root = dsha256(coinbase)
        for step in self.branch:
            root = dsha256(root + step)
        return root

    def header(self, version, merkle_root, ntime, nonce):
        return (struct.pack("<I", version) + self.prevhash_internal + merkle_root
                + struct.pack("<I", ntime) + struct.pack("<I", self.bits) + struct.pack("<I", nonce))

    def block(self, header, coinbase, corrupt):
        full = (coinbase[:4] + b"\x00\x01" + coinbase[4:-4]
                + b"\x01\x20" + b"\x00" * 32 + coinbase[-4:])
        if corrupt:
            full = full[:-4] + bytes([full[-4] ^ 0x01]) + full[-3:]
        return header + varint(len(self.txs) + 1) + full + b"".join(self.txs)


class FillerJob:
    """One standalone job, built on one createauxblock result of this chain. The parent is a filler
    (AttachFillerAuxPow, src/auxpow.cpp): its coinbase commits to the Menhir block hash, tree size 1 and nonce 0, and pays
    the payout script with value 0; its merkle root is the coinbase txid; its previous hash is the Menhir tip; its version is
    PARENT_BASE_VERSION and its bits the Menhir target. A share is a parent header. The Menhir block is the node's: the bridge
    never builds it. A share that meets the Menhir target goes back to the node as submitauxblock, with the parent as proof."""

    def __init__(self, job_id, aux, tmpl, payout):
        self.id = job_id
        self.payout = payout
        self.aux = aux
        self.aux_prev = None  # the Menhir tip is the job's own prev: there is no separate aux tip (retire_jobs_if_new_tip)
        self.aux_target = target_from_bits(int(aux["bits"], 16))
        self.stale = False
        self.retired_at = None
        self.prev = aux["previousblockhash"]
        self.prevhash_internal = bytes.fromhex(self.prev)[::-1]
        self.prevhash_stratum = stratum_prevhash(self.prev)
        self.height = aux["height"]
        self.coinbasevalue = aux["coinbasevalue"]
        self.version = PARENT_BASE_VERSION
        self.vbrequired = 0
        self.bits = int(aux["bits"], 16)
        # The times are the template's: the parent's ntime window is the one a job of the template has (MNH-72, MNH-80).
        self.curtime = tmpl["curtime"]
        self.mintime = tmpl["mintime"]
        self.ntime_pinned = "time" not in tmpl.get("mutable", ["time"])
        if self.ntime_pinned:
            self.ntime_range = (self.curtime, self.curtime)
        else:
            self.ntime_range = (self.mintime, self.curtime + FUTURE_LIMIT)
        if "maxtime" in tmpl:
            self.ntime_range = (self.ntime_range[0], min(self.ntime_range[1], tmpl["maxtime"]))
        self.txids = ()
        self.txs = []
        self.branch = []
        # The commitment of CAuxPow::Check: the magic, the Menhir hash in coinbase byte order, tree size 1, nonce 0; the
        # extranonces follow it, which the check allows (it reads at least 8 bytes after the root).
        prefix = AUX_MAGIC + bytes.fromhex(aux["hash"]) + struct.pack("<II", 1, 0)
        self.scriptsig_prefix = prefix  # the scriptSig up to the extranonces (repeats_magic)
        scriptsig_len = len(prefix) + EXTRANONCE1_SIZE + EXTRANONCE2_SIZE
        self.coinb1 = (struct.pack("<I", 1) + b"\x01" + b"\x00" * 32 + b"\xff" * 4 + varint(scriptsig_len) + prefix)
        self.coinb2 = (b"\xff" * 4 + b"\x01" + b"\x00" * 8 + varint(len(payout)) + payout + b"\x00" * 4)

    def notify_params(self, clean):
        return [self.id, self.prevhash_stratum.hex(), self.coinb1.hex(), self.coinb2.hex(), [],
                "%08x" % self.version, "%08x" % self.bits, "%08x" % self.curtime, clean]

    def coinbase(self, extranonce1, extranonce2):
        return self.coinb1 + extranonce1 + extranonce2 + self.coinb2

    def merkle_root(self, coinbase):
        return dsha256(coinbase)

    def header(self, version, merkle_root, ntime, nonce):
        return (struct.pack("<I", version) + self.prevhash_internal + merkle_root
                + struct.pack("<I", ntime) + struct.pack("<I", self.bits) + struct.pack("<I", nonce))


Judgement = collections.namedtuple("Judgement", "version coinbase header hash_int is_block is_aux_block share_ok")


def judge_share(job, vmask, extranonce1, extranonce2, ntime, nonce, bits, difficulty):
    """A share judged without any node: the version it rolls within the negotiated mask (BIP 310), the
    coinbase and the parent header, the hash the share is judged on (the parent hash), the blocks it is, and whether its
    hash meets the share target. A standalone job has no parent node, so its only block is an aux block."""
    version = job.version if bits is None else (job.version & ~vmask) | (bits & vmask)
    coinbase = job.coinbase(extranonce1, extranonce2)
    header = job.header(version, job.merkle_root(coinbase), ntime, nonce)
    hash_int = int.from_bytes(dsha256(header), "little")
    parent_target = None if isinstance(job, FillerJob) else target_from_bits(job.bits)
    is_block, is_aux_block = route_block(hash_int, parent_target, job.aux_target)
    return Judgement(version, coinbase, header, hash_int, is_block, is_aux_block, hash_int <= share_target(difficulty))


class Connection:
    def __init__(self, cid, sock, peer, difficulty):
        self.id = cid
        self.sock = sock
        self.peer = peer
        self.send_lock = threading.Lock()
        self.extranonce1 = struct.pack(">I", cid & 0xFFFFFFFF)
        self.subscribed = False
        self.authorized = False
        self.started = False
        self.worker = ""
        self.payout = None  # the script the accepted user name pays to (None until authorized in per-miner mode)
        self.payout_address = None  # the accepted ADDRESS; None when unauthorized, and always in fixed mode
        self.vmask = 0
        self.difficulty = difficulty
        self.start_difficulty = difficulty  # the configured start, before any cap or vardiff step
        self.sent_difficulty = None  # the value of the last mining.set_difficulty sent
        self.job_diffs = collections.OrderedDict()
        self.seen = set()
        self.share_times = collections.deque(maxlen=8)
        self.connected_at = time.monotonic()
        self.last_share = None
        self.last_change = self.connected_at
        self.accepted = 0
        self.rejected = 0
        self.stale = 0
        self.blocks = 0
        self.accepted_diff = 0.0

    def send(self, message):
        data = (json.dumps(message, separators=(",", ":")) + "\n").encode()
        with self.send_lock:
            try:
                self.sock.sendall(data)
            except OSError:
                pass


class StratumHandler(socketserver.StreamRequestHandler):
    @staticmethod
    def drain_in_flight(sock):
        """After "line too long": read what the peer already put in flight, so the closing sends a FIN and not
        a RST for unread bytes (the read loop stops at MAX_LINE + 2 and a terminator may still be unread).
        Bounded by DRAIN_MAX: a peer still writing past the cap is not served further and gets the RST it
        provoked itself."""
        sock.setblocking(False)
        try:
            drained = 0
            while drained < DRAIN_MAX:
                try:
                    chunk = sock.recv(min(4096, DRAIN_MAX - drained))
                except BlockingIOError:
                    break
                if not chunk:
                    break
                drained += len(chunk)
        finally:
            sock.setblocking(True)

    def handle(self):
        bridge = self.server.bridge
        conn = bridge.open_connection(self.request, self.client_address)
        accepted = self.server.accepted_at[self.request]
        last_line = accepted
        pending = b""
        try:
            while True:
                ready = conn.subscribed and conn.authorized
                deadline = last_line + bridge.args.idle_timeout if ready else accepted + bridge.args.handshake_timeout
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    log.info("%s timeout conn=%d", "idle" if ready else "handshake", conn.id)
                    break
                if b"\n" not in pending:
                    readable, _, _ = select.select([self.request], [], [], remaining)
                    if not readable:
                        continue
                    chunk = self.request.recv(min(4096, MAX_LINE + 2 - len(pending)))
                    if not chunk:
                        break
                    pending += chunk
                if b"\n" in pending:
                    raw, pending = pending.split(b"\n", 1)
                    body = raw[:-1] if raw.endswith(b"\r") else raw
                    last_line = time.monotonic()
                elif len(pending) >= MAX_LINE + 2:
                    body = pending
                else:
                    continue
                if len(body) > MAX_LINE:
                    conn.send({"id": None, "result": None, "error": [ERR_OTHER, "line too long", None]})
                    self.drain_in_flight(self.request)
                    break
                line = body.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except ValueError:
                    conn.send({"id": None, "result": None, "error": [ERR_OTHER, "malformed JSON", None]})
                    continue
                bridge.dispatch(conn, message)
        except OSError:
            pass
        finally:
            bridge.close_connection(conn)


class StratumServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, bridge):
        self.bridge = bridge
        self.slot_lock = threading.Lock()
        self.accepted_at = {}
        self.address_counts = collections.Counter()
        super().__init__(address, StratumHandler)

    def process_request(self, request, client_address):
        ip = client_address[0]
        with self.slot_lock:
            if len(self.accepted_at) >= self.bridge.args.max_connections:
                log.warning("max connections cap %d reached", self.bridge.args.max_connections)
                self.shutdown_request(request)
                return
            if self.address_counts[ip] >= self.bridge.args.max_connections_per_ip:
                log.warning("max connections per IP cap %d reached for %s", self.bridge.args.max_connections_per_ip, ip)
                self.shutdown_request(request)
                return
            self.accepted_at[request] = time.monotonic()
            self.address_counts[ip] += 1
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.release_slot(request, ip)
            raise

    def release_slot(self, request, ip):
        with self.slot_lock:
            del self.accepted_at[request]
            self.address_counts[ip] -= 1
            if not self.address_counts[ip]:
                del self.address_counts[ip]

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.release_slot(request, client_address[0])


class Bridge:
    def __init__(self, args, payout):
        self.args = args
        self.payout = payout
        self.payout_address = None  # decoded from payout_key, the script it was decoded for
        self.payout_key = None
        self.address_of = {}  # payout script -> its address on this chain: createauxblock takes an address (MNH-101 r2)
        self.payout_failures = 0
        self.payout_retry_at = 0.0  # time.monotonic() before which no new lookup starts
        self.payout_busy = False  # a lookup thread is running
        self.rpc = RpcClient(args.rpc_host, args.rpc_port, args.cookie_file)
        # MNH-57.14: merged mining. The aux node is read with createauxblock and fed with submitauxblock.
        self.aux_rpc = (RpcClient(args.aux_rpc_host, args.aux_rpc_port, args.aux_cookie_file)
                        if args.aux_cookie_file else None)
        self.aux = None  # the createauxblock result of the current template
        self.aux_fifo = AuxFifo()  # MNH-101.3 (N1, N2): the node's aux blocks of the current tip, in the node's order
        self.aux_chain = None
        self.fault = os.environ.get("MNH_STRATUM_FAULT", "")
        self.test_share_times = [float(t) for t in os.environ.get("MNH_STRATUM_TEST_SHARE_TIMES", "").split(",") if t]
        self.chain = None
        self.lock = threading.RLock()
        self.deferrals = DeferralTimer()  # MNH-101.3 round 2 (#6121): the forced rebuild a deferred join waits for
        self.rebuild_wake = threading.Condition(self.lock)  # signalled when a deferral arms the timer
        self.last_defer_reason = None  # the reason of the latest deferral, for the log line of a rebuild that leaves joins deferred
        self.conns = {}
        self.next_conn_id = 1
        self.jobs = collections.OrderedDict()
        self.payout_jobs = {}  # payout script -> the newest job of it still in self.jobs (MNH-71)
        self.next_job_id = 1
        self.current = None
        self.template = None  # the last getblocktemplate, kept even when no job could be built from it
        self.template_sig = None
        self.template_seq = 0  # one per stored template: the job table keeps the current one and the previous one
        self.height = None
        self.totals = {"shares_accepted": 0, "shares_rejected": 0, "shares_stale": 0, "blocks_accepted": 0,
                       "blocks_rejected": 0}
        if self.aux_rpc is not None:
            self.totals.update({"aux_blocks_accepted": 0, "aux_blocks_rejected": 0})
        self.started = time.monotonic()

    @property
    def standalone(self):
        """No parent chain node, so the node the bridge reads is the Menhir chain itself."""
        return self.aux_rpc is None

    @property
    def aux_node(self):
        """The node that takes the proof of a block: the Menhir node itself when standalone, else the aux node."""
        return self.rpc if self.standalone else self.aux_rpc

    @property
    def fixed_difficulty(self):
        return self.args.difficulty is not None

    def wait_for_chain(self):
        while True:
            try:
                info = self.rpc.call("getblockchaininfo")
            except (RpcError,) + RPC_ERRORS as e:
                log.warning("node unreachable (%s): retry in %d s", e, RETRY_SECONDS)
                time.sleep(RETRY_SECONDS)
                continue
            if self.aux_rpc is not None:
                # MNH-57.14: the parent of a merge-mined block is upstream regtest; the Menhir chain is the aux node.
                if info["chain"] != "regtest":
                    raise FatalError("merged mining: the parent node runs on chain %r; the parent must be regtest"
                                     % info["chain"])
            elif info["chain"] not in ALLOWED_CHAINS:
                raise FatalError("node chain is %r; the bridge runs only on %s"
                                 % (info["chain"], " and ".join(ALLOWED_CHAINS)))
            self.chain = info["chain"]
            return

    def wait_for_aux_chain(self):
        """The aux node must be a Menhir chain, and --aux-address a P2MR address of that chain."""
        while True:
            try:
                info = self.aux_rpc.call("getblockchaininfo")
                break
            except (RpcError,) + RPC_ERRORS as e:
                log.warning("aux node unreachable (%s): retry in %d s", e, RETRY_SECONDS)
                time.sleep(RETRY_SECONDS)
        if info["chain"] not in ALLOWED_CHAINS:
            raise FatalError("aux node chain is %r; merged mining runs on %s"
                             % (info["chain"], " and ".join(ALLOWED_CHAINS)))
        check = self.aux_rpc.call("validateaddress", [self.args.aux_address])
        if not check.get("isvalid"):
            raise FatalError("--aux-address is not a valid address of chain %s" % info["chain"])
        # Defence in depth, not reached through the node (MNH-57.14 r2, item 4): validateaddress on mnhregtest reports
        # isvalid false for every output that is not P2MR (src/rpc/output_script.cpp: an unpayable output is not valid).
        # The campaign measured it for P2PKH, P2SH, P2WPKH and P2TR on mnhregtest: all four isvalid false, "Output is not
        # payable on this chain (PQ-only outputs)" (scratch/r2 summary, non_p2mr). A valid address with another script
        # would be refused here.
        if not is_p2mr(bytes.fromhex(check["scriptPubKey"])):
            raise FatalError("--aux-address must be a P2MR address; its scriptPubKey is not P2MR")
        self.aux_chain = info["chain"]

    def rebuild_if_due(self, now=None):
        """When the deferral timer is due, rebuilds the template with a
        plain getblocktemplate, which carries a new curtime, so on_template builds the jobs again and gives each deferred payout
        its job where the eviction rule allows it. A rebuild that leaves deferrals names the state in a log line and arms the
        next mark REBUILD_AFTER_S later; a join that waited past DEFERRAL_BOUND_S is logged as such. Nothing falls back to the
        next tip. Returns True when a rebuild was attempted."""
        now = time.monotonic() if now is None else now
        with self.lock:
            if not self.deferrals.due(now):
                return False
            first = min(self.deferrals.started.values())
            joins, refreshes = self.deferrals.counts()
        try:
            tmpl = self.rpc.call("getblocktemplate", [{"rules": ["segwit"]}], timeout=TEMPLATE_TIMEOUT)
        except (RpcError,) + RPC_ERRORS as e:
            log.warning("deferral rebuild failed (%s): retry at the next %d s mark", e, REBUILD_AFTER_S)
            with self.lock:
                self.deferrals.miss("the rebuild getblocktemplate failed (%s)" % e)
                failed_at = time.monotonic()
                self.log_overdue_joins(failed_at)
                self.deferrals.rearm(failed_at)
            return True
        with self.lock:
            self.last_defer_reason = None
            self.on_template(tmpl)
            after = time.monotonic()
            log.info("deferral rebuild %.2f s after the first deferral: %d join(s) and %d refresh(es) were waiting",
                     after - first, joins, refreshes)
            if not self.deferrals.started:
                self.deferrals.rearm(after)
                return True
            # the reason of the latest deferral of this pass: on_template has evicted the front job by now, so it is not recomputed
            state = ("the next %s" % self.last_defer_reason if self.last_defer_reason
                     else "the rebuild did not reach the deferred payouts (the template is unchanged)")
            cause = ("blocked by churn (%s)" % self.last_defer_reason if self.last_defer_reason
                     else "the rebuild did not reach the deferred payouts (the template is unchanged)")
            self.deferrals.miss(cause)
            left_joins, left_refreshes = self.deferrals.counts()
            log.warning("deferral rebuild left %d join(s) and %d refresh(es) deferred: %s; the node holds %d aux blocks of this "
                        "tip; retry at the next %d s mark", left_joins, left_refreshes, state, len(self.aux_fifo.blocks),
                        REBUILD_AFTER_S)
            self.log_overdue_joins(after)
            self.deferrals.rearm(after)
        return True

    def log_overdue_joins(self, at):
        """A deferred join still waiting past DEFERRAL_BOUND_S at a rebuild mark is logged at that mark, with the marks that
        missed it. Called with the lock held, after the mark's miss is recorded, both when the rebuild succeeds
        and when its getblocktemplate fails: a node that keeps failing hides no overdue join. Each mark logs
        it again while the join waits, as the success path always has: each line is one more missed mark, and a repeated
        cause is counted."""
        for payout, started in list(self.deferrals.started.items()):
            if self.deferrals.kinds.get(payout) == "join" and at - started > DEFERRAL_BOUND_S:
                log.warning("deferred join waited %.1f s, above %d s: %s; the rebuild at this mark left it deferred",
                            at - started, DEFERRAL_BOUND_S, describe_misses(self.deferrals.missed.get(payout, [])))

    def rebuild_loop(self):
        """The thread behind rebuild_if_due. With no deferral pending it sleeps until one arms the timer; with one pending it
        sleeps until the deadline. With no deferral nothing is rebuilt: the longpoll stays the only trigger."""
        while True:
            with self.lock:
                deadline = self.deferrals.deadline
                if deadline is None:
                    self.rebuild_wake.wait()
                    continue
                left = deadline - time.monotonic()
                if left > 0:
                    self.rebuild_wake.wait(left)
                    continue
            self.rebuild_if_due()

    def template_loop(self):
        # MNH-101.3: the mid-tip refresh. The node answers the longpoll on a mempool change, checked 60 s after the longpoll
        # starts and every 10 s after that (src/rpc/mining.cpp:892-907), and at once on a tip change. On a quiet mempool the
        # LONGPOLL_TIMEOUT ends the wait; RETRY_SECONDS later the next getblocktemplate has a new curtime (src/rpc/mining.cpp:
        # 966), so on_template builds new jobs. While a join is deferred, rebuild_loop rebuilds the template within
        # REBUILD_AFTER_S instead (decision #6121): a joining miner waits 30 s at most (the bound of #6121).
        longpoll = None
        while True:
            try:
                info = self.rpc.call("getblockchaininfo")
                if info.get("initialblockdownload"):
                    log.warning("node in initial block download: no new job sent, retry in %d s", RETRY_SECONDS)
                    time.sleep(RETRY_SECONDS)
                    continue
                request = {"rules": ["segwit"]}
                timeout = TEMPLATE_TIMEOUT
                if longpoll:
                    request["longpollid"] = longpoll
                    timeout = LONGPOLL_TIMEOUT
                tmpl = self.rpc.call("getblocktemplate", [request], timeout=timeout)
                longpoll = tmpl.get("longpollid")
                self.on_template(tmpl)
            except (RpcError,) + RPC_ERRORS as e:
                log.warning("node error (%s): no new job sent, retry in %d s", e, RETRY_SECONDS)
                longpoll = None
                time.sleep(RETRY_SECONDS)

    def on_template(self, tmpl):
        tip = tmpl["previousblockhash"]
        with self.lock:
            if "default_witness_commitment" not in tmpl:
                log.warning("no job sent: the template has no default_witness_commitment")
                self.retire_jobs_if_new_tip(tip)
                return
            aux = self.aux_template() if self.aux_rpc is not None else None
            sig = (tip, tmpl["curtime"], tuple(t["txid"] for t in tmpl["transactions"]))
            if aux is not None:
                sig += (aux["previousblockhash"],)
            if sig == self.template_sig:
                return
            clean = self.retire_jobs_if_new_tip(tip, None if aux is None else aux["previousblockhash"])
            self.template = tmpl
            self.aux = aux
            self.template_sig = sig
            self.template_seq += 1
            self.height = tmpl["height"]
            # One job per payout in use: fixed mode pays its one script with no connection, per-miner mode pays the
            # payout of every started connection (MNH-71). Each job goes only to the connections that pay it.
            for payout in self.payouts_in_use():
                job = self.job_for(payout, clean)
                if job is None:
                    continue
                for conn in list(self.conns.values()):
                    if conn.started and conn.authorized and conn.payout == payout:
                        self.send_job(conn, job, clean)
            # The jobs of the template before the previous one, and of payouts no miner holds, are gone (#4866).
            self.evict_jobs()

    def retire_after_block(self, new_tip=None):
        """A block this bridge has just had accepted moves the tip, so every job of the old tip is stale now
        and not when the next template arrives. Without this, a second share of the same job (another thread of the
        miner) is sent to the nodes as a block on the old tip and refused: "duplicate" and "inconclusive".
        Standalone, the accepted block is new_tip: the jobs built on it, which the template thread may have
        just sent for the new tip, stay live; only the jobs of the old tip retire."""
        now = time.monotonic()
        for job in self.jobs.values():
            if not job.stale and (new_tip is None or job.prev != new_tip):
                job.stale = True
                job.retired_at = now
        if self.current is not None and self.current.stale:
            self.current = None

    def aux_template(self):
        """createauxblock on the aux node, paying --aux-address: the aux block that the shares of this
        template solve. The aux block is committed in the parent coinbase (Job)."""
        return self.aux_rpc.call("createauxblock", [self.args.aux_address])

    def script_address(self, script):
        """The address of a payout script on this chain, by the node's decodescript: the argument of createauxblock, which
        pays addresses only. Refused at start-up when the script has none."""
        address = self.rpc.call("decodescript", [script.hex()]).get("address")
        if address is None:
            raise FatalError("--payout-script has no address on this chain: createauxblock pays addresses only")
        return address

    def job_is_live(self, job_id):
        """A connected miner can still submit on the job: it is in the table, not stale, and of the current
        template or of the previous one (a notify with clean=false keeps the previous template's jobs valid)."""
        job = self.jobs.get(job_id)
        return job is not None and not job.stale and job.tmpl_seq + 1 >= self.template_seq

    def new_job(self, job_id, payout):
        """The job of payout on the current template: a Job of the parent template in merged mining; in standalone mode a
        FillerJob on a createauxblock result of its own, which pays the payout's address. Raises when the
        node cannot create the block, and the job is then not sent. Standalone, it raises AuxDeferred instead of calling the
        node when the call would evict a block that a live job still needs (N1)."""
        if not self.standalone:
            return Job(job_id, self.template, payout, self.aux)
        blocked = self.aux_fifo.front_if_full(self.template["previousblockhash"])
        if blocked is not None and self.job_is_live(blocked[1]):
            raise AuxDeferred("createauxblock would evict aux block %s of live job %s" % (blocked[0], blocked[1]))
        aux = self.rpc.call("createauxblock", [self.address_of[payout]], timeout=TEMPLATE_TIMEOUT)
        kind = self.aux_fifo.record(aux["previousblockhash"], aux["hash"], job_id, payout)
        if kind == "unexpected" and not self.aux_fifo.warned:
            self.aux_fifo.warned = True
            log.warning("createauxblock returned aux block %s on tip %s, not in this bridge's own order: another "
                        "createauxblock client shares the node (one node per bridge, DESIGN.md)",
                        aux["hash"], aux["previousblockhash"])
        return FillerJob(job_id, aux, self.template, payout)

    def payouts_in_use(self):
        """The payouts a job must exist for: the one script of fixed mode (a job exists even with no connection, as
        before per-miner mode) or the payout of every connected connection that holds one. A connection holds a payout only
        while it is authorized (a failed authorize releases it), and at most max_payouts payouts are in use.
        Sorted, so job ids follow the payout order and not the set's."""
        if self.payout is not None:
            return [self.payout]
        return sorted({conn.payout for conn in self.conns.values() if conn.payout is not None})

    def payout_slot_free(self, conn, script):
        """True when paying script for conn keeps the distinct payouts in use at max_payouts: only a payout that no
        other connection still holds is freed when conn swaps it, so a shared payout keeps counting while a miner
        uses it."""
        in_use = {c.payout for c in self.conns.values() if c is not conn and c.payout is not None}
        return script in in_use or len(in_use) < self.args.max_payouts

    def evict_jobs(self):
        """Keeps the current job of every payout in use plus the jobs of the previous template for the shares in
        flight, at most 2 x max_payouts jobs: a job is evicted only when its payout has no connected miner
        or its template is older than the previous one, and the index never keeps a job the table dropped."""
        in_use = set(self.payouts_in_use())
        self.deferrals.discard(in_use)
        for job_id, job in list(self.jobs.items()):
            if job.payout in in_use and job.tmpl_seq + 1 >= self.template_seq:
                continue
            del self.jobs[job_id]
            if self.payout_jobs.get(job.payout) is job:
                del self.payout_jobs[job.payout]

    def job_for(self, payout, clean=False):
        """The job of payout for the current template: reused while the template holds, built when there is none
        Every insert runs the eviction, so the table holds only what evict_jobs keeps:
        jobs and index are both bounded by 2 x max_payouts."""
        if payout is None:
            return None
        job = self.payout_jobs.get(payout)
        if job is not None and not job.stale and job.sig == self.template_sig:
            return job
        if self.template is None:
            return None
        job_id = "%x" % self.next_job_id
        try:
            job = self.new_job(job_id, payout)
        except AuxDeferred as e:
            # MNH-101.3 (N1): one line per deferral; the payout's job comes with a later template
            log.info("aux block deferred payout=%s tip_height=%d reason=%s", payout.hex(), self.template["height"] - 1, e)
            self.last_defer_reason = str(e)
            with self.lock:  # re-entrant: job_for is called under the lock already
                old = self.payout_jobs.get(payout)
                kind = "refresh" if old is not None and self.job_is_live(old.id) else "join"  # round 3: a join or a refresh
                if self.deferrals.defer(payout, time.monotonic(), kind):
                    self.rebuild_wake.notify_all()  # MNH-101.3 round 2: the first deferral arms the forced rebuild (#6121)
            return None
        except (JobError, RpcError) + RPC_ERRORS as e:
            log.error("no job sent: %s", e)
            return None
        self.next_job_id += 1
        job.sig = self.template_sig
        job.tmpl_seq = self.template_seq
        self.jobs[job.id] = job
        self.payout_jobs[payout] = job
        self.evict_jobs()
        self.current = job
        kind = self.deferrals.kinds.get(payout)
        misses = self.deferrals.missed.get(payout, [])
        waited = self.deferrals.release(payout, time.monotonic())
        if waited is not None and kind == "refresh":
            log.info("deferred refresh served payout=%s waited=%.1f s job=%s", payout.hex(), waited, job.id)
        elif waited is not None:
            log.info("deferred join served payout=%s waited=%.1f s job=%s", payout.hex(), waited, job.id)
            if waited > DEFERRAL_BOUND_S:
                log.warning("deferred join waited %.1f s, above %d s: %s", waited, DEFERRAL_BOUND_S,
                            describe_misses(misses))
        log.info("new job %s height=%d prev=%s txs=%d clean=%s coinbasevalue=%d curtime=%d mintime=%d",
                 job.id, job.height, job.prev, len(job.txs), clean, job.coinbasevalue, job.curtime,
                 job.mintime)
        return job

    def retire_jobs_if_new_tip(self, tip, aux_tip=None):
        """Marks every job of an older tip stale; returns True when tip is new (clean_jobs). In merged mining the aux
        tip is part of the tip: a new aux tip retires the jobs too."""
        if self.current is not None and self.current.prev == tip and self.current.aux_prev == aux_tip:
            return False
        now = time.monotonic()
        for job in self.jobs.values():
            if not job.stale:
                job.stale = True
                job.retired_at = now
        self.current = None
        return True

    def open_connection(self, sock, peer):
        with self.lock:
            cid = self.next_conn_id
            self.next_conn_id += 1
            start_difficulty = self.args.difficulty if self.fixed_difficulty else self.args.start_difficulty
            conn = Connection(cid, sock, peer, start_difficulty)
            self.conns[cid] = conn
        log.info("connected conn=%d peer=%s:%d", cid, peer[0], peer[1])
        return conn

    def close_connection(self, conn):
        with self.lock:
            self.conns.pop(conn.id, None)
            self.evict_jobs()  # the payout of this connection has no connected miner anymore (#4866)
        log.info("disconnected conn=%d", conn.id)

    def dispatch(self, conn, message):
        req_id = message.get("id") if isinstance(message, dict) else None
        try:
            self.route(conn, message)
        except MalformedRequest:
            conn.send({"id": req_id, "result": None, "error": [ERR_OTHER, "malformed request", None]})

    def route(self, conn, message):
        if not isinstance(message, dict):
            raise MalformedRequest()
        req_id = message.get("id")
        method = message.get("method")
        params = message.get("params", [])
        if not isinstance(params, list):
            raise MalformedRequest()
        if method == "mining.subscribe":
            conn.subscribed = True
            sid = "%08x" % conn.id
            conn.send({"id": req_id, "result": [[["mining.set_difficulty", sid], ["mining.notify", sid]],
                                                conn.extranonce1.hex(), EXTRANONCE2_SIZE], "error": None})
            self.start_work(conn)
        elif method == "mining.authorize":
            if not params:
                raise MalformedRequest()
            self.authorize(conn, req_id, str(params[0]))
        elif method == "mining.configure":
            self.configure(conn, req_id, params)
        elif method == "mining.suggest_difficulty":
            log.info("suggest_difficulty conn=%d value=%s ignored: difficulty is set by the bridge", conn.id,
                     params[0] if params else None)
            conn.send({"id": req_id, "result": True, "error": None})
        elif method == "mining.submit":
            self.submit(conn, req_id, params)
        else:
            conn.send({"id": req_id, "result": None, "error": [ERR_OTHER, "method not supported", None]})

    def payout_of(self, address):
        """The P2MR script of an address as the node reports it: (script, None) when this chain can pay it, else
        (None, reason) with the reason that names the cause."""
        try:
            info = self.rpc.call("validateaddress", [address])
        except (RpcError,) + RPC_ERRORS:
            # The node could not answer (down, unreachable, cookie gone): no address was checked, so no address
            # reason applies.
            return None, "node unavailable"
        if not info.get("isvalid"):
            return None, address_reason(info.get("error", ""))
        script = bytes.fromhex(info.get("scriptPubKey", ""))
        if not is_p2mr(script):
            # No node of the allowed chains can answer this: MNH-49 marks every non-P2MR output unpayable, so
            # validateaddress reports it unpayable instead of valid. The arm exists and is named as uncoverable
            # in the report: specs/_common.md forbids the stub answer that would be needed to reach it.
            return None, "not a P2MR address"
        return script, None

    def authorize(self, conn, req_id, name):
        """mining.authorize: an accepted user name sets the payout of the connection and starts its work; a refused
        one replies with the reason and leaves the connection unauthorized, with no job and no payout. The
        limit check and the commit run under the same lock, so two concurrent authorizations cannot both take the
        last free slot, and a release drops the jobs of its payout at that moment."""
        if self.payout is not None:  # fixed mode: any user name, the one script, no address accepted
            script, reason, worker, address = self.payout, None, name, None
        else:
            address, worker = split_username(name)
            script, reason = self.payout_of(address)
        with self.lock:
            if reason is None and self.payout is None and not self.payout_slot_free(conn, script):
                reason = "payout limit reached: at most %d payouts" % self.args.max_payouts  # the next distinct payout: refused (#4866)
            released = conn.payout
            if reason is not None:
                # The last authorize decides the state: a refused one leaves the connection unauthorized, and an
                # unauthorized connection has no payout_address and no payout, so it frees its slot (#4866).
                conn.authorized = False
                conn.payout_address = None
                conn.payout = None
            else:
                conn.authorized = True
                conn.worker = worker
                conn.payout = script
                conn.payout_address = address
                if address is not None:
                    self.address_of[script] = address
            if released is not None and released != conn.payout:
                # The payout this connection gave up has no holder from it anymore: its jobs leave the table now,
                # not at the next template (a failed authorize, a switch to a payout another connection holds).
                self.evict_jobs()
        if reason is not None:
            conn.send({"id": req_id, "result": False, "error": [ERR_UNAUTHORIZED, reason, None]})
            log.info("authorize refused conn=%d address=%s reason=%s", conn.id, address, reason)
            return
        conn.send({"id": req_id, "result": True, "error": None})
        log.info("authorized conn=%d worker=%s", conn.id, conn.worker)
        self.start_work(conn)

    def start_work(self, conn):
        with self.lock:
            if not (conn.subscribed and conn.authorized):
                return
            if conn.started and self.payout is not None:
                return  # fixed mode: a second authorize changes nothing (the behaviour before MNH-71)
            if not conn.started:
                conn.started = True
                self.set_difficulty(conn, conn.difficulty)
            # The first job of a connection resets its jobs; a job of an accepted second authorize (and of any
            # template change) does not. Fixed mode keeps sending the one current job, as before MNH-71.
            clean = not conn.job_diffs
            job = self.current if self.payout is not None else self.job_for(conn.payout, clean)
            if job is not None:
                self.send_job(conn, job, clean)

    def configure(self, conn, req_id, params):
        extensions = params[0] if params else []
        options = params[1] if len(params) > 1 else {}
        if (not isinstance(extensions, list) or not isinstance(options, dict)
                or not all(isinstance(name, str) for name in extensions)):
            raise MalformedRequest()
        result = {}
        requested = returned = minimum = "-"
        if "version-rolling" in extensions:
            client_mask = parse_mask(options.get("version-rolling.mask", "ffffffff"))
            conn.vmask = negotiate_version_mask(client_mask)
            requested = "%08x" % client_mask
            returned = "%08x" % conn.vmask
            result["version-rolling"] = True
            result["version-rolling.mask"] = returned
        for name in extensions:
            if name != "version-rolling":
                result[name] = False
        if "version-rolling.min-bit-count" in options:
            minimum = str(options["version-rolling.min-bit-count"])
        log.info("configure conn=%d extensions=%s requested_mask=%s returned_mask=%s min_bit_count=%s", conn.id,
                 ",".join(extensions) or "-", requested, returned, minimum)
        conn.send({"id": req_id, "result": result, "error": None})

    def fetch_first_template(self):
        """One getblocktemplate before the start line, skipped during initial block download. A failure is left to the
        template loop, which logs it; the start line then shows the configured difficulty, as no ceiling is known yet."""
        try:
            if self.rpc.call("getblockchaininfo").get("initialblockdownload"):
                return
            self.on_template(self.rpc.call("getblocktemplate", [{"rules": ["segwit"]}], timeout=TEMPLATE_TIMEOUT))
        except (RpcError,) + RPC_ERRORS:
            return

    def start_difficulty_text(self):
        """The start difficulty as the start line shows it: the effective value after the block ceiling (the ceiling is
        known once a job exists), with the configured value beside it when they differ."""
        configured = self.args.difficulty if self.fixed_difficulty else self.args.start_difficulty
        effective = min(self.difficulty_ceiling(), max(MIN_DIFFICULTY, configured))
        text = "%g" % effective if self.fixed_difficulty else "vardiff from %g" % effective
        if effective != configured:
            text += " configured=%g" % configured
        return text

    def difficulty_ceiling(self):
        if self.current is None:
            return float("inf")
        # Round down even when the floating-point quotient rounds above the exact block difficulty.
        return math.nextafter(DIFF1 / target_from_bits(self.current.bits), 0.0)

    def set_difficulty(self, conn, difficulty):
        ceiling = self.difficulty_ceiling()
        if difficulty == conn.start_difficulty and difficulty > ceiling:
            log.info("start difficulty capped conn=%d configured=%g effective=%g", conn.id, difficulty, ceiling)
        difficulty = min(ceiling, max(MIN_DIFFICULTY, difficulty))
        if difficulty != conn.difficulty:
            conn.share_times.clear()
        conn.difficulty = difficulty
        conn.last_change = time.monotonic()
        if difficulty == conn.sent_difficulty:
            return  # the miner holds this value already
        conn.sent_difficulty = difficulty
        conn.send({"id": None, "method": "mining.set_difficulty", "params": [difficulty]})

    def send_job(self, conn, job, clean):
        if conn.difficulty > self.difficulty_ceiling() or conn.difficulty < MIN_DIFFICULTY:
            self.set_difficulty(conn, conn.difficulty)
        conn.job_diffs[job.id] = conn.difficulty
        while len(conn.job_diffs) > MAX_JOBS:
            conn.job_diffs.popitem(last=False)
        conn.send({"id": None, "method": "mining.notify", "params": job.notify_params(clean)})

    def reject(self, conn, req_id, job_id, code, reason, detail=""):
        conn.rejected += 1
        self.totals["shares_rejected"] += 1
        log.info("share rejected conn=%d job=%s code=%d reason=%s%s", conn.id, job_id, code, reason,
                 " " + detail if detail else "")
        conn.send({"id": req_id, "result": None, "error": [code, reason, None]})

    def reject_stale(self, conn, req_id, job_id, job):
        """Code 21 for a job that is gone or retired: counted as stale, not as rejected."""
        conn.stale += 1
        self.totals["shares_stale"] += 1
        since = "unknown" if job is None else "%.1f" % (time.monotonic() - job.retired_at)
        log.info("share stale conn=%d job=%s seconds_since_retired=%s", conn.id, job_id, since)
        conn.send({"id": req_id, "result": None, "error": [ERR_STALE, "Job not found (stale)", None]})

    def submit(self, conn, req_id, params):
        if len(params) < 5 or not isinstance(params[1], str):
            raise MalformedRequest()
        if not conn.authorized:
            self.reject(conn, req_id, None, ERR_UNAUTHORIZED, "Unauthorized worker")
            return
        try:
            job_id = params[1]
            e2_hex = params[2]
            extranonce2 = parse_hex(e2_hex, EXTRANONCE2_SIZE)
            ntime_hex = params[3]
            nonce_hex = params[4]
            version_hex = params[5] if len(params) > 5 else None
            ntime = int(parse_hex(ntime_hex, 4).hex(), 16)
            nonce = int(parse_hex(nonce_hex, 4).hex(), 16)
            bits = None if version_hex is None else int(parse_hex(version_hex, 4).hex(), 16)
        except (IndexError, TypeError, ValueError):
            self.reject(conn, req_id, None, ERR_OTHER, "malformed mining.submit")
            return
        with self.lock:
            job = self.jobs.get(job_id)
            if job is None or job.stale:
                self.reject_stale(conn, req_id, job_id, job)
                return
            if job_id not in conn.job_diffs:
                # The job was never sent to this connection: its payout belongs to another miner (MNH-71, contract
                # 3). Counted stale like a job of a retired tip, so no share of this connection can build a block
                # paying another one. reject_stale takes no job here: this job was never retired, it has no age.
                log.info("share conn=%d job=%s not sent to this connection payout=%s", conn.id, job_id,
                         job.payout.hex())
                self.reject_stale(conn, req_id, job_id, None)
                return
            magic_twice = repeats_magic(job.scriptsig_prefix, conn.extranonce1, extranonce2)
            if magic_twice and isinstance(job, FillerJob):
                # MNH-101 r4 (F5): a block with this extranonce2 would be refused by the node (auxpow-magic-twice): refused here.
                # Standalone only: the filler parent is the proof of the share, so a repeated magic voids the whole share (N3).
                self.reject(conn, req_id, job_id, ERR_OTHER, "extranonce2 repeats the merged-mining magic in the parent scriptSig")
                return
            # The parsed values, not the strings: the same share in upper-case hex is the same key.
            key = (job_id, extranonce2, ntime, nonce, bits)
            if key in conn.seen:
                self.reject(conn, req_id, job_id, ERR_DUPLICATE, "Duplicate share")
                return
            ntime_low, ntime_high = job.ntime_range
            if not ntime_low <= ntime <= ntime_high:
                detail = "ntime pinned: time is not mutable in the template" if job.ntime_pinned else ""
                self.reject(conn, req_id, job_id, ERR_OTHER, "ntime out of range", detail)
                return
            if bits is None:
                version = job.version
            elif bits & ~conn.vmask:
                self.reject(conn, req_id, job_id, ERR_OTHER, "version outside negotiated mask",
                            version_detail(bits, conn.vmask, job.version))
                return
            else:
                version = (job.version & ~conn.vmask) | (bits & conn.vmask)
            if (version & job.vbrequired) != job.vbrequired:
                self.reject(conn, req_id, job_id, ERR_OTHER, "required version bits cleared",
                            version_detail(bits, conn.vmask, job.version))
                return
            diff = conn.job_diffs.get(job.id, conn.difficulty)
            judged = judge_share(job, conn.vmask, conn.extranonce1, extranonce2, ntime, nonce, bits, diff)
            is_block, is_aux_block, share_ok = judged.is_block, judged.is_aux_block, judged.share_ok
            if magic_twice:
                # MNH-101.3 (N3): in merged mode a repeated magic voids only the aux proof, which the node refuses
                # (auxpow-magic-twice): no aux submit and no aux block counted. The parent block is valid on the parent chain
                # and goes to submitblock as before; the share is credited as any other share that meets its target.
                is_aux_block = False
            if is_block or is_aux_block:
                # MNH-57.14: the aux chain first, so that a parent template read after the parent's new tip sees the new
                # aux tip too. The share is refused when a node refuses a block it was sent.
                results = []
                if is_aux_block:
                    results.append(self.submit_aux(job, judged.header, judged.coinbase, judged.version))
                if is_block:
                    results.append(self.submit_block(conn, job, judged.header, judged.coinbase))
                if any(result is not None for result in results):
                    self.reject(conn, req_id, job_id, ERR_OTHER, "block rejected by the node")
                    return
                conn.blocks += 1
                share_ok = True
                self.retire_after_block(job.aux["hash"] if self.standalone else None)
            if not share_ok:
                self.reject(conn, req_id, job_id, ERR_LOW_DIFFICULTY, "Low difficulty share")
                return
            self.accept(conn, req_id, job, diff, judged.header, key)

    def accept(self, conn, req_id, job, diff, header, key):
        now = time.monotonic()
        conn.seen.add(key)
        conn.accepted += 1
        conn.accepted_diff += diff
        conn.last_share = now
        self.totals["shares_accepted"] += 1
        hash_hex = dsha256(header)[::-1].hex()
        log.info("share accepted conn=%d worker=%s job=%s diff=%g hash=%s", conn.id, conn.worker, job.id, diff,
                 hash_hex)
        conn.send({"id": req_id, "result": True, "error": None})
        self.vardiff_on_share(conn, self.share_time(conn, now), diff)

    def share_time(self, conn, now):
        """The time vardiff counts an accepted share at: the test hook's stamp for the connection's n-th accepted share
        (MNH_STRATUM_TEST_SHARE_TIMES, the last stamp repeating), else the wall clock."""
        if not self.test_share_times:
            return now
        return self.test_share_times[min(conn.accepted, len(self.test_share_times)) - 1]

    def vardiff_on_share(self, conn, now, diff):
        if self.fixed_difficulty:
            return
        # The ceiling is passed here too, so the step logged below is the target set_difficulty applies.
        result = vardiff_step(conn.share_times, conn.difficulty, diff, now, self.args.share_rate,
                              self.difficulty_ceiling())
        if result is None:
            return
        new, rate = result
        log.info("vardiff conn=%d rate=%.3f/s difficulty %g -> %g", conn.id, rate, conn.difficulty, new)
        self.set_difficulty(conn, new)

    def vardiff_tick(self):
        if self.fixed_difficulty or self.test_share_times:
            return  # the test hook drives the vardiff clock: no wall-clock idle decay under it (MNH-113.2)
        now = time.monotonic()
        idle_limit = max(10.0, 4.0 / self.args.share_rate)
        with self.lock:
            for conn in self.conns.values():
                if not conn.started:
                    continue
                if now - max(conn.last_share or 0.0, conn.last_change) > idle_limit:
                    new = max(MIN_DIFFICULTY, conn.difficulty / 4)
                    log.info("vardiff conn=%d idle: difficulty %g -> %g", conn.id, conn.difficulty, new)
                    self.set_difficulty(conn, new)

    def submit_block(self, conn, job, header, coinbase):
        """Sends a block-solving share to the node; returns None when the node accepted it, else the reason."""
        corrupt = self.fault == "corrupt-coinbase"
        block = job.block(header, coinbase, corrupt)
        hash_hex = dsha256(header)[::-1].hex()
        try:
            result = self.rpc.call("submitblock", [block.hex()], timeout=TEMPLATE_TIMEOUT)
        except (RpcError,) + RPC_ERRORS as e:
            result = "rpc error: %s" % e
        if result is None:
            self.totals["blocks_accepted"] += 1
            log.info("block accepted height=%d hash=%s submitblock=null", job.height, hash_hex)
            return None
        self.totals["blocks_rejected"] += 1
        log.warning("block rejected height=%d hash=%s submitblock=%s", job.height, hash_hex, json.dumps(result))
        return result

    def submit_aux(self, job, header, coinbase, version):
        """Sends the AuxPoW proof of a share that meets the aux target to the aux node (submitauxblock).
        Standalone, the aux node is the Menhir node and the proof is the filler parent; the parent's version
        is checked first with the node's two predicates, so a version the node would refuse is never sent. Returns None when
        the aux node accepted the block, else its reason."""
        aux_hash = job.aux["hash"]
        if self.standalone:
            refusal = auxpow_version_refusal(version, job.aux["chainid"])
            if refusal is not None:
                self.totals["blocks_rejected"] += 1
                log.warning("block refused by the bridge height=%d hash=%s reason=%s", job.aux["height"], aux_hash, refusal)
                return refusal
            proof = filler_proof(coinbase, header)
        else:
            proof = auxpow_proof(job, header, coinbase)
        if self.fault == "corrupt-aux-proof":
            # test hook (MNH_STRATUM_FAULT, MNH-57.14): the first byte of the parent coinbase changes, so its txid and the
            # merkle root no longer match: the aux node must refuse the proof and say why
            proof = bytes([proof[0] ^ 0x01]) + proof[1:]
        elif self.fault == "truncate-aux-proof":
            # test hook (MNH-57.14): the last byte of the proof is missing, so the node cannot deserialize it and the
            # RPC fails (the bridge logs the RPC error and refuses the share)
            proof = proof[:-1]
        try:
            result = self.aux_node.call("submitauxblock", [aux_hash, proof.hex()], timeout=TEMPLATE_TIMEOUT)
        except (RpcError,) + RPC_ERRORS as e:
            result = "rpc error: %s" % e
        counter = "blocks" if self.standalone else "aux_blocks"
        kind = "block" if self.standalone else "aux block"  # standalone: the Menhir block itself (MNH-101 r2)
        if result is None:
            self.totals[counter + "_accepted"] += 1
            log.info("%s accepted height=%d hash=%s submitauxblock=null", kind, job.aux["height"], aux_hash)
            return None
        self.totals[counter + "_rejected"] += 1
        log.warning("%s rejected height=%d hash=%s submitauxblock=%s", kind, job.aux["height"], aux_hash,
                    json.dumps(result))
        return result

    def stats(self):
        now = time.monotonic()
        with self.lock:
            connections = []
            for conn in self.conns.values():
                elapsed = max(now - conn.connected_at, 1e-6)
                connections.append({
                    "id": conn.id,
                    "worker": conn.worker,
                    "payout_address": conn.payout_address,
                    "difficulty": conn.difficulty,
                    "shares_accepted": conn.accepted,
                    "shares_rejected": conn.rejected,
                    "shares_stale": conn.stale,
                    "blocks": conn.blocks,
                    "hashrate_estimate_hs": conn.accepted_diff * 2 ** 32 / elapsed,
                })
            return {"chain": self.chain, "height": self.height, "uptime_s": round(now - self.started, 1),
                    "payout_address": self.payout_address if self.payout_key == self.payout else None,
                    "totals": dict(self.totals), "connections": connections}

    def start_payout_lookup(self, now):
        """Never blocks the caller, the stats ticker: starts one lookup thread when the payout address is not cached for the
        current payout script, no lookup is running and the retry time has come."""
        with self.lock:
            if self.payout_busy or self.payout_key == self.payout or now < self.payout_retry_at:
                return
            self.payout_busy = True
        threading.Thread(target=self.lookup_payout, args=(self.payout,), name="payout", daemon=True).start()

    def lookup_payout(self, script):
        """One decodescript call for script, cached per script. A failure, or an answer without an address, is retried
        1, 2, 4 ... seconds after the failure, at most PAYOUT_BACKOFF_CAP seconds apart. The RPC's own time is not
        counted against the wait: the deadline starts when the failure is known."""
        address = None
        try:
            address = self.rpc.call("decodescript", [script.hex()], timeout=RETRY_SECONDS).get("address")
            if address is None:
                log.warning("node gives no address for the payout script")
        except (RpcError,) + RPC_ERRORS as e:
            log.warning("cannot decode payout address: %s", e)
        finally:
            with self.lock:
                self.payout_busy = False
                if address is None:
                    self.payout_failures += 1
                    self.payout_retry_at = time.monotonic() + min(PAYOUT_BACKOFF_CAP, 2 ** (self.payout_failures - 1))
                else:
                    self.payout_key = script
                    self.payout_address = address
                    self.payout_failures = 0

    def write_stats(self):
        if not self.args.stats_json:
            return
        self.start_payout_lookup(time.monotonic())
        tmp = self.args.stats_json + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.stats(), f, indent=2)
            f.write("\n")
        os.replace(tmp, self.args.stats_json)

    def ticker_loop(self):
        last_write = 0.0
        while True:
            time.sleep(1)
            self.vardiff_tick()
            if time.monotonic() - last_write >= STATS_INTERVAL:
                last_write = time.monotonic()
                self.write_stats()


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Stratum v1 bridge for unmodified SHA-256 miners on Menhir chains.")
    parser.add_argument("--cookie-file", required=True, help="node RPC cookie, e.g. DATADIR/mnhregtest/.cookie")
    parser.add_argument("--rpc-host", default="127.0.0.1")
    parser.add_argument("--rpc-port", type=int, required=True)
    parser.add_argument("--payout-script",
                        help="P2MR scriptPubKey in hex: 52 20 followed by the 32-byte merkle root; with --fixed-payout")
    parser.add_argument("--fixed-payout", action="store_true",
                        help="one payout script for every coinbase, any user name; the default pays each connection "
                             "the address of its own mining.authorize")
    parser.add_argument("--bind", default="127.0.0.1", help="listen address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=3333, help="Stratum port (default 3333, never 47000-47999)")
    parser.add_argument("--max-connections", type=int, default=256, help="maximum open connections (default 256)")
    parser.add_argument("--max-connections-per-ip", type=int, default=8, help="maximum connections per source IP (default 8)")
    parser.add_argument("--handshake-timeout", type=float, default=30, help="handshake deadline in seconds (default 30)")
    parser.add_argument("--idle-timeout", type=float, default=900, help="request idle timeout in seconds (default 900)")
    parser.add_argument("--difficulty", type=float, help="fixed share difficulty for every connection")
    parser.add_argument("--start-difficulty", type=float, default=1.0,
                        help="vardiff starting difficulty when --difficulty is not set (default 1.0)")
    parser.add_argument("--share-rate", type=float, default=0.1,
                        help="vardiff target shares per second per connection (default 0.1, one per 10 s)")
    parser.add_argument("--stats-json", help="write per-connection statistics to this file")
    parser.add_argument("--aux-cookie-file", help="merged mining: cookie of the aux node, a Menhir chain")
    parser.add_argument("--aux-rpc-host", default="127.0.0.1")
    parser.add_argument("--aux-rpc-port", type=int, help="merged mining: RPC port of the aux node")
    parser.add_argument("--aux-address", help="merged mining: the P2MR address on the aux chain that its coinbase pays")
    parser.add_argument("--max-payouts", type=int, default=MAX_PAYOUTS, help=argparse.SUPPRESS)  # tests (#4866)
    return parser.parse_args(argv)


def parse_payout(text):
    try:
        script = bytes.fromhex(text)
    except ValueError:
        raise FatalError("--payout-script is not hex")
    if not is_p2mr(script):
        raise FatalError("--payout-script must be a P2MR scriptPubKey (52 20 + 32 bytes); got %d bytes starting "
                         "with %s. OP_RETURN and every other script type are refused" % (len(script), text[:4]))
    return script


def parse_parent_payout(text):
    """The parent's coinbase script in merged mining. The parent is upstream regtest, so any script but an
    empty one or OP_RETURN is paid; the P2MR rule of parse_payout is the Menhir chain's and applies to --aux-address."""
    try:
        script = bytes.fromhex(text)
    except ValueError:
        raise FatalError("--payout-script is not hex")
    if not script or script[0] == 0x6A:
        raise FatalError("--payout-script of the parent must be a spendable script: empty or OP_RETURN is refused")
    return script


def run(args):
    signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(0))
    if args.fixed_payout != (args.payout_script is not None):
        raise FatalError("--fixed-payout and --payout-script must be given together: the pair keeps the fixed "
                         "payout of every coinbase, per-miner mode needs neither")
    merged = args.aux_cookie_file is not None
    if merged and (args.aux_rpc_port is None or args.aux_address is None or not args.fixed_payout):
        raise FatalError("merged mining needs --aux-cookie-file, --aux-rpc-port, --aux-address and --fixed-payout with "
                         "--payout-script (the parent coinbase pays it)")
    if not merged and (args.aux_rpc_port is not None or args.aux_address is not None):
        raise FatalError("--aux-rpc-port and --aux-address need --aux-cookie-file")
    if args.fixed_payout:
        payout = parse_parent_payout(args.payout_script) if merged else parse_payout(args.payout_script)
    else:
        payout = None
    if args.port in RESERVED_PORTS:
        raise FatalError("port %d is in 47000-47999, reserved for devnets" % args.port)
    if args.max_connections <= 0 or args.max_connections_per_ip <= 0:
        raise FatalError("connection limits must be positive")
    if not all(math.isfinite(x) and x > 0 for x in (args.handshake_timeout, args.idle_timeout)):
        raise FatalError("timeouts must be finite and positive")
    if args.difficulty is not None and args.difficulty <= 0:
        raise FatalError("--difficulty must be positive")
    if args.start_difficulty <= 0 or args.share_rate <= 0:
        raise FatalError("--start-difficulty and --share-rate must be positive")
    if not 1 <= args.max_payouts <= MAX_PAYOUTS:
        raise FatalError("--max-payouts must be between 1 and %d: the node keeps %d aux blocks per tip"
                         % (MAX_PAYOUTS, 2 * MAX_PAYOUTS))
    bridge = Bridge(args, payout)
    bridge.wait_for_chain()
    if payout is not None and not merged:
        bridge.address_of[payout] = bridge.script_address(payout)  # createauxblock takes an address (MNH-101 r2)
    if merged:
        bridge.wait_for_aux_chain()
        log.info("merged mining: aux chain=%s aux_address=%s", bridge.aux_chain, args.aux_address)
    try:
        server = StratumServer((args.bind, args.port), bridge)
    except OSError as e:
        raise FatalError("cannot listen on %s:%d: %s" % (args.bind, args.port, e))
    log.warning("one node per bridge: this bridge must be the only createauxblock client of its node; another client shares "
                "the node's %d aux blocks per tip and a live job's block is then lost (N2; DESIGN.md)",
                NODE_AUX_BLOCKS_PER_TIP)
    bridge.fetch_first_template()  # the start line states the block ceiling: one template before it, if the node has one
    threading.Thread(target=bridge.template_loop, name="templates", daemon=True).start()
    threading.Thread(target=bridge.rebuild_loop, name="rebuild", daemon=True).start()  # MNH-101.3 round 2 (#6121)
    threading.Thread(target=bridge.ticker_loop, name="ticker", daemon=True).start()
    log.info("listening on %s:%d chain=%s mode=%s payout=%s difficulty=%s", args.bind, args.port, bridge.chain,
             "fixed" if payout is not None else "per-miner", payout.hex() if payout is not None else "-",
             bridge.start_difficulty_text())
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        bridge.write_stats()
        server.server_close()
    return 0


def main(argv=None):
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        return run(parse_args(argv))
    except FatalError as e:
        log.error("refusing to start: %s", e)
        return 2


if __name__ == "__main__":
    sys.exit(main())

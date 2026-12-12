#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Stripped block sync behind the witness-prune anchor on mnhregtest.

node0 is an archive node that mines the honest chain: 2,232 blocks (D + 216), a P2MR spend in every block from height 102.
Peers are P2PInterface servers that serve that chain to the node under test (the victim), so that each getdata inventory
type is counted at the serving peer. The victim runs with -witnessprune=2016 and the anchor at the honest tip: the blocks
at heights 1 to 215 have 2,017 or more blocks of work above them and are requested in their stripped form; the others
are requested in full.

Covered: the requested heights and their inventory types; the bytes against a full sync; the UTXO set; the stripped markers
across a restart; the routing to peers without a bit; the refusals (no anchor, an anchor never learned, a minimum chain
work above the chain); notfound from a stripped request; four corrupt stripped copies, each refused, scored, and followed
by a full block from an honest peer; the eclipse variants: the minimum chain work (no block request at all), and a
more-work fork from below the anchor (no stripped request above the fork point, every fork block requested in full and
refused by its signature check, the honest chain kept); condition (c) flipping in flight (the stripped answer discarded
without a score or an invalid mark, the block requested in full); and an unrequested stripped block.
"""

import hashlib
import http.client
import os
import time
from collections import Counter
from decimal import Decimal
from io import BytesIO

from test_framework.blocktools import wrap_with_filler_parent
from test_framework.messages import (
    MSG_WITNESS_FLAG,
    CBlock,
    CBlockHeader,
    CInv,
    COutPoint,
    CTransaction,
    msg_block,
    msg_headers,
    msg_notfound,
    hash256,
    ser_uint256,
    uint256_from_str,
)
from test_framework.authproxy import JSONRPCException
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

NODE_NETWORK = 1 << 0
NODE_WITNESS = 1 << 3
NODE_SIG_ARCHIVE = 1 << 12
NODE_SIG_PRUNED = 1 << 13
MSG_BLOCK = 2
MSG_WITNESS_BLOCK = MSG_BLOCK | MSG_WITNESS_FLAG
MSG_STRIPPED_BLOCK = 6
CInv.typemap[MSG_STRIPPED_BLOCK] = "StrippedBlock"

D = 2016
TIP_HEIGHT = 2232
STRIP_LAST = TIP_HEIGHT - D - 1  # 215: the last height with 2,017 blocks of work above it (h <= TIP_HEIGHT - 2017)
BAD_HEIGHT = 150
# ADR 0010, item 6(d): the full-range corrupt-signature run, a block above STRIP_LAST whose spend has a corrupted signature.
CORRUPT_HEIGHT = 1000
# Eclipse variant 2: the fork above FORK_POINT has 2,018 blocks, two more than the honest chain has above it.
FORK_POINT = 216
FORK_TOP = 2234
# Condition (c) flip: the fork above FLIP_POINT has 2,140 blocks, more than the honest 2,132 above it.
FLIP_POINT = 100
FLIP_TOP = 2240
COMMIT_PREFIX = bytes.fromhex("6a24aa21a9ed")
SEED_A = hashlib.shake_256(b"MNH-19.3 functional key A").digest(72)
CHAIN_ARGS = ["-witnessprune=2016"]


def block_hash_int(block):
    """The hash of block as CInv carries it: the double SHA-256 of its header, read as a uint256."""
    return uint256_from_str(hash256(block._serialize_header()))  # the 80 bytes: serialize() adds an AuxPoW proof


def hash_hex(block):
    return "%064x" % block_hash_int(block)


def block_from_hex(hex_string):
    block = CBlock()
    block.deserialize(BytesIO(bytes.fromhex(hex_string)))
    return block


def tx_copy(tx):
    copy = CTransaction()
    copy.deserialize(BytesIO(tx.serialize_with_witness()))
    return copy


def strip_stack(stack):
    """The stripped form of one P2MR witness stack (src/node/witness_prune.cpp, StripP2MRWitnessStack)."""
    stack = list(stack)
    annex = None
    if len(stack) >= 2 and len(stack[-1]) > 0 and stack[-1][0] == 0x50:
        annex = stack.pop()
    if len(stack) < 2:
        return None
    inputs = [b"" for _ in stack[:-2]]
    out = inputs + [stack[-2], stack[-1]]
    if annex is not None:
        out.append(b"\x50")
    return out


def strip_block(block):
    """A copy of block with the stack inputs of every P2MR spend emptied. Txids, the merkle root and the hash do not change."""
    stripped = block_from_hex(block.serialize(with_witness=True).hex())
    for tx in stripped.vtx[1:]:
        for wit in tx.wit.vtxinwit:
            new = strip_stack(wit.scriptWitness.stack)
            if new is not None:
                wit.scriptWitness.stack = new
    return stripped


def bad_copy(block, kind):
    """The stripped copy of block with one witness-derived fault: the corrupt copy the victim must refuse."""
    bad = strip_block(block)
    wit = bad.vtx[1].wit.vtxinwit[0].scriptWitness
    stack = list(wit.stack)
    if kind == "stack":
        stack[0] = b"\x01"
    elif kind == "annex":
        stack.append(b"\x50\x01")
    elif kind == "control":
        stack[-1] = b"\xc1" + b"\x33" * 32
    elif kind == "leaf":
        stack[-2] = b"\x00"
    else:
        raise AssertionError(kind)
    wit.stack = stack
    return bad


def corrupt_signature(tx):
    """Flip one bit of the signature (the first stack input of the P2MR witness). The element keeps its size."""
    wit = tx.wit.vtxinwit[0].scriptWitness
    stack = list(wit.stack)
    sig = bytearray(stack[0])
    sig[len(sig) // 2] ^= 0x01
    stack[0] = bytes(sig)
    wit.stack = stack


def build_fork(honest, fork_point, top, corrupt_at=None, scriptsig_at=None):
    """Blocks fork_point+1 to top of a branch that shares honest[0..fork_point], returned as {height: block}.

    Block k takes the coinbase of honest block k (heights above TIP_HEIGHT take the tip's coinbase, with no spend) and, from
    height 102 on, the spend of honest block k. That spend takes the coinbase of height k-100, as honest does; above the fork
    point that coinbase is the fork's own, so the spend is re-pointed at its txid. Each spend's signature is corrupted in place,
    the element size kept, so a full fork block fails its signature check. Its witness commitment covers the corrupted copy,
    so the block is not mutated. Times and bits are those of the honest chain (mnhregtest does not retarget); the proof of work
    is solved here."""
    blocks = {}
    coinbase_txid = {}
    prev = block_hash_int(honest[fork_point])
    for k in range(fork_point + 1, top + 1):
        template = honest[min(k, TIP_HEIGHT)]
        coinbase = tx_copy(template.vtx[0])
        spends = []
        if 102 <= k <= TIP_HEIGHT:
            src = k - 100
            spend = tx_copy(template.vtx[1])
            txid = coinbase_txid[src] if src > fork_point else honest[src].vtx[0].txid_int
            spend.vin[0].prevout = COutPoint(txid, 0)
            if scriptsig_at == k:
                spend.vin[0].scriptSig = b"\x01"  # txid-bound: kept by the stripped form
            if corrupt_at is None or k == corrupt_at:
                corrupt_signature(spend)
            spends.append(spend)
        block = CBlock()
        block.nVersion = template.nVersion
        block.hashPrevBlock = prev
        block.nTime = template.nTime if k <= TIP_HEIGHT else honest[TIP_HEIGHT].nTime + (k - TIP_HEIGHT)
        block.nBits = honest[TIP_HEIGHT].nBits
        block.nNonce = 0
        block.vtx = [coinbase] + spends
        reserved = coinbase.wit.vtxinwit[0].scriptWitness.stack[0]
        commit = hash256(ser_uint256(block.calc_witness_merkle_root()) + reserved)
        index = next(i for i, out in enumerate(coinbase.vout) if out.scriptPubKey[:6] == COMMIT_PREFIX)
        coinbase.vout[index].scriptPubKey = COMMIT_PREFIX + commit
        block.hashMerkleRoot = block.calc_merkle_root()
        wrap_with_filler_parent(block)
        coinbase_txid[k] = coinbase.txid_int
        blocks[k] = block
        prev = block_hash_int(block)
    return blocks


def batches(headers, size=2000):
    """Headers of one chain, in messages of at most size headers. A message must be continuous: it never mixes two chains."""
    return [headers[offset:offset + size] for offset in range(0, len(headers), size)]


class ServerPeer(P2PInterface):
    """Serves the honest chain to the node under test. It counts the inventory types it is asked for, by height.

    honest_headers=False sends only fork_headers. fork_blocks ({height: block}) are served for their hashes; stripped
    requests for them are answered notfound. hold_above: stripped requests above that height are held until release().
    headers_upto: the headers sent end at that height (the locator then starts from the genesis, below it).
    """

    def __init__(self, chain, *, stripped=True, notfound_stripped=False, bad=None, serve_blocks=True, honest_headers=True,
                 fork_blocks=None, hold_above=None, serve_upto=None, headers_upto=None):
        super().__init__()
        self.chain = chain
        self.serve_blocks = serve_blocks
        self.honest_headers = honest_headers
        self.by_hash = {block_hash_int(block): height for height, block in enumerate(chain)}
        self.stripped = stripped
        self.notfound_stripped = notfound_stripped
        self.bad = bad
        self.fork_blocks = fork_blocks or {}
        self.fork_by_hash = {block_hash_int(block): height for height, block in self.fork_blocks.items()}
        self.fork_low = min(self.fork_blocks, default=0)
        self.fork_high = max(self.fork_blocks, default=-1)
        self.hold_above = hold_above
        self.serve_upto = serve_upto
        self.headers_upto = headers_upto
        self.held = []
        self.getdata_types = Counter()
        self.stripped_heights = []
        self.stripped_requested = []
        self.full_heights = []
        self.fork_full_heights = []
        self.fork_stripped_requested = []
        self.getheaders_seen = 0

    def on_sendmnhoffer(self, message):
        pass

    def on_getheaders(self, message):
        known = list(message.locator.vHave)
        # Both batches go out at once, so that the node knows the whole chain, and the anchor, before it asks for a block.
        # Each chain starts after the newest hash of the locator that it holds, so that the answers end.
        if self.honest_headers:
            start = 1
            for have in known:
                if have in self.by_hash and (self.headers_upto is None or self.by_hash[have] <= self.headers_upto):
                    start = self.by_hash[have] + 1
                    break
            end = len(self.chain) if self.headers_upto is None else self.headers_upto + 1
            for chunk in batches([CBlockHeader(block) for block in self.chain[start:end]]):
                self.send_without_ping(msg_headers(chunk))
        if self.fork_blocks:
            start = self.fork_low
            for have in known:
                if have in self.fork_by_hash:
                    start = self.fork_by_hash[have] + 1
                    break
            fork_headers = [CBlockHeader(self.fork_blocks[height]) for height in range(start, self.fork_high + 1)]
            for chunk in batches(fork_headers):
                self.send_without_ping(msg_headers(chunk))
        self.getheaders_seen += 1

    def on_getdata(self, message):
        notfound = []
        for inv in message.inv:
            self.getdata_types[inv.type] += 1
            if not self.serve_blocks:
                continue
            height = self.by_hash.get(inv.hash)
            if height is None and inv.hash in self.fork_by_hash:
                fork_height = self.fork_by_hash[inv.hash]
                if inv.type == MSG_STRIPPED_BLOCK:
                    self.fork_stripped_requested.append(fork_height)
                    # The stripped form of the fork, correctly shaped: the attacker serves it when asked (ADR 0010, item 7)
                    self.send_without_ping(msg_block(strip_block(self.fork_blocks[fork_height])))
                else:
                    self.fork_full_heights.append(fork_height)
                    self.send_without_ping(msg_block(self.fork_blocks[fork_height]))
                continue
            if self.serve_upto is not None and height is not None and height > self.serve_upto:
                notfound.append(inv)
                continue
            if inv.type == MSG_STRIPPED_BLOCK and height is not None:
                self.stripped_requested.append(height)
            if height is None:
                notfound.append(inv)
            elif inv.type in (MSG_BLOCK, MSG_WITNESS_BLOCK):
                self.full_heights.append(height)
                self.send_without_ping(msg_block(self.chain[height]))
            elif inv.type == MSG_STRIPPED_BLOCK:
                # Within D of this peer's tip it has no stripped form to give (ADR 0010, item 7)
                if not self.stripped or self.notfound_stripped or TIP_HEIGHT - height <= D:
                    notfound.append(inv)
                    continue
                self.stripped_heights.append(height)
                if self.bad is not None and self.bad[0] == height:
                    msg = msg_block(bad_copy(self.chain[height], self.bad[1]))
                else:
                    msg = msg_block(strip_block(self.chain[height]))
                if self.hold_above is not None and height > self.hold_above:
                    self.held.append((height, msg))
                else:
                    self.send_without_ping(msg)
            else:
                notfound.append(inv)
        if notfound:
            self.send_without_ping(msg_notfound(notfound))

    def release(self):
        """Send the held stripped answers, in the order they were requested."""
        held, self.held, self.hold_above = self.held, [], None
        for _height, msg in held:
            self.send_without_ping(msg)


class WitnessSyncTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 12
        self.extra_args = [[] for _ in range(self.num_nodes)]

    def setup_network(self):
        # The default topology links the nodes in a chain, and the victims would then sync from each other. Here each node is
        # started alone, and it connects only to the serving peers of this test.
        self.setup_nodes()

    def debug_log_lines(self, node, *texts):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            return sum(1 for line in log if all(text in line for text in texts))

    def wait_named(self, predicate, timeout, what):
        """wait_until that names the event it waited for when the timeout passes. A failure raised by the predicate itself
        is passed on unchanged."""
        failed_inside = [False]

        def guarded():
            try:
                return predicate()
            except AssertionError:
                failed_inside[0] = True
                raise
        try:
            self.wait_until(guarded, timeout=timeout)
        except AssertionError as err:
            if failed_inside[0]:
                raise
            raise AssertionError(f"timed out waiting for {what}") from err

    def rpc(self, node, what, call):
        """Run an RPC call. A node that stops answering fails the scenario by name, with the call that failed."""
        try:
            return call()
        except (JSONRPCException, OSError, http.client.HTTPException) as err:
            raise AssertionError(f"{what}: node {node.index} stopped answering RPC: {err!r}") from err

    def wait_tip(self, node, what, timeout=900, invalid_ok=False):
        """Wait until node holds the honest tip. Unless invalid_ok, an invalid tip ends the wait at once, so the assertion names it."""
        def done():
            if node.getbestblockhash() == self.tip:
                return True
            return not invalid_ok and any(tip["status"] == "invalid" for tip in node.getchaintips())
        self.wait_named(done, timeout, f"{what}: the honest tip")
        assert node.getbestblockhash() == self.tip, f"{what}: the tip is {node.getbestblockhash()}, not the honest tip; tips {node.getchaintips()}"

    def build_chain(self, node):
        key = node.createslhdsakey(SEED_A.hex())
        self.generatetoaddress(node, 101, key["address"], sync_fun=self.no_op)
        for height in range(102, TIP_HEIGHT + 1):
            source = node.getblock(node.getblockhash(height - 100), 2)
            coinbase = source["tx"][0]
            amount = Decimal(str(coinbase["vout"][0]["value"]))
            prev = {
                "txid": coinbase["txid"],
                "vout": 0,
                "scriptPubKey": coinbase["vout"][0]["scriptPubKey"]["hex"],
                "amount": float(amount),
            }
            raw = node.createrawtransaction([{"txid": prev["txid"], "vout": 0}], [{key["address"]: str(amount - Decimal("0.001"))}])
            signed = node.signrawtransactionwithkey(raw, [f"slh:{key['seckey']}"], [prev])
            assert signed["complete"], signed
            node.sendrawtransaction(signed["hex"])
            self.generatetoaddress(node, 1, key["address"], sync_fun=self.no_op)
        assert_equal(node.getblockcount(), TIP_HEIGHT)

    def fetch_chain(self, node):
        return [block_from_hex(node.getblock(node.getblockhash(h), 0)) for h in range(TIP_HEIGHT + 1)]

    def headers_first(self, node, chain=None):
        """Connect a peer that serves headers only, and wait until the node knows the whole chain. Only then does it ask for a block,
        so that the anchor and the depth of every block are known when each request is made. The header peer is then disconnected:
        the requests it received are dropped with it."""
        headers_peer = ServerPeer(chain or self.chain_blocks, serve_blocks=False)
        node.add_p2p_connection(headers_peer, services=NODE_NETWORK | NODE_WITNESS)
        self.wait_until(lambda: node.getblockchaininfo()["headers"] == TIP_HEIGHT, timeout=300)
        headers_peer.peer_disconnect()
        self.wait_until(lambda: not headers_peer.is_connected, timeout=60)

    def wipe(self, idx, args):
        """Start node idx from an empty chain: its blocks and index are removed, its configuration is kept."""
        node = self.nodes[idx]
        self.stop_node(idx)
        chain_dir = os.path.join(node.datadir_path, "mnhregtest")
        if os.path.isdir(chain_dir):
            self.cleanup_folder(chain_dir)
        self.start_node(idx, extra_args=args)
        return node

    def sync_victim(self, idx, args, peers, timeout=900):
        """Restart node idx with args, learn the headers, connect the peers (a list of (ServerPeer, services)), and wait for the honest tip."""
        node = self.nodes[idx]
        self.restart_node(idx, args)
        self.headers_first(node)
        for peer, services in peers:
            node.add_p2p_connection(peer, services=services)
        self.wait_tip(node, f"node {idx} sync", timeout)
        return node

    def assert_no_block_requests(self, node, peer, what, height=0):
        """Wait until the node has processed the header response of peer: the pong of a ping sent after the headers comes only
        once they are processed. Then observe for 10 s with the peer connected: no block request of any type, and no new block."""
        self.wait_named(lambda: peer.getheaders_seen >= 1, 120, f"{what}: the header request")
        peer.sync_with_ping()
        time.sleep(10)
        assert peer.is_connected, f"{what}: the peer was disconnected"
        requests = sum(peer.getdata_types.values())
        assert requests == 0, f"{what}: {requests} block requests after the header response"
        assert node.getblockcount() == height, f"{what}: the height is {node.getblockcount()}, not {height}"

    def check_markers(self, node, what, top=TIP_HEIGHT):
        """Item 6(c): every stored entry at or below the stripped boundary carries the stripped marker, every entry above it does not."""
        for height in range(1, top + 1):
            marked = "stripped" in node.getblockheader(node.getblockhash(height))
            assert marked == (height <= STRIP_LAST), f"{what}: height {height} has stripped={marked}"

    def stored_above_tip(self, chain, anchor_args, bits_archive):
        """Item 3(a): stripped records stored above the tip, and a restart with a minimum chain work above the best header. The tip is
        rolled back with invalidateblock, which leaves the records above it stored and unconnected. The minimum chain work is set before
        the flags are reset: reconsiderblock runs ActivateBestChain under that minimum, and it must connect no stripped record. Below the
        minimum no block is requested (ADR 0010, item 1), so this scenario checks no request rather than a full request."""
        node = self.wipe(6, anchor_args)
        self.headers_first(node)
        node.add_p2p_connection(ServerPeer(chain), services=bits_archive)
        self.wait_tip(node, "stored above the tip: the honest sync")
        stored = hash_hex(chain[101])
        node.invalidateblock(stored)
        assert_equal(node.getblockcount(), 100)
        assert "stripped" in node.getblockheader(stored)
        chainwork = int(self.nodes[0].getblockchaininfo()["chainwork"], 16)
        self.restart_node(6, anchor_args + [f"-minimumchainwork={format(chainwork + 1, '064x')}"])
        assert_equal(node.getblockcount(), 100)
        assert "stripped" in node.getblockheader(stored)
        peer = ServerPeer(chain)
        node.add_p2p_connection(peer, services=bits_archive)
        self.assert_no_block_requests(node, peer, "stored above the tip under a minimum chain work", height=100)
        node.reconsiderblock(stored)
        time.sleep(5)
        assert node.getblockcount() == 100, f"a stripped record above the tip was connected under a minimum chain work: height {node.getblockcount()}"
        assert_equal(node.getbestblockhash(), hash_hex(chain[100]))
        assert all(tip["status"] != "invalid" for tip in node.getchaintips()), node.getchaintips()
        assert "stripped" in node.getblockheader(stored)
        assert_equal(sum(peer.getdata_types.values()), 0)
        # Lifted: the same records are connectable, and the honest tip follows.
        self.restart_node(6, anchor_args)
        node.add_p2p_connection(ServerPeer(chain), services=bits_archive)
        self.wait_tip(node, "stored above the tip: the honest tip once the minimum chain work is lifted")

    def stored_off_best_header(self, chain, anchor_args, bits_archive):
        """Item 3(b). The parent links are immutable, so an ancestor of the anchor stays one. The reachable form of "a reorg moves the
        best header so that a stored stripped block stops qualifying" is condition (c) of ADR 0010, item 1: the best header moves to a
        fork from FLIP_POINT with more work, while the honest blocks from 102 to 215 are stored stripped above the rolled-back tip. For
        them (c) fails, so they are not connected, and the fork's blocks are requested in full. Block 101 is common to both branches (it
        has no spend), so the rollback starts at 102, the first block that differs."""
        node = self.wipe(5, anchor_args)
        self.headers_first(node)
        node.add_p2p_connection(ServerPeer(chain), services=bits_archive)
        self.wait_tip(node, "stored off the best header: the honest sync")
        first_fork_height = FLIP_POINT + 2
        node.invalidateblock(hash_hex(chain[first_fork_height]))
        assert_equal(node.getblockcount(), first_fork_height - 1)
        fork = build_fork(chain, FLIP_POINT, FLIP_TOP)
        flip_peer = ServerPeer(chain, honest_headers=False, fork_blocks=fork, serve_blocks=False)
        node.add_p2p_connection(flip_peer, services=bits_archive)
        self.wait_named(lambda: node.getblockchaininfo()["headers"] == FLIP_TOP, 300, "the fork headers to become the best header chain")
        node.reconsiderblock(hash_hex(chain[first_fork_height]))
        time.sleep(5)
        assert node.getblockcount() == first_fork_height - 1, f"a stripped record off the best header was connected: height {node.getblockcount()}"
        assert_equal(node.getbestblockhash(), hash_hex(chain[first_fork_height - 1]))
        assert all(tip["status"] != "invalid" for tip in node.getchaintips()), node.getchaintips()
        assert "stripped" in node.getblockheader(hash_hex(chain[first_fork_height]))
        self.wait_named(lambda: flip_peer.getdata_types[MSG_WITNESS_BLOCK] > 0, 300, "the fork blocks to be requested in full")
        assert_equal(flip_peer.getdata_types[MSG_STRIPPED_BLOCK], 0)
        assert flip_peer.is_connected, "the fork peer was disconnected"
        assert_equal(node.getblockcount(), first_fork_height - 1)

    def direct_fetch(self, chain, anchor_args, bits_archive):
        """Coverage of HeadersDirectFetchBlocks (ADR 0010, item 2). A first peer serves blocks up to 200 and is then dropped. A second
        peer sends the headers 201 to 216, which lie just above the active tip 200 and are not active: 201 to 215 are stripped eligible
        and are asked stripped, 216 is two weeks below the best header and is asked in full."""
        node = self.wipe(3, anchor_args)
        self.headers_first(node)
        first = ServerPeer(chain, serve_upto=200)
        node.add_p2p_connection(first, services=bits_archive)
        self.wait_named(lambda: node.getblockcount() == 200, 600, "the tip at 200 from the first peer")
        first.peer_disconnect()
        self.wait_named(lambda: not first.is_connected, 60, "the first peer to disconnect")
        second = ServerPeer(chain, honest_headers=False)
        node.add_p2p_connection(second, services=bits_archive)
        second.send_without_ping(msg_headers([CBlockHeader(chain[height]) for height in range(201, 217)]))
        self.wait_named(lambda: set(range(201, 216)) <= set(second.stripped_requested) and 216 in second.full_heights, 300,
                        "the direct fetch of 201 to 216")
        assert all(height <= STRIP_LAST for height in second.stripped_requested), second.stripped_requested
        self.wait_named(lambda: node.getblockcount() >= 216, 300, "the tip to pass 216")

    def txid_bound_fault(self, chain, bits_archive):
        """Item 7 (a non-witness fault) and item 8 (validation.cpp 2421-2423): the anchored chain carries, at BAD_HEIGHT, a P2MR spend
        with a non-empty scriptSig. The scriptSig is txid-bound, so the stripped copy keeps it: the copy is refused as a consensus fault
        (bad-witness-scriptsig), not as mutated, the block is marked invalid with its descendants, and the blocks below keep their form."""
        fault = build_fork(chain, BAD_HEIGHT - 1, TIP_HEIGHT, corrupt_at=-1, scriptsig_at=BAD_HEIGHT)
        bad_chain = chain[:BAD_HEIGHT] + [fault[height] for height in range(BAD_HEIGHT, TIP_HEIGHT + 1)]
        fault_hex = hash_hex(bad_chain[BAD_HEIGHT])
        args = [CHAIN_ARGS[0], f"-witnesspruneanchor={hash_hex(bad_chain[TIP_HEIGHT])}", "-debug=validation"]
        node = self.wipe(10, args)
        self.headers_first(node, bad_chain)
        node.add_p2p_connection(ServerPeer(bad_chain), services=bits_archive)
        self.wait_named(lambda: any(tip["status"] == "invalid" for tip in node.getchaintips()), 900, "the block with the scriptSig to be refused")
        assert_equal(node.getblockcount(), BAD_HEIGHT - 1)
        assert self.debug_log_lines(node, fault_hex, "bad-witness-scriptsig") >= 1, "the stripped copy was not refused as a consensus fault"
        assert self.debug_log_lines(node, fault_hex, "mutated") == 0, "the scriptSig fault was reported as mutated"
        tips = {tip["hash"]: tip["status"] for tip in node.getchaintips()}
        assert tips.get(hash_hex(bad_chain[TIP_HEIGHT])) == "invalid", tips
        self.check_markers(node, "txid-bound fault", top=BAD_HEIGHT - 1)

    def corrupt_signature_run(self, chain, bits_archive):
        """Item 6(d), the full-range corrupt-signature run. The anchor is the tip of an archive chain whose block CORRUPT_HEIGHT, above
        STRIP_LAST, carries a spend with a corrupted signature (element size kept, witness commitment covering the copy: not mutated).
        The node refuses that block by its script check, keeps the tip below it and marks it and its descendants invalid, and the blocks
        below it keep their stored forms."""
        fork = build_fork(chain, CORRUPT_HEIGHT - 1, TIP_HEIGHT, corrupt_at=CORRUPT_HEIGHT)
        bad_chain = chain[:CORRUPT_HEIGHT] + [fork[height] for height in range(CORRUPT_HEIGHT, TIP_HEIGHT + 1)]
        corrupt_hex = hash_hex(bad_chain[CORRUPT_HEIGHT])
        args = [CHAIN_ARGS[0], f"-witnesspruneanchor={hash_hex(bad_chain[TIP_HEIGHT])}", "-debug=validation"]
        node = self.wipe(9, args)
        self.headers_first(node, bad_chain)
        node.add_p2p_connection(ServerPeer(bad_chain), services=bits_archive)
        self.wait_named(lambda: any(tip["status"] == "invalid" for tip in node.getchaintips()), 900, "the corrupt block to be refused")
        assert_equal(node.getblockcount(), CORRUPT_HEIGHT - 1)
        assert self.debug_log_lines(node, corrupt_hex, "block-script-verify-flag-failed") >= 1, "the corrupt block was not refused by its signature check"
        assert self.debug_log_lines(node, corrupt_hex, "mutated") == 0, "the corrupt block was reported as mutated"
        tips = {tip["hash"]: tip["status"] for tip in node.getchaintips()}
        assert tips.get(hash_hex(bad_chain[TIP_HEIGHT])) == "invalid", tips
        self.check_markers(node, "corrupt-signature run", top=CORRUPT_HEIGHT - 1)

    def eclipse_fork(self, chain, anchor_args, bits_archive):
        """Eclipse, variant 2 (.6): the attacker replays the honest chain, anchor included, then a fork from FORK_POINT with
        more work. Above the fork point no block is requested stripped, every fork block is requested in full and refused by its
        signature check (a script failure, not a mutated block), the attacker is scored, and the honest chain completes."""
        fork = build_fork(chain, FORK_POINT, FORK_TOP)
        attacker = ServerPeer(chain, fork_blocks=fork)
        fork_hashes = {hash_hex(block) for block in fork.values()}
        node = self.wipe(4, anchor_args)
        # Both stripped bits: the attacker is a peer that a stripped request can reach (ADR 0010, item 2).
        node.add_p2p_connection(attacker, services=bits_archive | NODE_SIG_PRUNED)
        tips_seen = set()

        def watch():
            # The tip is sampled until the attacker is scored: it never moves onto the fork.
            tips_seen.add(node.getbestblockhash())
            return not attacker.is_connected
        self.wait_named(watch, 900, "the attacker to be scored for the fork's failing signature check")
        assert not tips_seen & fork_hashes, "the victim's tip was on the fork"
        above = [h for h in attacker.stripped_requested if h > FORK_POINT] + attacker.fork_stripped_requested
        assert not above, f"a stripped request above the fork point: {above}"
        assert FORK_POINT + 1 in attacker.fork_full_heights, "the first fork block was not requested in full"
        fork_first = hash_hex(fork[FORK_POINT + 1])
        fork_tip = hash_hex(fork[FORK_TOP])
        # Every fork block the victim requested in full is refused by its signature check, not as mutated.
        # The first fork block is refused by its signature check. A later fork block that was requested before that refusal arrives
        # after its parent is invalid: its scripts never run, and it never becomes active.
        for height in attacker.fork_full_heights:
            fork_hex = hash_hex(fork[height])
            assert self.debug_log_lines(node, fork_hex, "mutated") == 0, f"fork block {height} was reported as mutated"
            if height == FORK_POINT + 1:
                assert self.debug_log_lines(node, fork_hex, "block-script-verify-flag-failed") >= 1, "the first fork block was not refused by its signature check"
                continue
            # Stored at most (it may arrive before the refusal), never connected: it is not in the active chain.
            assert node.getblockheader(fork_hex)["confirmations"] < 0, f"fork block {height} is in the active chain"
        tips = {tip["hash"]: tip["status"] for tip in node.getchaintips()}
        assert tips.get(fork_tip) in ("invalid", "headers-only"), f"the fork tip is {tips.get(fork_tip)}"
        assert node.getbestblockhash() != fork_tip
        honest = ServerPeer(chain)
        node.add_p2p_connection(honest, services=bits_archive)
        self.wait_tip(node, "eclipse variant 2: the honest chain after the fork", invalid_ok=True)
        assert all(tip["status"] != "invalid" or tip["hash"] == fork_tip or tip["hash"] == fork_first for tip in node.getchaintips())

    def flip_in_flight(self, chain, anchor_args, bits_archive):
        """Condition (c) flips in flight (ADR 0010, item 4): a fork from FLIP_POINT with more work becomes the best header while the
        stripped answers above FLIP_POINT are still in flight. Each answer is discarded, with no score and no invalid mark, and the
        block is requested in full, because the predicate no longer holds for it."""
        fork = build_fork(chain, FLIP_POINT, FLIP_TOP)
        node = self.wipe(3, anchor_args + ["-debug=net"])
        # Block FLIP_POINT+1 is the same block on both branches (no spend in it), so the first block that differs is FLIP_POINT+2.
        honest = ServerPeer(chain, hold_above=FLIP_POINT + 1)
        node.add_p2p_connection(honest, services=bits_archive)
        self.wait_named(lambda: any(height > FLIP_POINT + 1 for height, _ in honest.held), 300, "a stripped request above the flip point to be held")
        held_heights = sorted(height for height, _ in honest.held)
        flip_peer = ServerPeer(chain, honest_headers=False, fork_blocks=fork, serve_blocks=False)
        node.add_p2p_connection(flip_peer, services=bits_archive)
        self.wait_named(lambda: node.getblockchaininfo()["headers"] == FLIP_TOP, 300, "the fork headers to become the best header chain")
        flip_peer.peer_disconnect()
        honest.release()
        probe = "%064x" % block_hash_int(chain[held_heights[0]])
        def probe_stripped():
            return "stripped" in self.rpc(node, "flip: getblockheader of the held block", lambda: node.getblockheader(probe))
        self.wait_named(lambda: self.debug_log_lines(node, "no longer meets the witness-prune conditions") >= 1 or probe_stripped(),
                        300, "the flipped stripped answer to be discarded")
        assert not probe_stripped(), "a stripped copy that no longer meets the conditions was stored"
        assert honest.is_connected, "the peer was scored for an answer the node discards"
        assert all(tip["status"] != "invalid" for tip in node.getchaintips()), node.getchaintips()
        assert set(held_heights) <= set(honest.stripped_requested), "the flipped heights were not requested stripped first"
        self.wait_named(lambda: set(held_heights) <= set(honest.full_heights), 600, "the flipped heights to be requested in full")
        assert node.getbestblockhash() != "%064x" % block_hash_int(fork[FLIP_TOP])
        self.wait_tip(node, "flip in flight: the honest chain after the discards")

    def notfound_scenario(self, chain, anchor_args, bits_pruned, bits_archive):
        self.log.info("notfound: a peer that answers notfound to every stripped request is neither scored nor disconnected")
        quiet = ServerPeer(chain, notfound_stripped=True)
        honest = ServerPeer(chain)
        # The archive peer is connected first: a block the quiet peer answers notfound goes to it, and never in full to the quiet peer.
        victim7 = self.sync_victim(7, anchor_args, [(honest, bits_archive), (quiet, bits_pruned)])
        assert quiet.is_connected
        assert quiet.getdata_types[MSG_STRIPPED_BLOCK] > 0
        assert_equal(victim7.getbestblockhash(), self.tip)
        notfound_heights = set(quiet.stripped_requested)
        assert notfound_heights, "the quiet peer was never asked stripped"
        # Review r3 (decision #5898): the in-flight budget of the next candidate is counted. A block the quiet peer answered notfound goes
        # to the candidate stripped while the candidate has room; when the candidate's budget is full, the block goes in full to the quiet
        # peer, so that no block waits for a peer that is busy. Which of the two depends on the order of the answers, so the test asserts
        # what holds at the tip: the candidate served some blocks stripped, and each block the quiet peer answered notfound was served by
        # one of the two, in full by the quiet peer when the candidate did not take it.
        assert honest.stripped_heights, "the next candidate was never asked stripped"
        assert notfound_heights - set(honest.stripped_heights) <= set(quiet.full_heights), "a block the quiet peer answered notfound was neither asked stripped from the next candidate nor requested in full from it"

    def bad_copies_scenario(self, chain, anchor_args, bits_archive):
        self.log.info("Bad stripped copies: refused, the peer is scored, the hash is not invalid, the full block follows")
        for idx, kind in zip((8, 9, 10, 11), ("stack", "annex", "control", "leaf")):
            node = self.wipe(idx, anchor_args)
            self.headers_first(node)
            liar = ServerPeer(chain, bad=(BAD_HEIGHT, kind))
            node.add_p2p_connection(liar, services=bits_archive)
            self.wait_named(lambda: not liar.is_connected or node.getblockcount() >= BAD_HEIGHT, 300,
                            f"{kind}: the serving peer to be disconnected or the copy refused")
            assert node.getblockcount() < BAD_HEIGHT, f"{kind}: the bad stripped copy at height {BAD_HEIGHT} was accepted"
            assert not liar.is_connected, f"{kind}: the serving peer was not scored"
            assert all(tip["status"] != "invalid" for tip in node.getchaintips()), (kind, node.getchaintips())
            honest_full = ServerPeer(chain)
            node.add_p2p_connection(honest_full, services=bits_archive)
            self.wait_tip(node, f"{kind}: the full block after the refused copy")
            assert BAD_HEIGHT in honest_full.full_heights, kind
            assert BAD_HEIGHT not in honest_full.stripped_heights, kind
            assert all(tip["status"] != "invalid" for tip in node.getchaintips()), kind

    def unrequested_scenario(self, chain, anchor_args, bits_archive):
        self.log.info("Unrequested: a stripped block that no peer was asked for is neither stored nor connected; its sender is scored")
        node = self.wipe(5, anchor_args)
        self.headers_first(node)
        bad_hex = "%064x" % block_hash_int(chain[BAD_HEIGHT])
        unrequested = ServerPeer(chain, serve_blocks=False)
        node.add_p2p_connection(unrequested, services=bits_archive)
        unrequested.send_without_ping(msg_block(strip_block(chain[BAD_HEIGHT])))
        self.wait_named(lambda: not unrequested.is_connected, 300, "the sender of the unrequested stripped block to be disconnected")
        assert "stripped" not in node.getblockheader(bad_hex)
        try:
            node.getblock(bad_hex, 0)
        except JSONRPCException:
            pass
        else:
            raise AssertionError("an unrequested stripped block was stored")
        assert all(tip["status"] != "invalid" for tip in node.getchaintips())
        honest_after = ServerPeer(chain)
        node.add_p2p_connection(honest_after, services=bits_archive)
        self.wait_tip(node, "unrequested: the full block after the refusal")
        assert BAD_HEIGHT in honest_after.full_heights, "the copy requested after an unrequested stripped block is not the full block"
        assert BAD_HEIGHT not in honest_after.stripped_heights
        assert all(tip["status"] != "invalid" for tip in node.getchaintips())


    def minimum_work_refusals(self, chain, bits_archive):
        """Item 1 (refusal 4) and item 2: with a minimum chain work above the chain no block is requested, and an attacker that advertises
        both bits gets none either. Each case waits until the header response is processed, then observes 10 s (assert_no_block_requests)."""
        node0 = self.nodes[0]
        self.log.info("Refused: a minimum chain work above the chain means no block request of any type")
        chainwork = int(node0.getblockchaininfo()["chainwork"], 16)
        min_work = format(chainwork + 1, "064x")
        high = ServerPeer(chain)
        self.restart_node(6, ["-witnessprune=2016", f"-witnesspruneanchor={self.tip}", f"-minimumchainwork={min_work}"])
        self.nodes[6].add_p2p_connection(high, services=bits_archive)
        self.assert_no_block_requests(self.nodes[6], high, "refused: a minimum chain work above the chain")

        self.log.info("Eclipse, variant 1: the same minimum chain work, with an attacker that advertises both bits (node 6 again)")
        attacker = ServerPeer(chain, stripped=True)
        self.restart_node(6, ["-witnessprune=2016", f"-witnesspruneanchor={self.tip}", f"-minimumchainwork={min_work}"])
        self.nodes[6].add_p2p_connection(attacker, services=bits_archive | NODE_SIG_PRUNED)
        self.assert_no_block_requests(self.nodes[6], attacker, "eclipse variant 1")


    def idle_peer_stall(self, chain, anchor_args, bits_archive, bits_pruned):
        """Item 1(a), the reviewer's stall (review r2, HIGH 1). A NODE_SIG_PRUNED peer answers notfound to every stripped request,
        and an inbound NODE_SIG_ARCHIVE peer announces no headers, so it is never a download candidate. The notfound peer gets the
        blocks in full, the victim reaches the tip, and the idle peer stays connected (ADR 0010, item 3)."""
        node = self.wipe(3, anchor_args)
        self.headers_first(node)
        idle = ServerPeer(chain, honest_headers=False, serve_blocks=False)
        node.add_p2p_connection(idle, services=bits_archive)
        quiet = ServerPeer(chain, notfound_stripped=True)
        node.add_p2p_connection(quiet, services=bits_pruned)
        self.wait_tip(node, "idle peer stall: the honest tip from the notfound peer", timeout=300)
        assert idle.is_connected, "the idle peer was disconnected"
        assert quiet.is_connected, "the notfound peer was disconnected"
        assert quiet.getdata_types[MSG_STRIPPED_BLOCK] > 0, "the notfound peer was never asked stripped"
        assert [h for h in quiet.full_heights if h <= STRIP_LAST], "no full request reached the notfound peer"
        assert sum(idle.getdata_types.values()) == 0, "the idle peer was asked for a block"

    def ibd_inbound_bit_peer(self, chain, anchor_args, bits_archive, bits_pruned):
        """Item 1(b). The victim is in initial block download, with a preferred outbound peer that answers notfound to every stripped
        request and an inbound bit peer that announces no headers. The inbound peer is never a download candidate, so the block must
        go out in full to the outbound peer: the victim reaches the tip, and the inbound peer is not disconnected."""
        node = self.wipe(4, anchor_args)
        # The test peer listens on the P2P port of node MAX_NODES - (p2p_idx + 1), here node 1, which must not run: a node
        # running there keeps the listener from binding. Node 1 is not used after the start of this test.
        self.stop_node(1)
        outbound = ServerPeer(chain, notfound_stripped=True)
        node.add_outbound_p2p_connection(outbound, p2p_idx=10, services=bits_pruned)
        inbound = ServerPeer(chain, honest_headers=False, serve_blocks=False)
        node.add_p2p_connection(inbound, services=bits_archive)
        self.wait_tip(node, "IBD with a preferred outbound notfound peer and an idle inbound bit peer: the honest tip", timeout=300)
        assert inbound.is_connected, "the inbound bit peer was disconnected"
        assert outbound.is_connected, "the preferred outbound peer was disconnected"
        assert outbound.getdata_types[MSG_STRIPPED_BLOCK] > 0, "the outbound peer was never asked stripped"
        assert [h for h in outbound.full_heights if h <= STRIP_LAST], "no full request reached the outbound notfound peer"
        assert sum(inbound.getdata_types.values()) == 0, "the inbound peer without headers was asked for a block"

    def unrequested_bad_full_body(self, chain, anchor_args, bits_archive):
        """Item 2 (review r2, LOW 3). An unrequested full block with a corrupt P2MR signature fails the witness commitment, but it is not
        a stripped form: it must not turn the download of its block into a full one. The copy requested next is stripped."""
        node = self.wipe(5, anchor_args)
        self.headers_first(node)
        bad = block_from_hex(chain[BAD_HEIGHT].serialize(with_witness=True).hex())
        corrupt_signature(bad.vtx[1])
        assert hash_hex(bad) == hash_hex(chain[BAD_HEIGHT]), "the corrupted block must keep its hash"
        unrequested = ServerPeer(chain, serve_blocks=False)
        node.add_p2p_connection(unrequested, services=bits_archive)
        unrequested.send_without_ping(msg_block(bad))
        self.wait_named(lambda: not unrequested.is_connected, 300, "the sender of the unrequested bad full block to be disconnected")
        honest_after = ServerPeer(chain)
        node.add_p2p_connection(honest_after, services=bits_archive)
        self.wait_tip(node, "after an unrequested full block with a bad witness: the honest tip", timeout=600)
        assert BAD_HEIGHT in honest_after.stripped_heights, "after a bad full body the block was not requested stripped"
        assert BAD_HEIGHT not in honest_after.full_heights, "after a bad full body the block was requested in full"

    def budget_scenario(self, chain, anchor_args, bits_archive, bits_pruned):
        """Item 2 (review r3, MEDIUM; decision). The archive peer holds every stripped answer: its in-flight budget is full, and it
        never answers. The pruned peer answers notfound to every stripped request. The fallback counts the budget of the archive peer,
        so the blocks go to the pruned peer in full, and the victim reaches the tip within 60 s. Without the count the skip waits for the
        archive peer, which is never going to answer, until its block-download timeout (about 600 s)."""
        node = self.wipe(3, anchor_args)
        self.headers_first(node)
        holder = ServerPeer(chain, hold_above=0)
        node.add_p2p_connection(holder, services=bits_archive)
        quiet = ServerPeer(chain, notfound_stripped=True)
        node.add_p2p_connection(quiet, services=bits_pruned)
        self.wait_tip(node, "budget: the honest tip with a full-budget archive peer and a notfound peer", timeout=60)
        assert quiet.is_connected, "the notfound peer was disconnected"
        assert [h for h in quiet.full_heights if h <= STRIP_LAST], "no full request reached the notfound peer"

    def garbage_scenario(self, chain, anchor_args, bits_archive):
        """Item 3 (review r3, LOW 3, as written in r2). The real header of BAD_HEIGHT over a body with the stripped shape that is not the
        stripped form of that block: one transaction is the stripped transaction of the next block, so the merkle root does not match
        the header. The sender is scored; the body does not make the next copy full, and the block is requested stripped."""
        node = self.wipe(5, anchor_args)
        self.headers_first(node)
        bad = strip_block(chain[BAD_HEIGHT])
        bad.vtx[1] = strip_block(chain[BAD_HEIGHT + 1]).vtx[1]
        assert hash_hex(bad) == hash_hex(chain[BAD_HEIGHT]), "the garbage body must keep the header's hash"
        sender = ServerPeer(chain, serve_blocks=False)
        node.add_p2p_connection(sender, services=bits_archive)
        sender.send_without_ping(msg_block(bad))
        self.wait_named(lambda: not sender.is_connected, 300, "the sender of the garbage body to be disconnected")
        honest_after = ServerPeer(chain)
        node.add_p2p_connection(honest_after, services=bits_archive)
        self.wait_tip(node, "after a garbage stripped-shaped body: the honest tip", timeout=600)
        assert BAD_HEIGHT in honest_after.stripped_heights, "after a garbage stripped-shaped body the block was not requested stripped"
        assert BAD_HEIGHT not in honest_after.full_heights, "after a garbage stripped-shaped body the block was requested in full"

    def headers_below_notfound(self, chain, anchor_args, bits_archive, bits_pruned):
        """Item 4, mutant MC (review r3, LOW 4): the best-known-block clause of CanFetchStrippedNow. The archive peer announces headers up
        to height 100 only, below the blocks that the notfound peer answers above it. It is no alternative for those blocks: without the
        clause it would be one, it is never asked for them, and the victim waits for a peer that cannot give them. The notfound peer gets
        the blocks above 100 in full."""
        headers_below = 100
        node = self.wipe(6, anchor_args)
        self.headers_first(node)
        short = ServerPeer(chain, headers_upto=headers_below)
        node.add_p2p_connection(short, services=bits_archive)
        quiet = ServerPeer(chain, notfound_stripped=True)
        node.add_p2p_connection(quiet, services=bits_pruned)
        self.wait_tip(node, "headers below the notfound block: the honest tip", timeout=300)
        assert quiet.is_connected, "the notfound peer was disconnected"
        assert BAD_HEIGHT in quiet.full_heights, "the block above the short peer's headers was not requested in full from the notfound peer"
        beyond = [h for h in short.stripped_requested + short.full_heights if h > headers_below]
        assert not beyond, f"the short peer was asked for blocks above its headers: {beyond}"

    def ibd_full_headers_inbound(self, chain, anchor_args, bits_archive, bits_pruned):
        """Item 4 (review r3, LOW 4). In initial block download, an inbound bit peer with the full headers, which never answers, is next to
        a preferred outbound peer that answers notfound to every stripped request. The inbound peer's budget fills, and then it is no
        alternative: the outbound peer's blocks go in full, and the victim reaches the tip. Without the budget criterion the sync waits
        for the inbound peer (the budget case of item 2 in initial block download). This scenario does not kill mutant MA, the IBD
        clause of CanFetchStrippedNow: ibd_blocks_in_flight_holder kills it."""
        node = self.wipe(4, anchor_args)
        # The test peer listens on the P2P port of node MAX_NODES - (p2p_idx + 1), here node 1, which must not run.
        if self.nodes[1].running:
            self.stop_node(1)
        outbound = ServerPeer(chain, notfound_stripped=True)
        node.add_outbound_p2p_connection(outbound, p2p_idx=10, services=bits_pruned)
        inbound = ServerPeer(chain, serve_blocks=False)
        node.add_p2p_connection(inbound, services=bits_archive)
        self.wait_tip(node, "IBD with a preferred outbound notfound peer and an inbound bit peer with the full headers: the honest tip", timeout=300)
        assert outbound.is_connected, "the preferred outbound peer was disconnected"
        assert [h for h in outbound.full_heights if h <= STRIP_LAST], "no full request reached the outbound notfound peer"

    def ibd_blocks_in_flight_holder(self, chain, anchor_args, bits_archive, bits_pruned):
        """ (review r4, LOW 2, mutant MA). In initial block download, a preferred outbound peer without bits announces the
        headers and never answers, so its 16 blocks stay in flight and mapBlocksInFlight is never empty. An inbound bit peer with the
        full headers never answers, and a preferred outbound peer answers notfound to every stripped request. With the IBD clause of
        CanFetchStrippedNow the inbound peer is no alternative while blocks are in flight: the notfound peer gets the blocks in full,
        the window stops at the holder's blocks, and the victim reaches the tip. Without the clause every notfound block is skipped
        for the inbound peer, which is never asked (the IBD gate of SendMessages), no staller is named, and the sync waits for the
        holder's block-download timeout, past the bound below."""
        node = self.wipe(4, anchor_args)
        # The test peers listen on the P2P ports of nodes 1 (p2p_idx 10) and 2 (p2p_idx 9), which must not run.
        for idx in (1, 2):
            if self.nodes[idx].running:
                self.stop_node(idx)
        self.headers_first(node)
        holder = ServerPeer(chain, serve_blocks=False)
        node.add_outbound_p2p_connection(holder, p2p_idx=10, services=NODE_NETWORK | NODE_WITNESS)
        self.wait_named(lambda: sum(holder.getdata_types.values()) >= 16, 60, "the holding outbound peer to be asked for 16 blocks")
        inbound = ServerPeer(chain, serve_blocks=False)
        node.add_p2p_connection(inbound, services=bits_archive)
        assert node.getblockchaininfo()["initialblockdownload"], "the victim left initial block download before the probe"
        outbound = ServerPeer(chain, notfound_stripped=True)
        node.add_outbound_p2p_connection(outbound, p2p_idx=9, services=bits_pruned)
        self.wait_tip(node, "IBD with a holding outbound peer, a notfound outbound peer and an idle inbound bit peer", timeout=180)
        assert [h for h in outbound.full_heights if h <= STRIP_LAST], "no full request reached the notfound outbound peer"

    def run_test(self):
        node0 = self.nodes[0]
        self.log.info("Build the honest chain on the archive node: 2,232 blocks, a P2MR spend in each block from height 102")
        self.build_chain(node0)
        self.tip = node0.getbestblockhash()
        chain = self.fetch_chain(node0)
        self.chain_blocks = chain
        full_size = {h: len(chain[h].serialize()) for h in range(1, STRIP_LAST + 1)}
        savings = sum(full_size[h] - len(strip_block(chain[h]).serialize()) for h in range(1, STRIP_LAST + 1))
        assert savings > 0
        anchor_args = [CHAIN_ARGS[0], f"-witnesspruneanchor={self.tip}", "-debug=validation"]
        bits_archive = NODE_NETWORK | NODE_WITNESS | NODE_SIG_ARCHIVE
        bits_pruned = NODE_NETWORK | NODE_WITNESS | NODE_SIG_PRUNED

        self.log.info("Accepted: the anchor at the tip; heights 1-215 are requested stripped, heights 216-2232 in full")
        pruned = ServerPeer(chain)
        victim = self.sync_victim(1, anchor_args, [(pruned, bits_archive)])
        assert_equal(sorted(pruned.stripped_requested), list(range(1, STRIP_LAST + 1)))
        assert_equal(sorted(pruned.stripped_heights), list(range(1, STRIP_LAST + 1)))
        assert_equal(sorted(pruned.full_heights), list(range(STRIP_LAST + 1, TIP_HEIGHT + 1)))
        assert_equal(self.debug_log_lines(victim, "witnessprune: script checks skipped at block"), STRIP_LAST)
        assert "stripped" in victim.getblockheader(victim.getblockhash(STRIP_LAST))
        assert "stripped" not in victim.getblockheader(victim.getblockhash(STRIP_LAST + 1))
        self.check_markers(victim, "accepted")
        assert all(tip["status"] != "invalid" for tip in victim.getchaintips())
        assert_equal(victim.gettxoutsetinfo()["hash_serialized_3"], node0.gettxoutsetinfo()["hash_serialized_3"])
        pruned_bytes = victim.getpeerinfo()[0]["bytesrecv_per_msg"]["block"]

        self.log.info("Bytes: a full sync of the same chain receives the stripped copies' savings more")
        full_peer = ServerPeer(chain)
        full_node = self.sync_victim(2, ["-debug=validation"], [(full_peer, bits_archive)])
        full_bytes = full_node.getpeerinfo()[0]["bytesrecv_per_msg"]["block"]
        assert_equal(full_bytes - pruned_bytes, savings)
        assert_equal(full_node.gettxoutsetinfo()["hash_serialized_3"], node0.gettxoutsetinfo()["hash_serialized_3"])

        self.log.info("Restart: the chain, the flags and the stripped records persist")
        self.restart_node(1, anchor_args)
        assert_equal(victim.getbestblockhash(), self.tip)
        self.check_markers(victim, "restart")
        assert "stripped" in victim.getblockheader(victim.getblockhash(STRIP_LAST))
        # Height 150 holds one P2MR spend: its stripped record is the full block less one stripped signature (16,226 bytes)
        assert_equal(len(victim.getblock(victim.getblockhash(BAD_HEIGHT), 0)), len(chain[BAD_HEIGHT].serialize(with_witness=True).hex()) - 2 * 16226)

        self.log.info("Routing: a peer with neither bit is asked for full blocks only")
        archive_peer = ServerPeer(chain)
        no_bit_peer = ServerPeer(chain)
        self.sync_victim(3, anchor_args, [(archive_peer, bits_archive), (no_bit_peer, NODE_NETWORK | NODE_WITNESS)])
        assert_equal(no_bit_peer.getdata_types[MSG_STRIPPED_BLOCK], 0)
        assert archive_peer.getdata_types[MSG_STRIPPED_BLOCK] > 0
        assert sum(count for kind, count in no_bit_peer.getdata_types.items() if kind != MSG_STRIPPED_BLOCK) > 0, "the bit-less peer was not asked for a full block"

        self.log.info("Refused: no -witnesspruneanchor, so no stripped request")
        no_arg = ServerPeer(chain)
        self.sync_victim(4, [CHAIN_ARGS[0]], [(no_arg, bits_archive)])
        assert_equal(no_arg.getdata_types[MSG_STRIPPED_BLOCK], 0)

        self.log.info("Refused: an anchor the node never learned, so no stripped request")
        unknown = ServerPeer(chain)
        self.sync_victim(5, [CHAIN_ARGS[0], "-witnesspruneanchor=" + "11" * 32], [(unknown, bits_archive)])
        assert_equal(unknown.getdata_types[MSG_STRIPPED_BLOCK], 0)

        self.minimum_work_refusals(chain, bits_archive)

        self.log.info("Eclipse, variant 2: a more-work fork from below the anchor (node 4 again)")
        self.eclipse_fork(chain, anchor_args, bits_archive)

        self.log.info("Flip in flight: condition (c) fails while the stripped answers are pending (node 3 again)")
        self.flip_in_flight(chain, anchor_args, bits_archive)

        self.log.info("Stored records above the tip under a minimum chain work (node 6), and a best header moved off them (node 5)")
        self.stored_above_tip(chain, anchor_args, bits_archive)
        self.stored_off_best_header(chain, anchor_args, bits_archive)

        self.log.info("Direct fetch of a headers message just above the tip (node 3)")
        self.direct_fetch(chain, anchor_args, bits_archive)

        self.log.info("Full-range corrupt signature: the anchored chain carries it at height CORRUPT_HEIGHT (node 9)")
        self.corrupt_signature_run(chain, bits_archive)

        self.log.info("Txid-bound fault: a P2MR spend with a scriptSig in the anchored chain (node 10)")
        self.txid_bound_fault(chain, bits_archive)

        self.notfound_scenario(chain, anchor_args, bits_pruned, bits_archive)

        self.log.info("Idle peer stall: a notfound peer and an idle archive peer (item 1a)")
        self.idle_peer_stall(chain, anchor_args, bits_archive, bits_pruned)

        self.log.info("IBD: a preferred outbound notfound peer and an inbound bit peer (item 1b)")
        self.ibd_inbound_bit_peer(chain, anchor_args, bits_archive, bits_pruned)

        self.bad_copies_scenario(chain, anchor_args, bits_archive)

        self.unrequested_scenario(chain, anchor_args, bits_archive)

        self.log.info("Unrequested full block with a bad witness does not make the next copy full (item 2)")
        self.unrequested_bad_full_body(chain, anchor_args, bits_archive)

        self.log.info("Budget: a full-budget archive peer and a notfound peer (item 2)")
        self.budget_scenario(chain, anchor_args, bits_archive, bits_pruned)

        self.log.info("Garbage: a stripped-shaped body that does not match the header (item 3)")
        self.garbage_scenario(chain, anchor_args, bits_archive)

        self.log.info("Headers below the notfound block (item 4, mutant MC)")
        self.headers_below_notfound(chain, anchor_args, bits_archive, bits_pruned)

        self.log.info("IBD with an inbound bit peer with the full headers (item 4, mutant MA)")
        self.ibd_full_headers_inbound(chain, anchor_args, bits_archive, bits_pruned)

        self.log.info("IBD with a holding outbound peer: blocks in flight keep the IBD clause in use (item 2, mutant MA)")
        self.ibd_blocks_in_flight_holder(chain, anchor_args, bits_archive, bits_pruned)

        self.log.info("Done")


if __name__ == "__main__":
    WitnessSyncTest(__file__).main()

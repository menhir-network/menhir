#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Swap offer board on mnhregtest (ADR 0005).

Nodes 0-1-2 form a line. Node 0 publishes offers signed by its SLH-DSA key; they must reach node 2 through node 1,
leave every pool when their outpoint is spent, and a forged offer sent by a P2P test peer must be refused, not relayed,
and punished. Node 3 runs with -swapoffers=0: its RPCs fail with the frozen error and its P2P traffic carries no board
message.
"""
import hashlib
import struct
import time
from concurrent.futures import ProcessPoolExecutor
from decimal import Decimal

from test_framework.messages import (
    msg_getmnhoffers,
    msg_mnhoffer,
    msg_sendmnhoffer,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

# Must equal POW_TARGET_HEX in src/node/swapoffer.cpp (measured in doc/menhir/swap-offer-pow.md).
POW_TARGET = int("000002b602d54039e59c00c7e478e3ebacfe1ac992f241c59567803f26eefea9", 16)
# Timeout of one publishswapoffer call on the measured target. The mining time of an offer is exponential with mean
# 6188615 / hashes_per_second: about 3 s at 2.0 M hashes/s, 10 s at the 0.62 M/s median of doc/menhir/swap-offer-pow.md,
# 64 s at the 0.097 M/s measured under load. 900 s is 14 times the loaded mean, so one call exceeds it with probability
# exp(-14), about 1e-6 (measurement in REPORT-MNH-42.md).
PUBLISH_RPC_TIMEOUT = 900
SIGNATURE_SIZE = 16224
PUBLIC_KEY_SIZE = 48
SEARCH_CHUNK = 1 << 16
SATS_PER_BTC = 100_000_000
SIDE_SELL_MNH = 0
SIDE_BUY_MNH = 1
ENDPOINT = "203.0.113.7:8333"


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def mine_chunk(args):
    prefix, start, count = args
    for nonce in range(start, start + count):
        digest = sha256d(prefix + struct.pack("<Q", nonce))
        if int.from_bytes(digest, "little") <= POW_TARGET:
            return nonce
    return None


def mine(prefix, workers=3):
    """Lowest nonce whose offer id, SHA-256d over prefix || nonce, is at most the target (ADR 0005 section 3)."""
    base = 0
    with ProcessPoolExecutor(max_workers=workers) as pool:
        while True:
            jobs = [(prefix, base + i * SEARCH_CHUNK, SEARCH_CHUNK) for i in range(workers)]
            found = [n for n in pool.map(mine_chunk, jobs) if n is not None]
            if found:
                return found[0]
            base += workers * SEARCH_CHUNK


def offer_prefix(side, mnh, btc, created, expiry, funds, endpoint, pubkey):
    """Every field before the nonce, in wire order."""
    endpoint_bytes = endpoint.encode()
    assert len(endpoint_bytes) < 253
    return b"".join([
        bytes([1]),
        bytes([side]),
        struct.pack("<Q", mnh),
        struct.pack("<Q", btc),
        struct.pack("<q", created),
        struct.pack("<q", expiry),
        funds,
        bytes([len(endpoint_bytes)]) + endpoint_bytes,
        pubkey,
    ])


def outpoint_bytes(txid, vout):
    return bytes.fromhex(txid)[::-1] + struct.pack("<I", vout)


def offer_id_hex(prefix, nonce):
    return sha256d(prefix + struct.pack("<Q", nonce))[::-1].hex()


class MnhPeer(P2PInterface):
    """A peer that supports the board: it announces sendmnhoffer before verack (ADR 0005 section 10)."""

    def __init__(self):
        super().__init__()
        self.board_announced = False
        self.offers = []
        self.getmnhoffers_received = 0

    def on_version(self, message):
        self.send_without_ping(msg_sendmnhoffer())
        super().on_version(message)

    def on_sendmnhoffer(self, message):
        self.board_announced = True

    def on_mnhoffer(self, message):
        self.offers.append(message.offer)

    def on_getmnhoffers(self, message):
        # The node asks every board peer for its offers once after the handshake (net_processing: GETMNHOFFERS).
        self.getmnhoffers_received += 1


class LatePeer(P2PInterface):
    """Takes the node's sendmnhoffer and never announces its own: its own is sent after verack by the test."""

    def on_sendmnhoffer(self, message):
        pass


class P2pMnhOffersTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 4
        self.extra_args = [[], [], [], ["-swapoffers=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def sync(self):
        self.sync_blocks(self.nodes[:3])
        self.sync_mempools(self.nodes[:3])

    def fund_p2mr(self, key, sats):
        """Pays sats from the miner wallet to the single-key P2MR output of key; returns its outpoint."""
        desc = "mr(slh(%s))" % key["seckey"]
        info = self.n0.getdescriptorinfo(desc)
        res = self.w0.importdescriptors([{"desc": desc + "#" + info["checksum"], "timestamp": 0, "active": False}])
        assert res[0]["success"], res
        assert_equal(self.n0.deriveaddresses(info["descriptor"])[0], key["address"])
        return self.pay_address(key["address"], sats)

    def pay_address(self, address, sats):
        """Pays sats from the miner wallet to address, mines it, and returns the outpoint of that output."""
        # Funded only from a miner coinbase: the wallet tracks the key too, so automatic coin selection could spend an
        # earlier funds outpoint of this key and purge its offer. Change goes to the miner key: on mnhregtest every
        # output must be P2MR (bad-txns-nonpq-output otherwise).
        utxo = next(u for u in self.w0.listunspent() if u["address"] == self.miner and u["amount"] > Decimal(sats) / SATS_PER_BTC)
        txid = self.w0.send(outputs=[{address: Decimal(sats) / SATS_PER_BTC}],
                            options={"inputs": [{"txid": utxo["txid"], "vout": utxo["vout"]}], "add_inputs": False,
                                     "change_address": self.miner})["txid"]
        block = self.generatetoaddress(self.n0, 1, self.miner)[0]
        self.sync()
        # No txindex in the test nodes: the transaction is read from the block that mined it.
        tx = self.n0.getrawtransaction(txid, True, block)
        vouts = [v["n"] for v in tx["vout"] if v["value"] == Decimal(sats) / SATS_PER_BTC]
        assert_equal(len(vouts), 1)
        return txid, vouts[0]

    def offer_ids(self, node):
        return [o["id"] for o in node.listswapoffers()]

    def run_test(self):
        self.n0, self.n1, self.n2, self.n3 = self.nodes
        self.log.info("chain: every node is mnhregtest")
        for node in self.nodes[:3]:
            assert_equal(node.getblockchaininfo()["chain"], "mnhregtest")
        self.connect_nodes(0, 1)
        self.connect_nodes(1, 2)

        self.log.info("setup: miner wallet, 101 blocks, one SLH-DSA key owned by the node 0 wallet")
        self.n0.createwallet(wallet_name="w0")
        # Each publishswapoffer here mines one offer at the measured target, longer than the framework's 30 s RPC default.
        self.w0 = self.n0.create_new_rpc_connection(mode="AUTHPROXY", client_timeout=PUBLISH_RPC_TIMEOUT) / "wallet/w0"
        # mnhregtest is PQ-only: the coinbase pays an SLH-DSA P2MR key, and the wallet tracks that key to spend it.
        miner = self.n0.createslhdsakey()
        desc = "mr(slh(%s))" % miner["seckey"]
        info = self.n0.getdescriptorinfo(desc)
        res = self.w0.importdescriptors([{"desc": desc + "#" + info["checksum"], "timestamp": 0, "active": False}])
        assert res[0]["success"], res
        self.miner = miner["address"]
        self.generatetoaddress(self.n0, 101, self.miner)
        self.sync()
        key = self.n0.createslhdsakey()
        pubkey = bytes.fromhex(key["pubkey"])
        assert_equal(len(pubkey), PUBLIC_KEY_SIZE)

        self.log.info("lifecycle: publish on node 0, listed on node 2 through node 1")
        txid, vout = self.fund_p2mr(key, 1_000_000)
        offer_id = self.w0.publishswapoffer(SIDE_SELL_MNH, 1000, 5000, 3600, ENDPOINT, f"{txid}:{vout}")
        self.n2.wait_until(lambda: offer_id in self.offer_ids(self.n2))
        for node in self.nodes[:3]:
            assert offer_id in self.offer_ids(node)
        listed = {o["id"]: o for o in self.n2.listswapoffers()}[offer_id]
        assert_equal(listed["side"], SIDE_SELL_MNH)
        # Spec display rule: btc_amount * 10^8 / mnh_amount, 8 decimals (5000 * 10^8 / 1000). The ADR's listswapoffers
        # field list says btc_amount / mnh_amount instead: open conflict, reported in REPORT-MNH-42.md.
        assert_equal(listed["price"], "500000000.00000000")
        assert_equal(listed["funds_proven"], True)
        assert_equal(listed["outpoint"], f"{txid}:{vout}")

        self.log.info("lifecycle: the spend of the outpoint removes the offer from all three pools")
        self.w0.send(outputs=[{self.miner: Decimal("0.00012465")}],
                     options={"inputs": [{"txid": txid, "vout": vout}], "add_inputs": False,
                              "change_address": self.miner})
        self.generatetoaddress(self.n0, 1, self.miner)
        self.sync()
        for node in self.nodes[:3]:
            node.wait_until(lambda node=node: offer_id not in self.offer_ids(node))

        self.log.info("relay: a P2P peer on node 1 that announced the board receives a valid offer")
        peer = self.n1.add_p2p_connection(MnhPeer())
        peer.wait_for_verack()
        peer.sync_with_ping()
        assert peer.board_announced
        txid2, vout2 = self.fund_p2mr(key, 1_000_000)
        offer2_id = self.w0.publishswapoffer(SIDE_SELL_MNH, 2000, 6000, 3600, ENDPOINT, f"{txid2}:{vout2}")
        peer.wait_until(lambda: offer2_id in [self.hex_id(o) for o in peer.offers], timeout=60)
        self.n2.wait_until(lambda: offer2_id in self.offer_ids(self.n2))

        self.log.info("forged relay: a correctly mined offer with a bad signature is refused, not relayed, and the sender is punished")
        txid3, vout3 = self.fund_p2mr(key, 1_000_000)
        created = int(time.time())
        prefix = offer_prefix(SIDE_SELL_MNH, 3000, 9000, created, created + 3600,
                              outpoint_bytes(txid3, vout3), ENDPOINT, pubkey)
        nonce = mine(prefix)
        forged_id = offer_id_hex(prefix, nonce)
        forged = prefix + struct.pack("<Q", nonce) + bytes([1]) * SIGNATURE_SIZE
        peer.send_without_ping(msg_mnhoffer(forged))
        peer.wait_for_disconnect(timeout=60)
        self.sync()
        for node in self.nodes[:3]:
            assert forged_id not in self.offer_ids(node)
        assert offer2_id in self.offer_ids(self.n2)

        self.log.info("-swapoffers=0: the RPCs fail with the frozen error, no board message is sent, received offers are ignored")
        assert_raises_rpc_error(-1, "swap offers are disabled (-swapoffers=0)", self.n3.listswapoffers)
        assert_raises_rpc_error(-1, "swap offers are disabled (-swapoffers=0)", self.n3.getswapoffer, offer2_id)
        quiet = self.n3.add_p2p_connection(MnhPeer())
        quiet.wait_for_verack()
        quiet.send_without_ping(msg_getmnhoffers())
        quiet.sync_with_ping()
        assert not quiet.board_announced
        assert_equal(quiet.offers, [])
        quiet.send_without_ping(msg_mnhoffer(forged))
        quiet.sync_with_ping()
        assert quiet.is_connected
        assert_raises_rpc_error(-1, "swap offers are disabled (-swapoffers=0)", self.n3.publishswapoffer,
                                side=SIDE_BUY_MNH, mnh_amount=1000, btc_amount=5000, ttl_seconds=3600, endpoint=ENDPOINT,
                                signer=key["pubkey"])

        self.log.info("replacement: a newer offer on the same outpoint replaces the older one on every node")
        txid5, vout5 = self.fund_p2mr(key, 1_000_000)
        old_id = self.w0.publishswapoffer(SIDE_SELL_MNH, 2500, 5000, 3600, ENDPOINT, f"{txid5}:{vout5}")
        self.n2.wait_until(lambda: old_id in self.offer_ids(self.n2))
        time.sleep(1.1)  # created has whole-second resolution: the replacement needs a strictly newer created
        new_id = self.w0.publishswapoffer(SIDE_SELL_MNH, 2600, 5200, 3600, ENDPOINT, f"{txid5}:{vout5}")
        for node in self.nodes[:3]:
            node.wait_until(lambda node=node: new_id in self.offer_ids(node) and old_id not in self.offer_ids(node))

        self.log.info("publishswapoffer: each side takes its own argument, and a secret key is refused as signer")
        # The first funds outpoint was spent by the send above it (automatic coin selection, see pay_address): a fresh one.
        fresh_txid, fresh_vout = self.fund_p2mr(key, 1_000_000)
        refusals = [
            (-8, "signer is only for side 1", dict(side=SIDE_SELL_MNH, outpoint=f"{txid}:{vout}", signer=key["pubkey"])),
            (-8, "outpoint is required for side 0", dict(side=SIDE_SELL_MNH)),
            (-8, "outpoint is only for side 0", dict(side=SIDE_BUY_MNH, outpoint=f"{txid}:{vout}", signer=key["pubkey"])),
            (-8, "signer is required for side 1", dict(side=SIDE_BUY_MNH)),
            (-5, "signer key is not in this wallet", dict(side=SIDE_BUY_MNH, signer="07" * PUBLIC_KEY_SIZE)),
            (-8, "signer must be a 48-byte SLH-DSA public key in hex", dict(side=SIDE_BUY_MNH, signer=key["seckey"])),
            (-8, "signer must be a 48-byte SLH-DSA public key in hex", dict(side=SIDE_BUY_MNH, signer="slh:" + key["seckey"])),
            (-8, "signer must be a 48-byte SLH-DSA public key in hex",
             dict(side=SIDE_BUY_MNH, signer="mr(slh(" + key["seckey"] + "))")),
            (-8, "side must be 0 (sell MNH for BTC) or 1 (buy MNH with BTC)", dict(side=2, signer=key["pubkey"])),
            (-8, "mnh_amount and btc_amount must be positive", dict(side=SIDE_BUY_MNH, signer=key["pubkey"], mnh_amount=0)),
            (-8, "mnh_amount and btc_amount must be positive", dict(side=SIDE_BUY_MNH, signer=key["pubkey"], btc_amount=-1)),
            (-8, "ttl_seconds must be between 1 and 21600", dict(side=SIDE_BUY_MNH, signer=key["pubkey"], ttl_seconds=0)),
            (-8, "ttl_seconds must be between 1 and 21600", dict(side=SIDE_BUY_MNH, signer=key["pubkey"], ttl_seconds=21601)),
            (-8, "endpoint size", dict(side=SIDE_BUY_MNH, signer=key["pubkey"], endpoint="x" * 129)),
            (-8, "outpoint must be txid:vout", dict(side=SIDE_SELL_MNH, outpoint="no colon")),
            (-8, "outpoint must be txid:vout", dict(side=SIDE_SELL_MNH, outpoint="zz" * 32 + ":0")),
            (-8, "outpoint must be txid:vout", dict(side=SIDE_SELL_MNH, outpoint=f"{txid}:abc")),
            (-8, "funds value below mnh_amount", dict(side=SIDE_SELL_MNH, outpoint=f"{fresh_txid}:{fresh_vout}", mnh_amount=10**14)),
        ]
        for code, message, args in refusals:
            call = dict(mnh_amount=1000, btc_amount=5000, ttl_seconds=3600, endpoint=ENDPOINT)
            call.update(args)
            assert_raises_rpc_error(code, message, self.w0.publishswapoffer, **call)
        buy_id = self.w0.publishswapoffer(side=SIDE_BUY_MNH, mnh_amount=1500, btc_amount=3000, ttl_seconds=3600,
                                          endpoint=ENDPOINT, signer=key["pubkey"])
        self.n2.wait_until(lambda: buy_id in self.offer_ids(self.n2))
        assert_equal({o["id"]: o for o in self.n2.listswapoffers()}[buy_id]["funds_proven"], False)
        assert_raises_rpc_error(-8, "id must be 64 hex characters", self.n0.getswapoffer, "zz")
        assert_raises_rpc_error(-5, "offer not found in the pool", self.n0.getswapoffer, "00" * 32)

        self.log.info("publishswapoffer: a watch-only key cannot sign on either side, and a two-leaf output is not single-key")
        # A wallet with private keys disabled can only watch: the key it imports has no secret half.
        self.n0.createwallet(wallet_name="watchonly", disable_private_keys=True)
        watch_w = self.n0.get_wallet_rpc("watchonly")
        watch = self.n0.createslhdsakey()
        watch_desc = "mr(slh(%s))" % watch["pubkey"]
        watch_info = self.n0.getdescriptorinfo(watch_desc)
        res = watch_w.importdescriptors([{"desc": watch_desc + "#" + watch_info["checksum"], "timestamp": 0, "active": False}])
        assert res[0]["success"], res
        watch_txid, watch_vout = self.pay_address(watch["address"], 1_000_000)
        assert_raises_rpc_error(-4, "the key of this outpoint is watch-only", watch_w.publishswapoffer, SIDE_SELL_MNH,
                                1000, 5000, 3600, ENDPOINT, f"{watch_txid}:{watch_vout}")
        assert_raises_rpc_error(-5, "signer key is watch-only in this wallet", watch_w.publishswapoffer, side=SIDE_BUY_MNH,
                                mnh_amount=1000, btc_amount=5000, ttl_seconds=3600, endpoint=ENDPOINT, signer=watch["pubkey"])
        leaf_a, leaf_b = self.n0.createslhdsakey(), self.n0.createslhdsakey()
        tree_desc = "mr({pk(slh(%s)),pk(slh(%s))})" % (leaf_a["seckey"], leaf_b["seckey"])
        tree_info = self.n0.getdescriptorinfo(tree_desc)
        res = self.w0.importdescriptors([{"desc": tree_desc + "#" + tree_info["checksum"], "timestamp": 0, "active": False}])
        assert res[0]["success"], res
        tree_txid, tree_vout = self.pay_address(self.n0.deriveaddresses(tree_info["descriptor"])[0], 1_000_000)
        assert_raises_rpc_error(-8, "outpoint is not a single-key P2MR output", self.w0.publishswapoffer, SIDE_SELL_MNH,
                                1000, 5000, 3600, ENDPOINT, f"{tree_txid}:{tree_vout}")

        self.log.info("pool refusals on one outpoint: an equal created is a duplicate, an older created is ineligible")
        txid8, vout8 = self.fund_p2mr(key, 1_000_000)
        real = int(time.time())
        self.n0.setmocktime(real + 100)
        newer_id = self.w0.publishswapoffer(SIDE_SELL_MNH, 3000, 6000, 3600, ENDPOINT, f"{txid8}:{vout8}")
        assert_raises_rpc_error(-1, "offer not accepted by the pool: duplicate or equal created on the same outpoint",
                                self.w0.publishswapoffer, SIDE_SELL_MNH, 3100, 6200, 3600, ENDPOINT, f"{txid8}:{vout8}")
        self.n0.setmocktime(real)
        assert_raises_rpc_error(-1, "offer not accepted by the pool: older offer on the same outpoint",
                                self.w0.publishswapoffer, SIDE_SELL_MNH, 3200, 6400, 3600, ENDPOINT, f"{txid8}:{vout8}")
        self.n0.setmocktime(0)
        assert newer_id in self.offer_ids(self.n0)

        self.log.info("getmnhoffers and duplicates: a new peer gets the live offers; resending one is not punished and not echoed")
        dup = self.n1.add_p2p_connection(MnhPeer())
        dup.wait_for_verack()
        dup.send_and_ping(msg_getmnhoffers())
        dup.wait_until(lambda: offer2_id in [self.hex_id(o) for o in dup.offers], timeout=60)
        raw2 = next(o for o in dup.offers if self.hex_id(o) == offer2_id)
        received = len(dup.offers)
        dup.send_without_ping(msg_mnhoffer(raw2))
        dup.sync_with_ping()
        assert dup.is_connected
        assert_equal(len(dup.offers), received)

        self.log.info("getmnhoffers, known offers: a peer that already has an offer by relay is not sent it again; a peer that lacks it is")
        knows = self.n1.add_p2p_connection(MnhPeer())
        knows.wait_for_verack()
        fund_key = self.n0.createslhdsakey()
        txid_k, vout_k = self.fund_p2mr(fund_key, 1_000_000)
        known_id = self.w0.publishswapoffer(SIDE_SELL_MNH, 8000, 16000, 3600, ENDPOINT, f"{txid_k}:{vout_k}")
        # Node 1 relays the new offer to the connected peer: from now on the peer knows it.
        knows.wait_until(lambda: known_id in [self.hex_id(o) for o in knows.offers], timeout=60)
        knows.send_and_ping(msg_getmnhoffers())
        assert_equal(sum(self.hex_id(o) == known_id for o in knows.offers), 1)
        fresh = self.n1.add_p2p_connection(MnhPeer())
        fresh.wait_for_verack()
        fresh.send_and_ping(msg_getmnhoffers())
        fresh.wait_until(lambda: known_id in [self.hex_id(o) for o in fresh.offers], timeout=60)
        knows.peer_disconnect()
        fresh.peer_disconnect()

        self.log.info("forged replacement: a newer, correctly mined offer on a live outpoint with a forged signature is refused, the old offer stays, the sender is punished")
        created = int(time.time()) + 1
        prefix = offer_prefix(SIDE_SELL_MNH, 2700, 5400, created, created + 3600,
                              outpoint_bytes(txid2, vout2), ENDPOINT, pubkey)
        nonce = mine(prefix)
        forged_id = offer_id_hex(prefix, nonce)
        dup.send_without_ping(msg_mnhoffer(prefix + struct.pack("<Q", nonce) + bytes([1]) * SIGNATURE_SIZE))
        dup.wait_for_disconnect(timeout=60)
        self.sync()
        for node in self.nodes[:3]:
            assert offer2_id in self.offer_ids(node)
            assert forged_id not in self.offer_ids(node)

        self.log.info("sendmnhoffer after verack: the peer is disconnected, as sendaddrv2 does")
        late = self.n1.add_p2p_connection(LatePeer())
        late.wait_for_verack()
        late.send_without_ping(msg_sendmnhoffer())
        late.wait_for_disconnect(timeout=60)

        self.log.info("locked wallet: encryptwallet and walletlock without restart; both signing paths refuse with -13")
        txid4, vout4 = self.fund_p2mr(key, 1_000_000)
        self.w0.encryptwallet("passphrase")
        self.w0.walletlock()
        locked = "Error: Please enter the wallet passphrase with walletpassphrase first."
        assert_raises_rpc_error(-13, locked, self.w0.publishswapoffer, SIDE_SELL_MNH, 4000, 8000, 3600, ENDPOINT, f"{txid4}:{vout4}")
        assert_raises_rpc_error(-13, locked, self.w0.publishswapoffer, side=SIDE_BUY_MNH, mnh_amount=4000,
                                btc_amount=8000, ttl_seconds=3600, endpoint=ENDPOINT, signer=key["pubkey"])
        self.w0.walletpassphrase("passphrase", 600)
        unlocked_id = self.w0.publishswapoffer(SIDE_SELL_MNH, 4000, 8000, 3600, ENDPOINT, f"{txid4}:{vout4}")
        assert_equal(len(unlocked_id), 64)
        assert unlocked_id in self.offer_ids(self.n0)

        self.log.info("publishswapoffer: a nonexistent wallet is refused")
        assert_raises_rpc_error(-18, "Requested wallet does not exist or is not loaded",
                                self.n0.get_wallet_rpc("nosuchwallet").publishswapoffer, side=SIDE_BUY_MNH, mnh_amount=1000,
                                btc_amount=5000, ttl_seconds=3600, endpoint=ENDPOINT, signer=key["pubkey"])

        now = int(time.time())
        self.log.info("ownership: publishswapoffer refuses an outpoint of a key this wallet does not hold")
        other = self.n0.createslhdsakey()
        o_txid, o_vout = self.pay_address(other["address"], 1_000_000)
        assert_raises_rpc_error(-8, "outpoint is not an output of this wallet", self.w0.publishswapoffer, SIDE_SELL_MNH,
                                1000, 5000, 3600, ENDPOINT, f"{o_txid}:{o_vout}")

        self.log.info("ownership: a P2P offer whose pubkey is not the key of its outpoint is ineligible, not listed, not punished")
        mismatch = offer_prefix(SIDE_SELL_MNH, 1000, 5000, now, now + 3600, outpoint_bytes(o_txid, o_vout), ENDPOINT, pubkey)
        mismatch_nonce = mine(mismatch)
        mismatch_id = offer_id_hex(mismatch, mismatch_nonce)
        mismatch_peer = self.n1.add_p2p_connection(MnhPeer())
        mismatch_peer.wait_for_verack()
        mismatch_peer.send_without_ping(msg_mnhoffer(mismatch + struct.pack("<Q", mismatch_nonce) + bytes([1]) * SIGNATURE_SIZE))
        mismatch_peer.sync_with_ping()
        assert mismatch_peer.is_connected
        self.sync()
        for node in self.nodes[:3]:
            assert mismatch_id not in self.offer_ids(node)

        self.log.info("punishment: TIME and INELIGIBLE keep the peer connected; MALFORMED and BAD_POW disconnect it")
        punish = self.n1.add_p2p_connection(MnhPeer())
        punish.wait_for_verack()
        # Check 3 (time) runs before proof of work and signature, so a far-future offer needs neither.
        skewed = offer_prefix(SIDE_SELL_MNH, 1000, 5000, now + 7200, now + 10800, outpoint_bytes(txid, vout), ENDPOINT, pubkey)
        punish.send_without_ping(msg_mnhoffer(skewed + bytes(8) + bytes([1]) * SIGNATURE_SIZE))
        punish.sync_with_ping()
        assert punish.is_connected
        # Check 5 (funds): the outpoint of the lifecycle is spent. The offer has a valid proof of work, so it reaches check 5.
        stale = offer_prefix(SIDE_SELL_MNH, 1000, 5000, now, now + 3600, outpoint_bytes(txid, vout), ENDPOINT, pubkey)
        stale_nonce = mine(stale)
        punish.send_without_ping(msg_mnhoffer(stale + struct.pack("<Q", stale_nonce) + bytes([1]) * SIGNATURE_SIZE))
        punish.sync_with_ping()
        assert punish.is_connected
        # Check 1 (format): side 0 needs a funds outpoint, all zero is malformed.
        malformed = offer_prefix(SIDE_SELL_MNH, 1000, 5000, now, now + 3600, bytes(36), ENDPOINT, pubkey)
        punish.send_without_ping(msg_mnhoffer(malformed + bytes(8) + bytes([1]) * SIGNATURE_SIZE))
        punish.wait_for_disconnect(timeout=60)
        # Check 4 (proof of work): nonce 0 with a bogus signature misses the target.
        weak_peer = self.n1.add_p2p_connection(MnhPeer())
        weak_peer.wait_for_verack()
        weak = offer_prefix(SIDE_SELL_MNH, 1000, 5000, now, now + 3600, outpoint_bytes(txid, vout), ENDPOINT, pubkey)
        weak_peer.send_without_ping(msg_mnhoffer(weak + bytes(8) + bytes([1]) * SIGNATURE_SIZE))
        weak_peer.wait_for_disconnect(timeout=60)

        self.log.info("DoS bound: a peer gets 10 offers per 60 s; the 11th is dropped before parsing, the window reopens after 60 s")
        bound = self.n1.add_p2p_connection(MnhPeer())
        bound.wait_for_verack()
        for i in range(10):
            skewed = offer_prefix(SIDE_SELL_MNH, 1000 + i, 5000, now + 7200, now + 10800, outpoint_bytes(txid, vout), ENDPOINT, pubkey)
            bound.send_without_ping(msg_mnhoffer(skewed + bytes(8) + bytes([1]) * SIGNATURE_SIZE))
        bound.sync_with_ping()
        assert bound.is_connected
        # Malformed, so a parsed copy would punish: staying connected shows it was dropped before parsing.
        over = offer_prefix(SIDE_SELL_MNH, 1000, 5000, now, now + 3600, bytes(36), ENDPOINT, pubkey) + bytes(8) + bytes([1]) * SIGNATURE_SIZE
        bound.send_without_ping(msg_mnhoffer(over))
        bound.sync_with_ping()
        assert bound.is_connected
        time.sleep(61)
        bound.send_without_ping(msg_mnhoffer(over))
        bound.wait_for_disconnect(timeout=60)

        self.log.info("relay: a peer that sends an accepted offer does not get it back; another board peer does")
        sent_txid, sent_vout = self.fund_p2mr(key, 1_000_000)
        # Node 0 is cut off from node 1 so that node 1 learns the offer only from the sender below.
        self.disconnect_nodes(0, 1)
        sent_id = self.w0.publishswapoffer(SIDE_SELL_MNH, 7000, 14000, 3600, ENDPOINT, f"{sent_txid}:{sent_vout}")
        raw = bytes.fromhex(self.n0.getswapoffer(sent_id)["raw"])
        sender = self.n1.add_p2p_connection(MnhPeer())
        sender.wait_for_verack()
        other_board = self.n1.add_p2p_connection(MnhPeer())
        other_board.wait_for_verack()
        sender.send_without_ping(msg_mnhoffer(raw))
        sender.sync_with_ping()
        other_board.wait_until(lambda: sent_id in [self.hex_id(o) for o in other_board.offers], timeout=60)
        assert sent_id not in [self.hex_id(o) for o in sender.offers]
        self.n2.wait_until(lambda: sent_id in self.offer_ids(self.n2))
        self.connect_nodes(0, 1)
        self.sync()

        self.log.info("expiry: an offer leaves every pool when its expiry passes (mocktime on all three nodes)")
        txid6, vout6 = self.fund_p2mr(key, 1_000_000)
        short_id = self.w0.publishswapoffer(SIDE_SELL_MNH, 5000, 9000, 600, ENDPOINT, f"{txid6}:{vout6}")
        self.n2.wait_until(lambda: short_id in self.offer_ids(self.n2))
        later = int(time.time()) + 601
        for node in self.nodes[:3]:
            node.setmocktime(later)
        for node in self.nodes[:3]:
            node.wait_until(lambda node=node: short_id not in self.offer_ids(node))
            node.setmocktime(0)

        self.log.info("reorg: an offer whose outpoint a reorg unconfirms leaves every pool and stays out")
        txid7, vout7 = self.fund_p2mr(key, 1_000_000)
        funding_block = self.n0.getbestblockhash()
        reorg_id = self.w0.publishswapoffer(SIDE_SELL_MNH, 6000, 12000, 3600, ENDPOINT, f"{txid7}:{vout7}")
        self.n2.wait_until(lambda: reorg_id in self.offer_ids(self.n2))
        # No listing between the disconnect and the reconnect: List and Find purge lazily, so a listing here would remove
        # the offer whatever the BlockDisconnected purge does. Only the state after the reconnect shows that purge.
        for node in self.nodes[:3]:
            node.invalidateblock(funding_block)
        # The queued BlockDisconnected callback must purge while the funding block is still disconnected.
        for node in self.nodes[:3]:
            node.syncwithvalidationinterfacequeue()
        for node in self.nodes[:3]:
            node.reconsiderblock(funding_block)
        self.sync()
        for node in self.nodes[:3]:
            assert reorg_id not in self.offer_ids(node)

        self.log.info("reorg with -swapoffers=0: the disconnect has no board to purge, the node stays up and the tip moves")
        tip = self.n3.getbestblockhash()
        height = self.n3.getblockcount()
        self.n3.invalidateblock(tip)
        assert_equal(self.n3.getblockcount(), height - 1)
        self.n3.reconsiderblock(tip)
        assert_equal(self.n3.getbestblockhash(), tip)

    def hex_id(self, raw):
        """Offer id of raw wire bytes: SHA-256d of every field before the signature (ADR 0005 section 3)."""
        return sha256d(raw[:-SIGNATURE_SIZE])[::-1].hex()


if __name__ == "__main__":
    P2pMnhOffersTest(__file__).main()

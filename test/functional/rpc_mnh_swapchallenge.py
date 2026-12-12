#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Swap challenge RPCs on mnhregtest (ADR 0005 section 5), and their refusal on regtest.

signswapchallenge (wallet) signs a challenge for an offer of the node's pool with the offer's key; verifyswapchallenge
(node) checks such a signature against the offer in the pool. Nodes 0 and 1 are linked and each wallet holds the key of its
own offers, so the ownership matrix is checked across the two nodes. Node 2 runs regtest, which has no swap offer board:
both RPCs refuse there.
"""
import hashlib
import struct
import time
from decimal import Decimal

from test_framework.messages import (
    msg_mnhoffer,
    msg_sendmnhoffer,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import TestNode
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    get_datadir_path,
    initialize_datadir,
)

SIGNATURE_SIZE = 16224
SATS_PER_BTC = 100_000_000
SIDE_SELL_MNH = 0
SIDE_BUY_MNH = 1
ENDPOINT = "203.0.113.7:8333"
# Half of all ids pass (-test=swapofferpoweasy, EasyPowTarget): a forged offer costs about two hashes to mine.
EASY_TARGET = (1 << 255) - 1
# Offer id, challenge and binding: 32 bytes each, in hex. The binding is the 32-byte agreement id of section 5 of ADR 0005
# (version 4); a fixed value stands for it here.
CHALLENGE = "5a" * 32
BINDING = "6b" * 32
UNKNOWN_ID = "00" * 32
# Timeout of one signswapchallenge call: a signature of SLH-DSA-SHA2-192s costs seconds of CPU, more under load.
SIGN_RPC_TIMEOUT = 900

A_MNH, B_MNH, REGTEST = 0, 1, 2
CHAINS = {A_MNH: "mnhregtest", B_MNH: "mnhregtest", REGTEST: "regtest"}


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def flip_bit(hex_value, byte_index):
    raw = bytearray(bytes.fromhex(hex_value))
    raw[byte_index] ^= 0x01
    return raw.hex()


def offer_prefix(side, mnh, btc, created, expiry, endpoint, pubkey):
    """Every field of an offer before the nonce, in wire order (ADR 0005 section 3). A side 1 offer has zero funds."""
    endpoint_bytes = endpoint.encode()
    return b"".join([
        bytes([1]),
        bytes([side]),
        struct.pack("<Q", mnh),
        struct.pack("<Q", btc),
        struct.pack("<q", created),
        struct.pack("<q", expiry),
        bytes(36),
        bytes([len(endpoint_bytes)]) + endpoint_bytes,
        pubkey,
    ])


def mine_easy(prefix):
    """The lowest nonce whose offer id, SHA-256d over prefix || nonce, is at most EASY_TARGET (the node's pool target)."""
    nonce = 0
    while int.from_bytes(sha256d(prefix + struct.pack("<Q", nonce)), "little") > EASY_TARGET:
        nonce += 1
    return nonce


class BoardPeer(P2PInterface):
    """A P2P peer that announces the board before verack, so the node sends it offers and takes offers from it."""

    def on_version(self, message):
        self.send_without_ping(msg_sendmnhoffer())
        super().on_version(message)


class RpcMnhSwapChallengeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 3

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_nodes(self):
        for index, chain in CHAINS.items():
            extra_args = []
            if chain == "mnhregtest":
                # The easy offer target keeps publishswapoffer fast; the regtest node runs with no swap parameter.
                extra_args.append("-test=swapofferpoweasy")
            self.nodes.append(TestNode(
                index,
                get_datadir_path(self.options.tmpdir, index),
                chain=chain,
                rpchost=None,
                timewait=self.rpc_timeout,
                timeout_factor=self.options.timeout_factor,
                binaries=self.get_binaries(),
                coverage_dir=self.options.coveragedir,
                cwd=self.options.tmpdir,
                extra_args=extra_args,
                uses_wallet=True,
            ))
        self.start_nodes()

    def setup_chain(self):
        # Each datadir is initialized with the chain of its node: node 2 is regtest, the others mnhregtest.
        for index, chain in CHAINS.items():
            initialize_datadir(self.options.tmpdir, index, chain, self.disable_autoconnect)

    def setup_network(self):
        # Nodes 0 and 1 form the board; node 2 runs another chain and never connects to them.
        self.setup_nodes()
        self.connect_nodes(A_MNH, B_MNH)

    def sync(self):
        self.sync_blocks(self.nodes[:2])
        self.sync_mempools(self.nodes[:2])

    def listed_ids(self, node):
        return [o["id"] for o in node.listswapoffers()]

    def import_descriptor(self, wallet, node, key_hex):
        """Imports mr(slh(key)) into wallet: a secret key, or a public key for a watch-only wallet."""
        desc = "mr(slh(%s))" % key_hex
        info = node.getdescriptorinfo(desc)
        res = wallet.importdescriptors([{"desc": desc + "#" + info["checksum"], "timestamp": 0, "active": False}])
        assert res[0]["success"], res

    def pay_address(self, address, sats):
        """Pays sats from the miner coinbase to address, mines it, and returns the outpoint of that output."""
        # Funded only from the miner coinbase: explicit inputs, so no earlier funds outpoint of another key is spent.
        utxo = next(u for u in self.a.listunspent() if u["address"] == self.miner and u["amount"] > Decimal(sats) / SATS_PER_BTC)
        txid = self.a.send(outputs=[{address: Decimal(sats) / SATS_PER_BTC}],
                           options={"inputs": [{"txid": utxo["txid"], "vout": utxo["vout"]}], "add_inputs": False,
                                    "change_address": self.miner})["txid"]
        block = self.generatetoaddress(self.n0, 1, self.miner, sync_fun=self.sync)[0]
        self.sync()
        # No txindex on the test nodes: the transaction is read from the block that mined it.
        tx = self.n0.getrawtransaction(txid, True, block)
        vouts = [v["n"] for v in tx["vout"] if v["value"] == Decimal(sats) / SATS_PER_BTC]
        assert_equal(len(vouts), 1)
        return txid, vouts[0]

    def run_test(self):
        self.n0, self.n1, self.n2 = self.nodes
        self.log.info("chain: nodes 0 and 1 are mnhregtest, node 2 is regtest")
        assert_equal(self.n0.getblockchaininfo()["chain"], "mnhregtest")
        assert_equal(self.n1.getblockchaininfo()["chain"], "mnhregtest")
        assert_equal(self.n2.getblockchaininfo()["chain"], "regtest")
        self.log.info("setup: wallet a on node 0 (the miner and the keys of offer A and of side 0 offer S), wallet b on node 1")
        self.n0.createwallet(wallet_name="a")
        self.a = self.n0.create_new_rpc_connection(mode="AUTHPROXY", client_timeout=SIGN_RPC_TIMEOUT) / "wallet/a"
        self.n1.createwallet(wallet_name="b")
        self.b = self.n1.create_new_rpc_connection(mode="AUTHPROXY", client_timeout=SIGN_RPC_TIMEOUT) / "wallet/b"
        miner = self.n0.createslhdsakey()
        self.import_descriptor(self.a, self.n0, miner["seckey"])
        self.miner = miner["address"]
        self.generatetoaddress(self.n0, 101, self.miner, sync_fun=self.sync)
        self.sync()
        key_a = self.n0.createslhdsakey()
        key_s = self.n0.createslhdsakey()
        key_b = self.n1.createslhdsakey()
        self.import_descriptor(self.a, self.n0, key_a["seckey"])
        self.import_descriptor(self.a, self.n0, key_s["seckey"])
        self.import_descriptor(self.b, self.n1, key_b["seckey"])

        self.log.info("offers: A and A2 (side 1, signer key_a, two amounts), S (side 0, funded key_s), B (side 1 on node 1)")
        txid_s, vout_s = self.pay_address(key_s["address"], 1_000_000)
        offer_a = self.a.publishswapoffer(side=SIDE_BUY_MNH, mnh_amount=2000, btc_amount=6000, ttl_seconds=3600,
                                          endpoint=ENDPOINT, signer=key_a["pubkey"])
        offer_a2 = self.a.publishswapoffer(side=SIDE_BUY_MNH, mnh_amount=2500, btc_amount=7000, ttl_seconds=3600,
                                           endpoint=ENDPOINT, signer=key_a["pubkey"])
        offer_s = self.a.publishswapoffer(SIDE_SELL_MNH, 1000, 5000, 3600, ENDPOINT, f"{txid_s}:{vout_s}")
        offer_b = self.b.publishswapoffer(side=SIDE_BUY_MNH, mnh_amount=3000, btc_amount=9000, ttl_seconds=3600,
                                          endpoint=ENDPOINT, signer=key_b["pubkey"])
        self.n1.wait_until(lambda: {offer_a, offer_a2, offer_s} <= set(self.listed_ids(self.n1)))
        self.n0.wait_until(lambda: offer_b in self.listed_ids(self.n0))

        self.log.info("ownership: each wallet signs for the offers whose key it holds, and the other node verifies")
        sig_a = self.a.signswapchallenge(offer_a, CHALLENGE, BINDING)
        assert_equal(len(sig_a), 2 * SIGNATURE_SIZE)
        assert_equal(self.n1.verifyswapchallenge(offer_a, CHALLENGE, BINDING, sig_a), True)
        assert_equal(self.n0.verifyswapchallenge(offer_a, CHALLENGE, BINDING, sig_a), True)
        sig_b = self.b.signswapchallenge(offer_b, CHALLENGE, BINDING)
        assert_equal(self.n0.verifyswapchallenge(offer_b, CHALLENGE, BINDING, sig_b), True)
        assert_equal(self.n1.verifyswapchallenge(offer_b, CHALLENGE, BINDING, sig_b), True)
        sig_s = self.a.signswapchallenge(offer_s, CHALLENGE, BINDING)
        assert_equal(self.n1.verifyswapchallenge(offer_s, CHALLENGE, BINDING, sig_s), True)
        assert_raises_rpc_error(-5, "signer key is not in this wallet", self.a.signswapchallenge, offer_b, CHALLENGE, BINDING)
        assert_raises_rpc_error(-5, "signer key is not in this wallet", self.b.signswapchallenge, offer_a, CHALLENGE, BINDING)
        assert_raises_rpc_error(-8, "outpoint is not an output of this wallet", self.b.signswapchallenge, offer_s, CHALLENGE, BINDING)

        self.log.info("digest: the signature is for this offer id, this challenge and this binding")
        # A2 has the same key as A, so only the offer id in the digest tells the two apart.
        assert_equal(self.n0.verifyswapchallenge(offer_a2, CHALLENGE, BINDING, sig_a), False)
        assert_equal(self.n1.verifyswapchallenge(offer_a, flip_bit(CHALLENGE, 0), BINDING, sig_a), False)
        assert_equal(self.n1.verifyswapchallenge(offer_a, CHALLENGE, flip_bit(BINDING, 31), sig_a), False)
        assert_equal(self.n1.verifyswapchallenge(offer_a, CHALLENGE, BINDING, flip_bit(sig_a, 1000)), False)
        self.log.info("digest: the offer's own signature is not a challenge signature")
        own_sig = bytes.fromhex(self.n0.getswapoffer(offer_a)["raw"])[-SIGNATURE_SIZE:]
        assert_equal(self.n1.verifyswapchallenge(offer_a, CHALLENGE, BINDING, own_sig.hex()), False)

        self.log.info("forged: a challenge signature in place of an offer signature is refused by the pool, and the sender is punished")
        created = int(time.time())
        prefix = offer_prefix(SIDE_BUY_MNH, 4000, 8000, created, created + 3600, ENDPOINT, bytes.fromhex(key_a["pubkey"]))
        forged_nonce = mine_easy(prefix)
        forged = prefix + struct.pack("<Q", forged_nonce) + bytes.fromhex(sig_a)
        forged_id = sha256d(prefix + struct.pack("<Q", forged_nonce))[::-1].hex()
        peer = self.n0.add_p2p_connection(BoardPeer())
        peer.wait_for_verack()
        peer.send_without_ping(msg_mnhoffer(forged))
        peer.wait_for_disconnect(timeout=60)
        assert forged_id not in self.listed_ids(self.n0)
        assert forged_id not in self.listed_ids(self.n1)

        self.log.info("unknown: an offer not in the pool is an error from both RPCs, never false")
        assert_raises_rpc_error(-8, "offer not in pool", self.a.signswapchallenge, UNKNOWN_ID, CHALLENGE, BINDING)
        assert_raises_rpc_error(-8, "offer not in pool", self.n0.verifyswapchallenge, UNKNOWN_ID, CHALLENGE, BINDING, sig_a)

        self.log.info("keys: a watch-only wallet holding public keys cannot sign, and a wallet without the key cannot either")
        self.n0.createwallet(wallet_name="watch", disable_private_keys=True)
        watch = self.n0.create_new_rpc_connection(mode="AUTHPROXY", client_timeout=SIGN_RPC_TIMEOUT) / "wallet/watch"
        self.import_descriptor(watch, self.n0, key_a["pubkey"])
        self.import_descriptor(watch, self.n0, key_s["pubkey"])
        assert_raises_rpc_error(-5, "signer key is watch-only in this wallet", watch.signswapchallenge, offer_a, CHALLENGE, BINDING)
        assert_raises_rpc_error(-4, "the key of this outpoint is watch-only", watch.signswapchallenge, offer_s, CHALLENGE, BINDING)
        self.n0.createwallet(wallet_name="empty")
        empty = self.n0.create_new_rpc_connection(mode="AUTHPROXY", client_timeout=SIGN_RPC_TIMEOUT) / "wallet/empty"
        assert_raises_rpc_error(-5, "signer key is not in this wallet", empty.signswapchallenge, offer_a, CHALLENGE, BINDING)
        assert_raises_rpc_error(-8, "outpoint is not an output of this wallet", empty.signswapchallenge, offer_s, CHALLENGE, BINDING)

        self.log.info("lengths: challenge and binding are 32 bytes of hex, the signature is 16224 bytes, the id 64 hex characters")  # port-lease: not-a-bind (the signature length of SLH-DSA-SHA2-192s, a byte count)
        assert_raises_rpc_error(-8, "challenge_hex must be 32 bytes", self.a.signswapchallenge, offer_a, CHALLENGE[:-2], BINDING)
        assert_raises_rpc_error(-8, "binding_hex must be 32 bytes", self.a.signswapchallenge, offer_a, CHALLENGE, BINDING + "00")
        assert_raises_rpc_error(-8, "challenge_hex must be 32 bytes", self.a.signswapchallenge, offer_a, "zz" * 32, BINDING)
        assert_raises_rpc_error(-8, "offer_id must be 64 hex characters", self.a.signswapchallenge, "zz", CHALLENGE, BINDING)
        assert_raises_rpc_error(-8, "challenge_hex must be 32 bytes", self.n1.verifyswapchallenge, offer_a, CHALLENGE + "00", BINDING, sig_a)
        assert_raises_rpc_error(-8, "binding_hex must be 32 bytes", self.n1.verifyswapchallenge, offer_a, CHALLENGE, BINDING[:-2], sig_a)
        assert_raises_rpc_error(-8, "signature_hex must be 16224 bytes", self.n1.verifyswapchallenge, offer_a, CHALLENGE, BINDING, sig_a[:-2])  # port-lease: not-a-bind (the signature length, a byte count)
        assert_raises_rpc_error(-8, "offer_id must be 64 hex characters", self.n1.verifyswapchallenge, "zz", CHALLENGE, BINDING, sig_a)

        self.log.info("regtest: no swap offer board, both RPCs refuse")
        self.n2.createwallet(wallet_name="r")
        regtest_wallet = self.n2.get_wallet_rpc("r")
        unavailable = "swap offers are not available on this chain"
        assert_raises_rpc_error(-1, unavailable, regtest_wallet.signswapchallenge, offer_a, CHALLENGE, BINDING)
        assert_raises_rpc_error(-1, unavailable, self.n2.verifyswapchallenge, offer_a, CHALLENGE, BINDING, sig_a)


if __name__ == "__main__":
    RpcMnhSwapChallengeTest(__file__).main()

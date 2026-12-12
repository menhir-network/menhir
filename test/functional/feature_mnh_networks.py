#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the Menhir main and test chain identities.

Node 0 runs the test chain with -testnet, node 1 the test chain with -chain=test, and node 2 is
switched to the main chain (no network flag, data in the datadir root) before the first case.

Covered: (a) main genesis and datadir, (b) both test selectors, (c) test mining at the test
difficulty with a P2MR address and the spend of its first matured coinbase, (d) pq_only_outputs
on the test chain through sendrawtransaction
and submitblock with controls, (e) the P2P magic of main and test, (f) main and test nodes do not
handshake while two test nodes do, and (g) the -testnet help text of menhird."""

import hashlib
import os
import socket
import struct
import subprocess
import time
from io import BytesIO

from test_framework.blocktools import (
    MNH_AUXPOW_BIT,
    add_witness_commitment,
    create_block,
    create_coinbase,
    wrap_with_filler_parent,
)
from test_framework.messages import (
    COIN,
    SEQUENCE_FINAL,
    CBlock,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    msg_version,
    tx_from_hex,
)
from test_framework import messages
from test_framework.script import CScript, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    p2p_port,
    wait_until_helper_internal,
    write_config,
)

MAIN_GENESIS = "00000000765c63aea629e48fc9452e19ce591b889151cc57cd88869f9ad680cd"
TEST_GENESIS = "00000141eca2f0bd7e6d59a19f8b8d3520b37fb9580f46bdae0bb5fc03c9c57b"
MAIN_MAGIC = bytes.fromhex("d4cec8d0")
TEST_MAGIC = bytes.fromhex("d4cec8d1")
BITCOIN_MAIN_MAGIC = bytes.fromhex("f9beb4d9")
TESTNET3_MAGIC = bytes.fromhex("0b110907")
PROTOCOL_VERSION = 70016  # src/version.h
REJECT = "bad-txns-nonpq-output"
P2MR_SEED = hashlib.shake_256(b"MNH-5 functional key").digest(72)
P2WPKH_SCRIPT = bytes([0x00, 0x14]) + hashlib.sha256(b"p2wpkh").digest()[:20]
COMMON_ARGS = ["-listen=1", "-dnsseed=0", "-fixedseeds=0", "-debug=net", "-prune=550"]


def to_hex(obj):
    return obj.serialize().hex()


def frame(magic, command, payload):
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return magic + command.ljust(12, b"\x00") + struct.pack("<I", len(payload)) + checksum + payload


def recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def handshake_as(port, magic):
    """Version handshake as a v1 peer that speaks `magic`. True if the node sends version and verack
    with the same magic; False if it closes the connection, sends another magic or stays silent."""
    version = msg_version()
    version.nVersion = PROTOCOL_VERSION  # msg_version defaults to 0, which the node drops as obsolete
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(frame(magic, b"version", version.serialize()))
            got_version = got_verack = False
            for _ in range(12):  # the node sends a few feature messages before its verack
                header = recv_exact(sock, 24)
                if header is None or header[:4] != magic:
                    return False
                size = struct.unpack("<I", header[16:20])[0]
                if recv_exact(sock, size) is None:
                    return False
                command = header[4:16].rstrip(b"\x00")
                if command == b"version":
                    got_version = True
                    sock.sendall(frame(magic, b"verack", b""))
                elif command == b"verack":
                    got_verack = True
                if got_version and got_verack:
                    return True
    except OSError:  # a reset or a timeout is a refused handshake
        return False
    return False


def wrong_magic_log_line(magic):
    return f"Header error: Wrong MessageStart {magic.hex()} received"


class MnhNetworksTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "testnet3"  # framework layout of -testnet: testnet=1 and a [test] section
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [
            COMMON_ARGS,
            COMMON_ARGS + ["-testnet=0", "-chain=test"],  # the same test chain through -chain
            COMMON_ARGS,  # node 2 is switched to main in run_test
        ]

    def setup_network(self):
        # Start the nodes without the framework's chain of connections: the handshakes are what case (f) tests.
        self.setup_nodes()

    def grind_header(self, header_hex):
        """The filler parent's nonce, ground by the C++ grinder (menhir-util grind) from 0 to the first that meets nBits."""
        argv = self.get_binaries().util_argv() + ["grind", header_hex]
        return subprocess.run(argv, check=True, capture_output=True, text=True).stdout.strip()

    @staticmethod
    def aux_chain_id(node):
        """The AuxPoW chain ID of the Menhir chain the node runs: main and test carry their own."""
        return {"main": 0x4D5E, "test": 0x4D7E}[node.getblockchaininfo()["chain"]]

    def spaced_block(self, node, coinbase_script, ntime):
        """The next block on the tip, stamped ntime, at the test difficulty of its parent, with a filler AuxPoW parent."""
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        coinbase = create_coinbase(height, script_pubkey=CScript(coinbase_script))
        block = create_block(hashprev=int(tip, 16), coinbase=coinbase, ntime=ntime)
        block.nBits = int(node.getblockheader(tip)["bits"], 16)
        add_witness_commitment(block)
        wrap_with_filler_parent(block, self.aux_chain_id(node), grind=self.grind_header)
        return block

    def block_at_tip(self, node, coinbase_script, *, fees=0, txs=()):
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        # One target spacing after the tip: a shorter gap would harden the test difficulty under relative ASERT (MNH-6.1).
        ntime = node.getblockheader(tip)["time"] + 600
        coinbase = create_coinbase(height, script_pubkey=CScript(coinbase_script), fees=fees)
        block = create_block(hashprev=int(tip, 16), coinbase=coinbase, ntime=ntime, txlist=list(txs))
        block.nBits = int(node.getblockheader(tip)["bits"], 16)  # the test chain's difficulty, not regtest's
        add_witness_commitment(block)
        wrap_with_filler_parent(block, self.aux_chain_id(node), grind=self.grind_header)
        return block

    def coinbase_at(self, node, height):
        block = CBlock()
        block.deserialize(BytesIO(bytes.fromhex(node.getblock(node.getblockhash(height), 0))))
        return block.vtx[0]

    @staticmethod
    def spend(prev_tx, n, outputs):
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(prev_tx.txid_int, n), b"", SEQUENCE_FINAL))
        tx.vout = outputs
        return tx

    def signed_spend(self, node, prev_tx, outputs):
        """Spends output 0 of prev_tx, a P2MR output, with the SLH-DSA key of P2MR_SEED signed by the node."""
        tx = self.spend(prev_tx, 0, outputs)
        prev = {
            "txid": prev_tx.txid_hex,
            "vout": 0,
            "scriptPubKey": self.p2mr_script.hex(),
            "amount": prev_tx.vout[0].nValue / COIN,
        }
        signed = node.signrawtransactionwithkey(to_hex(tx), [f"slh:{self.seckey}"], [prev])
        assert signed["complete"], signed
        return tx_from_hex(signed["hex"])

    def switch_node_to_main(self, node):
        """Restart node with the main chain: no network flag, data in the datadir root."""
        node.stop_node()
        # The framework started node 2 on the test chain: its mnhtest/ holds nothing but the first start.
        self.cleanup_folder(os.path.join(node.datadir_path, "mnhtest"))
        # The rewrite drops the framework's bind=127.0.0.1 unless it is passed again: without it the node
        # listens on every interface (MEDIUM 1 of review r1).
        write_config(node.bitcoinconf, n=node.index, chain="", extra_config="bind=127.0.0.1\n")
        node.chain = ""
        node.start()
        node.wait_for_rpc_connection()
        with open(node.bitcoinconf, encoding="utf-8") as f:
            assert "bind=127.0.0.1" in f.read().splitlines(), "bind=127.0.0.1 missing after the rewrite"

    def debug_log(self, node):
        with open(node.debug_log_path, encoding="utf-8") as f:
            return f.read()

    def run_test(self):
        messages.AUXPOW_VERSION_BIT = MNH_AUXPOW_BIT  # the test chain carries the AuxPoW bit (MNH-101)
        main, test_a, test_b = self.nodes[2], self.nodes[0], self.nodes[1]

        self.log.info("switch node 2 to the main chain")
        self.switch_node_to_main(main)

        self.log.info("(a) main: genesis, chain name, data in the datadir root")
        assert_equal(main.getblockhash(0), MAIN_GENESIS)
        assert_equal(main.getblockchaininfo()["chain"], "main")
        assert os.path.isdir(os.path.join(main.datadir_path, "blocks"))
        assert not os.path.isdir(os.path.join(main.datadir_path, "mnhtest"))

        self.log.info("(b) test: -testnet and -chain=test give the same genesis, data in mnhtest/")
        for node in (test_a, test_b):
            assert_equal(node.getblockhash(0), TEST_GENESIS)
            assert_equal(node.getblockchaininfo()["chain"], "test")
            assert os.path.isdir(os.path.join(node.datadir_path, "mnhtest", "blocks"))
            assert not os.path.isdir(os.path.join(node.datadir_path, "testnet3"))

        self.log.info("(c) createslhdsakey gives a tmnh1 address; test mining at the test difficulty; the first P2MR coinbase spends")
        key = test_a.createslhdsakey(P2MR_SEED.hex())
        assert key["address"].startswith("tmnh1"), key["address"]
        self.p2mr_script = bytes.fromhex(key["scriptPubKey"])
        self.seckey = key["seckey"]
        # The test chain retargets with relative ASERT (MNH-6.1): blocks mined back to back in real time harden the test
        # difficulty (correct behaviour, but it makes 101 blocks slow to mine), and mocktime is not available on this chain. So
        # the 101 blocks are stamped one target spacing apart, every block carries its filler AuxPoW parent, and each
        # block is submitted. At this schedule the target stays at the test difficulty.
        genesis_time = test_a.getblockheader(test_a.getblockhash(0))["time"]
        for height in range(1, 102):  # block 1 matures at 101
            block = self.spaced_block(test_a, self.p2mr_script, genesis_time + 600 * height)
            if height == 1:
                assert_equal(block.nBits, 0x1E01FFFF)
            assert_equal(test_a.submitblock(block.serialize().hex()), None)
        assert_equal(test_a.getblockcount(), 101)
        cb1 = self.coinbase_at(test_a, 1)
        spent = self.signed_spend(test_a, cb1, [CTxOut(50 * COIN - 1000, CScript(self.p2mr_script))])
        assert_equal(test_a.sendrawtransaction(to_hex(spent)), spent.txid_hex)
        block = self.block_at_tip(test_a, self.p2mr_script, fees=1000, txs=[spent])
        assert_equal(test_a.submitblock(to_hex(block)), None)
        assert_equal(test_a.getbestblockhash(), block.hash_hex)

        self.log.info("(d) pq_only_outputs on the test chain: P2WPKH refused, P2MR and OP_RETURN accepted")
        assert_equal(test_a.getblockcount(), 102)
        cb2 = self.coinbase_at(test_a, 2)  # a second P2MR coinbase, matured in block 102
        tip = test_a.getbestblockhash()
        bad = self.spend(cb2, 0, [CTxOut(50 * COIN - 1000, CScript(P2WPKH_SCRIPT))])
        assert_raises_rpc_error(-26, REJECT, test_a.sendrawtransaction, to_hex(bad))
        block = self.block_at_tip(test_a, self.p2mr_script, fees=1000, txs=[bad])
        assert_equal(test_a.submitblock(to_hex(block)), REJECT)
        assert_equal(test_a.getbestblockhash(), tip)
        good = self.signed_spend(test_a, cb2, [CTxOut(50 * COIN - 1000, CScript(self.p2mr_script)),
                                              CTxOut(0, CScript([OP_RETURN, b"menhir"]))])
        assert_equal(test_a.sendrawtransaction(to_hex(good)), good.txid_hex)
        assert_equal(test_a.getrawmempool(), [good.txid_hex])
        block = self.block_at_tip(test_a, self.p2mr_script, fees=1000, txs=[good])
        assert_equal(test_a.submitblock(to_hex(block)), None)
        assert_equal(test_a.getbestblockhash(), block.hash_hex)

        self.log.info("(e) P2P magic: each chain answers its own magic and drops the others")
        for node, own, others in (
            (test_a, TEST_MAGIC, (BITCOIN_MAIN_MAGIC, TESTNET3_MAGIC, MAIN_MAGIC)),
            (main, MAIN_MAGIC, (BITCOIN_MAIN_MAGIC, TESTNET3_MAGIC, TEST_MAGIC)),
        ):
            port = p2p_port(self.nodes.index(node))
            assert handshake_as(port, own), f"node {node.index} must complete the handshake with its own magic"
            for magic in others:
                assert not handshake_as(port, magic), f"node {node.index} must drop magic {magic.hex()}"
                wait_until_helper_internal(lambda: wrong_magic_log_line(magic) in self.debug_log(node))

        self.log.info("(f) main and test nodes do not handshake; two test nodes do")
        test_a.addnode(f"127.0.0.1:{p2p_port(2)}", "onetry")
        main.addnode(f"127.0.0.1:{p2p_port(0)}", "onetry")
        time.sleep(10)
        for node in (test_a, main):
            assert not any(p["version"] for p in node.getpeerinfo()), node.getpeerinfo()
        test_b.addnode(f"127.0.0.1:{p2p_port(0)}", "onetry")
        wait_until_helper_internal(lambda: any(p["version"] for p in test_b.getpeerinfo()))
        for node in (test_a, test_b, main):
            for peer in node.getpeerinfo():
                assert peer["addr"].startswith("127.0.0.1:"), peer["addr"]

        self.log.info("(g) menhird -help names the Menhir test chain for -testnet")
        out = subprocess.run([self.binary_paths.menhird, "-help"], capture_output=True, text=True, check=True).stdout
        lines = out.splitlines()
        starts = [i for i, line in enumerate(lines) if line.split()[:1] == ["-testnet"]]
        assert len(starts) == 1, "-testnet missing from -help"
        end = starts[0] + 1
        while end < len(lines) and lines[end].startswith("    "):  # wrapped description lines
            end += 1
        block_text = " ".join(line.strip() for line in lines[starts[0]:end])
        assert "Use the Menhir test chain. Equivalent to -chain=test. Data in the mnhtest subfolder." in block_text, block_text
        assert "testnet3" not in block_text, block_text


if __name__ == "__main__":
    MnhNetworksTest(__file__).main()

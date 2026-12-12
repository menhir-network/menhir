#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""AuxPoW merged mining on mnhregtest, with a regtest node as the Bitcoin parent. AuxPoW from height 1 on
every Menhir chain, so a native block is refused from height 1 on and no option moves the start.

Nodes 0 and 1 are mnhregtest nodes. Node 2 is a regtest node: the Bitcoin parent. An aux
block comes from createauxblock on node 0; the parent block commits to its hash in the coinbase (fa be 6d 6d, the chain
root, the tree size and a nonce), is mined and submitted to node 2, and the proof goes back to submitauxblock. Every
proof, every chain root and every slot here is built in Python from the RPC results alone: the node never checks its own
arithmetic against itself.
"""

import copy
import hashlib
import json
import os
import shutil
import struct
import urllib.request

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, script_BIP34_coinbase_height
from test_framework.messages import CBlockHeader, CTxOut, ser_compact_size
from test_framework.script import CScript, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch, TestNode
from test_framework.util import (
    Binaries,
    assert_equal,
    assert_raises_rpc_error,
    get_datadir_path,
    initialize_datadir,
    rpc_port,
)

AUX_START = 1  # MNH-101: the first height of an aux block on every Menhir chain (no option moves it)
CHAIN_ID = 0x4DD1  # mnhregtest nAuxpowChainId (DESIGN, merged mining)
AUXPOW_BIT = 8
MAGIC = bytes([0xFA, 0xBE, 0x6D, 0x6D])
SEED = hashlib.shake_256(b"MNH-11.2 functional key").digest(72)
ALT_SEED = hashlib.shake_256(b"MNH-11.2 reorg key").digest(72)  # another payout: the reorg branch must not repeat the invalid block
MAX_HEADERS_BYTES = 3_500_000
PARENT_INDEX = 5
PADDING = 7600  # OP_RETURN bytes in the parent coinbase: the coinbase stays under MAX_AUXPOW_PARENT_COINBASE_SIZE (8,192)
PREVIOUS_COMMIT = "664ad85b74d2c5624006192696ad1045a28072fd"  # the commit before MNH-68
PROVENANCE_SUFFIX = ".provenance.json"  # beside the binary: the source commit and its SHA-256, written by BUILD_COMMAND
UPGRADE_SKIP_TEXT = "upgrade check skipped"  # the test log of a run without the previous binary says so
BUILD_COMMAND = "contrib/menhir/build-previous-bitcoind.sh"


def previous_bitcoind():
    """The previous bitcoind: MENHIR_PREVIOUS_BITCOIND when set, else the cache of BUILD_COMMAND; None when it is not
    built. check_previous_bitcoind() decides whether the binary found is the right one."""
    default = os.path.join(os.path.expanduser("~"), ".cache", "menhir", "previous-bitcoind", PREVIOUS_COMMIT,
                           "bin", "bitcoind")
    path = os.environ.get("MENHIR_PREVIOUS_BITCOIND", default)
    return path if os.path.isfile(path) and os.access(path, os.X_OK) else None


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_previous_bitcoind(path, build):
    """Fails unless path is the bitcoind of PREVIOUS_COMMIT: the provenance file beside it names that commit and the
    SHA-256 of the file as it is now, and the file is not the binary under test. A wrong binary fails here: it is
    neither skipped nor passed."""
    expected = f"the bitcoind of {PREVIOUS_COMMIT}, built with {BUILD_COMMAND}"
    if os.path.realpath(path) == os.path.realpath(build) or sha256_of(path) == sha256_of(build):
        raise AssertionError(f"previous bitcoind {path} is the binary under test; it must be {expected}")
    provenance_path = path + PROVENANCE_SUFFIX
    if not os.path.isfile(provenance_path):
        raise AssertionError(f"previous bitcoind {path} has no provenance file {provenance_path}; "
                             f"it must be {expected}")
    try:
        with open(provenance_path, encoding="utf-8") as f:
            provenance = json.load(f)
        commit, recorded = provenance["commit"], provenance["sha256"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise AssertionError(f"previous bitcoind {path}: its provenance file {provenance_path} is not valid ({e}); "
                             f"it must be {expected}") from e
    if commit != PREVIOUS_COMMIT:
        raise AssertionError(f"previous bitcoind {path} was built from commit {commit}, not {PREVIOUS_COMMIT}; "
                             f"it must be {expected}")
    actual = sha256_of(path)
    if actual != recorded:
        raise AssertionError(f"previous bitcoind {path} is not the file its provenance file {provenance_path} digests "
                             f"(sha256 {actual}, recorded {recorded}); the binary was replaced; it must be {expected}")


def copy_with_provenance(src, dst):
    """Copies the binary at src, and its provenance file when it has one, to dst: the test checks and runs the copy."""
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copy2(src, dst)
    if os.path.isfile(src + PROVENANCE_SUFFIX):
        shutil.copy2(src + PROVENANCE_SUFFIX, dst + PROVENANCE_SUFFIX)


def recorded_sha256(path):
    """The SHA-256 that the provenance file beside path records."""
    with open(path + PROVENANCE_SUFFIX, encoding="utf-8") as f:
        return json.load(f)["sha256"]


def dsha(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def expected_index(nonce, chain_id, h):
    """Namecoin's getExpectedIndex, in 64-bit arithmetic as the node does it."""
    mod = 1 << h
    rand = (nonce * 1103515245 + 12345) % (1 << 64)
    rand %= mod
    rand = (rand + chain_id) % (1 << 64)
    rand = (rand * 1103515245 + 12345) % (1 << 64)
    return rand % mod


def chain_root(aux_internal, branch, index):
    """The root of the chain tree for the block hash (internal byte order), walking the branch from the leaf."""
    h = aux_internal
    for sibling in branch:
        h = dsha(sibling + h) if index & 1 else dsha(h + sibling)
        index >>= 1
    return h


def display_to_internal(hex_hash):
    return bytes.fromhex(hex_hash)[::-1]


def serialize_proof(coinbase, branch, chain_index, parent):
    """The proof: parent coinbase with witness, hashBlock (zero), parent merkle branch (empty), nIndex (zero),
    chain branch, nChainIndex, parent header."""
    return (coinbase.serialize_with_witness()
            + bytes(32) + ser_compact_size(0) + struct.pack("<i", 0)
            + ser_compact_size(len(branch)) + b"".join(branch)
            + struct.pack("<i", chain_index)
            + CBlockHeader(parent).serialize())


class AuxpowTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-rest"], ["-rest"]]
        self.upgrade_result = None  # "ran" or "skipped": set by base_datadir_upgrade, asserted by run_matrix

    # ------------------------------------------------------------------ the Bitcoin parent (node 2, -regtest)

    def start_parent(self):
        # Index 5: connect_nodes() takes a list position as the node index, so the fresh node below is node 2.
        initialize_datadir(self.options.tmpdir, PARENT_INDEX, "regtest", self.disable_autoconnect)
        self.parent = TestNode(
            PARENT_INDEX,
            get_datadir_path(self.options.tmpdir, PARENT_INDEX),
            chain="regtest",
            rpchost=None,
            timewait=self.rpc_timeout,
            timeout_factor=self.options.timeout_factor,
            binaries=self.get_binaries(),
            coverage_dir=self.options.coveragedir,
            cwd=self.options.tmpdir,
            extra_args=[],
            uses_wallet=False,
        )
        self.parent.start()
        self.parent.wait_for_rpc_connection()

    def mine_parent(self, aux_hash_hex, branch_len, nonce, padding=PADDING):
        """Mines a parent block on regtest whose coinbase commits to the aux block hash. Returns (parent block, branch,
        chain index). The parent is submitted to the parent node, which must accept it."""
        tmpl = self.parent.getblocktemplate({"rules": ["segwit"]})
        height = tmpl["height"]
        branch = [i.to_bytes(32, "little") for i in range(branch_len)]
        index = expected_index(nonce, CHAIN_ID, branch_len)
        root = chain_root(display_to_internal(aux_hash_hex), branch, index)
        data = MAGIC + root[::-1] + struct.pack("<I", 1 << branch_len) + struct.pack("<I", nonce)

        block = create_block(tmpl=tmpl, coinbase=create_coinbase(height))
        coinbase = block.vtx[0]
        coinbase.vin[0].scriptSig = bytes(script_BIP34_coinbase_height(height, padding=False)) + bytes(CScript([data]))
        if padding:
            coinbase.vout.append(CTxOut(0, CScript([OP_RETURN, bytes(padding)])))
        add_witness_commitment(block)
        block.solve()
        assert_equal(self.parent.submitblock(block.serialize().hex()), None)
        return block, branch, index

    def aux_proof(self, aux_hash_hex, branch_len=0, nonce=0, padding=PADDING):
        """The proof of aux_hash_hex: the parent block mined to the target, and its proof bytes."""
        parent, branch, index = self.mine_parent(aux_hash_hex, branch_len, nonce, padding)
        return serialize_proof(parent.vtx[0], branch, index, parent).hex(), parent

    # ------------------------------------------------------------------ helpers

    def address(self):
        return self.nodes[0].createslhdsakey(SEED.hex())["address"]

    def payout_script(self):
        return CScript(bytes.fromhex(self.nodes[0].createslhdsakey(SEED.hex())["scriptPubKey"]))

    def mine_normal(self, node, count):
        # The test syncs the nodes itself (sync_blocks), so the framework's sync wrapper is not wanted here.
        return node.generatetoaddress(count, self.address(), called_by_framework=True)

    def block_version(self, node, hash_hex):
        return node.getblockheader(hash_hex)["version"]

    def create_aux(self, node):
        return node.createauxblock(self.address())

    # ------------------------------------------------------------------ the matrix

    def run_test(self):
        self.start_parent()
        try:
            self.run_matrix()
        finally:
            self.parent.stop_node()

    def raw_aux_block(self, block, proof_hex):
        """The block with the AuxPoW proof after its 80-byte header, as the wire carries it."""
        header = block.serialize()[:80]
        return (header + bytes.fromhex(proof_hex) + block.serialize()[80:]).hex()

    def build_native_parent(self, node, aux_hash_hex):
        """A native block of this chain, mined to nBits, whose coinbase commits to aux_hash_hex. Its own hash is its
        proof of work (lane a), and its nVersion is the template's: it does not read as the AuxPoW chain ID. From height 1
        on the node refuses it, so this helper returns it unsubmitted: the self-parenting case uses it as a parent."""
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        height = tmpl["height"]
        branch = []
        index = expected_index(0, CHAIN_ID, 0)
        root = chain_root(display_to_internal(aux_hash_hex), branch, index)
        data = MAGIC + root[::-1] + struct.pack("<I", 1) + struct.pack("<I", 0)
        block = create_block(tmpl=tmpl, coinbase=create_coinbase(height, script_pubkey=self.payout_script()))
        block.vtx[0].vout[0].nValue = tmpl["coinbasevalue"]
        block.vtx[0].vin[0].scriptSig = bytes(script_BIP34_coinbase_height(height, padding=False)) + bytes(CScript([data]))
        add_witness_commitment(block)
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), "auxpow-required")
        return block

    def self_parenting(self, n0):
        """Closed case (DESIGN, self-parenting): a native header is refused as a block, so it is not a block of
        this chain. Its nVersion does not read as our chain ID, so as the parent of an aux block it is accepted as a parent,
        and it is then not a block of its own."""
        self.log.info("self-parenting: a native header is refused as a block and parents an aux block without being one")
        aux = self.create_aux(n0)
        native = self.build_native_parent(n0, aux["hash"])
        native_version = native.nVersion
        self.log.info(f"native parent nVersion=0x{native_version & 0xFFFFFFFF:08x}, chain ID reads 0x{native_version >> 16:04x}"
                      f" (ours 0x{CHAIN_ID:04x}), AuxPoW bit {'set' if native_version & (1 << AUXPOW_BIT) else 'clear'}")
        assert native_version >> 16 != CHAIN_ID
        assert not native_version & (1 << AUXPOW_BIT)
        proof_hex = serialize_proof(native.vtx[0], [], 0, native).hex()
        result = n0.submitauxblock(aux["hash"], proof_hex)
        self.log.info(f"submitauxblock result: {result}")
        tips = n0.getchaintips()
        self.log.info(f"getchaintips: {tips}")
        # Stored on a sibling branch and not connected here: BIP22 answers "inconclusive" (no validation event for the block),
        # where it answered true before MNH-11.2 r2. The block must still be in the index, checked below.
        # The aux block is accepted on the active chain: its parent is not validated, and the native header is not a block.
        assert_equal(result, None)
        assert_equal(n0.getblock(aux["hash"])["hash"], aux["hash"])
        assert_raises_rpc_error(-5, "Block not found", n0.getblock, native.hash_hex)

    def new_node(self, index, extra_args):
        """A node on the datadir at index, with this binary."""
        return TestNode(index, get_datadir_path(self.options.tmpdir, index), chain="mnhregtest", rpchost=None,
                        timewait=self.rpc_timeout, timeout_factor=self.options.timeout_factor,
                        binaries=self.get_binaries(), coverage_dir=None, cwd=self.options.tmpdir,
                        extra_args=extra_args, uses_wallet=False)

    def base_datadir_upgrade(self):
        """A datadir written by the previous binary (PREVIOUS_COMMIT, before this check) holds native blocks above height 1.
        This binary refuses it at load: a fatal error that names -reindex. With -reindex it starts at
        height 0, its native blocks being invalid here, and a datadir this binary writes starts and keeps its tip. Without
        the previous binary the check is reported as skipped in the log and the test goes on."""
        base = previous_bitcoind()
        if base is None:
            self.log.warning(f"{UPGRADE_SKIP_TEXT}: no previous bitcoind; build it with {BUILD_COMMAND} or set "
                             "MENHIR_PREVIOUS_BITCOIND")
            self.upgrade_result = "skipped"
            return
        self.upgrade_from(base, index=4)
        self.log.info("-reindex: the base datadir starts and ends at height 0, its native blocks being invalid here")
        reindexed = self.new_node(4, ["-rest", "-reindex"])
        reindexed.start()
        reindexed.wait_for_rpc_connection()
        assert_equal(reindexed.getblockcount(), 0)
        reindexed.stop_node()
        self.log.info("a datadir this binary created starts, and keeps its tip")
        new = self.new_node(4, ["-rest"])
        new.start()
        new.wait_for_rpc_connection()
        new.generatetoaddress(3, self.address(), called_by_framework=True)
        tip = new.getbestblockhash()
        new.stop_node()
        new.start()
        new.wait_for_rpc_connection()
        assert_equal(new.getbestblockhash(), tip)
        assert_equal(new.getblockcount(), 3)
        new.stop_node()
        self.upgrade_result = "ran"

    def native_at_start_height(self):
        """(F6): a stored chain whose only native block is at the start height is refused as well. The load check of
        src/init.cpp tests the start height inclusively: a '>' in its place would load this datadir. Skipped without the previous
        binary, as the upgrade is."""
        base = previous_bitcoind()
        if base is None:
            # MNH-101.3 (N5): the boundary case is not run on a host without the cache, and the log says why
            self.log.info("F6 boundary case skipped: no previous bitcoind in ~/.cache/menhir/previous-bitcoind (build it with "
                          "contrib/menhir/build-previous-bitcoind.sh); the start-height load check is not run")
            return
        self.upgrade_from(base, index=11, blocks=1)

    def upgrade_from(self, base, index, after_check=None, before_check=None, blocks=20):
        """The check of the datadir at index written by the previous binary at base. The binary is copied into this test's
        tmpdir and checked as the copy, which the node starts from. before_check, when given, changes the copy right after
        its copy and before its check; after_check runs right after the check; the copy is digested again right before the
        start. The previous node mines `blocks` native blocks (20 by default) and stops; this binary refuses that datadir at
        load, and the fatal error names -reindex."""
        previous = os.path.join(self.options.tmpdir, f"previous-{index}", "bitcoind")
        copy_with_provenance(base, previous)
        if before_check is not None:
            before_check(previous)
        check_previous_bitcoind(previous, self.binary_paths.menhird)
        if after_check is not None:
            after_check()
        recorded = recorded_sha256(previous)
        initialize_datadir(self.options.tmpdir, index, "mnhregtest", self.disable_autoconnect)
        paths = copy.copy(self.binary_paths)
        paths.menhird = previous
        # The previous binary reads bitcoin.conf: it reads this node's menhir.conf.
        conf_arg = f"-conf={get_datadir_path(self.options.tmpdir, index) / 'menhir.conf'}"
        old = TestNode(index, get_datadir_path(self.options.tmpdir, index), chain="mnhregtest", rpchost=None,
                       timewait=self.rpc_timeout, timeout_factor=self.options.timeout_factor,
                       binaries=Binaries(paths, None), coverage_dir=None, cwd=self.options.tmpdir,
                       extra_args=[conf_arg], uses_wallet=False)
        actual = sha256_of(paths.menhird)
        if actual != recorded:
            raise AssertionError(f"the node would start from {paths.menhird}, sha256 {actual}, "
                                 f"recorded {recorded}: the previous binary was replaced after its check")
        old.start()
        old.wait_for_rpc_connection()
        old.generatetoaddress(blocks, self.address(), called_by_framework=True)
        old.stop_node()
        self.log.info("the stored chain has native blocks from height 1 on: this binary refuses the datadir at load")
        self.new_node(index, ["-rest"]).assert_start_raises_init_error(
            expected_msg=r"the stored chain has a block without the AuxPoW bit at height \d+, which this chain refuses "
                         r"from height 1: run with -reindex",
            match=ErrorMatch.PARTIAL_REGEX)

    def upgrade_after_cache_swap(self):
        """The cached previous bitcoind is replaced right after its check, by another binary (the reviewer's
        reproduction). The upgrade runs from a private copy of the cache, so the user's cache is never written: the copy
        is replaced at that moment, and the node must still start from the bytes that were checked. Skipped without a
        previous binary, as the upgrade is."""
        base = previous_bitcoind()
        if base is None:
            return
        cache = os.path.join(self.options.tmpdir, "cache", "bitcoind")
        copy_with_provenance(base, cache)

        def replace_cache():
            replacement = cache + ".replacement"
            shutil.copy2(self.binary_paths.menhird, replacement)
            os.replace(replacement, cache)

        self.upgrade_from(cache, index=6, after_check=replace_cache)

    def copy_tampered_before_check_is_refused(self):
        """The check decides on the copy, the file the node starts from, not on the source it was copied from.
        The copy is changed between its copy and its check, three ways, and each change is refused by the check with its
        own message and never started: a flipped byte; a digest in its provenance file that is not the file's; a commit in
        its provenance file that is not PREVIOUS_COMMIT, with the bytes and the digest right, which only the check reads.
        Skipped without a previous binary, as the upgrade is."""
        base = previous_bitcoind()
        if base is None:
            return

        def flip_first_byte(path):
            with open(path, "r+b") as f:
                first = f.read(1)
                f.seek(0)
                f.write(bytes([first[0] ^ 0xFF]))

        def set_provenance(key, value):
            def tamper(path):
                with open(path + PROVENANCE_SUFFIX, encoding="utf-8") as f:
                    provenance = json.load(f)
                provenance[key] = value
                with open(path + PROVENANCE_SUFFIX, "w", encoding="utf-8") as f:
                    json.dump(provenance, f)
            return tamper

        cases = [
            ("a flipped byte of the copy", 7, flip_first_byte, "is not the file its provenance file"),
            ("a digest of the copy's provenance file that is not the file's digest", 8,
             set_provenance("sha256", "0" * 64), "is not the file its provenance file"),
            ("a commit of the copy's provenance file that is not PREVIOUS_COMMIT", 9,
             set_provenance("commit", "0" * 40), "was built from commit"),
        ]
        problems = []
        for what, index, tamper, reason in cases:
            path = os.path.join(self.options.tmpdir, f"previous-{index}", "bitcoind")
            try:
                self.upgrade_from(base, index=index, before_check=tamper)
            except AssertionError as e:
                if f"previous bitcoind {path} {reason}" in str(e):
                    self.log.info(f"{what}: refused by the check of the copy")
                else:
                    problems.append(f"{what}: refused, but not by the check of the copy: {e}")
                continue
            problems.append(f"{what}: the copy was accepted, and the node started from it")
        assert not problems, "\n".join(problems)

    def assert_upgrade_outcome(self):
        """The upgrade check ran with the previous binary. Without one it is skipped, and the test log the framework
        writes must say so: a call that never happens, a skip that returns quietly or a missing log line fails here."""
        if previous_bitcoind() is not None:
            assert_equal(self.upgrade_result, "ran")
            return
        assert_equal(self.upgrade_result, "skipped")
        with open(os.path.join(self.options.tmpdir, "test_framework.log"), encoding="utf-8") as f:
            text = f.read()
        assert f"(WARNING): {UPGRADE_SKIP_TEXT}" in text, "the test log has no WARNING line for the upgrade skip"

    def run_matrix(self):
        self.base_datadir_upgrade()
        self.assert_upgrade_outcome()
        self.upgrade_after_cache_swap()
        self.copy_tampered_before_check_is_refused()
        self.native_at_start_height()
        n0, n1 = self.nodes[0], self.nodes[1]
        self.disconnect_nodes(0, 1)

        self.log.info("createauxblock is refused on -regtest, which has no merged mining")
        assert_raises_rpc_error(-32601, "createauxblock: this chain has no merged mining", self.parent.createauxblock,
                                "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080")

        self.log.info("from height 1 on, a block without the AuxPoW bit is refused with auxpow-required")
        self.build_native_parent(n0, "00" * 32)  # asserts the refusal
        assert_equal(n0.getblockcount(), 0)

        self.log.info("activation: the first aux block is at height 1; the aux block of the tip is mined through the parent")
        aux = self.create_aux(n0)
        assert_equal(aux["chainid"], CHAIN_ID)
        assert_equal(aux["height"], AUX_START)
        assert_equal(aux["bits"], "207fffff")
        proof_hex, _ = self.aux_proof(aux["hash"])
        assert_equal(n0.submitauxblock(aux["hash"], proof_hex), None)
        assert_equal(n0.getblockcount(), AUX_START)
        assert_equal(n0.getbestblockhash(), aux["hash"])
        assert_equal(self.block_version(n0, aux["hash"]) & (1 << AUXPOW_BIT), 1 << AUXPOW_BIT)

        self.log.info("the aux block syncs to node 1 by headers and block relay")
        self.connect_nodes(0, 1)
        self.sync_blocks([n0, n1])
        assert_equal(n1.getbestblockhash(), aux["hash"])

        self.log.info("the proof round-trips: getblockheader hex and REST headers carry the proof")
        header_hex = n0.getblockheader(aux["hash"], False)
        assert_equal(len(bytes.fromhex(header_hex)), 80 + len(bytes.fromhex(proof_hex)))
        raw = n0.getblock(aux["hash"], 0)
        assert_equal(raw[:len(header_hex)], header_hex)
        rest = urllib.request.urlopen(f"http://127.0.0.1:{rpc_port(0)}/rest/headers/{aux['hash']}.hex?count=1").read().decode().strip()
        assert_equal(rest, header_hex)
        rest_bin = urllib.request.urlopen(f"http://127.0.0.1:{rpc_port(0)}/rest/headers/{aux['hash']}.bin?count=1").read()
        assert_equal(rest_bin.hex(), header_hex)

        self.log.info("submitauxblock refuses an unknown hash, malformed hex and a proof for another block")
        assert_raises_rpc_error(-8, "block hash unknown", n0.submitauxblock, "00" * 32, proof_hex)
        assert_raises_rpc_error(-22, "auxpow is not hex", n0.submitauxblock, aux["hash"], "zz")
        assert_raises_rpc_error(-8, "invalid block hash hex", n0.submitauxblock, "zz", proof_hex)
        assert_raises_rpc_error(-22, "auxpow does not deserialize: trailing bytes after the proof",
                                n0.submitauxblock, aux["hash"], proof_hex + "00")
        assert_raises_rpc_error(-5, "Error: Invalid address", n0.createauxblock, "notanaddress")

        self.log.info("a proof with one byte of the chain branch changed is rejected with its reason")
        other = self.create_aux(n0)
        branch_proof, parent = self.aux_proof(other["hash"], branch_len=1, nonce=5)
        raw_proof = bytearray(bytes.fromhex(branch_proof))
        coinbase_len = len(parent.vtx[0].serialize_with_witness())
        branch_at = coinbase_len + 32 + 1 + 4 + 1
        raw_proof[branch_at] ^= 0x01
        # submitauxblock answers as submitblock does (MNH-11.2 r2, LOW 9): null when accepted, the reason otherwise.
        assert_equal(n0.submitauxblock(other["hash"], raw_proof.hex()), "auxpow-magic-not-before-root")
        # A proof for another block: its chain root is the other hash, which the coinbase of this proof does not carry.
        assert_equal(n0.submitauxblock(other["hash"], proof_hex), "auxpow-magic-not-before-root")
        assert_equal(n0.submitauxblock(other["hash"], branch_proof), None)
        assert_equal(n0.getblockcount(), AUX_START + 1)
        assert_equal(n0.submitauxblock(other["hash"], branch_proof), "duplicate")

        self.log.info("the aux block cache keeps 16 blocks for a tip: the oldest is unknown, the newest is still answered")
        cached = []
        for i in range(17):
            address = n0.createslhdsakey(hashlib.shake_256(b"MNH-11.2 cache %d" % i).digest(72).hex())["address"]
            cached.append(n0.createauxblock(address)["hash"])
        assert_raises_rpc_error(-8, "block hash unknown", n0.submitauxblock, cached[0], proof_hex)
        assert_equal(n0.submitauxblock(cached[-1], proof_hex), "auxpow-magic-not-before-root")

        self.log.info("a block mined independently after activation is accepted")
        self.mine_normal(n0, 1)
        self.sync_blocks([n0, n1])
        assert_equal(n1.getblockcount(), AUX_START + 2)

        self.log.info("restart with aux blocks: the proofs reload and the index-load check passes")
        tip = n0.getbestblockhash()
        self.restart_node(0, extra_args=["-rest"])
        assert_equal(n0.getbestblockhash(), tip)
        assert_equal(n0.getblockheader(aux["hash"], False), header_hex)

        self.log.info("-reindex rebuilds the proof keys from the block files")
        self.restart_node(0, extra_args=["-rest", "-reindex"])
        self.wait_until(lambda: n0.getblockcount() == AUX_START + 2, timeout=120)
        assert_equal(n0.getbestblockhash(), tip)
        # Restart after the reindex, before the check: the proof is read back from the rebuilt keys (LOW 11).
        self.restart_node(0, extra_args=["-rest"])
        assert_equal(n0.getbestblockhash(), tip)
        assert_equal(n0.getblockheader(aux["hash"], False), header_hex)
        self.connect_nodes(0, 1)
        self.sync_blocks([n0, n1])

        self.self_parenting(n0)

        self.log.info("a reorg from the first aux block: node 1 forks at the activation height and mines a longer chain; node 0 drops its aux blocks")
        fork_height = AUX_START
        fork_hash = n0.getblockhash(fork_height)
        old_aux_hash = aux["hash"]
        self.sync_blocks([n0, n1])
        self.disconnect_nodes(0, 1)
        n1.invalidateblock(fork_hash)
        alt_address = n1.createslhdsakey(ALT_SEED.hex())["address"]
        n1.generatetoaddress(n0.getblockcount() - fork_height + 3, alt_address, called_by_framework=True)
        self.connect_nodes(0, 1)
        self.sync_blocks([n0, n1])
        assert_equal(n0.getbestblockhash(), n1.getbestblockhash())
        assert_equal(n0.getblockcount(), n1.getblockcount())
        assert n0.getblock(old_aux_hash)["confirmations"] == -1
        self.log.info(f"node 0 now at height {n0.getblockcount()}; the old aux block at {AUX_START} is off the active chain")

        self.log.info("-mnhauxpowheight is no longer an option of any chain")
        self.stop_node(1)
        initialize_datadir(self.options.tmpdir, 6, "mnhregtest", self.disable_autoconnect)
        refused = TestNode(6, get_datadir_path(self.options.tmpdir, 6), chain="mnhregtest", rpchost=None,
                           timewait=self.rpc_timeout, timeout_factor=self.options.timeout_factor,
                           binaries=self.get_binaries(), coverage_dir=None, cwd=self.options.tmpdir,
                           extra_args=[], uses_wallet=False)
        refused.assert_start_raises_init_error(
            extra_args=[f"-mnhauxpowheight={AUX_START}"],
            expected_msg=f"Error: Error parsing command line arguments: Invalid parameter -mnhauxpowheight={AUX_START}")
        self.start_node(1, extra_args=self.extra_args[1])

        self.log.info("headers sync of more aux headers than one 3,500,000-byte response completes")
        big_tip = self.mine_big(n0, 500)
        fresh = self.start_second_mnhregtest(2)
        self.connect_nodes(0, 2)
        self.wait_until(lambda: fresh.getblockcount() == big_tip, timeout=600)
        assert_equal(fresh.getbestblockhash(), n0.getbestblockhash())
        self.log.info("done")

    def mine_big(self, node, count):
        for _ in range(count):
            aux = self.create_aux(node)
            proof_hex, _ = self.aux_proof(aux["hash"])
            assert_equal(node.submitauxblock(aux["hash"], proof_hex), None)
        return node.getblockcount()

    def start_second_mnhregtest(self, index):
        initialize_datadir(self.options.tmpdir, index, "mnhregtest", self.disable_autoconnect)
        node = TestNode(
            index,
            get_datadir_path(self.options.tmpdir, index),
            chain="mnhregtest",
            rpchost=None,
            timewait=self.rpc_timeout,
            timeout_factor=self.options.timeout_factor,
            binaries=self.get_binaries(),
            coverage_dir=self.options.coveragedir,
            cwd=self.options.tmpdir,
            extra_args=["-rest"],
            uses_wallet=False,
        )
        node.start()
        node.wait_for_rpc_connection()
        self.nodes.append(node)
        return node


if __name__ == "__main__":
    AuxpowTest(__file__).main()

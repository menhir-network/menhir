#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""AuxPoW only, from height 1 on every Menhir chain.

On mnhregtest and mnhdevnet a block whose nVersion lacks the AuxPoW bit is refused with auxpow-required from height 1 on,
whatever its own hash, by submitblock and by header relay; an aux block at height 1 is accepted; generatetoaddress mines
aux blocks only; the proof the node writes is the filler of DESIGN, byte for byte as wrap_with_filler_parent writes it.
On regtest, which has no AuxPoW bit, native blocks are accepted at any height and generatetoaddress mines native blocks.
-mnhauxpowheight is no longer an option of any chain.
"""

import hashlib
import importlib.util
import os
from io import BytesIO

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
    wrap_with_filler_parent,
)
from test_framework.messages import (
    CBlock,
    CBlockHeader,
    CTransaction,
    deser_vector,
    msg_headers,
)
from test_framework.p2p import P2PInterface
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import TestNode
from test_framework.util import assert_equal, get_datadir_path, initialize_datadir

SEED = hashlib.shake_256(b"MNH-101 functional key").digest(72)
LOCAL_AUX_CHAIN_ID = 0x4DD1  # nAuxpowChainId of mnhregtest and mnhdevnet (DESIGN, merged mining)
AUXPOW_BIT = 8
DEVNET_GENESIS_TIME = 1700000000
DEVNET_EASY_POW_LIMIT = "0000ffff00000000000000000000000000000000000000000000000000000000"  # the unit tests' easy limit
REGTEST_DESCRIPTOR = "addr(bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080)"


def has_aux_bit(version):
    return bool(version & (1 << AUXPOW_BIT))


def aux_chain_id(version):
    return version >> 16


class AuxPowOnlyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1

    def start_extra(self, index, chain, extra_args):
        """A node of another chain, on a fresh datadir: the framework starts only the chain of set_test_params."""
        initialize_datadir(self.options.tmpdir, index, chain, self.disable_autoconnect)
        node = TestNode(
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
            uses_wallet=False,
        )
        node.start()
        node.wait_for_rpc_connection()
        return node

    def refuse_start(self, index, chain, extra_args, expected_msg):
        """A node that must not start with these arguments: it is created stopped, on a fresh datadir."""
        initialize_datadir(self.options.tmpdir, index, chain, self.disable_autoconnect)
        node = TestNode(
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
            uses_wallet=False,
        )
        node.assert_start_raises_init_error(extra_args=extra_args, expected_msg=expected_msg)

    def payout_address(self, node):
        return node.createslhdsakey(SEED.hex())["address"]

    def payout_script(self, node):
        return CScript(bytes.fromhex(node.createslhdsakey(SEED.hex())["scriptPubKey"]))

    def template_block(self, node, script_pubkey):
        """The block the template of node gives, with its coinbase and witness commitment; nVersion is the template's."""
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        block = create_block(tmpl=tmpl, coinbase=create_coinbase(tmpl["height"], script_pubkey=script_pubkey))
        block.vtx[0].vout[0].nValue = tmpl["coinbasevalue"]
        add_witness_commitment(block)
        return block

    def native_block(self, node, script_pubkey=None):
        """A block without the AuxPoW bit, mined to nBits: its own hash is its proof of work, where the chain has no AuxPoW."""
        block = self.template_block(node, script_pubkey)
        block.solve()
        return block

    def aux_block(self, node, script_pubkey=None):
        """A block with the AuxPoW bit and the filler proof of DESIGN (wrap_with_filler_parent, in place of solve)."""
        block = self.template_block(node, script_pubkey)
        wrap_with_filler_parent(block)
        return block

    def auxpow_required_lines(self, node):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log_file:
            return log_file.read().count("auxpow-required")

    def relay_refused(self, node, block, height_text):
        """A native header relayed to the node is refused at the header stage: the peer is disconnected and the node logs
        auxpow-required for it (item 9: the log, not only the disconnect)."""
        before = self.auxpow_required_lines(node)
        peer = node.add_p2p_connection(P2PInterface())
        peer.send_without_ping(msg_headers([CBlockHeader(block)]))
        peer.wait_for_disconnect(timeout=30)
        self.wait_until(lambda: self.auxpow_required_lines(node) > before, timeout=30)
        self.log.info("header relay at %s: refused with auxpow-required", height_text)

    def load_bridge(self):
        """The stratum bridge module of the source tree, for its parent builders (the functional test pins them to the node)."""
        path = os.path.join(self.config["environment"]["SRCDIR"], "contrib", "menhir", "stratum_bridge.py")
        spec = importlib.util.spec_from_file_location("stratum_bridge", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def run_test(self):
        n0 = self.nodes[0]

        self.log.info("-mnhauxpowheight is refused as an unknown option")
        self.refuse_start(3, "mnhregtest", ["-mnhauxpowheight=1"],
                          "Error: Error parsing command line arguments: Invalid parameter -mnhauxpowheight=1")

        self.log.info("mnhregtest: a native block at height 1 and at height 2 is refused with auxpow-required")
        native1 = self.native_block(n0, self.payout_script(n0))
        assert_equal(n0.submitblock(native1.serialize().hex()), "auxpow-required")
        assert_equal(n0.getblockcount(), 0)
        self.relay_refused(n0, native1, "height 1")

        self.log.info("mnhregtest: an aux block at height 1 is accepted")
        aux1 = self.aux_block(n0, self.payout_script(n0))
        assert_equal(n0.submitblock(aux1.serialize().hex()), None)
        assert_equal(n0.getblockcount(), 1)
        assert_equal(n0.getbestblockhash(), aux1.hash_hex)
        assert has_aux_bit(n0.getblockheader(aux1.hash_hex)["version"])

        self.log.info("mnhregtest: a native block at height 2 is refused, by submitblock and by header relay")
        native2 = self.native_block(n0, self.payout_script(n0))
        assert_equal(n0.submitblock(native2.serialize().hex()), "auxpow-required")
        self.relay_refused(n0, native2, "height 2")
        assert_equal(n0.getblockcount(), 1)

        self.log.info("mnhregtest: the aux block at height 2 is accepted")
        aux2 = self.aux_block(n0, self.payout_script(n0))
        assert_equal(n0.submitblock(aux2.serialize().hex()), None)
        assert_equal(n0.getblockcount(), 2)

        self.log.info("mnhregtest: the proof the node writes is the filler of wrap_with_filler_parent, byte for byte")
        raw = bytes.fromhex(n0.getblock(aux2.hash_hex, 0))
        f = BytesIO(raw)
        header = CBlockHeader()
        header.deserialize(f)  # reads the proof after the 80 bytes: the AuxPoW bit is set on this chain
        txs = deser_vector(f, CTransaction)
        assert_equal(f.read(), b"")
        parent = CBlockHeader()
        parent.deserialize(BytesIO(header.auxpow_proof[-80:]))
        wrapped = CBlock(header)
        wrapped.vtx = txs
        wrap_with_filler_parent(wrapped)
        assert_equal(wrapped.serialize(), raw)
        assert_equal(parent.nVersion, 1)
        assert_equal(parent.nBits, aux2.nBits)

        self.log.info("the proof of blocks the node mined (generatetoaddress) is the filler of wrap_with_filler_parent, byte for byte")
        mined_base = n0.getblockcount()
        for _ in range(3):
            mined_hash = n0.generatetoaddress(1, self.payout_address(n0), called_by_framework=True)[0]
            mined_raw = bytes.fromhex(n0.getblock(mined_hash, 0))
            mined_f = BytesIO(mined_raw)
            mined_header = CBlockHeader()
            mined_header.deserialize(mined_f)
            mined_txs = deser_vector(mined_f, CTransaction)
            assert_equal(mined_f.read(), b"")
            mined = CBlock(mined_header)
            mined.vtx = mined_txs
            wrap_with_filler_parent(mined)
            assert_equal(mined.serialize(), mined_raw)

        self.log.info("the stratum bridge's parent builders give the node's filler bytes, with the extranonces zero (one layout)")
        bridge = self.load_bridge()
        parent_nonce = CBlockHeader()
        parent_nonce.deserialize(BytesIO(mined_header.auxpow_proof[-80:]))
        coinbase = bridge.filler_coinbase(bytes.fromhex(mined_hash), bytes(4), bytes(4), b"")
        merkle = hashlib.sha256(hashlib.sha256(coinbase).digest()).digest()
        parent = bridge.filler_parent_header(1, bytes(32), merkle, mined_header.nTime, mined_header.nBits, parent_nonce.nNonce)
        assert_equal(bridge.filler_proof(coinbase, parent), mined_header.auxpow_proof)

        self.log.info("mnhregtest: generateblock without submitting returns a block with the filler proof")
        generated_hex = n0.generateblock(self.payout_address(n0), [], False, called_by_framework=True)["hex"]
        generated_header = CBlockHeader()
        generated_header.deserialize(BytesIO(bytes.fromhex(generated_hex)))
        assert has_aux_bit(generated_header.nVersion)
        assert_equal(aux_chain_id(generated_header.nVersion), LOCAL_AUX_CHAIN_ID)
        assert_equal(n0.getblockcount(), mined_base + 3)

        self.log.info("mnhregtest: generatetoaddress mines 200 blocks, all with the AuxPoW bit and this chain's ID")
        hashes = n0.generatetoaddress(200, self.payout_address(n0), called_by_framework=True)
        assert_equal(len(hashes), 200)
        for block_hash in hashes:
            version = n0.getblockheader(block_hash)["version"]
            assert has_aux_bit(version), block_hash
            assert_equal(aux_chain_id(version), LOCAL_AUX_CHAIN_ID)
        assert_equal(n0.getblockcount(), mined_base + 3 + 200)

        self.log.info("regtest: native blocks at height 1 and beyond are accepted, and generatetoaddress mines native blocks")
        r = self.start_extra(1, "regtest", [])
        for _ in range(2):
            block = self.native_block(r)
            assert_equal(r.submitblock(block.serialize().hex()), None)
        generated = r.generatetodescriptor(3, REGTEST_DESCRIPTOR, called_by_framework=True)
        for block_hash in generated:
            assert not has_aux_bit(r.getblockheader(block_hash)["version"])
        assert_equal(r.getblockcount(), 5)
        r.stop_node()

        self.log.info("mnhdevnet: the same rule from height 1")
        d = self.start_extra(
            2,
            "mnhdevnet",
            [f"-mnhdevnetgenesistime={DEVNET_GENESIS_TIME}", f"-mnhdevnetpowlimit={DEVNET_EASY_POW_LIMIT}"],
        )
        native = self.native_block(d, self.payout_script(d))
        assert_equal(d.submitblock(native.serialize().hex()), "auxpow-required")
        aux = self.aux_block(d, self.payout_script(d))
        assert_equal(d.submitblock(aux.serialize().hex()), None)
        assert_equal(d.getblockcount(), 1)
        generated = d.generatetoaddress(2, self.payout_address(d), called_by_framework=True)
        for block_hash in generated:
            assert has_aux_bit(d.getblockheader(block_hash)["version"])
        d.stop_node()


if __name__ == "__main__":
    AuxPowOnlyTest(__file__).main()

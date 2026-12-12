#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""(M11): createauxblock reserves the weight of the largest proof on mnhregtest.

A proof is part of the aux block, so its weight counts toward MAX_BLOCK_WEIGHT. createauxblock fills the template up to the block
weight less the reserved weight: DEFAULT_BLOCK_RESERVED_WEIGHT plus 4 * MAX_AUXPOW_SERIALIZED_SIZE. The mempool here holds more weight
than a block takes, and the largest proof of the wire (an 8,192-byte parent coinbase, 17 parent merkle branch hashes and 30 chain
branch hashes: 9,818 bytes) is submitted for the template. The block is accepted only when the reservation is there: without it the
template fills the block and the proof takes it over MAX_BLOCK_WEIGHT.
"""

import hashlib
import struct

from feature_mnh_auxpow import CHAIN_ID, MAGIC, AuxpowTest, chain_root, display_to_internal, expected_index
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, script_BIP34_coinbase_height
from test_framework.messages import CBlockHeader, CTxOut, ser_compact_size
from test_framework.script import CScript, OP_RETURN
from test_framework.util import assert_equal

MAX_BLOCK_WEIGHT = 4_000_000
MAX_AUXPOW_SERIALIZED_SIZE = 9818
PARENT_COINBASE_SIZE = 8192
PARENT_BRANCH_LEN = 17
CHAIN_BRANCH_LEN = 30
DATA_BYTES = 7000  # one transaction is about 28,000 weight units: the leftover of a template is smaller than that
DATA_TXS = 150  # about 4.2 million weight units of transactions, more than a block takes


class AuxpowReserveTest(AuxpowTest):
    def set_test_params(self):
        super().set_test_params()
        self.extra_args = [["-rest", "-fallbackfee=0.0001"], ["-rest", "-fallbackfee=0.0001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def largest_proof(self, aux_hash_hex, nonce=0):
        """The largest proof of the wire for aux_hash_hex: the parent coinbase is padded to PARENT_COINBASE_SIZE bytes, and its
        parent header commits to the coinbase by the parent merkle branch. The parent is mined to the target of the parent node."""
        tmpl = self.parent.getblocktemplate({"rules": ["segwit"]})
        height = tmpl["height"]
        chain_branch = [hashlib.sha256(b"chain" + bytes([i])).digest() for i in range(CHAIN_BRANCH_LEN)]
        index = expected_index(nonce, CHAIN_ID, CHAIN_BRANCH_LEN)
        root = chain_root(display_to_internal(aux_hash_hex), chain_branch, index)
        data = MAGIC + root[::-1] + struct.pack("<I", 1 << CHAIN_BRANCH_LEN) + struct.pack("<I", nonce)
        parent_branch = [hashlib.sha256(b"parent" + bytes([i])).digest() for i in range(PARENT_BRANCH_LEN)]

        def coinbase_with(padding):
            block = create_block(tmpl=tmpl, coinbase=create_coinbase(height))
            coinbase = block.vtx[0]
            coinbase.vin[0].scriptSig = bytes(script_BIP34_coinbase_height(height, padding=False)) + bytes(CScript([data]))
            coinbase.vout.append(CTxOut(0, CScript([OP_RETURN, bytes(padding)])))
            add_witness_commitment(block)
            return coinbase

        padding = PARENT_COINBASE_SIZE - 300
        coinbase = coinbase_with(padding)
        for _ in range(4):
            size = len(coinbase.serialize_with_witness())
            if size == PARENT_COINBASE_SIZE:
                break
            padding += PARENT_COINBASE_SIZE - size
            coinbase = coinbase_with(padding)
        assert_equal(len(coinbase.serialize_with_witness()), PARENT_COINBASE_SIZE)

        merkle = hashlib.sha256(hashlib.sha256(coinbase.serialize_without_witness()).digest()).digest()
        for sibling in parent_branch:
            merkle = hashlib.sha256(hashlib.sha256(merkle + sibling).digest()).digest()
        parent = CBlockHeader()
        parent.nVersion = tmpl["version"]
        parent.hashPrevBlock = int(tmpl["previousblockhash"], 16)
        parent.hashMerkleRoot = int.from_bytes(merkle, "little")
        parent.nTime = tmpl["curtime"]
        parent.nBits = int(tmpl["bits"], 16)
        parent.nNonce = 0
        while parent.hash_int > _target(parent.nBits):
            parent.nNonce += 1
        proof = (coinbase.serialize_with_witness() + bytes(32) + ser_compact_size(PARENT_BRANCH_LEN) + b"".join(parent_branch)
                 + struct.pack("<i", 0) + ser_compact_size(CHAIN_BRANCH_LEN) + b"".join(chain_branch)
                 + struct.pack("<i", index) + parent.serialize())
        assert_equal(len(proof), MAX_AUXPOW_SERIALIZED_SIZE)
        return proof.hex()

    def run_test(self):
        super().run_test()

    def run_matrix(self):
        n0 = self.nodes[0]
        wallet = n0.get_wallet_rpc(n0.createwallet(wallet_name="aux_reserve")["name"])
        address = wallet.getnewaddress()
        self.log.info("Mine past the first aux height and the coinbase maturity, so that the wallet has coins")
        n0.generatetoaddress(260, address, called_by_framework=True)
        self.log.info(f"Fill the mempool with {DATA_TXS} transactions of {DATA_BYTES} bytes of data")
        for _ in range(DATA_TXS):
            raw = wallet.createrawtransaction([], [{"data": "00" * DATA_BYTES}])
            signed = wallet.signrawtransactionwithwallet(wallet.fundrawtransaction(raw)["hex"])
            assert signed["complete"]
            wallet.sendrawtransaction(signed["hex"])
        assert_equal(n0.getmempoolinfo()["size"], DATA_TXS)

        self.log.info("The template is full to the weight less the reservation: the largest proof is accepted")
        aux = n0.createauxblock(address)
        proof_hex = self.largest_proof(aux["hash"])
        height = n0.getblockcount()
        assert_equal(n0.submitauxblock(aux["hash"], proof_hex), None)
        assert_equal(n0.getblockcount(), height + 1)
        block = n0.getblock(n0.getbestblockhash())
        assert block["weight"] <= MAX_BLOCK_WEIGHT
        assert block["nTx"] > DATA_TXS // 2


def _target(nbits):
    exponent = nbits >> 24
    mantissa = nbits & 0x007FFFFF
    return mantissa << (8 * (exponent - 3)) if exponent > 3 else mantissa >> (8 * (3 - exponent))


if __name__ == "__main__":
    AuxpowReserveTest(__file__).main()

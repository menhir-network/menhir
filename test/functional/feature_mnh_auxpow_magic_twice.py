#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The AuxPoW filler retries when the aux hash holds the merged-mining magic twice.

The chain is the one of the probe: three blocks at mocktime M0, one at M0 + 100 and one at M0 + 200, all with the
fixed key of feature_mnh_auxpow.py. The next block at mocktime 1873914042 has an aux hash that holds the magic fa be 6d 6d
at byte 14, so the parent coinbase carries it twice and CAuxPow::Check refuses it: on the base commit generatetoaddress
fails with "ProcessNewBlock, block not accepted" (7 of 7 refused). The filler takes the next nonce, whose aux
hash is another value, and that block is mined. The blocks where the first nonce passes keep nonce 0.
"""

import hashlib

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

SEED = hashlib.shake_256(b"MNH-11.2 functional key").digest(72)
MAGIC = bytes([0xFA, 0xBE, 0x6D, 0x6D])
M0 = 1800000000
T0 = M0 + 100
T1 = M0 + 200
CONSTRUCTED_TIME = 1873914042  # MNH-98.4: the aux hash of the block at height 6 holds the magic twice at nonce 0
TIP_AT_HEIGHT_5 = "e1faca3d3e9039b8682d4b9d7482205551dd02bf87a92a3ffdf6158cb1ceb31b"  # MNH-98.4 probe chain


class AuxpowMagicTwiceTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1

    def run_test(self):
        node = self.nodes[0]
        address = node.createslhdsakey(SEED.hex())["address"]

        self.log.info("the chain of the probe: five blocks, each with nonce 0 (the retry does not fire)")
        node.setmocktime(M0)
        node.generatetoaddress(3, address, called_by_framework=True)
        node.setmocktime(T0)
        node.generatetoaddress(1, address, called_by_framework=True)
        node.setmocktime(T1)
        node.generatetoaddress(1, address, called_by_framework=True)
        assert_equal(node.getblockcount(), 5)
        assert_equal(node.getbestblockhash(), TIP_AT_HEIGHT_5)
        for height in range(1, 6):
            assert_equal(node.getblockheader(node.getblockhash(height))["nonce"], 0)

        self.log.info("the aux hash at the constructed time holds the magic: the filler of nonce 0 is refused")
        node.setmocktime(CONSTRUCTED_TIME)
        aux = node.createauxblock(address)
        assert MAGIC in bytes.fromhex(aux["hash"])

        self.log.info("the miner takes the next nonce, and the block is accepted with its commitment once")
        mined = node.generatetoaddress(1, address, called_by_framework=True)[0]
        assert_equal(node.getblockcount(), 6)
        assert_equal(node.getbestblockhash(), mined)
        assert_equal(node.getblockheader(mined)["nonce"], 1)
        assert_equal(bytes.fromhex(node.getblock(mined, 0)).count(MAGIC), 1)

        self.log.info("control: the next aux hash holds no magic, so its block keeps nonce 0")
        node.setmocktime(CONSTRUCTED_TIME + 1)
        aux = node.createauxblock(address)
        assert MAGIC not in bytes.fromhex(aux["hash"])
        mined = node.generatetoaddress(1, address, called_by_framework=True)[0]
        assert_equal(node.getblockcount(), 7)
        assert_equal(node.getbestblockhash(), mined)
        assert_equal(node.getblockheader(mined)["nonce"], 0)


if __name__ == "__main__":
    AuxpowMagicTwiceTest(__file__).main()

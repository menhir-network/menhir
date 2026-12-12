#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the mnhregtest chain and the pq_only_outputs rule.

Every block and transaction below pays only P2MR or OP_RETURN outputs on
mnhregtest, and the same shapes are accepted on upstream regtest, where the
rule is off."""

import hashlib
from io import BytesIO

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
    wrap_with_filler_parent,
)
from test_framework.messages import (
    COIN,
    SEQUENCE_FINAL,
    COutPoint,
    CBlock,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    tx_from_hex,
)
from test_framework.script import CScript, OP_RETURN, OP_TRUE
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import TestNode
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    get_datadir_path,
    initialize_datadir,
    p2p_port,
)

GENESIS_HASH = "0de7ab905988de616730a0be0eb48d3156a819229714d6c7b3ab4b26ad7912f4"
GENESIS_MERKLE = "d21326dde949eddac3577e3a8eb0637e9a22aeb7231ddda7097cde9eb001f26f"
REJECT = "bad-txns-nonpq-output"
REFUSE = "Output is not payable on this chain (PQ-only outputs)"

P2MR_SEED = hashlib.shake_256(b"MNH-2 functional key").digest(72)
# Public key of P2MR_SEED, as createslhdsakey returns it (MNH-3). The leaf and the root are computed from it.
P2MR_PUBKEY = bytes.fromhex("85527903cfa40350f28c8082934183678c677afaa496f0a5e3c0889c5c4ed183afc194cd8612b38819aafd74eab13c11")
P2MR_LEAF = bytes([0x31, 0x01]) + P2MR_PUBKEY + bytes([0xAC])  # push of 0x01 || pubkey, OP_CHECKSIG
P2MR_LEAF_C2 = bytes([0x51])  # OP_TRUE under leaf version 0xc2 (non-standard)


def tapleaf_hash(leaf, leaf_ver=0xC0):
    tag = hashlib.sha256(b"TapLeaf").digest()
    return hashlib.sha256(tag + tag + bytes([leaf_ver, len(leaf)]) + leaf).digest()


P2MR_ROOT = tapleaf_hash(P2MR_LEAF)
P2MR_ROOT_C2 = tapleaf_hash(P2MR_LEAF_C2, leaf_ver=0xC2)
P2MR_SCRIPT = bytes([0x52, 0x20]) + P2MR_ROOT
P2MR_ADDRESS = encode_segwit_address("mnhrt", 2, P2MR_ROOT)
P2WPKH_SCRIPT = bytes([0x00, 0x14]) + hashlib.sha256(b"p2wpkh").digest()[:20]
P2WPKH_ADDRESS = encode_segwit_address("mnhrt", 0, hashlib.sha256(b"p2wpkh").digest()[:20])


def digest(label, size):
    return hashlib.sha256(label).digest()[:size]


def to_hex(obj):
    return obj.serialize().hex()


def set_witness(tx, stack):
    witness = CTxInWitness()
    witness.scriptWitness.stack = list(stack)
    tx.wit.vtxinwit = [witness]
    return tx


# Case (c): every non-PQ output script, as raw bytes, in the order of the spec.
NON_PQ = {
    "P2PKH": bytes([0x76, 0xa9, 0x14]) + digest(b"p2pkh", 20) + bytes([0x88, 0xac]),
    "P2SH": bytes([0xa9, 0x14]) + digest(b"p2sh", 20) + bytes([0x87]),
    "P2WPKH": P2WPKH_SCRIPT,
    "P2WSH": bytes([0x00, 0x20]) + digest(b"p2wsh", 32),
    "P2TR": bytes([0x51, 0x20]) + digest(b"p2tr", 32),
    "bare multisig": bytes([0x51, 0x21, 0x02]) + digest(b"multisig", 32) + bytes([0x51, 0xae]),
    "witness v3, 32 bytes": bytes([0x53, 0x20]) + digest(b"v3", 32),
    "witness v2, 31 bytes": bytes([0x52, 0x1f]) + digest(b"v2-31", 31),
    "empty script": b"",
}


class MnhPqOnlyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-debug=net"]]

    def block_at_tip(self, node, coinbase_script, *, fees=0, txs=()):
        """Solved block on the current tip. Its coinbase pays coinbase_script."""
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["time"] + 1
        coinbase = create_coinbase(height, script_pubkey=CScript(coinbase_script), fees=fees)
        block = create_block(hashprev=int(tip, 16), coinbase=coinbase, ntime=ntime, txlist=list(txs))
        add_witness_commitment(block)
        if node.chain in ("mnhregtest", "mnhdevnet"):
            wrap_with_filler_parent(block)  # MNH-101: the filler proof of this chain
        else:
            block.solve()  # the upstream chains keep their own hash as proof
        return block

    def coinbase_at(self, node, height):
        block = CBlock()
        block.deserialize(BytesIO(bytes.fromhex(node.getblock(node.getblockhash(height), 0))))
        return block.vtx[0]

    @staticmethod
    def spend(prev_tx, n, outputs):
        """Unsigned spend of output n of prev_tx."""
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(prev_tx.txid_int, n), b"", SEQUENCE_FINAL))
        tx.vout = outputs
        return tx

    @staticmethod
    def spend_outputs(extra_script=None):
        """P2MR plus OP_RETURN, with an optional extra output of value 0."""
        outputs = [CTxOut(50 * COIN - 1000, CScript(P2MR_SCRIPT)), CTxOut(0, CScript([OP_RETURN, b"menhir"]))]
        if extra_script is not None:
            outputs.append(CTxOut(0, CScript(extra_script)))
        return outputs

    def signed_spend(self, node, prev_tx, outputs):
        """Spends output 0 of prev_tx, which pays P2MR_SCRIPT, with the SLH-DSA key of P2MR_SEED, signed by the node."""
        tx = self.spend(prev_tx, 0, outputs)
        prev = {"txid": prev_tx.txid_hex, "vout": 0, "scriptPubKey": P2MR_SCRIPT.hex(), "amount": prev_tx.vout[0].nValue / COIN}
        signed = node.signrawtransactionwithkey(to_hex(tx), [f"slh:{self.seckey}"], [prev])
        assert signed["complete"], signed
        return tx_from_hex(signed["hex"])

    def run_test(self):
        node = self.nodes[0]
        key = node.createslhdsakey(P2MR_SEED.hex())
        assert_equal(key["pubkey"], P2MR_PUBKEY.hex())
        assert_equal(key["scriptPubKey"], P2MR_SCRIPT.hex())
        self.seckey = key["seckey"]
        self.log.info("(a) genesis, chain name, OP_RETURN coinbase")
        info = node.getblockchaininfo()
        assert_equal(info["chain"], "mnhregtest")
        assert_equal(info["bestblockhash"], GENESIS_HASH)
        genesis = node.getblock(GENESIS_HASH, 2)
        assert_equal(genesis["merkleroot"], GENESIS_MERKLE)
        assert_equal(genesis["tx"][0]["vout"][0]["scriptPubKey"]["hex"], "6a")
        # menhir-cli -netinfo prints the chain name in its report header.
        netinfo = str(node.cli("-netinfo").send_cli())
        assert "mnhregtest - server" in netinfo, netinfo

        self.log.info("(b) 101 blocks to a P2MR address")
        hashes = self.generatetoaddress(node, 101, P2MR_ADDRESS)
        assert_equal(len(hashes), 101)
        coinbase1 = node.getblock(hashes[0], 2)["tx"][0]["vout"]
        assert_equal(coinbase1[0]["scriptPubKey"]["hex"], P2MR_SCRIPT.hex())
        assert coinbase1[1]["scriptPubKey"]["hex"].startswith("6a24aa21a9ed")
        assert_equal(node.getblockcount(), 101)

        self.log.info("(c) blocks paying non-PQ outputs are rejected")
        tip = node.getbestblockhash()
        for name, script in NON_PQ.items():
            block = self.block_at_tip(node, script)
            assert node.submitblock(to_hex(block)) == REJECT, name
            assert node.getbestblockhash() == tip, name
        # The same coinbase paying P2MR is accepted: the tip moves.
        block = self.block_at_tip(node, P2MR_SCRIPT)
        assert_equal(node.submitblock(to_hex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)

        self.log.info("(d) a P2MR coinbase spend is accepted; each non-PQ output makes it invalid")
        cb1 = self.coinbase_at(node, 1)
        tip = node.getbestblockhash()
        for name, script in NON_PQ.items():
            tx = self.spend(cb1, 0, self.spend_outputs(script))
            block = self.block_at_tip(node, P2MR_SCRIPT, fees=1000, txs=[tx])
            assert node.submitblock(to_hex(block)) == REJECT, name
            assert node.getbestblockhash() == tip, name
            hexstr = to_hex(tx)
            assert node.testmempoolaccept([hexstr])[0]["reject-reason"] == REJECT, name
            assert_raises_rpc_error(-26, REJECT, node.sendrawtransaction, hexstr)
        assert_equal(node.getrawmempool(), [])

        self.log.info("(d, package) on -acceptnonstdtxn=1: parent to P2MR, child to P2WPKH: child rejected, mempool empty")
        self.restart_node(0, ["-acceptnonstdtxn=1", "-debug=net"])
        cb2 = self.coinbase_at(node, 2)
        parent = self.signed_spend(node, cb2, self.spend_outputs())
        child = self.spend(parent, 0, [CTxOut(50 * COIN - 2000, CScript(P2WPKH_SCRIPT))])
        package = [to_hex(parent), to_hex(child)]
        self.log.info("parent alone, testmempoolaccept: %s", node.testmempoolaccept([to_hex(parent)]))
        assert node.testmempoolaccept([to_hex(parent)])[0]["allowed"]  # the valid parent is admitted alone
        test_result = node.testmempoolaccept(package)
        self.log.info("package, testmempoolaccept: %s", test_result)
        assert_equal(test_result[1]["reject-reason"], REJECT)
        submit_result = node.submitpackage(package)
        self.log.info("package, submitpackage: %s", submit_result)
        child_result = submit_result["tx-results"][child.wtxid_hex]
        assert_equal(child_result["error"], REJECT)
        # Upstream package semantics: the valid parent is admitted alone, the child is refused.
        assert "error" not in submit_result["tx-results"][parent.wtxid_hex]
        package_parent_txid = parent.txid_hex
        assert_equal(node.getrawmempool(), [package_parent_txid])
        self.restart_node(0, ["-debug=net"])

        self.log.info("(d) the valid spend, signed with the SLH-DSA key, is accepted in a block")
        tx = self.signed_spend(node, cb1, self.spend_outputs())
        # Funding for the 0xc2 case below rides in the same block, so the height stays at 103.
        funding = self.signed_spend(node, self.coinbase_at(node, 3), [CTxOut(50 * COIN - 2000, CScript(bytes([0x52, 0x20]) + P2MR_ROOT_C2))])
        block = self.block_at_tip(node, P2MR_SCRIPT, fees=3000, txs=[tx, funding])
        assert_equal(node.submitblock(to_hex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)

        self.log.info("(d, package, default policy) parent spends the P2MR funding non-standardly, child to a non-PQ output")
        for name, parent_witness in (
            ("0xc2 leaf", [P2MR_LEAF_C2, bytes([0xC3])]),
            # IsWitnessStandard refuses the annex in PreChecks, before any script runs. Only the PQ-only pre-loop reports the child.
            ("annex", [P2MR_LEAF_C2, bytes([0xC3]), bytes([0x50])]),
        ):
            parent = set_witness(self.spend(funding, 0, [CTxOut(50 * COIN - 3000, CScript(P2MR_SCRIPT))]), parent_witness)
            child = self.spend(parent, 0, [CTxOut(50 * COIN - 4000, CScript(P2WPKH_SCRIPT))])
            package = [to_hex(parent), to_hex(child)]
            assert not node.testmempoolaccept([to_hex(parent)])[0]["allowed"], name
            assert_equal(node.testmempoolaccept(package)[1]["reject-reason"], REJECT)
            submit_result = node.submitpackage(package)
            self.log.info("%s, package, submitpackage: %s", name, submit_result)
            assert_equal(submit_result["tx-results"][child.wtxid_hex]["error"], REJECT)
            # Only the package parent from above (persisted in mempool.dat) remains.
            assert_equal(node.getrawmempool(), [package_parent_txid])

        self.log.info("(e) generatetoaddress to P2WPKH is refused by the RPC before any mining work; height does not move")
        height = node.getblockcount()
        assert_raises_rpc_error(-5, REFUSE, node.generatetoaddress, 1, P2WPKH_ADDRESS, called_by_framework=True)
        assert_equal(node.getblockcount(), height)

        self.log.info("(f) the same blocks are accepted on upstream regtest")
        regtest = self.start_regtest_node()
        self.nodes.append(regtest)  # stopped by the framework at teardown
        for _ in range(101):
            block = self.block_at_tip(regtest, [OP_TRUE])
            assert_equal(regtest.submitblock(to_hex(block)), None)
        for name, script in NON_PQ.items():
            block = self.block_at_tip(regtest, script)
            assert regtest.submitblock(to_hex(block)) is None, name
        for i, script in enumerate([None] + list(NON_PQ.values())):
            prev = self.coinbase_at(regtest, i + 1)
            tx = self.spend(prev, 0, self.spend_outputs(script))
            block = self.block_at_tip(regtest, [OP_TRUE], fees=1000, txs=[tx])
            assert regtest.submitblock(to_hex(block)) is None, str(i)
            assert_equal(regtest.getbestblockhash(), block.hash_hex)

        self.log.info("(g) mnhregtest and regtest nodes do not connect")
        node.addnode(f"127.0.0.1:{p2p_port(1)}", "onetry")
        # The addconnection test RPC is accepted on mnhregtest as on regtest.
        added = node.addconnection(f"127.0.0.1:{p2p_port(1)}", "outbound-full-relay", False)
        assert_equal(added["connection_type"], "outbound-full-relay")
        # The regtest node sees a foreign MessageStart and drops the connection.
        regtest.assert_debug_log(["Header error: Wrong MessageStart"], timeout=60)
        self.wait_until(lambda: node.getconnectioncount() == 0)
        assert_equal(node.getpeerinfo(), [])
        assert_equal(regtest.getpeerinfo(), [])

        self.log.info("-testactivationheight, -vbparams and -fastprune are applied on mnhregtest")
        # Restart on mnhregtest with the three options; the values come back from RPC.
        self.restart_node(0, ["-testactivationheight=csv@150", "-vbparams=testdummy:0:9999999999", "-fastprune", "-prune=1"])
        deployments = node.getdeploymentinfo()["deployments"]
        assert_equal(deployments["csv"]["height"], 150)
        assert_equal(deployments["testdummy"]["bip9"]["start_time"], 0)
        assert_equal(deployments["testdummy"]["bip9"]["timeout"], 9999999999)
        assert_equal(node.getblockcount(), 103)
        # -fastprune lowers PruneAfterHeight to 100: manual pruning is accepted at height 103.
        assert_equal(node.getblockchaininfo()["pruned"], True)
        node.pruneblockchain(50)
        self.restart_node(0, ["-prune=1"])
        # Without -fastprune PruneAfterHeight is 1000 and the same call is refused.
        assert_raises_rpc_error(-1, "Blockchain is too short for pruning", node.pruneblockchain, 50)
        # -test=<option> is accepted on mnhregtest.
        self.restart_node(0, ["-test=addrman"])
        assert_equal(node.getblockchaininfo()["chain"], "mnhregtest")

    def start_regtest_node(self):
        index = 1
        initialize_datadir(self.options.tmpdir, index, "regtest", self.disable_autoconnect)
        regtest = TestNode(
            index,
            get_datadir_path(self.options.tmpdir, index),
            chain="regtest",
            rpchost=None,
            timewait=self.rpc_timeout,
            timeout_factor=self.options.timeout_factor,
            binaries=self.get_binaries(),
            coverage_dir=self.options.coveragedir,
            cwd=self.options.tmpdir,
            extra_args=["-debug=net"],
            uses_wallet=False,
        )
        regtest.start()
        regtest.wait_for_rpc_connection()
        return regtest


if __name__ == "__main__":
    MnhPqOnlyTest(__file__).main()

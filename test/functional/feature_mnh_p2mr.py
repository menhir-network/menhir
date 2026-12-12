#!/usr/bin/env python3
"""Spend P2MR outputs with SLH-DSA-SHA2-192s signatures on mnhregtest.

Keys A and B come from createslhdsakey with fixed seeds. Every rejection is checked with the
ScriptErrorString of its error, in the mempool and in a block. Leaves and roots are recomputed
here from BIP 341, so the node's output is compared against an independent computation.
"""

import hashlib
from io import BytesIO

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, wrap_with_filler_parent
from test_framework.key import ECKey, sign_schnorr
from test_framework.messages import (
    SEQUENCE_FINAL,
    CBlock,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    tx_from_hex,
)
from test_framework.script import CScript, OP_CHECKSIG, OP_TRUE, TaprootSignatureHash
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import TestNode
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    get_datadir_path,
    initialize_datadir,
)

# ScriptErrorString of each error asserted below.
SLHDSA_SIG = "SLH-DSA signature verification failed"
SLHDSA_SIG_SIZE = "SLH-DSA signature has an invalid size"
EC_PUBKEY = "32-byte public key is not allowed in P2MR"
CONTROL_BIT = "P2MR control block must have bit 0 set"
PROGRAM_MISMATCH = "Witness program hash mismatch"
UNKNOWN_PUBKEY = "Public key version reserved for soft-fork upgrades"
UNKNOWN_LEAF = "Taproot version reserved for soft-fork upgrades"

LEAF_VER = 0xC0
CONTROL = bytes([LEAF_VER | 1])  # control block of a leaf with no path
FEE = 100000  # satoshis; every single-output spend below pays 0.001 BTC
SEED_A = hashlib.shake_256(b"MNH-3 functional key A").digest(72)
SEED_B = hashlib.shake_256(b"MNH-3 functional key B").digest(72)


def to_hex(obj):
    return obj.serialize().hex()


def tagged_hash(tag, data):
    h = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(h + h + data).digest()


def leaf_hash(leaf, leaf_ver=LEAF_VER):
    """BIP 341 TapLeaf hash, computed in the test."""
    assert len(leaf) < 253
    return tagged_hash("TapLeaf", bytes([leaf_ver, len(leaf)]) + leaf)


def p2mr_script(root):
    return bytes([0x52, 0x20]) + root


def single_key_leaf(pubkey):
    """Push of 0x01 || pubkey (49 bytes), then OP_CHECKSIG."""
    return bytes([0x31, 0x01]) + pubkey + bytes([OP_CHECKSIG])


def set_witness(tx, stack):
    witness = CTxInWitness()
    witness.scriptWitness.stack = list(stack)
    tx.wit.vtxinwit = [witness]
    return tx


def first_sig(hexstr):
    return tx_from_hex(hexstr).wit.vtxinwit[0].scriptWitness.stack[0]


class MnhP2mrTest(BitcoinTestFramework):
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

    def coinbase_utxo(self, node, height):
        """Output 0 of the coinbase at height, as a prevtxs entry."""
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        out = cb["vout"][0]
        return {"txid": cb["txid"], "vout": 0, "scriptPubKey": out["scriptPubKey"]["hex"], "amount": float(out["value"])}

    def sign(self, node, prev, key, outputs, sighash="DEFAULT"):
        """Spend prev to outputs with signrawtransactionwithkey. Returns the signed hex."""
        raw = node.createrawtransaction([{"txid": prev["txid"], "vout": prev["vout"]}], outputs)
        signed = node.signrawtransactionwithkey(raw, [f"slh:{key['seckey']}"], [prev], sighash)
        assert signed["complete"], signed
        return signed["hex"]

    def assert_mempool_rejects(self, node, tx, reason):
        hexstr = to_hex(tx)
        result = node.testmempoolaccept([hexstr])[0]
        assert not result["allowed"], result
        assert reason in result["reject-reason"], result["reject-reason"]
        assert_raises_rpc_error(-26, reason, node.sendrawtransaction, hexstr)

    def assert_block_rejects(self, node, tx, reason, coinbase_script):
        tip = node.getbestblockhash()
        block = self.block_at_tip(node, coinbase_script, fees=FEE, txs=[tx])
        result = node.submitblock(to_hex(block))
        assert reason in result, result
        assert_equal(node.getbestblockhash(), tip)

    def assert_block_accepts(self, node, tx, coinbase_script):
        block = self.block_at_tip(node, coinbase_script, fees=FEE, txs=[tx])
        assert_equal(node.submitblock(to_hex(block)), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)

    def check_key(self, key):
        """Checks createslhdsakey's output against the leaf and root computed in the test."""
        assert_equal(key["algorithm"], "slh-dsa-sha2-192s")
        assert_equal(len(key["seckey"]), 192)
        pubkey = bytes.fromhex(key["pubkey"])
        assert_equal(len(pubkey), 48)
        leaf = single_key_leaf(pubkey)
        assert_equal(key["leaf_script"], leaf.hex())
        root = leaf_hash(leaf)
        assert_equal(key["scriptPubKey"], p2mr_script(root).hex())
        assert_equal(key["address"], encode_segwit_address("mnhrt", 2, root))
        assert key["address"].startswith("mnhrt1z"), key["address"]
        return root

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

    def run_test(self):
        node = self.nodes[0]

        self.log.info("(a) createslhdsakey: same key and address for the same seed; leaf and root as BIP 341")
        key_a = node.createslhdsakey(SEED_A.hex())
        key_b = node.createslhdsakey(SEED_B.hex())
        assert_equal(node.createslhdsakey(SEED_A.hex()), key_a)
        assert_equal(node.createslhdsakey(SEED_B.hex()), key_b)
        random_key = node.createslhdsakey()
        self.check_key(random_key)
        assert random_key["seckey"] != node.createslhdsakey()["seckey"]
        assert_raises_rpc_error(-8, "seed must be 144 hex characters", node.createslhdsakey, "00")
        assert_raises_rpc_error(-8, "seed must be 144 hex characters", node.createslhdsakey, "zz" * 72)
        root_a = self.check_key(key_a)
        root_b = self.check_key(key_b)
        assert root_a != root_b
        a_addr = key_a["address"]
        b_addr = key_b["address"]
        a_spk = p2mr_script(root_a)
        b_spk = p2mr_script(root_b)
        leaf_a = bytes.fromhex(key_a["leaf_script"])
        leaf_b = bytes.fromhex(key_b["leaf_script"])

        self.log.info("(a) 101 blocks to A, 30 more for coinbase maturity; A spends to B; B spends onward")
        hashes = self.generatetoaddress(node, 101, a_addr)
        assert_equal(len(hashes), 101)
        self.generatetoaddress(node, 30, a_addr)
        cb1 = self.coinbase_utxo(node, 1)
        assert_equal(cb1["scriptPubKey"], a_spk.hex())
        hex1 = self.sign(node, cb1, key_a, [{b_addr: 49.999}])
        hex1b = self.sign(node, self.coinbase_utxo(node, 18), key_a, [{b_addr: 49.999}])
        assert node.testmempoolaccept([hex1])[0]["allowed"]
        txid1 = node.sendrawtransaction(hex1)
        txid1b = node.sendrawtransaction(hex1b)
        self.generatetoaddress(node, 1, a_addr)
        b0 = {"txid": txid1, "vout": 0, "scriptPubKey": b_spk.hex(), "amount": 49.999}
        b1 = {"txid": txid1b, "vout": 0, "scriptPubKey": b_spk.hex(), "amount": 49.999}
        hex2 = self.sign(node, b0, key_b, [{a_addr: 49.998}])
        assert node.testmempoolaccept([hex2])[0]["allowed"]
        txid2 = node.sendrawtransaction(hex2)
        mined = self.generatetoaddress(node, 1, a_addr)
        assert txid2 in node.getblock(mined[0])["tx"]
        assert_equal(node.getrawmempool(), [])

        self.log.info("(b) ownership: each key signs only the output it owns")
        raw = node.createrawtransaction([{"txid": txid1b, "vout": 0}], [{a_addr: 49.998}])
        assert_equal(node.signrawtransactionwithkey(raw, [f"slh:{key_a['seckey']}"], [b1])["complete"], False)
        cb2 = self.coinbase_utxo(node, 2)
        raw = node.createrawtransaction([{"txid": cb2["txid"], "vout": 0}], [{b_addr: 49.999}])
        assert_equal(node.signrawtransactionwithkey(raw, [f"slh:{key_b['seckey']}"], [cb2])["complete"], False)
        # B's signature over B's own spend, placed in a spend of A's coinbase: the message differs.
        sig_b = first_sig(self.sign(node, b1, key_b, [{a_addr: 49.998}]))
        cb3 = self.coinbase_utxo(node, 3)
        raw3 = node.createrawtransaction([{"txid": cb3["txid"], "vout": 0}], [{a_addr: 49.999}])
        wrong_key = set_witness(tx_from_hex(raw3), [sig_b, leaf_a, CONTROL])
        self.assert_mempool_rejects(node, wrong_key, SLHDSA_SIG)
        self.assert_block_rejects(node, wrong_key, SLHDSA_SIG, a_spk)

        self.log.info("(c) tampering: each change is rejected by mempool and in a block, with its reason")
        cb4 = self.coinbase_utxo(node, 4)
        valid_hex = self.sign(node, cb4, key_a, [{a_addr: 49.999}])
        sig, leaf, control = tx_from_hex(valid_hex).wit.vtxinwit[0].scriptWitness.stack
        assert_equal(len(sig), 16224)
        assert_equal(leaf, leaf_a)
        assert_equal(control, CONTROL)
        assert_raises_rpc_error(-5, "Invalid SLH-DSA private key", node.signrawtransactionwithkey, valid_hex, ["slh:00"])
        assert_raises_rpc_error(-5, "Invalid SLH-DSA private key", node.signrawtransactionwithkey, valid_hex, ["slh:" + "zz" * 96])
        flipped = bytearray(sig)
        flipped[1000] ^= 0x01
        other_sig = first_sig(self.sign(node, self.coinbase_utxo(node, 5), key_a, [{a_addr: 49.999}]))
        cases = [
            ("one bit of the signature flipped", [bytes(flipped), leaf, control], SLHDSA_SIG),
            ("signature of another transaction", [other_sig, leaf, control], SLHDSA_SIG),
            ("leaf script replaced by B's leaf", [sig, leaf_b, control], PROGRAM_MISMATCH),
            ("control block with bit 0 cleared", [sig, leaf, bytes([LEAF_VER])], CONTROL_BIT),
            ("signature one byte short", [sig[:-1], leaf, control], SLHDSA_SIG_SIZE),
        ]
        for name, stack, reason in cases:
            self.log.info("(c) %s", name)
            tampered = set_witness(tx_from_hex(valid_hex), stack)
            self.assert_mempool_rejects(node, tampered, reason)
            self.assert_block_rejects(node, tampered, reason, a_spk)
        valid = tx_from_hex(valid_hex)
        assert node.testmempoolaccept([valid_hex])[0]["allowed"]
        self.assert_block_accepts(node, valid, a_spk)

        self.log.info("(d) hash types: DEFAULT has a 16224-byte signature, the others 16225")
        types = ["DEFAULT", "ALL", "NONE", "SINGLE", "ALL|ANYONECANPAY", "NONE|ANYONECANPAY", "SINGLE|ANYONECANPAY"]
        for height, sighash in enumerate(types, start=6):
            hexstr = self.sign(node, self.coinbase_utxo(node, height), key_a, [{a_addr: 49.999}], sighash)
            assert_equal(len(first_sig(hexstr)), 16224 if sighash == "DEFAULT" else 16225)
            assert node.testmempoolaccept([hexstr])[0]["allowed"], sighash
        self.log.info("(d) ALL breaks when an output changes after signing")
        all_tx = tx_from_hex(self.sign(node, self.coinbase_utxo(node, 13), key_a, [{a_addr: 49.999}], "ALL"))
        all_tx.vout[0].nValue -= 1000
        self.assert_mempool_rejects(node, all_tx, SLHDSA_SIG)
        self.log.info("(d) NONE does not break when an output changes after signing")
        none_tx = tx_from_hex(self.sign(node, self.coinbase_utxo(node, 14), key_a, [{a_addr: 49.999}], "NONE"))
        none_tx.vout[0].nValue -= 1000
        assert node.testmempoolaccept([to_hex(none_tx)])[0]["allowed"]

        self.log.info("(e) a 32-byte BIP-340 key in a leaf: no witness spends it, valid Schnorr included")
        ec = ECKey()
        ec.generate()
        leaf_e = bytes([32]) + ec.get_pubkey().get_bytes()[1:] + bytes([OP_CHECKSIG])
        root_e = leaf_hash(leaf_e)
        leaf_f = bytes([0x31, 0x02]) + hashlib.shake_256(b"MNH-3 unknown key id 0x02").digest(48) + bytes([OP_CHECKSIG])
        root_f = leaf_hash(leaf_f)
        leaf_h = bytes([OP_TRUE])
        root_h = leaf_hash(leaf_h, leaf_ver=0xC2)

        self.log.info("(e, f, h) fund the three special outputs from A's coinbases, then mine them")
        funds = {}
        for name, root, height in (("e", root_e, 15), ("f", root_f, 16), ("h", root_h, 17)):
            address = encode_segwit_address("mnhrt", 2, root)
            fund_hex = self.sign(node, self.coinbase_utxo(node, height), key_a, [{address: 49.999}])
            funds[name] = {"txid": node.sendrawtransaction(fund_hex), "vout": 0, "scriptPubKey": p2mr_script(root).hex(), "amount": 49.999}
        self.generatetoaddress(node, 1, a_addr)

        raw_e = node.createrawtransaction([{"txid": funds["e"]["txid"], "vout": 0}], [{a_addr: 49.998}])
        msg = TaprootSignatureHash(
            tx_from_hex(raw_e),
            [CTxOut(4999900000, CScript(p2mr_script(root_e)))],
            0,
            input_index=0,
            scriptpath=True,
            codeseparator_pos=0xFFFFFFFF,  # BIP 342: no OP_CODESEPARATOR executed
            leaf_script=leaf_e,
            leaf_ver=LEAF_VER,
        )
        spends_e = [
            [sign_schnorr(ec.get_bytes(), msg), leaf_e, CONTROL],
            [bytes(64), leaf_e, CONTROL],
            [b"", leaf_e, CONTROL],
        ]
        for stack in spends_e:
            spend = set_witness(tx_from_hex(raw_e), stack)
            self.assert_mempool_rejects(node, spend, EC_PUBKEY)
            self.assert_block_rejects(node, spend, EC_PUBKEY, a_spk)

        self.log.info("(f) unknown key id 0x02: accepted in a block, rejected by mempool")
        raw_f = node.createrawtransaction([{"txid": funds["f"]["txid"], "vout": 0}], [{a_addr: 49.998}])
        spend_f = set_witness(tx_from_hex(raw_f), [b"\x01", leaf_f, CONTROL])
        self.assert_mempool_rejects(node, spend_f, UNKNOWN_PUBKEY)
        self.assert_block_accepts(node, spend_f, a_spk)

        self.log.info("(h) unknown leaf version 0xc2: accepted in a block, rejected by mempool")
        raw_h = node.createrawtransaction([{"txid": funds["h"]["txid"], "vout": 0}], [{a_addr: 49.998}])
        spend_h = set_witness(tx_from_hex(raw_h), [leaf_h, bytes([0xC3])])
        self.assert_mempool_rejects(node, spend_h, UNKNOWN_LEAF)
        self.assert_block_accepts(node, spend_h, a_spk)
        assert_equal(node.getrawmempool(), [])

        self.log.info("(i) decoding reports witness_v2_p2mr and A's mnhrt address")
        decoded = node.decodescript(a_spk.hex())
        assert_equal(decoded["type"], "witness_v2_p2mr")
        assert_equal(decoded["address"], a_addr)
        raw_cb = node.getrawtransaction(cb1["txid"], False, hashes[0])
        for tx_json in (node.decoderawtransaction(raw_cb), node.getrawtransaction(cb1["txid"], True, hashes[0])):
            out = tx_json["vout"][0]["scriptPubKey"]
            assert_equal(out["type"], "witness_v2_p2mr")
            assert_equal(out["address"], a_addr)
        utxo = node.gettxout(cb2["txid"], 0)
        assert_equal(utxo["scriptPubKey"]["type"], "witness_v2_p2mr")
        assert_equal(utxo["scriptPubKey"]["address"], a_addr)
        info = node.validateaddress(a_addr)
        assert_equal(info["isvalid"], True)
        assert_equal(info["iswitness"], True)
        assert_equal(info["witness_version"], 2)
        assert_equal(info["witness_program"], root_a.hex())

        self.log.info("(g) upstream regtest: a version 2, 32-byte output is spendable with an empty witness in a block")
        regtest = self.start_regtest_node()
        self.nodes.append(regtest)  # stopped by the framework at teardown
        v2_spk = p2mr_script(hashlib.sha256(b"MNH-3 upstream v2 program").digest())
        for _ in range(101):
            block = self.block_at_tip(regtest, v2_spk)
            assert_equal(regtest.submitblock(to_hex(block)), None)
        prev = self.coinbase_at(regtest, 1)
        spend_g = CTransaction()
        spend_g.vin = [CTxIn(COutPoint(prev.txid_int, 0), b"", SEQUENCE_FINAL)]
        spend_g.vout = [CTxOut(prev.vout[0].nValue - 1000, CScript([OP_TRUE]))]
        block = self.block_at_tip(regtest, [OP_TRUE], fees=1000, txs=[spend_g])
        assert_equal(regtest.submitblock(to_hex(block)), None)
        assert_equal(regtest.getbestblockhash(), block.hash_hex)


if __name__ == "__main__":
    MnhP2mrTest(__file__).main()

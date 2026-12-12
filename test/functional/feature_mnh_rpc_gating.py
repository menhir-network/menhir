#!/usr/bin/env python3
"""P2MR RPCs gated by the chain and the script type hidden where p2mr is off.

Audits AUD-20261125-3 and AUD-20261125-5, decision. On a chain whose consensus parameters do not set p2mr
(-regtest: the upstream chains) the P2MR key and signing RPCs refuse with RPC_INVALID_REQUEST (-32600) and the
message "P2MR is not active on this chain", before any key is generated or any signing is attempted; on
mnhregtest the same calls return their ordinary result. The same OP_2 <32 bytes> output is present on both
chains, and every RPC that prints a script type reports witness_unknown there and witness_v2_p2mr on mnhregtest,
with the address of the script unchanged on both.
"""

import hashlib

from test_framework.address import byte_to_base58, key_to_p2wpkh
from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, wrap_with_filler_parent
from test_framework.key import ECKey
from test_framework.messages import tx_from_hex
from test_framework.script import CScript, OP_0, hash160
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import TestNode
from test_framework.util import assert_equal, assert_raises_rpc_error, get_datadir_path, initialize_datadir

REFUSAL_CODE = -32600
REFUSAL_MESSAGE = "P2MR is not active on this chain"
NOT_PAYABLE_MESSAGE = "Output is not payable on this chain (PQ-only outputs)"
SEED = hashlib.shake_256(b"MNH-47 functional key").digest(72)
LEAF_VER = 0xC0
# Deterministic ordinary key: an ECDSA key the upstream chain understands.
ORDINARY_SECRET = hashlib.sha256(b"MNH-47 ordinary key").digest()
SIGNED_BTC = 49.9999  # 50 BTC coinbase minus FEE
WIF_PREFIX = 0xEF  # test networks and regtest


def tagged_hash(tag, data):
    h = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(h + h + data).digest()


def leaf_hash(leaf, leaf_ver=LEAF_VER):
    """BIP 341 TapLeaf hash, computed in the test."""
    assert len(leaf) < 253
    return tagged_hash("TapLeaf", bytes([leaf_ver, len(leaf)]) + leaf)


def input_witness(hex_tx, index=0):
    """Witness stack of one input of a serialized transaction; empty when the transaction carries no witness."""
    tx = tx_from_hex(hex_tx)
    if not tx.wit.vtxinwit:
        return []
    return tx.wit.vtxinwit[index].scriptWitness.stack


class MnhRpcGatingTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()  # the mr() wallets need the wallet RPCs on the mnhregtest node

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
            extra_args=[],
            uses_wallet=True,
        )
        regtest.start()
        regtest.wait_for_rpc_connection()
        return regtest

    def block_at_tip(self, node, coinbase_script):
        """Solved block on the current tip whose coinbase pays coinbase_script."""
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["time"] + 1
        coinbase = create_coinbase(height, script_pubkey=CScript(coinbase_script))
        block = create_block(hashprev=int(tip, 16), coinbase=coinbase, ntime=ntime)
        add_witness_commitment(block)
        if node.chain in ("mnhregtest", "mnhdevnet"):
            wrap_with_filler_parent(block)  # MNH-101: the filler proof of this chain
        else:
            block.solve()  # the upstream chains keep their own hash as proof
        return block

    def mine_paying(self, node, coinbase_script):
        """Mine one block paying coinbase_script and describe its first output."""
        block = self.block_at_tip(node, coinbase_script)
        assert_equal(node.submitblock(block.serialize().hex()), None)
        blockhash = block.hash_hex
        coinbase = node.getblock(blockhash, 2)["tx"][0]
        out = coinbase["vout"][0]
        assert_equal(out["scriptPubKey"]["hex"], bytes(coinbase_script).hex())
        return {
            "txid": coinbase["txid"],
            "vout": 0,
            "scriptPubKey": out["scriptPubKey"]["hex"],
            "amount": float(out["value"]),
            "blockhash": blockhash,
        }

    def refusal(self, fun, *args, **kwargs):
        """Assert the exact RPC_INVALID_REQUEST refusal of the P2MR gate."""
        try:
            fun(*args, **kwargs)
        except JSONRPCException as exc:
            assert_equal(exc.error["code"], REFUSAL_CODE)
            assert_equal(exc.error["message"], REFUSAL_MESSAGE)
            return
        raise AssertionError("expected the P2MR refusal, the call returned")

    def import_mr(self, target, descriptor):
        """Descriptor wallet holding an mr descriptor, the way the wallet stores P2MR keys."""
        target.createwallet(wallet_name="mr")
        wallet = target.get_wallet_rpc("mr")
        res = wallet.importdescriptors([{"desc": descriptor, "timestamp": "now"}])[0]
        assert res["success"], res  # the error object carries the reason
        return wallet

    def run_test(self):
        node = self.nodes[0]  # mnhregtest: p2mr is active
        regtest = self.start_regtest_node()
        self.nodes.append(regtest)  # stopped by the framework at teardown

        self.log.info("(1) createslhdsakey: refused on -regtest with the exact error, valid on mnhregtest")
        key = node.createslhdsakey(SEED.hex())
        assert_equal(key["algorithm"], "slh-dsa-sha2-192s")
        assert_equal(len(bytes.fromhex(key["seckey"])), 96)
        assert_equal(len(bytes.fromhex(key["pubkey"])), 48)
        spk_hex = key["scriptPubKey"]
        assert spk_hex.startswith("5220") and len(spk_hex) == 68, spk_hex
        program = bytes.fromhex(spk_hex[4:])
        root = leaf_hash(bytes.fromhex(key["leaf_script"]))
        assert_equal(spk_hex, "5220" + root.hex())
        slh_key = f"slh:{key['seckey']}"

        self.refusal(regtest.createslhdsakey)
        self.refusal(regtest.createslhdsakey, SEED.hex())

        self.log.info("(1) one block paying the P2MR output on each chain, plus an ordinary output upstream")
        mnh = self.mine_paying(node, bytes.fromhex(spk_hex))
        ordinary = ECKey()
        ordinary.set(ORDINARY_SECRET, True)
        ordinary_pub = ordinary.get_pubkey().get_bytes()
        ordinary_addr = key_to_p2wpkh(ordinary_pub)
        ordinary_spk = CScript([OP_0, hash160(ordinary_pub)])
        ordinary_wif = byte_to_base58(ordinary.get_bytes() + b"\x01", WIF_PREFIX)
        upstream = self.mine_paying(regtest, ordinary_spk)
        upstream_v2 = self.mine_paying(regtest, bytes.fromhex(spk_hex))

        self.log.info("(1) signp2mrleaf: refused on -regtest, valid on mnhregtest")
        raw_mnh = node.createrawtransaction(
            [{"txid": mnh["txid"], "vout": 0}], [{key["address"]: SIGNED_BTC}]
        )
        prev_mnh = [{"txid": mnh["txid"], "vout": 0, "scriptPubKey": spk_hex, "amount": mnh["amount"]}]
        self.refusal(regtest.signp2mrleaf, raw_mnh, 0, slh_key, prev_mnh, key["leaf_script"])
        signed_leaf = node.signp2mrleaf(raw_mnh, 0, slh_key, prev_mnh, key["leaf_script"])
        assert_equal(len(bytes.fromhex(signed_leaf["signature"])), 16224)
        assert_equal(signed_leaf["leaf_hash"], root.hex())
        assert_equal(len(bytes.fromhex(signed_leaf["sighash"])), 32)

        self.log.info("(1) signrawtransactionwithkey: an ordinary key list keeps working on -regtest")
        raw_up = regtest.createrawtransaction(
            [{"txid": upstream["txid"], "vout": 0}], [{ordinary_addr: SIGNED_BTC}]
        )
        prev_up = [{"txid": upstream["txid"], "vout": 0, "scriptPubKey": ordinary_spk.hex(),
                    "amount": upstream["amount"]}]
        signed = regtest.signrawtransactionwithkey(raw_up, [ordinary_wif], prev_up)
        assert signed["complete"], signed
        assert "errors" not in signed, signed

        self.log.info("(1) signrawtransactionwithkey: an slh key anywhere in the list is refused on -regtest")
        self.refusal(regtest.signrawtransactionwithkey, raw_up, [ordinary_wif, slh_key], prev_up)
        self.refusal(regtest.signrawtransactionwithkey, raw_up, [slh_key, ordinary_wif], prev_up)
        self.refusal(regtest.signrawtransactionwithkey, raw_up, [slh_key], prev_up)

        self.log.info("(1) signrawtransactionwithkey: an slh key signs on mnhregtest")
        signed_slh = node.signrawtransactionwithkey(raw_mnh, [slh_key], prev_mnh)
        assert signed_slh["complete"], signed_slh
        stack = tx_from_hex(signed_slh["hex"]).wit.vtxinwit[0].scriptWitness.stack
        assert_equal(len(stack), 3)
        assert_equal(len(stack[0]), 16224)

        self.log.info("(2) script types: witness_unknown on -regtest, witness_v2_p2mr on mnhregtest")
        cases = [
            (regtest, upstream_v2, "witness_unknown", "bcrt"),
            (node, mnh, "witness_v2_p2mr", "mnhrt"),
        ]
        for target, utxo, expected, hrp in cases:
            expected_address = encode_segwit_address(hrp, 2, program)

            decoded = target.decodescript(spk_hex)
            assert_equal(decoded["type"], expected)
            assert_equal(decoded["address"], expected_address)

            raw = target.getrawtransaction(utxo["txid"], False, utxo["blockhash"])
            decoded_tx = target.decoderawtransaction(raw)["vout"][0]["scriptPubKey"]
            assert_equal(decoded_tx["type"], expected)
            assert_equal(decoded_tx["address"], expected_address)

            verbose = target.getrawtransaction(utxo["txid"], True, utxo["blockhash"])["vout"][0]["scriptPubKey"]
            assert_equal(verbose["type"], expected)
            assert_equal(verbose["address"], expected_address)

            unspent = target.gettxout(utxo["txid"], 0)["scriptPubKey"]
            assert_equal(unspent["type"], expected)
            assert_equal(unspent["address"], expected_address)

            in_block = target.getblock(utxo["blockhash"], 2)["tx"][0]["vout"][0]["scriptPubKey"]
            assert_equal(in_block["type"], expected)
            assert_equal(in_block["address"], expected_address)

            # scantxoutset reports no script type, only the raw script and its resolved descriptor: the scan itself
            # must find the same output with the same fields on both chains.
            scan = target.scantxoutset("start", [f"raw({spk_hex})"])
            assert scan["success"]
            assert_equal(len(scan["unspents"]), 1)
            assert_equal(scan["unspents"][0]["scriptPubKey"], spk_hex)
            assert scan["unspents"][0]["desc"]
            assert_equal(float(scan["unspents"][0]["amount"]), utxo["amount"])

        self.log.info("(3) P2WPKH control on -regtest: witness_v0_keyhash on every block endpoint below")
        # mnhregtest has pq_only_outputs, so a P2WPKH output cannot be mined there (bad-txns-nonpq-output):
        # the ordinary control is mined on -regtest only. On mnhregtest only the endpoints that need no block run.
        script_cases = [
            (regtest, upstream_v2, spk_hex, "witness_unknown"),
            (regtest, upstream, ordinary_spk.hex(), "witness_v0_keyhash"),
            (node, mnh, spk_hex, "witness_v2_p2mr"),
        ]
        for target, utxo, spk, expected in script_cases:
            address = target.decodescript(spk)["address"]

            out3 = target.getblock(utxo["blockhash"], 3)["tx"][0]["vout"][0]["scriptPubKey"]
            assert_equal(out3["type"], expected)
            assert_equal(out3["address"], address)

            psbt = target.createpsbt([{"txid": utxo["txid"], "vout": 0}], [{address: SIGNED_BTC}])
            # createpsbt returns PSBTv2: decodepsbt has no "tx" there; the output script is outputs[0].script.
            out_psbt = target.decodepsbt(psbt)["outputs"][0]["script"]
            assert_equal(out_psbt["type"], expected)
            assert_equal(out_psbt["address"], address)

            activity = target.getdescriptoractivity([utxo["blockhash"]], [f"raw({spk})"], False)["activity"]
            receives = [event for event in activity if event["type"] == "receive"]
            assert_equal(len(receives), 1)
            assert_equal(receives[0]["output_spk"]["type"], expected)
            assert_equal(receives[0]["output_spk"]["address"], address)

        self.log.info("(3) mnhregtest P2WPKH: decodescript, and createpsbt refuses it (not payable on this chain)")
        ordinary_addr_mnh = encode_segwit_address("mnhrt", 0, hash160(ordinary_pub))
        decoded_mnh = node.decodescript(ordinary_spk.hex())
        assert_equal(decoded_mnh["type"], "witness_v0_keyhash")
        assert_equal(decoded_mnh["address"], ordinary_addr_mnh)
        assert_raises_rpc_error(-5, NOT_PAYABLE_MESSAGE, node.createpsbt, [{"txid": mnh["txid"], "vout": 0}], [{ordinary_addr_mnh: SIGNED_BTC}])

        self.log.info("(4) mr(slh(KEY)) wallets: getaddressinfo script type, and P2MR signing refused on -regtest only")
        # getdescriptorinfo returns the public form; the import takes the text with its secret, plus the checksum.
        mr_text = f"mr(slh({key['seckey']}))"
        mr_desc = mr_text + "#" + regtest.getdescriptorinfo(mr_text)["checksum"]
        w_regtest = self.import_mr(regtest, mr_desc)
        w_mnh = self.import_mr(node, mr_desc)
        # Upstream getaddressinfo prints no script type for a witness-unknown destination (main has the same visitor),
        # on either chain. The type is checked on decodescript, getblock, createpsbt/decodepsbt and getdescriptoractivity.
        # Pinned: a change that adds the field must update this line on purpose (decision pending, see REPORT-MNH-47.md).
        assert "script" not in w_regtest.getaddressinfo(regtest.decodescript(spk_hex)["address"])
        assert "script" not in w_mnh.getaddressinfo(node.decodescript(spk_hex)["address"])

        raw_up_p2mr = regtest.createrawtransaction(
            [{"txid": upstream_v2["txid"], "vout": 0}], [{ordinary_addr: SIGNED_BTC}]
        )
        prev_up_p2mr = [{"txid": upstream_v2["txid"], "vout": 0, "scriptPubKey": spk_hex,
                         "amount": upstream_v2["amount"]}]
        refused = w_regtest.signrawtransactionwithwallet(raw_up_p2mr, prev_up_p2mr)
        assert not refused["complete"], refused
        assert_equal(len(refused["errors"]), 1)
        assert_equal(refused["errors"][0]["error"], REFUSAL_MESSAGE)
        assert_equal(input_witness(refused["hex"]), [])

        signed_wallet = w_mnh.signrawtransactionwithwallet(raw_mnh, prev_mnh)
        assert signed_wallet["complete"], signed_wallet
        assert "errors" not in signed_wallet, signed_wallet
        stack_wallet = input_witness(signed_wallet["hex"])
        assert_equal(len(stack_wallet), 3)
        assert_equal(len(stack_wallet[0]), 16224)


if __name__ == "__main__":
    MnhRpcGatingTest(__file__).main()

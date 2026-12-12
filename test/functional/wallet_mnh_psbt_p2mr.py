#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""PSBT fields for P2MR inputs and outputs on mnhregtest (doc/menhir/psbt-p2mr.md).

Node 0 is a watch-only wallet that holds the public key of K1 and nothing else. Node 1 holds the secret of K1 and mines to
it. Node 2 holds the secret of K2. K3 is generated on node 0 and imported by no wallet, so no node can sign for it.

Covered: a single-key spend built by the watch-only wallet with no declared weights, signed by node 1 with
walletprocesspsbt and by node 1 with descriptorprocesspsbt, combined, finalised, broadcast and mined; the ownership
matrix (a node without the key adds no signature); a 2-of-3 OP_CHECKSIGADD leaf funded and spent with partial
signatures from nodes 1 and 2, which finalises only with both; a PSBT whose signature is for another leaf, which does not
finalise; and a 100-input PSBT through the RPCs. The analyzepsbt estimate of the 2-of-3 spend equals its final size before
and after K1's signature. A three-leaf tree with C at depth 2 is spent by a watch-only wallet and by a locked wallet, each
at 3 sat/vB or more. The four P2MR fields, read by a base node of f27c618e14 (MENHIR_BASE_BITCOIND), are proprietary
entries there, and the base node writes the PSBT back unchanged. The PSBT also carries a proprietary entry of
another identifier, "abc", which is written in key order with the P2MR fields., Steps 10 and 11: analyzepsbt sizes an input by the heaviest serialized witness of the leaves the PSBT carries (a
2-of-2 leaf at depth 1 beside a single-key leaf at depth 2, and a 1-of-14 leaf at depth 1 beside a single-key leaf at depth 22),
and a 3-of-3 leaf on the root of a 2-of-3 output is waiting for an updater, not a signer.

A descriptor cannot express the 2-of-3 leaf (mr leaves are pk(slh(KEY))), so this test writes the leaf and the control
block of that PSBT's input itself, in the BIP-174 form that doc/menhir/psbt-p2mr.md defines.
"""

import copy
import hashlib
import os
import struct

from test_framework.messages import CTxOut, ser_compact_size
from test_framework.psbt import PSBT
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import TestNode
from test_framework.util import Binaries, assert_equal, assert_raises_rpc_error, get_datadir_path, initialize_datadir

COIN = 100_000_000
HRP = "mnhrt"            # the bech32 prefix of mnhregtest
LEAF_VERSION = 0xc0      # P2MR leaf version (TAPROOT_LEAF_TAPSCRIPT)
CONTROL_SINGLE = b"\xc1"  # control block of a single-leaf tree: the byte 0xc1 and no sibling hashes
SIG_SIZE = 16224         # slhdsa::SIGNATURE_SIZE, one signature with SIGHASH_DEFAULT
PSBT_IN_WITNESS_UTXO = 0x01
PSBT_PROPRIETARY = 0xFC           # BIP 174: the P2MR fields are proprietary entries, see mnh_key()
MNH_IDENTIFIER = b"mnh"           # the identifier of the P2MR fields (doc/menhir/psbt-p2mr.md)
MNH_IN_LEAF_SCRIPT = 0x00         # input subtypes
MNH_IN_SCRIPT_SIG = 0x01
MNH_OUT_TREE = 0x00               # output subtypes
MNH_OUT_BIP32_DERIVATION = 0x01
OP_2, OP_CHECKSIG, OP_CHECKSIGADD, OP_NUMEQUAL = 0x52, 0xac, 0xba, 0x9c
N_BIG_INPUTS = 100       # the 100-input PSBT


def tagged_hash(tag, data):
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()


def leaf_hash(script):
    return tagged_hash("TapLeaf", bytes([LEAF_VERSION]) + ser_compact_size(len(script)) + script)


def push(data):
    assert len(data) < 0x4c
    return bytes([len(data)]) + data


def p2mr_key(pubkey_hex):
    """The 49-byte form of an SLH-DSA key: algorithm id 0x01 followed by the 48-byte public key."""
    return bytes([0x01]) + bytes.fromhex(pubkey_hex)


def mnh_key(subtype, data=b""):
    """A proprietary PSBT key (BIP 174) with identifier "mnh": 0xfc, the identifier with its compact-size length, the
    subtype, then the key data."""
    return bytes([PSBT_PROPRIETARY]) + ser_compact_size(len(MNH_IDENTIFIER)) + MNH_IDENTIFIER + bytes([subtype]) + data


def single_key_leaf(pubkey_hex):
    return push(p2mr_key(pubkey_hex)) + bytes([OP_CHECKSIG])


def two_of_three_leaf(keys):
    """<k1> CHECKSIG <k2> CHECKSIGADD <k3> CHECKSIGADD 2 NUMEQUAL"""
    k1, k2, k3 = (push(p2mr_key(k)) for k in keys)
    return k1 + bytes([OP_CHECKSIG]) + k2 + bytes([OP_CHECKSIGADD]) + k3 + bytes([OP_CHECKSIGADD, OP_2, OP_NUMEQUAL])


def threshold_leaf(m, keys):
    """<k1> CHECKSIG <k2> CHECKSIGADD... <kn> CHECKSIGADD <m> NUMEQUAL: m signatures of the n keys."""
    script = b""
    for i, k in enumerate(keys):
        script += push(p2mr_key(k)) + bytes([OP_CHECKSIG if i == 0 else OP_CHECKSIGADD])
    return script + bytes([0x50 + m, OP_NUMEQUAL])


def branch_hash(a, b):
    """The hash of a branch of a P2MR tree: the tagged hash of its two children, in sorted order."""
    return tagged_hash("TapBranch", min(a, b) + max(a, b))


def fold_hash(node, siblings):
    """The hash of the node a control block reaches: the leaf hash folded with its sibling hashes, nearest sibling first."""
    for sibling in siblings:
        node = branch_hash(node, sibling)
    return node


def control_block(siblings):
    """The control block of a leaf of leaf version 0xc0 (the byte 0xc1) with the given sibling hashes."""
    return bytes([0xc1]) + b"".join(siblings)

def p2mr_spk(root):
    return bytes([OP_2, 0x20]) + root


def sats(btc):
    return round(btc * COIN)


def import_desc(wallet, desc):
    checksum = wallet.getdescriptorinfo(desc)["checksum"]
    res = wallet.importdescriptors([{"desc": f"{desc}#{checksum}", "timestamp": "now"}])
    assert all(r["success"] for r in res), f"import failed: {res}"
    return f"{desc}#{checksum}"


def mr_secret(key):
    return "mr(slh(" + key["seckey"] + "))"


def mr_public(key):
    return "mr(slh(" + key["pubkey"] + "))"


def p2mr_sigs(node, psbt, index=0):
    return node.decodepsbt(psbt)["inputs"][index].get("p2mr_script_path_sigs", [])


def p2mr_leaves(node, psbt, index=0):
    return node.decodepsbt(psbt)["inputs"][index].get("p2mr_leaves", [])


def attach_p2mr_input(psbt_b64, index, amount, spk, leaves):
    """Writes the P2MR fields of one input: its witness UTXO and each leaf as (control block, script || leaf version)."""
    psbt = PSBT.from_base64(psbt_b64)
    inp = psbt.i[index].map
    inp[PSBT_IN_WITNESS_UTXO] = CTxOut(amount, spk).serialize()
    for control, script in leaves:
        inp[mnh_key(MNH_IN_LEAF_SCRIPT, control)] = script + bytes([LEAF_VERSION])
    return psbt.to_base64()


def add_p2mr_sig(psbt_b64, index, key, leaf, sig):
    """Copies one partial signature (key, leaf hash) into an input of a PSBT, as a PSBT from another wallet would carry it."""
    psbt = PSBT.from_base64(psbt_b64)
    psbt.i[index].map[mnh_key(MNH_IN_SCRIPT_SIG, p2mr_key(key) + leaf_hash(leaf))] = sig
    return psbt.to_base64()


class WalletMnhPsbtP2mrTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 3

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        watch_node, k1_node, k2_node = self.nodes

        self.log.info("Step 0: keys and wallets: node 0 watches K1, node 1 holds K1 and mines, node 2 holds K2")
        key1 = k1_node.createslhdsakey()
        key2 = k2_node.createslhdsakey()
        key3 = watch_node.createslhdsakey()   # K3: generated, never imported
        k1_node.createwallet(wallet_name="k1", blank=True)
        k1 = k1_node.get_wallet_rpc("k1")
        import_desc(k1, mr_secret(key1))
        k2_node.createwallet(wallet_name="k2", blank=True)
        k2 = k2_node.get_wallet_rpc("k2")
        import_desc(k2, mr_secret(key2))
        watch_node.createwallet(wallet_name="watch", disable_private_keys=True, blank=True)
        watch = watch_node.get_wallet_rpc("watch")
        import_desc(watch, mr_public(key1))
        assert_equal(watch.getwalletinfo()["private_keys_enabled"], False)
        assert key2["seckey"] not in str(watch.listdescriptors())

        self.log.info("Step 1: mature coins to K1, visible to the watch-only wallet")
        k1_node.generatetoaddress(101, key1["address"], called_by_framework=True)
        self.sync_all()
        leaf1 = single_key_leaf(key1["pubkey"])
        assert_equal(leaf1.hex(), key1["leaf_script"])

        self.log.info("Step 2: single-key spend built watch-only without declared weights, signed on node 1")
        pay = key2["address"]
        built = watch.walletcreatefundedpsbt(
            inputs=[],
            outputs=[{pay: 1.0}],
            options={"change_address": key1["address"], "fee_rate": 3},
        )
        psbt_watch = built["psbt"]
        decoded = watch_node.decodepsbt(psbt_watch)
        assert_equal(p2mr_leaves(watch_node, psbt_watch)[0]["control_block"], "c1")
        assert_equal(p2mr_leaves(watch_node, psbt_watch)[0]["script"], key1["leaf_script"])
        assert_equal(p2mr_sigs(watch_node, psbt_watch), [])
        change = [o for o in decoded["outputs"] if "p2mr_tree" in o]
        assert_equal(len(change), 1)
        assert_equal(change[0]["p2mr_tree"], [{"depth": 0, "leaf_ver": LEAF_VERSION, "script": key1["leaf_script"]}])

        signed = k1.walletprocesspsbt(psbt_watch, True, "DEFAULT", False, False)
        assert_equal(signed["complete"], False)
        sigs = p2mr_sigs(k1_node, signed["psbt"])
        assert_equal(len(sigs), 1)
        assert_equal(sigs[0]["pubkey"], p2mr_key(key1["pubkey"]).hex())
        assert_equal(sigs[0]["leaf_hash"], leaf_hash(leaf1).hex())
        assert_equal(len(sigs[0]["sig"]), 2 * SIG_SIZE)

        self.log.info("Step 2b: the partial signature is combined, finalised, broadcast and mined")
        combined = watch_node.combinepsbt([psbt_watch, signed["psbt"]])
        final = watch_node.finalizepsbt(combined)
        assert_equal(final["complete"], True)
        assert watch_node.testmempoolaccept([final["hex"]])[0]["allowed"]
        vsize = watch_node.decoderawtransaction(final["hex"])["vsize"]
        assert_equal(watch_node.analyzepsbt(psbt_watch)["estimated_vsize"], vsize)
        txid = watch_node.sendrawtransaction(final["hex"])
        self.sync_mempools()
        k1_node.generatetoaddress(1, key1["address"], called_by_framework=True)
        self.sync_all()
        assert_equal(watch.gettransaction(txid)["confirmations"], 1)

        self.log.info("Step 3: descriptorprocesspsbt signs the same kind of input with the descriptor of K1")
        built = watch.walletcreatefundedpsbt(inputs=[], outputs=[{pay: 0.5}], options={"change_address": key1["address"], "fee_rate": 3})
        public_desc = watch_node.getdescriptorinfo(mr_public(key1))["descriptor"]
        secret_desc = mr_secret(key1)  # getdescriptorinfo would strip the secret
        by_descriptor = watch.descriptorprocesspsbt(built["psbt"], [public_desc], "DEFAULT", False, False)
        assert_equal(len(p2mr_sigs(watch_node, by_descriptor["psbt"])), 0)  # the watch-only node holds no secret
        described = k1.descriptorprocesspsbt(built["psbt"], [secret_desc], "DEFAULT", False, False)
        assert_equal(len(p2mr_sigs(k1_node, described["psbt"])), 1)

        self.log.info("Step 4: ownership: a node without the key adds no signature")
        psbt_fresh = watch.walletcreatefundedpsbt(inputs=[], outputs=[{pay: 0.25}], options={"change_address": key1["address"], "fee_rate": 3})["psbt"]
        unsigned_by_k2 = k2.walletprocesspsbt(psbt_fresh, True, "DEFAULT", False, False)
        assert_equal(p2mr_sigs(k2_node, unsigned_by_k2["psbt"]), [])
        # The inputs are unchanged. The payment is K2's own output, so its P2MR tree is filled in: the output's leaf is K2's.
        assert_equal(k2_node.decodepsbt(unsigned_by_k2["psbt"])["inputs"], k2_node.decodepsbt(psbt_fresh)["inputs"])
        payment = [o for o in k2_node.decodepsbt(unsigned_by_k2["psbt"])["outputs"] if o["script"]["hex"] == key2["scriptPubKey"]]
        assert_equal(payment[0]["p2mr_tree"][0]["script"], key2["leaf_script"])
        unsigned_by_watch = watch.walletprocesspsbt(psbt_fresh, True, "DEFAULT", False, False)
        assert_equal(p2mr_sigs(watch_node, unsigned_by_watch["psbt"]), [])

        self.log.info("Step 5: 2-of-3 OP_CHECKSIGADD leaf, funded to its P2MR output, spent with partial signatures from nodes 1 and 2")
        leaf23 = two_of_three_leaf([key1["pubkey"], key2["pubkey"], key3["pubkey"]])
        root23 = leaf_hash(leaf23)
        spk23 = p2mr_spk(root23)
        addr23 = encode_segwit_address(HRP, 2, root23)
        funding = k1.send(outputs=[{addr23: 2}], options={"change_address": key1["address"], "fee_rate": 3})["txid"]
        k1_node.generatetoaddress(1, key1["address"], called_by_framework=True)
        self.sync_all()
        raw = k1_node.decoderawtransaction(k1.gettransaction(funding)["hex"])
        vout = [o for o in raw["vout"] if o["scriptPubKey"]["hex"] == spk23.hex()]
        assert_equal(len(vout), 1)
        amount = sats(vout[0]["value"])
        created = watch_node.createpsbt([{"txid": funding, "vout": vout[0]["n"]}], [{pay: 1.99}])
        psbt23 = attach_p2mr_input(created, 0, amount, spk23, [(CONTROL_SINGLE, leaf23)])
        assert_equal(p2mr_leaves(watch_node, psbt23)[0]["script"], leaf23.hex())
        # The payment is K2's own output: it carries K2's key origin (fingerprint 0, path m/1023'/1') for its leaf hash.
        origin = bytes([1]) + leaf_hash(leaf23) + bytes(4) + struct.pack("<II", 0x80000000 | 1023, 0x80000000 | 1)
        with_origin = PSBT.from_base64(psbt23)
        with_origin.o[0].map[mnh_key(MNH_OUT_BIP32_DERIVATION, p2mr_key(key2["pubkey"]))] = origin
        psbt23 = with_origin.to_base64()

        by_k1 = k1.walletprocesspsbt(psbt23, True, "DEFAULT", False, False)
        assert_equal(by_k1["complete"], False)
        s1 = p2mr_sigs(k1_node, by_k1["psbt"])
        assert_equal(len(s1), 1)
        assert_equal(s1[0]["leaf_hash"], leaf_hash(leaf23).hex())
        assert_equal(s1[0]["pubkey"], p2mr_key(key1["pubkey"]).hex())
        assert_equal(watch_node.finalizepsbt(by_k1["psbt"])["complete"], False)  # one signature of two is not enough
        analysis_before = watch_node.analyzepsbt(psbt23)
        analysis_k1 = watch_node.analyzepsbt(by_k1["psbt"])

        by_k2 = k2.walletprocesspsbt(psbt23, True, "DEFAULT", False, False)
        assert_equal(len(p2mr_sigs(k2_node, by_k2["psbt"])), 1)
        origin_out = k2_node.decodepsbt(by_k2["psbt"])["outputs"][0]["p2mr_bip32_derivs"]
        assert_equal(origin_out[0]["pubkey"], p2mr_key(key2["pubkey"]).hex())
        assert_equal(origin_out[0]["path"], "m/1023h/1h")
        assert_equal(origin_out[0]["leaf_hashes"], [leaf_hash(leaf23).hex()])
        unchanged_watch = watch.walletprocesspsbt(psbt23, True, "DEFAULT", False, False)
        assert_equal(p2mr_sigs(watch_node, unchanged_watch["psbt"]), [])

        both = watch_node.combinepsbt([by_k1["psbt"], by_k2["psbt"]])
        assert_equal(len(p2mr_sigs(watch_node, both)), 2)
        assert_equal(len(p2mr_leaves(watch_node, both)), 1)
        assert_equal(watch_node.decodepsbt(both)["outputs"][0]["p2mr_bip32_derivs"][0]["path"], "m/1023h/1h")
        final23 = watch_node.finalizepsbt(both)
        assert_equal(final23["complete"], True)
        vsize23 = watch_node.decoderawtransaction(final23["hex"])["vsize"]
        for label, analysis in (("before K1's signature", analysis_before), ("after K1's signature", analysis_k1)):
            assert_equal(analysis["next"], "signer")
            assert_equal(analysis["estimated_vsize"], vsize23)
            self.log.info(f"2-of-3 analyzepsbt {label}: next {analysis['next']}, estimated_vsize "
                          f"{analysis['estimated_vsize']}, final vsize {vsize23}")
        assert watch_node.testmempoolaccept([final23["hex"]])[0]["allowed"]
        txid23 = watch_node.sendrawtransaction(final23["hex"])
        self.sync_mempools()
        k1_node.generatetoaddress(1, key1["address"], called_by_framework=True)
        self.sync_all()
        assert txid23 in watch_node.getblock(watch_node.getbestblockhash())["tx"]  # not a wallet transaction of the watch-only node

        self.log.info("Step 6: a PSBT whose signature is for another leaf is not finalised")
        psbt_wrong = watch.walletcreatefundedpsbt(inputs=[], outputs=[{pay: 0.1}], options={"change_address": key1["address"], "fee_rate": 3})["psbt"]
        # K1's signature over the 2-of-3 leaf, placed in an input whose only leaf is the single-key leaf.
        wrong_sig = bytes.fromhex(s1[0]["sig"])
        psbt_wrong = add_p2mr_sig(psbt_wrong, 0, key1["pubkey"], leaf23, wrong_sig)
        assert_equal(watch_node.finalizepsbt(psbt_wrong)["complete"], False)
        right = k1.walletprocesspsbt(psbt_wrong, True, "DEFAULT", False, False)
        assert_equal(len(p2mr_sigs(k1_node, right["psbt"])), 2)
        assert_equal(watch_node.finalizepsbt(right["psbt"])["complete"], True)

        self.log.info(f"Step 7: a {N_BIG_INPUTS}-input PSBT through the RPCs")
        # One key per input: the 100 P2MR outputs sit at distinct addresses, so one transaction pays them all. The wallets of
        # node 1 and of the watch-only node import each key, and the 100 spends are then one PSBT.
        big_keys = [k1_node.createslhdsakey() for _ in range(N_BIG_INPUTS)]
        for key in big_keys:
            import_desc(k1, mr_secret(key))
            import_desc(watch, mr_public(key))
        raw_many = k1_node.createrawtransaction([], [{key["address"]: 0.1} for key in big_keys])
        funded_many = k1.fundrawtransaction(raw_many, {"changeAddress": key1["address"], "fee_rate": 3})
        signed_many = k1.signrawtransactionwithwallet(funded_many["hex"])
        assert_equal(signed_many["complete"], True)
        k1_node.sendrawtransaction(signed_many["hex"])
        self.sync_mempools()
        k1_node.generatetoaddress(1, key1["address"], called_by_framework=True)
        self.sync_all()
        big_addresses = {key["address"] for key in big_keys}
        coins = [u for u in watch.listunspent() if u["address"] in big_addresses and sats(u["amount"]) == sats(0.1)]
        assert_equal(len(coins), N_BIG_INPUTS)
        coins = coins[:N_BIG_INPUTS]
        big_inputs = [{"txid": u["txid"], "vout": u["vout"]} for u in coins]
        # walletcreatefundedpsbt refuses a signed transaction heavier than MAX_STANDARD_TX_WEIGHT, so it funds no more than a
        # few P2MR inputs (about 17 kWU each). The PSBT of the 100 inputs is created with createpsbt and given its UTXOs.
        # MNH-112: on Menhir chains the overweight error names the one-transaction maximum for the request
        # (0.00 MNH here, because the 100 preselected inputs alone exceed MAX_STANDARD_TX_WEIGHT); upstream chains
        # keep "Transaction too large".
        overweight_msg = (
            "Amount needs more inputs than fit in one transaction. "
            "The most this wallet can send now in one transaction is 0.00 MNH. Run consolidatecoins to merge small coins."
            if watch_node.getblockchaininfo()["chain"] == "mnhregtest"
            else "Transaction too large"
        )
        assert_raises_rpc_error(-4, overweight_msg, watch.walletcreatefundedpsbt, big_inputs, [{pay: 5.0}],
                                0, {"add_inputs": False, "change_address": key1["address"], "fee_rate": 3})
        big = watch_node.createpsbt(big_inputs, [{pay: 5.0}])
        big = watch.utxoupdatepsbt(big)
        big = watch.walletprocesspsbt(big, False, "DEFAULT", False, False)["psbt"]
        assert_equal(len(watch_node.decodepsbt(big)["inputs"]), N_BIG_INPUTS)
        assert_equal(len(p2mr_leaves(watch_node, big, N_BIG_INPUTS - 1)), 1)
        # The 100 inputs take 100 SLH-DSA signatures; the wallet runs its signing loop once per descriptor (101 here), and a
        # repeat call on the signed inputs still takes 3.3 s alone (MNH-15.2). Measured on this host: 16.7 s alone; 14.3 to
        # 24.1 s over 32 runs with 8 copies in parallel (-j8); 4 of 8 copies of the unchanged test were cut at the framework's
        # 30 s client timeout under that load. This call alone gets 60 s, twice that 30 s. The CLI has no client timeout.
        k1_sign = k1 if k1_node.use_cli else k1_node.create_new_rpc_connection(client_timeout=60 * self.options.timeout_factor).auth_service_proxy_instance / "wallet/k1"
        signed_big = k1_sign.walletprocesspsbt(big, True, "DEFAULT", False, False)
        assert_equal(len(k1_node.decodepsbt(signed_big["psbt"])["inputs"]), N_BIG_INPUTS)
        big_sigs = sum(len(i.get("p2mr_script_path_sigs", [])) for i in k1_node.decodepsbt(signed_big["psbt"])["inputs"])
        assert_equal(big_sigs, N_BIG_INPUTS)
        final_big = watch_node.finalizepsbt(watch_node.combinepsbt([big, signed_big["psbt"]]))
        assert_equal(final_big["complete"], True)
        self.log.info(f"100-input PSBT: base64 {len(signed_big['psbt'])} chars, finalised transaction {len(final_big['hex']) // 2} bytes")
        analysis_big = watch_node.analyzepsbt(signed_big["psbt"])
        assert_equal(analysis_big["next"], "finalizer")  # every input signed, none finalised
        assert_equal(analysis_big["estimated_vsize"], watch_node.decoderawtransaction(final_big["hex"])["vsize"])

        self.log.info("Step 8: mr({pk(slh(A)),{pk(slh(B)),pk(slh(C))}}): a watch-only and a locked wallet size the input as an upper bound (MEDIUM-1)")
        key_a = watch_node.createslhdsakey()
        key_b = watch_node.createslhdsakey()
        key_c = k2_node.createslhdsakey()  # C: its secret is held by node 2 and, behind a passphrase, by a locked wallet of node 1
        tree_public = "mr({pk(slh(" + key_a["pubkey"] + ")),{pk(slh(" + key_b["pubkey"] + ")),pk(slh(" + key_c["pubkey"] + "))}})"
        tree_c_desc = "mr({pk(slh(" + key_a["pubkey"] + ")),{pk(slh(" + key_b["pubkey"] + ")),pk(slh(" + key_c["seckey"] + "))}})"
        watch_node.createwallet(wallet_name="tree_watch", disable_private_keys=True, blank=True)
        tree_watch = watch_node.get_wallet_rpc("tree_watch")
        tree_public_desc = import_desc(tree_watch, tree_public)
        tree_addr = watch_node.deriveaddresses(tree_public_desc)[0]
        k2_node.createwallet(wallet_name="tree_signer", blank=True)
        tree_signer = k2_node.get_wallet_rpc("tree_signer")
        import_desc(tree_signer, tree_c_desc)
        k1_node.createwallet(wallet_name="tree_locked", passphrase="pw", blank=True)
        tree_locked = k1_node.get_wallet_rpc("tree_locked")
        tree_locked.walletpassphrase("pw", 600)
        import_desc(tree_locked, tree_c_desc)
        tree_locked.walletlock()
        assert_equal(tree_locked.getwalletinfo()["unlocked_until"], 0)
        k1.send(outputs=[{tree_addr: 1}], options={"change_address": key1["address"], "fee_rate": 3})
        k1_node.generatetoaddress(1, key1["address"], called_by_framework=True)
        self.sync_all()
        funded = [u for u in tree_watch.listunspent() if u["address"] == tree_addr]
        assert_equal(len(funded), 1)
        utxo = [{"txid": funded[0]["txid"], "vout": funded[0]["vout"]}]
        in_sats = sats(funded[0]["amount"])
        minrelay_svb = watch_node.getmempoolinfo()["minrelaytxfee"] * COIN / 1000  # BTC per kvB, in sat/vB (0.1 on mnhregtest)

        def tree_spend(wallet, fee_rate):
            return wallet.walletcreatefundedpsbt(inputs=utxo, outputs=[{pay: 0.5}],
                                                 options={"add_inputs": False, "change_address": key1["address"],
                                                          "fee_rate": fee_rate})["psbt"]

        def effective_feerate(final_hex):
            tx = watch_node.decoderawtransaction(final_hex)
            return (in_sats - sum(sats(o["value"]) for o in tx["vout"])) / tx["vsize"]

        psbt_tree_watch = tree_spend(tree_watch, 3)
        assert_equal(p2mr_sigs(watch_node, psbt_tree_watch), [])
        signed_tree = tree_signer.walletprocesspsbt(psbt_tree_watch, True, "DEFAULT", False, False)
        sigs_tree = p2mr_sigs(k2_node, signed_tree["psbt"])
        assert_equal(len(sigs_tree), 1)
        assert_equal(sigs_tree[0]["pubkey"], p2mr_key(key_c["pubkey"]).hex())
        final_tree = watch_node.finalizepsbt(signed_tree["psbt"])
        assert_equal(final_tree["complete"], True)
        self.log.info(f"tree, watch-only, fee_rate 3: effective {effective_feerate(final_tree['hex']):.4f} sat/vB")
        assert effective_feerate(final_tree["hex"]) >= 3
        assert watch_node.testmempoolaccept([final_tree["hex"]])[0]["allowed"]

        psbt_tree_minrelay = tree_spend(tree_watch, minrelay_svb)
        final_minrelay = watch_node.finalizepsbt(tree_signer.walletprocesspsbt(psbt_tree_minrelay, True, "DEFAULT", False, False)["psbt"])
        assert_equal(final_minrelay["complete"], True)
        self.log.info(f"tree, watch-only, fee_rate {minrelay_svb} (minrelaytxfee): effective "
                      f"{effective_feerate(final_minrelay['hex']):.4f} sat/vB")
        assert watch_node.testmempoolaccept([final_minrelay["hex"]])[0]["allowed"]

        # The locked wallet sizes the input while locked, then signs with C once unlocked.
        psbt_tree_locked = tree_spend(tree_locked, 3)
        assert_equal(p2mr_sigs(k1_node, psbt_tree_locked), [])
        tree_locked.walletpassphrase("pw", 600)
        signed_locked = tree_locked.walletprocesspsbt(psbt_tree_locked, True, "DEFAULT", False, False)
        tree_locked.walletlock()
        sigs_locked = p2mr_sigs(k1_node, signed_locked["psbt"])
        assert_equal(len(sigs_locked), 1)
        assert_equal(sigs_locked[0]["pubkey"], p2mr_key(key_c["pubkey"]).hex())
        final_locked = watch_node.finalizepsbt(signed_locked["psbt"])
        assert_equal(final_locked["complete"], True)
        self.log.info(f"tree, locked, fee_rate 3: effective {effective_feerate(final_locked['hex']):.4f} sat/vB")
        assert effective_feerate(final_locked["hex"]) >= 3
        assert watch_node.testmempoolaccept([final_locked["hex"]])[0]["allowed"]

        self.log.info("Step 9: one PSBT with each of the four P2MR fields ( (a)), read by a base node of f27c618e14 ( (d))")
        leaf_k2 = single_key_leaf(key2["pubkey"])
        four = attach_p2mr_input(created, 0, amount, spk23, [(CONTROL_SINGLE, leaf23)])
        four = add_p2mr_sig(four, 0, key1["pubkey"], leaf23, bytes(SIG_SIZE))  # a signature of the right size; none is checked here
        with_tree = PSBT.from_base64(four)
        with_tree.o[0].map[mnh_key(MNH_OUT_TREE)] = bytes([0, LEAF_VERSION]) + ser_compact_size(len(leaf_k2)) + leaf_k2
        with_tree.o[0].map[mnh_key(MNH_OUT_BIP32_DERIVATION, p2mr_key(key2["pubkey"]))] = origin
        # MNH-8.4.1: a proprietary entry of another identifier ("abc") is written in key order with the P2MR fields
        other_key = bytes([PSBT_PROPRIETARY, 3]) + b"abc" + bytes([0x00])
        with_tree.i[0].map[other_key] = bytes([1, 2])
        with_tree.o[0].map[other_key] = bytes([3])
        # The node writes the map in its own order (a PSBTv2 input has its previous outpoint first): the round trip starts from that.
        four = watch_node.combinepsbt([with_tree.to_base64()])
        decoded_four = watch_node.decodepsbt(four)
        assert_equal(len(decoded_four["inputs"][0]["p2mr_leaves"]), 1)
        assert_equal(len(decoded_four["inputs"][0]["p2mr_script_path_sigs"]), 1)
        assert_equal(decoded_four["outputs"][0]["p2mr_tree"], [{"depth": 0, "leaf_ver": LEAF_VERSION, "script": leaf_k2.hex()}])
        assert_equal(len(decoded_four["outputs"][0]["p2mr_bip32_derivs"]), 1)
        assert_equal(watch_node.combinepsbt([four]), four)
        # The entries of the input are in key order, as a BIP-174 reader writes them: "abc" before the P2MR leaf (MNH-8.4.1)
        input_keys = list(PSBT.from_base64(four).i[0].map)
        assert input_keys.index(other_key) < input_keys.index(mnh_key(MNH_IN_LEAF_SCRIPT, CONTROL_SINGLE))
        assert_equal([(e["identifier"], e["subtype"]) for e in decoded_four["inputs"][0]["proprietary"]], [(b"abc".hex(), 0)])
        assert_equal([(e["identifier"], e["subtype"]) for e in decoded_four["outputs"][0]["proprietary"]], [(b"abc".hex(), 0)])
        base_bitcoind = os.environ.get("MENHIR_BASE_BITCOIND")
        if base_bitcoind is None:
            self.log.warning("base node check skipped: MENHIR_BASE_BITCOIND is not set (the bitcoind of f27c618e14)")
        else:
            self.check_base_node(base_bitcoind, four)

        self.log.info("Step 10: analyzepsbt sizes an input by the heaviest serialized witness of the leaves it carries")
        # K_S is held by a wallet of node 0 alone, so the leaf of K_S is signed by that wallet and by no other.
        key_s = watch_node.createslhdsakey()
        watch_node.createwallet(wallet_name="key_s", blank=True)
        key_s_wallet = watch_node.get_wallet_rpc("key_s")
        import_desc(key_s_wallet, mr_secret(key_s))

        def fund_root(root, amount=2):
            """Pays amount BTC from node 1 to the P2MR output of root and mines it. Returns (txid, vout, sats, scriptPubKey)."""
            txid = k1.send(outputs=[{encode_segwit_address(HRP, 2, root): amount}],
                           options={"change_address": key1["address"], "fee_rate": 3})["txid"]
            k1_node.generatetoaddress(1, key1["address"], called_by_framework=True)
            self.sync_all()
            spk = p2mr_spk(root)
            raw = k1_node.decoderawtransaction(k1.gettransaction(txid)["hex"])
            vout = [o for o in raw["vout"] if o["scriptPubKey"]["hex"] == spk.hex()]
            assert_equal(len(vout), 1)
            return txid, vout[0]["n"], sats(vout[0]["value"]), spk

        def spend_root(funding, leaves):
            """A PSBT that spends the funded P2MR output by script path, with the (control block, leaf script) pairs given."""
            txid, n, amount, spk = funding
            created = watch_node.createpsbt([{"txid": txid, "vout": n}], [{pay: 1.99}])
            return attach_p2mr_input(created, 0, amount, spk, leaves)

        def final_vsize(psbt):
            """Finalises a PSBT that satisfies one leaf: it is complete and accepted to the mempool. Returns its vsize."""
            final = watch_node.finalizepsbt(psbt)
            assert_equal(final["complete"], True)
            assert watch_node.testmempoolaccept([final["hex"]])[0]["allowed"]
            return watch_node.decoderawtransaction(final["hex"])["vsize"]

        # C1: a 2-of-2 leaf (K1, K2) at depth 1 and the single-key leaf of K_S at depth 2, in one tree. The 2-of-2 spend is the
        # heavier one, so the estimate is its vsize.
        leaf_pair = threshold_leaf(2, [key1["pubkey"], key2["pubkey"]])
        leaf_s = single_key_leaf(key_s["pubkey"])
        filler_1 = tagged_hash(" filler", bytes([1]))
        hash_pair, hash_s = leaf_hash(leaf_pair), leaf_hash(leaf_s)
        node_s = branch_hash(hash_s, filler_1)
        root_c1 = branch_hash(hash_pair, node_s)
        assert_equal(fold_hash(hash_pair, [node_s]), root_c1)
        assert_equal(fold_hash(hash_s, [filler_1, hash_pair]), root_c1)
        psbt_c1 = spend_root(fund_root(root_c1), [(control_block([node_s]), leaf_pair),
                                                 (control_block([filler_1, hash_pair]), leaf_s)])
        analysis_c1 = watch_node.analyzepsbt(psbt_c1)
        assert_equal(analysis_c1["next"], "signer")
        signed_pair = k2.walletprocesspsbt(k1.walletprocesspsbt(psbt_c1, True, "DEFAULT", False, False)["psbt"],
                                           True, "DEFAULT", False, False)["psbt"]
        signed_single = key_s_wallet.walletprocesspsbt(psbt_c1, True, "DEFAULT", False, False)["psbt"]
        vsize_pair, vsize_single = final_vsize(signed_pair), final_vsize(signed_single)
        self.log.info(f"C1 (2-of-2 at depth 1, single key at depth 2): estimated_vsize {analysis_c1['estimated_vsize']}, "
                      f"final vsize via the 2-of-2 leaf {vsize_pair}, via the single-key leaf {vsize_single}")
        assert vsize_single < vsize_pair
        assert_equal(analysis_c1["estimated_vsize"], vsize_pair)

        # C2: a 1-of-14 leaf (K1 first) at depth 1 and the single-key leaf of K_S at depth 22, in one tree. The 1-of-14 spend
        # has the heavier serialized witness, although its raw bytes are fewer: the estimate is its vsize, and at least the
        # vsize of the other spend.
        leaf_14 = threshold_leaf(1, [key1["pubkey"]] + [k2_node.createslhdsakey()["pubkey"] for _ in range(13)])
        fillers_c2 = [tagged_hash(" filler", bytes([i])) for i in range(2, 23)]  # siblings at depths 22 down to 2
        hash_14 = leaf_hash(leaf_14)
        node_1 = fold_hash(hash_s, fillers_c2)
        root_c2 = branch_hash(hash_14, node_1)
        assert_equal(fold_hash(hash_14, [node_1]), root_c2)
        assert_equal(fold_hash(hash_s, fillers_c2 + [hash_14]), root_c2)
        psbt_c2 = spend_root(fund_root(root_c2), [(control_block([node_1]), leaf_14),
                                                 (control_block(fillers_c2 + [hash_14]), leaf_s)])
        analysis_c2 = watch_node.analyzepsbt(psbt_c2)
        assert_equal(analysis_c2["next"], "signer")
        signed_14 = k1.walletprocesspsbt(psbt_c2, True, "DEFAULT", False, False)["psbt"]
        signed_single_c2 = key_s_wallet.walletprocesspsbt(psbt_c2, True, "DEFAULT", False, False)["psbt"]
        vsize_14, vsize_single_c2 = final_vsize(signed_14), final_vsize(signed_single_c2)
        self.log.info(f"C2 (1-of-14 at depth 1, single key at depth 22): estimated_vsize {analysis_c2['estimated_vsize']}, "
                      f"final vsize via the 1-of-14 leaf {vsize_14}, via the single-key leaf {vsize_single_c2}")
        assert vsize_single_c2 <= analysis_c2["estimated_vsize"]
        assert_equal(analysis_c2["estimated_vsize"], vsize_14)

        self.log.info("Step 11: a 3-of-3 leaf on the root of a 2-of-3 output is waiting for an updater, not a signer")
        leaf_33 = threshold_leaf(3, [key1["pubkey"], key2["pubkey"], key3["pubkey"]])
        funding_23 = fund_root(root23)
        psbt_33 = spend_root(funding_23, [(CONTROL_SINGLE, leaf_33)])
        assert_equal(watch_node.analyzepsbt(psbt_33)["next"], "updater")
        assert_equal(p2mr_sigs(k1_node, k1.walletprocesspsbt(psbt_33, True, "DEFAULT", False, False)["psbt"]), [])
        psbt_23 = spend_root(funding_23, [(CONTROL_SINGLE, leaf23)])
        assert_equal(watch_node.analyzepsbt(psbt_23)["next"], "signer")

    def check_base_node(self, binary, psbt):
        """A bitcoind of f27c618e14, the commit before, has no P2MR fields. It reads the four fields as proprietary
        entries with identifier "mnh" (BIP 174), keeps them, and writes the PSBT back byte for byte."""
        self.log.info(f"base node: {binary}")
        index = self.num_nodes
        paths = copy.copy(self.binary_paths)
        paths.menhird = binary
        initialize_datadir(self.options.tmpdir, index, "mnhregtest", self.disable_autoconnect)
        # The previous binary reads bitcoin.conf: it reads this node's menhir.conf.
        conf_arg = f"-conf={get_datadir_path(self.options.tmpdir, index) / 'menhir.conf'}"
        base = TestNode(index, get_datadir_path(self.options.tmpdir, index), chain="mnhregtest", rpchost=None,
                        timewait=self.rpc_timeout, timeout_factor=self.options.timeout_factor,
                        binaries=Binaries(paths, None), coverage_dir=None, cwd=self.options.tmpdir,
                        extra_args=[conf_arg], uses_wallet=False)
        base.start()
        base.wait_for_rpc_connection()
        try:
            decoded = base.decodepsbt(psbt)
            entries = decoded["inputs"][0].get("proprietary", []) + decoded["outputs"][0].get("proprietary", [])
            mnh_hex = MNH_IDENTIFIER.hex()
            abc_hex = b"abc".hex()
            assert_equal(sorted((e["identifier"], e["subtype"]) for e in entries),
                         [(abc_hex, 0), (abc_hex, 0), (mnh_hex, 0), (mnh_hex, 0), (mnh_hex, 1), (mnh_hex, 1)])
            assert "p2mr_leaves" not in decoded["inputs"][0]
            assert_equal(base.combinepsbt([psbt]), psbt)
        finally:
            base.stop_node()


if __name__ == "__main__":
    WalletMnhPsbtP2mrTest(__file__).main()

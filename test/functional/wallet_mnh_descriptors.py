#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""P2MR wallet descriptors on mnhregtest: mr(...) with slh(...) keys.

Parse, import, spend (single leaf and trees), export and the ownership matrix. Keys come from createslhdsakey with
fixed seeds, so the addresses of the descriptors are checked against the node's own key template, and the tree roots
are recomputed here from BIP 341 (TapLeaf 0xc0, sorted TapBranch) to be compared with the node's output.
"""

import hashlib
import sqlite3

from test_framework.address import base58_to_byte, byte_to_base58
from test_framework.messages import tx_from_hex
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet_util import generate_keypair

LEAF_VER = 0xC0
RPC_INVALID_DESCRIPTOR = -5
RPC_NOT_FOUND_INPUT = -4
COINBASE_MATURITY = 100


def seed(label):
    return hashlib.shake_256(b"MNH-8.1 functional " + label.encode()).digest(72).hex()


def tagged_hash(tag, data):
    h = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(h + h + data).digest()


def leaf_script(pub):
    """<0x01 || pubkey> OP_CHECKSIG: the 51-byte single-key leaf."""
    return bytes([0x31, 0x01]) + pub + bytes([0xAC])


def leaf_hash(script):
    return tagged_hash("TapLeaf", bytes([LEAF_VER, len(script)]) + script)


def branch_hash(a, b):
    lo, hi = sorted((a, b))
    return tagged_hash("TapBranch", lo + hi)


class Key:
    """An SLH-DSA key from createslhdsakey. sk is None for a public-only key."""

    def __init__(self, info, *, secret=True):
        self.sk = info["seckey"] if secret else None
        self.pk = info["pubkey"]
        self.script = bytes.fromhex(info["leaf_script"])
        assert_equal(self.script, leaf_script(bytes.fromhex(self.pk)))
        self.address = info["address"]


def tree_root(node):
    if isinstance(node, Key):
        return leaf_hash(node.script)
    return branch_hash(tree_root(node[0]), tree_root(node[1]))


def control_of(node, target):
    """0xc1 followed by the sibling hashes, from the leaf up to the root."""

    def walk(n):
        if isinstance(n, Key):
            return [] if n.script == target else None
        for side in (0, 1):
            path = walk(n[side])
            if path is not None:
                return path + [tree_root(n[1 - side])]
        return None

    path = walk(node)
    assert path is not None
    return bytes([LEAF_VER | 1]) + b"".join(path)


def p2mr_script(tree):
    """OP_2 <root>, the scriptPubKey of the output of tree."""
    return bytes([0x52, 0x20]) + tree_root(tree)


def slh(key, priv):
    return "slh(" + (key.sk if priv and key.sk else key.pk) + ")"


def tree_text(node, priv=False):
    if isinstance(node, Key):
        return "pk(" + slh(node, priv) + ")"
    return "{" + tree_text(node[0], priv) + "," + tree_text(node[1], priv) + "}"


def mr_text(node, priv=False):
    """Canonical descriptor text: a single key is written mr(slh(KEY)), a tree mr({...})."""
    if isinstance(node, Key):
        return "mr(" + slh(node, priv) + ")"
    return "mr(" + tree_text(node, priv) + ")"


def deep_tree(leaf_text, depth):
    tree = leaf_text
    for _ in range(depth):
        tree = "{" + tree + "," + leaf_text + "}"
    return tree


def wallet_bytes(path):
    """Contents of a wallet file and of its write-ahead log, if there is one."""
    wal = path.with_name(path.name + "-wal")
    return path.read_bytes() + (wal.read_bytes() if wal.exists() else b"")


def record_value(secret):
    """A 96-byte SLH-DSA secret as the wallet stores it: a vector, so a one-byte length (96) comes first."""
    return bytes([len(secret)]) + secret


def set_record(path, old, new):
    """Replaces the one wallet record holding the secret old by new. The node using the wallet must be stopped."""
    db = sqlite3.connect(path)
    try:
        with db:
            changed = db.execute("UPDATE main SET value = ? WHERE value = ?", (record_value(new), record_value(old))).rowcount
    finally:
        db.close()
    assert_equal(changed, 1)


def delete_record(path, secret):
    """Deletes the one wallet record holding the secret. The node using the wallet must be stopped."""
    db = sqlite3.connect(path)
    try:
        with db:
            deleted = db.execute("DELETE FROM main WHERE value = ?", (record_value(secret),)).rowcount
    finally:
        db.close()
    assert_equal(deleted, 1)


def shorten_slh_pubkey(path, record_type):
    """Rewrites the key of the one SLH-DSA record of that type so that its public key is one byte short. The node must be stopped."""
    prefix = bytes([len(record_type)]) + record_type.encode()
    db = sqlite3.connect(path)
    try:
        with db:
            keys = [key for (key,) in db.execute("SELECT key FROM main") if key.startswith(prefix)]
            assert_equal(len(keys), 1)
            key = keys[0]
            assert_equal(key[-49], 48)  # the public key is the last 48 bytes, behind its one-byte length
            changed = db.execute("UPDATE main SET key = ? WHERE key = ?", (key[:-49] + bytes([47]) + key[-48:-1], key)).rowcount
    finally:
        db.close()
    assert_equal(changed, 1)


def flip_slh_pubkey(path, record_type):
    """Flips one bit of the public key of the one SLH-DSA record of that type. The node must be stopped."""
    prefix = bytes([len(record_type)]) + record_type.encode()
    db = sqlite3.connect(path)
    try:
        with db:
            keys = [key for (key,) in db.execute("SELECT key FROM main") if key.startswith(prefix)]
            assert_equal(len(keys), 1)
            key = keys[0]
            changed = db.execute("UPDATE main SET key = ? WHERE key = ?", (key[:-1] + bytes([key[-1] ^ 0x01]), key)).rowcount
    finally:
        db.close()
    assert_equal(changed, 1)


def copy_master_keys(src, dst):
    """Copies the master key (mkey) records of one wallet file into another. The nodes using them must be stopped."""
    db = sqlite3.connect(src)
    try:
        rows = [(key, value) for key, value in db.execute("SELECT key, value FROM main") if key[:5] == b"\x04mkey"]
    finally:
        db.close()
    assert rows
    db = sqlite3.connect(dst)
    try:
        with db:
            for key, value in rows:
                db.execute("INSERT INTO main (key, value) VALUES (?, ?)", (key, value))
    finally:
        db.close()


class MnhDescriptorsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def find_output(self, node, txid, script_hex):
        """Outpoint of the output of txid whose scriptPubKey is script_hex."""
        tx = tx_from_hex(node.gettransaction(txid)["hex"])
        for n, out in enumerate(tx.vout):
            if out.scriptPubKey.hex() == script_hex:
                return {"txid": txid, "vout": n}
        raise AssertionError("output not found")

    def witness_of(self, wallet, txid):
        return [bytes(item) for item in tx_from_hex(wallet.gettransaction(txid)["hex"]).wit.vtxinwit[0].scriptWitness.stack]

    def import_desc(self, wallet, desc, *, internal=False):
        # getdescriptorinfo returns the public form; the import takes the text as given, secrets included.
        info = self.nodes[1].getdescriptorinfo(desc)
        # Upstream only accepts an active descriptor that is ranged; mr() is a single output, so it is not active.
        res = wallet.importdescriptors([{"desc": desc + "#" + info["checksum"], "timestamp": 0, "active": info["isrange"], "internal": internal}])
        assert res[0]["success"], res

    def pay(self, miner, address, amount, tree):
        """Payment from the miner wallet to the P2MR output of tree; returns its outpoint."""
        # The miner descriptor is not active (mr() is not ranged): its change goes back to the miner's own output.
        change = miner.listunspent(0)[0]["address"]
        sent = miner.send(outputs=[{address: amount}], options={"change_address": change, "fee_rate": 5})
        assert "txid" in sent, sent
        txid = sent["txid"]
        return self.find_output(miner, txid, p2mr_script(tree).hex())

    def run_test(self):
        n0, n1 = self.nodes
        self.connect_nodes(0, 1)
        assert_equal(n0.getblockchaininfo()["chain"], "mnhregtest")
        hrp = n0.createslhdsakey(seed("hrp"))["address"].rsplit("1", 1)[0]

        def key(label, *, secret=True):
            return Key(n0.createslhdsakey(seed(label)), secret=secret)

        def p2mr(tree):
            return encode_segwit_address(hrp, 2, tree_root(tree))

        miner_key = key("miner")
        a1, a_int = key("A single"), key("A internal")
        ta1, ta2 = key("A tree depth 1"), key("A tree depth 2")
        tc = key("C public", secret=False)
        eqx, eqy = key("A equal x"), key("A equal y")
        b_key = key("B")
        b_pub = key("B", secret=False)
        tree_a = ((ta2, tc), ta1)
        eq_tree = (eqx, eqy)

        self.log.info("Step 1: parse every accepted form, reject every forbidden one")
        canonical = n1.getdescriptorinfo(mr_text(a1))["descriptor"]
        for form in (mr_text(a1), "mr(slh(" + a1.pk.upper() + "))"):
            info = n1.getdescriptorinfo(form)
            # "checksum" is upstream's: it covers the input text, so an upper-case key differs from the canonical one.
            assert_equal(info["descriptor"], canonical)
            assert_equal(info["isrange"], False)
            assert_equal(n1.deriveaddresses(info["descriptor"])[0], a1.address)
        assert_equal(n1.getdescriptorinfo(mr_text(a1, priv=True))["hasprivatekeys"], True)
        assert_equal(n1.getdescriptorinfo(mr_text(b_pub))["hasprivatekeys"], False)
        assert n1.getdescriptorinfo("mr([deadbeef]" + slh(a1, False) + ")")["descriptor"].startswith("mr([deadbeef]slh(")
        for tree in (tree_a, eq_tree, (a1, tc)):
            address = n1.deriveaddresses(n1.getdescriptorinfo(mr_text(tree))["descriptor"])[0]
            assert_equal(address, p2mr(tree))
        deep = a1
        for _ in range(128):
            deep = (deep, a1)
        deep_address = n1.deriveaddresses(n1.getdescriptorinfo("mr(" + deep_tree(tree_text(a1), 128) + ")")["descriptor"])[0]
        assert_equal(deep_address, p2mr(deep))
        bad_sk = b_key.sk[:-2] + ("00" if b_key.sk[-2:] != "00" else "01")
        forbidden = [
            ("mr(slh(" + a1.pk[:-2] + "))", "key must be 96 or 192 hex characters"),
            ("mr(slh(" + "aa" * 32 + "))", "EC keys are not allowed"),
            ("mr(slh(02" + "bb" * 32 + "))", "EC keys are not allowed"),
            ("mr(slh(" + bad_sk + "))", "public key does not match secret key"),
            ("mr(slh(" + a1.pk + "/0))", "derivation is not allowed"),
            ("mr([deadbeef/0]" + slh(a1, False) + ")", "derivation is not allowed"),
            ("slh(" + a1.pk + ")", "slh(): only inside mr()"),
            ("pk(slh(" + a1.pk + "))", "slh(): only inside mr()"),
            ("wsh(mr(" + slh(a1, False) + "))", "mr(): only at top level"),
            ("mr(" + deep_tree(tree_text(a1), 129) + ")", "tree depth exceeds 128"),
            ("mr({" + tree_text(a1) + "," + tree_text(tc), "expected slh(KEY)"),
            # LOW-2: one spelling per shape.
            ("mr(pk(" + slh(a1, False) + "))", "a single key is written mr(slh(KEY)), not mr(pk(slh(KEY)))"),
            ("mr({slh(" + a1.pk + "),slh(" + tc.pk + ")})", "the leaves of a branch are pk(slh(KEY))"),
            (mr_text(a1) + "#qqqqqqqq", "checksum"),
        ]
        for text, message in forbidden:
            assert_raises_rpc_error(RPC_INVALID_DESCRIPTOR, message, n1.getdescriptorinfo, text)

        self.log.info("Step 2: wallets A, B (secrets) and W (watch-only) import their descriptors")
        n1.createwallet(wallet_name="A", blank=True)
        n1.createwallet(wallet_name="B", blank=True)
        n1.createwallet(wallet_name="W", disable_private_keys=True, blank=True)
        wa = n1.get_wallet_rpc("A")
        wb = n1.get_wallet_rpc("B")
        ww = n1.get_wallet_rpc("W")
        self.import_desc(wa, mr_text(a1, priv=True))
        self.import_desc(wa, mr_text(a_int, priv=True), internal=True)
        self.import_desc(wb, mr_text(b_key, priv=True))
        self.import_desc(ww, mr_text(b_pub))

        self.log.info("Step 2b: getaddressinfo of a P2MR address is solvable only where the wallet knows the tree")
        info_a = wa.getaddressinfo(a1.address)
        assert_equal(info_a["ismine"], True)
        assert_equal(info_a["solvable"], True)
        assert info_a["desc"].startswith("mr(")
        info_b = wb.getaddressinfo(a1.address)
        assert_equal(info_b["ismine"], False)
        assert_equal(info_b["solvable"], False)
        assert "desc" not in info_b
        # W holds B's public tree only: the key is missing for signing, but the tree is known (solvable ignores keys)
        info_w = ww.getaddressinfo(b_key.address)
        assert_equal(info_w["solvable"], True)
        assert info_w["desc"].startswith("mr(")

        n0.createwallet(wallet_name="miner", blank=True)
        miner = n0.get_wallet_rpc("miner")
        self.import_desc(miner, mr_text(miner_key, priv=True))
        n0.generatetoaddress(COINBASE_MATURITY + 1, miner_key.address, called_by_framework=True)
        self.sync_all()

        a1_out = self.pay(miner, a1.address, 1, a1)
        a2_out = self.pay(miner, a1.address, 2, a1)
        b1_out = self.pay(miner, b_key.address, 1.5, b_key)
        tree_out = self.pay(miner, p2mr(tree_a), 0.7, tree_a)
        eq_out = self.pay(miner, p2mr(eq_tree), 0.6, eq_tree)
        self.sync_mempools()
        n0.generatetoaddress(1, miner_key.address, called_by_framework=True)
        self.sync_all()
        assert_equal(wa.getbalance(), 3)  # the two single-key outputs; the tree outputs are imported in step 4

        self.log.info("Step 3: single-leaf spends; W cannot sign B's output")
        # sendtoaddress cannot pin an input; send with options.inputs and subtract_fee_from_outputs is the same spend.
        spend1 = wa.send(outputs=[{b_key.address: 1}], options={"inputs": [a1_out], "add_inputs": False, "subtract_fee_from_outputs": [0]})
        assert spend1["complete"]
        spend2 = wa.send(outputs=[{b_key.address: 0.5}], options={"inputs": [a2_out], "add_inputs": False,
                                                                   "change_address": a_int.address, "fee_rate": 5})
        assert spend2["complete"]
        tx2 = tx_from_hex(wa.gettransaction(spend2["txid"])["hex"])
        assert_equal(len(tx2.vout), 2)
        for out in tx2.vout:
            assert_equal(n1.decodescript(out.scriptPubKey.hex())["type"], "witness_v2_p2mr")
        entry = wa.getmempoolentry(spend2["txid"])
        assert entry["fees"]["base"] * 100000000 >= 5 * entry["vsize"]
        # ww knows B's leaf, so B's output is sized and spent as a PSBT that ww cannot sign (#6067, MNH-8.4).
        b_psbt = ww.send(outputs=[{b_key.address: 0.1}], options={"inputs": [b1_out], "add_inputs": False, "change_address": b_key.address, "fee_rate": 5})
        assert_equal(b_psbt["complete"], False)
        assert "txid" not in b_psbt
        assert_equal(len(n1.getrawmempool()), 2)
        self.sync_mempools()
        n0.generatetoaddress(1, miner_key.address, called_by_framework=True)
        self.sync_all()
        assert_equal(n1.get_wallet_rpc("B").gettransaction(spend1["txid"])["confirmations"], 1)
        assert_equal(wa.gettransaction(spend2["txid"])["confirmations"], 1)
        # ww knows B's leaf, so the output is solvable (its descriptor is known), as a watch-only output is (#6067, MNH-8.4).
        assert_equal(ww.listunspent(minconf=0, addresses=[b_key.address])[0]["solvable"], True)

        self.log.info("Step 4: tree spends; the shorter owned leaf is used, equal depths pick the smaller leaf hash")
        self.import_desc(wa, mr_text(tree_a, priv=True))
        self.import_desc(wa, mr_text(eq_tree, priv=True))
        tree_spend = wa.send(outputs=[{b_key.address: 0.3}], options={"inputs": [tree_out], "add_inputs": False,
                                                                       "change_address": a_int.address})
        assert tree_spend["complete"]
        self.sync_mempools()
        n0.generatetoaddress(1, miner_key.address, called_by_framework=True)
        self.sync_all()
        assert_equal(wa.gettransaction(tree_spend["txid"])["confirmations"], 1)
        stack = self.witness_of(wa, tree_spend["txid"])
        assert_equal(stack[1], ta1.script)
        assert_equal(stack[2], control_of(tree_a, ta1.script))
        assert_equal(len(stack[2]), 33)
        eq_spend = wa.send(outputs=[{b_key.address: 0.2}], options={"inputs": [eq_out], "add_inputs": False,
                                                                     "change_address": a_int.address})
        assert eq_spend["complete"]
        self.sync_mempools()
        n0.generatetoaddress(1, miner_key.address, called_by_framework=True)
        self.sync_all()
        smaller = min((eqx, eqy), key=lambda k: leaf_hash(k.script))
        stack = self.witness_of(wa, eq_spend["txid"])
        assert_equal(stack[1], smaller.script)
        assert_equal(stack[2], control_of(eq_tree, smaller.script))

        self.log.info("Step 5: export hides secrets; the private export round-trips into a fresh wallet")
        exported = wa.listdescriptors()["descriptors"]
        assert_equal(any(secret in str(exported) for secret in (a1.sk, a_int.sk, ta1.sk, ta2.sk, eqx.sk, eqy.sk)), False)
        private = wa.listdescriptors(True)["descriptors"]
        by_desc = {d["desc"].split("#")[0]: d for d in private}
        assert_equal("internal" in by_desc[mr_text(a1, priv=True)], False)  # listdescriptors reports internal only for ranged descriptors
        assert_equal("internal" in by_desc[mr_text(a_int, priv=True)], False)
        assert_equal(
            [d["desc"] for d in exported if d["desc"].startswith(mr_text(a1) + "#")],
            [n1.getdescriptorinfo(mr_text(a1))["descriptor"]],
        )
        n1.createwallet(wallet_name="fresh", blank=True)
        fresh = n1.get_wallet_rpc("fresh")
        for d in private:
            fresh.importdescriptors([{"desc": d["desc"], "timestamp": 0, "active": d["active"], "internal": d.get("internal", d["desc"].split("#")[0] == mr_text(a_int, priv=True))}])
        fund5 = self.pay(miner, a1.address, 0.8, a1)
        self.sync_mempools()
        n0.generatetoaddress(1, miner_key.address, called_by_framework=True)
        self.sync_all()
        spend5 = fresh.send(outputs=[{b_key.address: 0.1}], options={"inputs": [fund5], "add_inputs": False, "change_address": a_int.address})
        assert spend5["complete"]
        self.sync_mempools()
        n0.generatetoaddress(1, miner_key.address, called_by_framework=True)
        self.sync_all()
        assert_equal(fresh.getaddressinfo(a_int.address)["ischange"], True)
        change = tx_from_hex(fresh.gettransaction(spend5["txid"])["hex"])
        assert p2mr_script(a_int) in [out.scriptPubKey for out in change.vout]

        self.log.info("Step 6: ownership matrix, each check on an output funded for it")
        b_own = self.pay(miner, b_key.address, 0.9, b_key)
        a_for_b = self.pay(miner, a1.address, 0.9, a1)
        a_own = self.pay(miner, a1.address, 0.95, a1)
        self.sync_mempools()
        n0.generatetoaddress(1, miner_key.address, called_by_framework=True)
        self.sync_all()
        for own_wallet, other_out, label in ((wa, b_own, "A vs B"), (wb, a_for_b, "B vs A")):
            listed = [(u["txid"], u["vout"]) for u in own_wallet.listunspent()]
            assert (other_out["txid"], other_out["vout"]) not in listed, label
            raw = own_wallet.createrawtransaction([other_out], [{a1.address: 0.1}])
            assert_equal(own_wallet.signrawtransactionwithwallet(raw)["complete"], False)
            assert_raises_rpc_error(RPC_NOT_FOUND_INPUT, "Not solvable pre-selected input", own_wallet.send,
                                    outputs=[{b_key.address: 0.1}], options={"inputs": [other_out]})
        own_a = wa.send(outputs=[{b_key.address: 0.1}], options={"inputs": [a_own], "add_inputs": False, "change_address": a_int.address})
        own_b = wb.send(outputs=[{a1.address: 0.1}], options={"inputs": [b_own], "add_inputs": False, "change_address": b_key.address})
        assert own_a["complete"] and own_b["complete"]
        self.sync_mempools()
        n0.generatetoaddress(1, miner_key.address, called_by_framework=True)
        self.sync_all()
        assert_equal(wa.gettransaction(own_a["txid"])["confirmations"], 1)
        assert_equal(wb.gettransaction(own_b["txid"])["confirmations"], 1)

        self.log.info("Step 7: getdescriptorinfo reports the secrets of mr(); signrawtransactionwithkey takes an slh: key")
        assert_equal(n1.getdescriptorinfo(mr_text(a1, priv=True))["hasprivatekeys"], True)
        assert_equal(n1.getdescriptorinfo(mr_text(a1))["hasprivatekeys"], False)
        # A WIF key is a private key of the provider itself, the other way hasprivatekeys is true.
        # generate_keypair writes regtest's WIF (version 239); mnhregtest's is 208 (MNH-15.1), so the same key is re-encoded.
        wif_payload, _ = base58_to_byte(generate_keypair(wif=True)[0])
        wif = byte_to_base58(wif_payload, 208)
        assert_equal(n1.getdescriptorinfo("wpkh(" + wif + ")")["hasprivatekeys"], True)
        out = self.pay(miner, a1.address, 0.5, a1)
        self.sync_mempools()
        n0.generatetoaddress(1, miner_key.address, called_by_framework=True)
        self.sync_all()
        raw = n0.createrawtransaction([out], [{key("step 7 sink").address: 0.49}])
        assert_equal(n0.signrawtransactionwithkey(raw, [])["complete"], False)
        signed = n0.signrawtransactionwithkey(raw, ["slh:" + a1.sk])
        assert signed["complete"], signed
        n0.sendrawtransaction(signed["hex"])

        def mine():
            self.sync_mempools()
            n0.generatetoaddress(1, miner_key.address, called_by_framework=True)
            self.sync_all()

        def restart():
            self.restart_node(1)
            self.connect_nodes(0, 1)

        def reload(name):
            if name not in n1.listwallets():
                n1.loadwallet(name)
            return n1.get_wallet_rpc(name)

        self.log.info("Step 8: a secret survives a restart: fund, restart, spend")
        k_r = key("restart")
        n1.createwallet(wallet_name="R", blank=True)
        self.import_desc(n1.get_wallet_rpc("R"), mr_text(k_r, priv=True))
        r_out = self.pay(miner, k_r.address, 0.4, k_r)
        mine()
        restart()
        wr = reload("R")
        spend_r = wr.send(outputs=[{b_key.address: 0.1}], options={"inputs": [r_out], "add_inputs": False, "change_address": k_r.address})
        assert spend_r["complete"]
        mine()
        assert_equal(wr.gettransaction(spend_r["txid"])["confirmations"], 1)

        self.log.info("Step 9: encryptwallet moves the secret out of the file; a locked wallet cannot send; unlocking restores it")
        k_e = key("encrypted")
        n1.createwallet(wallet_name="E", blank=True)
        we = n1.get_wallet_rpc("E")
        self.import_desc(we, mr_text(k_e, priv=True))
        e_out = self.pay(miner, k_e.address, 0.4, k_e)
        mine()
        e_file = n1.wallets_path / "E" / "wallet.dat"
        secret_e = bytes.fromhex(k_e.sk)
        assert secret_e in wallet_bytes(e_file)
        we.encryptwallet("pass")
        self.stop_node(1)
        assert secret_e not in wallet_bytes(e_file)
        self.start_node(1)
        self.connect_nodes(0, 1)
        we = reload("E")
        spend_request = {"outputs": [{b_key.address: 0.1}], "options": {"inputs": [e_out], "add_inputs": False, "change_address": k_e.address}}
        # A locked wallet knows the leaf of its input, so it sizes the spend and builds the PSBT; it cannot sign it, and
        # broadcasts nothing (#6067, MNH-8.4).
        locked_e = we.send(**spend_request)
        assert_equal(locked_e["complete"], False)
        assert "txid" not in locked_e
        assert_equal(n1.getrawmempool(), [])
        assert_raises_rpc_error(-14, "passphrase", we.walletpassphrase, "wrong", 600)
        we.walletpassphrase("pass", 600)
        spend_e = we.send(**spend_request)
        assert spend_e["complete"]
        we.walletlock()
        # The check has passed once for this wallet, so this unlock stops after the first key of the check.
        we.walletpassphrase("pass", 600)
        we.walletlock()
        mine()
        assert_equal(we.gettransaction(spend_e["txid"])["confirmations"], 1)

        self.log.info("Step 9b: a key imported into the encrypted wallet is stored encrypted, and spends after a restart")
        k_e2 = key("encrypted import")
        we.walletpassphrase("pass", 600)
        self.import_desc(we, mr_text(k_e2, priv=True))
        # Imported again while unlocked: the secret is already there, so nothing is written twice.
        self.import_desc(we, mr_text(k_e2, priv=True))
        we.walletlock()
        self.stop_node(1)
        assert bytes.fromhex(k_e2.sk) not in wallet_bytes(e_file)
        self.start_node(1)
        self.connect_nodes(0, 1)
        we = reload("E")
        e2_out = self.pay(miner, k_e2.address, 0.1, k_e2)
        mine()
        we.walletpassphrase("pass", 600)
        spend_e2 = we.send(outputs=[{b_key.address: 0.05}], options={"inputs": [e2_out], "add_inputs": False, "change_address": k_e2.address})
        assert spend_e2["complete"]
        we.walletlock()
        mine()
        assert_equal(we.gettransaction(spend_e2["txid"])["confirmations"], 1)

        self.log.info("Step 10: the r1 state (public form only after a restart) becomes spendable again on re-import")
        k_d = key("reimport")
        n1.createwallet(wallet_name="D", blank=True)
        wd = n1.get_wallet_rpc("D")
        self.import_desc(wd, mr_text(k_d, priv=True))
        d1 = self.pay(miner, k_d.address, 0.2, k_d)
        mine()
        # The state r1 left behind: the descriptor with its public form only. Made by deleting the secret record.
        self.stop_node(1)
        delete_record(n1.wallets_path / "D" / "wallet.dat", bytes.fromhex(k_d.sk))
        self.start_node(1)
        self.connect_nodes(0, 1)
        wd = reload("D")
        spend_d1_request = {"outputs": [{b_key.address: 0.05}], "options": {"inputs": [d1], "add_inputs": False, "change_address": k_d.address}}
        # Without the secret the wallet still knows the tree: it sizes the spend and builds a PSBT it cannot sign (#6067).
        d_unsigned = wd.send(**spend_d1_request)
        assert_equal(d_unsigned["complete"], False)
        assert "txid" not in d_unsigned
        assert_equal(n1.getrawmempool(), [])
        self.import_desc(wd, mr_text(k_d, priv=True))
        spend_d1 = wd.send(**spend_d1_request)
        assert spend_d1["complete"]
        mine()
        assert_equal(wd.gettransaction(spend_d1["txid"])["confirmations"], 1)
        restart()
        wd = reload("D")
        self.import_desc(wd, mr_text(k_d, priv=True))
        d2 = self.pay(miner, k_d.address, 0.2, k_d)
        mine()
        spend_d2 = wd.send(outputs=[{b_key.address: 0.05}], options={"inputs": [d2], "add_inputs": False, "change_address": k_d.address})
        assert spend_d2["complete"]
        mine()
        assert_equal(wd.gettransaction(spend_d2["txid"])["confirmations"], 1)
        # A public-only descriptor is refused by a wallet that keeps its private keys.
        public_d = mr_text(k_d)
        res = wd.importdescriptors([{"desc": public_d + "#" + n1.getdescriptorinfo(public_d)["checksum"], "timestamp": 0}])
        assert not res[0]["success"], res
        assert_equal(res[0]["error"]["code"], -4)
        assert "Cannot import descriptor without private keys" in res[0]["error"]["message"]

        self.log.info("Step 11: a tampered secret record fails the load; once restored, the wallet loads and spends")
        k_t = key("tamper")
        n1.createwallet(wallet_name="T", blank=True)
        self.import_desc(n1.get_wallet_rpc("T"), mr_text(k_t, priv=True))
        t_out = self.pay(miner, k_t.address, 0.2, k_t)
        mine()
        t_file = n1.wallets_path / "T" / "wallet.dat"
        secret_t = bytes.fromhex(k_t.sk)
        tampered = secret_t[:-1] + bytes([secret_t[-1] ^ 0x01])
        self.stop_node(1)
        set_record(t_file, secret_t, tampered)
        self.start_node(1, extra_args=["-nowallet"])
        # The RPC reports the load failure generically; the reason is logged by the loader.
        assert_raises_rpc_error(-4, "Wallet corrupted", n1.loadwallet, "T")
        assert "Error reading wallet database: descriptor SLH-DSA secret key does not match its public key" in n1.debug_log_path.read_text(encoding="utf-8")
        self.stop_node(1)
        set_record(t_file, tampered, secret_t)
        self.start_node(1)
        self.connect_nodes(0, 1)
        wt = reload("T")
        spend_t = wt.send(outputs=[{b_key.address: 0.1}], options={"inputs": [t_out], "add_inputs": False, "change_address": k_t.address})
        assert spend_t["complete"]
        mine()
        assert_equal(wt.gettransaction(spend_t["txid"])["confirmations"], 1)

        self.log.info("Step 12: an SLH-DSA record whose public key is one byte short fails the load, plain and encrypted")
        k_s = key("short plain")
        n1.createwallet(wallet_name="S", blank=True)
        self.import_desc(n1.get_wallet_rpc("S"), mr_text(k_s, priv=True))
        self.stop_node(1)
        shorten_slh_pubkey(n1.wallets_path / "S" / "wallet.dat", "walletdescriptorslhkey")
        self.start_node(1, extra_args=["-nowallet"])
        assert_raises_rpc_error(-4, "Wallet corrupted", n1.loadwallet, "S")
        assert "Error reading wallet database: descriptor SLH-DSA key record corrupt" in n1.debug_log_path.read_text(encoding="utf-8")
        self.stop_node(1)
        self.start_node(1, extra_args=["-nowallet"])

        k_u = key("short encrypted")
        n1.createwallet(wallet_name="U", blank=True)
        wu = n1.get_wallet_rpc("U")
        self.import_desc(wu, mr_text(k_u, priv=True))
        wu.encryptwallet("pass")
        self.stop_node(1)
        shorten_slh_pubkey(n1.wallets_path / "U" / "wallet.dat", "walletdescriptorslhckey")
        self.start_node(1, extra_args=["-nowallet"])
        assert_raises_rpc_error(-4, "Wallet corrupted", n1.loadwallet, "U")
        assert "Error reading wallet database: descriptor encrypted SLH-DSA key record corrupt" in n1.debug_log_path.read_text(encoding="utf-8")

        k_p = key("flipped pubkey")
        n1.createwallet(wallet_name="P", blank=True)
        self.import_desc(n1.get_wallet_rpc("P"), mr_text(k_p, priv=True))
        self.stop_node(1)
        flip_slh_pubkey(n1.wallets_path / "P" / "wallet.dat", "walletdescriptorslhkey")
        self.start_node(1, extra_args=["-nowallet"])
        assert_raises_rpc_error(-4, "Wallet corrupted", n1.loadwallet, "P")
        assert "Error reading wallet database: descriptor SLH-DSA secret key does not match its public key" in n1.debug_log_path.read_text(encoding="utf-8")

        k_tr = key("truncated secret")
        n1.createwallet(wallet_name="Tr", blank=True)
        self.import_desc(n1.get_wallet_rpc("Tr"), mr_text(k_tr, priv=True))
        self.stop_node(1)
        secret_tr = bytes.fromhex(k_tr.sk)
        set_record(n1.wallets_path / "Tr" / "wallet.dat", secret_tr, secret_tr[:-1])
        self.start_node(1, extra_args=["-nowallet"])
        assert_raises_rpc_error(-4, "Wallet corrupted", n1.loadwallet, "Tr")
        assert "Error reading wallet database: descriptor SLH-DSA key record corrupt" in n1.debug_log_path.read_text(encoding="utf-8")

        self.log.info("Step 13: a watch-only wallet holding a master key record (an accidentally encrypted one) drops it on load")
        n1.createwallet(wallet_name="Wo", disable_private_keys=True, blank=True)
        self.import_desc(n1.get_wallet_rpc("Wo"), mr_text(key("watch-only", secret=False)))
        self.stop_node(1)
        copy_master_keys(e_file, n1.wallets_path / "Wo" / "wallet.dat")
        self.start_node(1, extra_args=["-nowallet"])
        n1.loadwallet("Wo")
        assert "Detected extraneous encryption keys" in n1.debug_log_path.read_text(encoding="utf-8")
        assert "unlocked_until" not in n1.get_wallet_rpc("Wo").getwalletinfo()
        # A private-form descriptor is refused by a wallet that disabled private keys.
        secret_w = mr_text(key("refused private import"), priv=True)
        res = n1.get_wallet_rpc("Wo").importdescriptors([{"desc": secret_w + "#" + n1.getdescriptorinfo(secret_w)["checksum"], "timestamp": 0}])
        assert not res[0]["success"], res
        assert_equal(res[0]["error"]["code"], -4)
        assert "Cannot import private keys to a wallet with private keys disabled" in res[0]["error"]["message"]


if __name__ == "__main__":
    MnhDescriptorsTest(__file__).main()

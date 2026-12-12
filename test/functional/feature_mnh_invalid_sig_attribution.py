#!/usr/bin/env python3
"""Attribution of consensus-invalid transactions on the orphan and package paths (doc/menhir/invalid-signature-punishment.md,
section 3). All peers come from loopback, so a punished connection is disconnected alone and nothing else is affected.

Orphan path: the child (invalid signature) arrives first from one peer and is stored as an orphan; the valid parent arrives
from another peer; the child is validated when the parent is accepted, and its supplier, and only its supplier, is punished.
Reversed senders, and a child supplier that disconnected before the parent arrived (nobody punished, no crash).

Package path (1p1c): the child and the parent (fee below the minimum relay fee) from one peer: the package is validated and
that peer is punished. From two peers no package is formed (upstream pairs a parent only with children of its own sender), so
the child is not validated and nobody is punished.

Both sides of the input rule: a transaction whose input 0 is valid and whose input 1 has a bad signature is punished
(the first failing input is the one classified).
"""

import hashlib
import time

from feature_mnh_invalid_flood import AttackPeer, read_log, wait_disconnected
from test_framework.messages import COIN, msg_tx, tx_from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

KEY_SEED = hashlib.shake_256(b"MNH-10.1 attribution test, key C").digest(72)
CONTROL_P2MR = bytes([0xC1])
FEE_HIGH = 1_000_000  # 0.01 BTC: the child, and the parent of the valid cases
FEE_LOW = 1  # 1 satoshi for the parent of a 1p1c case: below the minimum relay fee, a package can pay it
WAIT = 30
QUIET = 2
PUNISH = "invalid-consensus-script (SLH-DSA signature verification failed)"


def wait_for_line(node, log_start, text, timeout=WAIT):
    deadline = time.monotonic() + timeout
    while True:
        if any(text in line for line in read_log(node, log_start)):
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05)


class MnhInvalidSigAttributionTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        # The low-fee parent of a 1p1c case must be below the minimum relay fee of the node under test, so that it is
        # refused as TX_RECONSIDERABLE and the package with its child is evaluated (5 sat/vB; the parent pays 1 satoshi).
        self.extra_args = [[], ["-logtimemicros=1", "-minrelaytxfee=0.00005"]]

    def coinbase_utxo(self, node, height):
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        out = cb["vout"][0]
        return {"txid": cb["txid"], "vout": 0, "scriptPubKey": out["scriptPubKey"]["hex"], "amount": float(out["value"])}

    def sign(self, node, raw_hex, prevs):
        signed = node.signrawtransactionwithkey(raw_hex, [f"slh:{self.key['seckey']}"], prevs)
        assert signed["complete"], signed
        return signed["hex"]

    def flip(self, raw_hex, index):
        """The transaction with one signature byte of input index flipped."""
        tx = tx_from_hex(raw_hex)
        sig = bytearray(tx.wit.vtxinwit[index].scriptWitness.stack[0])
        sig[1000] ^= 0x01
        tx.wit.vtxinwit[index].scriptWitness.stack = [bytes(sig), self.leaf, CONTROL_P2MR]
        return tx

    def txid(self, tx):
        """The txid of a transaction object, from the node's own decoding."""
        return self.nodes[0].decoderawtransaction(tx.serialize().hex())["txid"]

    def fresh_height(self):
        height = self.next_height
        self.next_height += 1
        return height

    def parent_and_child(self, parent_fee_sat):
        """A parent that pays this.address from a fresh coinbase, and an invalid child spending it. Returns (parent, child)."""
        node0 = self.nodes[0]
        prev = self.coinbase_utxo(node0, self.fresh_height())
        value = int(round(prev["amount"] * COIN)) - parent_fee_sat
        raw = node0.createrawtransaction([{"txid": prev["txid"], "vout": 0}], [{self.address: value / COIN}])
        parent_hex = self.sign(node0, raw, [prev])
        parent = tx_from_hex(parent_hex)
        parent_out = {"txid": self.txid(parent), "vout": 0, "scriptPubKey": self.spk_hex, "amount": value / COIN}
        child_raw = node0.createrawtransaction([{"txid": self.txid(parent), "vout": 0}], [{self.address: (value - FEE_HIGH) / COIN}])
        child_hex = self.sign(node0, child_raw, [parent_out])
        return tx_from_hex(parent_hex), self.flip(child_hex, 0)

    def new_peer(self, node):
        before = {p["id"] for p in node.getpeerinfo()}
        p2p = node.add_p2p_connection(AttackPeer())
        peer = [p["id"] for p in node.getpeerinfo() if p["id"] not in before]
        assert_equal(len(peer), 1)
        return p2p, peer[0]

    def check_punished(self, node, log_start, p2p, peer, name):
        assert wait_disconnected(p2p, WAIT), f"{name}: peer {peer} was not disconnected"
        assert wait_for_line(node, log_start, f"Misbehaving: peer={peer}: {PUNISH}"), f"{name}: no reason line for peer {peer}"

    def check_kept(self, node, log_start, p2p, peer, name):
        time.sleep(QUIET)
        assert p2p.is_connected, f"{name}: peer {peer} was disconnected"
        assert not any(f"Misbehaving: peer={peer}" in line for line in read_log(node, log_start)), f"{name}: peer {peer} punished"

    def orphan_case(self, name, child_from_first):
        node = self.nodes[1]
        parent, child = self.parent_and_child(parent_fee_sat=FEE_HIGH)
        node.logging(["net", "mempoolrej"], [])
        log_start = node.debug_log_size(mode="rb")
        try:
            first, first_id = self.new_peer(node)
            second, second_id = self.new_peer(node)
            child_sender, child_id = (first, first_id) if child_from_first else (second, second_id)
            parent_p2p, parent_id = (second, second_id) if child_from_first else (first, first_id)
            child_sender.send_without_ping(msg_tx(child))
            time.sleep(1)  # the child is an orphan until its parent arrives
            parent_p2p.send_without_ping(msg_tx(parent))
            self.check_punished(node, log_start, child_sender, child_id, name)
            self.check_kept(node, log_start, parent_p2p, parent_id, name)
            assert self.txid(parent) in node.getrawmempool(), f"{name}: the valid parent is not in the mempool"
            self.log.info("%s: child supplier %d disconnected with the reason, parent supplier %d kept", name, child_id, parent_id)
            parent_p2p.peer_disconnect()
        finally:
            node.logging([], ["net", "mempoolrej"])

    def orphan_supplier_gone_case(self):
        name = "orphan path, child supplier gone before resolution"
        node = self.nodes[1]
        parent, child = self.parent_and_child(parent_fee_sat=FEE_HIGH)
        node.logging(["net", "mempoolrej"], [])
        log_start = node.debug_log_size(mode="rb")
        try:
            gone, gone_id = self.new_peer(node)
            parent_p2p, parent_id = self.new_peer(node)
            gone.send_without_ping(msg_tx(child))
            time.sleep(1)
            gone.peer_disconnect()
            assert wait_disconnected(gone, WAIT), f"{name}: the child supplier did not go away"
            parent_p2p.send_without_ping(msg_tx(parent))
            self.check_kept(node, log_start, parent_p2p, parent_id, name)
            assert self.txid(parent) in node.getrawmempool(), f"{name}: the valid parent is not in the mempool"
            assert not any(f"Misbehaving: peer={gone_id}" in line for line in read_log(node, log_start)), f"{name}: a gone peer was punished"
            assert node.getblockcount() >= 0  # the node still answers
            self.log.info("%s: nobody punished, the node answers, the parent is in the mempool", name)
            parent_p2p.peer_disconnect()
        finally:
            node.logging([], ["net", "mempoolrej"])

    def package_same_peer_case(self):
        """1p1c: one peer sends the child, then the parent below the minimum relay fee. Upstream pairs the parent with children of
        the same peer (GetChildrenFromSamePeer), validates the package, and punishes that peer."""
        name = "1p1c package, child and parent from one peer"
        node = self.nodes[1]
        parent, child = self.parent_and_child(parent_fee_sat=FEE_LOW)
        node.logging(["net", "mempoolrej"], [])
        log_start = node.debug_log_size(mode="rb")
        try:
            p2p, peer = self.new_peer(node)
            p2p.send_without_ping(msg_tx(child))  # high fee, orphan: its parent is unknown
            time.sleep(1)
            p2p.send_without_ping(msg_tx(parent))  # below the minimum relay fee: reconsidered with its child, same peer
            self.check_punished(node, log_start, p2p, peer, name)
            mempool = node.getrawmempool()
            assert self.txid(parent) not in mempool and self.txid(child) not in mempool, f"{name}: the package was accepted"
            self.log.info("%s: peer %d disconnected with the reason, nothing accepted", name, peer)
        finally:
            node.logging([], ["net", "mempoolrej"])

    def package_different_peers_case(self):
        """1p1c with the child and the parent from different peers: upstream forms no package, so the child is never validated
        and neither peer is punished."""
        name = "1p1c, child and parent from different peers"
        node = self.nodes[1]
        parent, child = self.parent_and_child(parent_fee_sat=FEE_LOW)
        child_txid = self.txid(child)
        node.logging(["net", "mempoolrej"], [])
        log_start = node.debug_log_size(mode="rb")
        try:
            child_p2p, child_id = self.new_peer(node)
            parent_p2p, parent_id = self.new_peer(node)
            child_p2p.send_without_ping(msg_tx(child))
            time.sleep(1)
            parent_p2p.send_without_ping(msg_tx(parent))
            self.check_kept(node, log_start, child_p2p, child_id, name)
            self.check_kept(node, log_start, parent_p2p, parent_id, name)
            assert not any(child_txid in line and "not accepted" in line and "missingorspent" not in line
                           for line in read_log(node, log_start)), f"{name}: the child was validated"
            mempool = node.getrawmempool()
            assert self.txid(parent) not in mempool and child_txid not in mempool, f"{name}: a transaction was accepted"
            self.log.info("%s: no package, the child is not validated, peers %d and %d kept", name, child_id, parent_id)
            child_p2p.peer_disconnect()
            parent_p2p.peer_disconnect()
        finally:
            node.logging([], ["net", "mempoolrej"])

    def valid_and_bad_input_case(self):
        name = "input 0 valid, input 1 bad signature"
        node = self.nodes[1]
        node0 = self.nodes[0]
        prev_a = self.coinbase_utxo(node0, self.fresh_height())
        prev_b = self.coinbase_utxo(node0, self.fresh_height())
        raw = node0.createrawtransaction([{"txid": prev_a["txid"], "vout": 0}, {"txid": prev_b["txid"], "vout": 0}],
                                         [{self.address: round(prev_a["amount"] + prev_b["amount"] - 0.001, 8)}])
        signed = self.sign(node0, raw, [prev_a, prev_b])
        bad = self.flip(signed, 1)
        node.logging(["net", "mempoolrej"], [])
        log_start = node.debug_log_size(mode="rb")
        try:
            p2p, peer = self.new_peer(node)
            p2p.send_without_ping(msg_tx(bad))
            self.check_punished(node, log_start, p2p, peer, name)
            self.log.info("%s: peer %d disconnected with the reason", name, peer)
        finally:
            node.logging([], ["net", "mempoolrej"])

    def run_test(self):
        node0 = self.nodes[0]
        self.next_height = 2
        key = node0.createslhdsakey(KEY_SEED.hex())
        self.key = key
        self.address = key["address"]
        self.spk_hex = key["scriptPubKey"]
        self.leaf = bytes.fromhex(key["leaf_script"])
        self.generatetoaddress(node0, 121, self.address)
        self.sync_all()
        self.orphan_case("orphan path, child from the first peer", child_from_first=True)
        self.orphan_case("orphan path, reversed senders", child_from_first=False)
        self.orphan_supplier_gone_case()
        self.package_same_peer_case()
        self.package_different_peers_case()
        self.valid_and_bad_input_case()


if __name__ == '__main__':
    MnhInvalidSigAttributionTest(__file__).main()

#!/usr/bin/env python3
"""Punishment of consensus-invalid transactions on mnhregtest (doc/menhir/invalid-signature-punishment.md).

Node 1 (default permissions): an invalid-signature transaction from a loopback connection disconnects that connection
alone, logs the reason, and does not discourage the loopback address. Node 2 (NoBan on loopback): the same transaction is
not punished. Node 3 (relay on loopback, no NoBan): it is punished, relay is not an exemption. The LAN case (a peer from the
host's LAN address, as in feature_mnh_invalid_flood.py) discourages the address and refuses a reconnect from it.

Ordering on node 1: a transaction whose input 1 carries an element one byte over the limit is refused for that element
before input 0's signature is checked (the reason is the element error, not the signature error). Upgradable surfaces
(unknown algorithm id, unknown leaf version, reserved opcode, annex) are non-standard and not punished: each is sent over
P2P and the connection must stay up.
"""

import hashlib
import time

import socket

from feature_mnh_invalid_flood import AttackPeer, lan_address, read_log, wait_disconnected
from test_framework.key import TaggedHash
from test_framework.messages import (COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, msg_tx, ser_string,
                                     tx_from_hex)
from test_framework.script import CScript, OP_CHECKSIG, OP_DROP, OP_RESERVED, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

RELAY_WAIT = 30  # seconds a punished connection may take to disconnect
QUIET = 2  # seconds an unpunished connection is watched
FEE = 100_000
ELEMENT_LIMIT = 16_384
SIG_SIZE = 16_224
REASON_SIG = "SLH-DSA signature verification failed"
REASON_PUSH = "Push value size limit exceeded"
PUNISH_REASON = "invalid-consensus-script (SLH-DSA signature verification failed)"
KEY_SEED_PUNISH = hashlib.shake_256(b"MNH-10.1 punishment test, key B").digest(72)
CONTROL_P2MR = bytes([0xC1])  # leaf version 0xc0 | 1, one leaf
LEAF_TAPSCRIPT = 0xC0


def leaf_root(leaf, leaf_version=LEAF_TAPSCRIPT):
    return TaggedHash("TapLeaf", bytes([leaf_version]) + ser_string(bytes(leaf)))


def p2mr_script(root):
    return bytes([0x52, 0x20]) + root  # OP_2 <32-byte root>


def witness_tx(inputs, outputs, witnesses):
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(int(txid, 16), vout)) for txid, vout in inputs]
    tx.vout = [CTxOut(value, script) for value, script in outputs]
    tx.wit.vtxinwit = []
    for stack in witnesses:
        witness = CTxInWitness()
        witness.scriptWitness.stack = list(stack)
        tx.wit.vtxinwit.append(witness)
    return tx


def new_peer_id(node, before):
    peers = [p["id"] for p in node.getpeerinfo() if p["id"] not in before]
    assert len(peers) == 1, peers
    return peers[0]


def wait_for_line(node, log_start, text, timeout=RELAY_WAIT):
    deadline = time.monotonic() + timeout
    while True:
        if any(text in line for line in read_log(node, log_start)):
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05)


class MnhInvalidSigPunishTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 4
        self.extra_args = [
            [],
            ["-logtimemicros=1"],  # node 1: default permissions on loopback
            ["-whitelist=noban@127.0.0.1"],  # node 2: NoBan on loopback
            ["-whitelist=relay@127.0.0.1", "-logtimemicros=1", "-maxconnections=14", "-inboundrelaypercent=100"],
            # node 3: relay on loopback, no NoBan; maxconnections 14 leaves 3 inbound slots (11 outbound are automatic)
        ]

    def setup_network(self):
        self.lan = lan_address()
        if self.lan is not None:
            # MNH-79: the LAN attacker is cleartext (v1) from a non-loopback address: a Menhir node refuses it unless -v1allow.
            self.extra_args[3] = self.extra_args[3] + [f"-v1allow={self.lan}/32"]
        super().setup_network()

    def coinbase_utxo(self, node, height):
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        out = cb["vout"][0]
        return {"txid": cb["txid"], "vout": 0, "scriptPubKey": out["scriptPubKey"]["hex"],
                "amount": float(out["value"])}

    def sign_with_key(self, node, raw_hex, prevs):
        signed = node.signrawtransactionwithkey(raw_hex, [f"slh:{self.key['seckey']}"], prevs)
        assert signed["complete"], signed
        return signed["hex"]

    def fund_custom_outputs(self, root_leaves):
        """One funding transaction from a mature coinbase: one P2MR output per (root, value) in root_leaves; returns txid."""
        node0 = self.nodes[0]
        prev = self.coinbase_utxo(node0, self.next_height)
        self.next_height += 1
        value = int(round((prev["amount"] - 0.001) * COIN)) // len(root_leaves)
        tx = witness_tx([(prev["txid"], 0)], [(value, p2mr_script(root)) for root in root_leaves], [])
        tx.wit.vtxinwit = []
        raw = self.sign_with_key(node0, tx.serialize().hex(), [prev])
        txid = node0.sendrawtransaction(raw)
        self.generatetoaddress(node0, 1, self.address)
        self.sync_all()
        return txid, value

    def spend_custom(self, txid, index, value, stack):
        out_script = bytes.fromhex(self.spk_hex)
        return witness_tx([(txid, index)], [(value - FEE, out_script)], [stack])

    def attacker_connection(self, node, dstaddr=None, dstport=None):
        before = {p["id"] for p in node.getpeerinfo()}
        kwargs = {}
        if dstaddr is not None:
            kwargs = {"source_addr": dstaddr, "dstport": dstport}
        p2p = node.add_p2p_connection(AttackPeer(), **kwargs)
        return p2p, new_peer_id(node, before)

    def punish_case(self, node, name, expect_punished):
        """A loopback connection sends the invalid-signature transaction; the node punishes it or not."""
        node.logging(["net", "mempoolrej"], [])
        log_start = node.debug_log_size(mode="rb")
        try:
            silent, _ = self.attacker_connection(node)
            attacker, peer = self.attacker_connection(node)
            attacker.send_without_ping(msg_tx(self.invalid_tx))
            if expect_punished:
                assert wait_disconnected(attacker, RELAY_WAIT), f"{name}: peer {peer} was not disconnected"
                assert wait_for_line(node, log_start, f"Misbehaving: peer={peer}: {PUNISH_REASON}"), f"{name}: no reason line"
                assert wait_for_line(node, log_start, f"Warning: disconnecting but not discouraging local peer {peer}!"), \
                    f"{name}: no local disconnect line"
            else:
                assert wait_for_line(node, log_start, f"peer={peer} was not accepted:"), f"{name}: not refused"
                assert wait_for_line(node, log_start, f"Not punishing noban peer {peer}!"), f"{name}: no NoBan line"
                time.sleep(QUIET)
                assert attacker.is_connected, f"{name}: peer {peer} was disconnected"
            assert silent.is_connected, f"{name}: the silent connection was disconnected"
            assert not any(f"discouraging peer {peer}!" in line for line in read_log(node, log_start)), f"{name}: discouraged"
            assert_equal(node.listbanned(), [])
            self.log.info("%s: peer %d %s", name, peer, "disconnected with the reason logged" if expect_punished else "kept")
            silent.peer_disconnect()
            attacker.peer_disconnect()
        finally:
            node.logging([], ["net", "mempoolrej"])

    def assert_lan_seen(self, node, port):
        """ precondition: the node lists an inbound peer from the LAN address, non-loopback as the node sees it.
        A connection from this host that the node never accepts fails here, by name, not on a verack timeout."""
        before = {p["id"] for p in node.getpeerinfo()}
        probe = node.add_p2p_connection(AttackPeer(), source_addr=self.lan, dstport=port, wait_for_verack=False,
                                        expect_success=False)
        seen = []
        end = time.time() + 10
        while time.time() < end and not seen:
            seen = [p for p in node.getpeerinfo()
                    if p["inbound"] and p["id"] not in before and p["addr"].startswith(self.lan + ":")]
            time.sleep(0.2)
        probe.peer_disconnect()
        ids = {p["id"] for p in seen}
        end = time.time() + 10
        while time.time() < end and any(p["id"] in ids for p in node.getpeerinfo()):
            time.sleep(0.2)
        assert seen, (f"precondition: node {node.index} lists no inbound peer from {self.lan} within 10 s")

    def check_lan(self):
        assert self.lan is not None, "precondition: host has no non-loopback IPv4 address"
        node = self.nodes[3]
        port = p2p_port(3)
        self.assert_lan_seen(node, port)
        node.logging(["net", "mempoolrej"], [])
        log_start = node.debug_log_size(mode="rb")
        try:
            silent1, _ = self.attacker_connection(node, self.lan, port)
            silent2, _ = self.attacker_connection(node, self.lan, port)
            attacker, peer = self.attacker_connection(node, self.lan, port)
            actual = next(p for p in node.getpeerinfo() if p["id"] == peer)
            assert actual["addr"].startswith(self.lan + ":"), f"precondition: attacker is not non-loopback: {actual}"
            attacker.send_without_ping(msg_tx(self.invalid_tx_lan))
            assert wait_disconnected(attacker, RELAY_WAIT), f"LAN: peer {peer} was not disconnected"
            assert wait_for_line(node, log_start, f"Disconnecting and discouraging peer {peer}!"), "LAN: not discouraged"
            assert wait_disconnected(silent1, RELAY_WAIT) and wait_disconnected(silent2, RELAY_WAIT), \
                "LAN: a silent connection from the same address survived"
            # Refused only when the inbound slots are (almost) full (net.cpp: a discouraged peer is dropped when nInbound + 1 >=
            # max inbound): fill them with loopback peers, which are not discouraged.
            fillers = [self.attacker_connection(node)[0] for _ in range(3)]
            sock = socket.create_connection(("127.0.0.1", port), timeout=5, source_address=(self.lan, 0))
            local_port = sock.getsockname()[1]
            try:
                refused = sock.recv(1) == b""
            except ConnectionResetError:
                refused = True
            except TimeoutError:
                refused = False
            finally:
                sock.close()
            assert refused and wait_for_line(node, log_start, f"connection from {self.lan}:{local_port} dropped (discouraged)", 10), \
                "LAN: the reconnect was not refused"
            for filler in fillers:
                filler.peer_disconnect()
            self.log.info("LAN case: peer %d and its two silent neighbours disconnected; reconnect from %s refused (dropped, discouraged) with the inbound slots full",
                          peer, self.lan)
        finally:
            node.logging([], ["net", "mempoolrej"])

    def check_ordering(self, node):
        """Input 1 carries an element over the limit, input 0 a wrong signature. Refused for the element, not the signature."""
        node0 = self.nodes[0]
        prev_a = self.coinbase_utxo(node0, self.next_height)
        prev_b = self.coinbase_utxo(node0, self.next_height + 1)
        self.next_height += 2
        raw = node0.createrawtransaction([{"txid": prev_a["txid"], "vout": 0}, {"txid": prev_b["txid"], "vout": 0}],
                                         [{self.address: 99.998}])
        signed = self.sign_with_key(node0, raw, [prev_a, prev_b])
        tx = tx_from_hex(signed)
        wit0 = tx.wit.vtxinwit[0].scriptWitness.stack
        sig = bytearray(wit0[0])
        sig[1000] ^= 0x01
        tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(sig), self.leaf, CONTROL_P2MR]
        tx.wit.vtxinwit[1].scriptWitness.stack = [bytes(ELEMENT_LIMIT + 1), self.leaf, CONTROL_P2MR]
        result = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert not result["allowed"] and REASON_PUSH in result["reject-reason"], result
        assert REASON_SIG not in result["reject-reason"], result
        tx.wit.vtxinwit[1].scriptWitness.stack = [bytes(ELEMENT_LIMIT), self.leaf, CONTROL_P2MR]
        result = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert not result["allowed"] and REASON_SIG in result["reject-reason"], result
        self.log.info("ordering: element over the limit in input 1 refused for the element ('%s'), a limit-sized element "
                      "passes the preflight and input 0's signature is then checked ('%s')", REASON_PUSH, REASON_SIG)

    def check_surfaces(self, node):
        """Custom P2MR outputs: an oversized push after CHECKSIG (refused by the preflight) and the upgradable surfaces."""
        leaves = {
            "push_over": self.leaf + CScript([bytes(ELEMENT_LIMIT + 1), OP_DROP]),
            "push_limit": self.leaf + CScript([bytes(ELEMENT_LIMIT), OP_DROP]),
            "unknown_alg": CScript([bytes([0x02]) + bytes(48), OP_CHECKSIG]),
            "unknown_leaf": CScript([OP_TRUE]),
            "reserved_opcode": CScript([OP_RESERVED]),
            "annex": CScript([OP_RESERVED]),
        }
        roots = {
            "push_over": leaf_root(leaves["push_over"]),
            "push_limit": leaf_root(leaves["push_limit"]),
            "unknown_alg": leaf_root(leaves["unknown_alg"]),
            "unknown_leaf": leaf_root(leaves["unknown_leaf"], 0xC2),
            "reserved_opcode": leaf_root(leaves["reserved_opcode"]),
            "annex": leaf_root(leaves["annex"]),
        }
        names = list(leaves)
        funding_txid, value = self.fund_custom_outputs([roots[name] for name in names])
        self.sync_all()
        index = {name: i for i, name in enumerate(names)}
        garbage = bytes(SIG_SIZE)
        spends = {
            "push_over": ([garbage, leaves["push_over"], CONTROL_P2MR], None),
            "push_limit": ([garbage, leaves["push_limit"], CONTROL_P2MR], None),
            "unknown_alg": ([garbage, leaves["unknown_alg"], CONTROL_P2MR], None),
            "unknown_leaf": ([leaves["unknown_leaf"], bytes([0xC3])], None),
            "reserved_opcode": ([leaves["reserved_opcode"], CONTROL_P2MR], None),
            "annex": ([leaves["annex"], CONTROL_P2MR, bytes([0x50]) + b"\x01"], None),
        }
        for name in names:
            stack, _ = spends[name]
            tx = self.spend_custom(funding_txid, index[name], value, stack)
            result = node.testmempoolaccept([tx.serialize().hex()])[0]
            assert not result["allowed"], (name, result)
            if name == "push_over":
                assert REASON_PUSH in result["reject-reason"], (name, result)
            elif name == "push_limit":
                assert REASON_SIG in result["reject-reason"], (name, result)
            self.log.info("surface %s: testmempoolaccept refused: %s", name, result["reject-reason"])
            if name in ("unknown_alg", "unknown_leaf", "reserved_opcode", "annex"):
                node.logging(["net", "mempoolrej"], [])
                log_start = node.debug_log_size(mode="rb")
                try:
                    attacker, peer = self.attacker_connection(node)
                    attacker.send_without_ping(msg_tx(tx))
                    assert wait_for_line(node, log_start, f"peer={peer} was not accepted:"), f"{name}: not refused"
                    time.sleep(QUIET)
                    assert attacker.is_connected, f"{name}: peer {peer} was disconnected"
                    assert not any(f"Misbehaving: peer={peer}" in line for line in read_log(node, log_start)), f"{name}: punished"
                    attacker.peer_disconnect()
                finally:
                    node.logging([], ["net", "mempoolrej"])

    def run_test(self):
        node0 = self.nodes[0]
        self.next_height = 2
        key = node0.createslhdsakey(KEY_SEED_PUNISH.hex())
        self.key = key
        self.address = key["address"]
        self.spk_hex = key["scriptPubKey"]
        self.leaf = bytes.fromhex(key["leaf_script"])
        self.generatetoaddress(node0, 121, self.address)
        self.sync_all()
        prev = self.coinbase_utxo(node0, 1)
        raw = node0.createrawtransaction([{"txid": prev["txid"], "vout": 0}], [{self.address: 49.999}])
        signed = self.sign_with_key(node0, raw, [prev])
        tx = tx_from_hex(signed)
        sig = bytearray(tx.wit.vtxinwit[0].scriptWitness.stack[0])
        sig[1000] ^= 0x01
        tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(sig), self.leaf, CONTROL_P2MR]
        self.invalid_tx = tx
        # The LAN case sends a different invalid transaction: node 3 already refused self.invalid_tx on the relay case, and
        # its recent-rejects filter drops a repeat without a log line (not processed, so not punished).
        tx_lan = tx_from_hex(signed)
        sig_lan = bytearray(tx_lan.wit.vtxinwit[0].scriptWitness.stack[0])
        sig_lan[2000] ^= 0x02
        tx_lan.wit.vtxinwit[0].scriptWitness.stack = [bytes(sig_lan), self.leaf, CONTROL_P2MR]
        self.invalid_tx_lan = tx_lan
        self.sync_all()

        self.log.info("loopback, default permissions (node 1)")
        self.punish_case(self.nodes[1], "loopback punished", expect_punished=True)
        self.log.info("NoBan on loopback (node 2)")
        self.punish_case(self.nodes[2], "noban not punished", expect_punished=False)
        self.log.info("relay on loopback without NoBan (node 3)")
        self.punish_case(self.nodes[3], "relay without noban punished", expect_punished=True)
        self.log.info("LAN address (node 3)")
        self.check_lan()
        self.log.info("ordering and surfaces (node 1)")
        self.check_ordering(self.nodes[1])
        self.check_surfaces(self.nodes[1])


if __name__ == '__main__':
    MnhInvalidSigPunishTest(__file__).main()

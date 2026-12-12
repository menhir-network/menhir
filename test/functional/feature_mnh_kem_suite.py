#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""The KEM suite id in the v2 handshake and no cleartext retry on mnhregtest (ADR 0017).

Menhir to Menhir runs v2 with suite 0x01. A relay edits byte 0 of the initiator's first flight: the responder refuses the
unknown suite at parse time, and no cleartext connection follows. A reset during the handshake is not retried in v1.
Inbound cleartext is accepted from loopback; from the host's own non-loopback IPv4 it is refused without -v1allow and
accepted with it. Outbound cleartext (addnode v2transport=false) is refused to a non-allowed address and made to an
allowed one.
"""

import socket
import time

from test_framework.byte_relay import ByteRelay
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, p2p_port

RETRY_LOG = "retrying with v1 transport protocol"
NO_RETRY_WINDOW = 30  # seconds


class V1Peer(P2PInterface):
    """A cleartext (v1) peer."""


def host_ipv4():
    """The host's own non-loopback IPv4 address, or None when the host has none."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            # connect() on UDP sends nothing; it only selects the source address of the route.
            s.connect(("192.0.2.1", 9))
            address = s.getsockname()[0]
        except OSError:
            return None
    return None if address.startswith("127.") else address


def assert_lan_peer_seen(node, host, port):
    """ precondition: the node lists an inbound peer from host, non-loopback as the node sees it. The peer binds its source address explicitly and connects to the loopback listener."""
    before = {p["id"] for p in node.getpeerinfo()}
    probe = node.add_p2p_connection(V1Peer(), supports_v2_p2p=False, source_addr=host, dstport=port,
                                    wait_for_verack=False, expect_success=False)
    seen = []
    end = time.time() + 10
    while time.time() < end and not seen:
        seen = [p for p in node.getpeerinfo()
                if p["inbound"] and p["id"] not in before and p["addr"].startswith(host + ":")]
        time.sleep(0.2)
    probe.peer_disconnect()
    ids = {p["id"] for p in seen}
    end = time.time() + 10
    while time.time() < end and any(p["id"] in ids for p in node.getpeerinfo()):
        time.sleep(0.2)
    assert seen, (f"precondition: node {node.index} lists no inbound peer from {host} within 10 s")


class MnhKemSuiteTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 3
        # node 0 initiates, node 1 is a v2 responder, node 2 speaks v1 only.
        self.extra_args = [["-v2transport=1"], ["-v2transport=1"], ["-v2transport=0"]]

    def peer_to(self, node, other):
        """The getpeerinfo entry of node's connection to other, matched by subversion (not by list index)."""
        subver = self.nodes[other].getnetworkinfo()["subversion"]
        return next(peer for peer in self.nodes[node].getpeerinfo() if peer["subver"] == subver)

    def v1_peers(self, node):
        return [peer for peer in node.getpeerinfo() if peer["transport_protocol_type"] == "v1"]

    def test_menhir_v2(self):
        self.log.info("(a) Menhir to Menhir: v2 transport, equal session ids, the suite byte is in the first flight")
        self.connect_nodes(0, 1)
        assert_equal(self.peer_to(0, 1)["transport_protocol_type"], "v2")
        assert_equal(self.peer_to(1, 0)["transport_protocol_type"], "v2")
        assert_equal(self.peer_to(0, 1)["session_id"], self.peer_to(1, 0)["session_id"])
        self.disconnect_nodes(0, 1)

    def test_suite_byte_edited(self):
        self.log.info("(b) byte 0 of the first flight edited to 0x02: refused at parse time, no cleartext connection")
        node0, node1 = self.nodes[0], self.nodes[1]
        with ByteRelay(p2p_port(1), first_byte=0x02) as relay:
            with node1.assert_debug_log(["v2 handshake: unknown KEM suite 0x02"], timeout=10):
                node0.addnode(node=f"127.0.0.1:{relay.port}", command="onetry")
        self.wait_until(lambda: not node0.getpeerinfo())
        assert_equal(self.v1_peers(node0), [])

    def test_reset_no_v1_retry(self):
        self.log.info("(c) reset during the handshake: no cleartext retry within %d s" % NO_RETRY_WINDOW)
        node0 = self.nodes[0]
        with node0.assert_debug_log(["trying v2 connection"], timeout=10):
            with ByteRelay(p2p_port(1), reset_after=100) as relay:
                node0.addnode(node=f"127.0.0.1:{relay.port}", command="onetry")
                end = time.time() + NO_RETRY_WINDOW
                while time.time() < end:
                    assert_equal(self.v1_peers(node0), [])
                    time.sleep(1)
        with open(node0.debug_log_path, encoding="utf-8") as log:
            assert RETRY_LOG not in log.read()

    def test_inbound_v1_loopback(self):
        self.log.info("(d) inbound v1 from loopback is accepted")
        node1 = self.nodes[1]
        peer = node1.add_p2p_connection(V1Peer(), supports_v2_p2p=False)
        peer.sync_with_ping()
        inbound = [p for p in node1.getpeerinfo() if p["inbound"] and p["addr"].startswith("127.0.0.1:")]
        assert_equal([p["transport_protocol_type"] for p in inbound], ["v1"])
        node1.disconnect_p2ps()

    def test_inbound_v1_non_loopback(self, host):
        node1 = self.nodes[1]
        self.log.info("(e0) precondition: the node lists a peer from %s, non-loopback as the node sees it" % host)
        self.restart_node(1, extra_args=["-v2transport=1", f"-v1allow={host}/32"])
        assert_lan_peer_seen(node1, host, p2p_port(1))
        self.log.info("(e) inbound v1 from %s (non-loopback): refused without -v1allow" % host)
        self.restart_node(1, extra_args=["-v2transport=1"])
        with node1.assert_debug_log(["v1 refused from non-allowed peer="], timeout=10):
            peer = node1.add_p2p_connection(V1Peer(), supports_v2_p2p=False, source_addr=host,
                                            wait_for_verack=False, expect_success=False)
            peer.wait_for_disconnect()
        assert_equal([p for p in node1.getpeerinfo() if p["addr"].startswith(host + ":")], [])
        self.log.info("(e) the same peer is accepted with -v1allow=%s/32" % host)
        self.restart_node(1, extra_args=["-v2transport=1", f"-v1allow={host}/32"])
        peer = node1.add_p2p_connection(V1Peer(), supports_v2_p2p=False, source_addr=host)
        peer.sync_with_ping()
        allowed = [p for p in node1.getpeerinfo() if p["addr"].startswith(host + ":")]
        assert_equal([p["transport_protocol_type"] for p in allowed], ["v1"])
        node1.disconnect_p2ps()

    def test_inbound_v1_refused_without_v2(self, host):
        self.log.info("(e2) -v2transport=0: a non-allowed cleartext peer is refused at accept")
        node2 = self.nodes[2]
        self.restart_node(2, extra_args=["-v2transport=0"])
        with node2.assert_debug_log(["v1 refused from non-allowed peer="], timeout=10):
            peer = node2.add_p2p_connection(V1Peer(), supports_v2_p2p=False, source_addr=host, dstport=p2p_port(2),
                                            wait_for_verack=False, expect_success=False)
            peer.wait_for_disconnect()
        assert_equal([p for p in node2.getpeerinfo() if p["addr"].startswith(host + ":")], [])

    def test_automatic_v1_does_not_dial(self, host):
        self.log.info("(g) -v2transport=0 and -addnode to a non-allowed address: the automatic path does not dial")
        node2 = self.nodes[2]
        with node2.assert_debug_log([f"trying v1 connection (manual) to {host}:{p2p_port(1)}"], timeout=10):
            self.restart_node(2, extra_args=["-v2transport=0", f"-addnode={host}:{p2p_port(1)}"])
            time.sleep(3)
        assert_equal([p for p in node2.getpeerinfo() if p["addr"].startswith(host + ":")], [])

    def test_outbound_v1(self, host):
        self.log.info("(f) outbound v1 (addnode v2transport=false): refused to a non-allowed address, made to loopback")
        node0 = self.nodes[0]
        assert_raises_rpc_error(-8, "v1 transport refused", node0.addnode, node=f"{host}:{p2p_port(1)}",
                                command="onetry", v2transport=False)
        node0.addnode(node=f"127.0.0.1:{p2p_port(2)}", command="onetry", v2transport=False)
        self.wait_until(lambda: any(p["transport_protocol_type"] == "v1" and not p["inbound"]
                                    for p in node0.getpeerinfo()))
        self.disconnect_nodes(0, 2)

    def test_startup_refusals(self):
        self.log.info("(h) -v1allow: an invalid subnet is refused at startup")
        self.nodes[0].stop_node()
        self.nodes[0].assert_start_raises_init_error(["-v1allow=192.0.2.0/33"], "Error: Invalid -v1allow subnet: '192.0.2.0/33'")
        self.start_node(0)

    def test_outbound_v1_name(self):
        self.log.info("(f0) outbound v1 to a name: refused, the allowlist cannot be checked before the name is resolved")
        assert_raises_rpc_error(-8, "v1 transport refused", self.nodes[0].addnode, node=f"not-an-address:{p2p_port(1)}",
                                command="onetry", v2transport=False)

    def test_addnode_remove_not_refused(self):
        self.log.info("(f1) addnode remove is local: not refused by the v1 check on a -v2transport=0 node or with v2transport=false; add of the same name is still refused")
        name = "some-host.example:19999"
        node0, node2 = self.nodes[0], self.nodes[2]
        assert_raises_rpc_error(-24, "has not been added previously", node2.addnode, node=name, command="remove")
        assert_raises_rpc_error(-24, "has not been added previously", node0.addnode, node=name, command="remove", v2transport=False)
        assert_raises_rpc_error(-8, "v1 transport refused", node2.addnode, node=name, command="add")
        assert_raises_rpc_error(-8, "v1 transport refused", node0.addnode, node=name, command="add", v2transport=False)

    def run_test(self):
        host = host_ipv4()
        # setup_network links the nodes as a chain (1 to 0, 2 to 1); start from no links between the nodes.
        self.disconnect_nodes(1, 0)
        self.disconnect_nodes(2, 1)
        self.test_menhir_v2()
        self.test_suite_byte_edited()
        self.test_reset_no_v1_retry()
        self.test_inbound_v1_loopback()
        self.test_outbound_v1_name()
        self.test_addnode_remove_not_refused()
        self.test_startup_refusals()
        assert host is not None, "precondition: host has no non-loopback IPv4 address"
        self.test_inbound_v1_non_loopback(host)
        self.test_inbound_v1_refused_without_v2(host)
        self.test_automatic_v1_does_not_dial(host)
        self.test_outbound_v1(host)


if __name__ == "__main__":
    MnhKemSuiteTest(__file__).main()

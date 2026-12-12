#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""What does not change on regtest (upstream chains keep upstream behaviour, ADR 0017).

The v1 retry of a v2 outbound connection still happens; there is no KEM suite byte (an upstream ElligatorSwift initiator
completes the v2 handshake); and there is no inbound v1 filter (a cleartext peer from the host's own non-loopback IPv4
is accepted without -v1allow). The mnhregtest variant of the checks is feature_mnh_kem_suite.py.
"""

import time

from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

RETRY_LOG = "retrying with v1 transport protocol"


class V1Peer(P2PInterface):
    """A cleartext (v1) peer."""


def host_ipv4():
    """The host's own non-loopback IPv4 address, or None when the host has none."""
    import socket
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


class MnhKemSuiteRegtestTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "regtest"
        self.setup_clean_chain = True
        self.num_nodes = 3
        # node 0 initiates, node 1 is a v2 responder, node 2 speaks v1 only.
        self.extra_args = [["-v2transport=1"], ["-v2transport=1"], ["-v2transport=0"]]

    def run_test(self):
        node0, node1, node2 = self.nodes
        self.disconnect_nodes(1, 0)
        self.disconnect_nodes(2, 1)

        self.log.info("(a) v2 outbound to a v1-only peer: the v1 retry still happens and the connection completes")
        with node0.assert_debug_log([RETRY_LOG]):
            node0.addnode(node=f"127.0.0.1:{p2p_port(2)}", command="onetry")
            self.wait_until(lambda: any(p["transport_protocol_type"] == "v1" for p in node0.getpeerinfo()))
        self.disconnect_nodes(0, 2)

        self.log.info("(a2) -v1allow is refused at startup off Menhir chains, and addconnection with v2transport=false is not gated")
        node0.stop_node()
        node0.assert_start_raises_init_error(["-v1allow=127.0.0.0/8"], "Error: -v1allow is only available on Menhir chains")
        self.start_node(0)
        node0.addconnection(f"127.0.0.1:{p2p_port(2)}", "outbound-full-relay", False)
        self.wait_until(lambda: any(p["transport_protocol_type"] == "v1" for p in node0.getpeerinfo()))
        self.disconnect_nodes(0, 2)

        self.log.info("(a3) addconnection with v2transport=true is not gated: a v2 outbound connection to a v2 peer")
        node0.addconnection(f"127.0.0.1:{p2p_port(1)}", "outbound-full-relay", True)
        self.wait_until(lambda: any(p["transport_protocol_type"] == "v2" and not p["inbound"] for p in node0.getpeerinfo()))
        self.disconnect_nodes(0, 1)

        self.log.info("(b) no suite byte on regtest: an upstream ElligatorSwift initiator completes the v2 handshake")
        before = {p["id"] for p in node1.getpeerinfo()}
        peer = node1.add_p2p_connection(P2PInterface(), supports_v2_p2p=True)
        peer.sync_with_ping()
        new = [p for p in node1.getpeerinfo() if p["id"] not in before]
        assert_equal([p["transport_protocol_type"] for p in new], ["v2"])
        node1.disconnect_p2ps()

        self.log.info("(c) no inbound v1 filter on regtest: a cleartext peer from the host's non-loopback address is accepted")
        host = host_ipv4()
        assert host is not None, "precondition: host has no non-loopback IPv4 address"
        self.restart_node(1, extra_args=["-v2transport=1"])
        assert_lan_peer_seen(node1, host, p2p_port(1))
        peer = node1.add_p2p_connection(V1Peer(), supports_v2_p2p=False, source_addr=host)
        peer.sync_with_ping()
        accepted = [p for p in node1.getpeerinfo() if p["addr"].startswith(host + ":")]
        assert_equal([p["transport_protocol_type"] for p in accepted], ["v1"])
        node1.disconnect_p2ps()


if __name__ == "__main__":
    MnhKemSuiteRegtestTest(__file__).main()

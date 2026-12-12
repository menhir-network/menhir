#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Both call sites of OutboundUsesV2 decide the transport of an outbound connection (ADR 0017).

ThreadOpenConnections (net.cpp:3113) opens the automatic outbound connections from addrman, and ThreadPrivateBroadcast
(net.cpp:3497) opens the -privatebroadcast connections through Tor. The peers are added with addpeeraddress, so their
addrman services are NODE_NETWORK | NODE_WITNESS and lack NODE_P2P_V2. On a Menhir chain both connections must start
v2. The upstream expression peer_services & local_services & NODE_P2P_V2 would start them v1, so replacing either call
site with it fails the check of that site. feature_mnh_outbound_v2_regtest.py runs the same checks on regtest, where v1
is the upstream behaviour.

Node 0 reaches both peers through a SOCKS5 server that redirects them to node 1: the clearnet peer to node 1's P2P port,
the Tor peer to node 1's Tor port.
"""

from test_framework.socks5 import start_socks5_server
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port, tor_port

CLEARNET_PEER = "20.0.0.1"
CLEARNET_NET = "20.0.0.0/8"
CLEARNET_PORT = 8333
# A Tor v3 address; addpeeraddress accepts it, as rpc_net.py does.
ONION_PEER = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"
ONION_PORT = 8333


class MnhOutboundV2Test(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.skip_if_no_wallet()
        # Node 0 opens the automatic outbound connections from addrman. Node 1 is the responder: it listens on its P2P
        # port and its Tor port, and accepts v1 and v2.
        self.disable_autoconnect = False

    def setup_nodes(self):
        self.socks5_server = start_socks5_server(self.redirect_to_node1)
        proxy = f"-proxy={self.socks5_server.conf.addr[0]}:{self.socks5_server.conf.addr[1]}"
        # -v1allow exists on Menhir chains only.
        v1allow = [f"-v1allow={CLEARNET_NET}"] if self.chain == "mnhregtest" else []
        # Node 0 may open a cleartext (v1) connection to the clearnet peer. On a Menhir chain an outbound v1 connection to
        # an address that is not loopback or -v1allow is refused before it opens, so without this option a call site that
        # picks v1 would show as a missing peer rather than as the transport it chose.
        # Node 1 binds its Tor port explicitly: the test framework turns listenonion off and adds no Tor bind when the
        # config file has a bind (its P2P port, 127.0.0.1:P, comes from that config).
        self.extra_args = [
            ["-v2transport=1", "-privatebroadcast", proxy, *v1allow],
            ["-v2transport=1", f"-bind=127.0.0.1:{tor_port(1)}=onion"],
        ]
        super().setup_nodes()

    def redirect_to_node1(self, requested_to_addr, requested_to_port, proxy_client):
        port = tor_port(1) if requested_to_addr.endswith(".onion") else p2p_port(1)
        return {"actual_to_addr": "127.0.0.1", "actual_to_port": port}

    def expected_transport(self):
        # A Menhir chain starts every outbound connection with v2. Upstream regtest starts v1 for a peer without
        # NODE_P2P_V2.
        return "v2" if self.chain == "mnhregtest" else "v1"

    def wait_for_peer(self, node, predicate):
        """Wait until a getpeerinfo entry of node matches predicate, has completed its version handshake and has a known
        transport, and return that entry.

        A v2 transport reports "detecting" until the peer's version packet is verified, and an inbound one until its
        first message tells v1 from v2. The version is set only once the handshake has completed, so the connection is
        known to have reached the other node."""
        found = []

        def match():
            peer = next((p for p in node.getpeerinfo()
                         if predicate(p) and p["version"] != 0 and p["transport_protocol_type"] != "detecting"), None)
            if peer is not None:
                found.append(peer)
            return peer is not None

        self.wait_until(match)
        return found[-1]

    def test_automatic_outbound(self):
        self.log.info("(1) automatic outbound from addrman (net.cpp:3113) starts with the expected transport")
        node0, node1 = self.nodes
        assert_equal(node0.addpeeraddress(address=CLEARNET_PEER, port=CLEARNET_PORT), {"success": True})
        outbound = self.wait_for_peer(node0, lambda p: p["addr"] == f"{CLEARNET_PEER}:{CLEARNET_PORT}")
        assert_equal(outbound["inbound"], False)
        assert_equal(outbound["transport_protocol_type"], self.expected_transport())
        # The responder sees the same connection with the same transport.
        inbound = self.wait_for_peer(node1, lambda p: p["inbound"])
        assert_equal(inbound["transport_protocol_type"], self.expected_transport())

    def test_private_broadcast(self):
        self.log.info("(2) -privatebroadcast through Tor (net.cpp:3497) starts with the expected transport")
        node0 = self.nodes[0]
        assert_equal(node0.addpeeraddress(address=ONION_PEER, port=ONION_PORT), {"success": True})
        destination = self.wallet.getnewaddress()
        funded = self.wallet.fundrawtransaction(node0.createrawtransaction([], {destination: 1}))
        signed = self.wallet.signrawtransactionwithwallet(funded["hex"])
        assert signed["complete"], signed
        expected = self.expected_transport()
        unexpected = "v1" if expected == "v2" else "v2"
        # ConnectNode logs the transport before a Menhir chain refuses a v1 connection to the onion peer, so the log
        # names the choice even when no peer completes its handshake.
        with node0.assert_debug_log(
            expected_msgs=[f"trying {expected} connection (private-broadcast) to {ONION_PEER}:{ONION_PORT}"],
            unexpected_msgs=[f"trying {unexpected} connection (private-broadcast) to {ONION_PEER}:{ONION_PORT}"],
            timeout=60,
        ):
            node0.sendrawtransaction(hexstring=signed["hex"], maxfeerate=0.1)

        transports = []

        def private_broadcast_seen():
            transports.extend(p["transport_protocol_type"] for p in node0.getpeerinfo()
                              if p["connection_type"] == "private-broadcast"
                              and p["addr"] == f"{ONION_PEER}:{ONION_PORT}"
                              and p["version"] != 0
                              and p["transport_protocol_type"] != "detecting")
            return len(transports) > 0

        self.wait_until(private_broadcast_seen)
        assert_equal(set(transports), {self.expected_transport()})

    def run_test(self):
        node0 = self.nodes[0]
        self.wallet = node0.get_wallet_rpc(node0.createwallet("outbound")["name"])
        # Mature coins for the private broadcast transaction, mined to node 0's wallet.
        self.generatetoaddress(node0, 101, self.wallet.getnewaddress(), sync_fun=self.no_op)
        failures = []
        try:
            # Both call sites are checked even when the other one fails, so each failure is reported by name.
            for check in (self.test_automatic_outbound, self.test_private_broadcast):
                try:
                    check()
                except AssertionError as e:
                    failures.append(f"{check.__name__}: {e}")
        finally:
            self.socks5_server.stop()
        if failures:
            raise AssertionError("; ".join(failures))


if __name__ == "__main__":
    MnhOutboundV2Test(__file__).main()

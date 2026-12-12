#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Menhir v2 transport (ML-KEM-1024 handshake) on mnhregtest: v2 peers, inbound v1 detection, and upstream BIP 324
initiators. no cleartext retry on Menhir chains."""

from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port
from test_framework.v2_p2p import EncryptedP2PState

# An upstream initiator sends a 64-byte ElligatorSwift key followed by garbage. A Menhir responder reads byte 0 as the
# KEM suite id (MNH-79, ADR 0017) and refuses every value but 0x01, so the key's first byte decides the outcome.
GARBAGE_LEN = 100

# The ML-KEM-768 encapsulation key of ACVP-Server 975de31 keyGen tcId 26 (src/test/data/mlkem_acvp.json): 1184 bytes,
# a canonical key of the other parameter set. A Menhir responder reads the suite id and 1568 key bytes, so this peer
# sends suite 0x01, the 1184 key bytes and 384 bytes of 0xff; the FIPS 203 key check of ML-KEM-1024 reads those bytes as coefficients above q and fails.
MLKEM768_EK = bytes.fromhex(
    "28c793778741b80b02b4339f2aa4347255b099f17264e1b8cc0a2c7c2a1a79f7997b907fd0496c6e6c8ad7714f5f339d"
    "75f11f625591a869be1175ae47f05fd4313468232ba6957d7807b824f445ac99a0d568ab1ad54dca8249d1482e61275f"
    "52248c77f61a4248753188cd1794cd0a465ec0dc4b025985c461b74e76286e4c37e77405695cc9fd0654374b427a2034"
    "3aec0ff1a187768273bfc4905472a1da387f14559d6ce87313f6a5b6138434539f9a13684055b177e543f8b40f432abd"
    "7cc49989a50a9084c660913f45a8593b17499bc4cf936c2bc1851421cb986808a0ef30afe97aab5b8b8eb3f0b3506a95"
    "b91563a0e57db7231044987ef141bdab3537c316ad16f17805a81f29329879a94e96157e4b7447f7d59603b21bd896cc"
    "47b7cd4e232322eb9c5d2215696bcffca3a04efcc4c5d9cc39ac9a6e8700d38c244b0169e7fa1fe81b4b10365e74e6a1"
    "f7f756d11acdc84043f81006d62995376c22535958feb53f78117ee0f61c4c862640d06dc57a2b8be62a41a642af3bc6"
    "3f6bac98bbbbff70570f37b8f8d9572f2735657a6c98f96caf57a849868720b2640b8bb2732237a1f984c18872d10289"
    "ce43c952c9257e06529aeb76afd127b17596fd25c5216c9cabd9b18efc50e87bbb04568bb7d5c4e9288c006483af5912"
    "e19108573700bd10cd77224b80659ea75aa74270b33ac4008b738bfee271e78658c8742ff13c96ad0781a03c7576ca26"
    "dd58b52980ba58c0505e446afa140cdcea0490db1f9b18815d4314b2459cacc562441c91f4084e5426c88e632cf7482e"
    "79907911d06473260835d7b85e7856a829aea0381707b939ce86882cc09c4448c6ae94a9c303107c5667eefb8df7763c"
    "c21189a3c590c40aa51f491503a7935ec08f4fc300cbe607ed8c9100c29fbf45584b13c8d780069337aec76c36ceb703"
    "73e2ab6e7b934b466f53fb32eaf040055496b8540e23a2a277e534468608d5ec0f8d38cea5bbb806c1bf4f164f6ac826"
    "fe733f95461e29dcc11200c0aada1b8332023eab329718ce25cc0a09555903f3578bbc863b1752ca94365da556df54c3"
    "b7e05cbb7115fbc1b6c57a172c31b9906560c8fb54f3c563a2256cc073243b8179b4a28d60e086cf51082ee429272996"
    "f0aabe03ba0eafd3c8e7d954bd0933e2f60ed0c32cede7b820a28e48f3ca3c40913cccae2337abfc59843f08c9863325"
    "d65a4e9e15c1f46172b118b2b5eb0f1d5158a00134f27b085488c3a0621fe4e5678698250fb74ee5152e3e35a66544a0"
    "5d279ea99131fbc15165060b90f88eeb7b20892a4de4cb1683495bd7da037966b47cc040f1764c5deb06b5499d426739"
    "1cebbb47f734d8539e39528436a1858182854bf20b1f93279afb706464c65ccc5ae099b37cc03556c26abf4c3f8b9ba3"
    "a936707211a49a59b268f5284f7970c77612719450377417428c4ba47c9ca115cf95304c4759c5d8859b44985c06a6c9"
    "24689237ba320d610960d61c53e85431789e67a40113f167ff93429c264f6cabc95448c903437d39a6577be0cf001285"
    "2aa476351a9046a110a1a625a3d74c910b78bce9cfca735e4f91b8a4c57dbe489e849446098aacf73070aee638fcc889"
    "6473d3c159d3afb4b687b40dfbf371a9c2644b605187b71a14bc4c8678fe8247"
)


class UpstreamInitiatorState(EncryptedP2PState):
    """A BIP 324 initiator that sends exactly garbage_len garbage bytes after its key (the key is drawn so that
    its first byte is not the KEM suite id 0x01)."""

    def __init__(self, garbage_len):
        super().__init__(initiating=True, net="mnhregtest")
        self.garbage_len = garbage_len

    def generate_keypair_and_garbage(self):
        while True:
            first_flight = super().generate_keypair_and_garbage(self.garbage_len)
            if first_flight[0] != 0x01:
                return first_flight


class MlKem768KeyState(EncryptedP2PState):
    """An initiator whose first flight is the suite id 0x01, a 768-size ML-KEM encapsulation key and 384 bytes of 0xff."""

    def __init__(self):
        super().__init__(initiating=True, net="mnhregtest")

    def generate_keypair_and_garbage(self, garbage_len=None):
        return b"\x01" + MLKEM768_EK + b"\xff" * 384


class MlKem768KeyPeer(P2PInterface):
    """Sends a 768-size ML-KEM key to a Menhir responder and counts the bytes it sends back."""

    def __init__(self):
        super().__init__()
        self.received_bytes = 0
        self.connected_once = False

    def connection_made(self, transport):
        self.connected_once = True
        self.v2_state = MlKem768KeyState()
        super().connection_made(transport)

    def data_received(self, t):
        # Count only. A responder that accepts the key sends a v2 handshake, which this peer does not parse.
        self.received_bytes += len(t)


class UpstreamInitiatorPeer(P2PInterface):
    """Upstream BIP 324 peer that counts the bytes the node sends it."""

    def __init__(self, garbage_len):
        super().__init__()
        self.garbage_len = garbage_len
        self.received_bytes = 0
        self.connected_once = False

    def connection_made(self, transport):
        self.connected_once = True
        self.v2_state = UpstreamInitiatorState(self.garbage_len)
        super().connection_made(transport)

    def data_received(self, t):
        self.received_bytes += len(t)
        super().data_received(t)


class V1Peer(P2PInterface):
    """A v1 peer. The node announces its swap-offer board (sendmnhoffer) during the version handshake."""

    def on_sendmnhoffer(self, message):
        pass


class MnhV2TransportTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 3
        # node 2 is v1-only, node 0 uses -peertimeout=3 for the handshake timeout.
        self.extra_args = [["-v2transport=1", "-peertimeout=3"], ["-v2transport=1"], ["-v2transport=0"]]

    def peer_to(self, node, other):
        """The getpeerinfo entry of node's connection to other, matched by subversion (not by list index)."""
        subver = self.nodes[other].getnetworkinfo()["subversion"]
        return next(peer for peer in self.nodes[node].getpeerinfo() if peer["subver"] == subver)

    def mine(self, node, count=1):
        key = node.createslhdsakey(bytes([7] * 72).hex())
        self.generatetoaddress(node, count, key["address"], sync_fun=self.no_op)

    def test_v2_peers(self):
        self.log.info("(a) two Menhir v2 nodes connect both ways: v2 transport, equal session id, blocks propagate")
        for a, b in [(0, 1), (1, 0)]:
            self.connect_nodes(a, b, peer_advertises_v2=True)
            local = self.peer_to(a, b)
            remote = self.peer_to(b, a)
            assert_equal(local["transport_protocol_type"], "v2")
            assert_equal(remote["transport_protocol_type"], "v2")
            assert_equal(local["session_id"], remote["session_id"])
            self.mine(self.nodes[a])
            self.sync_blocks([self.nodes[a], self.nodes[b]])
            self.disconnect_nodes(a, b)

    def test_v1_fallback(self):
        self.log.info("(b) v2 node to v1-only node: no cleartext retry, the connection fails; inbound v1 is detected as v1")
        node0 = self.nodes[0]
        with node0.assert_debug_log(["trying v2 connection"]):
            node0.addnode(node=f"127.0.0.1:{p2p_port(2)}", command="onetry")
        self.wait_until(lambda: not node0.getpeerinfo())
        assert_equal([peer for peer in node0.getpeerinfo() if peer["transport_protocol_type"] == "v1"], [])
        with open(node0.debug_log_path, encoding="utf-8") as log:
            assert "retrying with v1 transport protocol" not in log.read()
        self.connect_nodes(2, 0, peer_advertises_v2=False)
        assert_equal(self.peer_to(0, 2)["transport_protocol_type"], "v1")
        self.disconnect_nodes(2, 0)

    def test_upstream_initiator(self):
        self.log.info("(c) upstream BIP 324 initiator: its first byte is no KEM suite id, so the node refuses it at byte 0")
        node = self.nodes[0]
        with node.assert_debug_log(["v2 handshake: unknown KEM suite 0x"], timeout=10):
            peer = node.add_p2p_connection(UpstreamInitiatorPeer(GARBAGE_LEN), wait_for_verack=False,
                                           send_version=False, supports_v2_p2p=True, wait_for_v2_handshake=False,
                                           expect_success=False)
            peer.wait_until(lambda: peer.connected_once, check_connected=False)
            peer.wait_for_disconnect()
        assert_equal(peer.received_bytes, 0)
        # Inbound cleartext from loopback is still accepted.
        v1 = node.add_p2p_connection(V1Peer(), supports_v2_p2p=False)
        v1.sync_with_ping()
        node.disconnect_p2ps()
        node.getblockcount()

    def test_mlkem768_key(self):
        self.log.info("(d) a 768-size ML-KEM key: the ML-KEM-1024 key check fails, the node logs it and disconnects with no reply")
        node = self.nodes[0]
        peer = node.add_p2p_connection(MlKem768KeyPeer(), wait_for_verack=False, send_version=False,
                                       supports_v2_p2p=True, wait_for_v2_handshake=False, expect_success=False)
        with node.assert_debug_log(["V2 transport error: ML-KEM-1024 encapsulation key fails the FIPS 203 check"]):
            peer.wait_until(lambda: peer.connected_once, check_connected=False)
            peer.wait_for_disconnect()
        assert_equal(peer.received_bytes, 0)

    def run_test(self):
        # setup_network links the nodes as a chain (1 to 0, 2 to 1); start from no links between the nodes.
        self.disconnect_nodes(1, 0)
        self.disconnect_nodes(2, 1)
        self.test_v2_peers()
        self.test_v1_fallback()
        self.test_upstream_initiator()
        self.test_mlkem768_key()


if __name__ == "__main__":
    MnhV2TransportTest(__file__).main()

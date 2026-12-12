#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Witness pruning on mnhregtest (ADR 0010).

node0 runs with -witnessprune=2016: the blocks more than D = 2016 below its tip are stored in stripped form, the stack
inputs of their P2MR spends emptied to one byte each. node1 is an archive node: it keeps every witness and answers
MSG_STRIPPED_BLOCK on the fly. node2 syncs from node1 and checks every signature.

Covered: the stripped boundary (depth D+1 stripped, depth D not); the bytes against the archive node (the removed bytes
of one 16,224-byte signature); the RPC and REST markers and refusals; the P2P serving rules (stripped form for
MSG_STRIPPED_BLOCK, notfound within D and for every full-block request of a stripped block); the service bits;
persistence across a restart; the startup refusals and the -reindex refusal on a stripped store; a full sync from the
archive node.
"""

import hashlib
import http.client
from decimal import Decimal
from urllib.parse import urlparse

from test_framework.messages import MSG_WITNESS_FLAG, BlockTransactionsRequest, CInv, msg_getblocktxn, msg_getdata
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error

D = 2016
STRIP_LINE = 384
SEED_A = hashlib.shake_256(b"MNH-19.2 functional key A").digest(72)
SEED_B = hashlib.shake_256(b"MNH-19.2 functional key B").digest(72)
MSG_BLOCK = 2
MSG_STRIPPED_BLOCK = 6
RPC_MISC_ERROR = -1
# The framework names the inventory types it knows; this test sends the stripped one, so it is named for the log.
CInv.typemap[MSG_STRIPPED_BLOCK] = "StrippedBlock"


def compact_size_len(n):
    if n < 253:
        return 1
    if n <= 0xFFFF:
        return 3
    return 5


class WitnessPeer(P2PInterface):
    """Accepts the node's MNH offer announcements, which this test does not use."""

    def on_sendmnhoffer(self, message):
        pass


class WitnessPruneTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 3
        # node0 starts without -witnessprune: the chain is built and synced to the archive node in full, then node0 is
        # restarted with the flag, so that its batch strips a store that already holds the whole chain.
        self.extra_args = [
            ["-rest", "-blockfilterindex=1"],
            ["-rest", "-blockfilterindex=1"],
            [],
        ]

    def rest_get(self, node, path):
        port = urlparse(node.url).port
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            return resp.status, resp.read().decode()
        finally:
            conn.close()

    def debug_log_has(self, node, text):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as log:
            return any(text in line for line in log)

    def run_test(self):
        node0, node1, node2 = self.nodes[0], self.nodes[1], self.nodes[2]
        self.no_op_sync = self.no_op

        self.log.info("Chain: A's P2MR output (101 blocks), a spend of it to B at height 102, then to height 2400")
        key_a = node0.createslhdsakey(SEED_A.hex())
        key_b = node0.createslhdsakey(SEED_B.hex())
        self.generatetoaddress(node0, 101, key_a["address"], sync_fun=self.no_op_sync)
        prev_block = node0.getblock(node0.getblockhash(1), 2)
        coinbase = prev_block["tx"][0]
        amount = Decimal(str(coinbase["vout"][0]["value"]))
        prev = {
            "txid": coinbase["txid"],
            "vout": 0,
            "scriptPubKey": coinbase["vout"][0]["scriptPubKey"]["hex"],
            "amount": float(amount),
        }
        raw = node0.createrawtransaction(
            [{"txid": prev["txid"], "vout": prev["vout"]}],
            [{key_b["address"]: str(amount - Decimal("0.001"))}],
        )
        signed = node0.signrawtransactionwithkey(raw, [f"slh:{key_a['seckey']}"], [prev])
        assert signed["complete"], signed
        spend_txid = node0.sendrawtransaction(signed["hex"])
        spend_hash = self.generatetoaddress(node0, 1, key_a["address"], sync_fun=self.no_op_sync)[0]
        assert_equal(node0.getblockcount(), 102)
        assert_equal(node0.getblock(spend_hash, 1)["tx"][1], spend_txid)
        self.generatetoaddress(node0, 2400 - 102, key_a["address"], sync_fun=self.no_op_sync)
        assert_equal(node0.getblockcount(), 2400)
        self.sync_blocks([node0, node1])

        self.log.info("Restart node0 with -witnessprune=2016: its batch strips the stored chain deeper than D")
        self.restart_node(0, ["-witnessprune=2016", "-rest", "-blockfilterindex=1", "-debug=blockstorage"])
        self.log.info("Service bits: SIG_PRUNED on the witness-pruned node, SIG_ARCHIVE on the archive node")
        services0 = node0.getnetworkinfo()["localservicesnames"]
        services1 = node1.getnetworkinfo()["localservicesnames"]
        assert "SIG_PRUNED" in services0 and "SIG_ARCHIVE" not in services0 and "NETWORK" not in services0, services0
        assert "SIG_ARCHIVE" in services1 and "SIG_PRUNED" not in services1 and "NETWORK" in services1, services1

        self.log.info("The batch strips exactly the blocks more than D below the tip: height 383 yes, 384 no")
        tip = node0.getblockcount()
        assert_equal(tip - 383, D + 1)
        self.wait_until(lambda: node0.getblockheader(node0.getblockhash(383)).get("stripped") is True, timeout=180)
        assert "stripped" not in node0.getblockheader(node0.getblockhash(384))
        assert "stripped" not in node0.getblockheader(node0.getbestblockhash())
        assert self.debug_log_has(node0, "witnessprune: batch start"), "no batch start line in debug.log"
        self.wait_until(lambda: node0.getblockheader(spend_hash).get("stripped") is True, timeout=180)

        self.log.info("Bytes: the stripped record of the spend block is the archive record minus the stack input")
        full_hex = node1.getblock(spend_hash, 0)
        stripped_hex = node0.getblock(spend_hash, 0)
        w_full = node1.getblock(spend_hash, 2)["tx"][1]["vin"][0]["txinwitness"]
        sig_len = len(w_full[0]) // 2
        removed = compact_size_len(sig_len) + sig_len - 1  # an empty element is its CompactSize 0 alone
        assert_equal((len(full_hex) - len(stripped_hex)) // 2, removed)
        assert_equal(len(full_hex) - len(stripped_hex), 2 * removed)
        assert_equal(node0.getblock(spend_hash, 1)["hash"], spend_hash)
        assert_equal(node0.getblock(spend_hash, 1)["stripped"], True)
        assert "stripped" not in node1.getblock(spend_hash, 1)
        assert "stripped" not in node0.getblock(node0.getbestblockhash(), 1)
        w_stripped = node0.getblock(spend_hash, 2)["tx"][1]["vin"][0]["txinwitness"]
        assert_equal(len(w_stripped), len(w_full))
        assert_equal(w_stripped[0], "")
        assert_equal(w_stripped[1:], w_full[1:])
        assert_equal(node0.getblockheader(spend_hash)["merkleroot"], node1.getblockheader(spend_hash)["merkleroot"])

        self.log.info("getblockstats and REST refuse a stripped block; REST serves the archive node's copy")
        assert_raises_rpc_error(RPC_MISC_ERROR, "stripped", node0.getblockstats, spend_hash)
        status, body = self.rest_get(node0, f"/rest/block/{spend_hash}.json")
        assert_equal(status, 404)
        assert "stripped" in body, body
        status, _ = self.rest_get(node1, f"/rest/block/{spend_hash}.json")
        assert_equal(status, 200)

        self.log.info("A full copy is fine where it is stored; the UTXO set and the block filters match the archive node")
        self.wait_until(lambda: node0.gettxoutsetinfo()["hash_serialized_3"] == node1.gettxoutsetinfo()["hash_serialized_3"], timeout=60)
        assert_equal(node0.gettxoutsetinfo()["hash_serialized_3"], node1.gettxoutsetinfo()["hash_serialized_3"])
        self.wait_until(lambda: self.filter_ready(node0, spend_hash), timeout=180)
        assert_equal(node0.getblockfilter(spend_hash), node1.getblockfilter(spend_hash))

        self.log.info("P2P: MSG_STRIPPED_BLOCK gets the stripped form from both nodes; notfound within D and for full requests")
        p2p0 = node0.add_p2p_connection(WitnessPeer())
        p2p1 = node1.add_p2p_connection(WitnessPeer())
        p2p0.send_without_ping(msg_getdata([CInv(MSG_STRIPPED_BLOCK, int(spend_hash, 16))]))
        p2p1.send_without_ping(msg_getdata([CInv(MSG_STRIPPED_BLOCK, int(spend_hash, 16))]))
        p2p0.wait_until(lambda: p2p0.last_message.get("block") is not None, timeout=60)
        p2p1.wait_until(lambda: p2p1.last_message.get("block") is not None, timeout=60)
        assert_equal(p2p0.last_message["block"].block.serialize(), bytes.fromhex(stripped_hex))
        assert_equal(p2p1.last_message["block"].block.serialize(), bytes.fromhex(stripped_hex))

        tip_hash = node0.getbestblockhash()
        for inv in (
            CInv(MSG_STRIPPED_BLOCK, int(tip_hash, 16)),
            CInv(MSG_WITNESS_FLAG | MSG_BLOCK, int(spend_hash, 16)),
            CInv(MSG_BLOCK, int(spend_hash, 16)),
        ):
            p2p0.last_message.pop("notfound", None)
            p2p0.send_without_ping(msg_getdata([inv]))
            p2p0.wait_until(lambda: p2p0.last_message.get("notfound") is not None, timeout=60)
            missing = {(item.type, item.hash) for item in p2p0.last_message["notfound"].vec}
            assert (inv.type, inv.hash) in missing, (inv.type, missing)

        self.log.info("getrawtransaction refuses a stripped block; verifychain stops at the strip line; getblocktxn is not answered")
        assert_raises_rpc_error(RPC_MISC_ERROR, "stripped", node0.getrawtransaction, spend_txid, True, spend_hash)
        assert_equal(node1.getrawtransaction(spend_txid, True, spend_hash)["txid"], spend_txid)
        # The stripped range stops the verification with SKIPPED_MISSING_BLOCKS, which the RPC reports as false (as for pruned blocks).
        assert not node0.verifychain(1, 0)
        assert self.debug_log_has(node0, f"Block verification stopping at height {STRIP_LINE - 1} "), "verifychain did not stop at the stripped range"
        request = msg_getblocktxn()
        request.block_txn_request = BlockTransactionsRequest(blockhash=int(spend_hash, 16), indexes=[0])
        p2p0.send_without_ping(request)
        p2p0.sync_with_ping()
        assert p2p0.last_message.get("blocktxn") is None, "a stripped block was answered with blocktxn"

        self.log.info("Restart: the stripped entries and the tip survive; a -reindex is refused before the index is wiped")
        self.stop_node(0)
        node0.assert_start_raises_init_error(["-witnessprune=2147483648"], "is above the maximum depth of 2147483647", match=ErrorMatch.PARTIAL_REGEX)
        node0.assert_start_raises_init_error(["-witnessprune=2016", "-witnessprunebatch=0"], "must be between 1 and 2147483647", match=ErrorMatch.PARTIAL_REGEX)
        node0.assert_start_raises_init_error(["-witnessprune=2015"], "below the minimum depth of 2016", match=ErrorMatch.PARTIAL_REGEX)
        node0.assert_start_raises_init_error(["-witnessprune=2016", "-prune=550"], "incompatible with -prune", match=ErrorMatch.PARTIAL_REGEX)
        node0.assert_start_raises_init_error(["-witnessprune=2016", "-txindex=1"], "incompatible with -txindex", match=ErrorMatch.PARTIAL_REGEX)
        node0.assert_start_raises_init_error(["-reindex"], "this block store holds stripped blocks", match=ErrorMatch.PARTIAL_REGEX)
        node0.assert_start_raises_init_error(["-reindex-chainstate"], "this block store holds stripped blocks", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0, extra_args=["-witnessprune=2016", "-rest", "-blockfilterindex=1", "-debug=blockstorage"])
        assert_equal(node0.getbestblockhash(), tip_hash)
        assert_equal(node0.getblockheader(spend_hash)["stripped"], True)
        assert "stripped" not in node0.getblockheader(tip_hash)

        self.log.info("A new full node syncs from the archive node, checking every signature")
        self.sync_blocks([node1, node2])
        assert_equal(node2.getbestblockhash(), node1.getbestblockhash())
        assert_equal(node2.gettxoutsetinfo()["hash_serialized_3"], node1.gettxoutsetinfo()["hash_serialized_3"])
        assert_equal(node2.getblock(spend_hash, 0), full_hex)

    def filter_ready(self, node, block_hash):
        try:
            node.getblockfilter(block_hash)
            return True
        except Exception:
            return False


if __name__ == "__main__":
    WitnessPruneTest(__file__).main()

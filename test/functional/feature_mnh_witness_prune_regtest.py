#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Witness pruning off the Menhir chains (ADR 0010, item 1 and "unchanged without the parameter").

On regtest, -witnessprune is refused at startup with its own error. Without the flag there is no service bit, and
MSG_STRIPPED_BLOCK is ignored with no reply, as an unknown type is.
"""

from test_framework.messages import CInv, msg_getdata
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch

MSG_STRIPPED_BLOCK = 6
# The framework names the inventory types it knows; this test sends the stripped one, so it is named for the log.
CInv.typemap[MSG_STRIPPED_BLOCK] = "StrippedBlock"


class WitnessPeer(P2PInterface):
    def on_sendmnhoffer(self, message):
        pass


class WitnessPruneRegtestTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "regtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[]]

    def run_test(self):
        node = self.nodes[0]
        self.stop_node(0)
        node.assert_start_raises_init_error(
            ["-witnessprune=2016"],
            "is not available on this chain: it is set on the Menhir chains only",
            match=ErrorMatch.PARTIAL_REGEX,
        )
        # MNH-19.3 (ADR 0010, decision #5178.1): -witnesspruneanchor is set on mnhregtest only
        node.assert_start_raises_init_error(
            ["-witnesspruneanchor=" + "11" * 32],
            "-witnesspruneanchor is not available on this chain: it is set on mnhregtest only",
            match=ErrorMatch.PARTIAL_REGEX,
        )
        self.start_node(0)
        names = node.getnetworkinfo()["localservicesnames"]
        assert "SIG_PRUNED" not in names and "SIG_ARCHIVE" not in names, names
        p2p = node.add_p2p_connection(WitnessPeer())
        p2p.send_without_ping(msg_getdata([CInv(MSG_STRIPPED_BLOCK, int(node.getblockhash(0), 16))]))
        p2p.sync_with_ping()
        assert p2p.last_message.get("block") is None, "the stripped type was answered on regtest"
        assert p2p.last_message.get("notfound") is None, "the stripped type got a reply on regtest"


if __name__ == "__main__":
    WitnessPruneRegtestTest(__file__).main()

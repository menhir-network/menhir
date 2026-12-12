#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""getblocktemplate's maxtime on the relative rule (AUD-20261204-3).

Reproduces the probe doc/menhir/audits/evidence-2026-12-04/probes/aud4.py --part=fc2 on mnhregtest with
-mnhasert=21600 -mnhasertrelative=1: forty blocks one second apart, so the target leaves powLimit and the stall ease
edge sits at m(P) + 14400. Covered, both sides of the range each time:

- curtime m(P) + 7000: the cap curtime + 7200 is below the edge, maxtime is exactly curtime + 7200 and the node
  still takes a block at maxtime (and one at mintime, the lower side).
- curtime m(P) + 7200 held 600 s (the longpoll of the bridge): the template's own time and its maxtime
  (m(P) + 14400) are accepted with the template's bits, m(P) + 14401 and m(P) + 15000 come back bad-diffbits.
- curtime m(P) + 7800: maxtime m(P) + 14400 is below the cap (curtime + 6600), maxtime is accepted and
  maxtime + 1 is refused for its bits, the clause of the contract that only applies below the cap.
- curtime m(P) + 18000 (ease active): the bits move every second, so maxtime is the template's own time, accepted,
  and maxtime + 1 is refused for its bits.
- a template served from the cache at m(P) + 7800 (built at m(P) + 7000, tip and mempool unchanged): maxtime is the bits
  edge m(P) + 14400, not the cached template's own time + 7200 (item 1).
- a plain regtest node: no maxtime member and time still mutable, the upstream shape (item 3).
- a chain ahead of the clock, on its own node (item 2): the clock at m(P) - 100 leaves curtime at m(P) - 4, and
  maxtime is the clock + 7200 (the cap binds), +1 is refused as time-too-new; a clock more than 7200 s behind answers
  maxtime = curtime.

Ownership matrix: not applicable (no keys). The bridge's own cap (item 1, contrib/menhir/stratum_bridge.py) is
asserted in feature_mnh_stratum.py.
"""

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, wrap_with_filler_parent
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import TestNode
from test_framework.util import assert_equal, get_datadir_path, initialize_datadir

FUTURE_LIMIT = 7200  # MAX_FUTURE_BLOCK_TIME: the cap of maxtime above the node's clock
CLAMP = 14400  # C of the relative rule: the ease starts at m(P) + 14400
STALL_ARGS = ["-mnhasert=21600", "-mnhasertrelative=1"]  # MNH-72: the relative rule and its stall ease
PAYOUT = bytes.fromhex("6a")  # OP_RETURN: the coinbase script feature_mnh_asert_relative.py already submits here


class MnhGbtMaxtimeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [STALL_ARGS]
        self.candidate = 0  # every submitted block differs, or an invalidated one comes back duplicate-invalid

    def mine_stall_chain(self, node):
        """Forty blocks one second apart after the genesis, as the probe of AUD-20261202-2: the target leaves powLimit.
        The times only increase, so the tip's time is the high-water clock m(P) of the next block's parent."""
        now = node.getblockheader(node.getbestblockhash())["time"] + 1000
        for _ in range(40):
            now += 1
            node.setmocktime(now)
            self.generatetodescriptor(node, 1, "raw(6a)")
        tip_time = node.getblockheader(node.getbestblockhash())["time"]
        assert_equal(tip_time, now)
        return tip_time

    def stall_block(self, node, tmpl, ntime):
        """A block on the template's parent with the template's bits at ntime, its coinbase paying PAYOUT."""
        coinbase = create_coinbase(tmpl["height"], script_pubkey=CScript(PAYOUT))
        coinbase.vout[0].nValue = min(coinbase.vout[0].nValue, tmpl["coinbasevalue"])
        self.candidate += 1
        coinbase.vin[0].nSequence = self.candidate
        block = create_block(hashprev=int(tmpl["previousblockhash"], 16), coinbase=coinbase, ntime=ntime)
        block.nBits = int(tmpl["bits"], 16)
        add_witness_commitment(block)
        wrap_with_filler_parent(block)
        return block

    def try_block(self, node, tmpl, ntime, expect):
        """expect None: the block is accepted and the tip moves (put back for the next case); a reason: refused,
        tip unchanged."""
        block = self.stall_block(node, tmpl, ntime)
        before = node.getbestblockhash()
        result = node.submitblock(block.serialize().hex())
        after = node.getbestblockhash()
        if expect is None:
            assert_equal(result, None)
            assert after != before, "ntime %d was not accepted" % ntime
            node.invalidateblock(after)
        else:
            assert_equal(result, expect)
            assert_equal(after, before)

    def run_test(self):
        node = self.nodes[0]
        m_p = self.mine_stall_chain(node)

        self.log.info("cached template: built at m(P) + 7000, served again at m(P) + 7800 with tip and mempool unchanged")
        node.setmocktime(m_p + 7000)
        built = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(built["curtime"], m_p + 7000)
        node.setmocktime(m_p + 7800)
        cached = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(cached["curtime"], m_p + 7800)
        # The template's own time is m(P) + 7000: a maxtime on it (+ 7200) would be m(P) + 14200. The rule gives the last
        # time with the template's bits, the ease edge m(P) + 14400, which is below the cap curtime + 7200.
        assert_equal(cached["maxtime"], m_p + CLAMP)
        self.try_block(node, cached, cached["maxtime"], None)
        self.try_block(node, cached, cached["maxtime"] + 1, "bad-diffbits")

        self.log.info("curtime m(P) + 7000: maxtime is the cap, curtime + 7200, below the ease edge")
        node.setmocktime(m_p + 7000)
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(tmpl["curtime"], m_p + 7000)
        assert "time" in tmpl["mutable"], tmpl["mutable"]
        assert_equal(tmpl["maxtime"], tmpl["curtime"] + FUTURE_LIMIT)
        assert tmpl["maxtime"] < m_p + CLAMP  # the cap curtime + 7200 is below the ease edge m(P) + 14400
        self.try_block(node, tmpl, tmpl["mintime"], None)  # the lower side of the range
        self.try_block(node, tmpl, tmpl["maxtime"], None)

        self.log.info("curtime m(P) + 7200 (fc2, held 600 s): maxtime is m(P) + 14400, +1 is bad-diffbits")
        node.setmocktime(m_p + 7200)
        held = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(held["curtime"], m_p + 7200)
        assert "time" in held["mutable"], held["mutable"]
        assert_equal(held["maxtime"], m_p + CLAMP)
        assert_equal(held["maxtime"], held["curtime"] + FUTURE_LIMIT)
        node.setmocktime(m_p + 7800)  # the miner still works on the template; the node's clock has moved
        self.try_block(node, held, m_p + 7200, None)
        self.try_block(node, held, held["maxtime"], None)
        self.try_block(node, held, held["maxtime"] + 1, "bad-diffbits")
        self.try_block(node, held, m_p + 15000, "bad-diffbits")

        self.log.info("curtime m(P) + 7800: maxtime m(P) + 14400 is below the cap, both sides")
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(tmpl["curtime"], m_p + 7800)
        assert "time" not in tmpl["mutable"], tmpl["mutable"]  # one second past m(P) + 7200 the template drops time
        assert_equal(tmpl["maxtime"], m_p + CLAMP)
        assert_equal(tmpl["maxtime"], tmpl["curtime"] + 6600)  # m(P) + 14400, the last time of the template's bits
        assert tmpl["maxtime"] < tmpl["curtime"] + FUTURE_LIMIT
        self.try_block(node, tmpl, tmpl["mintime"], None)  # the lower side of the range
        self.try_block(node, tmpl, tmpl["curtime"], None)
        self.try_block(node, tmpl, tmpl["maxtime"], None)
        self.try_block(node, tmpl, tmpl["maxtime"] + 1, "bad-diffbits")

        self.log.info("curtime m(P) + 18000 (ease active): the bits move each second, maxtime is the template's time")
        node.setmocktime(m_p + 18000)
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(tmpl["curtime"], m_p + 18000)
        assert "time" not in tmpl["mutable"], tmpl["mutable"]
        assert_equal(tmpl["maxtime"], tmpl["curtime"])
        assert tmpl["maxtime"] < tmpl["curtime"] + FUTURE_LIMIT
        self.try_block(node, tmpl, tmpl["maxtime"], None)
        self.try_block(node, tmpl, tmpl["maxtime"] + 1, "bad-diffbits")

        self.log.info("regtest: no maxtime member and time still mutable, the upstream shape (item 3)")
        regtest = self.start_plain(1, "regtest")
        try:
            upstream = regtest.getblocktemplate({"rules": ["segwit"]})
            assert "maxtime" not in upstream, upstream["maxtime"]
            assert "time" in upstream["mutable"], upstream["mutable"]
            assert_equal(upstream["bits"], "207fffff")
        finally:
            regtest.stop_node()

        self.log.info("chain ahead of the clock, own node: maxtime is capped at the clock + 7200, never below curtime")
        ahead = self.start_plain(2, "mnhregtest", STALL_ARGS)
        try:
            assert_equal(self.mine_stall_chain(ahead), m_p)
            # The tip's median time is m(P) - 5: the clock at m(P) - 100 leaves curtime at m(P) - 4, above the clock.
            ahead.setmocktime(m_p - 100)
            tmpl = ahead.getblocktemplate({"rules": ["segwit"]})
            assert_equal(tmpl["curtime"], tmpl["mintime"])
            assert tmpl["curtime"] > m_p - 100
            # The cap binds: the clock + 7200 is below the ease edge m(P) + 14400.
            assert_equal(tmpl["maxtime"], m_p - 100 + FUTURE_LIMIT)
            self.try_block(ahead, tmpl, tmpl["maxtime"], None)
            self.try_block(ahead, tmpl, tmpl["maxtime"] + 1, "time-too-new")
            self.log.info("clock more than 7200 s behind the chain: the cap is below curtime, maxtime is curtime")
            ahead.setmocktime(m_p - 8000)
            behind = ahead.getblocktemplate({"rules": ["segwit"]})
            assert_equal(behind["maxtime"], behind["curtime"])
            self.try_block(ahead, behind, behind["curtime"], "time-too-new")
        finally:
            ahead.stop_node()

    def start_plain(self, index, chain, extra_args=()):
        """A node of the given chain outside self.nodes, as feature_mnh_asert.py starts its regtest node."""
        initialize_datadir(self.options.tmpdir, index, chain, self.disable_autoconnect)
        node = TestNode(
            index,
            get_datadir_path(self.options.tmpdir, index),
            chain=chain,
            rpchost=None,
            timewait=self.rpc_timeout,
            timeout_factor=self.options.timeout_factor,
            binaries=self.get_binaries(),
            coverage_dir=self.options.coveragedir,
            cwd=self.options.tmpdir,
            extra_args=list(extra_args),
            uses_wallet=False,
        )
        node.start()
        node.wait_for_rpc_connection()
        return node


if __name__ == "__main__":
    MnhGbtMaxtimeTest(__file__).main()

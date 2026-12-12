#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Aux blocks of the standalone Stratum bridge while payouts churn, on mnhregtest.

The node keeps 16 aux blocks per tip in FIFO order (src/rpc/mining.cpp, MAX_AUXBLOCKS_PER_TIP), and the bridge is its only
createauxblock client. Eight payouts on two templates of one tip fill the 16, so the next createauxblock evicts the oldest,
which is the block of a live job. Asserted here:

- the node's FIFO, read back: after each of 21 createauxblock calls on one tip the node holds the last 16 and no others
  (submitauxblock answers "block hash unknown" for a block it does not hold, and the deserialization error for one it holds);
- a payout that joins with the table full gets no job while the oldest block belongs to a live job; that block is still
  accepted when solved on the older template, and the tip advances with the payout's coinbase;
- with no deferral, the node's getblocktemplate count and the miners' jobs do not change over a quiet window of 65 s: no
  periodic rebuild (round 2);
- on a quiet mempool, a join with the table full is served within REBUILD_BOUND_S of its deferral, by the bridge's forced
  rebuild, measured on the bridge's own clock ("deferred join served... waited=X s"); a block found by a miner on the
  previous template is still accepted after that rebuild (round 2, decision).

Before the change, the join calls createauxblock at once, which evicts that block: the solve is refused ("block hash unknown"),
and a join on a quiet mempool waits for the node's longpoll (10 minutes) instead of the bound.
"""

import re
import time

from feature_mnh_stratum import MIN_PORT_OFFSET, PAYOUT, parse_notify, spend_tx, stratum_of
from feature_mnh_stratum_payout import FeatureMnhStratumPayout, shake
from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal, p2p_port

LIMIT = 8  # decision #6060: the bridge's MAX_PAYOUTS
UNKNOWN = "block hash unknown"
REBUILD_BOUND_S = 30  # decision #6121: a deferred join gets its job within this many seconds of its deferral
QUIET_WINDOW_S = 65  # longer than two rebuild periods, so a periodic rebuild would show in the window


def aux_hash_of(params):
    """The aux block of a filler job: its coinbase is version (4), input count (1), null outpoint (36) and scriptSig length
    (1), then the merged-mining magic (4) and the Menhir hash in coinbase byte order (32), as FillerJob builds it."""
    coinb1 = bytes.fromhex(params[2])
    assert_equal(coinb1[42:46], bytes.fromhex("fabe6d6d"))
    return coinb1[46:78].hex()


def block_held(node, aux_hash):
    """Whether the node holds the aux block. A submitauxblock with a one-byte proof changes nothing: it answers "block hash
    unknown" for a block the node does not hold, and the deserialization error of the proof for one it holds."""
    try:
        node.submitauxblock(aux_hash, "00")
    except JSONRPCException as e:
        return e.error["message"] != UNKNOWN
    raise AssertionError("a one-byte proof was accepted")


class FeatureMnhStratumChurn(FeatureMnhStratumPayout):
    def set_test_params(self):
        super().set_test_params()
        # -debug=rpc: the node logs every RPC method, so the test counts getblocktemplate calls in its own debug log
        self.extra_args = [["-rpcthreads=8", "-debug=rpc"]]

    def run_test(self):
        super().run_test()

    def run_checks(self):
        node = self.nodes[0]
        # The coinbases of heights 1 to 3 pay PAYOUT, which the spends below unlock; 101 more blocks make them mature.
        self.generatetodescriptor(node, 3, "raw(%s)" % PAYOUT.hex())
        keys = [node.createslhdsakey(shake("churn%d" % i)) for i in range(LIMIT + 1)]
        self.generatetodescriptor(node, 101, "raw(%s)" % keys[0]["scriptPubKey"])
        self.log.info("the node holds the last 16 createauxblock results of a tip, and evicts the oldest")
        self.node_fifo(node)
        self.log.info("eight payouts on two templates, a ninth joins: no call evicts a block of a live job")
        self.fresh_tip(node, keys)
        self.join_keeps_the_front(node, keys)
        self.log.info("no deferral, a quiet window: the getblocktemplate count and the jobs do not change (no periodic rebuild)")
        self.fresh_tip(node, keys)
        self.no_deferral_no_rebuild(node, keys)
        self.log.info("quiet mempool, a join with the table full: served within the bound by the forced rebuild")
        self.fresh_tip(node, keys)
        self.quiet_join_is_served_within_the_bound(node, keys)
        self.log.info("the blocked state: sixteen blocks of one template, two joins; each served within the bound")
        self.fresh_tip(node, keys)
        self.blocked_state_is_served_within_the_bound(node, keys)

    def fresh_tip(self, node, keys):
        """One block on a new tip, so the next bridge starts with an empty node FIFO for its tip."""
        self.generatetodescriptor(node, 1, "raw(%s)" % keys[0]["scriptPubKey"])

    def node_fifo(self, node):
        """21 createauxblock calls on one tip, one payout address each, so 21 blocks: after every call the node holds the last
        16 of them and no others."""
        addresses = [node.createslhdsakey(shake("fifo%d" % i))["address"] for i in range(21)]
        held = []
        for address in addresses:
            held.append(node.createauxblock(address)["hash"])
            for index, aux_hash in enumerate(held):
                assert_equal(block_held(node, aux_hash), index >= len(held) - 16)

    def start_churn_bridge(self, name, port):
        # Exercise the payout limit independently of the per-IP connection limit.
        proc, log_path = self.start_bridge(name, self.per_miner_args(port, extra=("--max-connections-per-ip", "16")))
        self.wait_log(log_path, "listening on", proc)
        return proc, log_path

    def join_clients(self, port, keys, count):
        """count payouts authorize one after the other, each waiting for its own first job: the createauxblock calls of the
        tip come in the order of the authorizations, so payout 0 holds the oldest block of the node."""
        held, first = [], []
        for i in range(count):
            client, e1 = self.connect_as(port)
            assert_equal(self.authorize(client, keys[i]["address"])["result"], True)
            first.append(client.wait_notify(lambda p: True))
            held.append((client, e1))
        return held, first

    def second_template(self, node, held, first, tip, height):
        """A mempool change on the tip: every payout gets a new job of the same tip (clean=false). Returns the new jobs."""
        counts = [len(client.jobs) for client, _ in held]
        self.send_spend(node, height)
        second = []
        for (client, _), count, job in zip(held, counts, first):
            first_id = parse_notify(job)["id"]
            second.append(client.wait_notify_after(
                count, lambda p, first_id=first_id: p[1] == stratum_of(tip).hex() and p[0] != first_id, timeout=180))
        return second

    def send_spend(self, node, height):
        """A spend of the coinbase of height: a mempool change, so the template and the jobs change on the tip."""
        block = node.getblock(node.getblockhash(height), 2)
        value_sat = round(block["tx"][0]["vout"][0]["value"] * 100000000)
        txid = node.sendrawtransaction(spend_tx(block["tx"][0]["txid"], value_sat).serialize().hex())
        assert txid in node.getrawmempool()

    def wait_disconnected(self, log_path, proc, conn_id):
        self.wait_log(log_path, "disconnected conn=%d" % conn_id, proc)

    def wait_served(self, log_path, proc, payout_hex, timeout):
        """The wait of a deferred payout as the bridge logs it: "deferred join served payout=... waited=X s", X measured on the
        bridge's own clock from the deferral to the job. Polls the log; returns X, or fails at the timeout."""
        pattern = re.compile(r"deferred join served payout=%s waited=([0-9.]+) s" % payout_hex)
        deadline = time.monotonic() + timeout
        while True:
            with open(log_path, encoding="utf-8") as f:
                found = pattern.search(f.read())
            if found:
                return float(found.group(1))
            if proc.poll() is not None:
                raise AssertionError("bridge exited (%d) before serving the deferred join" % proc.returncode)
            if time.monotonic() > deadline:
                raise AssertionError("the deferred join was not served within %d s: no 'deferred join served' line" % timeout)
            time.sleep(0.2)

    def count_rpc(self, node, method):
        """How many calls of one RPC method the node served, from its own debug log (-debug=rpc)."""
        with open(node.debug_log_path, encoding="utf-8") as f:
            return f.read().count("ThreadRPCServer method=%s " % method)

    def join_keeps_the_front(self, node, keys):
        port = p2p_port(MIN_PORT_OFFSET + 1)
        proc, log_path = self.start_churn_bridge("churn-front", port)
        held, first = self.join_clients(port, keys, LIMIT)
        tip = node.getbestblockhash()
        self.second_template(node, held, first, tip, 3)
        self.log.info("payout 7 disconnects; a ninth payout joins: no job for it at once")
        held[LIMIT - 1][0].close()
        self.wait_disconnected(log_path, proc, LIMIT)
        joiner, _ = self.connect_as(port)
        assert_equal(self.authorize(joiner, keys[LIMIT]["address"])["result"], True)
        joiner.settle(3)
        self.log.info("payout 0's block of the older template is accepted: the tip advances with its coinbase")
        self.solve(node, held[0][0], first[0], held[0][1], bytes.fromhex("00000005"), node.getblockcount() + 1,
                   keys[0]["scriptPubKey"])
        assert_equal([p for p in joiner.jobs if p[1] == stratum_of(tip).hex()], [])
        self.wait_log(log_path, "aux block deferred payout=%s" % keys[LIMIT]["scriptPubKey"], proc)
        new_tip = node.getbestblockhash()
        joined = parse_notify(joiner.wait_notify(lambda p: p[1] == stratum_of(new_tip).hex()))
        assert_equal(joined["clean"], True)
        for client, _ in held[:LIMIT - 1]:
            client.close()
        joiner.close()
        proc.terminate()
        proc.wait(timeout=60)

    def no_deferral_no_rebuild(self, node, keys):
        """Eight payouts, one leaves and one joins: the table is not full (eight blocks, one template), so nothing is deferred.
        The node's getblocktemplate count and every miner's job list stay the same over the quiet window."""
        port = p2p_port(MIN_PORT_OFFSET + 3)
        proc, log_path = self.start_churn_bridge("churn-nodefer", port)
        held, _ = self.join_clients(port, keys, LIMIT)
        held[LIMIT - 1][0].close()
        self.wait_disconnected(log_path, proc, LIMIT)
        joiner, _ = self.connect_as(port)
        assert_equal(self.authorize(joiner, keys[LIMIT]["address"])["result"], True)
        joiner.wait_notify(lambda p: True, timeout=30)
        clients = [client for client, _ in held[:LIMIT - 1]] + [joiner]
        for client in clients:
            client.settle(0.5)
        with open(log_path, encoding="utf-8") as f:
            assert "aux block deferred" not in f.read(), "a join was deferred with a table that is not full"
        getblocktemplate_before = self.count_rpc(node, "getblocktemplate")
        jobs_before = [len(client.jobs) for client in clients]
        self.log.info("quiet window of %d s: no deferral, so no rebuild may come" % QUIET_WINDOW_S)
        time.sleep(QUIET_WINDOW_S)
        for client in clients:
            client.settle(0.5)
        getblocktemplate_after = self.count_rpc(node, "getblocktemplate")
        jobs_after = [len(client.jobs) for client in clients]
        self.log.info("getblocktemplate calls before %d, after %d; jobs per miner before %s, after %s"
                      % (getblocktemplate_before, getblocktemplate_after, jobs_before, jobs_after))
        assert getblocktemplate_before >= 1, "the count of the node's getblocktemplate calls is not visible"
        assert_equal(getblocktemplate_after, getblocktemplate_before)
        assert_equal(jobs_after, jobs_before)
        with open(log_path, encoding="utf-8") as f:
            assert "deferral rebuild" not in f.read(), "a deferral rebuild ran without a deferral"
        for client in clients:
            client.close()
        proc.terminate()
        proc.wait(timeout=60)

    def blocked_state_is_served_within_the_bound(self, node, keys):
        """sixteen blocks of one template. Eight payouts
        join on template T; eight swaps on T (each leaving payout is not payout 0) fill the node's FIFO with sixteen blocks of T,
        of which the eight of the connected payouts are live. Two holders leave and two payouts join: both are deferred, because
        the oldest block (payout 0's job on T) is live. The first rebuild is blocked and turns T into the previous template; the
        second rebuild serves the joins. Each joiner is served within REBUILD_BOUND_S on the bridge's clock, the tip does not
        move, and payout 0's block of T is still held."""
        keys2 = [node.createslhdsakey(shake("blk%d" % i)) for i in range(LIMIT + 10)]
        port = p2p_port(MIN_PORT_OFFSET + 4)
        proc, log_path = self.start_churn_bridge("churn-blocked", port)
        held, first = self.join_clients(port, keys2, LIMIT)  # payouts 0..7 on template T
        tip = node.getbestblockhash()
        live = [(i + 1, held[i][0], keys2[i]) for i in range(LIMIT)]  # (bridge connection id, client, key)
        conn_seq = LIMIT
        for swap in range(LIMIT):
            victim = max((x for x in live if x[0] != 1), key=lambda x: x[0])  # the newest connected, but not payout 0
            live.remove(victim)
            victim[1].close()
            self.wait_disconnected(log_path, proc, victim[0])
            key = keys2[LIMIT + swap]
            client, _ = self.connect_as(port)
            conn_seq += 1
            assert_equal(self.authorize(client, key["address"])["result"], True)
            client.wait_notify(lambda p: True, timeout=30)
            live.append((conn_seq, client, key))
        with open(log_path, encoding="utf-8") as f:
            assert "aux block deferred" not in f.read(), "a swap was deferred with a table that is not full"
        self.log.info("sixteen blocks of template T on the node; two holders leave, two payouts join")
        for _ in range(2):
            victim = max((x for x in live if x[0] != 1), key=lambda x: x[0])
            live.remove(victim)
            victim[1].close()
            self.wait_disconnected(log_path, proc, victim[0])
        joiners = []
        for n in range(2):
            key = keys2[LIMIT + LIMIT + n]
            client, _ = self.connect_as(port)
            conn_seq += 1
            assert_equal(self.authorize(client, key["address"])["result"], True)
            self.wait_log(log_path, "aux block deferred payout=%s" % key["scriptPubKey"], proc)
            joiners.append((client, key))
        # the first mark is blocked: it leaves both joins deferred, and payout 0's block of T is live (the previous template) then
        self.wait_log_re(log_path, r"deferral rebuild left \d+ join\(s\) and \d+ refresh\(es\) deferred", proc, timeout=REBUILD_BOUND_S)
        assert block_held(node, aux_hash_of(first[0])), "payout 0's block of template T was evicted while it was live"
        gbt_before = self.count_rpc(node, "getblocktemplate")
        waits = [self.wait_served(log_path, proc, key["scriptPubKey"], timeout=REBUILD_BOUND_S + 30) for _, key in joiners]
        self.log.info("joiners waited %s s on the bridge's clock; getblocktemplate calls since the deferrals: %d"
                      % (waits, self.count_rpc(node, "getblocktemplate") - gbt_before))
        for wait in waits:
            assert wait <= REBUILD_BOUND_S, "a deferred join of the blocked state waited %.2f s, above %d s" % (wait, REBUILD_BOUND_S)
        assert node.getbestblockhash() == tip, "the tip moved during the wait"
        for client, _ in [(c, None) for c, _k in joiners] + [(c, None) for _, c, _k in live]:
            client.close()
        proc.terminate()
        proc.wait(timeout=60)

    def quiet_join_is_served_within_the_bound(self, node, keys):
        """Eight payouts on two templates of one tip, then a quiet mempool: payout 7 leaves and a ninth joins with the table
        full. The join's job comes with the bridge's forced rebuild, within REBUILD_BOUND_S on the bridge's own clock, and
        a block payout 0 finds on the previous template is accepted after that rebuild."""
        port = p2p_port(MIN_PORT_OFFSET + 2)
        proc, log_path = self.start_churn_bridge("churn-quiet", port)
        held, first = self.join_clients(port, keys, LIMIT)
        tip = node.getbestblockhash()
        second = self.second_template(node, held, first, tip, 2)
        self.log.info("quiet mempool from here on: payout 7 leaves, a ninth payout joins with the table full")
        held[LIMIT - 1][0].close()
        self.wait_disconnected(log_path, proc, LIMIT)
        joiner, _ = self.connect_as(port)
        assert_equal(self.authorize(joiner, keys[LIMIT]["address"])["result"], True)
        self.wait_log(log_path, "aux block deferred payout=%s" % keys[LIMIT]["scriptPubKey"], proc)
        waited = self.wait_served(log_path, proc, keys[LIMIT]["scriptPubKey"], timeout=REBUILD_BOUND_S + 15)
        self.log.info("the bridge's own clock: the joiner's job came %.2f s after its deferral (bound %d s)"
                      % (waited, REBUILD_BOUND_S))
        assert waited <= REBUILD_BOUND_S, "the deferred join waited %.2f s, above the bound of %d s" % (waited, REBUILD_BOUND_S)
        joined = parse_notify(joiner.wait_notify(lambda p: p[1] == stratum_of(tip).hex(), timeout=30))
        assert_equal(joined["clean"], False)
        self.log.info("a block payout 0 finds on the previous template is still accepted after the rebuild")
        assert block_held(node, aux_hash_of(second[0]))
        self.solve(node, held[0][0], second[0], held[0][1], bytes.fromhex("00000006"), node.getblockcount() + 1,
                   keys[0]["scriptPubKey"])
        assert node.getbestblockhash() != tip
        for client, _ in held[:LIMIT - 1]:
            client.close()
        joiner.close()
        proc.terminate()
        proc.wait(timeout=60)


if __name__ == "__main__":
    FeatureMnhStratumChurn(__file__).main()

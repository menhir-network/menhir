#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The delivery floor over holders with two full
messages, which the 2,300-header chain of feature_mnh_auxpow_gate_floor.py cannot give.

The source is a 4,300-header mnhregtest chain: a REDOWNLOAD of it is three messages, 2,000 headers, 2,000 headers and 300
headers, so a holder has two full messages, each rated on its own. Presync takes the same three messages. Holders are the
helpers of gate_floor (Holder: answers its first requests at once, queues the rest, and a test answers them at the rate its case
gives, in mock time).

(1) Node 2: holder A is released while B waits. B's first full message is below the floor while C is still in presync: the
    holder is kept and the floor stays on (no switch-off). C finishes its presync, waits behind B, and B's second full message
    below the floor releases B to C.
(2) Node 3: A is released while B waits. B's first full message finds nobody waiting and no peer syncing headers: the floor
    switches off. C then waits. B's second full message, still below the floor, does not release B: the floor stays off for
    the rest of the sync.
(3) Node 4: a holder whose first full message is fast (above the floor) and whose second is below it, with a peer waiting, is
    released at the second: each message is rated on its own, not on the average of both.
(4) Node 2, empty: two syncs in one process. Sync 1 is the 2,300-header prefix of the chain: the floor switches off in it. Sync
    2 is a 2,400-block fork from genesis with more work, mined on node 4, and a dripping holder in it is released by the floor:
    the floor state resets at the end of sync 1.
"""

import os

from feature_mnh_auxpow import AUX_START, SEED
from feature_mnh_auxpow_gate_floor import (
    COMPLETE,
    FAST_BPS,
    FLOOR_OFF,
    FULL_ENTRIES,
    HELD_BACK,
    RELEASED,
    GateFloorTest,
)
from feature_mnh_auxpow_presync import Holder, RawHeaders
from test_framework.util import assert_equal

LONG_CHAIN = 4300  # three messages of a REDOWNLOAD: 2,000, 2,000 and 300 headers
FORK_LENGTH = 2400  # the second sync of (4): a fork from genesis, more work than the 2,300-header prefix, mined on node 4
SHORT_CHAIN = 2300  # the first sync of (4): the prefix of the long chain
PRESYNC_LONG = 3  # the presync of a holder on the long chain: three messages, answered at once
PRESYNC_SHORT = 2  # on the short chain: two messages
FLOOR_KEPT = "Initial headers sync delivery floor kept for peer="


class GateFloorLongTest(GateFloorTest):
    def set_test_params(self):
        super().set_test_params()

    def build_source(self):
        n0, n1 = self.nodes[0], self.nodes[1]
        self.log.info(f"node 0: {LONG_CHAIN} blocks, aux blocks at the activation height and after it, through the parent")
        self.mine_normal(n0, AUX_START - 1 - n0.getblockcount())
        self.aux_hashes = []
        for _ in range(3):
            aux = self.create_aux(n0)
            proof_hex, _ = self.aux_proof(aux["hash"])
            assert_equal(n0.submitauxblock(aux["hash"], proof_hex), None)
            self.aux_hashes.append(aux["hash"])
            self.mine_normal(n0, 400)
        self.mine_normal(n0, LONG_CHAIN - n0.getblockcount())
        assert_equal(n0.getblockcount(), LONG_CHAIN)
        self.log.info("node 1: the same chain, from node 0")
        self.connect_nodes(1, 0)
        self.wait_until(lambda: n1.getblockcount() == LONG_CHAIN, timeout=600)
        assert_equal(n1.getbestblockhash(), n0.getbestblockhash())
        self.raw_headers = [bytes.fromhex(n0.getblockheader(n0.getblockhash(h), False)) for h in range(LONG_CHAIN + 1)]
        self.hash_heights = {n0.getblockhash(h): h for h in range(LONG_CHAIN + 1)}
        # The fork: node 4 is fresh, so its chain is a new one from genesis; a different coinbase script makes every block differ.
        f = self.nodes[4]
        self.log.info(f"node 4: a fork of {FORK_LENGTH} blocks from genesis, with another coinbase script")
        fork_seed = bytes(b ^ 0x5A for b in SEED)  # another key: another coinbase address, so every fork block differs
        fork_address = self.nodes[0].createslhdsakey(fork_seed.hex())["address"]
        f.generatetoaddress(FORK_LENGTH, fork_address, called_by_framework=True)
        assert_equal(f.getblockcount(), FORK_LENGTH)
        self.fork_raw = [bytes.fromhex(f.getblockheader(f.getblockhash(h), False)) for h in range(FORK_LENGTH + 1)]
        self.fork_hashes = {f.getblockhash(h): h for h in range(FORK_LENGTH + 1)}
        assert self.fork_raw[1] != self.raw_headers[1], "the fork is not a fork"

    def chainwork_at(self, height):
        n0 = self.nodes[0]
        return n0.getblockheader(n0.getblockhash(height))["chainwork"]

    def restart_at(self, node_index, chainwork, *, empty=False):
        extra_args = ["-rest", "-debug=net", f"-minimumchainwork={chainwork}"]
        if empty:
            self.stop_node(node_index)
            chain_dir = os.path.dirname(self.nodes[node_index].debug_log_path)
            os.rename(chain_dir, f"{chain_dir}.set-aside")
            self.start_node(node_index, extra_args=extra_args)
        else:
            self.restart_node(node_index, extra_args=extra_args)
        return self.nodes[node_index]

    def connect_presync_pending(self, n, tip, raw, hashes, answers):
        """An honest peer in presync: its first answers are sent at once, and its next presync request is queued."""
        trigger = RawHeaders([raw[tip] + b"\x00"])
        c = n.add_p2p_connection(Holder(raw, hashes, answers=answers, hold=True))
        c_id = max(p["id"] for p in n.getpeerinfo())
        c.send_without_ping(trigger)
        self.wait_until(lambda: len(c.queued) == 1, timeout=60)
        return c, c_id

    def position(self, n, text):
        """Offset of the first occurrence of text in the debug log of n, or -1."""
        with open(n.debug_log_path, encoding="utf-8") as f:
            return f.read().find(text)

    def run_test(self):
        self.start_parent()
        try:
            self.build_source()
            self.case_premature_off_is_not_taken()
            self.case_off_is_not_undone()
            self.case_each_message_is_rated_alone()
            self.case_two_syncs_in_one_process()
        finally:
            self.parent.stop_node()

    def case_premature_off_is_not_taken(self):
        self.log.info("node 2: B below the floor while C is still in presync: B is kept, the floor stays on")
        n = self.restart_at(2, self.chainwork_at(LONG_CHAIN))
        tip = LONG_CHAIN
        start = self.build_clock(n)
        holders, ids = self.connect_gate_holders(n, 2, tip, self.raw_headers, self.hash_heights, presync=PRESYNC_LONG)
        a, b = holders
        # C: an honest peer whose presync stops at its last message (queued, not answered until the test does).
        c, c_id = self.connect_presync_pending(n, tip, self.raw_headers, self.hash_heights, PRESYNC_LONG - 1)
        now, rec_a = self.answer(n, holders + [c], a, start, 150_000)
        assert_equal(rec_a["entries"], FULL_ENTRIES)
        assert self.log_contains(n, f"{RELEASED}{ids[0]}:"), "A was not released by the floor"
        self.wait_until(lambda: len(b.queued) == 1, timeout=60)
        now, rec_b1 = self.answer(n, holders + [c], b, now, 150_000)
        assert_equal(rec_b1["entries"], FULL_ENTRIES)
        assert_equal(self.count_in_log(n, FLOOR_OFF), 0)
        assert self.log_contains(n, f"{FLOOR_KEPT}{ids[1]}:"), "B's first full message was not kept with C in presync"
        assert not self.log_contains(n, f"{RELEASED}{ids[1]}:"), "B was released with nobody waiting"
        # C finishes its presync: it reaches REDOWNLOAD and waits behind B.
        held_before = self.count_in_log(n, HELD_BACK)
        c.answer_queued()
        c.sync_with_ping()
        self.wait_until(lambda: self.count_in_log(n, HELD_BACK) == held_before + 1, timeout=60)
        held_at = self.position(n, f"{HELD_BACK}{c_id}:")
        # B's second full message, still below the floor, now has C waiting: B is released to C.
        self.wait_until(lambda: len(b.queued) == 1, timeout=60)
        now, rec_b2 = self.answer(n, holders + [c], b, now, 150_000)
        assert_equal(rec_b2["entries"], FULL_ENTRIES)
        self.wait_until(lambda: self.log_contains(n, f"{RELEASED}{ids[1]}:"), timeout=60)
        released_at = self.position(n, f"{RELEASED}{ids[1]}:")
        assert released_at > held_at, "B was released before C waited"
        self.serve_gate(n, [c], lambda i, k: FAST_BPS, tip=tip, start=now)
        self.wait_log(n, f"{COMPLETE}{c_id}:", "C did not complete the sync")
        assert_equal(self.count_in_log(n, RELEASED), 2)
        assert not self.log_contains(n, f"{RELEASED}{c_id}:"), "C was released"
        assert_equal(self.count_in_log(n, FLOOR_OFF), 0)

    def case_off_is_not_undone(self):
        self.log.info("node 3: the floor is off after B's first message; a later below-floor message with C waiting does not release")
        n = self.restart_at(3, self.chainwork_at(LONG_CHAIN))
        tip = LONG_CHAIN
        start = self.build_clock(n)
        holders, ids = self.connect_gate_holders(n, 2, tip, self.raw_headers, self.hash_heights, presync=PRESYNC_LONG)
        a, b = holders
        now, rec_a = self.answer(n, holders, a, start, 150_000)
        assert self.log_contains(n, f"{RELEASED}{ids[0]}:"), "A was not released by the floor"
        self.wait_until(lambda: len(b.queued) == 1, timeout=60)
        now, rec_b1 = self.answer(n, holders, b, now, 150_000)
        assert_equal(rec_b1["entries"], FULL_ENTRIES)
        assert_equal(self.count_in_log(n, FLOOR_OFF), 1)
        assert self.log_contains(n, f"syncs headers (peer={ids[1]}:"), "the switch-off does not name its reason"
        c, c_id = self.connect_held_back(n, tip, self.raw_headers, self.hash_heights, self.count_in_log(n, HELD_BACK) + 1, PRESYNC_LONG)
        self.wait_until(lambda: len(b.queued) == 1, timeout=60)
        now, rec_b2 = self.answer(n, holders + [c], b, now, 150_000)
        assert_equal(rec_b2["entries"], FULL_ENTRIES)
        assert_equal(self.count_in_log(n, RELEASED), 1)  # B was not released: the floor is off for this sync
        assert not self.log_contains(n, f"{RELEASED}{ids[1]}:"), "the floor released a holder after it was switched off"
        # B's last message (300 headers, not full) completes the sync; C then takes the gate and completes its sync.
        self.wait_until(lambda: len(b.queued) == 1, timeout=60)
        now, _ = self.answer(n, holders + [c], b, now, FAST_BPS)
        self.wait_log(n, f"{COMPLETE}{ids[1]}:", "B did not complete the sync")
        # B completed the chain, so C needs no headers: C is still waiting and was never released by the floor.
        assert_equal(self.count_in_log(n, RELEASED), 1)
        assert_equal(self.count_in_log(n, FLOOR_OFF), 1)
        assert not self.log_contains(n, f"{RELEASED}{c_id}:"), "C was released"

    def case_each_message_is_rated_alone(self):
        self.log.info("node 4: A's first message is fast, its second below the floor with B waiting: A is released at the second")
        n = self.restart_at(4, self.chainwork_at(LONG_CHAIN), empty=True)
        tip = LONG_CHAIN
        start = self.build_clock(n)
        holders, ids = self.connect_gate_holders(n, 2, tip, self.raw_headers, self.hash_heights, presync=PRESYNC_LONG)
        records, _ = self.serve_gate(n, holders, lambda i, k: (10_000_000 if k == 0 else 200_000) if i == 0 else FAST_BPS, tip=tip, start=start)
        a_records = [r for r in records if r["holder"] == 0]
        assert_equal(len(a_records), 2)
        assert a_records[0]["bps"] > FLOOR_BPS_LOCAL and a_records[1]["bps"] < FLOOR_BPS_LOCAL
        assert_equal(self.count_in_log(n, RELEASED), 1)
        assert self.log_contains(n, f"{RELEASED}{ids[0]}:"), "A was not released at its second message"
        self.completed_holder(n, ids[1:])
        assert_equal(self.count_in_log(n, FLOOR_OFF), 0)
        assert_equal(self.count_in_log(n, TIMED_OUT_LOCAL), 0)

    def case_two_syncs_in_one_process(self):
        self.log.info("node 2, empty: sync 1 switches the floor off on the 2,300-header prefix; sync 2 on a 2,400-block fork from genesis releases a dripper")
        short_raw = self.raw_headers[: SHORT_CHAIN + 1]
        n = self.restart_at(2, self.chainwork_at(SHORT_CHAIN), empty=True)
        start = self.build_clock(n)
        holders, ids = self.connect_gate_holders(n, 2, SHORT_CHAIN, short_raw, self.hash_heights, presync=PRESYNC_SHORT)
        a, b = holders
        now, _ = self.answer(n, holders, a, start, 150_000)
        assert self.log_contains(n, f"{RELEASED}{ids[0]}:"), "sync 1: A was not released"
        self.wait_until(lambda: len(b.queued) == 1, timeout=60)
        now, _ = self.answer(n, holders, b, now, 150_000)
        assert_equal(self.count_in_log(n, FLOOR_OFF), 1)
        self.wait_until(lambda: len(b.queued) == 1, timeout=60)
        now, _ = self.answer(n, holders, b, now, FAST_BPS)  # B's last message: 300 headers, not full
        self.wait_log(n, f"{COMPLETE}{ids[1]}:", "sync 1 did not complete")
        self.log.info("sync 1 complete: the floor state resets; sync 2 starts from the same node")
        # Sync 2: a fork from genesis with more work than the prefix. The node presyncs it, and the dripper's full REDOWNLOAD
        # message is rated against the floor: it is released to the fast peer, which completes the sync.
        # No trigger for the first holder: the node sends it its initial getheaders on connection. A header sent to the gate
        # holder during its REDOWNLOAD would be read as its next redownload message (non-continuous, the sync aborts).
        d = n.add_p2p_connection(Holder(self.fork_raw, self.fork_hashes, answers=PRESYNC_SHORT, hold=True))
        d_id = max(p["id"] for p in n.getpeerinfo())
        self.wait_until(lambda: len(d.queued) == 1, timeout=60)
        e, e_id = self.connect_held_back(n, FORK_LENGTH, self.fork_raw, self.fork_hashes, self.count_in_log(n, HELD_BACK) + 1, PRESYNC_SHORT)
        now, rec_d = self.answer(n, [d, e], d, now, 248_800)
        assert_equal(rec_d["entries"], FULL_ENTRIES)
        self.wait_until(lambda: self.log_contains(n, f"{RELEASED}{d_id}:"), timeout=60)
        self.wait_until(lambda: len(e.queued) == 1, timeout=60)
        self.serve_gate(n, [e], lambda i, k: FAST_BPS, tip=FORK_LENGTH, start=now)
        self.wait_log(n, f"{COMPLETE}{e_id}:", "sync 2: the fast peer did not complete")
        assert_equal(self.count_in_log(n, FLOOR_OFF), 1)  # the switch-off of sync 1 only: the floor was on in sync 2
        assert_equal(self.count_in_log(n, RELEASED), 2)  # A in sync 1, the dripper in sync 2

FLOOR_BPS_LOCAL = 250_000
TIMED_OUT_LOCAL = "Initial headers sync timed out with peer="


if __name__ == "__main__":
    GateFloorLongTest(__file__).main()

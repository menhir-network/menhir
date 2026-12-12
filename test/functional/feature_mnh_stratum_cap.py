#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The standalone payout cap of the Stratum bridge on mnhregtest.

The node keeps MAX_AUXBLOCKS_PER_TIP = 16 aux blocks per tip (src/rpc/mining.cpp), and the bridge keeps the job of every
payout of the current template and of the previous one. Eight payouts take 16 aux blocks, so a block found on a job of the
older template is accepted. The ninth distinct payout is refused at mining.authorize with the limit named; a payout already
held still connects; a disconnected payout frees its slot. With a cap of nine, the 18 aux blocks evict the oldest, and the
block of the older job is refused by the node: "block hash unknown".
"""

from feature_mnh_stratum import MIN_PORT_OFFSET, PAYOUT, parse_notify, stratum_of
from feature_mnh_stratum_payout import FeatureMnhStratumPayout, limit_reason, shake
from test_framework.util import assert_equal, p2p_port

LIMIT = 8  # decision #6060: the bridge's MAX_PAYOUTS, half of the node's MAX_AUXBLOCKS_PER_TIP


class FeatureMnhStratumCap(FeatureMnhStratumPayout):
    def set_test_params(self):
        super().set_test_params()

    def run_test(self):
        super().run_test()

    def run_checks(self):
        node = self.nodes[0]
        # The coinbases of heights 1 to 3 pay PAYOUT, which send_third_spend unlocks; 101 more blocks make them mature.
        self.generatetodescriptor(node, 3, "raw(%s)" % PAYOUT.hex())
        keys = [node.createslhdsakey(shake("cap%d" % i)) for i in range(LIMIT + 1)]
        self.generatetodescriptor(node, 101, "raw(%s)" % keys[0]["scriptPubKey"])

        port = p2p_port(MIN_PORT_OFFSET + 1)
        proc, log_path = self.start_bridge("cap", self.per_miner_args(
            port, extra=["--max-connections-per-ip", "16", "--handshake-timeout", "300"]))
        self.wait_log(log_path, "listening on", proc)

        self.log.info("eight payouts authorize, one job each on the first template")
        held = []
        for i in range(LIMIT):
            client, e1 = self.connect_as(port)
            assert_equal(self.authorize(client, keys[i]["address"])["result"], True)
            held.append((client, e1))
        first = [client.wait_notify(lambda p: True) for client, _ in held]

        self.log.info("a ninth distinct payout asks for a job too: refused under the cap, its outcome asserted below")
        ninth, _ = self.connect_as(port)
        ninth_reply = self.authorize(ninth, keys[LIMIT]["address"])

        self.log.info("a second template on the same tip: a mempool change, so every payout gets a new job (clean=false)")
        tip = node.getbestblockhash()
        counts = [len(client.jobs) for client, _ in held]
        self.send_third_spend(node)
        for (client, _), count, job in zip(held, counts, first):
            first_id = parse_notify(job)["id"]
            client.wait_notify_after(count, lambda p, first_id=first_id: p[1] == stratum_of(tip).hex() and p[0] != first_id,
                                     timeout=180)  # the node's longpoll reports a mempool change about a minute late

        self.log.info("a block found on the job of the OLDER template of payout 0 is accepted")
        e2 = bytes.fromhex("00000005")
        height = node.getblockcount() + 1
        self.solve(node, held[0][0], first[0], held[0][1], e2, height, keys[0]["scriptPubKey"])

        self.log.info("the ninth distinct payout was refused, the limit named in the reason")
        assert_equal(ninth_reply["result"], False)
        assert_equal(ninth_reply["error"], [24, limit_reason(LIMIT), None])
        assert_equal(ninth.jobs, [])
        self.wait_log(log_path, "reason=%s" % limit_reason(LIMIT), proc)

        self.log.info("a payout already held connects while the table is full")
        again, _ = self.connect_as(port)
        assert_equal(self.authorize(again, keys[1]["address"])["result"], True)
        again.wait_notify(lambda p: True)
        again.close()

        self.log.info("a disconnected payout frees its slot: the ninth connects, a tenth distinct payout is refused")
        held[0][0].close()
        self.wait_until(lambda: self.authorize(ninth, keys[LIMIT]["address"])["result"] is True, timeout=60)
        ninth.wait_notify(lambda p: True)
        tenth, _ = self.connect_as(port)
        reply = self.authorize(tenth, keys[0]["address"])
        assert_equal(reply["result"], False)
        assert_equal(reply["error"], [24, limit_reason(LIMIT), None])
        tenth.close()

        for client, _ in held[1:]:
            client.close()
        ninth.close()
        proc.terminate()
        proc.wait(timeout=60)


if __name__ == "__main__":
    FeatureMnhStratumCap(__file__).main()

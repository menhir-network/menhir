#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Fewest-inputs coin selection, end to end on mnhregtest.

A wallet owns 200 outputs of a fixed UTXO mix (log-uniform between 0.01 and 50 MNH, seed 88), split out of matured
coinbases with one split transaction per coinbase. Each split transaction spends exactly its coinbase (asserted).
The wallet then pays a fixed list of amounts, one payment per block, to a second wallet. The test asserts:

- for every payment: the inputs are outputs of the first wallet and never of the second, each is spent once, the
  inputs carry the value of the outputs plus the fee, and on mnhregtest every input is a P2MR input with a 16,224-byte
  signature;
- for every payment: at least the fewest inputs that the wallet's own outputs allow for that amount (proved from the
  outputs listed before the payment: no selection can pay the amount with fewer of them);
- in total over the twelve payments: on mnhregtest at most TOTAL_INPUTS_MAX_MNHREGTEST inputs (the rule measured 23
  to 26; the upstream selection measured 66), and on -regtest at least TOTAL_INPUTS_MIN_REGTEST (upstream measured 61 to
  72; the rule forced on regtest measured 21).

The exact input count of each payment is not asserted: Knapsack and SRD draw from the node's random source, which a
functional test cannot seed, so the same binary and wallet give different counts from run to run. The exact selection is
asserted by the unit test fewest_inputs_wiring_mnhregtest in src/wallet/test/spend_tests.cpp, whose result does not depend
on RANDOM_CTX_SEED; deleting the wiring of the rule into CreateTransactionInternal fails it.

The same payments on -regtest (feature_mnh_fewest_inputs_regtest.py) keep upstream's order.
"""

import math
import random
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

SEED = 88
N_OUTPUTS = 200
MIN_AMOUNT = Decimal("0.01")
MAX_AMOUNT = Decimal("50")
# One matured coinbase (50 MNH) pays each split transaction; the rest of it returns as change.
BIN_CAPACITY = Decimal("49.9")
COINBASE_MATURITY = 100
PAYMENTS = [Decimal(p) for p in ("0.02", "0.37", "1.5", "2.25", "4", "6.5", "9", "12.75", "18", "25.5", "33", "47.25")]
# Both consolidatefeerate and fallbackfee default to 10 sat/vB: the effective and the long-term feerate are equal.
FEE_RATE = 10
SIG_SIZE = 16224  # slhdsa::SIGNATURE_SIZE, one Menhir signature per P2MR input
# Measured with this test: mnhregtest 23 to 26 inputs with the rule, 66 without it (the base commit); regtest 61 to 72
# upstream (the base and this change), 21 with the rule forced on regtest. The bounds leave the measured spread on each side.
TOTAL_INPUTS_MAX_MNHREGTEST = 40
TOTAL_INPUTS_MIN_REGTEST = 45


def utxo_mix():
    """The 200 amounts of the mix: log-uniform between MIN_AMOUNT and MAX_AMOUNT, to the satoshi, from SEED."""
    rng = random.Random(SEED)
    low, high = math.log(float(MIN_AMOUNT)), math.log(float(MAX_AMOUNT))
    return [Decimal(f"{math.exp(rng.uniform(low, high)):.8f}") for _ in range(N_OUTPUTS)]


def split_bins(amounts):
    """Groups the amounts in order; each group is paid by one split transaction and sums to at most BIN_CAPACITY."""
    bins, current, total = [], [], Decimal(0)
    for amount in amounts:
        if current and total + amount > BIN_CAPACITY:
            bins.append(current)
            current, total = [], Decimal(0)
        current.append(amount)
        total += amount
    bins.append(current)
    return bins


def sats(amount):
    return round(float(amount) * 100_000_000)


def fewest_outputs_for(values, target):
    """The fewest of the values (in satoshi) whose sum reaches target: a lower bound on the inputs of any selection."""
    total = 0
    for count, value in enumerate(sorted(values, reverse=True), start=1):
        total += value
        if total >= target:
            return count
    return None


class FewestInputsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-fallbackfee=0.0001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="a")
        node.createwallet(wallet_name="b")
        wa = node.get_wallet_rpc("a")
        wb = node.get_wallet_rpc("b")
        addr_a = wa.getnewaddress()
        addr_b = wb.getnewaddress()

        self.log.info("Split the 200-output UTXO mix out of matured coinbases")
        bins = split_bins(utxo_mix())
        self.generatetoaddress(node, len(bins), addr_a)
        self.generatetoaddress(node, COINBASE_MATURITY, addr_b)
        coinbases = sorted(wa.listunspent(), key=lambda u: (u["txid"], u["vout"]))
        assert_equal(len(coinbases), len(bins))
        for coinbase, chunk in zip(coinbases, bins):
            outputs = [{wa.getnewaddress(): float(amount)} for amount in chunk]
            split = wa.send(
                outputs=outputs,
                fee_rate=FEE_RATE,
                options={"inputs": [{"txid": coinbase["txid"], "vout": coinbase["vout"]}], "add_inputs": False},
            )
            # add_inputs=false: the split spends its coinbase and nothing else (MNH-8.8 coin control).
            spent = [(vin["txid"], vin["vout"]) for vin in node.getrawtransaction(split["txid"], True)["vin"]]
            assert_equal(spent, [(coinbase["txid"], coinbase["vout"])])
        self.generatetoaddress(node, 1, addr_b)
        self.log.info("Wallet a holds %d outputs after the split", len(wa.listunspent()))

        self.log.info("Pay the fixed list of amounts from a to b, one payment per block")
        counts = []
        for amount in PAYMENTS:
            pay_to = wb.getnewaddress()
            before = {(u["txid"], u["vout"]): u for u in wa.listunspent()}
            lower = fewest_outputs_for([sats(u["amount"]) for u in before.values()], sats(amount))
            b_outpoints = {(u["txid"], u["vout"]) for u in wb.listunspent()}
            txid = wa.send(outputs=[{pay_to: float(amount)}], fee_rate=FEE_RATE)["txid"]
            raw = node.getrawtransaction(txid, True)
            inputs = [(vin["txid"], vin["vout"]) for vin in raw["vin"]]
            assert_equal(len(set(inputs)), len(inputs))
            assert all(op in before for op in inputs), f"{txid} spends an output that is not a's"
            assert not any(op in b_outpoints for op in inputs), f"{txid} spends an output of b"
            in_sats = sum(sats(before[op]["amount"]) for op in inputs)
            out_sats = sum(sats(vout["value"]) for vout in raw["vout"])
            fee = sats(-wa.gettransaction(txid)["fee"])
            assert_equal(in_sats, out_sats + fee)
            assert in_sats >= sats(amount) + fee
            assert len(inputs) >= lower, f"{txid} spends {len(inputs)} outputs, fewer than the {lower} that can pay {amount}"
            if self.chain == "mnhregtest":
                for vin in raw["vin"]:
                    assert_equal(len(bytes.fromhex(vin["txinwitness"][0])), SIG_SIZE)
            counts.append(len(inputs))
            self.log.info(
                "ROW chain=%s amount=%s inputs=%d lower=%d fee_sat=%d vsize=%d change=%s",
                self.chain, amount, len(inputs), lower, fee, raw["vsize"], len(raw["vout"]) > 1,
            )
            self.generatetoaddress(node, 1, addr_b)

        total = sum(counts)
        self.log.info("Inputs per payment on %s: %s, total %d", self.chain, counts, total)
        if self.chain == "mnhregtest":
            assert total <= TOTAL_INPUTS_MAX_MNHREGTEST, (
                f"{total} inputs over the payments on mnhregtest, more than {TOTAL_INPUTS_MAX_MNHREGTEST}: "
                "the fewest-inputs rule is not applied"
            )
        else:
            assert total >= TOTAL_INPUTS_MIN_REGTEST, (
                f"{total} inputs over the payments on {self.chain}, fewer than {TOTAL_INPUTS_MIN_REGTEST}: "
                "the upstream selection is not applied"
            )


if __name__ == "__main__":
    FewestInputsTest(__file__).main()

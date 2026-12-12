#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Consolidation RPC and actionable weight-limit error on mnhregtest, with an upstream-regtest leg (MNH-112, #6435).

Covers:
- MaxSendableInOneTx in the RPC error of all six send RPCs (including PSBT modes) and in getbalances.mine.maxsendable,
  backup-restored boundary sends (X succeeds, X + 1 sat fails), custom fee rates and exact weight equality;
- unchanged upstream errors on mnhregtest for insufficient funds, fee, dust and invalid fee rates;
- locked, immature, unconfirmed and watch-only coins, and an externally signed P2MR input;
- consolidatecoins group fixtures as a function of N, dry-run invariants (keypool, listlockunspent, mempool),
  uneconomic coins (skipped), error codes and texts, and the two-wallet ownership matrix;
- on upstream -regtest: no maxsendable field, consolidatecoins refused with -32601 "Method not found", upstream
  error codes and texts for all six RPCs, and upstream's waste-only selection.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import TestNode
from test_framework.util import (
    JSONRPCException,
    assert_equal,
    assert_raises_rpc_error,
    get_datadir_path,
    initialize_datadir,
)

N = 23
MAX_STANDARD_TX_WEIGHT = 400_000
FEE_RATE = 10  # sat/vB: the default fallback fee of a fresh wallet
SAT = Decimal("0.00000001")

RPC_METHOD_NOT_FOUND = -32601
RPC_TYPE_ERROR = -3
RPC_INVALID_PARAMETER = -8
RPC_WALLET_ERROR = -4
RPC_WALLET_INSUFFICIENT_FUNDS = -6
RPC_WALLET_UNLOCK_NEEDED = -13

UPSTREAM_WEIGHT_MSG = (
    "The inputs size exceeds the maximum weight. "
    "Please try sending a smaller amount or manually consolidating your wallet's UTXOs"
)


def format_money(amount):
    """Match util/moneystr.cpp FormatMoney: 8 decimals right-trimmed to at least 2."""
    whole, frac = f"{amount:.8f}".split(".")
    frac = frac.rstrip("0").ljust(2, "0")
    return f"{whole}.{frac}"


def mnh_weight_msg(x_mnh):
    return (
        "Amount needs more inputs than fit in one transaction. "
        f"The most this wallet can send now in one transaction is {format_money(x_mnh)} MNH. "
        "Run consolidatecoins to merge small coins."
    )


def assert_rpc_exact(code, message, fun, *args, **kwargs):
    try:
        fun(*args, **kwargs)
    except JSONRPCException as exc:
        assert_equal(exc.error["code"], code)
        assert_equal(exc.error["message"], message)
        return
    raise AssertionError(f"{fun} did not raise {code}: {message}")


class WalletMenhirConsolidateTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.rpc_timeout = 180  # multi-input SLH-DSA signing under llvm-cov or heavy parallel load
        self.extra_args = [["-fallbackfee=0.0001"], ["-fallbackfee=0.0001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def wallet_rpc(self, node, name):
        """Wallet RPC proxy with a 180 s client timeout for multi-input SLH-DSA signing under coverage or load."""
        if node.use_cli:
            return node.get_wallet_rpc(name)
        return node.create_new_rpc_connection(client_timeout=180 * self.options.timeout_factor).auth_service_proxy_instance / f"wallet/{name}"

    def make_wallet(self, node, name, **kwargs):
        node.createwallet(wallet_name=name, **kwargs)
        return self.wallet_rpc(node, name)

    def mine_coinbases(self, wallet, count, block_wallet=None):
        addr = wallet.getnewaddress()
        self.generatetoaddress(self.nodes[0], count, addr)
        if block_wallet is not None:
            self.generatetoaddress(self.nodes[0], 100, block_wallet.getnewaddress())
        return addr

    def restore(self, node, backup_path, name):
        node.restorewallet(name, str(backup_path))
        return self.wallet_rpc(node, name)

    def run_test(self):
        node = self.nodes[0]
        assert "consolidatecoins" in node.help()
        for command in ("sendtoaddress", "sendmany", "send", "sendall", "walletcreatefundedpsbt", "fundrawtransaction", "getbalances"):
            assert "consolidatecoins" in node.help(command), command
        payee_node = self.nodes[1]
        payee = payee_node.createwallet(wallet_name="payee") and payee_node.get_wallet_rpc("payee")
        pay_addr = payee.getnewaddress()

        # Pre-mine both wallets below height 100 (50-MNH subsidy), then mature both in one 100-block run.
        self.generatetoaddress(node, 48, self.make_wallet(node, "own_a").getnewaddress())
        self.generatetoaddress(node, 49, self.make_wallet(node, "single").getnewaddress())
        self.generatetoaddress(node, 100, payee.getnewaddress())

        self.test_six_rpcs_and_boundaries(node, pay_addr)
        self.test_negative_errors_and_eligibility(node, pay_addr)
        self.test_single_coin(node, pay_addr)
        self.test_consolidate_dust_output(node, payee, pay_addr)
        self.test_consolidate_fixtures_and_dry_run(node, pay_addr)
        self.test_consolidate_ownership_matrix(node, payee)
        self.test_upstream_regtest_leg()

    def test_six_rpcs_and_boundaries(self, node, pay_addr):
        self.log.info("60 coinbases: all six send RPCs (+ PSBT modes) report maxsendable on mnhregtest")
        w = self.make_wallet(node, "w60")
        self.mine_coinbases(w, 60, self.nodes[1].get_wallet_rpc("payee"))
        x = w.getbalances()["mine"]["maxsendable"]
        target = 2 * x
        assert x > 100 and target < w.getbalance(), (x, w.getbalance())
        msg = mnh_weight_msg(x)
        raw_target = w.createrawtransaction([], {pay_addr: target})

        assert_rpc_exact(RPC_WALLET_INSUFFICIENT_FUNDS, msg, w.sendtoaddress, pay_addr, target)
        assert_rpc_exact(RPC_WALLET_INSUFFICIENT_FUNDS, msg, w.sendmany, "", {pay_addr: target})
        assert_rpc_exact(RPC_WALLET_ERROR, msg, w.send, [{pay_addr: target}])
        assert_rpc_exact(RPC_WALLET_ERROR, msg, w.send, [{pay_addr: target}], options={"psbt": True})
        assert_rpc_exact(RPC_WALLET_ERROR, msg, w.sendall, [pay_addr])
        assert_rpc_exact(RPC_WALLET_ERROR, msg, w.sendall, [pay_addr], options={"psbt": True})
        assert_rpc_exact(RPC_WALLET_ERROR, msg, w.walletcreatefundedpsbt, [], [{pay_addr: target}])
        assert_rpc_exact(RPC_WALLET_ERROR, msg, w.fundrawtransaction, raw_target)

        self.log.info("Backup-restored boundary: non-broadcasting failure cases first, broadcasting sends last")
        backup = node.datadir_path / "w60.bak"
        w.backupwallet(str(backup))

        # Failure cases broadcast nothing, so the shared seed's UTXOs stay unspent in the mempool for each restore.
        w_over = self.restore(node, backup, "w60_over")
        assert_rpc_exact(RPC_WALLET_INSUFFICIENT_FUNDS, msg, w_over.sendtoaddress, pay_addr, x + SAT)
        node.unloadwallet("w60_over")

        self.log.info("Custom fee rate: reports its own X, different from default maxsendable")
        w_fee = self.restore(node, backup, "w60_fee")
        assert_equal(w_fee.getbalances()["mine"]["maxsendable"], x)
        try:
            w_fee.sendtoaddress(pay_addr, target, fee_rate=20)
            raise AssertionError("send above maxsendable at 20 sat/vB unexpectedly succeeded")
        except JSONRPCException as exc:
            assert_equal(exc.error["code"], RPC_WALLET_INSUFFICIENT_FUNDS)
            x20_msg = exc.error["message"]
        assert x20_msg.startswith("Amount needs more inputs than fit in one transaction. The most this wallet can send now in one transaction is "), x20_msg
        x20 = Decimal(x20_msg.split("transaction is ", 1)[1].split(" MNH.", 1)[0])
        assert x20 < x, (x20, x)
        assert_equal(x20_msg, mnh_weight_msg(x20))

        self.log.info("Exact equality at the selection weight limit: budget == inputs + overhead succeeds, 1 WU less fails")
        w_eq = self.restore(node, backup, "w60_eq")
        # Coin selection weighs each input as input_bytes * 4 (rounded up to vbytes). Measure a 1-input P2MR spend
        # to get input_bytes, then max_tx_weight == 54*4 + k*input_bytes*4 gives exact equality in ChooseSelectionResult.
        u0 = w_eq.listunspent()[0]
        probe = w_eq.send(
            [{pay_addr: u0["amount"]}],
            fee_rate=FEE_RATE,
            options={
                "inputs": [{"txid": u0["txid"], "vout": u0["vout"]}],
                "add_inputs": False,
                "add_to_wallet": False,
                "subtract_fee_from_outputs": [0],
            },
        )
        raw_in_weight = node.decoderawtransaction(probe["hex"])["weight"] - 214
        in_vbytes = (raw_in_weight + 3) // 4
        built = w_eq.send([{pay_addr: x}], options={"add_to_wallet": False})
        k = len(node.decoderawtransaction(built["hex"])["vin"])
        budget = 54 * 4 + k * in_vbytes * 4
        exact = w_eq.send([{pay_addr: x}], options={"add_to_wallet": False, "max_tx_weight": budget})
        assert_equal(exact["complete"], True)
        assert_equal(len(node.decoderawtransaction(exact["hex"])["vin"]), k)
        assert_rpc_exact(RPC_WALLET_ERROR, mnh_weight_msg(x), w_eq.send, [{pay_addr: x + SAT}],
                         options={"add_to_wallet": False, "max_tx_weight": budget})
        limit_options = {"add_to_wallet": False, "max_tx_weight": budget - 1}
        try:
            w_eq.send([{pay_addr: x}], options=limit_options)
            raise AssertionError("send above reduced weight limit unexpectedly succeeded")
        except JSONRPCException as exc:
            assert_equal(exc.error["code"], RPC_WALLET_ERROR)
            limit_msg = exc.error["message"]
        x_limit = Decimal(limit_msg.split("transaction is ", 1)[1].split(" MNH.", 1)[0])
        assert_equal(limit_msg, mnh_weight_msg(x_limit))
        assert_equal(w_eq.send([{pay_addr: x_limit}], options=limit_options)["complete"], True)
        assert_rpc_exact(RPC_WALLET_ERROR, limit_msg, w_eq.send, [{pay_addr: x_limit + SAT}], options=limit_options)
        subtract_options = {**limit_options, "subtract_fee_from_outputs": [0]}
        try:
            w_eq.send([{pay_addr: target}], options=subtract_options)
            raise AssertionError("subtract-fee send above reduced weight limit unexpectedly succeeded")
        except JSONRPCException as exc:
            assert_equal(exc.error["code"], RPC_WALLET_ERROR)
            subtract_msg = exc.error["message"]
        x_subtract = Decimal(subtract_msg.split("transaction is ", 1)[1].split(" MNH.", 1)[0])
        assert_equal(subtract_msg, mnh_weight_msg(x_subtract))
        assert_equal(w_eq.send([{pay_addr: x_subtract}], options=subtract_options)["complete"], True)
        assert_rpc_exact(RPC_WALLET_ERROR, subtract_msg, w_eq.send, [{pay_addr: x_subtract + SAT}], options=subtract_options)
        node.unloadwallet("w60_eq")

        # Signed success without broadcasting keeps the shared seed's UTXOs unspent for the final restore.
        sent20 = w_fee.send([{pay_addr: x20}], fee_rate=20, options={"add_to_wallet": False})
        assert_equal(sent20["complete"], True)
        raw20 = node.decoderawtransaction(sent20["hex"])
        assert len(raw20["vin"]) >= N
        node.unloadwallet("w60_fee")

        # The broadcasting success case runs last so its mempool spend cannot touch a later restore of the same seed.
        w_ok = self.restore(node, backup, "w60_ok")
        txid = w_ok.sendtoaddress(pay_addr, x)
        raw_ok = node.getrawtransaction(txid, True)
        assert len(raw_ok["vin"]) >= N
        assert raw_ok["weight"] <= MAX_STANDARD_TX_WEIGHT
        assert_equal(len(raw_ok["vout"]), 1)
        assert int(w_ok.gettransaction(txid)["fee"] * 10**8) < 0
        node.unloadwallet("w60_ok")

    def test_negative_errors_and_eligibility(self, node, pay_addr):
        self.log.info("Insufficient funds, fee, dust and invalid fee rate keep upstream codes and texts on mnhregtest")
        w_small = self.make_wallet(node, "small")
        self.mine_coinbases(w_small, 2)
        assert_rpc_exact(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds", w_small.sendtoaddress, pay_addr, 2000)
        assert_rpc_exact(RPC_WALLET_ERROR, "Insufficient funds", w_small.send, [{pay_addr: 2000}])

        w_dust = self.make_wallet(node, "dustsend")
        self.mine_coinbases(w_dust, 1)
        assert_rpc_exact(RPC_WALLET_INSUFFICIENT_FUNDS, "Transaction amount too small", w_dust.sendtoaddress, pay_addr, 0.000001)
        assert_rpc_exact(RPC_WALLET_ERROR, "Transaction amount too small", w_dust.send, [{pay_addr: 0.000001}])

        w_all = self.make_wallet(node, "allcoins")
        self.mine_coinbases(w_all, 3, self.nodes[1].get_wallet_rpc("payee"))
        full_balance = w_all.getbalance()
        assert full_balance > 0
        try:
            w_all.sendtoaddress(pay_addr, full_balance)
            raise AssertionError("sending full balance without fee unexpectedly succeeded")
        except JSONRPCException as exc:
            assert_equal(exc.error["code"], RPC_WALLET_INSUFFICIENT_FUNDS)
            assert exc.error["message"].startswith("The total exceeds your balance when the "), exc.error["message"]

        assert_raises_rpc_error(RPC_WALLET_INSUFFICIENT_FUNDS, "Fee rate (0.000 stone/vB) is lower than the minimum fee rate setting", w_all.sendtoaddress, pay_addr, 1, fee_rate=0)
        assert_raises_rpc_error(RPC_TYPE_ERROR, "Amount out of range", w_all.sendtoaddress, pay_addr, 1, fee_rate=-1)
        assert_rpc_exact(RPC_INVALID_PARAMETER, "Specify estimate_mode", w_all.send, [{pay_addr: 1}], conf_target=6, fee_rate=1)
        assert_rpc_exact(
            RPC_INVALID_PARAMETER,
            "Cannot specify both conf_target and fee_rate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.",
            w_all.send,
            [{pay_addr: 1}],
            conf_target=6,
            estimate_mode="economical",
            fee_rate=1,
        )
        for rpc in (
            lambda **kw: w_all.consolidatecoins(**kw),
        ):
            assert_raises_rpc_error(RPC_TYPE_ERROR, "Amount out of range", rpc, fee_rate=-1)

        self.log.info("Locked, immature and unconfirmed coins are excluded from maxsendable and consolidatecoins")
        w_el = self.make_wallet(node, "elig")
        self.mine_coinbases(w_el, 1, self.nodes[1].get_wallet_rpc("payee"))
        assert w_el.getbalances()["mine"]["maxsendable"] > 0
        utxo = w_el.listunspent()[0]
        # One immature coinbase, one locked coin and one unconfirmed inbound coin leave nothing eligible.
        self.generatetoaddress(node, 1, w_el.getnewaddress())
        w_el.lockunspent(False, [{"txid": utxo["txid"], "vout": utxo["vout"]}])
        self.nodes[1].get_wallet_rpc("payee").sendtoaddress(w_el.getnewaddress(), 5, fee_rate=FEE_RATE)
        assert_equal(w_el.getbalances()["mine"]["maxsendable"], Decimal("0"))
        assert_raises_rpc_error(RPC_WALLET_INSUFFICIENT_FUNDS, "consolidatecoins requires at least 2 eligible confirmed coins", w_el.consolidatecoins)
        assert_raises_rpc_error(RPC_WALLET_INSUFFICIENT_FUNDS, "consolidatecoins requires at least 2 eligible confirmed coins", w_el.consolidatecoins, dry_run=True)

        self.log.info("Externally signed P2MR input: funded into a PSBT and signed with signrawtransactionwithkey")
        ext_key = node.createslhdsakey()
        ext_block = self.generatetoaddress(node, 1, ext_key["address"])[0]
        self.generatetoaddress(node, 100, self.nodes[1].get_wallet_rpc("payee").getnewaddress())
        ext_cb = node.getblock(ext_block, 3)["tx"][0]
        ext_utxo = {
            "txid": ext_cb["txid"],
            "vout": 0,
            "scriptPubKey": ext_key["scriptPubKey"],
            "amount": ext_cb["vout"][0]["value"],
        }
        w_ext = self.make_wallet(node, "ext")
        self.mine_coinbases(w_ext, 1, self.nodes[1].get_wallet_rpc("payee"))
        ext_desc = node.getdescriptorinfo(f"mr(slh({ext_key['pubkey']}))")["descriptor"]
        psbt_res = w_ext.walletcreatefundedpsbt(
            [{"txid": ext_utxo["txid"], "vout": ext_utxo["vout"]}],
            [{pay_addr: 1}],
            0,
            {"add_inputs": True, "fee_rate": FEE_RATE, "solving_data": {"descriptors": [ext_desc]}},
        )
        decoded_inputs = node.decodepsbt(psbt_res["psbt"])["inputs"]
        assert any(
            inp.get("previous_txid", inp.get("txid")) == ext_utxo["txid"]
            and inp.get("previous_vout", inp.get("vout")) == 0
            for inp in decoded_inputs
        ), decoded_inputs
        raw_tx = w_ext.createrawtransaction([], {pay_addr: 1})
        funded = w_ext.fundrawtransaction(
            raw_tx,
            options={
                "inputs": [{"txid": ext_utxo["txid"], "vout": ext_utxo["vout"]}],
                "add_inputs": True,
                "fee_rate": FEE_RATE,
                "solving_data": {"descriptors": [ext_desc]},
            },
        )
        signed_ext = node.signrawtransactionwithkey(
            funded["hex"],
            [f"slh:{ext_key['seckey']}"],
            [{"txid": ext_utxo["txid"], "vout": 0, "scriptPubKey": ext_utxo["scriptPubKey"], "amount": ext_utxo["amount"]}],
        )
        assert_equal(signed_ext["complete"], False)
        signed_all = w_ext.signrawtransactionwithwallet(signed_ext["hex"])
        assert_equal(signed_all["complete"], True)
        ext_txid = node.sendrawtransaction(signed_all["hex"])
        ext_mined = self.generatetoaddress(node, 1, pay_addr)[0]
        assert any(tx["txid"] == ext_txid for tx in node.getblock(ext_mined, 3)["tx"])

    def test_single_coin(self, node, pay_addr):
        self.log.info("One 2000-MNH coin and 30 coins of 10 MNH pays 1500 MNH with 1 input")
        w = self.wallet_rpc(node, "single")
        coinbases = sorted(w.listunspent(), key=lambda u: (u["txid"], u["vout"]))
        assert_equal(len(coinbases), 49)
        # Level 1 (<= 24 inputs per tx): two 1,045-MNH coins from 21+21 coinbases, and thirty 10-MNH coins from 7.
        halves = []
        for chunk in (coinbases[:21], coinbases[21:42]):
            sent = w.send(
                [{w.getnewaddress(): 1045}],
                fee_rate=FEE_RATE,
                options={"inputs": [{"txid": c["txid"], "vout": c["vout"]} for c in chunk], "add_inputs": False},
            )
            raw = node.getrawtransaction(sent["txid"], True)
            vout = next(o["n"] for o in raw["vout"] if o["value"] == 1045)
            halves.append({"txid": sent["txid"], "vout": vout})
        w.send(
            [{w.getnewaddress(): 10} for _ in range(30)],
            fee_rate=FEE_RATE,
            options={"inputs": [{"txid": c["txid"], "vout": c["vout"]} for c in coinbases[42:]], "add_inputs": False},
        )
        self.generatetoaddress(node, 1, self.nodes[1].get_wallet_rpc("payee").getnewaddress())
        # Level 2: combine the two 1,045-MNH coins (2 inputs) into one 2,000-MNH coin.
        big = w.send(
            [{w.getnewaddress(): 2000}],
            fee_rate=FEE_RATE,
            options={"inputs": halves, "add_inputs": False},
        )["txid"]
        self.generatetoaddress(node, 1, self.nodes[1].get_wallet_rpc("payee").getnewaddress())
        big_utxo = next(u for u in w.listunspent() if u["txid"] == big and u["amount"] == 2000)
        paid = w.send([{pay_addr: 1500}], fee_rate=FEE_RATE)
        raw = node.getrawtransaction(paid["txid"], True)
        assert_equal(len(raw["vin"]), 1)
        assert_equal(raw["vin"][0]["txid"], big_utxo["txid"])

    def test_consolidate_dust_output(self, node, payee, pay_addr):
        wallet = self.make_wallet(node, "dust_consolidation")
        for _ in range(2):
            payee.sendtoaddress(wallet.getnewaddress(), Decimal("0.00012465"), fee_rate=FEE_RATE)
        self.sync_mempools()
        self.generatetoaddress(node, 1, pay_addr)
        for dry_run in (True, False):
            assert_rpc_exact(RPC_WALLET_ERROR, "consolidated 0 transactions (), then failed: Transaction amount too small",
                             wallet.consolidatecoins, dry_run=dry_run, fee_rate=2)

    def test_consolidate_fixtures_and_dry_run(self, node, pay_addr):
        self.log.info("consolidatecoins group fixtures as a function of N on restored backups")
        base = self.make_wallet(node, "cbase")
        self.mine_coinbases(base, 2 * N + 2, self.nodes[1].get_wallet_rpc("payee"))
        # One uneconomic coin (12465 sat) to be skipped and counted
        base.sendtoaddress(base.getnewaddress(), Decimal("0.00012465"), fee_rate=FEE_RATE)
        self.generatetoaddress(node, 1, pay_addr)
        backup = node.datadir_path / "cbase.bak"
        base.backupwallet(str(backup))

        cases = [
            (N, 1, 1, N, 0),
            (N + 1, 1, 1, N, 1),
            (2 * N, 1, 1, N, N),
            (2 * N, 2, 2, 2 * N, 0),
            (2 * N + 1, 3, 2, 2 * N, 1),
        ]
        for idx, (coins, max_tx, want_txs, want_inputs, want_left) in enumerate(cases):
            # Give each case its own wallet holding `coins` mature 50-MNH coinbases and the uneconomic coin
            src = self.make_wallet(node, f"csrc{idx}")
            self.mine_coinbases(src, coins, self.nodes[1].get_wallet_rpc("payee"))
            src.sendtoaddress(src.getnewaddress(), Decimal("0.00012465"), fee_rate=FEE_RATE)
            self.generatetoaddress(node, 1, pay_addr)
            case_backup = node.datadir_path / f"csrc{idx}.bak"
            src.backupwallet(str(case_backup))

            dry_w = self.restore(node, case_backup, f"cdry{idx}")
            kp_before = dry_w.getwalletinfo()["keypoolsize"]
            locks_before = dry_w.listlockunspent()
            mempool_before = list(node.getrawmempool())
            dry = dry_w.consolidatecoins(True, max_tx)
            assert_equal(dry["txids"], [])
            assert_equal(dry["inputs"], want_inputs)
            assert_equal(dry["skipped"], 1)
            assert dry["fee"] > 0
            assert dry["outputs_value"] > 0
            assert_equal(dry_w.getwalletinfo()["keypoolsize"], kp_before)
            assert_equal(dry_w.listlockunspent(), locks_before)
            assert_equal(node.getrawmempool(), mempool_before)
            if idx == 0:
                cli_dry = node.cli(f"-rpcwallet=cdry{idx}").consolidatecoins(
                    dry_run=True, max_transactions=1, fee_rate=FEE_RATE
                )
                assert_equal(cli_dry["txids"], [])
                assert_equal(cli_dry["inputs"], N)
                assert_equal(cli_dry["skipped"], 1)
                assert_equal(node.getrawmempool(), mempool_before)

            real_w = self.restore(node, case_backup, f"creal{idx}")
            eligible = sorted(
                (u["amount"], u["txid"], u["vout"]) for u in real_w.listunspent() if u["amount"] > Decimal("0.0002")
            )
            expected_first = sorted((txid, vout) for _, txid, vout in eligible[:N])
            res = real_w.consolidatecoins(max_transactions=max_tx)
            assert_equal(len(res["txids"]), want_txs)
            assert_equal(res["inputs"], want_inputs)
            assert_equal(res["skipped"], 1)
            first_tx = node.getrawtransaction(res["txids"][0], True)
            assert_equal(sorted((vin["txid"], vin["vout"]) for vin in first_tx["vin"]), expected_first)
            total_fee = Decimal(0)
            total_out = Decimal(0)
            for txid in res["txids"]:
                raw = node.getrawtransaction(txid, True)
                assert 2 <= len(raw["vin"]) <= N
                assert_equal(len(raw["vout"]), 1)
                total_fee += abs(real_w.gettransaction(txid)["fee"])
                total_out += raw["vout"][0]["value"]
                for vin in raw["vin"]:
                    assert real_w.gettransaction(vin["txid"])["confirmations"] >= 1
            assert_equal(res["fee"], total_fee)
            assert_equal(res["outputs_value"], total_out)
            remaining = [u for u in real_w.listunspent() if u["amount"] > Decimal("0.0002")]
            assert_equal(len(remaining), want_left)
            self.generatetoaddress(node, 1, pay_addr)

        w_bad = self.restore(node, backup, "cbad")
        for bad_max in (0, 101):
            assert_raises_rpc_error(RPC_INVALID_PARAMETER, "max_transactions must be between 1 and 100", w_bad.consolidatecoins, max_transactions=bad_max)
        assert_raises_rpc_error(RPC_TYPE_ERROR, "Amount out of range", w_bad.consolidatecoins, fee_rate=-1)

        self.log.info("consolidatecoins error cases: 0 coins, 1 coin, locked wallet, private keys disabled")
        w0 = self.make_wallet(node, "c0")
        assert_raises_rpc_error(RPC_WALLET_INSUFFICIENT_FUNDS, "consolidatecoins requires at least 2 eligible confirmed coins", w0.consolidatecoins)
        w1 = self.make_wallet(node, "c1")
        self.mine_coinbases(w1, 1)
        assert_raises_rpc_error(RPC_WALLET_INSUFFICIENT_FUNDS, "consolidatecoins requires at least 2 eligible confirmed coins", w1.consolidatecoins)

        wl = self.make_wallet(node, "clocked")
        self.mine_coinbases(wl, 2)
        wl.encryptwallet("pass")
        assert_raises_rpc_error(RPC_WALLET_UNLOCK_NEEDED, "Please enter the wallet passphrase", wl.consolidatecoins)

        wo = self.make_wallet(node, "cwatch", disable_private_keys=True)
        foreign = node.createslhdsakey()
        desc = node.getdescriptorinfo(f"mr(slh({foreign['pubkey']}))")["descriptor"]
        assert_equal(wo.importdescriptors([{"desc": desc, "timestamp": "now"}])[0]["success"], True)
        self.nodes[1].get_wallet_rpc("payee").sendtoaddress(foreign["address"], 1, fee_rate=FEE_RATE)
        self.sync_mempools()
        self.generatetoaddress(node, 1, pay_addr)
        watched = wo.listunspent()
        assert_equal(len(watched), 1)
        assert_equal(wo.getwalletinfo()["private_keys_enabled"], False)
        assert_rpc_exact(RPC_WALLET_ERROR, "Error: Private keys are disabled for this wallet", wo.consolidatecoins)

    def test_consolidate_ownership_matrix(self, node, payee):
        self.log.info("consolidatecoins max_transactions=3, ownership matrix, then 2000 MNH sends as one tx after 1 block")
        wa = self.wallet_rpc(node, "own_a")
        wb = self.make_wallet(node, "own_b")
        self.mine_coinbases(wb, 2, payee)
        # Split the 48 pre-mined 50-MNH coinbases into 3*N confirmed coins of 33 MNH (3 splits of 23 outputs).
        coinbases = sorted(wa.listunspent(), key=lambda u: (u["txid"], u["vout"]))
        assert_equal(len(coinbases), 48)
        for i in range(3):
            chunk = coinbases[16 * i : 16 * (i + 1)]
            wa.send(
                [{wa.getnewaddress(): 33} for _ in range(N)],
                fee_rate=FEE_RATE,
                options={"inputs": [{"txid": c["txid"], "vout": c["vout"]} for c in chunk], "add_inputs": False},
            )
        self.generatetoaddress(node, 1, payee.getnewaddress())
        small = [u for u in wa.listunspent() if u["amount"] == 33]
        assert_equal(len(small), 3 * N)
        a_utxos = {(u["txid"], u["vout"]) for u in wa.listunspent()}
        b_utxos = {(u["txid"], u["vout"]) for u in wb.listunspent()}
        assert a_utxos and b_utxos and a_utxos.isdisjoint(b_utxos)

        b_res = wb.consolidatecoins()
        assert_equal(len(b_res["txids"]), 1)
        for txid in b_res["txids"]:
            raw = node.getrawtransaction(txid, True)
            selected = {(vin["txid"], vin["vout"]) for vin in raw["vin"]}
            assert len(selected) >= 2 and selected <= b_utxos, selected - b_utxos
            assert selected.isdisjoint(a_utxos), selected & a_utxos
        self.generatetoaddress(node, 1, payee.getnewaddress())

        res = wa.consolidatecoins(max_transactions=3)
        assert_equal(len(res["txids"]), 3)
        assert_equal(res["inputs"], 3 * N)
        assert_equal(sorted(node.getrawmempool()), sorted(res["txids"]))
        for txid in res["txids"]:
            raw = node.getrawtransaction(txid, True)
            assert_equal(len(raw["vin"]), N)
            selected = {(vin["txid"], vin["vout"]) for vin in raw["vin"]}
            assert selected <= a_utxos, selected - a_utxos
            assert selected.isdisjoint(b_utxos), selected & b_utxos
            assert_equal(len(raw["vout"]), 1)
            out_addr = raw["vout"][0]["scriptPubKey"]["address"]
            assert_equal(wa.getaddressinfo(out_addr)["ismine"], True)
            assert_equal(wb.getaddressinfo(out_addr)["ismine"], False)
            assert any(u["txid"] == txid and u["vout"] == 0 for u in wa.listunspent(0))
            assert not any(u["txid"] == txid for u in wb.listunspent(0))
            assert_equal((txid, 0) in b_utxos, False)
            assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", wb.gettransaction, txid)

        self.generatetoaddress(node, 1, payee.getnewaddress())
        assert_equal(node.getrawmempool(), [])
        sent = wa.sendtoaddress(payee.getnewaddress(), 2000, verbose=True)
        raw_sent = node.getrawtransaction(sent["txid"], True)
        assert 2 <= len(raw_sent["vin"]) <= 3
        assert_equal(len(raw_sent["vout"]), 2)

        self.log.info("consolidatecoins with no arguments and disabled fallback fee maps WALLET_ERROR (-4)")
        self.restart_node(0, extra_args=["-fallbackfee=0"])
        self.connect_nodes(0, 1)
        w_nofb = self.make_wallet(node, "nofallback")
        assert_rpc_exact(
            RPC_WALLET_ERROR,
            "Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee.",
            w_nofb.consolidatecoins,
            dry_run=False,
        )

    def start_regtest_node(self):
        index = len(self.nodes)
        initialize_datadir(self.options.tmpdir, index, "regtest", self.disable_autoconnect)
        regtest = TestNode(
            index,
            get_datadir_path(self.options.tmpdir, index),
            chain="regtest",
            rpchost=None,
            timewait=self.rpc_timeout,
            timeout_factor=self.options.timeout_factor,
            binaries=self.get_binaries(),
            coverage_dir=self.options.coveragedir,
            cwd=self.options.tmpdir,
            extra_args=["-fallbackfee=0.0001", "-addresstype=legacy"],
            uses_wallet=True,
        )
        regtest.start()
        regtest.wait_for_rpc_connection()
        self.nodes.append(regtest)
        return regtest

    def test_upstream_regtest_leg(self):
        self.log.info("Upstream -regtest leg: no maxsendable, consolidatecoins refused, upstream codes/texts/selection")
        reg = self.start_regtest_node()

        def mine(n, a):
            return self.generatetoaddress(reg, n, a, sync_fun=lambda: None)

        w = reg.get_wallet_rpc(reg.createwallet(wallet_name="up")["name"])
        addr = w.getnewaddress()
        mine(125, addr)
        coinbases = w.listunspent()[:25]
        # 25 coinbases * 29 outputs of 1.7 BTC = 725 coins of 1.7 BTC (1232.5 BTC total)
        for cb in coinbases:
            w.send(
                [{w.getnewaddress(): 1.7} for _ in range(29)],
                fee_rate=FEE_RATE,
                options={"inputs": [{"txid": cb["txid"], "vout": cb["vout"]}], "add_inputs": False},
            )
        mine(1, addr)
        assert len(w.listunspent()) >= 700
        assert "maxsendable" not in w.getbalances()["mine"]
        assert_rpc_exact(RPC_METHOD_NOT_FOUND, "Method not found", w.consolidatecoins)

        # 725 P2PKH inputs of 1.7 BTC = 1232.5 BTC; sending 1200 BTC needs > 700 inputs (103,600+ vB > 100,000 vB)
        raw_big = w.createrawtransaction([], {addr: 1200})
        assert_rpc_exact(RPC_WALLET_INSUFFICIENT_FUNDS, UPSTREAM_WEIGHT_MSG, w.sendtoaddress, addr, 1200)
        assert_rpc_exact(RPC_WALLET_INSUFFICIENT_FUNDS, UPSTREAM_WEIGHT_MSG, w.sendmany, "", {addr: 1200})
        assert_rpc_exact(RPC_WALLET_ERROR, UPSTREAM_WEIGHT_MSG, w.send, [{addr: 1200}])
        assert_rpc_exact(RPC_WALLET_ERROR, UPSTREAM_WEIGHT_MSG, w.send, [{addr: 1200}], options={"psbt": True})
        assert_rpc_exact(RPC_WALLET_ERROR, "Transaction too large.", w.sendall, [addr])
        assert_rpc_exact(RPC_WALLET_ERROR, "Transaction too large.", w.sendall, [addr], options={"psbt": True})
        assert_rpc_exact(RPC_WALLET_ERROR, UPSTREAM_WEIGHT_MSG, w.walletcreatefundedpsbt, [], [{addr: 1200}])
        assert_rpc_exact(RPC_WALLET_ERROR, UPSTREAM_WEIGHT_MSG, w.fundrawtransaction, raw_big)

        # Upstream selection: the changeless pair beats the single large coin on waste.
        w2 = reg.get_wallet_rpc(reg.createwallet(wallet_name="up2")["name"])
        # MNH-8.8's wiring fixture uses P2WPKH (68-vB inputs, 31-byte outputs), where the changeless pair
        # (900,640 effective sat vs 900,420 target, waste 220) beats the single 0.03-BTC coin (waste 990).
        w2_addr = w2.getnewaddress("", "bech32")
        mine(3, w2.getnewaddress("", "bech32"))
        mine(100, addr)
        cbs = w2.listunspent()[:3]
        w2.send(
            [
                {w2.getnewaddress("", "bech32"): Decimal("0.00451")},
                {w2.getnewaddress("", "bech32"): Decimal("0.00451")},
                {w2.getnewaddress("", "bech32"): 0.03},
            ],
            fee_rate=FEE_RATE,
            options={"inputs": [{"txid": c["txid"], "vout": c["vout"]} for c in cbs], "add_inputs": False},
        )
        mine(1, addr)
        vals = sorted(u["amount"] for u in w2.listunspent() if u["amount"] < 1)
        assert_equal(vals, [Decimal("0.00451"), Decimal("0.00451"), Decimal("0.03")])
        res = w2.send([{w2_addr: Decimal("0.009")}], fee_rate=FEE_RATE)
        raw = reg.getrawtransaction(res["txid"], True)
        assert_equal(len(raw["vin"]), 2)


if __name__ == "__main__":
    WalletMenhirConsolidateTest(__file__).main()

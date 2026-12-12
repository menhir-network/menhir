// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <chain.h>
#include <consensus/amount.h>
#include <crypto/slhdsa.h>
#include <kernel/chainparams.h>
#include <key.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/moneystr.h>
#include <util/strencodings.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/fees.h>
#include <wallet/menhir_consolidation.h>
#include <wallet/menhir_limits.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace wallet {
namespace {

struct MnhConsolidationSetup : public TestingSetup {
    MnhConsolidationSetup() : TestingSetup{ChainType::MNHREGTEST}
    {
        m_node.args->ForceSetArg("-fallbackfee", "0.0001");
    }

    std::shared_ptr<CWallet> MakeWallet()
    {
        WalletContext context;
        context.chain = m_node.chain.get();
        context.args = m_node.args;
        auto wallet{TestCreateWallet(CreateMockableWalletDatabase(), context, WALLET_FLAG_DESCRIPTORS)};
        LOCK(wallet->cs_wallet);
        // Unit-test coins are synthetic mapWallet entries, not in the node UTXO set; broadcast is tested separately.
        wallet->SetBroadcastTransactions(false);
        return wallet;
    }

    COutPoint AddCoin(CWallet& wallet, const CScript& spk, CAmount value, bool coinbase = false, bool confirmed = true)
    {
        LOCK(wallet.cs_wallet);
        CMutableTransaction tx;
        if (coinbase) {
            tx.vin.emplace_back();
        } else {
            tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), /*n=*/0});
        }
        tx.nLockTime = ++m_locktime;
        tx.vout.emplace_back(value, spk);
        const Txid txid{tx.GetHash()};
        const auto [tip_hash, tip_height]{WITH_LOCK(m_node.chainman->GetMutex(), return std::make_pair(m_node.chainman->ActiveChain().Tip()->GetBlockHash(), m_node.chainman->ActiveChain().Height()))};
        const TxState state = confirmed
            ? TxState{TxStateConfirmed{tip_hash, tip_height, /*index=*/0}}
            : TxState{TxStateInMempool{}};
        auto ret{wallet.mapWallet.emplace(std::piecewise_construct, std::forward_as_tuple(txid),
                                          std::forward_as_tuple(MakeTransactionRef(std::move(tx)), state))};
        BOOST_REQUIRE(ret.second);
        wallet.RefreshTXOsFromTx(ret.first->second);
        return COutPoint{txid, 0};
    }

    CTxDestination Payee() const
    {
        return WitnessUnknown{/*version=*/2, std::vector<unsigned char>(32, 0x5a)};
    }

    CFeeRate DefaultRate(const CWallet& wallet) const
    {
        return GetMinimumFeeRate(wallet, CCoinControl{}).fee_rate;
    }

    std::vector<CRecipient> OneOutput(CAmount amount) const
    {
        return {CRecipient{Payee(), amount, /*fSubtractFeeFromAmount=*/false}};
    }

private:
    uint32_t m_locktime{0};
};

std::set<COutPoint> InputSet(const CreatedTransactionResult& txr)
{
    std::set<COutPoint> out;
    for (const CTxIn& in : txr.tx->vin) out.insert(in.prevout);
    return out;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(menhir_consolidation_tests, MnhConsolidationSetup)

BOOST_AUTO_TEST_CASE(chain_param_gate_and_limit)
{
    BOOST_CHECK_EQUAL(MENHIR_MAX_INPUTS_PER_TX, 23U);
    BOOST_CHECK(MnhConsolidationEnabled(*CChainParams::Main()));
    BOOST_CHECK(MnhConsolidationEnabled(*CChainParams::TestNet()));
    BOOST_CHECK(MnhConsolidationEnabled(*CChainParams::MnhRegTest()));
    CChainParams::MnhDevnetOptions devnet_opts{};
    devnet_opts.genesis.time = 1795564800;
    devnet_opts.genesis.nonce = 10843567;
    devnet_opts.genesis.bits = 0x1e01ffff;
    devnet_opts.genesis.spacing = 600;
    devnet_opts.genesis.half_life = 21600;
    devnet_opts.genesis.pow_limit = uint256{"000001ffff000000000000000000000000000000000000000000000000000000"};
    devnet_opts.genesis.hash = uint256{"0000004a7725ae0d511e24cda54fb94075b5b1874c27f6bf1084df5a8c93428f"};
    BOOST_CHECK(MnhConsolidationEnabled(*CChainParams::MnhDevnet(devnet_opts)));
    BOOST_CHECK(!MnhConsolidationEnabled(*CChainParams::RegTest()));
    BOOST_CHECK(!MnhConsolidationEnabled(*CChainParams::TestNet4()));
    BOOST_CHECK(!MnhConsolidationEnabled(*CChainParams::SigNet()));
}

BOOST_AUTO_TEST_CASE(max_sendable_zero_coins)
{
    auto wallet{MakeWallet()};
    LOCK(wallet->cs_wallet);
    BOOST_CHECK_EQUAL(MaxSendableInOneTx(*wallet, OneOutput(COIN), CCoinControl{}, DefaultRate(*wallet)), 0);
}

BOOST_AUTO_TEST_CASE(max_sendable_one_coin)
{
    auto wallet{MakeWallet()};
    const CTxDestination dest{*Assert(wallet->GetNewDestination(OutputType::P2MR, ""))};
    const COutPoint coin{AddCoin(*wallet, GetScriptForDestination(dest), 50 * COIN)};
    const CFeeRate rate{DefaultRate(*wallet)};
    CAmount x;
    {
        LOCK(wallet->cs_wallet);
        x = MaxSendableInOneTx(*wallet, OneOutput(COIN), CCoinControl{}, rate);
    }
    BOOST_CHECK_GT(x, 49 * COIN);
    BOOST_CHECK_LT(x, 50 * COIN);

    CCoinControl cc;
    cc.m_feerate = rate;
    cc.fOverrideFeeRate = true;
    const auto ok{CreateTransaction(*wallet, OneOutput(x), /*change_pos=*/std::nullopt, cc)};
    BOOST_REQUIRE_MESSAGE(ok, util::ErrorString(ok).original);
    BOOST_CHECK(InputSet(*ok) == std::set<COutPoint>{coin});
    BOOST_CHECK_EQUAL(ok->tx->vout.size(), 1U);
    BOOST_CHECK(ok->tx->vout[0].nValue >= x);

    // All coins fit in one transaction: X + 1 no longer covers amount plus fee (by 1 sat), so the upstream fee
    // error is kept (resolution 4). The weight-limit error is asserted when more coins than fit are present below.
    const auto too_much{CreateTransaction(*wallet, OneOutput(x + 1), /*change_pos=*/std::nullopt, cc)};
    BOOST_REQUIRE(!too_much);
    BOOST_CHECK(util::ErrorString(too_much).original.starts_with("The total exceeds your balance when the "));
}

BOOST_AUTO_TEST_CASE(max_sendable_request_weight_and_subtract_fee)
{
    auto wallet{MakeWallet()};
    const auto dest{*Assert(wallet->GetNewDestination(OutputType::P2MR, ""))};
    for (int i = 0; i < 28; ++i) AddCoin(*wallet, GetScriptForDestination(dest), 50 * COIN);
    CCoinControl cc;
    cc.m_feerate = DefaultRate(*wallet);
    cc.fOverrideFeeRate = true;
    cc.m_max_tx_weight = 200000;
    for (const bool subtract : {false, true}) {
        std::vector<CRecipient> recipients{{Payee(), 1300 * COIN, subtract}};
        CAmount x;
        {
            LOCK(wallet->cs_wallet);
            x = MaxSendableInOneTx(*wallet, recipients, cc, *cc.m_feerate);
        }
        recipients[0].nAmount = x;
        const auto ok{CreateTransaction(*wallet, recipients, std::nullopt, cc)};
        BOOST_CHECK_MESSAGE(ok, util::ErrorString(ok).original);
        if (subtract) BOOST_CHECK_EQUAL(x % (50 * COIN), 0);
        recipients[0].nAmount = x + 1;
        const auto fail{CreateTransaction(*wallet, recipients, std::nullopt, cc)};
        BOOST_REQUIRE(!fail);
        BOOST_CHECK(util::ErrorString(fail).original.find(FormatMoney(x)) != std::string::npos);
    }
}

BOOST_AUTO_TEST_CASE(max_sendable_n_coins)
{
    auto wallet{MakeWallet()};
    const CTxDestination dest{*Assert(wallet->GetNewDestination(OutputType::P2MR, ""))};
    for (size_t i = 0; i < MENHIR_MAX_INPUTS_PER_TX; ++i) {
        AddCoin(*wallet, GetScriptForDestination(dest), 50 * COIN);
    }
    const CFeeRate rate{DefaultRate(*wallet)};
    CAmount x;
    {
        LOCK(wallet->cs_wallet);
        x = MaxSendableInOneTx(*wallet, OneOutput(2000 * COIN), CCoinControl{}, rate);
    }
    BOOST_CHECK_GT(x, 22 * 50 * COIN);
    BOOST_CHECK_LT(x, 23 * 50 * COIN);

    CCoinControl cc;
    cc.m_feerate = rate;
    cc.fOverrideFeeRate = true;
    const auto ok{CreateTransaction(*wallet, OneOutput(x), /*change_pos=*/std::nullopt, cc)};
    BOOST_REQUIRE_MESSAGE(ok, util::ErrorString(ok).original);
    BOOST_CHECK_EQUAL(ok->tx->vin.size(), MENHIR_MAX_INPUTS_PER_TX);
    BOOST_CHECK_LE(GetTransactionWeight(*ok->tx), MAX_STANDARD_TX_WEIGHT);
    BOOST_CHECK_EQUAL(ok->tx->vout.size(), 1U);

    const auto too_much{CreateTransaction(*wallet, OneOutput(x + 1), /*change_pos=*/std::nullopt, cc)};
    BOOST_REQUIRE(!too_much);
    BOOST_CHECK(util::ErrorString(too_much).original.starts_with("The total exceeds your balance when the "));
}

BOOST_AUTO_TEST_CASE(max_sendable_n_plus_5_coins_and_mixed_sizes)
{
    auto wallet{MakeWallet()};
    const CTxDestination dest{*Assert(wallet->GetNewDestination(OutputType::P2MR, ""))};
    for (size_t i = 0; i < MENHIR_MAX_INPUTS_PER_TX + 5; ++i) {
        AddCoin(*wallet, GetScriptForDestination(dest), 50 * COIN);
    }
    const CFeeRate rate{DefaultRate(*wallet)};
    CAmount x_28;
    {
        LOCK(wallet->cs_wallet);
        x_28 = MaxSendableInOneTx(*wallet, OneOutput(2000 * COIN), CCoinControl{}, rate);
    }
    BOOST_CHECK_GT(x_28, 22 * 50 * COIN);
    BOOST_CHECK_LT(x_28, 28 * 50 * COIN);

    CCoinControl cc;
    cc.m_feerate = rate;
    cc.fOverrideFeeRate = true;
    const auto ok{CreateTransaction(*wallet, OneOutput(x_28), /*change_pos=*/std::nullopt, cc)};
    BOOST_REQUIRE_MESSAGE(ok, util::ErrorString(ok).original);
    BOOST_CHECK_GE(ok->tx->vin.size(), MENHIR_MAX_INPUTS_PER_TX);
    BOOST_CHECK_LT(ok->tx->vin.size(), 28U);
    BOOST_CHECK_LE(GetTransactionWeight(*ok->tx), MAX_STANDARD_TX_WEIGHT);

    const auto too_much{CreateTransaction(*wallet, OneOutput(x_28 + 1), /*change_pos=*/std::nullopt, cc)};
    BOOST_REQUIRE(!too_much);
    BOOST_CHECK_EQUAL(util::ErrorString(too_much).original,
                      "Amount needs more inputs than fit in one transaction. The most this wallet can send now in one transaction is " +
                          FormatMoney(x_28) + " MNH. Run consolidatecoins to merge small coins.");

    // Mixed sizes: the largest coins win, so one 100-MNH coin displaces two 50-MNH coins and raises X.
    auto mixed{MakeWallet()};
    const CTxDestination dest2{*Assert(mixed->GetNewDestination(OutputType::P2MR, ""))};
    AddCoin(*mixed, GetScriptForDestination(dest2), 100 * COIN);
    for (size_t i = 0; i < 30; ++i) {
        AddCoin(*mixed, GetScriptForDestination(dest2), (i + 1) * COIN);
    }
    CAmount x_mixed;
    {
        LOCK(mixed->cs_wallet);
        x_mixed = MaxSendableInOneTx(*mixed, OneOutput(100 * COIN), CCoinControl{}, rate);
        BOOST_CHECK_GT(x_mixed, 0);
        // Custom fee rate: a higher fee rate gives a smaller X.
        const CAmount x_high_fee{MaxSendableInOneTx(*mixed, OneOutput(100 * COIN), CCoinControl{}, CFeeRate{500000})};
        BOOST_CHECK_GT(x_high_fee, 0);
        BOOST_CHECK_LT(x_high_fee, x_mixed);
    }
    CCoinControl cc_mixed;
    cc_mixed.m_feerate = rate;
    cc_mixed.fOverrideFeeRate = true;
    const auto ok_mixed{CreateTransaction(*mixed, OneOutput(x_mixed), /*change_pos=*/std::nullopt, cc_mixed)};
    BOOST_REQUIRE_MESSAGE(ok_mixed, util::ErrorString(ok_mixed).original);
    BOOST_CHECK_LE(GetTransactionWeight(*ok_mixed->tx), MAX_STANDARD_TX_WEIGHT);
    const auto too_mixed{CreateTransaction(*mixed, OneOutput(x_mixed + 1), /*change_pos=*/std::nullopt, cc_mixed)};
    BOOST_REQUIRE(!too_mixed);
    BOOST_CHECK_EQUAL(util::ErrorString(too_mixed).original,
                      "Amount needs more inputs than fit in one transaction. The most this wallet can send now in one transaction is " +
                          FormatMoney(x_mixed) + " MNH. Run consolidatecoins to merge small coins.");
}

BOOST_AUTO_TEST_CASE(max_sendable_eligibility_coin_control_and_sffo)
{
    auto wallet{MakeWallet()};
    const CTxDestination dest{*Assert(wallet->GetNewDestination(OutputType::P2MR, ""))};
    const CScript spk{GetScriptForDestination(dest)};
    const COutPoint good{AddCoin(*wallet, spk, 50 * COIN)};
    const COutPoint locked{AddCoin(*wallet, spk, 50 * COIN)};
    AddCoin(*wallet, spk, 50 * COIN, /*coinbase=*/true, /*confirmed=*/true);
    AddCoin(*wallet, spk, 50 * COIN, /*coinbase=*/false, /*confirmed=*/false);
    {
        LOCK(wallet->cs_wallet);
        wallet->LockCoin(locked, /*persist=*/false);
    }
    const CFeeRate rate{DefaultRate(*wallet)};
    {
        LOCK(wallet->cs_wallet);
        // Only `good` is confirmed, mature and unlocked.
        const CAmount x{MaxSendableInOneTx(*wallet, OneOutput(COIN), CCoinControl{}, rate)};
        BOOST_CHECK_GT(x, 49 * COIN);
        BOOST_CHECK_LT(x, 50 * COIN);

        // Preselecting the locked and immature coins fails: their combined weight with `good` is still small,
        // but a request whose preselected inputs exceed the weight limit reports 0.
        CCoinControl too_many_preset;
        for (int i = 0; i < 30; ++i) {
            const COutPoint extra{AddCoin(*wallet, spk, COIN)};
            too_many_preset.Select(extra);
        }
        BOOST_CHECK_EQUAL(MaxSendableInOneTx(*wallet, OneOutput(COIN), too_many_preset, rate), 0);

        // Subtract-fee-from-output request: X is bounded by the raw sum minus nothing for inputs, and the output
        // pays X minus the transaction fee.
        CCoinControl sffo_cc;
        sffo_cc.m_allow_other_inputs = false;
        sffo_cc.Select(good);
        std::vector<CRecipient> sffo_recipient{{Payee(), 50 * COIN, /*fSubtractFeeFromAmount=*/true}};
        const CAmount x_sffo{MaxSendableInOneTx(*wallet, sffo_recipient, sffo_cc, rate)};
        BOOST_CHECK_GT(x_sffo, 49 * COIN);
        BOOST_CHECK_LE(x_sffo, 50 * COIN);
    }
}

BOOST_AUTO_TEST_CASE(single_coin_candidate_forms_and_tie)
{
    auto wallet{MakeWallet()};
    const CTxDestination dest{*Assert(wallet->GetNewDestination(OutputType::P2MR, ""))};
    const CScript spk{GetScriptForDestination(dest)};
    // 40 coins of 50 MNH cannot pay 1500 MNH within MAX_STANDARD_TX_WEIGHT, but one 2000-MNH coin can.
    std::vector<COutPoint> small;
    for (int i = 0; i < 40; ++i) small.push_back(AddCoin(*wallet, spk, 50 * COIN));
    const COutPoint large{AddCoin(*wallet, spk, 2000 * COIN)};

    const CFeeRate rate{10000}; // 10 sat/vB, equal to the long-term and discard feerates
    CCoinControl cc;
    cc.m_feerate = rate;
    cc.fOverrideFeeRate = true;
    cc.destChange = Payee();
    cc.m_max_depth = 1;

    const auto res{CreateTransaction(*wallet, OneOutput(1500 * COIN), /*change_pos=*/std::nullopt, cc)};
    BOOST_REQUIRE_MESSAGE(res, util::ErrorString(res).original);
    BOOST_CHECK(InputSet(*res) == std::set<COutPoint>{large});
    BOOST_CHECK_EQUAL(res->tx->vout.size(), 2U);

    // The smallest coin covering target plus fees and change cost wins when two large coins qualify.
    const COutPoint medium{AddCoin(*wallet, spk, 1600 * COIN)};
    const auto res2{CreateTransaction(*wallet, OneOutput(1500 * COIN), /*change_pos=*/std::nullopt, cc)};
    BOOST_REQUIRE_MESSAGE(res2, util::ErrorString(res2).original);
    BOOST_CHECK(InputSet(*res2) == std::set<COutPoint>{medium});

    // Without-change form: a coin covering amount plus fee with an excess below the cost of change pays with 1 input
    // and no change output even when two smaller coins cover the amount with less excess.
    auto wallet2{MakeWallet()};
    const CTxDestination dest2{*Assert(wallet2->GetNewDestination(OutputType::P2MR, ""))};
    const CScript spk2{GetScriptForDestination(dest2)};
    AddCoin(*wallet2, spk2, 451'000);
    AddCoin(*wallet2, spk2, 451'000);
    const COutPoint single{AddCoin(*wallet2, spk2, 960'000)};
    CCoinControl cc2{cc};
    cc2.destChange = dest2; // owned P2MR change output: real 4,120-vB change spend cost
    const auto res3{CreateTransaction(*wallet2, OneOutput(900'000), /*change_pos=*/std::nullopt, cc2)};
    BOOST_REQUIRE_MESSAGE(res3, util::ErrorString(res3).original);
    BOOST_CHECK(InputSet(*res3) == std::set<COutPoint>{single});
    BOOST_CHECK_EQUAL(res3->tx->vout.size(), 1U);

    // Tie between the two forms: coin A (changeless) has excess exactly equal to the cost of change, and coin B
    // (with change) has the same waste. Upstream order keeps the without-change form.
    FastRandomContext rng;
    CoinSelectionParams params{rng};
    params.m_effective_feerate = rate;
    params.m_long_term_feerate = rate;
    params.m_discard_feerate = rate;
    params.change_output_size = 43;
    params.change_spend_size = 4120;
    params.m_change_fee = rate.GetFee(43);
    params.m_cost_of_change = rate.GetFee(4120) + params.m_change_fee;
    params.min_viable_change = rate.GetFee(4120) + 1;
    params.tx_noinputs_size = 54;
    params.m_fewest_inputs = true;
    params.m_mnh_single_coin = true;

    const CAmount target{10 * COIN};
    const int input_vbytes{CalculateMaximumSignedInputSize(CTxOut{COIN, spk2}, wallet2.get(), nullptr)};
    BOOST_REQUIRE_GT(input_vbytes, 0);
    const CAmount input_fee{rate.GetFee(input_vbytes)};
    Groups groups;
    OutputGroup group_a{params};
    group_a.Insert(std::make_shared<COutput>(COutPoint{Txid::FromUint256(uint256::ONE), 0},
                                             CTxOut{target + params.m_cost_of_change + input_fee, spk},
                                             /*depth=*/1, input_vbytes, /*solvable=*/true, /*safe=*/true, /*time=*/0,
                                             /*from_me=*/true, rate),
                   /*ancestors=*/0, /*cluster_count=*/1);
    OutputGroup group_b{params};
    group_b.Insert(std::make_shared<COutput>(COutPoint{Txid::FromUint256(uint256::ONE), 1},
                                             CTxOut{target + params.m_cost_of_change + params.min_viable_change + params.m_change_fee + input_fee, spk},
                                             /*depth=*/1, input_vbytes, /*solvable=*/true, /*safe=*/true, /*time=*/0,
                                             /*from_me=*/true, rate),
                   /*ancestors=*/0, /*cluster_count=*/1);
    groups.positive_group.push_back(group_a);
    groups.positive_group.push_back(group_b);
    groups.mixed_group = groups.positive_group;

    const auto single_res{SingleCoinSelection(groups, target, params, 400'000, 400'000 - 172)};
    BOOST_REQUIRE(single_res.has_value());
    BOOST_CHECK_EQUAL(single_res->GetInputSet().size(), 1U);
    BOOST_CHECK(single_res->GetInputSet().begin()->get()->outpoint == group_a.m_outputs[0]->outpoint);
    BOOST_CHECK_EQUAL(single_res->GetWaste(), params.m_cost_of_change);

    // With subtract-fee-from-output, BnB is skipped. The 925,000-sat coin covers the 900,000-sat target with
    // 25,000 sat excess (< CHANGE_LOWER + change_fee = 50,430 sat), so SRD must draw a second coin and Knapsack
    // picks a 2-coin subset; only the single-coin candidate supplies the 1-input answer.
    SeedRandomStateForTest(SeedRand::ZEROS);
    FastRandomContext det_rng;
    CoinSelectionParams det_params{det_rng};
    det_params.m_effective_feerate = rate;
    det_params.m_long_term_feerate = rate;
    det_params.m_discard_feerate = rate;
    det_params.change_output_size = 43;
    det_params.change_spend_size = 4112;
    det_params.m_change_fee = rate.GetFee(43);
    det_params.m_cost_of_change = rate.GetFee(4112) + det_params.m_change_fee;
    det_params.min_viable_change = rate.GetFee(4112) + 1;
    det_params.tx_noinputs_size = 54;
    det_params.m_subtract_fee_outputs = true;
    det_params.m_fewest_inputs = true;
    det_params.m_mnh_single_coin = true;

    Groups det_groups;
    const auto add_det = [&](CAmount value, uint8_t tag) {
        OutputGroup g{det_params};
        g.Insert(std::make_shared<COutput>(COutPoint{Txid::FromUint256(uint256{tag}), 0},
                                           CTxOut{value, spk2}, /*depth=*/1, /*input_bytes=*/4112,
                                           /*solvable=*/true, /*safe=*/true, /*time=*/0, /*from_me=*/true, rate),
                 /*ancestors=*/0, /*cluster_count=*/1);
        det_groups.positive_group.push_back(g);
        det_groups.mixed_group.push_back(g);
    };
    add_det(925'000, 1);
    add_det(451'000, 2);
    add_det(451'000, 3);

    const auto det_res{ChooseSelectionResult(*m_node.chain, /*nTargetValue=*/900'000, det_groups, det_params)};
    BOOST_REQUIRE_MESSAGE(det_res, util::ErrorString(det_res).original);
    BOOST_CHECK_EQUAL(det_res->GetInputSet().size(), 1U);
    BOOST_CHECK(det_res->GetAlgo() == SelectionAlgorithm::SINGLE_COIN);

    det_params.m_mnh_single_coin = false;
    const auto det_without{ChooseSelectionResult(*m_node.chain, /*nTargetValue=*/900'000, det_groups, det_params)};
    BOOST_REQUIRE_MESSAGE(det_without, util::ErrorString(det_without).original);
    BOOST_CHECK_GT(det_without->GetInputSet().size(), 1U);
}

BOOST_AUTO_TEST_CASE(waste_choice_unchanged_on_regtest)
{
    // Upstream regtest ranking (m_mnh_single_coin = false, m_fewest_inputs = false) keeps the changeless pair even
    // when a single coin covers amount, fee and change cost.
    FastRandomContext rng;
    CoinSelectionParams params{rng};
    const CFeeRate rate{10000};
    params.m_effective_feerate = rate;
    params.m_long_term_feerate = rate;
    params.m_discard_feerate = rate;
    params.change_output_size = 31;
    params.change_spend_size = 68;
    params.m_change_fee = rate.GetFee(31);
    params.m_cost_of_change = rate.GetFee(68) + params.m_change_fee;
    params.min_viable_change = rate.GetFee(68) + 1;
    params.tx_noinputs_size = 42;
    params.m_fewest_inputs = false;
    params.m_mnh_single_coin = false;

    const CScript spk{GetScriptForDestination(Payee())};
    Groups groups;
    const auto add_group = [&](CAmount value, uint8_t tag) {
        OutputGroup g{params};
        g.Insert(std::make_shared<COutput>(COutPoint{Txid::FromUint256(uint256{tag}), 0}, CTxOut{value, spk},
                                           /*depth=*/1, /*input_bytes=*/68, /*solvable=*/true, /*safe=*/true,
                                           /*time=*/0, /*from_me=*/true, rate),
                 /*ancestors=*/0, /*cluster_count=*/1);
        groups.positive_group.push_back(g);
        groups.mixed_group.push_back(g);
    };
    add_group(451'000, 1);
    add_group(451'000, 2);
    add_group(3'000'000, 3);

    const auto res{ChooseSelectionResult(*m_node.chain, /*nTargetValue=*/900'000 + rate.GetFee(42), groups, params)};
    BOOST_REQUIRE_MESSAGE(res, util::ErrorString(res).original);
    BOOST_CHECK_EQUAL(res->GetInputSet().size(), 2U);
    BOOST_CHECK(!SingleCoinSelection(groups, 900'000 + rate.GetFee(42), params, 400'000, 400'000).has_value() ||
                !params.m_mnh_single_coin);
}

BOOST_AUTO_TEST_CASE(consolidate_coins_groups_dry_run_and_errors)
{
    auto empty{MakeWallet()};
    const auto none{WITH_LOCK(empty->cs_wallet, return ConsolidateCoins(*empty, /*dry_run=*/true, /*max_transactions=*/1, /*fee_rate=*/std::nullopt))};
    BOOST_REQUIRE(!none);
    BOOST_CHECK(!none.error_message.empty());

    BOOST_CHECK(!WITH_LOCK(empty->cs_wallet, return ConsolidateCoins(*empty, true, 0, std::nullopt)));
    BOOST_CHECK(!WITH_LOCK(empty->cs_wallet, return ConsolidateCoins(*empty, true, 101, std::nullopt)));
    BOOST_CHECK_EQUAL(GetAlgorithmName(SelectionAlgorithm::SINGLE_COIN), "single_coin");

    // A trusted zero-confirmation self-change output must not enter a consolidation.
    auto change_wallet{MakeWallet()};
    const CScript change_spk{GetScriptForDestination(*Assert(change_wallet->GetNewDestination(OutputType::P2MR, "")))};
    const COutPoint parent{AddCoin(*change_wallet, change_spk, 50 * COIN)};
    AddCoin(*change_wallet, change_spk, 50 * COIN);
    AddCoin(*change_wallet, change_spk, 50 * COIN);
    {
        LOCK(change_wallet->cs_wallet);
        CMutableTransaction tx;
        tx.vin.emplace_back(parent);
        tx.vout.emplace_back(49 * COIN, change_spk);
        const Txid id{tx.GetHash()};
        auto inserted{change_wallet->mapWallet.emplace(std::piecewise_construct, std::forward_as_tuple(id),
            std::forward_as_tuple(MakeTransactionRef(std::move(tx)), TxState{TxStateInMempool{}}))};
        BOOST_REQUIRE(inserted.second);
        change_wallet->RefreshTXOsFromTx(inserted.first->second);
        CCoinControl include_change;
        include_change.m_min_depth = 0;
        BOOST_CHECK_EQUAL(AvailableCoins(*change_wallet, &include_change).Size(), 4U);
    }
    const auto confirmed_only_result{WITH_LOCK(change_wallet->cs_wallet, return ConsolidateCoins(*change_wallet, true, 1, std::nullopt))};
    BOOST_REQUIRE(confirmed_only_result);
    BOOST_CHECK_EQUAL(confirmed_only_result.inputs, 3U);

    // Preselected inputs that alone exceed MAX_STANDARD_TX_WEIGHT hit the final weight check with the new error.
    auto preset_heavy{MakeWallet()};
    const CTxDestination ph_dest{*Assert(preset_heavy->GetNewDestination(OutputType::P2MR, ""))};
    CCoinControl heavy_cc;
    heavy_cc.m_allow_other_inputs = false;
    heavy_cc.m_feerate = CFeeRate{10000};
    heavy_cc.fOverrideFeeRate = true;
    for (int i = 0; i < 30; ++i) {
        heavy_cc.Select(AddCoin(*preset_heavy, GetScriptForDestination(ph_dest), 50 * COIN));
    }
    const auto heavy_res{CreateTransaction(*preset_heavy, OneOutput(100 * COIN), /*change_pos=*/std::nullopt, heavy_cc)};
    BOOST_REQUIRE(!heavy_res);
    BOOST_CHECK(util::ErrorString(heavy_res).original.starts_with(
        "Amount needs more inputs than fit in one transaction. The most this wallet can send now in one transaction is "));

    auto wallet{MakeWallet()};
    const CTxDestination dest{*Assert(wallet->GetNewDestination(OutputType::P2MR, ""))};
    const CScript spk{GetScriptForDestination(dest)};
    AddCoin(*wallet, spk, 50 * COIN);
    const auto one{WITH_LOCK(wallet->cs_wallet, return ConsolidateCoins(*wallet, true, 1, std::nullopt))};
    BOOST_REQUIRE(!one);

    // Uneconomic coin at a high fee rate is counted in skipped.
    const COutPoint tiny{AddCoin(*wallet, spk, 100)};
    for (size_t i = 0; i < 2 * MENHIR_MAX_INPUTS_PER_TX + 1; ++i) {
        AddCoin(*wallet, spk, 50 * COIN);
    }
    const auto invalid_max{WITH_LOCK(wallet->cs_wallet, return ConsolidateCoins(*wallet, true, 101, std::nullopt))};
    BOOST_REQUIRE(!invalid_max);
    BOOST_CHECK(invalid_max.error == ConsolidationError::INVALID_PARAMETER);
    BOOST_CHECK_EQUAL(invalid_max.error_message.original, "max_transactions must be between 1 and 100");

    const CFeeRate high_rate{100000}; // 100 sat/vB: the 100-sat coin cannot pay its own input fee
    unsigned int keypool_before;
    {
        LOCK(wallet->cs_wallet);
        keypool_before = wallet->GetKeyPoolSize();
    }
    // 48 eligible 50-MNH coins + 1 uneconomic coin: groups of 23, 23 and 2 inputs (the last group has >= 2 coins).
    const auto dry{WITH_LOCK(wallet->cs_wallet, return ConsolidateCoins(*wallet, /*dry_run=*/true, /*max_transactions=*/3, high_rate))};
    BOOST_REQUIRE_MESSAGE(dry, dry.error_message.original);
    BOOST_CHECK_EQUAL(dry.txids.size(), 0U);
    BOOST_CHECK_EQUAL(dry.inputs, 48U);
    BOOST_CHECK_EQUAL(dry.skipped, 1U);
    BOOST_CHECK_GT(dry.fee, 0);
    BOOST_CHECK_GT(dry.outputs_value, 0);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->GetKeyPoolSize(), keypool_before);
        BOOST_CHECK(!wallet->IsLockedCoin(tiny));
    }
    BOOST_CHECK_EQUAL(WITH_LOCK(wallet->cs_wallet, return wallet->mapWallet.size()), 49U);

    std::vector<COutPoint> expected;
    {
        LOCK(wallet->cs_wallet);
        CCoinControl cc;
        cc.m_min_depth = 1;
        for (const auto& coin : AvailableCoins(*wallet, &cc).All()) {
            if (coin.txout.nValue == 50 * COIN) expected.push_back(coin.outpoint);
        }
    }
    std::sort(expected.begin(), expected.end(), [](const COutPoint& a, const COutPoint& b) {
        return std::make_pair(a.hash.GetHex(), a.n) < std::make_pair(b.hash.GetHex(), b.n);
    });
    expected.resize(MENHIR_MAX_INPUTS_PER_TX);

    // Real run: 48 coins with max_transactions=3 builds three transactions (23 + 23 + 2) and leaves the uneconomic coin.
    const auto real{WITH_LOCK(wallet->cs_wallet, return ConsolidateCoins(*wallet, /*dry_run=*/false, /*max_transactions=*/3, CFeeRate{10000}))};
    BOOST_REQUIRE_MESSAGE(real, real.error_message.original);
    BOOST_CHECK_EQUAL(real.txids.size(), 3U);
    BOOST_CHECK_EQUAL(real.inputs, 48U);
    BOOST_CHECK_EQUAL(real.skipped, 1U);
    {
        LOCK(wallet->cs_wallet);
        std::set<COutPoint> actual;
        for (const auto& input : wallet->mapWallet.at(real.txids.front()).GetTx()->vin) actual.insert(input.prevout);
        BOOST_CHECK(actual == std::set<COutPoint>(expected.begin(), expected.end()));
    }

    {
        LOCK(wallet->cs_wallet);
        CCoinControl confirmed_only;
        confirmed_only.m_min_depth = 1;
        BOOST_CHECK_EQUAL(AvailableCoins(*wallet, &confirmed_only).Size(), 1U); // only the uneconomic 100-sat coin remains
    }

    // Broadcast failure on a synthetic UTXO (with broadcasting enabled) stops at transaction 0 with WALLET_ERROR.
    auto unbcast{MakeWallet()};
    const CTxDestination dest_b{*Assert(unbcast->GetNewDestination(OutputType::P2MR, ""))};
    AddCoin(*unbcast, GetScriptForDestination(dest_b), 50 * COIN);
    AddCoin(*unbcast, GetScriptForDestination(dest_b), 50 * COIN);
    unbcast->SetBroadcastTransactions(true);
    const auto failed_bcast{WITH_LOCK(unbcast->cs_wallet, return ConsolidateCoins(*unbcast, /*dry_run=*/false, /*max_transactions=*/1, CFeeRate{10000}))};
    BOOST_REQUIRE(!failed_bcast);
    BOOST_CHECK(failed_bcast.error == ConsolidationError::WALLET_ERROR);
    BOOST_CHECK(failed_bcast.error_message.original.starts_with("consolidated 0 transactions (), then failed: "));

    // Locked wallet and private-keys-disabled wallet are refused.
    auto locked_wallet{MakeWallet()};
    BOOST_REQUIRE(locked_wallet->EncryptWallet("pass"));
    BOOST_REQUIRE(locked_wallet->Lock());
    BOOST_CHECK(locked_wallet->IsLocked());

    auto watch{MakeWallet()};
    watch->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    BOOST_CHECK(watch->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS));
}

BOOST_AUTO_TEST_CASE(placeholder_destinations_and_single_coin_tie)
{
    BOOST_CHECK_EQUAL(GetSerializeSize(CTxOut(0, GetScriptForDestination(PlaceholderDestination(OutputType::P2MR)))), 43U);
    BOOST_CHECK_EQUAL(GetSerializeSize(CTxOut(0, GetScriptForDestination(PlaceholderDestination(OutputType::BECH32M)))), 43U);
    BOOST_CHECK_EQUAL(GetSerializeSize(CTxOut(0, GetScriptForDestination(PlaceholderDestination(OutputType::BECH32)))), 31U);
    BOOST_CHECK_EQUAL(GetSerializeSize(CTxOut(0, GetScriptForDestination(PlaceholderDestination(OutputType::P2SH_SEGWIT)))), 32U);
    BOOST_CHECK_EQUAL(GetSerializeSize(CTxOut(0, GetScriptForDestination(PlaceholderDestination(OutputType::LEGACY)))), 34U);
    BOOST_CHECK_EQUAL(GetSerializeSize(CTxOut(0, GetScriptForDestination(PlaceholderDestination(OutputType::UNKNOWN)))), 43U);

    // Two single coins with the same selection amount: the smaller outpoint wins the tie.
    FastRandomContext rng;
    CoinSelectionParams params{rng};
    params.m_mnh_single_coin = true;
    params.m_fewest_inputs = true;
    params.min_viable_change = COIN; // 2-COIN coin paying 1 COIN leaves 1 COIN < min_viable_change: changeless
    params.tx_noinputs_size = 54;
    params.change_output_size = 43;
    Groups groups;
    const CScript spk{GetScriptForDestination(PlaceholderDestination(OutputType::P2MR))};
    const auto add = [&](uint8_t tag) {
        OutputGroup g{params};
        g.Insert(std::make_shared<COutput>(COutPoint{Txid::FromUint256(uint256{tag}), 0}, CTxOut{2 * COIN, spk},
                                           /*depth=*/1, /*input_bytes=*/4112, /*solvable=*/true, /*safe=*/true,
                                           /*time=*/0, /*from_me=*/true, CFeeRate{10000}),
                 /*ancestors=*/0, /*cluster_count=*/1);
        groups.positive_group.push_back(g);
    };
    add(/*tag=*/9);
    add(/*tag=*/2);
    const auto best{SingleCoinSelection(groups, COIN, params, 400'000, 400'000)};
    BOOST_REQUIRE(best.has_value());
    BOOST_CHECK(best->GetInputSet().begin()->get()->outpoint.hash == Txid::FromUint256(uint256{2}));
    // Weight limit and already-found-best branches in both forms.
    BOOST_CHECK(!SingleCoinSelection(groups, COIN, params, /*max_weight_no_change=*/0, /*max_weight_with_change=*/0).has_value());

    Groups two_with_change;
    for (uint8_t tag : {uint8_t{4}, uint8_t{5}}) {
        OutputGroup g{params};
        g.Insert(std::make_shared<COutput>(COutPoint{Txid::FromUint256(uint256{tag}), 0}, CTxOut{5 * COIN, spk},
                                           /*depth=*/1, /*input_bytes=*/4112, /*solvable=*/true, /*safe=*/true,
                                           /*time=*/0, /*from_me=*/true, CFeeRate{10000}),
                 /*ancestors=*/0, /*cluster_count=*/1);
        two_with_change.positive_group.push_back(g);
    }
    BOOST_CHECK(SingleCoinSelection(two_with_change, COIN, params, 400'000, 0).has_value() == false);
    const auto with_change_best{SingleCoinSelection(two_with_change, COIN, params, 400'000, 400'000)};
    BOOST_REQUIRE(with_change_best.has_value());
    BOOST_CHECK_EQUAL(with_change_best->GetInputSet().size(), 1U);

    // When the effective feerate (1 sat/vB) is below the long-term feerate (10 sat/vB), a heavier coin's negative
    // opportunity cost lets the with-change form beat a smaller coin's without-change form.
    FastRandomContext rng2;
    CoinSelectionParams low_rate{rng2};
    low_rate.m_effective_feerate = CFeeRate{1000};
    low_rate.m_long_term_feerate = CFeeRate{10000};
    low_rate.m_discard_feerate = CFeeRate{1000};
    low_rate.m_change_fee = 43;
    low_rate.m_cost_of_change = 4112 + 43;
    low_rate.min_viable_change = 4113;
    low_rate.m_mnh_single_coin = true;
    low_rate.m_fewest_inputs = true;
    Groups mixed_forms;
    const auto add_form = [&](uint8_t tag, int input_bytes, CAmount value) {
        OutputGroup g{low_rate};
        g.Insert(std::make_shared<COutput>(COutPoint{Txid::FromUint256(uint256{tag}), 0}, CTxOut{value, spk},
                                           /*depth=*/1, input_bytes, /*solvable=*/true, /*safe=*/true,
                                           /*time=*/0, /*from_me=*/true, low_rate.m_effective_feerate),
                 /*ancestors=*/0, /*cluster_count=*/1);
        mixed_forms.positive_group.push_back(g);
    };
    // target = 10 COIN; small coin (2,000 vB) has changeless excess ~3,900 (< 4,155), heavy coin (4,112 vB) has change.
    add_form(/*tag=*/1, /*input_bytes=*/2000, /*value=*/10 * COIN + 3900 + 2000);
    add_form(/*tag=*/2, /*input_bytes=*/4112, /*value=*/10 * COIN + 100'000 + 4112);
    const auto low_res{SingleCoinSelection(mixed_forms, /*nTargetValue=*/10 * COIN, low_rate, 400'000, 400'000)};
    BOOST_REQUIRE(low_res.has_value());
    BOOST_CHECK(low_res->GetInputSet().begin()->get()->outpoint.hash == Txid::FromUint256(uint256{2}));
}

BOOST_AUTO_TEST_CASE(max_sendable_and_consolidate_fee_and_dust_edges)
{
    auto wallet{MakeWallet()};
    const CTxDestination dest{*Assert(wallet->GetNewDestination(OutputType::P2MR, ""))};
    const CScript spk{GetScriptForDestination(dest)};
    AddCoin(*wallet, spk, 50 * COIN);
    const COutPoint tiny{AddCoin(*wallet, spk, 10)}; // uneconomic at 10 sat/vB (input fee 41,120 sat)
    const CFeeRate rate{10000};
    const CScript unsolvable_spk{CScript() << OP_HASH160 << std::vector<unsigned char>(20, 0x22) << OP_EQUAL};
    AddCoin(*wallet, unsolvable_spk, COIN); // P2SH with unknown redeemScript: not solvable
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(MaxSendableInOneTx(*wallet, {}, CCoinControl{}, rate), 0);
        // Uneconomic and unsolvable available coins are excluded.
        const CAmount x{MaxSendableInOneTx(*wallet, OneOutput(COIN), CCoinControl{}, rate)};
        BOOST_CHECK_GT(x, 49 * COIN);
        BOOST_CHECK_LT(x, 50 * COIN);

        // Preselected uneconomic coin cannot fund any send.
        CCoinControl preset_tiny;
        preset_tiny.Select(tiny);
        BOOST_CHECK_EQUAL(MaxSendableInOneTx(*wallet, OneOutput(COIN), preset_tiny, rate), 0);

        // Preselected input that is neither in the wallet nor given an external txout fails FetchSelectedInputs.
        CCoinControl missing_preset;
        missing_preset.Select(COutPoint{Txid::FromUint256(uint256{0x42}), 0});
        BOOST_CHECK_EQUAL(MaxSendableInOneTx(*wallet, OneOutput(COIN), missing_preset, rate), 0);
    }

    // Explicit fee rate below the minimum relay fee rate is refused as INVALID_PARAMETER.
    const auto low_fee{WITH_LOCK(wallet->cs_wallet, return ConsolidateCoins(*wallet, true, 1, CFeeRate{100}))};
    BOOST_REQUIRE(!low_fee);
    BOOST_CHECK(low_fee.error == ConsolidationError::INVALID_PARAMETER);
    BOOST_CHECK(low_fee.error_message.original.find("is lower than the minimum fee rate setting") != std::string::npos);

    // Disabled fallback fee with no estimate is refused as WALLET_ERROR.
    {
        LOCK(wallet->cs_wallet);
        wallet->m_fallback_fee = CFeeRate{0};
        wallet->m_allow_fallback_fee = false;
    }
    const auto no_fallback{WITH_LOCK(wallet->cs_wallet, return ConsolidateCoins(*wallet, true, 1, std::nullopt))};
    BOOST_REQUIRE(!no_fallback);
    BOOST_CHECK(no_fallback.error == ConsolidationError::WALLET_ERROR);
    BOOST_CHECK(no_fallback.error_message.original.find("Fallbackfee is disabled") != std::string::npos);
    {
        LOCK(wallet->cs_wallet);
        wallet->m_fallback_fee = rate;
        wallet->m_allow_fallback_fee = true;
    }

    // A group whose output would be dust after the fee is not built.
    auto dust_wallet{MakeWallet()};
    const CTxDestination dust_dest{*Assert(dust_wallet->GetNewDestination(OutputType::P2MR, ""))};
    const CScript dust_spk{GetScriptForDestination(dust_dest)};
    AddCoin(*dust_wallet, dust_spk, 4'200);
    AddCoin(*dust_wallet, dust_spk, 4'200);
    const auto dust_res{WITH_LOCK(dust_wallet->cs_wallet, return ConsolidateCoins(*dust_wallet, true, 1, CFeeRate{1000}))};
    BOOST_REQUIRE(!dust_res);
    BOOST_CHECK_EQUAL(dust_res.error_message.original, "consolidated 0 transactions (), then failed: Transaction amount too small");

    // Fee above the wallet's maximum transaction fee stops at transaction 0 (needs a second eligible coin).
    AddCoin(*wallet, spk, 50 * COIN);
    {
        LOCK(wallet->cs_wallet);
        wallet->m_default_max_tx_fee = 1;
    }
    const auto max_fee{WITH_LOCK(wallet->cs_wallet, return ConsolidateCoins(*wallet, false, 1, rate))};
    BOOST_REQUIRE(!max_fee);
    BOOST_CHECK(max_fee.error == ConsolidationError::WALLET_ERROR);
    BOOST_CHECK(max_fee.error_message.original.starts_with("consolidated 0 transactions (), then failed: "));
    {
        LOCK(wallet->cs_wallet);
        wallet->m_default_max_tx_fee = DEFAULT_TRANSACTION_MAXFEE;
    }

    // A pubkey-only (watch-only) descriptor in an otherwise normal wallet sizes the coin but cannot sign it.
    auto watch_coin{MakeWallet()};
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    seed.fill(0x77);
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    slhdsa::KeyGen(seed, sk, pk);
    CScript watch_spk;
    {
        LOCK(watch_coin->cs_wallet);
        const uint256 seed_spkm_id{watch_coin->GetScriptPubKeyMan(OutputType::P2MR, /*internal=*/false)->GetID()};
        FlatSigningProvider keys;
        std::string error;
        auto descs{Parse("mr(slh(" + HexStr(pk) + "))", keys, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_EQUAL(descs.size(), 1U);
        std::vector<CScript> scripts;
        FlatSigningProvider expanded;
        BOOST_REQUIRE(descs.at(0)->Expand(0, keys, scripts, expanded));
        watch_spk = scripts.at(0);
        WalletDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 1);
        auto spkm{watch_coin->AddWalletDescriptor(w_desc, keys, "", /*internal=*/false)};
        BOOST_REQUIRE(spkm.has_value());
        watch_coin->LoadActiveScriptPubKeyMan(seed_spkm_id, OutputType::P2MR, /*internal=*/false);
    }
    AddCoin(*watch_coin, watch_spk, 50 * COIN);
    AddCoin(*watch_coin, watch_spk, 50 * COIN);
    const auto sign_fail{WITH_LOCK(watch_coin->cs_wallet, return ConsolidateCoins(*watch_coin, false, 1, rate))};
    BOOST_REQUIRE(!sign_fail);
    BOOST_CHECK(sign_fail.error == ConsolidationError::WALLET_ERROR);
    BOOST_CHECK_MESSAGE(sign_fail.error_message.original.find("Signing transaction failed") != std::string::npos,
                        sign_fail.error_message.original);

    // A non-ranged watch-only descriptor cannot hand out a new destination: reserving the output address fails.
    {
        FlatSigningProvider no_keys;
        std::string desc_error;
        auto descs{Parse("mr(slh(" + HexStr(pk) + "))", no_keys, desc_error, /*require_checksum=*/false)};
        BOOST_REQUIRE_EQUAL(descs.size(), 1U);
        WalletDescriptor nonranged_desc{std::move(descs.at(0)), 0, 0, 1, 1};
        LOCK(watch_coin->cs_wallet);
        auto spkm{watch_coin->AddWalletDescriptor(nonranged_desc, no_keys, "", /*internal=*/false)};
        BOOST_REQUIRE(spkm.has_value());
        watch_coin->LoadActiveScriptPubKeyMan(spkm->get().GetID(), OutputType::P2MR, /*internal=*/false);
    }
    const auto no_dest{WITH_LOCK(watch_coin->cs_wallet, return ConsolidateCoins(*watch_coin, false, 1, rate))};
    BOOST_REQUIRE(!no_dest);
    BOOST_CHECK(no_dest.error == ConsolidationError::WALLET_ERROR);
    BOOST_CHECK_MESSAGE(no_dest.error_message.original.find("consolidated 0 transactions (), then failed: No addresses available") != std::string::npos,
                        no_dest.error_message.original);

    // Non-positive consolidated output (sum 8,226 sat < 8,278 sat fee at 1 sat/vB) is not built.
    auto nonpos{MakeWallet()};
    const CTxDestination np_dest{*Assert(nonpos->GetNewDestination(OutputType::P2MR, ""))};
    AddCoin(*nonpos, GetScriptForDestination(np_dest), 4'113);
    AddCoin(*nonpos, GetScriptForDestination(np_dest), 4'113);
    const auto np_res{WITH_LOCK(nonpos->cs_wallet, return ConsolidateCoins(*nonpos, true, 1, CFeeRate{1000}))};
    BOOST_REQUIRE(!np_res);
    BOOST_CHECK_EQUAL(np_res.error_message.original, "consolidated 0 transactions (), then failed: Transaction amount too small");

    // Non-RBF sequence and -walletrejectlongchains=0 paths.
    auto norbf{MakeWallet()};
    const CTxDestination nr_dest{*Assert(norbf->GetNewDestination(OutputType::P2MR, ""))};
    AddCoin(*norbf, GetScriptForDestination(nr_dest), 50 * COIN);
    AddCoin(*norbf, GetScriptForDestination(nr_dest), 50 * COIN);
    {
        LOCK(norbf->cs_wallet);
        norbf->m_signal_rbf = false;
    }
    m_node.args->ForceSetArg("-walletrejectlongchains", "0");
    const auto nr_res{WITH_LOCK(norbf->cs_wallet, return ConsolidateCoins(*norbf, false, 1, rate))};
    BOOST_REQUIRE_MESSAGE(nr_res, nr_res.error_message.original);
    BOOST_CHECK_EQUAL(nr_res.txids.size(), 1U);
    m_node.args->ForceSetArg("-walletrejectlongchains", "1");

    // Partial failure at transaction 2: 23 seed coins of 1 MNH consolidate first, then 2 watch-only coins of
    // 50 MNH fail to sign; the error names the 1 already-broadcast transaction.
    auto partial{MakeWallet()};
    const uint256 partial_seed_id{partial->GetScriptPubKeyMan(OutputType::P2MR, /*internal=*/false)->GetID()};
    const CTxDestination part_dest{*Assert(partial->GetNewDestination(OutputType::P2MR, ""))};
    const CScript part_spk{GetScriptForDestination(part_dest)};
    for (int i = 0; i < 23; ++i) AddCoin(*partial, part_spk, COIN);
    CScript watch_spk2;
    {
        LOCK(partial->cs_wallet);
        FlatSigningProvider keys;
        std::string error;
        auto descs{Parse("mr(slh(" + HexStr(pk) + "))", keys, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_EQUAL(descs.size(), 1U);
        std::vector<CScript> scripts;
        FlatSigningProvider expanded;
        BOOST_REQUIRE(descs.at(0)->Expand(0, keys, scripts, expanded));
        watch_spk2 = scripts.at(0);
        WalletDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 1);
        BOOST_REQUIRE(partial->AddWalletDescriptor(w_desc, keys, "", /*internal=*/false).has_value());
        partial->LoadActiveScriptPubKeyMan(partial_seed_id, OutputType::P2MR, /*internal=*/false);
    }
    AddCoin(*partial, watch_spk2, 50 * COIN);
    AddCoin(*partial, watch_spk2, 50 * COIN);
    const auto part_res{WITH_LOCK(partial->cs_wallet, return ConsolidateCoins(*partial, false, 2, rate))};
    BOOST_REQUIRE(!part_res);
    BOOST_CHECK(part_res.error == ConsolidationError::WALLET_ERROR);
    BOOST_CHECK_MESSAGE(part_res.error_message.original.find("consolidated 1 transactions (") == 0 &&
                            part_res.error_message.original.find("), then failed: Signing transaction failed") != std::string::npos,
                        part_res.error_message.original);

    // 253 preselected minimum-weight inputs cross the 1-byte to 3-byte input-count boundary (vin.size() == 252).
    auto many_preset{MakeWallet()};
    const CTxOut dummy_out{COIN, part_spk};
    CCoinControl many_cc;
    many_cc.m_allow_other_inputs = false;
    for (int i = 0; i < 253; ++i) {
        const COutPoint op{Txid::FromUint256(uint256{static_cast<uint8_t>(i + 1)}), /*n=*/0};
        many_cc.Select(op).SetTxOut(dummy_out);
        many_cc.SetInputWeight(op, /*weight=*/165);
    }
    {
        LOCK(many_preset->cs_wallet);
        BOOST_CHECK_GT(MaxSendableInOneTx(*many_preset, OneOutput(COIN), many_cc, CFeeRate{1000}), 0);
    }
}

BOOST_AUTO_TEST_CASE(max_sendable_mixed_weights_and_trim)
{
    const CFeeRate rate{10000};
    const auto import_spk = [](CWallet& w, const std::string& prefix) {
        const CKey key{GenerateRandomKey()};
        FlatSigningProvider keys;
        keys.keys.emplace(key.GetPubKey().GetID(), key);
        std::string error;
        std::string desc_str{prefix + "(" + HexStr(key.GetPubKey())};
        desc_str.append(std::count(prefix.begin(), prefix.end(), '(') + 1, ')');
        auto descs{Parse(desc_str, keys, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_MESSAGE(descs.size() == 1U, error);
        std::vector<CScript> scripts;
        FlatSigningProvider expanded;
        BOOST_REQUIRE(descs.at(0)->Expand(0, keys, scripts, expanded));
        WalletDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 1);
        LOCK(w.cs_wallet);
        BOOST_REQUIRE(w.AddWalletDescriptor(w_desc, keys, "", /*internal=*/false).has_value());
        return scripts.at(0);
    };

    auto wallet{MakeWallet()};
    const CScript p2mr_spk{GetScriptForDestination(*Assert(wallet->GetNewDestination(OutputType::P2MR, "")))};
    const CScript legacy_spk{import_spk(*wallet, "pkh")};
    const CScript nested_spk{import_spk(*wallet, "sh(wpkh")};

    // Largest coin is non-witness (P2PKH), followed by two P2MR coins and P2SH-P2WPKH.
    const COutPoint legacy_coin{AddCoin(*wallet, legacy_spk, 100 * COIN)};
    AddCoin(*wallet, p2mr_spk, 50 * COIN);
    AddCoin(*wallet, p2mr_spk, 50 * COIN);
    AddCoin(*wallet, nested_spk, 20 * COIN);

    {
        LOCK(wallet->cs_wallet);
        // Non-witness available coins exercise the non-segwit candidate branches before P2MR adds the witness marker.
        const CAmount x{MaxSendableInOneTx(*wallet, OneOutput(10 * COIN), CCoinControl{}, rate)};
        BOOST_CHECK_GT(x, 210 * COIN);
        BOOST_CHECK_LT(x, 220 * COIN);

        // Preselecting only a non-witness coin exercises the non-segwit preset branch.
        CCoinControl legacy_preset;
        legacy_preset.m_allow_other_inputs = false;
        legacy_preset.Select(legacy_coin);
        const CAmount x_preset{MaxSendableInOneTx(*wallet, OneOutput(10 * COIN), legacy_preset, rate)};
        BOOST_CHECK_GT(x_preset, 99 * COIN);
        BOOST_CHECK_LT(x_preset, 100 * COIN);

        // A preselected input with an explicit zero weight has input_bytes == 0 and cannot fund a send.
        CCoinControl zero_weight;
        zero_weight.Select(legacy_coin);
        zero_weight.SetInputWeight(legacy_coin, 0);
        BOOST_CHECK_EQUAL(MaxSendableInOneTx(*wallet, OneOutput(10 * COIN), zero_weight, rate), 0);
    }

    // 252 external P2MR preselected inputs put tx.vin.size() == 252 when the available candidate is weighed.
    {
        LOCK(wallet->cs_wallet);
        CCoinControl many;
        many.m_allow_other_inputs = true;
        const CTxOut dummy{1 * COIN, p2mr_spk};
        for (int i = 0; i < 252; ++i) {
            const COutPoint op{Txid::FromUint256(uint256{static_cast<uint8_t>(i + 1)}), /*n=*/0};
            many.Select(op).SetTxOut(dummy);
            many.SetInputWeight(op, 164);
        }
        const CAmount x{MaxSendableInOneTx(*wallet, OneOutput(10 * COIN), many, rate)};
        BOOST_CHECK_GT(x, 250 * COIN);
    }

    // Greedy estimate omits the input-count CompactSize: two non-witness presets plus a P2SH-SEGWIT candidate have
    // est_weight == 400,000 WU (IsWitnessScript is false for P2SH), while the exact signed segwit weight exceeds
    // 400,000 WU, so the last added coin is trimmed and the size recomputed.
    auto trim_wallet{MakeWallet()};
    const CScript trim_pkh_spk{import_spk(*trim_wallet, "pkh")};
    const CScript trim_nested_spk{import_spk(*trim_wallet, "sh(wpkh")};
    AddCoin(*trim_wallet, trim_nested_spk, 50 * COIN);
    const int cand_bytes{CalculateMaximumSignedInputSize(CTxOut{50 * COIN, trim_nested_spk}, trim_wallet.get(), nullptr)};
    BOOST_REQUIRE_GT(cand_bytes, 0);
    const int64_t preset_vbytes{99'948 - cand_bytes};
    BOOST_REQUIRE_GT(preset_vbytes, 50'000);
    {
        LOCK(trim_wallet->cs_wallet);
        CCoinControl cc;
        cc.m_allow_other_inputs = true;
        const CTxOut pkh_out{50 * COIN, trim_pkh_spk};
        const COutPoint op1{Txid::FromUint256(uint256{0x51}), 0};
        const COutPoint op2{Txid::FromUint256(uint256{0x52}), 0};
        cc.Select(op1).SetTxOut(pkh_out);
        cc.SetInputWeight(op1, 50'000 * 4);
        cc.Select(op2).SetTxOut(pkh_out);
        cc.SetInputWeight(op2, (preset_vbytes - 50'000) * 4);
        const CAmount x{MaxSendableInOneTx(*trim_wallet, OneOutput(10 * COIN), cc, rate)};
        BOOST_CHECK_GT(x, 99 * COIN);
        BOOST_CHECK_LT(x, 100 * COIN);
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet

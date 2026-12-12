// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <wallet/menhir_consolidation.h>

#include <addresstype.h>
#include <algorithm>
#include <chainparams.h>
#include <common/args.h>
#include <common/messages.h>
#include <common/system.h>
#include <consensus/validation.h>
#include <kernel/chainparams.h>
#include <node/types.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <util/check.h>
#include <util/moneystr.h>
#include <util/rbf.h>
#include <util/string.h>
#include <wallet/coincontrol.h>
#include <wallet/fees.h>
#include <wallet/menhir_limits.h>
#include <wallet/receive.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace wallet {
namespace {
using common::TransactionErrorString;
using node::TransactionError;

int NonInputVsize(const std::vector<CRecipient>& recipients)
{
    int size{10 + static_cast<int>(GetSizeOfCompactSize(recipients.size()))};
    for (const CRecipient& recipient : recipients) {
        size += GetSerializeSize(CTxOut(recipient.nAmount, GetScriptForDestination(recipient.dest)));
    }
    return size;
}

} // namespace

bool MnhConsolidationEnabled(const CChainParams& params)
{
    return params.MnhConsolidation();
}

CTxDestination PlaceholderDestination(OutputType type)
{
    if (type == OutputType::BECH32M) return WitnessV1Taproot{};
    if (type == OutputType::BECH32) return WitnessV0KeyHash{};
    if (type == OutputType::P2SH_SEGWIT) return ScriptHash{};
    if (type == OutputType::LEGACY) return PKHash{};
    return WitnessUnknown{/*version=*/2, std::vector<unsigned char>(WITNESS_V2_P2MR_SIZE, 0)};
}

CAmount MaxSendableInOneTx(const CWallet& wallet, const std::vector<CRecipient>& recipients,
                           const CCoinControl& coin_control, const CFeeRate& effective_feerate)
{
    AssertLockHeld(wallet.cs_wallet);
    if (recipients.empty()) return 0;

    FastRandomContext rng_fast;
    CoinSelectionParams sel_params{rng_fast};
    sel_params.m_effective_feerate = effective_feerate;

    CoinsResult preset_inputs;
    if (coin_control.HasSelected()) {
        auto fetched{FetchSelectedInputs(wallet, coin_control, sel_params)};
        if (!fetched) return 0;
        preset_inputs = *fetched;
    }

    CoinsResult available;
    if (coin_control.m_allow_other_inputs) {
        available = AvailableCoins(wallet, &coin_control, effective_feerate);
    }

    std::vector<COutput> preset{preset_inputs.All()};
    for (const COutput& coin : preset) {
        if (!coin.HasEffectiveValue() || coin.GetEffectiveValue() <= 0 || coin.input_bytes <= 0) return 0;
    }

    std::vector<COutput> candidates;
    for (const auto& [type, coins] : available.coins) {
        for (const COutput& coin : coins) {
            if (!coin.solvable || coin.input_bytes <= 0 || !coin.HasEffectiveValue() || coin.GetEffectiveValue() <= 0) {
                continue;
            }
            candidates.push_back(coin);
        }
    }
    std::sort(candidates.begin(), candidates.end(), [](const COutput& a, const COutput& b) {
        if (a.GetEffectiveValue() != b.GetEffectiveValue()) return a.GetEffectiveValue() > b.GetEffectiveValue();
        return a.outpoint < b.outpoint;
    });

    CMutableTransaction tx;
    tx.version = coin_control.m_version;
    std::vector<COutput> chosen{preset};
    std::vector<CTxOut> txouts;
    txouts.reserve(preset.size() + candidates.size());
    for (const COutput& coin : preset) {
        tx.vin.emplace_back(coin.outpoint);
        txouts.push_back(coin.txout);
    }
    for (const CRecipient& recipient : recipients) {
        tx.vout.emplace_back(recipient.nAmount, GetScriptForDestination(recipient.dest));
    }

    // Greedily take the largest effective-value coins whose estimated weight fits, then verify the exact
    // maximum signed weight (CalculateMaximumSignedTxSize) and drop trailing coins if rounding pushed it over.
    // Match CreateTransactionInternal's non-input weight budget for coin selection.
    int64_t est_weight{(10 + GetSizeOfCompactSize(tx.vout.size())) * WITNESS_SCALE_FACTOR};
    for (const COutput& coin : preset) {
        est_weight += int64_t{coin.input_bytes} * WITNESS_SCALE_FACTOR;
    }
    for (const CTxOut& out : tx.vout) {
        est_weight += GetSerializeSize(out) * WITNESS_SCALE_FACTOR;
    }
    const int64_t max_weight{coin_control.m_max_tx_weight.value_or(MAX_STANDARD_TX_WEIGHT)};
    size_t added{0};
    for (const COutput& coin : candidates) {
        const int64_t next{est_weight + int64_t{coin.input_bytes} * WITNESS_SCALE_FACTOR +
                           (tx.vin.size() == 252 ? 2 * WITNESS_SCALE_FACTOR : 0)};
        if (next > max_weight) continue;
        tx.vin.emplace_back(coin.outpoint);
        txouts.push_back(coin.txout);
        chosen.push_back(coin);
        est_weight = next;
        ++added;
    }

    TxSize sz{CalculateMaximumSignedTxSize(CTransaction(tx), &wallet, txouts, &coin_control)};
    while ((sz.vsize < 0 || sz.weight > max_weight) && added > 0) {
        tx.vin.pop_back();
        txouts.pop_back();
        chosen.pop_back();
        --added;
        sz = CalculateMaximumSignedTxSize(CTransaction(tx), &wallet, txouts, &coin_control);
    }
    if (sz.vsize < 0 || sz.weight > max_weight || chosen.empty()) return 0;

    CAmount sum_value{0};
    CAmount sum_effective{0};
    CAmount bump_fees{0};
    for (const COutput& coin : chosen) {
        sum_value += coin.txout.nValue;
        sum_effective += coin.GetEffectiveValue();
        bump_fees += coin.ancestor_bump_fees;
    }

    if (std::any_of(recipients.begin(), recipients.end(), [](const CRecipient& r) { return r.fSubtractFeeFromAmount; })) {
        return sum_value;
    }

    // Both bounds must hold for a changeless send of X to succeed:
    // - coin selection covers recipients plus non-input fees from effective values;
    // - the exact signed fee does not exceed the inputs' raw value (CreateTransactionInternal omits the 2 witness WU
    //   from tx_noinputs_size, so per-input rounded fees can differ from the whole-transaction fee by a few satoshis).
    const CAmount x_sel{sum_effective - effective_feerate.GetFee(NonInputVsize(recipients))};
    const CAmount x_fee{sum_value - (effective_feerate.GetFee(sz.vsize) + bump_fees)};
    return std::max<CAmount>(0, std::min(x_sel, x_fee));
}

bilingual_str MaxSendableErrorMessage(const CWallet& wallet, const std::vector<CRecipient>& recipients,
                                      const CCoinControl& coin_control, const CFeeRate& effective_feerate)
{
    const CAmount x{MaxSendableInOneTx(wallet, recipients, coin_control, effective_feerate)};
    return strprintf(_("Amount needs more inputs than fit in one transaction. The most this wallet can send now in one transaction is %s MNH. Run consolidatecoins to merge small coins."),
                     FormatMoney(x));
}

std::optional<SelectionResult> SingleCoinSelection(const Groups& groups, const CAmount& nTargetValue,
                                                   const CoinSelectionParams& params,
                                                   int max_weight_no_change, int max_weight_with_change)
{
    if (!params.m_mnh_single_coin) return std::nullopt;

    std::vector<const OutputGroup*> singles;
    for (const OutputGroup& group : groups.positive_group) {
        if (group.m_outputs.size() == 1 && group.GetSelectionAmount() >= nTargetValue) {
            singles.push_back(&group);
        }
    }
    std::sort(singles.begin(), singles.end(), [](const OutputGroup* a, const OutputGroup* b) {
        if (a->GetSelectionAmount() != b->GetSelectionAmount()) return a->GetSelectionAmount() < b->GetSelectionAmount();
        return a->m_outputs[0]->outpoint < b->m_outputs[0]->outpoint;
    });

    std::optional<SelectionResult> best_no_change;
    std::optional<SelectionResult> best_with_change;
    for (const OutputGroup* group : singles) {
        SelectionResult cand(nTargetValue, SelectionAlgorithm::SINGLE_COIN);
        cand.AddInput(*group);
        const bool has_change{cand.GetChange(params.min_viable_change, params.m_change_fee) > 0};
        if (has_change) {
            if (best_with_change.has_value() || group->m_weight > max_weight_with_change) continue;
            cand.RecalculateWaste(params.min_viable_change, params.m_cost_of_change, params.m_change_fee);
            best_with_change = std::move(cand);
        } else {
            if (best_no_change.has_value() || group->m_weight > max_weight_no_change) continue;
            cand.RecalculateWaste(params.min_viable_change, params.m_cost_of_change, params.m_change_fee);
            best_no_change = std::move(cand);
        }
        if (best_no_change.has_value() && best_with_change.has_value()) break;
    }

    if (best_no_change.has_value() && best_with_change.has_value()) {
        if (SelectionIsBetter(*best_with_change, *best_no_change, params.m_fewest_inputs)) return best_with_change;
        return best_no_change;
    }
    if (best_no_change.has_value()) return best_no_change;
    return best_with_change;
}

ConsolidationResult ConsolidateCoins(CWallet& wallet, bool dry_run, int max_transactions,
                                     const std::optional<CFeeRate>& fee_rate)
{
    AssertLockHeld(wallet.cs_wallet);
    ConsolidationResult out;
    const auto fail = [&](ConsolidationError code, bilingual_str msg) {
        out.error = code;
        out.error_message = std::move(msg);
        return out;
    };
    const auto fail_at_current = [&](bilingual_str reason) {
        std::vector<std::string> hex_ids;
        hex_ids.reserve(out.txids.size());
        for (const Txid& id : out.txids) hex_ids.push_back(id.GetHex());
        return fail(ConsolidationError::WALLET_ERROR,
                    strprintf(_("consolidated %d transactions (%s), then failed: %s"),
                              static_cast<int>(out.txids.size()), util::Join(hex_ids, ", "), reason));
    };

    if (max_transactions < 1 || max_transactions > 100) {
        return fail(ConsolidationError::INVALID_PARAMETER, _("max_transactions must be between 1 and 100"));
    }

    CCoinControl coin_control;
    coin_control.m_min_depth = 1;
    coin_control.m_include_unsafe_inputs = false;
    coin_control.m_avoid_address_reuse = wallet.IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE);
    coin_control.m_avoid_partial_spends = false;
    if (fee_rate.has_value()) {
        coin_control.m_feerate = *fee_rate;
        coin_control.fOverrideFeeRate = false;
    }

    const MinimumFeeRateResult min_fee_rate{GetMinimumFeeRate(wallet, coin_control)};
    if (fee_rate.has_value() && min_fee_rate.fee_rate > *fee_rate) {
        bilingual_str msg{strprintf(_("Fee rate (%s) is lower than the minimum fee rate setting (%s)."),
                                    fee_rate->ToString(FeeRateFormat::SAT_VB),
                                    min_fee_rate.fee_rate.ToString(FeeRateFormat::SAT_VB))};
        if (min_fee_rate.fee_reason == FeeReason::REQUIRED) {
            msg += strprintf(_("\nConsider modifying %s (%s) or %s (%s)."),
                             "-mintxfee", wallet.m_min_fee.ToString(FeeRateFormat::SAT_VB),
                             "-minrelaytxfee", wallet.chain().relayMinFee().ToString(FeeRateFormat::SAT_VB));
        }
        return fail(ConsolidationError::INVALID_PARAMETER, std::move(msg));
    }
    if (min_fee_rate.fee_reason == FeeReason::FALLBACK && !wallet.m_allow_fallback_fee) {
        return fail(ConsolidationError::WALLET_ERROR,
                    strprintf(_("Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable %s."), "-fallbackfee"));
    }
    const CFeeRate effective_feerate{min_fee_rate.fee_rate};

    const CoinsResult available{AvailableCoins(wallet, &coin_control, effective_feerate)};
    std::vector<COutput> coins;
    for (const auto& [type, outs] : available.coins) {
        for (const COutput& coin : outs) {
            if (!coin.solvable || coin.input_bytes <= 0 || !coin.HasEffectiveValue()) continue;
            if (coin.GetEffectiveValue() <= 0) {
                ++out.skipped;
                continue;
            }
            coins.push_back(coin);
        }
    }
    std::sort(coins.begin(), coins.end(), [](const COutput& a, const COutput& b) {
        if (a.txout.nValue != b.txout.nValue) return a.txout.nValue < b.txout.nValue;
        return std::make_pair(a.outpoint.hash.GetHex(), a.outpoint.n) < std::make_pair(b.outpoint.hash.GetHex(), b.outpoint.n);
    });

    if (coins.size() < 2) {
        return fail(ConsolidationError::INSUFFICIENT_FUNDS,
                    strprintf(_("consolidatecoins requires at least 2 eligible confirmed coins, but the wallet has %d"),
                              static_cast<int>(coins.size())));
    }

    const OutputType out_type{wallet.m_default_address_type};
    FastRandomContext rng_fast;
    size_t pos{0};
    int built{0};
    while (built < max_transactions && coins.size() - pos >= 2) {
        const size_t take{std::min(MENHIR_MAX_INPUTS_PER_TX, coins.size() - pos)};
        const size_t group_start{pos};
        pos += take;

        std::optional<ReserveDestination> reservedest;
        CTxDestination dest;
        if (dry_run) {
            dest = PlaceholderDestination(out_type);
        } else {
            reservedest.emplace(&wallet, out_type);
            auto op_dest{reservedest->GetReservedDestination(/*internal=*/false)};
            if (!op_dest) return fail_at_current(util::ErrorString(op_dest));
            dest = *op_dest;
        }
        const CScript script{GetScriptForDestination(dest)};

        CMutableTransaction tx;
        tx.version = coin_control.m_version;
        CAmount sum_value{0};
        std::vector<CTxOut> spent;
        spent.reserve(take);
        tx.vin.reserve(take);
        for (size_t i = group_start; i < group_start + take; ++i) {
            sum_value += coins[i].txout.nValue;
            tx.vin.emplace_back(coins[i].outpoint, CScript{},
                                wallet.m_signal_rbf ? MAX_BIP125_RBF_SEQUENCE : CTxIn::MAX_SEQUENCE_NONFINAL);
            spent.push_back(coins[i].txout);
        }
        tx.vout.emplace_back(/*nValue=*/0, script);

        const TxSize sz{CalculateMaximumSignedTxSize(CTransaction(tx), &wallet, spent, /*coin_control=*/nullptr)};
        if (sz.vsize < 0 || sz.weight > MAX_STANDARD_TX_WEIGHT) {
            return fail_at_current(_("Transaction too large"));
        }
        const CAmount fee{effective_feerate.GetFee(sz.vsize)};
        const CAmount output_value{sum_value - fee};
        if (output_value <= 0 || IsDust(CTxOut(output_value, script), wallet.chain().relayDustFee(), Params().GetConsensus().p2mr)) {
            return fail_at_current(_("Transaction amount too small"));
        }
        tx.vout[0].nValue = output_value;
        DiscourageFeeSniping(tx, rng_fast, wallet.chain(), wallet.GetLastBlockHash(), wallet.GetLastBlockHeight());

        if (dry_run) {
            ++built;
            out.inputs += take;
            out.fee += fee;
            out.outputs_value += output_value;
            continue;
        }

        if (!wallet.SignTransaction(tx)) {
            return fail_at_current(_("Signing transaction failed"));
        }
        CTransactionRef tx_ref{MakeTransactionRef(std::move(tx))};
        if (GetTransactionWeight(*tx_ref) > MAX_STANDARD_TX_WEIGHT) {
            return fail_at_current(_("Transaction too large"));
        }
        if (fee > wallet.m_default_max_tx_fee) {
            return fail_at_current(TransactionErrorString(TransactionError::MAX_FEE_EXCEEDED));
        }
        if (gArgs.GetBoolArg("-walletrejectlongchains", DEFAULT_WALLET_REJECT_LONG_CHAINS)) {
            auto limits{wallet.chain().checkChainLimits(tx_ref)};
            if (!limits) return fail_at_current(util::ErrorString(limits));
        }

        const Txid txid{tx_ref->GetHash()};
        wallet.CommitTransaction(tx_ref);
        if (wallet.GetBroadcastTransactions()) {
            const CWalletTx* wtx{Assert(wallet.GetWalletTx(txid))};
            if (!wtx->InMempool() && wallet.GetTxDepthInMainChain(*wtx) == 0) {
                return fail_at_current(_("Transaction was not accepted to the mempool"));
            }
        }
        reservedest->KeepDestination();
        ++built;
        out.txids.push_back(txid);
        out.inputs += take;
        out.fee += fee;
        out.outputs_value += output_value;
    }
    return out;
}
} // namespace wallet

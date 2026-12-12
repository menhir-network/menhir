// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <chainparams.h>
#include <core_io.h>
#include <policy/feerate.h>
#include <rpc/protocol.h>
#include <rpc/util.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/menhir_consolidation.h>
#include <wallet/menhir_limits.h>
#include <wallet/rpc/util.h>
#include <wallet/wallet.h>

#include <optional>
#include <string>

#include <univalue.h>

namespace wallet {
RPCMethod consolidatecoins()
{
    return RPCMethod{
        "consolidatecoins",
        "Merge confirmed, mature, unlocked and safe coins into one output per transaction to reduce the number of UTXOs.\n"
        "Coins are selected smallest first (ties by txid, then vout) and grouped into transactions of at most " +
            strprintf("%d", static_cast<int>(MENHIR_MAX_INPUTS_PER_TX)) + " inputs, each paying everything minus its fee to a new address of the wallet.\n"
        "Uneconomic coins at the fee rate are skipped and counted in 'skipped'. A group needs at least 2 coins, and a group\n"
        "whose output would be dust after the fee is not built. Only available on Menhir chains.",
        {
            {"dry_run", RPCArg::Type::BOOL, RPCArg::Default{false}, "Only compute the plan: take no address from the keypool, sign nothing, and leave the wallet and mempool unchanged."},
            {"max_transactions", RPCArg::Type::NUM, RPCArg::Default{1}, "Maximum number of consolidation transactions to build (1-100)."},
            {"fee_rate", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"not set, fall back to wallet fee estimation"}, "Specify a fee rate in " + CURRENCY_ATOM + "/vB."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::ARR, "txids", "The transaction ids broadcast (empty with dry_run).",
                    {{RPCResult::Type::STR_HEX, "", "The transaction id."}}},
                {RPCResult::Type::NUM, "inputs", "The number of inputs spent (or planned with dry_run)."},
                {RPCResult::Type::STR_AMOUNT, "fee", "The total fee paid (or planned with dry_run) in " + CURRENCY_UNIT + "."},
                {RPCResult::Type::STR_AMOUNT, "outputs_value", "The total value of the consolidated outputs in " + CURRENCY_UNIT + "."},
                {RPCResult::Type::NUM, "skipped", "The number of eligible coins skipped as uneconomic at the fee rate."},
            }
        },
        RPCExamples{
            "\nPreview consolidating up to 3 transactions\n" + HelpExampleCli("consolidatecoins", "true 3") +
            "\nConsolidate up to 2 transactions at 2 " + CURRENCY_ATOM + "/vB\n" + HelpExampleCli("-named consolidatecoins", "max_transactions=2 fee_rate=2")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
        {
            if (!MnhConsolidationEnabled(Params())) {
                throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Method not found");
            }
            std::shared_ptr<CWallet> const pwallet{GetWalletForJSONRPCRequest(request)};
            if (!pwallet) return UniValue::VNULL;

            pwallet->BlockUntilSyncedToCurrentChain();
            LOCK(pwallet->cs_wallet);

            if (pwallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Error: Private keys are disabled for this wallet");
            }
            EnsureWalletIsUnlocked(*pwallet);

            const bool dry_run{!request.params[0].isNull() && request.params[0].get_bool()};
            const int max_transactions{request.params[1].isNull() ? 1 : request.params[1].getInt<int>()};
            std::optional<CFeeRate> fee_rate;
            if (!request.params[2].isNull()) {
                fee_rate = CFeeRate{AmountFromValue(request.params[2], /*decimals=*/3)};
            }

            const ConsolidationResult res{ConsolidateCoins(*pwallet, dry_run, max_transactions, fee_rate)};
            if (!res) {
                int code{RPC_WALLET_ERROR};
                if (res.error == ConsolidationError::INVALID_PARAMETER) {
                    code = RPC_INVALID_PARAMETER;
                } else if (res.error == ConsolidationError::INSUFFICIENT_FUNDS) {
                    code = RPC_WALLET_INSUFFICIENT_FUNDS;
                }
                throw JSONRPCError(code, res.error_message.original);
            }

            UniValue result(UniValue::VOBJ);
            UniValue txids(UniValue::VARR);
            for (const Txid& txid : res.txids) txids.push_back(txid.GetHex());
            result.pushKV("txids", std::move(txids));
            result.pushKV("inputs", res.inputs);
            result.pushKV("fee", ValueFromAmount(res.fee));
            result.pushKV("outputs_value", ValueFromAmount(res.outputs_value));
            result.pushKV("skipped", res.skipped);
            return result;
        },
    };
}
} // namespace wallet

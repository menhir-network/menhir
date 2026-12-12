// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_WALLET_MENHIR_CONSOLIDATION_H
#define BITCOIN_WALLET_MENHIR_CONSOLIDATION_H

#include <addresstype.h>
#include <consensus/amount.h>
#include <outputtype.h>
#include <policy/feerate.h>
#include <primitives/transaction_identifier.h>
#include <util/translation.h>
#include <wallet/coinselection.h>
#include <wallet/wallet.h>

#include <cstddef>
#include <optional>
#include <vector>

class CChainParams;

namespace wallet {
class CCoinControl;

/** MNH-112 (#6436): whether the chain enables the Menhir wallet consolidation features. */
bool MnhConsolidationEnabled(const CChainParams& params);

/** A destination of the given output type with the same serialized size as a wallet address, taking no keypool entry. */
CTxDestination PlaceholderDestination(OutputType type);

enum class ConsolidationError {
    NONE = 0,
    INVALID_PARAMETER,
    WALLET_ERROR,
    INSUFFICIENT_FUNDS,
};

struct ConsolidationResult {
    std::vector<Txid> txids;
    size_t inputs{0};
    CAmount fee{0};
    CAmount outputs_value{0};
    size_t skipped{0};
    ConsolidationError error{ConsolidationError::NONE};
    bilingual_str error_message{};

    explicit operator bool() const { return error == ConsolidationError::NONE; }
};

/** MNH-112: merge confirmed, mature, unlocked, safe coins in groups of at most MENHIR_MAX_INPUTS_PER_TX inputs. */
ConsolidationResult ConsolidateCoins(CWallet& wallet, bool dry_run, int max_transactions,
                                     const std::optional<CFeeRate>& fee_rate)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
} // namespace wallet

#endif // BITCOIN_WALLET_MENHIR_CONSOLIDATION_H

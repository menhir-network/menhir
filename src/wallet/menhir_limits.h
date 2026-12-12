// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_WALLET_MENHIR_LIMITS_H
#define BITCOIN_WALLET_MENHIR_LIMITS_H

#include <cstddef>

namespace wallet {
/** MNH-112: largest input count of one consolidatecoins transaction (MNH-111: k=23 accepted at 398,080 WU,
 * k=24 refused at 415,386 WU). Must equal TX_INPUT_LIMIT in contrib/menhir/faucet/fund_daily.py
 * (enforced by test/lint/lint-menhir-limits.py); the measured limit supersedes the earlier 80% rule. */
inline constexpr size_t MENHIR_MAX_INPUTS_PER_TX = 23;
static_assert(MENHIR_MAX_INPUTS_PER_TX >= 2);
} // namespace wallet

#endif // BITCOIN_WALLET_MENHIR_LIMITS_H

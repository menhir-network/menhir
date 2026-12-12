// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_PQONLY_H
#define BITCOIN_SCRIPT_PQONLY_H

#include <script/script.h>

/**
 * Whether an output script is one a chain whose consensus sets pq_only_outputs
 * can pay: a P2MR output, or an output starting with OP_RETURN (MNH-2).
 *
 * This is the single definition of that rule; consensus and the RPC refusal of
 * MNH-49 both call it.
 */
bool IsPqOnlyOutput(const CScript& script);

#endif // BITCOIN_SCRIPT_PQONLY_H

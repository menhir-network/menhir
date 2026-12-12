// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_RPC_BACKUP_H
#define BITCOIN_WALLET_RPC_BACKUP_H

#include <sync.h>
#include <wallet/wallet.h>

namespace wallet {
class CWallet;

/**
 * Stores the Menhir seed of a blank descriptor wallet from its 32 bytes of entropy (MNH-8.2, ADR 0015 item 7): the
 * receive (0') and change (1') ranged descriptors, their entropy and their keypools, in one database transaction.
 * Both descriptors are written as the active p2mr descriptors of the wallet (MNH-8.3): receive external, change internal.
 * Throws a JSONRPCError, with nothing stored, when the database refuses a write or refuses the commit.
 * The caller holds cs_wallet and has checked that the wallet has no seed, no other descriptor and no transaction, and
 * that it is unlocked (sethdwords on a blank wallet, or the creation of a wallet on a Menhir chain).
 */
void SetMenhirSeed(CWallet& wallet, const CKeyingMaterial& entropy) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
} // namespace wallet

#endif // BITCOIN_WALLET_RPC_BACKUP_H

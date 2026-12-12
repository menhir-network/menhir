// Copyright (c) 2026 The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_UTIL_MNH_HIGH_WATER_H
#define BITCOIN_TEST_UTIL_MNH_HIGH_WATER_H

#include <chain.h>

#include <algorithm>

/**
 * Sets the high-water clock of a test block index whose pprev and nTime are already set, exactly as AddToBlockIndex does
 * (src/node/blockstorage.cpp): nTimeMax = max(pprev->nTimeMax, nTime), or nTime for the genesis block.
 */
inline void SetHighWaterClock(CBlockIndex& block)
{
    block.nTimeMax = block.pprev ? std::max(block.pprev->nTimeMax, block.nTime) : block.nTime;
}

#endif // BITCOIN_TEST_UTIL_MNH_HIGH_WATER_H

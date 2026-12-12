// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POW_H
#define BITCOIN_POW_H

#include <consensus/params.h>

#include <cstdint>
#include <functional>
#include <string>

class CBlockHeader;
class CBlockIndex;
class uint256;
class arith_uint256;

/**
 * Convert nBits value to target.
 *
 * @param[in] nBits     compact representation of the target
 * @param[in] pow_limit PoW limit (consensus parameter)
 *
 * @return              the proof-of-work target or nullopt if the nBits value
 *                      is invalid (due to overflow or exceeding pow_limit)
 */
std::optional<arith_uint256> DeriveTarget(unsigned int nBits, uint256 pow_limit);

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params&);
unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params&);

/**
 * ASERT (aserti3-2d) next target: refTarget scaled by 2^((nTimeDiff - nPowTargetSpacing * (nHeightDiff + 1)) / nHalfLife),
 * with 16-bit fractional exponent, clamped to [1, powLimit]. nTimeDiff and nHeightDiff are measured from the anchor.
 * See doc/menhir/adr/0004-asert-half-life.md, section 2.
 */
arith_uint256 CalculateASERT(const arith_uint256& refTarget, int64_t nPowTargetSpacing, int64_t nTimeDiff, int64_t nHeightDiff, const arith_uint256& powLimit, int64_t nHalfLife);

/**
 * The absolute rule's aserti3-2d tail (MNH-6, CalculateASERT only): refTarget scaled by 2^(exponent / 2^16) with a cubic
 * fit of 2^(frac / 2^16), exponent in units of 2^-16, saturated to powLimit and floored at 1. Declared here so that the
 * unit tests can reach the target before compaction.
 */
arith_uint256 ScaleASERTTarget(const arith_uint256& refTarget, int64_t exponent, const arith_uint256& powLimit);

/**
 * The MNH-6.1 relative rule's tail: the same scaling as ScaleASERTTarget, with 2^(frac / 2^16) computed by a degree-8
 * Taylor series in Q64 (integer only). Its mean error per block on Exp(600) gaps is 1.9e-8 log2, against 9.4e-5 for the
 * cubic; see doc/menhir/adr/0004-asert-half-life.md, section 6.
 */
arith_uint256 ScaleRelativeTarget(const arith_uint256& refTarget, int64_t exponent, const arith_uint256& powLimit);

/**
 * Exponent of the MNH-6.1 relative rule, in units of 2^-16: round((g - S) * 2^16 / H) + round(e * 2^16 / E), each division
 * rounded to the nearest integer, ties up. g is the gap term and e the ease term, as in GetNextRelativeASERTWorkRequired.
 */
int64_t RelativeExponent(int64_t g, int64_t e, const Consensus::Params& params);

/**
 * Revision 5 nBits encoder (CTO #4590): the compact value nearest to target, not above powLimit, ties up. The candidates are
 * GetCompact(target) and the next compact value; mantissa 0x7fffff carries into the exponent (mantissa 0x8000, one byte larger).
 * An exact target keeps GetCompact, so the result is canonical and SetCompact(EncodeNearestCompact(t)) encodes to the same bits.
 * Used by the relative rule only; GetCompact is unchanged for the absolute rule and the upstream chains.
 */
uint32_t EncodeNearestCompact(const arith_uint256& target, const arith_uint256& powLimit);

/**
 * MNH-72: whether the nBits of a candidate on pindexPrev can depend on the candidate's own time for some time up to
 * max_time. Only the relative rule has such a term: the ease e = max(0, time - m(P) - C) is positive exactly past
 * m(P) + C, with m(P) = pindexPrev->GetBlockTimeMax(). False unless params carries the relative rule
 * (nAsertHalfLife > 0 and fAsertRelative). getblocktemplate uses it to decide whether a miner may roll the block time
 * (src/rpc/mining.cpp).
 */
bool AsertRelativeEaseReachable(const CBlockIndex* pindexPrev, int64_t max_time, const Consensus::Params& params);

/** Check whether a block hash satisfies the proof-of-work requirement specified by nBits */
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params&);
bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params&);

/**
 * MNH-11.2: proof of work of a header in either lane. A header whose nVersion carries the AuxPoW bit of params is
 * checked by its AuxPoW proof (chain ID, the merge-mining predicates, the parent's hash against nBits); any other
 * header by its own hash, as before.
 */
bool CheckProofOfWork(const CBlockHeader& header, const Consensus::Params& params);
/** As above; on failure error names the failed predicate, for example "auxpow-magic-absent"; empty for an own-hash failure. */
bool CheckProofOfWork(const CBlockHeader& header, const Consensus::Params& params, std::string& error);
/** MNH-11.2: whether nVersion carries the AuxPoW bit of params. False on every chain whose bit is 0. */
bool IsAuxPowVersion(int32_t nVersion, const Consensus::Params& params);
/**
 * MNH-101 (#5995): the proof-of-work lane of a header at height, the lane gate of the contextual header check. On a chain
 * whose AuxPoW bit is 0 every header is in the one lane. Otherwise the own-hash lane (bit clear) is reachable only below
 * nAuxpowStartHeight: from it on a header without the bit is rejected with "auxpow-required", whatever its own hash, and
 * below it a header with the bit is rejected with "auxpow-not-active". Checks the lane only; CheckProofOfWork checks the proof.
 */
bool CheckAuxPowLane(const CBlockHeader& header, int height, const Consensus::Params& params, std::string& error);
/** MNH-101 (#5998): whether a block at this height carries its proof of work as an AuxPoW: the chain has the bit and height >= nAuxpowStartHeight. */
bool AuxPowRequiredAt(int height, const Consensus::Params& params);
/** MNH-101 (#5998): nVersion with the AuxPoW bit and chain ID of params, its base version (low byte) kept, as createauxblock sets them. */
int32_t AuxPowVersion(int32_t nVersion, const Consensus::Params& params);
/**
 * MNH-101 (#5998): the one place that gives a generated block its AuxPoW on a chain where AuxPowRequiredAt holds. Sets the
 * AuxPoW bit and chain ID of block.nVersion, then attaches a filler parent (DESIGN, merged mining): an 80-byte parent header
 * of version 1 whose only transaction is a coinbase that commits to the block hash (chain tree of size 1). The parent nonce is
 * ground from 0, one try per parent hash counted in max_tries, until the parent hash meets nBits. A filler that the commitment check refuses (MNH-98.5: an aux hash that holds the magic
 * twice) spends one try, and the next nonce of the block is tried. Returns false when max_tries
 * runs out or interrupted() is true first. block.hashMerkleRoot must be final: the block hash is taken here.
 */
bool AttachFillerAuxPow(CBlockHeader& block, const Consensus::Params& params, uint64_t& max_tries, const std::function<bool()>& interrupted);

/**
 * Return false if the proof-of-work requirement specified by new_nbits at a
 * given height is not possible, given the proof-of-work on the prior block as
 * specified by old_nbits.
 *
 * This function only checks that the new value is within a factor of 4 of the
 * old value for blocks at the difficulty adjustment interval, and otherwise
 * requires the values to be the same.
 *
 * Always returns true on networks where min difficulty blocks are allowed,
 * such as regtest/testnet.
 */
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits);

/**
 * Revision 5: with the relative rule on, the new nBits must lie between the hardest and the easiest step of the rule from
 * old_nbits, where old_high_water is the high-water clock m(P) of the parent (CBlockIndex::nTimeMax) and new_time is the
 * header's time. See pow.cpp and doc/menhir/adr/0004-asert-half-life.md, section 6.
 */
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits, int64_t old_high_water, int64_t new_time);

#endif // BITCOIN_POW_H

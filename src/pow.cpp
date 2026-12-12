// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow.h>

#include <arith_uint256.h>
#include <chain.h>
#include <primitives/block.h>
#include <uint256.h>
#include <util/check.h>

#include <algorithm>
#include <cstdlib>

namespace {

/** Exponent resolution of aserti3-2d: 2^16 steps per doubling of the target. */
constexpr int ASERT_RADIX_BITS{16};

/** MNH-6.1 relative rule: the clamp C of the parent gap, and the start of the ease (seconds). */
constexpr int64_t ASERT_RELATIVE_CLAMP{14400};
/** MNH-6.1 relative rule: the half-life E of the ease, in seconds. */
constexpr int64_t ASERT_EASE_HALF_LIFE{43200};

/** Taylor coefficients of 2^x = sum_k c_k x^k, c_k = ln(2)^k / k!, for k = 1..8, in Q64 (value * 2^64, rounded to nearest). */
constexpr uint64_t ASERT_EXP2_TAYLOR_Q64[9]{0, 12786308645202655660ULL, 4431396893595737425ULL, 1023870087579328454ULL,
                                            177423166116318949ULL, 24596073471909060ULL, 2841449829983172ULL,
                                            281363276907910ULL, 24378270262728ULL};

/** Widen a 256-bit value to 512 bits, so that the product with the 17-bit factor cannot overflow. */
base_uint<512> Widen(const arith_uint256& x)
{
    base_uint<512> wide{};
    for (int i{0}; i < 4; ++i) {
        wide |= base_uint<512>{(x >> (64 * i)).GetLow64()} << (64 * i);
    }
    return wide;
}

/** Narrow a value that is known to fit in 256 bits. */
arith_uint256 Narrow(const base_uint<512>& x)
{
    arith_uint256 narrow{};
    for (int i{0}; i < 4; ++i) {
        narrow |= arith_uint256{(x >> (64 * i)).GetLow64()} << (64 * i);
    }
    return narrow;
}

/**
 * next = refTarget * factor * 2^nNetShift, saturated to powLimit and floored at 1, where factor = 2^16 * 2^(frac / 2^16)
 * and nNetShift = shifts - 16 (see ScaleASERTTarget).
 */
arith_uint256 ShiftScaledTarget(const arith_uint256& refTarget, uint64_t factor, int64_t nNetShift, const arith_uint256& powLimit)
{
    base_uint<512> next{Widen(refTarget)};
    next *= static_cast<uint32_t>(factor); // factor < 2^17, so refTarget * factor < 2^273
    if (nNetShift <= 0) {
        // Right shifts of 512 bits or more leave zero; the clamp keeps the shift in range.
        next >>= static_cast<unsigned int>(nNetShift < -512 ? 512 : -nNetShift);
    } else {
        // A left shift that would discard high bits is above powLimit: saturate instead.
        if (nNetShift >= 256 || static_cast<int64_t>(next.bits()) + nNetShift > 256) return powLimit;
        next <<= static_cast<unsigned int>(nNetShift);
    }
    if (next.bits() > 256) return powLimit;

    const arith_uint256 target{Narrow(next)};
    if (target.bits() == 0) return arith_uint256{1};
    return target > powLimit ? powLimit : target;
}

/** a / b rounded to the nearest integer, ties toward +infinity, for b > 0 and |a| < 2^62. */
int64_t DivRoundNearest(int64_t a, int64_t b)
{
    // floor((2a + b) / 2b). C++ division truncates toward zero, so an inexact negative quotient is one too high.
    const int64_t n{2 * a + b};
    const int64_t d{2 * b};
    int64_t q{n / d};
    if (n % d != 0 && n < 0) --q;
    return q;
}

/**
 * 2^(frac / 2^16) * 2^16 for 0 <= frac < 2^16, in units of 2^-16: Horner's rule on the Q64 series of 2^x at x = frac / 2^16.
 * Every product is exact: (acc * frac) >> 16 is computed as hi * frac * 2^16 + ((lo * frac) >> 16), with acc = hi * 2^32 + lo,
 * so no 128-bit product is needed. acc_1 = (2^x - 1) / x < 2^64, and x * acc_1 + 2^47 < 2^64 for every frac < 2^16.
 */
uint64_t RelativeFactor(uint64_t frac)
{
    const auto scale = [frac](uint64_t acc) {
        return ((((acc >> 32) * frac) << 16) + (((acc & 0xFFFFFFFFULL) * frac) >> 16));
    };
    uint64_t acc{ASERT_EXP2_TAYLOR_Q64[8]};
    for (int k{7}; k >= 1; --k) acc = ASERT_EXP2_TAYLOR_Q64[k] + scale(acc);
    // 2^x * 2^64 = 2^64 + x * acc_1, so the factor is 2^16 + ((x * acc_1 + 2^47) >> 48).
    return (uint64_t{1} << ASERT_RADIX_BITS) + ((scale(acc) + (uint64_t{1} << 47)) >> 48);
}

/**
 * ASERT retarget for chains with Consensus::Params::nAsertHalfLife > 0. The anchor is the genesis block
 * (height 0), whose virtual parent is one target spacing earlier. See doc/menhir/adr/0004-asert-half-life.md.
 * pblock is the candidate header. The current rule reads only the parent chain and the anchor, so pblock is
 * unused; it is passed through so that a later real-time term (MNH-6.1) can read the candidate time without
 * re-plumbing miner, validation and RPC callers. CalculateASERT stays a pure function of its arguments.
 */
unsigned int GetNextASERTWorkRequired(const CBlockIndex* pindexPrev, [[maybe_unused]] const CBlockHeader* pblock, const Consensus::Params& params)
{
    const CBlockIndex* pindexAnchor{pindexPrev->GetAncestor(0)};
    assert(pindexAnchor != nullptr);
    arith_uint256 refTarget;
    refTarget.SetCompact(pindexAnchor->nBits);
    const int64_t nAnchorParentTime{pindexAnchor->GetBlockTime() - params.nPowTargetSpacing};
    return CalculateASERT(refTarget, params.nPowTargetSpacing, pindexPrev->GetBlockTime() - nAnchorParentTime,
                          pindexPrev->nHeight - pindexAnchor->nHeight, UintToArith256(params.powLimit),
                          params.nAsertHalfLife).GetCompact();
}

/** nBits of the relative rule from nBits of the reference P, the gap term g and the ease term e, rounded to compact. */
unsigned int RelativeStep(unsigned int p_nbits, int64_t g, int64_t e, const Consensus::Params& params)
{
    arith_uint256 refTarget;
    refTarget.SetCompact(p_nbits);
    const arith_uint256 powLimit{UintToArith256(params.powLimit)};
    const arith_uint256 target{ScaleRelativeTarget(refTarget, RelativeExponent(g, e, params), powLimit)};
    // The only consensus call of EncodeNearestCompact, whose contract (pow.h) is target <= powLimit. ScaleRelativeTarget saturates at
    // powLimit, so this holds for every input. Assume is a no-op unless G_ABORT_ON_FAILED_ASSUME (debug and fuzz builds, util/check.h).
    Assume(target <= powLimit);
    return EncodeNearestCompact(target, powLimit);
}

/**
 * MNH-6.1 revision 5: relative capped ASERT on the high-water clock, for chains with nAsertHalfLife > 0 and fAsertRelative.
 * Block B has parent P and grandparent G. The high-water clock of a block X is m(X) = CBlockIndex::nTimeMax, the maximum of
 * the times of X and its ancestors; the rule is doc/menhir/adr/0004-asert-half-life.md, section 6:
 *   g = min(m(P) - m(G), +C), or S when P is the anchor (height 0);
 *   e = max(0, B.time - m(P) - C);
 *   exponent = round((g - S) * 2^16 / H) + round(e * 2^16 / E), each division rounded to the nearest integer, ties up;
 *   nBits(B) = EncodeNearestCompact(ScaleRelativeTarget(target(P), exponent, powLimit)), with target(P) = SetCompact(P.nBits).
 * m never decreases along a chain, so g lies in [0, C]: a parent stamped below the high-water clock makes no progress.
 * No absolute schedule: time lost in a stall is not repaid, because the reference is the parent's own target.
 * Overflow: m and the times are uint32_t values, so m(P) - m(G) and B.time - m(P) lie in (-2^32, 2^32); e < 2^32 and
 * |e * 2^16| < 2^48. g is in [0, C], so |(g - S) * 2^16| < 2^40. Both terms fit in int64 for every H >= 1; the exponent
 * saturates and the target floors at 1 for any value of it (ScaleASERTTarget shifts by at most 512 bits).
 * pblock is the candidate header; its time sets e, so it must not be null.
 */
unsigned int GetNextRelativeASERTWorkRequired(const CBlockIndex* pindexPrev, const CBlockHeader* pblock, const Consensus::Params& params)
{
    assert(pblock != nullptr);
    assert(params.nPowTargetSpacing > 0 && params.nAsertHalfLife > 0);
    const int64_t mPrev{pindexPrev->GetBlockTimeMax()};
    assert(mPrev >= pindexPrev->GetBlockTime());

    int64_t g{params.nPowTargetSpacing};
    if (pindexPrev->nHeight > 0) {
        const int64_t mGap{mPrev - pindexPrev->pprev->GetBlockTimeMax()};
        assert(mGap >= 0);
        g = std::min<int64_t>(mGap, ASERT_RELATIVE_CLAMP);
    }
    const int64_t e{std::max<int64_t>(0, pblock->GetBlockTime() - mPrev - ASERT_RELATIVE_CLAMP)};
    assert(e < (int64_t{1} << 32));
    return RelativeStep(pindexPrev->nBits, g, e, params);
}

} // namespace

uint32_t EncodeNearestCompact(const arith_uint256& target, const arith_uint256& powLimit)
{
    const uint32_t down{target.GetCompact()};
    arith_uint256 lo;
    lo.SetCompact(down);
    // The next compact value up: mantissa + 1, or at mantissa 0x7fffff the same value one byte larger with mantissa 0x8000.
    const uint32_t up{(down & 0x007fffff) == 0x007fffff ? (((down >> 24) + 1) << 24) | 0x008000 : down + 1};
    arith_uint256 hi;
    hi.SetCompact(up);
    // An exact target keeps GetCompact: up to three bytes the compact form is exact, and mantissa + 1 is then the same integer.
    const uint32_t bits{target != lo && (target - lo) * 2 >= hi - lo ? up : down};
    arith_uint256 rounded;
    rounded.SetCompact(bits);
    return rounded > powLimit ? powLimit.GetCompact() : bits;
}

arith_uint256 ScaleASERTTarget(const arith_uint256& refTarget, int64_t exponent, const arith_uint256& powLimit)
{
    const int64_t shifts{exponent >> ASERT_RADIX_BITS};
    const uint64_t frac{static_cast<uint64_t>(exponent & ((int64_t{1} << ASERT_RADIX_BITS) - 1))};

    // 2^(frac / 2^16) * 2^16, cubic fit of aserti3-2d (MNH-6, absolute rule). The polynomial is below 2^64 for every frac < 2^16.
    const uint64_t factor{(uint64_t{1} << ASERT_RADIX_BITS) + ((195766423245049ULL * frac + 971821376ULL * frac * frac + 5127ULL * frac * frac * frac + (uint64_t{1} << 47)) >> 48)};
    return ShiftScaledTarget(refTarget, factor, shifts - ASERT_RADIX_BITS, powLimit);
}

arith_uint256 ScaleRelativeTarget(const arith_uint256& refTarget, int64_t exponent, const arith_uint256& powLimit)
{
    const int64_t shifts{exponent >> ASERT_RADIX_BITS};
    const uint64_t frac{static_cast<uint64_t>(exponent & ((int64_t{1} << ASERT_RADIX_BITS) - 1))};
    return ShiftScaledTarget(refTarget, RelativeFactor(frac), shifts - ASERT_RADIX_BITS, powLimit);
}

int64_t RelativeExponent(int64_t g, int64_t e, const Consensus::Params& params)
{
    return DivRoundNearest((g - params.nPowTargetSpacing) * (int64_t{1} << ASERT_RADIX_BITS), params.nAsertHalfLife) +
           DivRoundNearest(e * (int64_t{1} << ASERT_RADIX_BITS), ASERT_EASE_HALF_LIFE);
}

arith_uint256 CalculateASERT(const arith_uint256& refTarget, int64_t nPowTargetSpacing, int64_t nTimeDiff, int64_t nHeightDiff, const arith_uint256& powLimit, int64_t nHalfLife)
{
    assert(refTarget != arith_uint256{} && refTarget <= powLimit);
    assert(nPowTargetSpacing > 0 && nHalfLife > 0 && nHeightDiff >= 0);
    // Bounds the exponent numerator below 2^63 after the 2^16 scaling. Valid timestamps and heights stay far inside it.
    const int64_t nDrift{nTimeDiff - nPowTargetSpacing * nHeightDiff};
    assert(nDrift > -(int64_t{1} << 46) && nDrift < (int64_t{1} << 46));

    // exponent = (nTimeDiff - nPowTargetSpacing * (nHeightDiff + 1)) / nHalfLife, in units of 2^-16.
    // Integer division truncates toward zero; the shift below rounds toward minus infinity.
    const int64_t exponent{((nTimeDiff - nPowTargetSpacing * (nHeightDiff + 1)) * (int64_t{1} << ASERT_RADIX_BITS)) / nHalfLife};
    return ScaleASERTTarget(refTarget, exponent, powLimit);
}

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
    assert(pindexLast != nullptr);
    if (params.nAsertHalfLife > 0) {
        if (params.fAsertRelative) return GetNextRelativeASERTWorkRequired(pindexLast, pblock, params);
        return GetNextASERTWorkRequired(pindexLast, pblock, params);
    }
    unsigned int nProofOfWorkLimit = UintToArith256(params.powLimit).GetCompact();

    // Only change once per difficulty adjustment interval
    if ((pindexLast->nHeight+1) % params.DifficultyAdjustmentInterval() != 0)
    {
        if (params.fPowAllowMinDifficultyBlocks)
        {
            // Special difficulty rule for testnet:
            // If the new block's timestamp is more than 2* 10 minutes
            // then it MUST be a min-difficulty block.
            if (pblock->GetBlockTime() > pindexLast->GetBlockTime() + params.nPowTargetSpacing*2)
                return nProofOfWorkLimit;
            else
            {
                // Return the last non-special-min-difficulty-rules-block
                const CBlockIndex* pindex = pindexLast;
                while (pindex->pprev && pindex->nHeight % params.DifficultyAdjustmentInterval() != 0 && pindex->nBits == nProofOfWorkLimit)
                    pindex = pindex->pprev;
                return pindex->nBits;
            }
        }
        return pindexLast->nBits;
    }

    // Go back by what we want to be 14 days worth of blocks
    int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
    assert(nHeightFirst >= 0);
    const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
    assert(pindexFirst);

    return CalculateNextWorkRequired(pindexLast, pindexFirst->GetBlockTime(), params);
}

unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params& params)
{
    if (params.fPowNoRetargeting)
        return pindexLast->nBits;

    // Limit adjustment step
    int64_t nActualTimespan = pindexLast->GetBlockTime() - nFirstBlockTime;
    if (nActualTimespan < params.nPowTargetTimespan/4)
        nActualTimespan = params.nPowTargetTimespan/4;
    if (nActualTimespan > params.nPowTargetTimespan*4)
        nActualTimespan = params.nPowTargetTimespan*4;

    // Retarget
    const arith_uint256 bnPowLimit = UintToArith256(params.powLimit);
    arith_uint256 bnNew;

    // Special difficulty rule for Testnet4
    if (params.enforce_BIP94) {
        // Here we use the first block of the difficulty period. This way
        // the real difficulty is always preserved in the first block as
        // it is not allowed to use the min-difficulty exception.
        int nHeightFirst = pindexLast->nHeight - (params.DifficultyAdjustmentInterval()-1);
        const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
        bnNew.SetCompact(pindexFirst->nBits);
    } else {
        bnNew.SetCompact(pindexLast->nBits);
    }

    bnNew *= nActualTimespan;
    bnNew /= params.nPowTargetTimespan;

    if (bnNew > bnPowLimit)
        bnNew = bnPowLimit;

    return bnNew.GetCompact();
}

// MNH-6.1 revision 5 (#4542): with the relative rule on, both sides are bounded by steps of the rule from old_nbits, with the
// parent's high-water clock m(P) = old_high_water and the header's own time new_time. The hardest step is g = 0, e = 0; the
// easiest is g = +C with e = max(0, new_time - m(P) - C). Both are rounded to compact like the rule, and new_nbits must lie
// between them. Other chains keep the four-argument rule.
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits, int64_t old_high_water, int64_t new_time)
{
    if (params.nAsertHalfLife > 0 && params.fAsertRelative) {
        const int64_t e{std::max<int64_t>(0, new_time - old_high_water - ASERT_RELATIVE_CLAMP)};
        arith_uint256 hardest;
        hardest.SetCompact(RelativeStep(old_nbits, 0, 0, params));
        arith_uint256 easiest;
        easiest.SetCompact(RelativeStep(old_nbits, ASERT_RELATIVE_CLAMP, e, params));
        arith_uint256 observed;
        observed.SetCompact(new_nbits);
        return hardest <= observed && observed <= easiest;
    }
    return PermittedDifficultyTransition(params, height, old_nbits, new_nbits);
}

// Check that on difficulty adjustments, the new difficulty does not increase
// or decrease beyond the permitted limits.
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits)
{
    // ASERT chains: a valid header may move the target far in one step (timestamps admit large swings),
    // so the upstream bound is not applied; minimum chain work and contextual checks still are. Without header times the
    // relative rule's easing bound cannot be evaluated, so this form permits every ASERT transition; the six-argument form
    // bounds it (MNH-6.1).
    if (params.nAsertHalfLife > 0) return true;
    if (params.fPowAllowMinDifficultyBlocks) return true;

    if (height % params.DifficultyAdjustmentInterval() == 0) {
        int64_t smallest_timespan = params.nPowTargetTimespan/4;
        int64_t largest_timespan = params.nPowTargetTimespan*4;

        const arith_uint256 pow_limit = UintToArith256(params.powLimit);
        arith_uint256 observed_new_target;
        observed_new_target.SetCompact(new_nbits);

        // Calculate the largest difficulty value possible:
        arith_uint256 largest_difficulty_target;
        largest_difficulty_target.SetCompact(old_nbits);
        largest_difficulty_target *= largest_timespan;
        largest_difficulty_target /= params.nPowTargetTimespan;

        if (largest_difficulty_target > pow_limit) {
            largest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 maximum_new_target;
        maximum_new_target.SetCompact(largest_difficulty_target.GetCompact());
        if (maximum_new_target < observed_new_target) return false;

        // Calculate the smallest difficulty value possible:
        arith_uint256 smallest_difficulty_target;
        smallest_difficulty_target.SetCompact(old_nbits);
        smallest_difficulty_target *= smallest_timespan;
        smallest_difficulty_target /= params.nPowTargetTimespan;

        if (smallest_difficulty_target > pow_limit) {
            smallest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 minimum_new_target;
        minimum_new_target.SetCompact(smallest_difficulty_target.GetCompact());
        if (minimum_new_target > observed_new_target) return false;
    } else if (old_nbits != new_nbits) {
        return false;
    }
    return true;
}

// Bypasses the actual proof of work check during fuzz testing with a simplified validation checking whether
// the most significant bit of the last byte of the hash is set.
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    if (EnableFuzzDeterminism()) return (hash.data()[31] & 0x80) == 0;
    return CheckProofOfWorkImpl(hash, nBits, params);
}

std::optional<arith_uint256> DeriveTarget(unsigned int nBits, const uint256 pow_limit)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(pow_limit))
        return {};

    return bnTarget;
}

bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    auto bnTarget{DeriveTarget(nBits, params.powLimit)};
    if (!bnTarget) return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget)
        return false;

    return true;
}

bool IsAuxPowVersion(int32_t nVersion, const Consensus::Params& params)
{
    return params.nAuxpowVersionBit != 0 && (nVersion & (int32_t{1} << params.nAuxpowVersionBit));
}

bool AuxPowRequiredAt(int height, const Consensus::Params& params)
{
    return params.nAuxpowVersionBit != 0 && height >= params.nAuxpowStartHeight;
}

int32_t AuxPowVersion(int32_t nVersion, const Consensus::Params& params)
{
    return (nVersion & 0xff) | (int32_t{1} << params.nAuxpowVersionBit) | (int32_t{params.nAuxpowChainId} << 16);
}

bool CheckAuxPowLane(const CBlockHeader& header, int height, const Consensus::Params& params, std::string& error)
{
    error.clear();
    if (params.nAuxpowVersionBit == 0) return true;
    const bool aux{IsAuxPowVersion(header.nVersion, params)};
    if (aux && height < params.nAuxpowStartHeight) {
        error = "auxpow-not-active";
        return false;
    }
    if (!aux && AuxPowRequiredAt(height, params)) {
        error = "auxpow-required";
        return false;
    }
    return true;
}

bool CheckProofOfWork(const CBlockHeader& header, const Consensus::Params& params, std::string& error)
{
    error.clear();
    if (!IsAuxPowVersion(header.nVersion, params)) {
        return CheckProofOfWork(header.GetHash(), header.nBits, params);
    }
    if (!header.auxpow) {
        error = "auxpow-missing";
        return false;
    }
    if (header.GetChainId() != static_cast<int32_t>(params.nAuxpowChainId)) {
        error = "auxpow-chain-id";
        return false;
    }
    if (!header.auxpow->Check(header.GetHash(), params.nAuxpowChainId, params.nAuxpowVersionBit, error)) {
        return false;
    }
    if (!CheckProofOfWork(header.auxpow->getParentBlockHash(), header.nBits, params)) {
        error = "auxpow-parent-hash-above-target";
        return false;
    }
    return true;
}

bool CheckProofOfWork(const CBlockHeader& header, const Consensus::Params& params)
{
    std::string error;
    return CheckProofOfWork(header, params, error);
}

bool AsertRelativeEaseReachable(const CBlockIndex* pindexPrev, int64_t max_time, const Consensus::Params& params)
{
    assert(pindexPrev != nullptr);
    if (params.nAsertHalfLife <= 0 || !params.fAsertRelative) return false;
    return max_time > pindexPrev->GetBlockTimeMax() + ASERT_RELATIVE_CLAMP;
}

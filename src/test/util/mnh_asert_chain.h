// Copyright (c) 2026 The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_UTIL_MNH_ASERT_CHAIN_H
#define BITCOIN_TEST_UTIL_MNH_ASERT_CHAIN_H

#include <arith_uint256.h>
#include <chain.h>
#include <consensus/params.h>
#include <kernel/chainparams.h>
#include <pow.h>
#include <primitives/block.h>
#include <test/util/mnh_high_water.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <optional>
#include <string>
#include <vector>

// The MNH-6.1 revision 5 chain model and its two properties, shared by the relative ASERT unit tests and the fuzz target.
// Rule and constants: doc/menhir/adr/0004-asert-half-life.md, section 6.

constexpr int64_t SPACING{600};
constexpr int64_t CLAMP{14400};
constexpr int64_t EASE_HALF_LIFE{43200};
constexpr int64_t DAY{86400};
constexpr int64_t HALF_LIFE{21600}; // H of Menhir main, the production setting (MNH-6.7, #5019, #5030)
constexpr int64_t FUTURE_LIMIT{7200};

/** Menhir main's consensus parameters, with the relative rule on (the production setting) or off (MNH-6, absolute). */
inline Consensus::Params MainParams(bool relative)
{
    Consensus::Params params{CChainParams::Main()->GetConsensus()};
    params.fAsertRelative = relative;
    return params;
}

/**
 * A synthetic block index chain: genesis at height 0, then blocks with the given times and nBits. Labelled synthetic: no
 * header is mined and no proof of work is checked. GetNextWorkRequired reads only the times, nBits and high-water clocks.
 */
class Chain {
public:
    Chain(int64_t genesis_time, uint32_t genesis_bits)
    {
        Append(genesis_time, genesis_bits);
    }

    const CBlockIndex* Append(int64_t time, uint32_t bits)
    {
        CBlockIndex* prev{m_blocks.empty() ? nullptr : &m_blocks.back()};
        CBlockIndex& block{m_blocks.emplace_back()};
        block.pprev = prev;
        block.nHeight = prev ? prev->nHeight + 1 : 0;
        block.nTime = static_cast<uint32_t>(time);
        block.nBits = bits;
        SetHighWaterClock(block);
        block.BuildSkip();
        // The hash of the header this block stands for: GetBlockHeader and GetBlockHash (read by HeadersSyncState) need it.
        block.phashBlock = &m_hashes.emplace_back(block.GetBlockHeader().GetHash());
        return &block;
    }

    const CBlockIndex& Tip() const { return m_blocks.back(); }
    const CBlockIndex& At(size_t height) const { return m_blocks[height]; }
    size_t Size() const { return m_blocks.size(); }

private:
    std::deque<CBlockIndex> m_blocks;
    std::deque<uint256> m_hashes;
};

/** nBits of a block with time candidate_time whose parent is prev. */
inline uint32_t NextBits(const CBlockIndex* prev, int64_t candidate_time, const Consensus::Params& params)
{
    CBlockHeader header{};
    header.nTime = static_cast<uint32_t>(candidate_time);
    return GetNextWorkRequired(prev, &header, params);
}

inline arith_uint256 TargetOf(uint32_t bits)
{
    arith_uint256 target;
    target.SetCompact(bits);
    return target;
}

/** Stamp validity of the rule: MTP < stamp <= real + 7,200 (the future limit). */
inline bool ValidStamp(int64_t stamp, int64_t mtp, int64_t real)
{
    return stamp > mtp && stamp <= real + FUTURE_LIMIT;
}

inline const arith_uint256& PowLimit()
{
    static const arith_uint256 limit{UintToArith256(MainParams(true).powLimit)};
    return limit;
}

/** nBits of the hardest step of the rule from ref_bits (g = 0, e = 0), computed here from the exponent with the rule's own
 * encoder: GetCompact truncates, and at H = 12 h it lands one compact unit below EncodeNearestCompact (MNH-6.5, #4878). */
inline uint32_t HardestBits(uint32_t ref_bits)
{
    const Consensus::Params params{MainParams(true)};
    return EncodeNearestCompact(ScaleRelativeTarget(TargetOf(ref_bits), RelativeExponent(0, 0, params), PowLimit()), PowLimit());
}

/**
 * Per-block tolerance of property 2: n * 2^-14 bits for n blocks, the spec's value (MNH-6.1-r4 change 5, #4610). The measured error
 * of the relative factor is 2^-16.5 bits per step (scale_relative_error_bound) and the compact rounding of one step is at most
 * 0.5 ulp (ADR 0004, section 6). MNH_ASERT_PROPERTY_TOLERANCE_LOG2 overrides the exponent for measurement only (the committed default is -14).
 */
inline double PropertyTolerancePerBlock()
{
    int exponent{-14};
    if (const char* e{std::getenv("MNH_ASERT_PROPERTY_TOLERANCE_LOG2")}) exponent = ToIntegral<int>(e).value_or(exponent);
    return std::exp2(static_cast<double>(exponent));
}

/**
 * Property 1 at every height (target(h) >= the hardest step from its parent), and the future limit m(h) <= real(h) + 7,200.
 * reals[h] is the real time of block h.
 */
inline std::optional<std::string> CheckProperty1(const Chain& chain, const std::vector<int64_t>& reals)
{
    for (size_t n{1}; n < chain.Size(); ++n) {
        const CBlockIndex& block{chain.At(n)};
        if (TargetOf(block.nBits) < TargetOf(HardestBits(block.pprev->nBits))) {
            return strprintf("property 1 fails at height %d", n);
        }
        if (block.GetBlockTimeMax() > reals[n] + FUTURE_LIMIT) {
            return strprintf("m(tip) exceeds real time + 7,200 at height %d", n);
        }
    }
    return std::nullopt;
}

/**
 * Property 2 over every window, credit once (derivation in ADR 0004 section 6): for every tip h and every anchor block a < h, with k = h - a,
 *   log2(target(h) / target(a)) <= (m(h) - m(P_a) - S k) / H + k 2^-14,
 * where P_a is the parent of a. The parent of the anchor is virtual with m(P_0) = m(anchor) - S, the convention of
 * GetNextASERTWorkRequired (the anchor's child is charged g = S). The bound charges the gap of each parent to its child, so the
 * telescoped sum runs to m(h - 1) and the tip's own advance is kept as slack.
 */
inline std::optional<std::string> CheckProperty2(const Chain& chain)
{
    const size_t size{chain.Size()};
    const double tolerance_per_block{PropertyTolerancePerBlock()};
    std::vector<double> log2_target(size);
    std::vector<int64_t> m_parent(size);  // m(P_a) for every block a
    for (size_t h{0}; h < size; ++h) log2_target[h] = std::log2(TargetOf(chain.At(h).nBits).getdouble());
    m_parent[0] = chain.At(0).GetBlockTimeMax() - SPACING;
    for (size_t a{1}; a < size; ++a) m_parent[a] = chain.At(a - 1).GetBlockTimeMax();
    for (size_t n{1}; n < size; ++n) {
        const int64_t m_tip{chain.At(n).GetBlockTimeMax()};
        for (size_t a{0}; a < n; ++a) {
            const int64_t k{static_cast<int64_t>(n - a)};
            const double lhs{log2_target[n] - log2_target[a]};
            const double rhs{static_cast<double>(m_tip - m_parent[a] - SPACING * k) / HALF_LIFE + static_cast<double>(k) * tolerance_per_block};
            if (lhs > rhs) {
                return strprintf("property 2 fails at height %d from anchor block %d: log2 gain %.6f > bound %.6f", n, a, lhs, rhs);
            }
        }
    }
    return std::nullopt;
}

/** Both properties: property 1 first, then property 2. */
inline std::optional<std::string> CheckProperties(const Chain& chain, const std::vector<int64_t>& reals)
{
    if (const auto failure{CheckProperty1(chain, reals)}) return failure;
    return CheckProperty2(chain);
}

/**
 * The nearest-rounding oracle of EncodeNearestCompact (pow.cpp, MNH-6.1 revision 5), in the form of the unit sweep of
 * nearest_encoder_invariants (mnh_asert_relative_tests.cpp): the next compact value up is taken exactly when target is above its
 * truncation lo and at least half a step above it, ties up. Where that value is above limit, the encoder returns limit's compact value
 * (the clamp), and the choice is then not observable. Test only: the encoder is not changed.
 */
inline void AssertNearestCompact(const arith_uint256& target, const arith_uint256& limit, uint32_t bits)
{
    Assert(target != 0 && target <= limit);
    const uint32_t down{target.GetCompact()};
    arith_uint256 lo;
    lo.SetCompact(down);
    const uint32_t up{(down & 0x007fffffU) == 0x007fffffU ? (((down >> 24) + 1) << 24) | 0x008000U : down + 1};
    arith_uint256 hi;
    hi.SetCompact(up);
    const bool tie_up{target != lo && (target - lo) * 2 >= hi - lo};
    if (tie_up && hi > limit) {
        Assert(bits == limit.GetCompact());
    } else {
        Assert((bits == up) == tie_up);
        Assert(bits == up || bits == down);
    }
}

#endif // BITCOIN_TEST_UTIL_MNH_ASERT_CHAIN_H

// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <chain.h>
#include <consensus/params.h>
#include <kernel/chainparams.h>
#include <pow.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/util/mnh_asert_chain.h>
#include <uint256.h>
#include <util/check.h>

#include <array>
#include <cstdint>
#include <vector>

namespace {

constexpr int64_t STEP_TIME{1'700'000'000};

/**
 * The chains of the relative rule with their own powLimit (Main, TestNet, and mnhregtest with the rule on), then two synthetic
 * limits: 2^255 - 1, the mnhregtest limit as a 255-bit bound, and 1, the smallest target.
 */
const std::vector<Consensus::Params>& StepCases()
{
    static const std::vector<Consensus::Params> cases{[] {
        std::vector<Consensus::Params> out;
        out.push_back(CChainParams::Main()->GetConsensus());
        out.push_back(CChainParams::TestNet()->GetConsensus());
        CChainParams::RegTestOptions options{};
        options.asert_half_life = 7200;
        options.asert_relative = true;
        out.push_back(CChainParams::MnhRegTest(options)->GetConsensus());
        Consensus::Params synthetic{CChainParams::Main()->GetConsensus()};
        synthetic.powLimit = uint256{"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        out.push_back(synthetic);
        synthetic.powLimit = uint256{"0000000000000000000000000000000000000000000000000000000000000001"};
        out.push_back(synthetic);
        return out;
    }()};
    return cases;
}

/** nBits after a parent P (height 2, nBits parent_bits, time p_time) whose parent G (height 1) has time g_time. */
uint32_t StepBits(const Consensus::Params& params, uint32_t genesis_bits, uint32_t parent_bits, int64_t g_time, int64_t p_time, int64_t candidate)
{
    Chain chain{STEP_TIME, genesis_bits};
    chain.Append(g_time, genesis_bits);
    chain.Append(p_time, parent_bits);
    return NextBits(&chain.Tip(), candidate, params);
}

} // namespace

/**
 * Fuzz target of the whole MNH-6.1 revision 5 step (RelativeStep, pow.cpp) through GetNextWorkRequired, on every chain of the
 * relative rule and two synthetic limits. The input chooses the chain, a parent target in [1, powLimit], the parent's gap and the
 * candidate time, so the gap term g and the ease term e cover their whole range. Each step is a canonical nBits: no sign bit, no
 * overflow when read back, nonzero, at most powLimit, and a fixed point of encode. The top case is checked first, for every chain.
 */
FUZZ_TARGET(mnh_asert_relative_step)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const auto& cases{StepCases()};
    const Consensus::Params& params{cases[provider.ConsumeIntegralInRange<size_t>(0, cases.size() - 1)]};
    const arith_uint256 limit{UintToArith256(params.powLimit)};
    const uint32_t limit_bits{limit.GetCompact()};

    // Top case: a parent at powLimit keeps powLimit at ratio one (g = spacing, e = 0), where the nearest rounding of powLimit goes up
    // past the limit and the encoder clamps it back. A long gap saturates the step at powLimit as well.
    const int64_t t0{STEP_TIME};
    Assert(StepBits(params, limit_bits, limit_bits, t0, t0 + SPACING, t0 + SPACING + CLAMP) == limit_bits);
    Assert(StepBits(params, limit_bits, limit_bits, t0, t0 + SPACING, t0 + SPACING + 1000 * DAY) == limit_bits);

    // The parent's target in [1, powLimit]: four random limbs masked with powLimit, and 1 when the mask is zero.
    arith_uint256 raw;
    for (int i{0}; i < 4; ++i) raw |= arith_uint256{provider.ConsumeIntegral<uint64_t>()} << (64 * i);
    arith_uint256 parent{raw & limit};
    if (parent == 0) parent = arith_uint256{1};
    const int64_t g_time{STEP_TIME + provider.ConsumeIntegralInRange<int64_t>(0, int64_t{1} << 24)};
    const int64_t p_time{g_time + provider.ConsumeIntegralInRange<int64_t>(-(int64_t{1} << 20), int64_t{1} << 20)};
    const int64_t candidate{STEP_TIME + provider.ConsumeIntegralInRange<int64_t>(0, int64_t{1} << 26)};
    const uint32_t bits{StepBits(params, limit_bits, parent.GetCompact(), g_time, p_time, candidate)};

    // The step is a valid nBits, and a fixed point of encode.
    arith_uint256 target;
    bool negative{false}, overflow{false};
    target.SetCompact(bits, &negative, &overflow);
    Assert(!negative);
    Assert(!overflow);
    Assert(target != 0);
    Assert(target <= limit);
    Assert(target.GetCompact() == bits);
    Assert(EncodeNearestCompact(target, limit) == bits);
    // The nearest-rounding oracle (MNH-6.1.3) on the encoder inputs of this step: its own scaled target, ScaleRelativeTarget of the
    // parent's target by the exponent of the gap term g and the ease term e (RelativeStep), and the neighbours of the parent's target,
    // with powLimit itself. An exact tie sits half a step above the truncation of the parent's target, and half a step below it.
    arith_uint256 ref;
    ref.SetCompact(parent.GetCompact());
    const int64_t gap_term{provider.ConsumeIntegralInRange<int64_t>(0, CLAMP)};
    const int64_t ease_term{provider.ConsumeIntegralInRange<int64_t>(0, (int64_t{1} << 32) - 1)};
    const arith_uint256 scaled{ScaleRelativeTarget(ref, RelativeExponent(gap_term, ease_term, params), limit)};
    AssertNearestCompact(scaled, limit, EncodeNearestCompact(scaled, limit));
    const uint32_t parent_size{parent.GetCompact() >> 24};
    arith_uint256 half;
    if (parent_size >= 4) half = arith_uint256{1} << (8 * (parent_size - 3) - 1);
    const arith_uint256 one{1};
    const std::array<arith_uint256, 8> neighbours{ref, ref + one, ref - one, ref + half, ref + half - one, ref - half,
                                                  ref - half + one, limit};
    for (const arith_uint256& candidate : neighbours) {
        if (candidate == 0 || candidate > limit) continue;
        AssertNearestCompact(candidate, limit, EncodeNearestCompact(candidate, limit));
    }
}

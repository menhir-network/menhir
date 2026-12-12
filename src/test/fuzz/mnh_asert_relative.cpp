// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <consensus/params.h>
#include <pow.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/util/mnh_asert_chain.h>
#include <util/check.h>

#include <cstdint>
#include <vector>

namespace {

constexpr int64_t FUZZ_BASE_TIME{1'700'000'000};
constexpr size_t MAX_BLOCKS{500};

} // namespace

/**
 * Fuzz target of the MNH-6.1 revision 5 rule: the two predicates of the unit tests (CheckProperty1, CheckProperty2) on chains the input
 * builds. The input chooses the anchor target (powLimit x 2^-x, x in [8, 40]); then each block gets a gap (one target spacing, or a pause
 * of up to 7 days) and a stamp (MTP + 1, real + 7,200, or any value between them). Blocks are added while the rule gives a target above the
 * floor, up to 500 of them. Both properties must hold on the resulting chain. The input then gives targets to the nBits encoder.
 */
FUZZ_TARGET(mnh_asert_relative)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};
    const auto whole{provider.ConsumeIntegralInRange<unsigned int>(8, 40)};
    const auto frac{provider.ConsumeIntegralInRange<uint32_t>(1, 0xffffffffU)};
    arith_uint256 anchor_target{PowLimit() >> whole};
    anchor_target *= frac;
    anchor_target >>= 32;
    if (anchor_target == 0) anchor_target = 1;

    const Consensus::Params params{MainParams(true)};
    Chain chain{FUZZ_BASE_TIME, anchor_target.GetCompact()};
    std::vector<int64_t> reals{FUZZ_BASE_TIME};
    int64_t real{FUZZ_BASE_TIME};
    while (chain.Size() <= MAX_BLOCKS && provider.remaining_bytes() > 0) {
        const int64_t gap{provider.ConsumeBool() ? 1 + provider.ConsumeIntegralInRange<int64_t>(0, 7 * DAY - 1)
                                                 : 1 + provider.ConsumeIntegralInRange<int64_t>(0, 2 * SPACING)};
        real += gap;
        const int64_t mtp{chain.Tip().GetMedianTimePast()};
        const int64_t lo{mtp + 1};
        const int64_t hi{real + FUTURE_LIMIT};  // lo <= hi: the previous real time is below real, so mtp < real + 7,200
        const auto choice{provider.ConsumeIntegralInRange<uint8_t>(0, 2)};
        int64_t stamp{lo};
        if (choice == 1) {
            stamp = hi;
        } else if (choice == 2) {
            stamp = provider.ConsumeIntegralInRange<int64_t>(lo, hi);
        }
        Assert(ValidStamp(stamp, mtp, real));
        const uint32_t bits{NextBits(&chain.Tip(), stamp, params)};
        if (TargetOf(bits) == arith_uint256{1}) break;  // the floor: the chain ends here, as in the unit tests
        chain.Append(stamp, bits);
        reals.push_back(real);
    }
    Assert(!CheckProperty1(chain, reals).has_value());
    Assert(!CheckProperty2(chain).has_value());

    // The nBits encoder of the relative rule (CTO #4590), on targets the input chooses in [1, powLimit]. Its contract (pow.h) is
    // target <= powLimit, and the only consensus caller saturates there before it encodes (RelativeStep, pow.cpp), so an input above
    // powLimit is outside the domain and is skipped (decision #4628). Above powLimit the encoder can round up to a compact value that
    // overflows 256 bits and returns it unclamped (EncodeNearestCompact, pow.cpp). Each encoding of a nonzero target in the domain is
    // canonical (no sign bit, no overflow when read back), nonzero, never above powLimit, and a fixed point of encode after SetCompact.
    // Each is also the nearest compact value, ties up, clamped at powLimit: AssertNearestCompact (MNH-6.1.3).
    // A zero target is skipped (it encodes to 0, pinned by the unit tests); a shift can also truncate a nonzero input to zero in 256 bits.
    // The whole step, from a parent target and its gap and ease terms, is the target mnh_asert_relative_step.
    const arith_uint256 limit{PowLimit()};
    while (provider.remaining_bytes() >= 9) {
        arith_uint256 target{provider.ConsumeIntegral<uint64_t>()};
        target <<= provider.ConsumeIntegralInRange<unsigned int>(0, 255);
        if (target == 0 || target > limit) continue;
        const uint32_t bits{EncodeNearestCompact(target, limit)};
        AssertNearestCompact(target, limit, bits);
        arith_uint256 back;
        bool negative{false}, overflow{false};
        back.SetCompact(bits, &negative, &overflow);
        Assert(!negative);
        Assert(!overflow);
        Assert(back != 0);
        Assert(back <= limit);
        Assert(EncodeNearestCompact(back, limit) == bits);
    }
}

// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <pow.h>
#include <primitives/block.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <util/overflow.h>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

void initialize_pow()
{
    SelectParams(ChainType::MAIN);
}

FUZZ_TARGET(pow, .init = initialize_pow)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    const Consensus::Params& consensus_params = Params().GetConsensus();
    std::vector<std::unique_ptr<CBlockIndex>> blocks;
    const uint32_t fixed_time = fuzzed_data_provider.ConsumeIntegral<uint32_t>();
    const uint32_t fixed_bits = fuzzed_data_provider.ConsumeIntegral<uint32_t>();
    LIMITED_WHILE (fuzzed_data_provider.remaining_bytes() > 0, 10000) {
        const std::optional<CBlockHeader> block_header = ConsumeDeserializable<CBlockHeader>(fuzzed_data_provider);
        if (!block_header) {
            continue;
        }
        CBlockIndex& current_block{
            *blocks.emplace_back(std::make_unique<CBlockIndex>(*block_header))};
        {
            CBlockIndex* previous_block = blocks.empty() ? nullptr : PickValue(fuzzed_data_provider, blocks).get();
            const int current_height = (previous_block != nullptr && previous_block->nHeight != std::numeric_limits<int>::max()) ? previous_block->nHeight + 1 : 0;
            if (fuzzed_data_provider.ConsumeBool()) {
                current_block.pprev = previous_block;
            }
            if (fuzzed_data_provider.ConsumeBool()) {
                current_block.nHeight = current_height;
            }
            if (fuzzed_data_provider.ConsumeBool()) {
                const uint32_t seconds = current_height * consensus_params.nPowTargetSpacing;
                if (!AdditionOverflow(fixed_time, seconds)) {
                    current_block.nTime = fixed_time + seconds;
                }
            }
            if (fuzzed_data_provider.ConsumeBool()) {
                current_block.nBits = fixed_bits;
            }
            if (fuzzed_data_provider.ConsumeBool()) {
                current_block.nChainWork = previous_block != nullptr ? previous_block->nChainWork + GetBlockProof(*previous_block) : arith_uint256{0};
            } else {
                current_block.nChainWork = ConsumeArithUInt256(fuzzed_data_provider);
            }
        }
        {
            (void)GetBlockProof(current_block);
            (void)CalculateNextWorkRequired(&current_block, fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(0, std::numeric_limits<int64_t>::max()), consensus_params);
            if (current_block.nHeight != std::numeric_limits<int>::max() && current_block.nHeight - (consensus_params.DifficultyAdjustmentInterval() - 1) >= 0) {
                (void)GetNextWorkRequired(&current_block, &(*block_header), consensus_params);
            }
        }
        {
            const auto& to = PickValue(fuzzed_data_provider, blocks);
            const auto& from = PickValue(fuzzed_data_provider, blocks);
            const auto& tip = PickValue(fuzzed_data_provider, blocks);
            try {
                (void)GetBlockProofEquivalentTime(*to, *from, *tip, consensus_params);
            } catch (const uint_error&) {
            }
        }
        {
            const std::optional<uint256> hash = ConsumeDeserializable<uint256>(fuzzed_data_provider);
            if (hash) {
                (void)CheckProofOfWorkImpl(*hash, fuzzed_data_provider.ConsumeIntegral<unsigned int>(), consensus_params);
            }
        }
    }
}


FUZZ_TARGET(pow_transition, .init = initialize_pow)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    const Consensus::Params& consensus_params{Params().GetConsensus()};
    std::vector<std::unique_ptr<CBlockIndex>> blocks;
    constexpr int64_t relative_clamp{14400}; // C: ASERT_RELATIVE_CLAMP, src/pow.cpp:23 (anonymous namespace, not exported)
    // Drawn first: ConsumeIntegralInRange reads from the end of the input, and each later draw takes bytes further in, so a draw
    // made late finds no data in a short input. Most inputs of this target's corpus are 15 to 21 bytes, so the parent's nBits
    // (selector, size and mantissa: 5 bytes) comes before the times (12 bytes). 16 bits: a uniform draw, no modulo bias.
    const int64_t ease_draw{fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(0, 65535)};

    // The parent's nBits. In 99 runs of 100 it is a compact target that DeriveTarget (src/pow.cpp:382) accepts: the size byte
    // runs from 3 to the size of powLimit's compact form, and the mantissa is nonzero and, at that size, at most powLimit's
    // mantissa, so the target is never above powLimit and needs no clamp. The tenth run keeps 32 raw bits, so zero, negative
    // and overflowing targets still reach the rejection path. The selector is taken modulo 100: the corpus holds many multiples of
    // 10 (0x00, 0x0a), and modulo 10 sent about a quarter of the runs down the raw branch. A run out of input data takes the valid branch.
    const arith_uint256 pow_limit = UintToArith256(consensus_params.powLimit);
    const uint32_t limit_bits{pow_limit.GetCompact()};
    uint32_t nbits;
    if (fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 99) == 99) {
        nbits = fuzzed_data_provider.ConsumeIntegral<uint32_t>();
    } else {
        // The size is counted down from powLimit's, so a run out of input data takes a target near the top of the range.
        const uint32_t limit_size{limit_bits >> 24};
        const uint32_t size{limit_size - fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(0, limit_size - 3)};
        const uint32_t mantissa_max{size == limit_size ? limit_bits & 0x007fffff : 0x007fffff};
        const uint32_t mantissa{fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(1, mantissa_max)};
        nbits = (size << 24) | mantissa;
    }
    arith_uint256 old_target;
    old_target.SetCompact(nbits);
    if (old_target > pow_limit) {
        nbits = pow_limit.GetCompact();
    }

    // The header times stay 3C below the top of the uint32_t range. The candidate sits at most 2C above m(P) + C, so its time
    // never reaches UINT32_MAX and the upper clamp below cannot bind: near the top the ease would be zero whatever the draw.
    const uint32_t time_max{std::numeric_limits<uint32_t>::max() - 3 * static_cast<uint32_t>(relative_clamp)};
    const uint32_t old_time{fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(0, time_max)};
    const uint32_t new_time{fuzzed_data_provider.ConsumeIntegralInRange<uint32_t>(0, time_max)};
    const int32_t version{fuzzed_data_provider.ConsumeIntegral<int32_t>()};
    // Create one difficulty adjustment period worth of headers
    for (int height = 0; height < consensus_params.DifficultyAdjustmentInterval(); ++height) {
        CBlockHeader header;
        header.nVersion = version;
        header.nTime = old_time;
        header.nBits = nbits;
        if (height == consensus_params.DifficultyAdjustmentInterval() - 1) {
            header.nTime = new_time;
        }
        auto current_block{std::make_unique<CBlockIndex>(header)};
        current_block->pprev = blocks.empty() ? nullptr : blocks.back().get();
        current_block->nHeight = height;
        // High-water clock as AddToBlockIndex sets it (src/node/blockstorage.cpp:246), read by the relative rule.
        current_block->nTimeMax = current_block->pprev ? std::max(current_block->pprev->nTimeMax, current_block->nTime)
                                                       : current_block->nTime;
        blocks.emplace_back(std::move(current_block));
    }
    auto last_block{blocks.back().get()};
    // The relative rule's clamp C = 14400 s (ASERT_RELATIVE_CLAMP, src/pow.cpp:23, in an anonymous namespace, so not reachable
    // from here). The candidate's time sets its ease e = max(0, time - m(P) - C) (src/pow.cpp:162), where m(P) is the
    // parent's high-water clock, last_block->GetBlockTimeMax().
    const int64_t high_water{last_block->GetBlockTimeMax()};
    // The time is the ease edge m(P) + C plus an offset from the draw, in [-C, +2C]: e is positive for the draws below two thirds
    // of the range and zero above, so both sides of the edge are built. The sum is clamped to the uint32_t range of a header time.
    const int64_t offset{2 * relative_clamp - ease_draw * (3 * relative_clamp) / 65536};
    CBlockHeader candidate{};
    const int64_t edge_time{std::clamp<int64_t>(high_water + relative_clamp + offset, 0, std::numeric_limits<uint32_t>::max())};
    candidate.nTime = static_cast<uint32_t>(edge_time);
    unsigned int new_nbits{GetNextWorkRequired(last_block, &candidate, consensus_params)};
    // The six-argument form (src/pow.cpp:303, declared in src/pow.h:99) takes m(P), the parent's high-water
    // clock nTimeMax, not its raw time.
    Assert(PermittedDifficultyTransition(consensus_params, last_block->nHeight + 1, last_block->nBits, new_nbits,
                                         high_water, candidate.GetBlockTime()));
    // The permitted band cannot see a rule without its ease: e = 0 lies inside [hardest, easiest]. So the rule's nBits is also
    // recomputed from the chain built here, with the gap term g = min(m(P) - m(G), C) (src/pow.cpp:160) and the ease e, through
    // the tail and the encoder that src/pow.h exports. The oracle pins C too: a different C changes g or e on the first draw.
    const int64_t gap{std::min<int64_t>(high_water - last_block->pprev->GetBlockTimeMax(), relative_clamp)};
    const int64_t ease{std::max<int64_t>(0, candidate.GetBlockTime() - high_water - relative_clamp)};
    arith_uint256 reference;
    reference.SetCompact(last_block->nBits);
    const arith_uint256 expected{ScaleRelativeTarget(reference, RelativeExponent(gap, ease, consensus_params), pow_limit)};
    Assert(new_nbits == EncodeNearestCompact(expected, pow_limit));
}

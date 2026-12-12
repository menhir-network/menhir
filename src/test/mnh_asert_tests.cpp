// Copyright (c) 2026 The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <chain.h>
#include <consensus/params.h>
#include <kernel/chainparams.h>
#include <pow.h>
#include <primitives/block.h>
#include <uint256.h>

#include <test/data/asert/run01.txt.h>
#include <test/data/asert/run02.txt.h>
#include <test/data/asert/run03.txt.h>
#include <test/data/asert/run04.txt.h>
#include <test/data/asert/run05.txt.h>
#include <test/data/asert/run06.txt.h>
#include <test/data/asert/run07.txt.h>
#include <test/data/asert/run08.txt.h>
#include <test/data/asert/run09.txt.h>
#include <test/data/asert/run10.txt.h>
#include <test/data/asert/run11.txt.h>
#include <test/data/asert/run12.txt.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <fstream>
#include <iterator>
#include <memory>
#include <random>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

// ASERT (aserti3-2d) tests. The external vectors come from the Bitcoin Cash Node generator, see
// src/test/data/asert/README.md. Normative rules: doc/menhir/adr/0004-asert-half-life.md.

namespace {

constexpr int64_t SPACING{600};
constexpr int64_t BCHN_MAIN_HALF_LIFE{2 * 24 * 60 * 60};

arith_uint256 MainPowLimit()
{
    return UintToArith256(uint256{"00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"});
}

std::string_view AsText(std::span<const std::byte> data)
{
    return {reinterpret_cast<const char*>(data.data()), data.size()};
}

std::string Trim(std::string s)
{
    const auto first{s.find_first_not_of(' ')};
    if (first == std::string::npos) return "";
    const auto last{s.find_last_not_of(' ')};
    return s.substr(first, last - first + 1);
}

/** Parses a whole number of a vector file. Locale-independent, unlike std::stoul. */
template <typename T>
T ParseNumber(std::string_view text, int base = 10)
{
    T value{};
    const char* last{text.data() + text.size()};
    const auto [ptr, ec]{std::from_chars(text.data(), last, value, base)};
    BOOST_REQUIRE(ec == std::errc{} && ptr == last);
    return value;
}

/** A hex field of a vector file: the target rows carry a 0x prefix, the header nBits may not. */
template <typename T>
T ParseHexField(std::string_view text)
{
    if (text.starts_with("0x")) text.remove_prefix(2);
    return ParseNumber<T>(text, 16);
}

/** Checks every row of one run file against the core. Returns the number of rows checked. */
size_t CheckRunFile(std::string_view text)
{
    // Heights are unsigned: run10 runs across the signed 64-bit maximum. Only their difference reaches the core.
    uint64_t anchor_height{0};
    int64_t anchor_time{0};
    uint32_t anchor_bits{0};
    struct Row { int64_t it; uint64_t height; int64_t time; uint32_t bits; };
    std::vector<Row> rows;

    std::istringstream in{std::string{text}};
    for (std::string line; std::getline(in, line);) {
        if (line.starts_with("# iteration")) continue;
        if (line.starts_with("##")) {
            const auto colon{line.find(':')};
            const std::string key{Trim(line.substr(2, colon - 2))};
            const std::string value{Trim(line.substr(colon + 1))};
            if (key == "anchor height") anchor_height = ParseNumber<uint64_t>(value);
            else if (key == "anchor parent time") anchor_time = ParseNumber<int64_t>(value);
            else if (key == "anchor nBits") anchor_bits = ParseHexField<uint32_t>(value);
            continue;
        }
        std::istringstream row{line};
        Row r{};
        std::string bits_hex;
        row >> r.it >> r.height >> r.time >> bits_hex;
        r.bits = ParseHexField<uint32_t>(bits_hex);
        rows.push_back(r);
    }

    arith_uint256 ref_target;
    bool negative{false}, overflow{false};
    ref_target.SetCompact(anchor_bits, &negative, &overflow);
    BOOST_REQUIRE(!negative && !overflow);
    for (const Row& r : rows) {
        const arith_uint256 got{CalculateASERT(ref_target, SPACING, r.time - anchor_time, static_cast<int64_t>(r.height - anchor_height), MainPowLimit(), BCHN_MAIN_HALF_LIFE)};
        BOOST_CHECK_MESSAGE(got.GetCompact() == r.bits, "iteration " << r.it << ": core 0x" << std::hex << got.GetCompact() << " != vector 0x" << r.bits);
    }
    return rows.size();
}

/** A block index chain: the genesis, then one tip at the given height and time. Labelled synthetic. */
struct SyntheticTip {
    std::deque<CBlockIndex> blocks;
    const CBlockIndex* tip{nullptr};

    // A full chain from genesis (height 0) to the tip: GetAncestor(0) walks every height. The blocks between sit on
    // the 600 s schedule; the tip time is the input under test.
    SyntheticTip(uint32_t genesis_time, uint32_t genesis_bits, int height, int64_t time)
    {
        CBlockIndex* prev{nullptr};
        for (int h{0}; h <= height; ++h) {
            CBlockIndex& block{blocks.emplace_back()};
            block.pprev = prev;
            block.nHeight = h;
            block.nTime = static_cast<uint32_t>(h == height ? time : genesis_time + SPACING * h);
            block.nBits = genesis_bits;
            block.nTimeMax = static_cast<unsigned int>(std::max<int64_t>(block.nTime, prev ? prev->nTimeMax : 0));
            block.BuildSkip();
            prev = &block;
        }
        tip = prev;
    }
};

unsigned int NextBits(const CBlockIndex* prev, const Consensus::Params& params, uint32_t candidate_time = 0)
{
    CBlockHeader header{};
    header.nTime = candidate_time;
    return GetNextWorkRequired(prev, &header, params);
}

} // namespace

BOOST_AUTO_TEST_SUITE(mnh_asert_tests)

BOOST_AUTO_TEST_CASE(asert_external_vectors)
{
    size_t total{0};
    const std::array<std::span<const std::byte>, 12> runs{
        test::data::run01, test::data::run02, test::data::run03, test::data::run04,
        test::data::run05, test::data::run06, test::data::run07, test::data::run08,
        test::data::run09, test::data::run10, test::data::run11, test::data::run12};
    for (const auto& run : runs) {
        total += CheckRunFile(AsText(run));
    }
    // The Python implementation reads the same 14000 rows (contrib/menhir/asert.py).
    BOOST_CHECK_EQUAL(total, 14000U);
}

/**
 * Dumps the core's output for 10,000 seeded inputs, for contrib/menhir/asert.py. The dump is written only when
 * MNH_ASERT_DUMP names a file: the line format is "ref_target spacing time_diff height_diff pow_limit half_life
 * next_target", targets in hex.
 */
BOOST_AUTO_TEST_CASE(asert_core_dump)
{
    std::ofstream out;
    if (const char* path{std::getenv("MNH_ASERT_DUMP")}) out.open(path);

    std::mt19937_64 rng{0x4d4e48}; // "MNH"
    static constexpr int64_t HALF_LIVES[]{60, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 345600, 31536000};
    const arith_uint256 mnh_regtest_limit{UintToArith256(uint256{"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"})};

    for (int i{0}; i < 10000; ++i) {
        arith_uint256 pow_limit;
        switch (i % 3) {
        case 0: pow_limit = MainPowLimit(); break;
        case 1: pow_limit = mnh_regtest_limit; break;
        default:
            for (int limb{0}; limb < 4; ++limb) pow_limit |= arith_uint256{rng()} << (64 * limb);
            pow_limit >>= static_cast<unsigned int>(rng() % 200);
        }

        arith_uint256 ref_target;
        if (rng() % 2 == 0) {
            ref_target = pow_limit >> static_cast<unsigned int>(rng() % 64);
        } else {
            // Compact rounding boundaries: a compact value with a random exponent and mantissa, clamped to powLimit.
            const uint32_t bits{static_cast<uint32_t>((3 + rng() % 30) << 24 | (rng() & 0x007fffff))};
            ref_target.SetCompact(bits);
            if (ref_target > pow_limit) ref_target = pow_limit;
        }
        if (ref_target.bits() == 0) ref_target = arith_uint256{1};

        const int64_t half_life{rng() % 2 == 0 ? HALF_LIVES[rng() % std::size(HALF_LIVES)]
                                               : 60 + static_cast<int64_t>(rng() % (31536000 - 60 + 1))};
        const int64_t height_diff{static_cast<int64_t>(rng() % 100000)};
        // Drift from the schedule: fractional exponents, and beyond +-64 half-lives (saturation).
        const int64_t drift_cap{int64_t{1} << 45};
        int64_t drift{0};
        if (rng() % 2 == 0) {
            drift = static_cast<int64_t>(rng() % (6 * half_life + 1)) - 3 * half_life;
        } else {
            const int64_t doublings{64 + static_cast<int64_t>(rng() % 200)};
            drift = (rng() % 2 == 0 ? 1 : -1) * std::min(doublings * half_life, drift_cap - 1);
        }
        const int64_t time_diff{SPACING * height_diff + drift};
        const arith_uint256 next{CalculateASERT(ref_target, SPACING, time_diff, height_diff, pow_limit, half_life)};

        BOOST_CHECK(next.bits() != 0);
        BOOST_CHECK(next <= pow_limit);
        if (out.is_open()) {
            out << ref_target.GetHex() << ' ' << SPACING << ' ' << time_diff << ' ' << height_diff << ' '
                << pow_limit.GetHex() << ' ' << half_life << ' ' << next.GetHex() << '\n';
        }
    }
}

BOOST_AUTO_TEST_CASE(asert_synthetic_chain)
{
    // Synthetic chain, labelled as such: genesis target powLimit >> 4, so that easing is visible.
    Consensus::Params params;
    params.powLimit = uint256{"00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
    params.nPowTargetSpacing = SPACING;
    params.nPowTargetTimespan = 14 * 24 * 60 * 60;
    params.nAsertHalfLife = 86400;
    const int64_t genesis_time{1'700'000'000};
    arith_uint256 genesis_target{UintToArith256(params.powLimit)};
    genesis_target >>= 4;
    const uint32_t genesis_bits{genesis_target.GetCompact()};
    arith_uint256 ref_target;
    ref_target.SetCompact(genesis_bits);
    const int height{100};

    auto expect = [&](int64_t delta_seconds, const arith_uint256& want) {
        SyntheticTip chain{static_cast<uint32_t>(genesis_time), genesis_bits, height,
                           genesis_time + SPACING * height + delta_seconds};
        BOOST_CHECK_EQUAL(NextBits(chain.tip, params), want.GetCompact());
    };

    // On schedule: the target is kept. The parent at height h is at genesis + 600 * h.
    expect(0, ref_target);
    // One half-life late doubles the target; one half-life early halves it.
    arith_uint256 doubled{ref_target}; doubled <<= 1;
    arith_uint256 halved{ref_target}; halved >>= 1;
    expect(86400, doubled);
    expect(-86400, halved);
    // Two half-lives: x4 and /4.
    arith_uint256 quadrupled{ref_target}; quadrupled <<= 2;
    arith_uint256 quartered{ref_target}; quartered >>= 2;
    expect(2 * 86400, quadrupled);
    expect(-2 * 86400, quartered);
    // Half a half-life early: the formula's value, 2^(-1/2) of the target.
    {
        SyntheticTip chain{static_cast<uint32_t>(genesis_time), genesis_bits, height,
                           genesis_time + SPACING * height - 43200};
        arith_uint256 got;
        got.SetCompact(NextBits(chain.tip, params));
        BOOST_CHECK_CLOSE(got.getdouble() / ref_target.getdouble(), std::pow(2.0, -0.5), 0.05);
    }
    // Five half-lives late on the powLimit >> 4 reference: the full-width target is 2 * powLimit. It fits in 256 bits,
    // so only the final clamp to powLimit gives this value (review mutation 5, LOW-8).
    expect(5 * 86400, UintToArith256(params.powLimit));
    // A long gap clamps at powLimit.
    expect(static_cast<int64_t>(100) * 86400, UintToArith256(params.powLimit));
}

BOOST_AUTO_TEST_CASE(asert_mnhregtest_real_parameters)
{
    // The real mnhregtest parameters and genesis header, with -mnhasert applied (asert_half_life = 3600).
    CChainParams::RegTestOptions opts{};
    opts.asert_half_life = 3600;
    const auto params{CChainParams::MnhRegTest(opts)};
    const Consensus::Params& consensus{params->GetConsensus()};
    const CBlock& genesis{params->GenesisBlock()};
    BOOST_CHECK_EQUAL(consensus.nAsertHalfLife, 3600);
    BOOST_CHECK_EQUAL(genesis.nBits, 0x207fffffU);

    const int height{10};
    const int64_t on_schedule{static_cast<int64_t>(genesis.nTime) + SPACING * height};
    // On schedule: the genesis target is kept.
    BOOST_CHECK_EQUAL(NextBits(SyntheticTip{genesis.nTime, genesis.nBits, height, on_schedule}.tip, consensus), genesis.nBits);
    // One half-life early halves the genesis target.
    arith_uint256 ref_target;
    ref_target.SetCompact(genesis.nBits);
    arith_uint256 halved{ref_target}; halved >>= 1;
    BOOST_CHECK_EQUAL(NextBits(SyntheticTip{genesis.nTime, genesis.nBits, height, on_schedule - 3600}.tip, consensus), halved.GetCompact());

    // Without -mnhasert the same chain keeps the upstream rule of mnhregtest (fPowNoRetargeting): nBits unchanged.
    CChainParams::RegTestOptions no_asert{};
    const auto upstream_params{CChainParams::MnhRegTest(no_asert)};
    BOOST_CHECK_EQUAL(upstream_params->GetConsensus().nAsertHalfLife, 0);
    BOOST_CHECK_EQUAL(NextBits(SyntheticTip{genesis.nTime, genesis.nBits, height, on_schedule - 3600}.tip, upstream_params->GetConsensus()), genesis.nBits);
}

BOOST_AUTO_TEST_CASE(asert_presync_accepts_adversarial_headers)
{
    // ASERT chain with real block index entries, half-life 6 h (ADR 0004, #5030) and genesis target powLimit >> 4, so that
    // the target can move both ways. Each odd height is stamped at the future limit (arrival + 7200 s, src/chain.h), each
    // even height at median-time-past + 1. The arrival gaps vary, with a 6 h gap every 100 blocks. Every nBits is the one
    // the chain's own rule requires from its parent, so each step is a transition the presync predicate must accept
    // (decision #4367). The upstream predicate refuses every step that changes the target off an interval boundary.
    constexpr int64_t MAX_FUTURE_BLOCK_TIME{7200};
    constexpr int64_t ADR_0004_HALF_LIFE{6 * 60 * 60};
    constexpr int64_t GENESIS_TIME{1'700'000'000};
    Consensus::Params asert;
    asert.powLimit = uint256{"00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
    asert.nPowTargetSpacing = SPACING;
    asert.nPowTargetTimespan = 14 * 24 * 60 * 60;
    asert.nAsertHalfLife = ADR_0004_HALF_LIFE;
    asert.fPowAllowMinDifficultyBlocks = false;
    Consensus::Params upstream{asert};
    upstream.nAsertHalfLife = 0;

    arith_uint256 genesis_target{UintToArith256(asert.powLimit)};
    genesis_target >>= 4;
    std::deque<CBlockIndex> blocks;
    CBlockIndex& genesis{blocks.emplace_back()};
    genesis.nHeight = 0;
    genesis.nTime = static_cast<uint32_t>(GENESIS_TIME);
    genesis.nBits = genesis_target.GetCompact();
    genesis.BuildSkip();
    int64_t arrival{GENESIS_TIME};
    int upstream_refusals{0};
    int big_swings{0};
    for (int64_t height{1}; height <= 3000; ++height) {
        CBlockIndex* prev{&blocks.back()};
        arrival += height % 100 == 0 ? 6 * 3600 : (height % 2 == 1 ? 1200 : 60);
        const int64_t stamp{height % 2 == 1 ? arrival + MAX_FUTURE_BLOCK_TIME : prev->GetMedianTimePast() + 1};
        const unsigned int nbits{NextBits(prev, asert)};
        BOOST_CHECK(PermittedDifficultyTransition(asert, height, prev->nBits, nbits));
        if (!PermittedDifficultyTransition(upstream, height, prev->nBits, nbits)) ++upstream_refusals;
        arith_uint256 old_target, new_target;
        old_target.SetCompact(prev->nBits);
        new_target.SetCompact(nbits);
        // MNH-6.5 (#4878): the reach of one step is what the half-life changes. Measured on these 3000 blocks: at
        // 12 h the largest step is 1.58x up and 1.58x down (no step above 4x), at 2 h it was 11.05x and 10.99x with
        // 11 steps above 4x. The history still swings both ways, by more than 1.5x.
        if ((new_target << 1) > old_target + (old_target << 1) || (old_target << 1) > new_target + (new_target << 1)) ++big_swings;
        CBlockIndex& block{blocks.emplace_back()};
        block.pprev = prev;
        block.nHeight = static_cast<int>(height);
        block.nTime = static_cast<uint32_t>(stamp);
        block.nBits = nbits;
        block.BuildSkip();
    }
    // The history is adversarial: the upstream rule refuses every change off an interval boundary, and some steps
    // move the target by more than 1.5x (the per-step reach of the rule at 12 h; see the condition above).
    BOOST_CHECK_GT(upstream_refusals, 0);
    BOOST_CHECK_GT(big_swings, 0);

    // Upstream chain without the parameter: the upstream bound still rejects a 256x change at an interval.
    BOOST_CHECK(!PermittedDifficultyTransition(upstream, 2016, 0x1d00ffff, 0x1f00ffff));
}

BOOST_AUTO_TEST_CASE(mnh_asert_on_every_public_menhir_chain)
{
    // Half-life chosen by doc/menhir/adr/0004-asert-half-life.md: 6 h (#5030 on the #5019 choice; 12 h under #4878).
    static constexpr int64_t ADR_0004_HALF_LIFE{6 * 60 * 60};
    // Menhir chains with P2MR enabled, other than mnhregtest, must carry ASERT with the ADR value and forbid
    // minimum-difficulty blocks. Every other chain must keep nAsertHalfLife at 0, so the upstream retarget is unchanged.
    const std::unique_ptr<const CChainParams> chains[]{
        CChainParams::Main(), CChainParams::TestNet(), CChainParams::TestNet4(), CChainParams::SigNet(),
        CChainParams::RegTest(), CChainParams::MnhRegTest(),
    };
    for (const auto& chain : chains) {
        const Consensus::Params& consensus{chain->GetConsensus()};
        if (consensus.p2mr && chain->GetChainType() != ChainType::MNHREGTEST) {
            BOOST_CHECK_EQUAL(consensus.nAsertHalfLife, ADR_0004_HALF_LIFE);
            BOOST_CHECK(!consensus.fPowAllowMinDifficultyBlocks);
            // MNH-6.1 (#4497): the relative capped rule is on for every public Menhir chain.
            BOOST_CHECK(consensus.fAsertRelative);
        } else {
            BOOST_CHECK_EQUAL(consensus.nAsertHalfLife, 0);
            BOOST_CHECK(!consensus.fAsertRelative);
        }
    }
}

BOOST_AUTO_TEST_CASE(asert_on_menhir_main_and_test)
{
    // Menhir main and test: ASERT with the ADR half-life, anchored at their own genesis and clamped at their own powLimit.
    static constexpr int64_t ADR_0004_HALF_LIFE{6 * 60 * 60};
    const std::unique_ptr<const CChainParams> chains[]{CChainParams::Main(), CChainParams::TestNet()};
    const int height{100};
    for (const auto& chain : chains) {
        const Consensus::Params& consensus{chain->GetConsensus()};
        const CBlock& genesis{chain->GenesisBlock()};
        const arith_uint256 pow_limit{UintToArith256(consensus.powLimit)};
        arith_uint256 ref;
        ref.SetCompact(genesis.nBits);
        arith_uint256 doubled{ref};
        doubled <<= 1;
        if (doubled > pow_limit) doubled = pow_limit;
        const int64_t on_schedule{static_cast<int64_t>(genesis.nTime) + SPACING * height};
        BOOST_CHECK_EQUAL(consensus.nAsertHalfLife, ADR_0004_HALF_LIFE);
        BOOST_CHECK_EQUAL(NextBits(SyntheticTip{genesis.nTime, genesis.nBits, height, on_schedule}.tip, consensus), genesis.nBits);
        BOOST_CHECK_EQUAL(NextBits(SyntheticTip{genesis.nTime, genesis.nBits, height, on_schedule + ADR_0004_HALF_LIFE}.tip, consensus), doubled.GetCompact());
        // Revision 5 reads the parent's high-water mark: a tip one half-life early sits below its parent (time 59,400), so
        // its gap is 0 and the target eases by the 600 s step only, not by a half (revision 4 read the raw gap).
        // The expected value goes through the rule's own encoder (EncodeNearestCompact): GetCompact truncates, and at
        // 6 h the one-step-early target can sit on a rounding boundary where the two differ by one compact unit (MNH-6.5 saw it at 12 h).
        BOOST_CHECK_EQUAL(NextBits(SyntheticTip{genesis.nTime, genesis.nBits, height, on_schedule - ADR_0004_HALF_LIFE}.tip, consensus),
                          EncodeNearestCompact(ScaleRelativeTarget(ref, RelativeExponent(0, 0, consensus), pow_limit), pow_limit));
    }
}

BOOST_AUTO_TEST_CASE(asert_first_retarget_boundary)
{
    // MNH-6.5 (#4878, MEDIUM-2 of the spec review): the pinned chains and the explicit keep are two legs. Main and test
    // retarget with 6 h, so their expected values are regenerated; mnhregtest is built with an explicit 7200 and keeps
    // its half-life and its expected value unchanged.
    const std::unique_ptr<const CChainParams> pinned[]{CChainParams::Main(), CChainParams::TestNet()};
    const uint32_t pinned_expected[]{0x1d00fb20U, 0x1e01f640U};
    for (size_t i{0}; i < std::size(pinned); ++i) {
        const auto& genesis{pinned[i]->GenesisBlock()};
        BOOST_TEST_CONTEXT("chain " << i) {
            BOOST_CHECK_EQUAL(pinned[i]->GetConsensus().nAsertHalfLife, 21600);
            BOOST_CHECK_EQUAL(NextBits(SyntheticTip{genesis.nTime, genesis.nBits, 1, genesis.nTime + 1}.tip, pinned[i]->GetConsensus()), pinned_expected[i]);
        }
    }

    CChainParams::RegTestOptions options{};
    options.asert_half_life = 7200;
    const auto explicit_half_life{CChainParams::MnhRegTest(options)};
    const auto& regtest_genesis{explicit_half_life->GenesisBlock()};
    BOOST_CHECK_EQUAL(explicit_half_life->GetConsensus().nAsertHalfLife, 7200);
    BOOST_CHECK_EQUAL(NextBits(SyntheticTip{regtest_genesis.nTime, regtest_genesis.nBits, 1, regtest_genesis.nTime + 1}.tip, explicit_half_life->GetConsensus()), 0x2078d6ffU);
}

BOOST_AUTO_TEST_CASE(asert_clamp_split_neutral_within_one_unit)
{
    // MNH-6.5 (CTO #4878, spec BLOCKER-1). With H = E (both 43,200) the split at ASERT_RELATIVE_CLAMP is equal to the
    // unsplit form in real arithmetic, ((g - S) + e) / H == (g - S) / H + e / E, but RelativeExponent rounds each term
    // on its own (src/pow.cpp), so the integer exponent with the split differs from the one without it by at most one
    // unit of 2^-16, and by exactly one unit on about a quarter of the (g, e) pairs. The clamp code, E and C are not
    // touched by this (#4782).
    constexpr int64_t HALF_LIFE{43200}; // H, the half-life of Menhir main and test after MNH-6.5
    constexpr int64_t CLAMP{14400};     // C, the upper bound of g, and the bound of the sweep
    // Both terms depend on g and e only through their fractional parts, which repeat every
    // 43200 / gcd(43200, 2^16) = 675 steps, so g in [0, 14400] and e in [0, 675] cover all 675 x 675 residue pairs
    // and the bound below holds for every integer (g, e), not only for the swept range.
    constexpr int64_t PERIOD{675};

    // DivRoundNearest (src/pow.cpp:76-84, file-local there): floor((2a + b) / 2b), ties toward +infinity. Pinned on
    // both ties, one of them negative, so the replica cannot drift from the rule it copies.
    const auto round_nearest = [](int64_t a, int64_t b) {
        const int64_t n{2 * a + b};
        const int64_t d{2 * b};
        int64_t q{n / d};
        if (n % d != 0 && n < 0) --q;
        return q;
    };
    BOOST_CHECK_EQUAL(round_nearest(HALF_LIFE / 2, HALF_LIFE), 1);
    BOOST_CHECK_EQUAL(round_nearest(-HALF_LIFE / 2, HALF_LIFE), 0);

    // The exponent without the split: one rounding for the whole gap and ease term, divided by H.
    const auto unsplit = [&](int64_t g, int64_t e, int64_t half_life) {
        return round_nearest(((g - SPACING) + e) * (int64_t{1} << 16), half_life);
    };

    Consensus::Params params;
    params.nPowTargetSpacing = SPACING;
    params.nAsertHalfLife = HALF_LIFE;

    std::vector<bool> residue_pairs(static_cast<size_t>(PERIOD) * static_cast<size_t>(PERIOD));
    int64_t unit_pairs{0};
    int64_t worst{0};
    bool reviewer_pair_seen{false};
    for (int64_t g{0}; g <= CLAMP; ++g) {
        for (int64_t e{0}; e <= PERIOD; ++e) {
            const int64_t split{RelativeExponent(g, e, params)};
            const int64_t without{unsplit(g, e, HALF_LIFE)};
            const int64_t delta{split - without};
            worst = std::max(worst, std::abs(delta));
            if (delta != 0) ++unit_pairs;
            residue_pairs[static_cast<size_t>(g % PERIOD) * static_cast<size_t>(PERIOD) + static_cast<size_t>(e % PERIOD)] = true;
            if (g == 601 && e == 1) {
                // The pair the spec review names: split 4, unsplit 3, one unit apart.
                reviewer_pair_seen = true;
                BOOST_CHECK_EQUAL(split, 4);
                BOOST_CHECK_EQUAL(without, 3);
            }
        }
    }
    BOOST_CHECK_EQUAL(worst, 1);            // never above one unit, and not vacuously zero
    BOOST_CHECK(reviewer_pair_seen);        // the sweep really reached the pair named above
    BOOST_CHECK_EQUAL(static_cast<int64_t>(std::count(residue_pairs.begin(), residue_pairs.end(), true)), PERIOD * PERIOD);
    // About a quarter of the pairs differ by one unit (measured: 24.96 %); a band, so the claim is carried by the
    // test without pinning one run's exact count.
    const int64_t pairs{(CLAMP + 1) * (PERIOD + 1)};
    BOOST_CHECK_GE(unit_pairs * 10, pairs * 2);
    BOOST_CHECK_LE(unit_pairs * 10, pairs * 3);

    // Control (spec): at H = 7,200 the same pair is seven units apart, so the bound above is a property of H = E.
    params.nAsertHalfLife = 7200;
    BOOST_CHECK_EQUAL(RelativeExponent(601, 1, params), 11);
    BOOST_CHECK_EQUAL(unsplit(601, 1, 7200), 18);
}

BOOST_AUTO_TEST_CASE(asert_extreme_saturation)
{
    const arith_uint256 limit{MainPowLimit()};
    const arith_uint256 reference{limit >> 4};
    BOOST_CHECK(CalculateASERT(reference, 600, 660, 60, limit, 60) == arith_uint256{1});
    BOOST_CHECK(CalculateASERT(reference, 600, 19200, 1, limit, 60) == limit);
    BOOST_CHECK(CalculateASERT(reference, 600, 33000, 1, limit, 60) == limit);
    // The unclamped shift count wraps to zero when converted to unsigned int.
    BOOST_CHECK(CalculateASERT(reference, 600, -257698035600LL, 1, limit, 60) == arith_uint256{1});
}

BOOST_AUTO_TEST_CASE(asert_saturates_at_powlimit_when_the_shift_overflows)
{
    // Audit A8 (2026-11-28, repro aud_asert_a8.py): a parent at powLimit and a stamp late give refTarget * 2^(exponent / 2^16) with more
    // than 256 bits after the right shift. ShiftScaledTarget must saturate at powLimit. Without its 256-bit clamp the narrowed low bits
    // give a target far below powLimit. The bits are reachable only from a 255-bit limit (regtest, 2^255 - 1): Main's 224-bit limit
    // leaves 17 bits of headroom in the factor product, so the clamp is unreachable there.
    const arith_uint256 limit{UintToArith256(uint256{"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"})};
    constexpr int64_t HALF{3600};
    for (int64_t late{0}; late < 20 * HALF; late += 37) {
        BOOST_TEST_CONTEXT("late " << late) {
            BOOST_CHECK(CalculateASERT(limit, SPACING, 2 * SPACING + late, 1, limit, HALF) == limit);
        }
    }
    // Not vacuous: a parent one half-life early is halved exactly.
    BOOST_CHECK(CalculateASERT(limit, SPACING, 2 * SPACING - HALF, 1, limit, HALF) == (limit >> 1));
}

BOOST_AUTO_TEST_CASE(asert_relative_saturates_at_powlimit)
{
    // MNH-6.1.2 (#4628, #4629): the consensus caller hands EncodeNearestCompact a target at most powLimit, which ShiftScaledTarget
    // guarantees by saturating at powLimit. The checks pin both halves: the encoded output at saturation, and the clamp before the encoder.
    const auto chain{CChainParams::Main()};
    const Consensus::Params& consensus{chain->GetConsensus()};
    const CBlock& genesis{chain->GenesisBlock()};
    const arith_uint256 limit{UintToArith256(consensus.powLimit)};
    const uint32_t limit_bits{limit.GetCompact()};
    const int64_t height{100};
    const SyntheticTip tip{genesis.nTime, limit_bits, height, static_cast<int64_t>(genesis.nTime) + SPACING * height};
    // A parent at powLimit and a candidate 1,000 days later: the shift is far past 256 bits, and the step is powLimit.
    BOOST_CHECK_EQUAL(NextBits(tip.tip, consensus, static_cast<uint32_t>(tip.tip->GetBlockTime() + 1000 * 86400)), limit_bits);
    // The top case: from powLimit at ratio one (g = spacing, e = 0) the target stays powLimit. Its nearest rounding goes up past the
    // limit, and the encoder clamps it back to powLimit's compact form.
    BOOST_CHECK_EQUAL(EncodeNearestCompact(ScaleRelativeTarget(limit, RelativeExponent(SPACING, 0, consensus), limit), limit), limit_bits);
    // Every target the step hands the encoder is nonzero and at most powLimit: a sweep of exponents, saturating or not, from references at
    // powLimit and below. Without the final clamp of ShiftScaledTarget the sweep finds targets above powLimit.
    int above{0}, zero{0};
    for (const arith_uint256 ref : {limit, arith_uint256{limit >> 1}, arith_uint256{limit >> 9}}) {
        for (int64_t shifts{-2}; shifts <= 40; ++shifts) {
            for (const int64_t frac : {int64_t{0}, int64_t{1}, int64_t{0x4000}, int64_t{0x8000}, int64_t{0xffff}}) {
                const arith_uint256 target{ScaleRelativeTarget(ref, shifts * 65536 + frac, limit)};
                above += target > limit;
                zero += target == 0;
            }
        }
    }
    BOOST_CHECK_EQUAL(above, 0);
    BOOST_CHECK_EQUAL(zero, 0);
}

BOOST_AUTO_TEST_CASE(asert_test_chain_refuses_min_difficulty_after_a_gap)
{
    // Menhir test allowed minimum-difficulty blocks until MNH-6: a block more than 20 minutes after its parent got
    // powLimit from the upstream rule. The tip here is one half-life early, below its parent's high-water mark, so under
    // revision 5 its ASERT target eases by the 600 s step only; it differs from powLimit (the genesis target on this chain).
    static constexpr int64_t ADR_0004_HALF_LIFE{6 * 60 * 60};
    const auto chain{CChainParams::TestNet()};
    const Consensus::Params& consensus{chain->GetConsensus()};
    const CBlock& genesis{chain->GenesisBlock()};
    const int height{100};
    const int64_t tip_time{static_cast<int64_t>(genesis.nTime) + SPACING * height - ADR_0004_HALF_LIFE};
    const SyntheticTip tip{genesis.nTime, genesis.nBits, height, tip_time};
    const auto candidate{static_cast<uint32_t>(tip_time + 2 * SPACING + 1)}; // more than 20 minutes after the tip
    arith_uint256 ref;
    ref.SetCompact(genesis.nBits);
    BOOST_CHECK(!consensus.fPowAllowMinDifficultyBlocks);
    BOOST_CHECK_EQUAL(NextBits(tip.tip, consensus, candidate),
                      ScaleRelativeTarget(ref, RelativeExponent(0, 0, consensus), UintToArith256(consensus.powLimit)).GetCompact());
}

BOOST_AUTO_TEST_CASE(upstream_testnet4_keeps_min_difficulty_after_a_gap)
{
    // The same gap on testnet4, which keeps the upstream retarget: the minimum-difficulty rule still gives powLimit.
    const auto chain{CChainParams::TestNet4()};
    const Consensus::Params& consensus{chain->GetConsensus()};
    const CBlock& genesis{chain->GenesisBlock()};
    const int height{100};
    const int64_t tip_time{static_cast<int64_t>(genesis.nTime) + SPACING * height - 2 * 60 * 60};
    const SyntheticTip tip{genesis.nTime, genesis.nBits, height, tip_time};
    const auto candidate{static_cast<uint32_t>(tip_time + 2 * SPACING + 1)};
    BOOST_CHECK_EQUAL(consensus.nAsertHalfLife, 0);
    BOOST_CHECK(consensus.fPowAllowMinDifficultyBlocks);
    BOOST_CHECK_EQUAL(NextBits(tip.tip, consensus, candidate), UintToArith256(consensus.powLimit).GetCompact());
}

BOOST_AUTO_TEST_CASE(asert_vector_parsing_helpers)
{
    // The reader of the run files: hex targets, signed decimal fields, and header values that are blank after trimming.
    BOOST_CHECK_EQUAL(ParseHexField<uint32_t>("1d00ffff"), 0x1d00ffffU);
    BOOST_CHECK_EQUAL(ParseHexField<uint32_t>("0x1d00ffff"), 0x1d00ffffU);
    BOOST_CHECK_EQUAL(ParseNumber<int64_t>("-86400"), int64_t{-86400});
    BOOST_CHECK_EQUAL(Trim("   "), "");
    BOOST_CHECK_EQUAL(Trim("  anchor height  "), "anchor height");
}

BOOST_AUTO_TEST_SUITE_END()

// Copyright (c) 2026 The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <chain.h>
#include <consensus/params.h>
#include <headerssync.h>
#include <kernel/chainparams.h>
#include <node/miner.h>
#include <pow.h>
#include <primitives/block.h>
#include <test/data/asert_relative_vectors.json.h>
#include <test/util/json.h>
#include <test/util/mnh_asert_chain.h>
#include <test/util/mnh_high_water.h>
#include <tinyformat.h>
#include <uint256.h>
#include <univalue.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/time.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <optional>
#include <random>
#include <string>
#include <system_error>
#include <vector>

// MNH-6.1 revision 5: relative capped ASERT on the high-water clock m = CBlockIndex::nTimeMax. The rule and its constants:
// doc/menhir/adr/0004-asert-half-life.md, section 6, and specs/MNH-6.1-stall-mitigation.md, "Revision 5". The independent
// reference that generates the vectors: contrib/menhir/asert_relative_ref.py. Every chain here is built through
// SetHighWaterClock, as AddToBlockIndex does, so a relative chain never reaches the rule with nTimeMax left at 0.

namespace {

constexpr int64_t BASE_TIME{1'700'000'000};
constexpr uint32_t MID_BITS{0x1b0404cbU};
constexpr uint32_t NEAR_LIMIT_BITS{0x1c7fffffU};
constexpr uint32_t POW_LIMIT_BITS{0x1d00ffffU};



/**
 * P at height 2, with grandparent G (height 1) at grandparent_time and P at parent_time. m(G) = grandparent_time and
 * m(P) = max(grandparent_time, parent_time). The genesis at height 0 is the anchor and is never read for a height-2 parent.
 */
const CBlockIndex* AddParent(Chain& chain, int64_t grandparent_time, int64_t parent_time, uint32_t parent_bits)
{
    chain.Append(grandparent_time, POW_LIMIT_BITS);
    return chain.Append(parent_time, parent_bits);
}

/** P at height 2 with high-water clock mark and gap m(P) - m(G) = gap (gap >= 0), P stamped at mark. */
const CBlockIndex* AddGap(Chain& chain, int64_t mark, int64_t gap, uint32_t parent_bits)
{
    return AddParent(chain, mark - gap, mark, parent_bits);
}


/** A uniformly random target in [1, limit], as an arith_uint256 (not yet compacted). */
arith_uint256 RandomTarget(std::mt19937_64& rng, const arith_uint256& limit)
{
    arith_uint256 target{0};
    for (int i{0}; i < 4; ++i) target |= arith_uint256{rng()} << (64 * i);
    target >>= static_cast<unsigned int>(rng() % 256);
    if (target == 0) target = 1;
    if (target > limit) target = limit;
    return target;
}

/** The compact value one mantissa unit away from bits (delta = +1 easier, -1 harder), with the same size byte. */
uint32_t CompactStep(uint32_t bits, int delta)
{
    const uint32_t mantissa{bits & 0x007fffffU};
    BOOST_REQUIRE(mantissa > 1 && mantissa < 0x007ffffeU);
    return (bits & 0xff000000U) | (mantissa + static_cast<uint32_t>(delta));
}


/** nBits of the easiest step of the rule from ref_bits (g = C, e = e), computed here from the exponent, with the rule's rounding. */
uint32_t EasiestBits(uint32_t ref_bits, int64_t e)
{
    const Consensus::Params params{MainParams(true)};
    return EncodeNearestCompact(ScaleRelativeTarget(TargetOf(ref_bits), RelativeExponent(CLAMP, e, params), PowLimit()), PowLimit());
}


uint64_t SplitMix(uint64_t x)
{
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

/** Master seed of the property sequences (logged by the test). Per-sequence seeds are SplitMix(master ^ index). */
constexpr uint64_t PROPERTY_MASTER_SEED{0x4d4e4836312d5031ULL};

/** Anchor target: powLimit x 2^-x, with x uniform in [8, 40], so the target is log-uniform between 2^-8 and 2^-40 of powLimit. */
uint32_t DrawAnchorBits(std::mt19937_64& rng)
{
    std::uniform_real_distribution<double> unit{0.0, 1.0};
    const double x{8.0 + 32.0 * unit(rng)};
    const int whole{static_cast<int>(std::floor(x))};
    const auto frac{static_cast<uint32_t>(std::min(std::exp2(-(x - whole)) * 4294967296.0, 4294967295.0))};
    arith_uint256 target{PowLimit() >> static_cast<unsigned int>(whole)};
    target *= frac;
    target >>= 32;
    if (target == 0) target = 1;
    return target.GetCompact();
}

/**
 * Extends the chain by 1 to 500 blocks. Each stamp is drawn from [MTP + 1, real + 7,200] by one generator chosen per sequence:
 * uniform; adversarial (alternating real + 7,200 and MTP + 1); monotone (real time). The real clock advances by exponential gaps
 * of mean S, with a 1 % chance of a pause uniform in [1 h, 7 d]. Returns false if a target reaches the floor at 1 (discarded).
 */
bool ExtendSequence(std::mt19937_64& rng, Chain& chain, std::vector<int64_t>& reals)
{
    std::uniform_real_distribution<double> unit{0.0, 1.0};
    const Consensus::Params params{MainParams(true)};
    const int blocks{1 + static_cast<int>(rng() % 500)};
    const int generator{static_cast<int>(rng() % 3)};
    int64_t real{reals.back()};
    for (int i{1}; i <= blocks; ++i) {
        const double gap{-static_cast<double>(SPACING) * std::log(1.0 - unit(rng))};
        int64_t step{std::max<int64_t>(1, std::llround(gap))};
        if (unit(rng) < 0.01) step += 3600 + static_cast<int64_t>(rng() % static_cast<uint64_t>(7 * DAY - 3600 + 1));
        real += step;
        const int64_t mtp{chain.Tip().GetMedianTimePast()};
        const int64_t lo{mtp + 1};
        const int64_t hi{real + FUTURE_LIMIT};
        int64_t stamp{real};
        if (generator == 0) {
            stamp = lo + static_cast<int64_t>(rng() % static_cast<uint64_t>(hi - lo + 1));
        } else if (generator == 1) {
            stamp = (i % 2 == 1) ? hi : lo;
        }
        Assert(ValidStamp(stamp, mtp, real));
        const uint32_t bits{NextBits(&chain.Tip(), stamp, params)};
        chain.Append(stamp, bits);
        reals.push_back(real);
        if (TargetOf(bits) == arith_uint256{1}) return false;
    }
    return true;
}

/** Runs count property sequences from PROPERTY_MASTER_SEED and reports the first failure of each sequence (seed logged). */
void RunProperties(uint64_t count, const char* label)
{
    BOOST_TEST_MESSAGE(strprintf("PROPERTY %s master_seed=0x%016x sequences=%d", label, PROPERTY_MASTER_SEED, count));
    uint64_t floored{0}, kept{0}, blocks{0};
    for (uint64_t s{0}; s < count; ++s) {
        const uint64_t seed{SplitMix(PROPERTY_MASTER_SEED ^ s)};
        std::mt19937_64 rng{seed};
        Chain chain{BASE_TIME, DrawAnchorBits(rng)};
        std::vector<int64_t> reals{BASE_TIME};
        if (!ExtendSequence(rng, chain, reals)) {
            ++floored;
            continue;
        }
        ++kept;
        blocks += chain.Size() - 1;
        if (const auto failure{CheckProperties(chain, reals)}) {
            BOOST_ERROR(strprintf("sequence %d (seed 0x%016x): %s", s, seed, *failure));
            return;
        }
    }
    BOOST_TEST_MESSAGE(strprintf("PROPERTY %s kept=%d discarded_at_floor=%d blocks=%d", label, kept, floored, blocks));
}

} // namespace

BOOST_AUTO_TEST_SUITE(mnh_asert_relative_tests)

/** Every scale row of the data file: ScaleRelativeTarget on the compact target and exponent, bit for bit against the reference. */
BOOST_AUTO_TEST_CASE(scale_vectors_match_reference)
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::asert_relative_vectors));
    const arith_uint256 limit{UintToArith256(MainParams(true).powLimit)};
    const UniValue& rows{data["scale_vectors"]};
    BOOST_REQUIRE(rows.isArray());
    BOOST_CHECK_GE(rows.size(), 10000U);
    for (const UniValue& row : rows.getValues()) {
        const std::string nbits_hex{row[0].get_str()};
        uint32_t nbits{0};
        BOOST_REQUIRE(std::from_chars(nbits_hex.data(), nbits_hex.data() + nbits_hex.size(), nbits, 16).ec == std::errc{});
        const int64_t exponent{row[1].getInt<int64_t>()};
        arith_uint256 ref;
        ref.SetCompact(nbits);
        BOOST_TEST_CONTEXT(row[0].get_str() << " " << exponent) {
            BOOST_CHECK_EQUAL(ScaleRelativeTarget(ref, exponent, limit).GetHex(), row[2].get_str());
        }
    }
}

BOOST_AUTO_TEST_CASE(vectors_match_reference)
{
    // Every row of src/test/data/asert_relative_vectors.json, generated by contrib/menhir/asert_relative_ref.py (revision 5).
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::asert_relative_vectors));
    const Consensus::Params main{MainParams(true)};
    BOOST_CHECK_EQUAL(data["spacing"].getInt<int64_t>(), SPACING);
    BOOST_CHECK_EQUAL(data["clamp"].getInt<int64_t>(), CLAMP);
    BOOST_CHECK_EQUAL(data["ease_half_life"].getInt<int64_t>(), EASE_HALF_LIFE);
    BOOST_CHECK_EQUAL(data["pow_limit"].get_str(), main.powLimit.GetHex());

    const UniValue& rows{data["vectors"]};
    BOOST_REQUIRE(rows.isArray());
    BOOST_CHECK_GE(rows.size(), 500U);
    for (const UniValue& row : rows.getValues()) {
        BOOST_TEST_CONTEXT(row["name"].get_str()) {
            Consensus::Params params{main};
            params.nAsertHalfLife = row["half_life"].getInt<int64_t>();
            const auto p_bits{static_cast<uint32_t>(row["p_bits"].getInt<int64_t>())};
            const auto expected{static_cast<uint32_t>(row["expected_bits"].getInt<int64_t>())};
            const int64_t p_time{row["p_time"].getInt<int64_t>()};
            const int64_t m_p{row["m_p"].getInt<int64_t>()};
            const int64_t b_time{row["b_time"].getInt<int64_t>()};
            if (row["m_gap"].isNull()) {
                // P is genesis, the anchor: g = S, and m(P) is its own time.
                Chain chain{m_p, p_bits};
                BOOST_CHECK_EQUAL(chain.Tip().GetBlockTimeMax(), m_p);
                BOOST_CHECK_EQUAL(NextBits(&chain.Tip(), b_time, params), expected);
            } else {
                // P at height 2, G at height 1 with m(G) = g_time; P stamped at p_time, so m(P) = max(g_time, p_time) = m_p.
                Chain chain{BASE_TIME, POW_LIMIT_BITS};
                const CBlockIndex* parent{AddParent(chain, row["g_time"].getInt<int64_t>(), p_time, p_bits)};
                BOOST_CHECK_EQUAL(parent->GetBlockTimeMax(), m_p);
                BOOST_CHECK_EQUAL(parent->GetBlockTimeMax() - parent->pprev->GetBlockTimeMax(), row["m_gap"].getInt<int64_t>());
                BOOST_CHECK_EQUAL(NextBits(parent, b_time, params), expected);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(doubling_before_compaction)
{
    // Offset C + E adds exactly 2^16 to the exponent: the pre-compaction target doubles, unless it saturates at powLimit.
    // Offsets are measured from m(P), so the candidate's time is m(P) + C + E.
    const arith_uint256 limit{UintToArith256(MainParams(true).powLimit)};
    const Consensus::Params params{MainParams(true)};
    const int64_t mark{BASE_TIME + 10 * DAY};
    for (const uint32_t ref_bits : {MID_BITS, NEAR_LIMIT_BITS, 0x03123456U}) {
        for (const int64_t gap : {int64_t{0}, int64_t{1}, SPACING, CLAMP - 1, CLAMP, 7 * DAY}) {
            const int64_t g{std::min(gap, CLAMP)};
            const int64_t exponent_g{RelativeExponent(g, 0, params)};
            const arith_uint256 ref{TargetOf(ref_bits)};
            const arith_uint256 at_g{ScaleRelativeTarget(ref, exponent_g, limit)};
            const arith_uint256 at_ge{ScaleRelativeTarget(ref, exponent_g + (int64_t{1} << 16), limit)};
            BOOST_TEST_CONTEXT(std::hex << "ref 0x" << ref_bits << std::dec << " gap " << gap) {
                // Exactly twice in the 512-bit product; the final right shift floors, so the value can be twice or twice plus one.
                if (at_ge < limit) BOOST_CHECK(at_ge == (at_g << 1) || at_ge == (at_g << 1) + 1);
                Chain chain{BASE_TIME, POW_LIMIT_BITS};
                const CBlockIndex* parent{AddGap(chain, mark, gap, ref_bits)};
                BOOST_CHECK_EQUAL(NextBits(parent, mark + CLAMP + EASE_HALF_LIFE, params), EncodeNearestCompact(at_ge, limit));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(clamp_of_the_parent_gap)
{
    // Revision 5: g = min(m(P) - m(G), +C). The gap is never negative, so there is no lower clamp to test; instead a parent whose
    // stamp is below its high-water mark has no progress and gives the g = 0 nBits.
    const Consensus::Params params{MainParams(true)};
    const int64_t mark{BASE_TIME + 10 * DAY};
    for (const int64_t offset : {int64_t{1}, CLAMP + 1, CLAMP + EASE_HALF_LIFE}) {
        const auto bits_at{[&](int64_t gap) {
            Chain chain{BASE_TIME, POW_LIMIT_BITS};
            return NextBits(AddGap(chain, mark, gap, MID_BITS), mark + offset, params);
        }};
        BOOST_TEST_CONTEXT("offset " << offset) {
            // Upper side: 7 d and C + 1 read as C; C - 1 is one unit below.
            BOOST_CHECK_EQUAL(bits_at(7 * DAY), bits_at(CLAMP));
            BOOST_CHECK_EQUAL(bits_at(CLAMP + 1), bits_at(CLAMP));
            BOOST_CHECK_NE(bits_at(CLAMP - 1), bits_at(CLAMP));
            // Zero progress: a parent stamped 100 s below its high-water mark (m(G) = mark) is the same as one stamped at the mark.
            Chain below{BASE_TIME, POW_LIMIT_BITS};
            Chain at_mark{BASE_TIME, POW_LIMIT_BITS};
            const uint32_t below_bits{NextBits(AddParent(below, mark, mark - 100, MID_BITS), mark + offset, params)};
            const uint32_t at_bits{NextBits(AddParent(at_mark, mark, mark, MID_BITS), mark + offset, params)};
            BOOST_CHECK_EQUAL(below_bits, at_bits);
            BOOST_CHECK_EQUAL(below_bits, bits_at(0));
        }
    }
}

BOOST_AUTO_TEST_CASE(ease_is_remembered)
{
    const Consensus::Params params{MainParams(true)};
    const int64_t t0{BASE_TIME};
    // Genesis, then h1 on schedule, then X at height 2 with an ease (X.time = h1.time + C + E), then Y on schedule after X.
    Chain chain{t0, MID_BITS};
    const uint32_t h1_bits{NextBits(&chain.Tip(), t0 + SPACING, params)};
    chain.Append(t0 + SPACING, h1_bits);
    const CBlockIndex& h1{chain.Tip()};
    const int64_t x_time{t0 + SPACING + CLAMP + EASE_HALF_LIFE};
    const uint32_t x_bits{NextBits(&chain.Tip(), x_time, params)};
    const CBlockIndex* x{chain.Append(x_time, x_bits)};

    // The un-eased nBits of X (same parent, candidate on schedule) differs, so the check below can tell them apart.
    const uint32_t x_uneased{NextBits(&h1, h1.GetBlockTime() + SPACING, params)};
    BOOST_REQUIRE_NE(x_bits, x_uneased);

    // Y at X + 600: the gap of X is C + E, clamped to C; e = 0 because Y is 600 s after m(X). The rule starts from the eased nBits.
    const int64_t y_time{x_time + SPACING};
    const uint32_t y_bits{NextBits(x, y_time, params)};
    const arith_uint256 limit{UintToArith256(params.powLimit)};
    const int64_t exponent{RelativeExponent(CLAMP, 0, params)};
    BOOST_CHECK_EQUAL(y_bits, EncodeNearestCompact(ScaleRelativeTarget(TargetOf(x_bits), exponent, limit), limit));
    BOOST_CHECK_NE(y_bits, EncodeNearestCompact(ScaleRelativeTarget(TargetOf(x_uneased), exponent, limit), limit));
}

BOOST_AUTO_TEST_CASE(ease_is_not_clamped_after_a_long_stall)
{
    // The ease term e * 2^16 / E is about 3.9e6 after a 30-day stall, which saturates at powLimit. Clamping that term at 2^20
    // (16 doublings, reached after 8 days of ease) would give (powLimit >> 24) * 2^16 instead: the exact result must differ.
    const Consensus::Params params{MainParams(true)};
    const arith_uint256 limit{UintToArith256(params.powLimit)};
    const arith_uint256 start{limit >> 24};
    Chain chain{BASE_TIME, start.GetCompact()};
    const int64_t stall_time{BASE_TIME + 30 * DAY};
    const uint32_t bits{NextBits(&chain.Tip(), stall_time, params)};
    const int64_t e{stall_time - BASE_TIME - CLAMP};
    const int64_t exponent{RelativeExponent(SPACING, e, params)};
    BOOST_REQUIRE_GT(exponent, int64_t{1} << 20);
    BOOST_CHECK_EQUAL(bits, EncodeNearestCompact(ScaleRelativeTarget(TargetOf(start.GetCompact()), exponent, limit), limit));
    BOOST_CHECK_NE(bits, EncodeNearestCompact(ScaleRelativeTarget(TargetOf(start.GetCompact()), int64_t{1} << 20, limit), limit));
}

BOOST_AUTO_TEST_CASE(single_step_identity)
{
    // Monotone stamps with g in [0, C] and e = 0: one step is ScaleRelativeTarget with RelativeExponent(g, 0). Against the absolute step
    // (CalculateASERT, nHeightDiff = 0, nTimeDiff = g) it agrees to 2^-12 bits where the integer floors are negligible (target >= 2^32).
    const Consensus::Params params{MainParams(true)};
    const arith_uint256 limit{UintToArith256(params.powLimit)};
    std::mt19937_64 rng{20260605};
    for (int i{0}; i < 10000; ++i) {
        const arith_uint256 target{RandomTarget(rng, limit)};
        const uint32_t parent_bits{target.GetCompact()};
        const int64_t gap{static_cast<int64_t>(rng() % (CLAMP + 1))};
        const int64_t mark{BASE_TIME + 10 * DAY};
        Chain chain{BASE_TIME, POW_LIMIT_BITS};
        const CBlockIndex* parent{AddGap(chain, mark, gap, parent_bits)};
        const uint32_t step{NextBits(parent, mark + 1, params)};
        BOOST_CHECK_EQUAL(step, EncodeNearestCompact(ScaleRelativeTarget(TargetOf(parent_bits), RelativeExponent(gap, 0, params), limit), limit));
        const arith_uint256 absolute{CalculateASERT(TargetOf(parent_bits), SPACING, gap, 0, limit, HALF_LIFE)};
        if (TargetOf(parent_bits) >= (arith_uint256{1} << 32)) {
            BOOST_CHECK_LE(std::fabs(std::log2(TargetOf(step).getdouble() / absolute.getdouble())), std::exp2(-12.0));
        }
    }
}

BOOST_AUTO_TEST_CASE(relative_tracks_absolute_on_high_water_stamps)
{
    // Chains whose gaps lie in [1, 2S - 1] (mean S, so the chain stays unsaturated: with gaps up to C it climbs about 0.67 doublings per
    // block and reaches powLimit within about 100 blocks, where the two rules are not compared), with a quarter of the stamps below the
    // high-water mark (zero progress). Absolute ASERT is fed
    // the high-water stamps m_i, so both rules see the same clock: block h of the relative chain and block h of the absolute chain
    // carry the same exponent. The bound per step is 2^-12 in log2 units (compact truncation, exponent truncation, the cubic fit;
    // measured), so n blocks allow n x 2^-12. Default: 200 chains of 500 blocks. MNH_ASERT_FULL=1: 10,000 chains of 1,000 blocks.
    const bool full{std::getenv("MNH_ASERT_FULL") != nullptr};
    const int chains{full ? 10000 : 200};
    const int blocks{full ? 1000 : 500};
    const Consensus::Params relative{MainParams(true)};
    const Consensus::Params absolute{MainParams(false)};
    const arith_uint256 limit{UintToArith256(relative.powLimit)};
    std::mt19937_64 rng{20260606};
    double worst{0};
    for (int c{0}; c < chains; ++c) {
        arith_uint256 genesis_target;
        while (genesis_target < (arith_uint256{1} << 100) || genesis_target > (arith_uint256{1} << 200)) {
            genesis_target = RandomTarget(rng, limit);
        }
        Chain rel{BASE_TIME, genesis_target.GetCompact()};
        Chain abs{BASE_TIME, genesis_target.GetCompact()};
        int64_t mark{BASE_TIME};
        for (int h{1}; h <= blocks; ++h) {
            const int64_t stamp{(rng() % 4 == 0) ? mark - 1 - static_cast<int64_t>(rng() % CLAMP) : mark + 1 + static_cast<int64_t>(rng() % (2 * SPACING - 1))};
            rel.Append(stamp, NextBits(&rel.Tip(), stamp, relative));
            mark = std::max(mark, stamp);
            abs.Append(mark, NextBits(&abs.Tip(), mark, absolute));
        }
        const double diff{std::abs(std::log2(TargetOf(rel.Tip().nBits).getdouble() / TargetOf(abs.Tip().nBits).getdouble()))};
        worst = std::max(worst, diff);
    }
    BOOST_TEST_MESSAGE(strprintf("relative vs absolute on high-water stamps: chains=%d blocks=%d max |log2 ratio| = %.6f (bound %.6f)", chains, blocks, worst, blocks / 4096.0));
    BOOST_CHECK_LE(worst, blocks / 4096.0);
}

BOOST_AUTO_TEST_CASE(saturation_forgets_the_clamped_history)
{
    // Genesis at powLimit, ten blocks 7 d apart (they saturate at powLimit), then fifty blocks 1 s apart. The absolute rule is ahead
    // of its schedule and stays at powLimit; the relative rule remembers the short gaps and is harder. The stamps are monotone, so
    // revision 5 and revision 4 agree here. Expected value: contrib/menhir/asert_relative_ref.py (relative_next_bits over this
    // sequence); regenerated at H = 21,600 for MNH-6.7 (CTO #5030) — the value at 43,200 was 0x1d009fd4 (MNH-6.5, #4878).
    const Consensus::Params relative{MainParams(true)};
    const Consensus::Params absolute{MainParams(false)};
    Chain chain{BASE_TIME, POW_LIMIT_BITS};
    int64_t t{BASE_TIME};
    for (int h{1}; h <= 10; ++h) {
        t += 7 * DAY;
        chain.Append(t, NextBits(&chain.Tip(), t, relative));
    }
    for (int h{11}; h <= 60; ++h) {
        t += 1;
        chain.Append(t, NextBits(&chain.Tip(), t, relative));
    }
    BOOST_CHECK_EQUAL(chain.Tip().nBits, 0x1c63d3a3U);
    BOOST_CHECK_EQUAL(NextBits(chain.Tip().pprev, chain.Tip().GetBlockTime(), absolute), POW_LIMIT_BITS);
    BOOST_CHECK(TargetOf(chain.Tip().nBits) < TargetOf(POW_LIMIT_BITS));
}

BOOST_AUTO_TEST_CASE(drift_at_constant_hashrate)
{
    // Deterministic: each gap is S x target_eq / target(B), rounded to the second. Start at four times the equilibrium target.
    const Consensus::Params params{MainParams(true)};
    const arith_uint256 target_eq{TargetOf(MID_BITS)};
    arith_uint256 start{target_eq};
    start <<= 2;
    Chain chain{BASE_TIME, start.GetCompact()};
    const int warm_up{2016};
    const int measured{100000};
    int64_t t_start{0};
    for (int i{0}; i < warm_up + measured; ++i) {
        if (i == warm_up) t_start = chain.Tip().GetBlockTime();
        const CBlockIndex& prev{chain.Tip()};
        const uint32_t bits{NextBits(&prev, prev.GetBlockTime(), params)};
        const arith_uint256 target{TargetOf(bits)};
        const int64_t gap{static_cast<int64_t>(((arith_uint256{static_cast<uint64_t>(SPACING)} * target_eq + target / 2) / target).GetLow64())};
        BOOST_REQUIRE_LE(gap, CLAMP);
        chain.Append(prev.GetBlockTime() + gap, bits);
    }
    const double mean{static_cast<double>(chain.Tip().GetBlockTime() - t_start) / measured};
    BOOST_TEST_MESSAGE(strprintf("drift: mean spacing over %d blocks = %.4f s", measured, mean));
    BOOST_CHECK_LE(std::abs(mean - SPACING), 0.5);
}

BOOST_AUTO_TEST_CASE(nearest_encoder_zero_target)
{
    // A zero target encodes to 0 (MNH-6.1 review r2, M1): the fuzz target skips zero targets, and the encoder never returns a
    // nonzero encoding for them. This pins the current value; the fuzz abort it fixes is the one on the 6,000-zero input.
    BOOST_CHECK_EQUAL(EncodeNearestCompact(arith_uint256{0}, PowLimit()), 0U);
}

/**
 * Invariants of EncodeNearestCompact on the Main powLimit (CTO #4590). Hand-checked points first, then the canonical guard at the byte
 * boundaries, then a sweep: never above powLimit and never zero; canonical (no sign bit, SetCompact round-trips), and a fixed point of
 * encode after SetCompact; the result is one of the two neighbours, the nearer one, ties up; the encoder's own error is at most half an
 * ulp. Last, property 1 of revision 5 (the hardest step, g = 0 and e = 0, against target(P) * 2^(-600 / half_life)): the encoder's share
 * and the integer rule's share are measured apart. Relative errors are printed; the test asserts the encoder bounds, and the excess of
 * the integer exponent rounding above the bound, 34.5 ulp measured (ADR 0004 section 6).
 */
BOOST_AUTO_TEST_CASE(nearest_encoder_invariants)
{
    const arith_uint256 limit{UintToArith256(CChainParams::Main()->GetConsensus().powLimit)};
    const arith_uint256 half_gap{arith_uint256{1} << 183};
    // Hand-checked: an exact target; the tie at 2^199 goes up; the tie at mantissa 0x7fffff carries into the exponent; the smallest
    // target; the clamp at powLimit (2^224 - 1 rounds up to 2^224, above the limit, so it stays at 0x1d00ffff).
    BOOST_CHECK_EQUAL(EncodeNearestCompact(arith_uint256{1} << 199, limit), 0x1a008000U);
    BOOST_CHECK_EQUAL(EncodeNearestCompact((arith_uint256{1} << 199) + half_gap, limit), 0x1a008001U);
    BOOST_CHECK_EQUAL(EncodeNearestCompact((arith_uint256{1} << 199) + half_gap - 1, limit), 0x1a008000U);
    arith_uint256 below_carry;
    below_carry.SetCompact(0x1a7fffffU);
    BOOST_CHECK_EQUAL(EncodeNearestCompact(below_carry + half_gap, limit), 0x1b008000U);
    BOOST_CHECK_EQUAL(EncodeNearestCompact(below_carry + half_gap - 1, limit), 0x1a7fffffU);
    BOOST_CHECK_EQUAL(EncodeNearestCompact(arith_uint256{1}, limit), 0x01010000U);
    BOOST_CHECK_EQUAL(EncodeNearestCompact(limit, limit), 0x1d00ffffU);

    // Canonical guard, both sides of each byte boundary: an exact target keeps GetCompact. Up to three bytes the compact form is exact,
    // so mantissa + 1 is the same integer and must not be taken; from four bytes the next value is a real neighbour and the tie decides.
    for (const uint64_t t : {uint64_t{1}, uint64_t{0x7f}, uint64_t{0x80}, uint64_t{0xff}, uint64_t{0x100}, uint64_t{0x7fff},
                             uint64_t{0x8000}, uint64_t{0x7fffff}, uint64_t{0x800000}, uint64_t{0x1000000}}) {
        BOOST_CHECK_EQUAL(EncodeNearestCompact(arith_uint256{t}, limit), arith_uint256{t}.GetCompact());
    }
    BOOST_CHECK_EQUAL(EncodeNearestCompact(arith_uint256{0x7fffff}, limit), 0x037fffffU);
    BOOST_CHECK_EQUAL(EncodeNearestCompact(arith_uint256{0x800000}, limit), 0x04008000U);
    BOOST_CHECK_EQUAL(EncodeNearestCompact(arith_uint256{0x80007f}, limit), 0x04008000U);
    BOOST_CHECK_EQUAL(EncodeNearestCompact(arith_uint256{0x800080}, limit), 0x04008001U);
    BOOST_CHECK_EQUAL(EncodeNearestCompact((arith_uint256{0x7fffff} << 8) + 0x7f, limit), 0x047fffffU);
    BOOST_CHECK_EQUAL(EncodeNearestCompact((arith_uint256{0x7fffff} << 8) + 0x80, limit), 0x05008000U);
    int bad_small{0};
    for (uint32_t s{1}; s < (1U << 26); s += 97) {
        arith_uint256 s_exact;
        s_exact.SetCompact(arith_uint256{s}.GetCompact());
        if (s_exact == arith_uint256{s} && EncodeNearestCompact(s_exact, limit) != s_exact.GetCompact()) ++bad_small;
    }
    BOOST_CHECK_EQUAL(bad_small, 0);

    std::mt19937_64 rng{0xB0B1};
    const uint32_t limit_bits{limit.GetCompact()};
    int bad_range{0}, bad_canonical{0}, bad_nearest{0}, bad_half_ulp{0}, bad_fixed{0};
    double max_enc_rel{0}, max_trunc_rel{0};
    for (int i{0}; i < 20000; ++i) {
        const arith_uint256 t{RandomTarget(rng, limit)};
        const uint32_t c{EncodeNearestCompact(t, limit)};
        arith_uint256 v;
        v.SetCompact(c);
        if (v == 0 || v > limit) ++bad_range;
        if ((c & 0x00800000U) != 0 || v.GetCompact() != c) ++bad_canonical;
        if (EncodeNearestCompact(v, limit) != c) ++bad_fixed;
        const uint32_t down{t.GetCompact()};
        arith_uint256 lo;
        lo.SetCompact(down);
        const uint32_t up{(down & 0x007fffffU) == 0x007fffffU ? (((down >> 24) + 1) << 24) | 0x008000U : down + 1};
        arith_uint256 hi;
        hi.SetCompact(up);
        if (c != limit_bits) {
            if (c != down && c != up) ++bad_nearest;
            if ((c == up) != (t != lo && (t - lo) * 2 >= hi - lo)) ++bad_nearest;
            const arith_uint256 err{t >= v ? t - v : v - t};
            if (err * 2 > hi - lo) ++bad_half_ulp;
            max_enc_rel = std::max(max_enc_rel, err.getdouble() / t.getdouble());
            max_trunc_rel = std::max(max_trunc_rel, (t - lo).getdouble() / t.getdouble());
        }
    }
    BOOST_CHECK_EQUAL(bad_range, 0);
    BOOST_CHECK_EQUAL(bad_canonical, 0);
    BOOST_CHECK_EQUAL(bad_fixed, 0);
    BOOST_CHECK_EQUAL(bad_nearest, 0);
    BOOST_CHECK_EQUAL(bad_half_ulp, 0);
    // Mantissas are at least 0x8000 for every target with three or more significant bytes, so half an ulp is at most 2^-16 relative.
    BOOST_CHECK_LE(max_enc_rel, std::ldexp(1.0, -16));
    BOOST_TEST_MESSAGE(strprintf("encoder max relative error: rounded %.4e (2^-16 = %.4e), truncated %.4e", max_enc_rel,
                                 std::ldexp(1.0, -16), max_trunc_rel));

    Consensus::Params params{CChainParams::Main()->GetConsensus()};
    params.nAsertHalfLife = 7200;
    params.fAsertRelative = true;
    const long double bound_factor{std::pow(2.0L, -600.0L / 7200.0L)};
    double max_enc_b_ulp{0}, max_enc_t_ulp{0}, max_rule_rel{0}, max_deficit_b_ulp{0}, max_excess_b_ulp{0};
    for (int i{0}; i < 20000; ++i) {
        const arith_uint256 p{RandomTarget(rng, limit)};
        // Below 2^128 the integer rule's own rounding dominates (targets of a few units); the chain's targets are near 2^199.
        if (p < (arith_uint256{1} << 128)) continue;
        arith_uint256 parent;
        parent.SetCompact(p.GetCompact());
        const arith_uint256 scaled{ScaleRelativeTarget(parent, RelativeExponent(0, 0, params), limit)};
        const uint32_t t{scaled.GetCompact()};
        if ((t & 0x007fffffU) == 0x007fffffU) continue;
        arith_uint256 lo;
        lo.SetCompact(t);
        arith_uint256 next;
        next.SetCompact(t + 1);
        const double ulp{(next - lo).getdouble()};
        arith_uint256 rounded;
        rounded.SetCompact(EncodeNearestCompact(scaled, limit));
        const arith_uint256 err{scaled >= rounded ? scaled - rounded : rounded - scaled};
        max_enc_b_ulp = std::max(max_enc_b_ulp, err.getdouble() / ulp);
        max_enc_t_ulp = std::max(max_enc_t_ulp, (scaled - lo).getdouble() / ulp);
        const long double real{static_cast<long double>(parent.getdouble()) * bound_factor};
        max_rule_rel = std::max(max_rule_rel, static_cast<double>(std::fabs((real - static_cast<long double>(scaled.getdouble())) / real)));
        // Property 1 on the encoded value: how far target(B) falls below (deficit) or rises above (excess) the real bound, in its ulp.
        const uint32_t b{EncodeNearestCompact(scaled, limit)};
        const uint32_t b_up{(b & 0x007fffffU) == 0x007fffffU ? (((b >> 24) + 1) << 24) | 0x008000U : b + 1};
        arith_uint256 got, got_up;
        got.SetCompact(b);
        got_up.SetCompact(b_up);
        const long double got_ulp{static_cast<long double>((got_up - got).getdouble())};
        const long double got_value{static_cast<long double>(got.getdouble())};
        max_deficit_b_ulp = std::max(max_deficit_b_ulp, static_cast<double>((real - got_value) / got_ulp));
        max_excess_b_ulp = std::max(max_excess_b_ulp, static_cast<double>((got_value - real) / got_ulp));
    }
    BOOST_CHECK_LE(max_enc_b_ulp, 0.5 + 1e-12);
    BOOST_CHECK_LE(max_enc_t_ulp, 1.0 + 1e-12);
    BOOST_CHECK_LE(max_rule_rel, std::ldexp(1.0, -16));
    BOOST_CHECK_LE(max_deficit_b_ulp, 0.5 + 1e-9);
    BOOST_CHECK_LE(max_excess_b_ulp, 35.0);
    BOOST_TEST_MESSAGE(strprintf("property 1 hardest step (targets >= 2^128): encoder share in ulp, rounded %.4f, truncated %.4f; "
                                 "integer rule share, relative to target(P) * 2^(-1/12): %.4e; target(B) vs the real bound, in ulp: deficit "
                                 "%.4f, excess %.4f", max_enc_b_ulp, max_enc_t_ulp, max_rule_rel, max_deficit_b_ulp, max_excess_b_ulp));
}

/**
 * The encoder reaches only the relative rule (CTO #4590): the absolute rule and the upstream retarget keep GetCompact. Expected values are
 * written from the definitions (the upstream retarget of pow.cpp, the absolute rule through CalculateASERT), and the v32.1 vector of
 * pow_tests get_next_work pins the upstream path.
 */
BOOST_AUTO_TEST_CASE(upstream_and_absolute_keep_getcompact)
{
    Consensus::Params upstream{CChainParams::Main()->GetConsensus()};
    upstream.nAsertHalfLife = 0;
    upstream.fAsertRelative = false;
    Consensus::Params absolute{upstream};
    absolute.nAsertHalfLife = 7200;
    const arith_uint256 limit{UintToArith256(upstream.powLimit)};
    std::mt19937_64 rng{0x5C0FE};
    int upstream_bad{0}, absolute_bad{0};
    // A chain of 2016 blocks, heights base .. base + 2015, one nBits, times linear from first to last: the retarget walks to its first block.
    const auto retarget_chain = [](std::deque<CBlockIndex>& chain, int base, uint32_t bits, int64_t first, int64_t last) {
        chain.clear();
        chain.resize(2016);
        for (int h{0}; h < 2016; ++h) {
            chain[h].nHeight = base + h;
            chain[h].nTime = static_cast<uint32_t>(first + (last - first) * h / 2015);
            chain[h].nBits = bits;
            chain[h].pprev = h ? &chain[h - 1] : nullptr;
        }
    };
    std::deque<CBlockIndex> chain;
    for (int i{0}; i < 500; ++i) {
        const uint32_t bits{RandomTarget(rng, limit).GetCompact()};
        const int64_t first{1700000000};
        const int64_t span{static_cast<int64_t>(rng() % (4 * static_cast<uint64_t>(upstream.nPowTargetTimespan))) + 1};
        retarget_chain(chain, 0, bits, first, first + span);
        const CBlockIndex& last{chain.back()};
        // pow.cpp CalculateNextWorkRequired: the actual timespan clamped to [T / 4, 4 T], target * timespan / T, capped, GetCompact.
        const int64_t clamped{std::clamp<int64_t>(span, upstream.nPowTargetTimespan / 4, upstream.nPowTargetTimespan * 4)};
        arith_uint256 expected;
        expected.SetCompact(bits);
        expected *= static_cast<uint32_t>(clamped);
        expected /= upstream.nPowTargetTimespan;
        if (expected > limit) expected = limit;
        if (CalculateNextWorkRequired(&last, first, upstream) != expected.GetCompact()) ++upstream_bad;
    }
    // v32.1 vector of pow_tests get_next_work: block 32255 retargets from block 30240 (nBits 0x1d00ffff) to 0x1d00d86a.
    retarget_chain(chain, 30240, 0x1d00ffffU, 1261130161, 1262152739);
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&chain.back(), 1261130161, upstream), 0x1d00d86aU);
    for (int i{0}; i < 500; ++i) {
        const uint32_t bits{RandomTarget(rng, limit).GetCompact()};
        const int64_t first{1700000000};

        // Heights 0..50 linked to the genesis (the anchor, height 0): the anchor walk needs every block in between.
        std::deque<CBlockIndex> path(51);
        for (int h{0}; h <= 50; ++h) {
            path[h].nHeight = h;
            path[h].nTime = static_cast<uint32_t>(first + 600 * h);
            path[h].nBits = bits;
            path[h].pprev = h ? &path[h - 1] : nullptr;
            path[h].BuildSkip();
        }
        CBlockIndex& parent{path[1 + i % 50]};
        parent.nTime = static_cast<uint32_t>(first + 600 * parent.nHeight + static_cast<int64_t>(rng() % 3000));
        CBlockHeader header{};
        header.nTime = parent.nTime + 600;
        // Absolute rule: CalculateASERT on the genesis target, GetCompact of its result.
        const int64_t time_diff{parent.GetBlockTime() - (path[0].GetBlockTime() - absolute.nPowTargetSpacing)};
        arith_uint256 anchor_target;
        anchor_target.SetCompact(path[0].nBits);
        const arith_uint256 ref{CalculateASERT(anchor_target, absolute.nPowTargetSpacing, time_diff, parent.nHeight, limit,
                                               absolute.nAsertHalfLife)};
        if (GetNextWorkRequired(&parent, &header, absolute) != ref.GetCompact()) ++absolute_bad;
    }
    BOOST_CHECK_EQUAL(upstream_bad, 0);
    BOOST_CHECK_EQUAL(absolute_bad, 0);
}

BOOST_AUTO_TEST_CASE(permitted_transition_bound)
{
    // Revision 5: both sides, with m(P) = old_high_water. Hardest = the rule from old with g = 0, e = 0; easiest = the rule from old
    // with g = +C and e = max(0, new_time - m(P) - C). Permitted iff hardest <= target(new) <= easiest, compact-rounded.
    const Consensus::Params relative{MainParams(true)};
    const Consensus::Params absolute{MainParams(false)};
    const int64_t mark{BASE_TIME + 10 * DAY};
    for (const uint32_t old_bits : {MID_BITS, NEAR_LIMIT_BITS, 0x1c0f3f4fU}) {
        BOOST_TEST_CONTEXT(std::hex << "old 0x" << old_bits) {
            // The bounds from the rule itself: a parent with gap 0 gives the hardest step, a parent with gap C the easiest one.
            Chain hard_chain{BASE_TIME, POW_LIMIT_BITS};
            const uint32_t hardest{NextBits(AddGap(hard_chain, mark, 0, old_bits), mark, relative)};
            BOOST_CHECK_EQUAL(hardest, HardestBits(old_bits));
            for (const int64_t own_gap : {int64_t{1}, SPACING, CLAMP, CLAMP + 1, CLAMP + EASE_HALF_LIFE, 7 * DAY}) {
                BOOST_TEST_CONTEXT("own gap " << own_gap) {
                    Chain easy_chain{BASE_TIME, POW_LIMIT_BITS};
                    const uint32_t easiest{NextBits(AddGap(easy_chain, mark, CLAMP, old_bits), mark + own_gap, relative)};
                    const int64_t new_time{mark + own_gap};
                    BOOST_CHECK_EQUAL(easiest, EasiestBits(old_bits, std::max<int64_t>(0, own_gap - CLAMP)));
                    // Exactly the bounds are accepted; one compact step beyond each is rejected.
                    BOOST_CHECK(PermittedDifficultyTransition(relative, 3, old_bits, hardest, mark, new_time));
                    BOOST_CHECK(PermittedDifficultyTransition(relative, 3, old_bits, easiest, mark, new_time));
                    BOOST_CHECK(!PermittedDifficultyTransition(relative, 3, old_bits, CompactStep(hardest, -1), mark, new_time));
                    BOOST_CHECK(!PermittedDifficultyTransition(relative, 3, old_bits, CompactStep(easiest, +1), mark, new_time));
                    // Parameter off: MNH-6 always permits.
                    BOOST_CHECK(PermittedDifficultyTransition(absolute, 3, old_bits, CompactStep(easiest, +1), mark, new_time));
                }
            }
            // A parent stamped below its high-water mark: the easiest bound uses m(P), not the raw parent time. Raw P time = mark - 1000
            // would give e = E + 1000 here, one unit more than the high-water e = E, so easiest + 1 would wrongly pass.
            Chain below_chain{BASE_TIME, POW_LIMIT_BITS};
            AddParent(below_chain, mark, mark - 1000, old_bits);
            const int64_t new_time{mark + CLAMP + EASE_HALF_LIFE};
            const uint32_t easiest{EasiestBits(old_bits, EASE_HALF_LIFE)};
            BOOST_CHECK(PermittedDifficultyTransition(relative, 3, old_bits, easiest, mark, new_time));
            BOOST_CHECK(!PermittedDifficultyTransition(relative, 3, old_bits, CompactStep(easiest, +1), mark, new_time));
            // A header stamped below the high-water mark: e = 0, so the hardest step is the only bound that matters.
            BOOST_CHECK(PermittedDifficultyTransition(relative, 3, old_bits, hardest, mark, mark - 100));
            BOOST_CHECK(!PermittedDifficultyTransition(relative, 3, old_bits, CompactStep(hardest, -1), mark, mark - 100));
            // Every output of the rule is permitted, for every gap of the parent and every offset of the child.
            for (const int64_t gap : {int64_t{0}, int64_t{1}, SPACING, CLAMP, 7 * DAY}) {
                for (const int64_t offset : {int64_t{-7200}, int64_t{-1}, int64_t{0}, int64_t{1}, CLAMP, CLAMP + EASE_HALF_LIFE, 7 * DAY}) {
                    Chain c{BASE_TIME, POW_LIMIT_BITS};
                    const CBlockIndex* p{AddGap(c, mark, gap, old_bits)};
                    const uint32_t out{NextBits(p, mark + offset, relative)};
                    BOOST_CHECK(PermittedDifficultyTransition(relative, 3, old_bits, out, mark, mark + offset));
                }
            }
        }
    }
    // The four-argument form has no times, so it bounds nothing on an ASERT chain (the MNH-6 behaviour).
    BOOST_CHECK(PermittedDifficultyTransition(relative, 3, MID_BITS, 0x01010000U));
}

BOOST_AUTO_TEST_CASE(flag_is_read_only_with_a_half_life)
{
    // Main and test carry the rule; mnhregtest takes it from -mnhasertrelative and is off by default.
    BOOST_CHECK(CChainParams::Main()->GetConsensus().fAsertRelative);
    BOOST_CHECK(CChainParams::TestNet()->GetConsensus().fAsertRelative);
    CChainParams::RegTestOptions options{};
    options.asert_half_life = HALF_LIFE;
    BOOST_CHECK(!CChainParams::MnhRegTest(options)->GetConsensus().fAsertRelative);
    options.asert_relative = true;
    BOOST_CHECK(CChainParams::MnhRegTest(options)->GetConsensus().fAsertRelative);

    // The parameter changes the answer when it is on (not ignored)...
    const int64_t mark{BASE_TIME + 10 * DAY};
    Chain chain{BASE_TIME, POW_LIMIT_BITS};
    const CBlockIndex* parent{AddGap(chain, mark, 7 * DAY, MID_BITS)};
    BOOST_CHECK_NE(NextBits(parent, mark + 1, MainParams(true)), NextBits(parent, mark + 1, MainParams(false)));

    // ...and without a half-life it is never read: the upstream rule answers the same either way.
    Consensus::Params upstream_on{MainParams(true)};
    upstream_on.nAsertHalfLife = 0;
    Consensus::Params upstream_off{MainParams(false)};
    upstream_off.nAsertHalfLife = 0;
    BOOST_CHECK_EQUAL(NextBits(parent, mark + 1, upstream_on), NextBits(parent, mark + 1, upstream_off));
}

BOOST_AUTO_TEST_CASE(stall_ease_reach_for_miners)
{
    // MNH-72: getblocktemplate keeps time mutable only while curtime + MAX_FUTURE_BLOCK_TIME is not past m(P) + C.
    constexpr int64_t ease_start{14400};
    const int64_t mark{BASE_TIME + 10 * DAY};
    Chain chain{BASE_TIME, POW_LIMIT_BITS};
    const CBlockIndex* parent{AddGap(chain, mark, 7 * DAY, MID_BITS)};
    const int64_t m{parent->GetBlockTimeMax()};
    const Consensus::Params relative{MainParams(true)};
    // the ease term is zero up to m(P) + C, so a maximum time exactly there is still flat
    BOOST_CHECK(!AsertRelativeEaseReachable(parent, m + ease_start, relative));
    BOOST_CHECK(AsertRelativeEaseReachable(parent, m + ease_start + 1, relative));
    BOOST_CHECK(AsertRelativeEaseReachable(parent, m + 18000, relative));
    // the absolute rule has no time term, and the relative flag without a half-life is never read
    BOOST_CHECK(!AsertRelativeEaseReachable(parent, m + 18000, MainParams(false)));
    Consensus::Params no_half_life{relative};
    no_half_life.nAsertHalfLife = 0;
    BOOST_CHECK(!AsertRelativeEaseReachable(parent, m + 18000, no_half_life));
}

BOOST_AUTO_TEST_CASE(stall_ease_is_measured_from_the_high_water_clock)
{
    // MNH-72, AUD-20261204-9: the ease starts at m(P) + C, where m(P) is the high-water clock of the parent, not the parent's own
    // time t(P). A parent stamped below its predecessor's clock has m(P) > t(P), so the two thresholds differ by that gap.
    constexpr int64_t ease_start{14400};
    const Consensus::Params relative{MainParams(true)};
    CBlockIndex grandparent;
    grandparent.nHeight = 0;
    grandparent.nTime = static_cast<uint32_t>(BASE_TIME);
    SetHighWaterClock(grandparent);
    CBlockIndex prev;
    prev.pprev = &grandparent;
    prev.nHeight = 1;
    prev.nTime = static_cast<uint32_t>(BASE_TIME + 3600);
    SetHighWaterClock(prev);
    CBlockIndex parent;
    parent.pprev = &prev;
    parent.nHeight = 2;
    parent.nTime = static_cast<uint32_t>(BASE_TIME + 600); // stamped below the clock of prev
    SetHighWaterClock(parent);
    const int64_t t{parent.GetBlockTime()};
    const int64_t m{parent.GetBlockTimeMax()};
    BOOST_REQUIRE_LT(t, m);
    // flat at m(P) + C and not one second later; a maximum time measured from t(P) is not past the ease
    BOOST_CHECK(!AsertRelativeEaseReachable(&parent, m + ease_start, relative));
    BOOST_CHECK(AsertRelativeEaseReachable(&parent, m + ease_start + 1, relative));
    BOOST_CHECK(!AsertRelativeEaseReachable(&parent, t + ease_start + 1, relative));
}

BOOST_AUTO_TEST_CASE(headers_sync_bounds_on_both_sides)
{
    // A valid relative chain: ten blocks 600 s apart, one 7-day gap, then thirty blocks stamped at MTP + 1. The MTP + 1 stamps are
    // below the high-water mark of the 7-day block, so they make no progress: header 12 (the first of them after the gap) has the
    // hardest bound of the rule from its parent. Presync and redownload accept the valid chain; the chain with that header one
    // compact step harder than its bound fails in both phases.
    const Consensus::Params params{MainParams(true)};
    CBlockHeader genesis_header{};
    genesis_header.nTime = static_cast<uint32_t>(BASE_TIME);
    genesis_header.nBits = MID_BITS;
    const uint256 genesis_hash{genesis_header.GetHash()};
    constexpr size_t N{41};
    constexpr size_t GAP_HEADER{10};
    constexpr size_t BOUND_HEADER{12};

    // The chain with the rule's nBits, into index (index[h] is the block at height h). corrupt_at, if set, gets corrupt_bits
    // instead of the rule's value in the header. Returns the headers.
    const auto build{[&](std::deque<CBlockIndex>& index, std::optional<size_t> corrupt_at, uint32_t corrupt_bits) {
        std::vector<CBlockHeader> headers;
        CBlockIndex& genesis_index{index.emplace_back()};
        genesis_index.nHeight = 0;
        genesis_index.nTime = static_cast<uint32_t>(BASE_TIME);
        genesis_index.nBits = MID_BITS;
        genesis_index.phashBlock = &genesis_hash;
        genesis_index.BuildSkip();
        SetHighWaterClock(genesis_index);
        uint256 prev_hash{genesis_hash};
        for (size_t i{0}; i < N; ++i) {
            CBlockIndex* prev{&index.back()};
            const int64_t t{i < GAP_HEADER ? prev->GetBlockTime() + SPACING : (i == GAP_HEADER ? prev->GetBlockTime() + 7 * DAY : prev->GetMedianTimePast() + 1)};
            CBlockIndex& block{index.emplace_back()};
            block.pprev = prev;
            block.nHeight = prev->nHeight + 1;
            block.nTime = static_cast<uint32_t>(t);
            block.nBits = NextBits(prev, t, params);
            block.BuildSkip();
            SetHighWaterClock(block);
            CBlockHeader header{};
            header.nVersion = 1;
            header.hashPrevBlock = prev_hash;
            header.nTime = block.nTime;
            header.nBits = (corrupt_at && *corrupt_at == i) ? corrupt_bits : block.nBits;
            headers.push_back(header);
            prev_hash = header.GetHash();
        }
        return headers;
    }};

    std::deque<CBlockIndex> valid_index;
    const std::vector<CBlockHeader> valid{build(valid_index, std::nullopt, 0)};
    // The high-water clock of the index is the running maximum of the headers' times: the value presync and redownload carry.
    int64_t running{BASE_TIME};
    for (size_t i{0}; i < N; ++i) {
        running = std::max<int64_t>(running, valid[i].nTime);
        BOOST_CHECK_EQUAL(valid_index[i + 1].GetBlockTimeMax(), running);
    }
    // Header 12's bound: the hardest step from header 11's nBits, with m(P) = the 7-day block's time, equals its rule value.
    const uint32_t bound{valid[BOUND_HEADER].nBits};
    BOOST_CHECK_EQUAL(bound, HardestBits(valid[BOUND_HEADER - 1].nBits));
    BOOST_CHECK_EQUAL(valid_index[BOUND_HEADER].GetBlockTimeMax() - valid_index[BOUND_HEADER - 1].GetBlockTimeMax(), 0);

    // The genesis index that HeadersSyncState starts from, and the work of the whole valid chain.
    std::deque<CBlockIndex> start;
    CBlockIndex& chain_start{start.emplace_back()};
    chain_start.nHeight = 0;
    chain_start.nTime = static_cast<uint32_t>(BASE_TIME);
    chain_start.nBits = MID_BITS;
    chain_start.phashBlock = &genesis_hash;
    chain_start.BuildSkip();
    SetHighWaterClock(chain_start);
    arith_uint256 minimum_work;
    for (const CBlockHeader& header : valid) minimum_work += GetBlockProof(header);

    const HeadersSyncParams sync_params{.commitment_period = 4, .redownload_buffer_size = 20};
    std::deque<CBlockIndex> broken_index;
    const std::vector<CBlockHeader> broken{build(broken_index, BOUND_HEADER, CompactStep(bound, -1))};
    {
        // Presync and redownload accept the valid chain.
        HeadersSyncState hss{/*id=*/0, params, sync_params, chain_start, minimum_work};
        const auto presync{hss.ProcessNextHeaders(valid, /*full_headers_message=*/true)};
        BOOST_CHECK(presync.success);
        BOOST_CHECK(hss.GetState() == HeadersSyncState::State::REDOWNLOAD);
        const auto redownload{hss.ProcessNextHeaders(valid, /*full_headers_message=*/true)};
        BOOST_CHECK(redownload.success);
        BOOST_CHECK(hss.GetState() == HeadersSyncState::State::FINAL);
    }
    {
        // Presync refuses the chain with header 12 one compact step harder than its bound.
        HeadersSyncState hss{/*id=*/0, params, sync_params, chain_start, minimum_work};
        const auto presync{hss.ProcessNextHeaders(broken, /*full_headers_message=*/true)};
        BOOST_CHECK(!presync.success);
        BOOST_CHECK(hss.GetState() == HeadersSyncState::State::FINAL);
    }
    {
        // Redownload refuses the same header after presync accepted the valid chain.
        HeadersSyncState hss{/*id=*/0, params, sync_params, chain_start, minimum_work};
        const auto presync{hss.ProcessNextHeaders(valid, /*full_headers_message=*/true)};
        BOOST_CHECK(presync.success);
        BOOST_CHECK(hss.GetState() == HeadersSyncState::State::REDOWNLOAD);
        const auto redownload{hss.ProcessNextHeaders(broken, /*full_headers_message=*/true)};
        BOOST_CHECK(!redownload.success);
        BOOST_CHECK(hss.GetState() == HeadersSyncState::State::FINAL);
    }
}

BOOST_AUTO_TEST_CASE(witness_w1_step0_history)
{
    // W1 (MNH-6.1 r4, step 0): a steady warm-up, a one-day pause, the first block at real time and the next at MTP + 1. Under
    // revision 5 the chain satisfies property 1 on this history; under revision 4 the second block was 2^(86,400 / 7,200) harder.
    const Consensus::Params params{MainParams(true)};
    Chain chain{BASE_TIME, MID_BITS};
    std::vector<int64_t> reals{BASE_TIME};
    int64_t t{BASE_TIME};
    for (int i{0}; i < 20; ++i) {
        t += SPACING;
        chain.Append(t, NextBits(&chain.Tip(), t, params));
        reals.push_back(t);
    }
    const int64_t real1{t + DAY};
    chain.Append(real1, NextBits(&chain.Tip(), real1, params));
    reals.push_back(real1);
    const int64_t real2{real1 + SPACING};
    const int64_t mtp{chain.Tip().GetMedianTimePast()};
    BOOST_REQUIRE(ValidStamp(mtp + 1, mtp, real2));
    chain.Append(mtp + 1, NextBits(&chain.Tip(), mtp + 1, params));
    reals.push_back(real2);
    BOOST_CHECK(!CheckProperties(chain, reals).has_value());
    BOOST_TEST_MESSAGE(strprintf("W1 log2(T(second)/T(first)) = %.6f, hardest step = %.6f", std::log2(TargetOf(chain.Tip().nBits).getdouble() / TargetOf(chain.At(21).nBits).getdouble()), -static_cast<double>(SPACING) / HALF_LIFE));
}

BOOST_AUTO_TEST_CASE(witness_w2_cycle_pause_one_day)
{
    // W2: a cycle after a one-day pause, (u, d) = (1, 5): one block stamped at real + 7,200, then five at MTP + 1; 50 blocks, real
    // time advancing by S per block. Property 2 holds on every prefix, and m(tip) <= real time + 7,200.
    const Consensus::Params params{MainParams(true)};
    Chain chain{BASE_TIME, MID_BITS};
    std::vector<int64_t> reals{BASE_TIME};
    int64_t real{BASE_TIME};
    for (int i{0}; i < 20; ++i) {
        real += SPACING;
        chain.Append(real, NextBits(&chain.Tip(), real, params));
        reals.push_back(real);
    }
    real += DAY;
    for (int j{0}; j < 50; ++j) {
        real += SPACING;
        const int64_t mtp{chain.Tip().GetMedianTimePast()};
        const int64_t stamp{j % 6 == 0 ? real + FUTURE_LIMIT : mtp + 1};
        Assert(ValidStamp(stamp, mtp, real));
        chain.Append(stamp, NextBits(&chain.Tip(), stamp, params));
        reals.push_back(real);
    }
    if (const auto failure{CheckProperties(chain, reals)}) BOOST_ERROR("W2: " << *failure);
}

BOOST_AUTO_TEST_CASE(witness_w3_honest_pause_one_day)
{
    // W3: honest miners stop for one day and resume with the same stamps on both rules. Absolute ASERT reads its parent's time, so the
    // first resumed block carries no ease (its parent is the last block before the pause); the relative rule eases it by
    // (86,400 - C) / E = 5/3 doublings. The second resumed block is the first where absolute eases (about 12 doublings), while revision 5
    // adds only the clamped resume gap (C - S) / H: after the pause revision 5 eases less than absolute (spec, Honest pause (h)).
    const Consensus::Params relative{MainParams(true)};
    const Consensus::Params absolute{MainParams(false)};
    Chain rel{BASE_TIME, MID_BITS};
    Chain abs{BASE_TIME, MID_BITS};
    int64_t t{BASE_TIME};
    for (int i{0}; i < 20; ++i) {
        t += SPACING;
        rel.Append(t, NextBits(&rel.Tip(), t, relative));
        abs.Append(t, NextBits(&abs.Tip(), t, absolute));
    }
    const int64_t resume{t + DAY};
    const uint32_t rel_first{NextBits(&rel.Tip(), resume, relative)};
    const uint32_t abs_first{NextBits(&abs.Tip(), resume, absolute)};
    rel.Append(resume, rel_first);
    abs.Append(resume, abs_first);
    const uint32_t rel_second{NextBits(&rel.Tip(), resume + SPACING, relative)};
    const uint32_t abs_second{NextBits(&abs.Tip(), resume + SPACING, absolute)};
    const double anchor{TargetOf(MID_BITS).getdouble()};
    BOOST_TEST_MESSAGE(strprintf("W3 log2(T/T0) first resumed block: relative=%.4f absolute=%.4f; second: relative=%.4f absolute=%.4f",
                                 std::log2(TargetOf(rel_first).getdouble() / anchor), std::log2(TargetOf(abs_first).getdouble() / anchor),
                                 std::log2(TargetOf(rel_second).getdouble() / anchor), std::log2(TargetOf(abs_second).getdouble() / anchor)));
    BOOST_CHECK(TargetOf(rel_second) < TargetOf(abs_second));
}

/**
 * Error of a scale function against the exact 2^x, in bits: the fraction of the exponent swept over every 2^-16 step of one doubling
 * (exponents 0 .. 65535), then the function over exponents from -100 to +60 doublings with the ends of every integer shift (k * 2^16,
 * k * 2^16 + 1, k * 2^16 + 65535). The error of one exponent is |log2(T / T0) - exponent / 2^16|, with T0 = 2^150 and T the result read as
 * a double (53 bits, error below 2^-50 in log2 at these magnitudes); the exact reference is the exponent itself, in long double.
 */
void CheckScaleError(arith_uint256 (*scale)(const arith_uint256&, int64_t, const arith_uint256&), const char* name, double bound)
{
    const arith_uint256 ref{arith_uint256{1} << 150};
    const double ref_double{ref.getdouble()};
    long double worst{0};
    int64_t worst_exponent{0};
    const auto measure = [&](int64_t exponent) {
        const double ratio{scale(ref, exponent, PowLimit()).getdouble() / ref_double};
        const long double err{std::fabs(std::log2(static_cast<long double>(ratio)) - static_cast<long double>(exponent) / 65536.0L)};
        if (err > worst) {
            worst = err;
            worst_exponent = exponent;
        }
    };
    for (int64_t frac{0}; frac < 65536; ++frac) measure(frac);
    const long double worst_fraction{worst};
    const int64_t worst_fraction_at{worst_exponent};
    for (int64_t k{-100}; k <= 60; ++k) {
        for (const int64_t offset : {int64_t{0}, int64_t{1}, int64_t{65535}}) measure(k * 65536 + offset);
    }
    BOOST_TEST_MESSAGE(strprintf("%s max error over the fraction sweep = %.6e bits (%.4f x 2^-14) at exponent %d; over all "
                                 "exponents = %.6e bits at exponent %d",
                                 name, static_cast<double>(worst_fraction), static_cast<double>(worst_fraction * 16384.0L),
                                 worst_fraction_at, static_cast<double>(worst), worst_exponent));
    BOOST_CHECK_LT(static_cast<double>(worst), bound);
}

/** The absolute rule's cubic: 2^-12 bits, the per-step tolerance of property 2 (n * 2^-12 for n blocks). */
BOOST_AUTO_TEST_CASE(scale_target_error_bound)
{
    CheckScaleError(ScaleASERTTarget, "SCALE_ASERT", std::exp2(-12.0));
}

/** The relative rule's degree-8 Taylor factor: 0.506 units of 2^-16 in the factor, i.e. 1.1e-5 bits, bounded by 2^-16. */
BOOST_AUTO_TEST_CASE(scale_relative_error_bound)
{
    CheckScaleError(ScaleRelativeTarget, "SCALE_RELATIVE", std::exp2(-16.0));
}

BOOST_AUTO_TEST_CASE(stamp_regression_beyond_the_clamp_reads_as_flat)
{
    // Twelve blocks at 3,600 s, a block at the future limit (real + 7,200 s), then a block at MTP + 1, more than C below its
    // parent's stamp. The high-water gap of the second block is 0, so its raw gap (below -C) must reach neither the exponent
    // unclamped (mutant A) nor clamped at -C (mutant B): the child's target is the one with g = 0 and e = 0.
    const Consensus::Params params{MainParams(true)};
    Chain chain{BASE_TIME, MID_BITS};
    int64_t t{BASE_TIME};
    for (int i{0}; i < 12; ++i) {
        t += 3600;
        chain.Append(t, NextBits(&chain.Tip(), t, params));
    }
    const int64_t future{t + 600 + 7200};
    BOOST_REQUIRE(ValidStamp(future, chain.Tip().GetMedianTimePast(), t + 600));
    chain.Append(future, NextBits(&chain.Tip(), future, params));
    const int64_t mtp{chain.Tip().GetMedianTimePast()};
    BOOST_REQUIRE(ValidStamp(mtp + 1, mtp, t + 1200));
    BOOST_REQUIRE_LT(mtp + 1 - future, -CLAMP);
    chain.Append(mtp + 1, NextBits(&chain.Tip(), mtp + 1, params));
    const int64_t child{future + CLAMP};
    BOOST_REQUIRE(ValidStamp(child, chain.Tip().GetMedianTimePast(), child));
    const int64_t flat_exponent{RelativeExponent(0, 0, params)};
    const uint32_t expected{EncodeNearestCompact(ScaleRelativeTarget(TargetOf(chain.Tip().nBits), flat_exponent, PowLimit()), PowLimit())};
    BOOST_CHECK_EQUAL(NextBits(&chain.Tip(), child, params), expected);
}

BOOST_AUTO_TEST_CASE(property_2_counterexample_b1_b3)
{
    // Anchor target 2^150 at T0 = BASE_TIME. B1 = T0 + 600, B2 = T0 + 1200, B3 = T0 + 1200 (stamped at m(B2); the MTP of B2 is
    // T0 + 600, so the stamp is valid). Every block keeps the anchor target, so the gain of B3 over the anchor is 0. The old window
    // (m(A), S n) with n = 3 gives the bound (1200 - 0 - 3 * 600) / 7200 = -1/12 and fails; the corrected bound with
    // m(P_anchor) = m(anchor) - S gives (1200 + 600 - 1800) / 7200 = 0 and holds.
    const Consensus::Params params{MainParams(true)};
    const arith_uint256 anchor_target{arith_uint256{1} << 150};
    Chain chain{BASE_TIME, anchor_target.GetCompact()};
    std::vector<int64_t> reals{BASE_TIME};
    for (const int64_t stamp : {BASE_TIME + 600, BASE_TIME + 1200, BASE_TIME + 1200}) {
        chain.Append(stamp, NextBits(&chain.Tip(), stamp, params));
        reals.push_back(stamp);
    }
    BOOST_CHECK(TargetOf(chain.At(3).nBits) == TargetOf(chain.At(0).nBits));
    const double gain{std::log2(TargetOf(chain.At(3).nBits).getdouble() / TargetOf(chain.At(0).nBits).getdouble())};
    BOOST_CHECK_GT(gain, (1200.0 - 3 * 600.0) / HALF_LIFE);  // the old bound is violated on this chain
    if (const auto failure{CheckProperties(chain, reals)}) BOOST_ERROR(*failure);
}

BOOST_AUTO_TEST_CASE(property_checkers_report_violations)
{
    // The failure messages of the checkers, on synthetic chains that the acceptance function never builds (Append checks nothing).
    const uint32_t bits{0x1d00ffff};
    {
        // Property 1: block 2 asks for a target of 1, below the hardest step from its parent.
        Chain chain{0, bits};
        chain.Append(600, bits);
        chain.Append(1200, arith_uint256{1}.GetCompact());
        const auto failure{CheckProperty1(chain, {0, 600, 1200})};
        BOOST_REQUIRE(failure);
        BOOST_CHECK_EQUAL(*failure, "property 1 fails at height 2");
    }
    {
        // Future limit: the high-water clock of block 1 (600) is above its real time (-7,000) by more than 7,200.
        Chain chain{0, bits};
        chain.Append(600, bits);
        const auto failure{CheckProperty1(chain, {0, -7000})};
        BOOST_REQUIRE(failure);
        BOOST_CHECK_EQUAL(*failure, "m(tip) exceeds real time + 7,200 at height 1");
    }
    {
        // Property 2: the anchor block 1 has target 1 and block 2 the old target, so the gain from the anchor is about 224 bits.
        Chain chain{0, bits};
        chain.Append(600, arith_uint256{1}.GetCompact());
        chain.Append(1200, bits);
        const auto failure{CheckProperty2(chain)};
        BOOST_REQUIRE(failure);
        BOOST_CHECK(failure->starts_with("property 2 fails at height 2 from anchor block 1: log2 gain "));
        // Both properties: block 1 also breaks property 1, which is reported first.
        const auto both{CheckProperties(chain, {0, 600, 1200})};
        BOOST_REQUIRE(both);
        BOOST_CHECK_EQUAL(*both, "property 1 fails at height 1");
    }
}

BOOST_AUTO_TEST_CASE(valid_stamp_bounds)
{
    // Stamp rule: strictly after the median time past, at most 7,200 s after the real time.
    BOOST_CHECK(ValidStamp(601, 600, 0));
    BOOST_CHECK(ValidStamp(7200, 0, 0));
    BOOST_CHECK(!ValidStamp(600, 600, 0));
    BOOST_CHECK(!ValidStamp(7201, 0, 0));
}

BOOST_AUTO_TEST_CASE(property_tolerance_override)
{
    // MNH_ASERT_PROPERTY_TOLERANCE_LOG2 replaces the committed exponent -14, for measurement only.
    setenv("MNH_ASERT_PROPERTY_TOLERANCE_LOG2", "-10", 1);
    BOOST_CHECK_EQUAL(PropertyTolerancePerBlock(), std::exp2(-10.0));
    unsetenv("MNH_ASERT_PROPERTY_TOLERANCE_LOG2");
    BOOST_CHECK_EQUAL(PropertyTolerancePerBlock(), std::exp2(-14.0));
}

BOOST_AUTO_TEST_CASE(properties_1_and_2)
{
    // Random valid sequences (see RunProperties). Default: 1,000 sequences, about 0.3 s. MNH_ASERT_PROPERTY_SEQUENCES=100000 runs
    // the full 10^5 of the revision 5 specification; the master seed is logged either way.
    uint64_t count{1000};
    if (const char* n{std::getenv("MNH_ASERT_PROPERTY_SEQUENCES")}) count = ToIntegral<uint64_t>(n).value_or(count);
    RunProperties(count, count >= 100000 ? "full" : "reduced");
}

// MNH-75 (AUD-20261202-9, N01): UpdateTime refreshes nBits when the clock moves the relative ease, and only then. The
// template's nBits is a sentinel, so any other value can only come from the refresh.
BOOST_AUTO_TEST_CASE(update_time_refreshes_bits_only_under_relative_asert)
{
    for (const bool relative : {true, false}) {
        const Consensus::Params params{MainParams(relative)};
        const uint32_t bits{arith_uint256{UintToArith256(params.powLimit) >> 10}.GetCompact()};
        Chain chain{/*genesis_time=*/1'700'000'000, bits};
        for (int i = 0; i < 4; ++i) chain.Append(chain.Tip().GetBlockTime() + SPACING, bits);
        const CBlockIndex* prev{&chain.Tip()};

        const uint32_t sentinel{bits + 1};
        CBlockHeader block{};
        block.nTime = static_cast<uint32_t>(prev->GetBlockTime() + SPACING);
        block.nBits = sentinel;
        // The clock is past the high-water mark of prev plus the clamp, so the relative ease is positive.
        SetMockTime(std::chrono::seconds{prev->GetBlockTimeMax() + CLAMP + 1'000});
        node::UpdateTime(&block, params, prev);
        if (relative) {
            BOOST_CHECK(block.nBits != sentinel);
            BOOST_CHECK_EQUAL(block.nBits, GetNextWorkRequired(prev, &block, params));
        } else {
            BOOST_CHECK_EQUAL(block.nBits, sentinel);
        }
    }
    SetMockTime(std::chrono::seconds{0});
}

BOOST_AUTO_TEST_SUITE_END()

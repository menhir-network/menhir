// Copyright (c) 2026 The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <bitcoin-build-info.h>
#include <chain.h>
#include <consensus/params.h>
#include <kernel/chainparams.h>
#include <pow.h>
#include <primitives/block.h>
#include <test/util/mnh_high_water.h>
#include <test/util/mnh_parse.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <numeric>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <vector>

// MNH-6.1 revision 5 measurements and gate (doc/menhir/adr/0004-asert-half-life.md, sections 6 and 8; the contract is
// specs/MNH-6.1-stall-mitigation.md, "Revision 5"). Every target is computed by GetNextWorkRequired, the consensus function.
// Block arrivals are integrated in 60 s segments with the trapezoid rule; the crossing second is resolved per second.
// The stochastic rows run only on request (MNH_ASERT_MEASURE, MNH_ASERT_GATE); the reduced gate runs in the default ctest.

namespace {

constexpr int64_t SPACING{600};
constexpr int64_t CLAMP{14400};
constexpr int64_t DAY{86400};
constexpr int64_t WARM{2016};
constexpr int64_t WINDOW{2016};
constexpr int64_t FUTURE_LIMIT{7200};
constexpr int64_t HALF_LIFE{21600}; // MNH-6.7 (CTO #5030): the gate runs at 6 h; ROW_BANDS keep their MNH-6.1.1 centres (calibrated at 7,200 s) and are printed, not judged
constexpr int64_t INF_TIME{std::numeric_limits<int64_t>::max() / 4};
constexpr int64_t NEG_INF_TIME{std::numeric_limits<int64_t>::min() / 4};

/** Hashrate multiples by time: factors[i] applies from starts[i] on; 1 before the first start. */
struct Schedule {
    std::vector<std::pair<int64_t, double>> steps;

    double Rate(int64_t t) const
    {
        double factor{1.0};
        for (const auto& [start, f] : steps) {
            if (start <= t) factor = f;
        }
        return factor;
    }

    int64_t NextChange(int64_t t) const
    {
        int64_t next{INF_TIME};
        for (const auto& [start, f] : steps) {
            if (start > t) next = std::min(next, start);
        }
        return next;
    }
};

/**
 * A synthetic chain on Menhir main's parameters, anchored at height 0 with target powLimit >> 20 (ADR 0004, section 3).
 * Every block carries its high-water clock through SetHighWaterClock, as AddToBlockIndex does.
 */
class Chain {
public:
    Consensus::Params params;
    std::deque<CBlockIndex> blocks;
    double anchor{0};

    /**
     * The genesis carries the calibration target (powLimit >> 20) unless genesis_bits says otherwise. The consensus rule reads its
     * anchor from the genesis block (pow.cpp, GetNextASERTWorkRequired). anchor is the honest hash reference: the genesis target unless
     * hash_bits says otherwise.
     */
    Chain(bool relative, int64_t half_life, std::optional<uint32_t> genesis_bits = std::nullopt,
          std::optional<uint32_t> hash_bits = std::nullopt)
    {
        params = CChainParams::Main()->GetConsensus();
        params.nAsertHalfLife = half_life;
        params.fAsertRelative = relative;
        arith_uint256 anchor_target{UintToArith256(params.powLimit)};
        anchor_target >>= 20;
        const uint32_t bits{genesis_bits.value_or(anchor_target.GetCompact())};
        arith_uint256 t;
        t.SetCompact(hash_bits.value_or(bits));
        anchor = t.getdouble();
        CBlockIndex& genesis{blocks.emplace_back()};
        genesis.nHeight = 0;
        genesis.nTime = 0;
        genesis.nBits = bits;
        SetHighWaterClock(genesis);
        genesis.BuildSkip();
    }

    const CBlockIndex& Tip() const { return blocks.back(); }

    /** nBits of a block with the given time on the tip. */
    uint32_t BitsAt(int64_t stamp) const
    {
        CBlockHeader header{};
        header.nTime = static_cast<uint32_t>(stamp);
        return GetNextWorkRequired(&blocks.back(), &header, params);
    }

    /**
     * Hashing rate of a block with the given time, relative to the anchor's: target / anchor. A larger target is easier, so a
     * miner with share s finds blocks at s x (target / anchor) / 600 per second (ADR 0004, section 1: mean = 600 x (T0 / T) / s).
     */
    double Base(int64_t stamp) const
    {
        arith_uint256 target;
        target.SetCompact(BitsAt(stamp));
        return target.getdouble() / anchor;
    }

    bool AtPowLimit(uint32_t bits) const
    {
        arith_uint256 target;
        target.SetCompact(bits);
        arith_uint256 limit;
        limit.SetCompact(UintToArith256(params.powLimit).GetCompact());
        return target >= limit;
    }

    void Append(int64_t time, uint32_t bits)
    {
        CBlockIndex* prev{&blocks.back()};
        CBlockIndex& block{blocks.emplace_back()};
        block.pprev = prev;
        block.nHeight = prev->nHeight + 1;
        block.nTime = static_cast<uint32_t>(time);
        block.nBits = bits;
        SetHighWaterClock(block);
        block.BuildSkip();
    }

    /**
     * Accepts a block with the given stamp on the tip, mined at real time real. A stamp is valid iff MTP < stamp <= real + 7,200
     * (the future limit). A violation throws NonFatalCheckError (CHECK_NONFATAL, not Assert, which aborts the test binary):
     * strategies compute valid stamps themselves, and nothing is clamped.
     */
    uint32_t Accept(int64_t stamp, int64_t real)
    {
        CHECK_NONFATAL(stamp > Tip().GetMedianTimePast() && stamp <= real + FUTURE_LIMIT);
        const uint32_t bits{BitsAt(stamp)};
        Append(stamp, bits);
        return bits;
    }
};

/**
 * The first second t >= from at which the cumulative hazard of a miner with the given share reaches need. base(t) is the target of a
 * block stamped t on a tip stamped tip_time, as a multiple of the anchor's (Chain::Base for the consensus rule).
 */
template <typename BaseFn>
int64_t ArriveWith(int64_t tip_time, const BaseFn& base, int64_t from, double need, const Schedule& schedule, double share)
{
    const int64_t ease_start{tip_time + CLAMP};
    double acc{0};
    int64_t t{from};
    for (;;) {
        const double rate{share * schedule.Rate(t)};
        const int64_t change{schedule.NextChange(t)};
        if (rate == 0) {
            if (change >= INF_TIME) return INF_TIME;
            t = change;
            continue;
        }
        const int64_t seg_end{std::min(t <= ease_start ? ease_start : t + 59, change - 1)};
        const int64_t len{seg_end - t + 1};
        const double h_a{rate * base(t) / SPACING};
        const double h_b{rate * base(seg_end) / SPACING};
        const double seg{0.5 * (h_a + h_b) * static_cast<double>(len)};
        if (acc + seg < need) {
            acc += seg;
            t = seg_end + 1;
            continue;
        }
        for (int64_t s{t}; s <= seg_end; ++s) {
            const double frac{len > 1 ? static_cast<double>(s - t) / static_cast<double>(len - 1) : 0.0};
            const double h_s{h_a + (h_b - h_a) * frac};
            if (acc + h_s >= need) return s;
            acc += h_s;
        }
        return seg_end;
    }
}

/** The first second t >= from at which the cumulative hazard of a miner with the given share reaches need, on the tip of chain. */
int64_t Arrive(const Chain& chain, int64_t from, double need, const Schedule& schedule, double share)
{
    return ArriveWith(chain.Tip().GetBlockTime(), [&](int64_t t) { return chain.Base(t); }, from, need, schedule, share);
}

/** Mines one honest block on the tip (candidate stamp = its real time) and returns its time. */
int64_t MineHonest(Chain& chain, double need, const Schedule& schedule)
{
    const int64_t t{Arrive(chain, chain.Tip().GetBlockTime() + 1, need, schedule, 1.0)};
    chain.Accept(t, t);
    return t;
}

/** WARM honest blocks at constant hashrate. */
void Warmup(Chain& chain, std::mt19937_64& rng, bool deterministic)
{
    std::exponential_distribution<double> exp1{1.0};
    const Schedule flat{};
    for (int64_t i{0}; i < WARM; ++i) {
        MineHonest(chain, deterministic ? 1.0 : exp1(rng), flat);
    }
}

/** Target of a block as a multiple of the anchor's: log2(T / T0). */
double Log2Ratio(const Chain& chain, uint32_t bits)
{
    arith_uint256 target;
    target.SetCompact(bits);
    return std::log2(target.getdouble() / chain.anchor);
}

void Emit(std::ofstream& out, const std::string& scenario, const Chain& chain, int64_t half_life, uint64_t seed,
          const std::vector<double>& values)
{
    out << scenario << '\t' << (chain.params.fAsertRelative ? "relative" : "absolute") << '\t' << half_life << '\t' << seed;
    for (const double v : values) out << '\t' << v;
    out << '\n';
}

/** (a) of ADR 0004 and MNH-6.1: blocks and days until the mean of the last 144 post-step intervals is within 10 % of 600 s. */
void RunRecovery(std::ofstream& out, bool relative, int64_t half_life, uint64_t seed, double factor, const char* label)
{
    Chain chain{relative, half_life};
    std::mt19937_64 rng{seed};
    Warmup(chain, rng, false);
    const int64_t t_warm{chain.Tip().GetBlockTime()};
    const Schedule post{{{NEG_INF_TIME, 1.0}, {t_warm + 1, factor}}};
    std::exponential_distribution<double> exp1{1.0};
    const std::string scenario{std::string("recovery_") + label};
    for (int64_t n_post{1}; n_post <= 20000; ++n_post) {
        MineHonest(chain, exp1(rng), post);
        if (n_post < 144) continue;
        const int64_t end{WARM + n_post};
        const double mean{static_cast<double>(chain.Tip().GetBlockTime() - chain.blocks[end - 144].GetBlockTime()) / 144.0};
        if (std::abs(mean - SPACING) <= 0.10 * SPACING) {
            const double days{static_cast<double>(chain.Tip().GetBlockTime() - t_warm) / DAY};
            Emit(out, scenario, chain, half_life, seed, {static_cast<double>(n_post), days});
            return;
        }
    }
    Emit(out, scenario, chain, half_life, seed, {INFINITY, INFINITY});
}

/** (b) of ADR 0004 section 2 (#4412): the first post-drop wait (information) and the days for the next 144 blocks. */
void RunDrop(std::ofstream& out, bool relative, int64_t half_life, uint64_t seed)
{
    Chain chain{relative, half_life};
    std::mt19937_64 rng{seed};
    Warmup(chain, rng, false);
    const int64_t t_warm{chain.Tip().GetBlockTime()};
    const Schedule drop{{{NEG_INF_TIME, 1.0}, {t_warm + 1, 1.0 / 12788.0}}};
    std::exponential_distribution<double> exp1{1.0};
    MineHonest(chain, exp1(rng), drop);
    const double first{static_cast<double>(chain.Tip().GetBlockTime() - t_warm) / DAY};
    const int64_t t_first{chain.Tip().GetBlockTime()};
    for (int i{0}; i < 144; ++i) MineHonest(chain, exp1(rng), drop);
    const double next144{static_cast<double>(chain.Tip().GetBlockTime() - t_first) / DAY};
    Emit(out, "drop", chain, half_life, seed, {first, next144 <= 365.0 ? next144 : INFINITY});
}

/**
 * (c) cheap blocks after a pause of D days with no hashrate (ADR 0004 section 1; MNH-6.1 revision 3 table): the blocks
 * mined at a target above twice the anchor's (difficulty below half the equilibrium) before the first block that is not
 * cheap, with their mean work (anchor / target), the wall time of that burst, the lowest and highest target (log2 to
 * the anchor) and the blocks that sit at powLimit.
 */
void RunPause(std::ofstream& out, bool relative, int64_t half_life, uint64_t seed, int64_t pause_days, bool deterministic)
{
    Chain chain{relative, half_life};
    std::mt19937_64 rng{seed};
    Warmup(chain, rng, deterministic);
    const int64_t t_warm{chain.Tip().GetBlockTime()};
    const int64_t t_back{t_warm + pause_days * DAY};
    const Schedule pause{{{NEG_INF_TIME, 1.0}, {t_warm + 1, 0.0}, {t_back, 1.0}}};
    std::exponential_distribution<double> exp1{1.0};
    int64_t cheap{0};
    double work{0};
    int64_t t_last_cheap{t_back};
    double lowest{INFINITY}, highest{-INFINITY};
    int64_t clamps{0};
    // The first block after the pause may be at the anchor's target: the absolute rule reads the parent's time only, so it
    // gets cheap one block later. That first block is counted in lowest/highest but does not end the run.
    bool started{false};
    for (int64_t block{0}; cheap < 20000; ++block) {
        const int64_t t{MineHonest(chain, deterministic ? 1.0 : exp1(rng), pause)};
        const uint32_t bits{chain.Tip().nBits};
        const double l2{Log2Ratio(chain, bits)};
        lowest = std::min(lowest, l2);
        highest = std::max(highest, l2);
        if (chain.AtPowLimit(bits)) ++clamps;
        if (l2 > 1.0) {  // target above twice the anchor: cheap
            ++cheap;
            started = true;
            work += std::pow(2.0, -l2);
            t_last_cheap = t;
        } else if (started || block > 0) {
            break;
        }
    }
    const double mean_work{cheap > 0 ? work / static_cast<double>(cheap) : 0.0};
    Emit(out, deterministic ? "burst" : "cheap", chain, half_life, seed,
         {static_cast<double>(pause_days), static_cast<double>(cheap), mean_work, static_cast<double>(t_last_cheap - t_back),
          lowest, highest, static_cast<double>(clamps)});
}

/** Steady sd: 10,000 blocks at constant hashrate after the warm-up (MNH-6.1 revision 3 table, column 1). */
void RunSteady(std::ofstream& out, bool relative, int64_t half_life, uint64_t seed)
{
    Chain chain{relative, half_life};
    std::mt19937_64 rng{seed};
    Warmup(chain, rng, false);
    std::exponential_distribution<double> exp1{1.0};
    std::vector<double> gaps;
    gaps.reserve(10000);
    for (int i{0}; i < 10000; ++i) {
        const int64_t before{chain.Tip().GetBlockTime()};
        gaps.push_back(static_cast<double>(MineHonest(chain, exp1(rng), Schedule{}) - before));
    }
    double mean{0};
    for (const double g : gaps) mean += g;
    mean /= static_cast<double>(gaps.size());
    double var{0};
    for (const double g : gaps) var += (g - mean) * (g - mean);
    var /= static_cast<double>(gaps.size() - 1);
    Emit(out, "steady", chain, half_life, seed, {mean, std::sqrt(var)});
}

/**
 * Forward-dating (MNH-6.1 revision 3 measurement): for each block of the steady run, does stamping it at arrival + L give
 * a target easier than the honest stamp? Output: blocks, blocks with a gain, and the log2 size of the largest gain.
 */
void RunForwardDating(std::ofstream& out, bool relative, int64_t half_life, uint64_t seed, int64_t limit)
{
    Chain chain{relative, half_life};
    std::mt19937_64 rng{seed};
    Warmup(chain, rng, false);
    std::exponential_distribution<double> exp1{1.0};
    int64_t blocks{0}, gained{0};
    double largest{0};
    for (int i{0}; i < 4032; ++i) {
        const CBlockIndex& parent{chain.Tip()};
        const int64_t arrival{Arrive(chain, parent.GetBlockTime() + 1, exp1(rng), Schedule{}, 1.0)};
        const uint32_t honest{chain.BitsAt(arrival)};
        const uint32_t forward{chain.BitsAt(arrival + limit)};
        arith_uint256 t_h, t_f;
        t_h.SetCompact(honest);
        t_f.SetCompact(forward);
        ++blocks;
        if (t_f > t_h) {
            ++gained;
            largest = std::max(largest, std::log2(t_f.getdouble() / t_h.getdouble()));
        }
        chain.Accept(arrival, arrival);
    }
    Emit(out, strprintf("forward_%d", limit), chain, half_life, seed,
         {static_cast<double>(blocks), static_cast<double>(gained), largest});
}

/**
 * Next-block easing from a +2 h stamp (the last column of the MNH-6.1 revision 3 table): the target of the block after a block
 * stamped 2 h ahead, over the target of the same block when the stamp is honest. Deterministic, relative rule.
 */
void RunEasing(std::ofstream& out, bool relative, int64_t half_life)
{
    const auto target_after = [&](const auto& stamp) {
        Chain chain{relative, half_life};
        std::mt19937_64 rng{1};
        Warmup(chain, rng, true);
        const int64_t t{chain.Tip().GetBlockTime() + SPACING};
        chain.Accept(stamp(t), t);
        arith_uint256 target;
        target.SetCompact(chain.BitsAt(t + SPACING));
        return target.getdouble();
    };
    const double ratio{target_after([](int64_t t) { return t + 2 * 3600; }) / target_after([](int64_t t) { return t; })};
    out << "easing_2h\t" << (relative ? "relative" : "absolute") << '\t' << half_life << "\t1\t" << ratio << '\n';
}

/** Stamp predicate of the candidates: MTP < stamp <= real + 7,200. */
bool ValidStamp(int64_t stamp, int64_t mtp, int64_t real)
{
    return stamp >= mtp + 1 && stamp <= real + FUTURE_LIMIT;
}

enum class Game { Honest, ForwardEvery, Zigzag, BackdateJump, SplitRise, RevCycle };

struct Strategy {
    std::string name;
    Game game{Game::Honest};
    int64_t x{0};              // ForwardEvery and Zigzag: the offset X; BackdateJump: the jump X; RevCycle: the up count u
    int64_t n{0};              // BackdateJump: back-dated blocks per cycle; SplitRise: rises per cycle; RevCycle: down count d
    int64_t pause{0};          // the attacker has no hashrate for this long after the warm-up
};

/** What the attacker has done so far in the window. */
struct AttackerState {
    int64_t k{0};          // attacker blocks so far
    int64_t base{0};       // SplitRise: the stamp of the cycle's drop block
};

/** Stamp of the attacker's candidate at second t. Every stamp is raised to MTP + 1 by the caller. */
int64_t AttackerStamp(const Strategy& s, const AttackerState& st, int64_t t, int64_t mtp)
{
    switch (s.game) {
    case Game::Honest: return t;
    case Game::ForwardEvery: return t + s.x;
    case Game::Zigzag: return (st.k % 2 == 0) ? t + s.x : std::max(t - s.x, mtp + 1);
    case Game::BackdateJump: return (st.k % (s.n + 1) == s.n) ? t + s.x : mtp + 1;
    case Game::SplitRise: {
        const int64_t phase{st.k % (s.n + 1)};
        if (phase == 0) return mtp + 1;                                     // the drop to MTP + 1
        const int64_t span{t + 2 * 3600 - st.base};                         // up to now + 2 h, in s rises
        return st.base + (phase * span + s.n - 1) / s.n;
    }
    case Game::RevCycle:
        return st.k % (s.x + s.n) < s.x ? t + FUTURE_LIMIT : mtp + 1;
    }
    return t;
}

void AttackerWon(const Strategy& s, AttackerState& st, int64_t stamp)
{
    if (s.game == Game::SplitRise && st.k % (s.n + 1) == 0) st.base = stamp;
    ++st.k;
}

/* ---------------------------------------------------------------------------------------------------------------------- */
/* Gate (revision 5): per-miner first-passage races, common random numbers, percentile bootstrap.                          */
/* ---------------------------------------------------------------------------------------------------------------------- */

/** Master seed of the gate. Every stream and every bootstrap derives from it, and the gate logs it. */
constexpr uint64_t MASTER_SEED{0x4d4e4836312d35ULL};  // "MNH6.1-5"

uint64_t SplitMix(uint64_t x)
{
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

/** The seed the gate runs under: MASTER_SEED, or MNH_ASERT_GATE_SEED (decimal) for the seed sweep of CTO #4610, item 3. */
uint64_t GateMasterSeed()
{
    if (const char* s{std::getenv("MNH_ASERT_GATE_SEED")}) return ToIntegral<uint64_t>(s).value_or(MASTER_SEED);
    return MASTER_SEED;
}

/** Seed of the stream (a, b, c) under the master seed. */
uint64_t Derive(uint64_t a, uint64_t b, uint64_t c)
{
    return SplitMix(SplitMix(SplitMix(GateMasterSeed() ^ a) ^ b) ^ c);
}

/** One miner in a race: its share, its hashrate schedule, and the stamp of its candidate at second t (raised by the caller). */
struct Racer {
    double share;
    const Schedule* active;
    std::function<int64_t(int64_t t, int64_t mtp)> stamp;
};

/**
 * First second t in [from, cap] at which the cumulative hazard of the racer reaches need, on the tip. The hazard at t is
 * share x schedule(t) x (anchor / target(stamp(t))) / S, integrated in 60 s segments by the trapezoid rule, with the crossing
 * second resolved per second (as Arrive). Returns INF_TIME if the hazard does not reach need by cap; stamp_out receives the
 * candidate stamp at the returned second.
 */
int64_t FirstPassage(const Chain& chain, int64_t from, int64_t cap, double need, const Racer& racer, int64_t mtp, int64_t& stamp_out)
{
    double acc{0};
    int64_t t{from};
    while (t <= cap) {
        const double rate{racer.share * racer.active->Rate(t)};
        const int64_t change{racer.active->NextChange(t)};
        if (rate == 0) {
            if (change >= INF_TIME) return INF_TIME;
            t = change;
            continue;
        }
        const int64_t seg_end{std::min({t + 59, change - 1, cap})};
        const int64_t len{seg_end - t + 1};
        const double h_a{rate * chain.Base(racer.stamp(t, mtp)) / SPACING};
        const double h_b{rate * chain.Base(racer.stamp(seg_end, mtp)) / SPACING};
        const double seg{0.5 * (h_a + h_b) * static_cast<double>(len)};
        if (acc + seg < need) {
            acc += seg;
            t = seg_end + 1;
            continue;
        }
        for (int64_t s{t}; s <= seg_end; ++s) {
            const double frac{len > 1 ? static_cast<double>(s - t) / static_cast<double>(len - 1) : 0.0};
            const double h_s{h_a + (h_b - h_a) * frac};
            if (acc + h_s >= need) {
                stamp_out = racer.stamp(s, mtp);
                return s;
            }
            acc += h_s;
        }
        t = seg_end + 1;  // the segment sum and the per-second sum differ by rounding only
    }
    return INF_TIME;
}

struct Found {
    int64_t time;
    int64_t stamp;
    bool attacker;
    bool timeout;
};

/** The next block of the tip among two racers, each with its own exponential need. The earlier first passage wins. */
Found Race(const Chain& chain, int64_t from, double need_h, double need_a, const Racer& honest, const Racer& attacker)
{
    const int64_t mtp{chain.Tip().GetMedianTimePast()};
    const int64_t cap{from + 100 * DAY};
    int64_t stamp_h{0}, stamp_a{0};
    const int64_t th{honest.share > 0 ? FirstPassage(chain, from, cap, need_h, honest, mtp, stamp_h) : INF_TIME};
    const int64_t ta{attacker.share > 0 ? FirstPassage(chain, from, std::min(cap, th), need_a, attacker, mtp, stamp_a) : INF_TIME};
    if (ta < th) return {ta, stamp_a, true, false};
    if (th < INF_TIME) return {th, stamp_h, false, false};
    return {cap, 0, false, true};
}

/** The block of the tip mined by one racer alone (the other is idle, as in the griefing rows). */
Found Alone(const Chain& chain, int64_t from, double need, const Racer& racer)
{
    const int64_t mtp{chain.Tip().GetMedianTimePast()};
    const int64_t cap{from + 100 * DAY};
    int64_t stamp{0};
    const int64_t t{FirstPassage(chain, from, cap, need, racer, mtp, stamp)};
    if (t >= INF_TIME) return {cap, 0, false, true};
    return {t, stamp, false, false};
}

/** Check of the accepted history: every race block satisfies MTP < stamp <= real + 7,200, walked after the run. */
void WalkAccepted(const Chain& chain, int64_t first, const std::vector<int64_t>& reals)
{
    for (size_t i{0}; i < reals.size(); ++i) {
        const CBlockIndex& block{chain.blocks[static_cast<size_t>(first) + i]};
        const int64_t mtp{block.pprev->GetMedianTimePast()};
        BOOST_REQUIRE(ValidStamp(block.nTime, mtp, reals[i]));
    }
}

/** Gate: the rows of the grid. A row is a cycle or split history at (alpha, pause) or a griefing stall. */
struct Row {
    std::string name;
    bool griefing{false};
    double alpha{0};
    int64_t pause{0};
    Strategy strategy;
    bool hostile_real_plus{false};
    uint64_t id{0};
    bool honest_judged{false};  // #4549: judged against honest at the same pause (the absolute arm is censored, see the gate)
};

struct CycleTrial {
    double e{0};
    double s{0};
    double n24{0};  // main-chain blocks with real time in [resume, resume + 24 h), divided by 144 (the expected count at target rate)
    double c1{0}, c3{0}, c7{0};  // the same blocks as raw counts over [resume, resume + 1, 3, 7 days) (c1 = 144 n24)
    bool covered7{false};        // the run reached resume + 7 days without a timeout (the day counts are complete)
    int64_t honest_blocks{0};  // accepted blocks mined by the honest racer (none in the strategy arm at alpha 1.0)
    bool truncated{false};
};

/**
 * One accepted block of a trace: its stamp, its real time, its compact target and log2(T / T0), the miner, and the revision 5 values
 * of the block: m (its own high-water clock), g and e (of the rule, evaluated on the block's parent; shown for the relative rule only).
 */
struct TraceBlock {
    int64_t stamp;
    int64_t real;
    uint32_t bits;
    double log2_ratio;
    bool attacker;
    int64_t m, g, e;
};

struct Trace {
    int64_t resume{0};  // the real time at which the pause ends
    std::vector<TraceBlock> blocks;  // the first 30 blocks with real time >= resume
};

/** Blocks of the chain with real time in [resume, resume + span): the raw count. */
double CountWindow(const std::vector<int64_t>& reals, int64_t resume, int64_t span)
{
    size_t count{0};
    for (const int64_t r : reals) {
        if (r >= resume && r < resume + span) ++count;
    }
    return static_cast<double>(count);
}

/** Blocks of the chain with real time in [resume, resume + 24 h), normalised by the 144 blocks expected at target rate. */
double CountN24(const std::vector<int64_t>& reals, int64_t resume)
{
    return CountWindow(reals, resume, DAY) / 144.0;
}

/** Signed per-block error of the relative rule, summed over the relative blocks the gate builds (CTO #4615). */
struct RuleBias {
    double sum{0};
    int64_t blocks{0};
};
RuleBias g_rule_bias;
/**
 * Band on the signed mean error per block, in log2 units (CTO #4615; ADR 0004, section 7). The honest encoder measures +1.9e-7 over the
 * gate's blocks (the factor's own rounding, weighted by the exponents the chain visits), a GetCompact truncation -5.3e-7, a cubic
 * scale +5.4e-5. The band is the open interval (0, 1e-6): honest inside, both mutations outside.
 */
constexpr double RULE_BIAS_LOW{0.0};
constexpr double RULE_BIAS_HIGH{1e-6};
/**
 * B (MNH-6.7, CTO #5030; #5019 item 3). The settled rate offset per block is 2^mean_log2 - 1 (ADR 0004, section 9), and a window of
 * N blocks drifts by N x (2^mean_log2 - 1) blocks. Judged over 90 days (12,960 blocks of 600 s) at 0.1 block in either direction. The
 * band above is the MNH-6.1 band on the per-block mean: it is printed beside the drift as a reported value and is not judged.
 */
constexpr double BLOCKS_PER_90_DAYS{static_cast<double>(90 * DAY) / SPACING};
constexpr double DRIFT_BOUND_BLOCKS{0.1};
double DriftBlocks90(double mean_log2)
{
    return BLOCKS_PER_90_DAYS * (std::exp2(mean_log2) - 1.0);
}
std::string GateDriftLine(const std::string& name, int64_t blocks, double drift)
{
    return strprintf("GATE_DRIFT row=%s blocks=%d drift_90d=%.4f bound=%.1f", name, blocks, drift, DRIFT_BOUND_BLOCKS);
}
/**
 * Band of the per-row signed mean error in the full run (MNH-6.1.1 r2; CTO #4665, decision #4698). Row r of family F is judged against
 * its honest centre c_r and the half-width
 *
 *   h_r = t_F * s_r * sqrt(1 + 1/k),   t_F = StudentTQuantile(1 - 0.025 / n_F, k - 1),
 *
 * with k = CALIBRATION_SEEDS, s_r the sample sd of the row's mean_log2 over the calibration seeds, and n_F the rows of F in GateRows()
 * (cycle 39, split rise 48, griefing 6). h_r is the prediction interval of one new honest seed: a fresh honest seed leaves the band with
 * probability 0.05 / n_F per row (0.025 / n_F per tail), so each family is wrong with probability at most 5 % (Bonferroni over F, two-sided,
 * decision #4805). A pooled family sd was not
 * used: the row sds span 11x in cycle and 15x in split rise, and sd / |centre| spans 0.2 % to 6 %, so neither the absolute nor the relative
 * sd is homogeneous within a family (CTO #4665, condition 1). The t quantile with k - 1 = 4 degrees of freedom is the fallback the CTO named.
 * Calibration: the default master seed and seeds 1234567890123, 9876543210987, 5555555555551, 7777777777771 (five full honest grids). The
 * fresh proof seeds 3141592653589, 2718281828459, 1618033988749, 1414213562373, 1732050807568 were not used for any value here.
 *
 * A row beyond h_r is an out row; a row beyond 1.5 h_r fails by itself. The family-wise coverage of the fresh seeds is judged in
 * mnh_asert_fresh_seed_coverage (CTO #4709; family rate 0.05, decision #4805).
 */
constexpr size_t CALIBRATION_SEEDS{5};
/** The calibration seeds of ROW_BANDS (MNH-6.1.1 r3): the default master seed and four others. The fresh-seed check refuses them. */
constexpr uint64_t CALIBRATION_SEED_VALUES[]{MASTER_SEED, 1234567890123ULL, 9876543210987ULL, 5555555555551ULL, 7777777777771ULL};
static_assert(sizeof(CALIBRATION_SEED_VALUES) / sizeof(CALIBRATION_SEED_VALUES[0]) == CALIBRATION_SEEDS);
struct RowBand {
    const char* name;  // the row's name in GateRows()
    double centre;     // honest mean of mean_log2 over the calibration seeds
    double sd;         // sample sd of mean_log2 over the calibration seeds
};
constexpr RowBand ROW_BANDS[]{
    {"cycle u=1 d=1 alpha=0.50 pause=14400s", 3.076900e-07, 1.948217e-09},
    {"cycle u=1 d=5 alpha=0.50 pause=14400s", 3.446760e-07, 1.268594e-09},
    {"cycle u=1 d=10 alpha=0.50 pause=14400s", 3.145760e-07, 1.245664e-09},
    {"cycle u=5 d=6 alpha=0.50 pause=14400s", 2.850080e-07, 9.435677e-10},
    {"cycle u=1 d=1 alpha=0.50 pause=86400s", 2.915060e-07, 2.187471e-09},
    {"cycle u=1 d=5 alpha=0.50 pause=86400s", 3.250900e-07, 1.300327e-09},
    {"cycle u=1 d=10 alpha=0.50 pause=86400s", 2.966660e-07, 1.777900e-09},
    {"cycle u=5 d=6 alpha=0.50 pause=86400s", 2.690000e-07, 1.905321e-09},
    {"cycle u=1 d=1 alpha=0.50 pause=604800s", 1.584400e-07, 2.344280e-09},
    {"cycle u=1 d=5 alpha=0.50 pause=604800s", 1.769340e-07, 2.701588e-09},
    {"cycle u=1 d=10 alpha=0.50 pause=604800s", 1.630480e-07, 3.203642e-09},
    {"cycle u=5 d=6 alpha=0.50 pause=604800s", 1.461600e-07, 3.100145e-09},
    {"cycle u=1 d=1 alpha=0.90 pause=14400s", 2.333580e-07, 1.814585e-09},
    {"cycle u=1 d=5 alpha=0.90 pause=14400s", 3.516720e-07, 2.052406e-09},
    {"cycle u=1 d=10 alpha=0.90 pause=14400s", 3.731240e-07, 8.031065e-10},
    {"cycle u=5 d=6 alpha=0.90 pause=14400s", 2.438720e-07, 8.443755e-10},
    {"cycle u=1 d=1 alpha=0.90 pause=86400s", 2.235620e-07, 1.924388e-09},
    {"cycle u=1 d=5 alpha=0.90 pause=86400s", 3.333920e-07, 1.384475e-09},
    {"cycle u=1 d=10 alpha=0.90 pause=86400s", 3.545400e-07, 1.103925e-09},
    {"cycle u=5 d=6 alpha=0.90 pause=86400s", 2.306700e-07, 1.197748e-09},
    {"cycle u=1 d=1 alpha=0.90 pause=604800s", 1.229600e-07, 7.472653e-09},
    {"cycle u=1 d=5 alpha=0.90 pause=604800s", 1.850060e-07, 3.414217e-09},
    {"cycle u=1 d=10 alpha=0.90 pause=604800s", 1.947380e-07, 6.255755e-09},
    {"cycle u=5 d=6 alpha=0.90 pause=604800s", 1.311780e-07, 1.914894e-09},
    {"cycle u=1 d=1 alpha=1.00 pause=14400s", 1.085860e-07, 2.092362e-09},
    {"cycle u=1 d=5 alpha=1.00 pause=14400s", 1.732420e-07, 6.747370e-10},
    {"cycle u=1 d=10 alpha=1.00 pause=14400s", 1.885360e-07, 1.892612e-09},
    {"cycle u=5 d=6 alpha=1.00 pause=14400s", 1.139720e-07, 1.730208e-09},
    {"cycle u=1 d=1 alpha=1.00 pause=86400s", 1.069140e-07, 1.771180e-09},
    {"cycle u=1 d=5 alpha=1.00 pause=86400s", 1.754720e-07, 2.278787e-09},
    {"cycle u=1 d=10 alpha=1.00 pause=86400s", 1.880280e-07, 1.415740e-09},
    {"cycle u=5 d=6 alpha=1.00 pause=86400s", 1.154760e-07, 1.300896e-09},
    {"cycle u=1 d=1 alpha=1.00 pause=604800s", 1.194980e-07, 1.183879e-09},
    {"cycle u=1 d=5 alpha=1.00 pause=604800s", 2.110740e-07, 2.616425e-09},
    {"cycle u=1 d=10 alpha=1.00 pause=604800s", 2.251720e-07, 1.547472e-09},
    {"cycle u=5 d=6 alpha=1.00 pause=604800s", 1.543320e-07, 1.823656e-09},
    {"cycle u=1 d=1 alpha=0.97 pause=14400s", 1.106800e-07, 2.664845e-09},
    {"cycle u=1 d=1 alpha=0.97 pause=86400s", 1.065240e-07, 2.139937e-09},
    {"cycle u=1 d=1 alpha=0.97 pause=604800s", 9.903340e-08, 3.873028e-09},
    {"griefing stall=14400s hostile=MTP+1", 5.213220e-09, 2.049080e-08},
    {"griefing stall=14400s hostile=real+7200", 1.164702e-07, 1.859338e-08},
    {"griefing stall=86400s hostile=MTP+1", 1.921160e-08, 8.431542e-09},
    {"griefing stall=86400s hostile=real+7200", 1.727420e-07, 1.896604e-08},
    {"griefing stall=604800s hostile=MTP+1", 1.859760e-06, 1.345076e-08},
    {"griefing stall=604800s hostile=real+7200", 1.478320e-06, 8.672773e-09},
    {"split rise k=2 alpha=0.50 pause=14400s", 3.351300e-07, 1.600437e-09},
    {"split rise k=3 alpha=0.50 pause=14400s", 3.353680e-07, 2.100052e-09},
    {"split rise k=4 alpha=0.50 pause=14400s", 3.288020e-07, 5.622900e-10},
    {"split rise k=5 alpha=0.50 pause=14400s", 3.222060e-07, 1.226063e-09},
    {"split rise k=2 alpha=0.50 pause=86400s", 3.149060e-07, 1.500910e-09},
    {"split rise k=3 alpha=0.50 pause=86400s", 3.169980e-07, 1.519250e-09},
    {"split rise k=4 alpha=0.50 pause=86400s", 3.095940e-07, 1.525821e-09},
    {"split rise k=5 alpha=0.50 pause=86400s", 3.027740e-07, 2.029071e-09},
    {"split rise k=2 alpha=0.50 pause=604800s", 1.727040e-07, 2.711463e-09},
    {"split rise k=3 alpha=0.50 pause=604800s", 1.725460e-07, 2.317117e-09},
    {"split rise k=4 alpha=0.50 pause=604800s", 1.693760e-07, 2.212539e-09},
    {"split rise k=5 alpha=0.50 pause=604800s", 1.671980e-07, 2.324988e-09},
    {"split rise k=2 alpha=0.90 pause=14400s", 2.970780e-07, 1.977036e-09},
    {"split rise k=3 alpha=0.90 pause=14400s", 3.124960e-07, 1.975052e-09},
    {"split rise k=4 alpha=0.90 pause=14400s", 3.108060e-07, 2.759263e-09},
    {"split rise k=5 alpha=0.90 pause=14400s", 3.045400e-07, 1.843339e-09},
    {"split rise k=2 alpha=0.90 pause=86400s", 2.818800e-07, 2.688680e-09},
    {"split rise k=3 alpha=0.90 pause=86400s", 2.982280e-07, 1.119227e-09},
    {"split rise k=4 alpha=0.90 pause=86400s", 2.961340e-07, 1.567316e-09},
    {"split rise k=5 alpha=0.90 pause=86400s", 2.891020e-07, 8.248454e-10},
    {"split rise k=2 alpha=0.90 pause=604800s", 1.545040e-07, 5.030709e-09},
    {"split rise k=3 alpha=0.90 pause=604800s", 1.670320e-07, 2.562883e-09},
    {"split rise k=4 alpha=0.90 pause=604800s", 1.631300e-07, 6.378221e-09},
    {"split rise k=5 alpha=0.90 pause=604800s", 1.603880e-07, 5.171361e-09},
    {"split rise k=2 alpha=1.00 pause=14400s", 1.437980e-07, 9.769698e-10},
    {"split rise k=3 alpha=1.00 pause=14400s", 1.530100e-07, 1.827060e-09},
    {"split rise k=4 alpha=1.00 pause=14400s", 1.488240e-07, 3.101948e-09},
    {"split rise k=5 alpha=1.00 pause=14400s", 1.480220e-07, 2.100326e-09},
    {"split rise k=2 alpha=1.00 pause=86400s", 1.428680e-07, 1.847923e-09},
    {"split rise k=3 alpha=1.00 pause=86400s", 1.530080e-07, 1.395804e-09},
    {"split rise k=4 alpha=1.00 pause=86400s", 1.476880e-07, 7.119480e-10},
    {"split rise k=5 alpha=1.00 pause=86400s", 1.488700e-07, 1.199271e-09},
    {"split rise k=2 alpha=1.00 pause=604800s", 1.703320e-07, 6.239952e-10},
    {"split rise k=3 alpha=1.00 pause=604800s", 1.872220e-07, 2.341788e-09},
    {"split rise k=4 alpha=1.00 pause=604800s", 1.845400e-07, 1.841209e-09},
    {"split rise k=5 alpha=1.00 pause=604800s", 2.003280e-07, 1.104907e-09},
    {"split rise k=2 alpha=0.97 pause=14400s", 1.449760e-07, 1.711499e-09},
    {"split rise k=3 alpha=0.97 pause=14400s", 1.537600e-07, 1.566413e-09},
    {"split rise k=4 alpha=0.97 pause=14400s", 1.499980e-07, 4.143308e-10},
    {"split rise k=5 alpha=0.97 pause=14400s", 1.506360e-07, 1.664776e-09},
    {"split rise k=2 alpha=0.97 pause=86400s", 1.401520e-07, 1.678711e-09},
    {"split rise k=3 alpha=0.97 pause=86400s", 1.481900e-07, 2.249478e-09},
    {"split rise k=4 alpha=0.97 pause=86400s", 1.467100e-07, 1.121539e-09},
    {"split rise k=5 alpha=0.97 pause=86400s", 1.451160e-07, 2.506378e-09},
    {"split rise k=2 alpha=0.97 pause=604800s", 1.146200e-07, 7.172168e-10},
    {"split rise k=3 alpha=0.97 pause=604800s", 1.210460e-07, 2.642372e-09},
    {"split rise k=4 alpha=0.97 pause=604800s", 1.213200e-07, 1.137321e-09},
    {"split rise k=5 alpha=0.97 pause=604800s", 1.199740e-07, 1.996216e-09},
};

/** Student t distribution function with nu degrees of freedom: Simpson on the density over [0, |t|] (std::tgamma only). */
double StudentTCdf(double t, double nu)
{
    const double pi{std::acos(-1.0)};
    const double c{std::tgamma((nu + 1) / 2) / (std::sqrt(nu * pi) * std::tgamma(nu / 2))};
    const auto density{[&](double x) { return c * std::pow(1 + x * x / nu, -(nu + 1) / 2); }};
    constexpr int steps{4000};
    const double a{std::abs(t)}, h{a / steps};
    double s{density(0.0) + density(a)};
    for (int i{1}; i < steps; ++i) s += (i % 2 ? 4 : 2) * density(i * h);
    const double integral{s * h / 3};
    return t < 0 ? 0.5 - integral : 0.5 + integral;
}

/** The p-quantile of the Student t distribution with nu degrees of freedom, by bisection on StudentTCdf. */
double StudentTQuantile(double p, double nu)
{
    double lo{0.0}, hi{50.0};
    for (int i{0}; i < 100; ++i) {
        const double mid{(lo + hi) / 2};
        if (StudentTCdf(mid, nu) < p) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    return (lo + hi) / 2;
}

/**
 * Half-width of the band of a row whose family has n_family rows (MNH-6.1.1 r2, decision #4698): h = t * s * sqrt(1 + 1/k), t the
 * Student-t quantile at 1 - 0.025 / n_F with k - 1 degrees of freedom. The quantile depends on n_F only, so it is computed once per size.
 */
double RowHalfWidth(const RowBand& band, size_t n_family)
{
    static std::map<size_t, double> quantile_of;
    auto it{quantile_of.find(n_family)};
    if (it == quantile_of.end()) {
        it = quantile_of.emplace(n_family, StudentTQuantile(1.0 - 0.025 / static_cast<double>(n_family), CALIBRATION_SEEDS - 1)).first;
    }
    return it->second * band.sd * std::sqrt(1.0 + 1.0 / CALIBRATION_SEEDS);
}

/** The family of a gate row: its name up to the first space, with "split rise" as one family. */
std::string RowFamily(const std::string& name)
{
    if (name.rfind("split rise ", 0) == 0) return "split rise";
    return name.substr(0, name.find(' '));
}

/** Exact tail P(X >= x) of a Binomial(n, p) variable, summed from the pmf (n is 15 for the fresh-seed check). */
double BinomialTailAtLeast(int x, int n, double p)
{
    double tail{0.0};
    for (int i{x}; i <= n; ++i) {
        double choose{1.0};
        for (int j{1}; j <= i; ++j) choose = choose * (n - i + j) / j;
        tail += choose * std::pow(p, i) * std::pow(1 - p, n - i);
    }
    return tail;
}

/** The per-family rate of the fresh-seed check (MNH-6.1.1 r3, decision #4805): the two-sided Bonferroni level of a family, 5 %. */
constexpr double FRESH_FAMILY_RATE{0.05};

/**
 * The fresh-seed coverage check (CTO #4709). A trial is a (family, fresh seed) pair: x of the n pairs hold a row beyond the band
 * (half-width), and FRESH_FAMILY_RATE is the nominal family-wise rate. It passes when P(X >= x | n, p) >= 0.05 and no row lies beyond
 * 1.5 half-widths. With n = 15 (3 families x 5 seeds), x = 2 passes (P = 0.1710) and x = 3 fails (P = 0.0362).
 */
bool FreshSeedPasses(int x, int n, int gross_rows)
{
    return gross_rows == 0 && BinomialTailAtLeast(x, n, FRESH_FAMILY_RATE) >= 0.05;
}

// ParseClassicDouble (the classic-locale parser of the tables) is shared with the other MNH tests: src/test/util/mnh_parse.h.

/**
 * Adds the error of block b against the rule's exact value, in log2 units: log2(target(B)) - (log2(target(P)) + exponent / 2^16), with
 * the parent's decoded target and the exponent of the rule (RelativeExponent, pow.h). Nearest rounding has zero mean error; a truncated
 * encoder or a cubic scale has a systematic sign. Blocks at the cap are skipped, because the cap is not the rule.
 */
void AddRuleBias(const CBlockIndex& b, const Consensus::Params& params, RuleBias& acc)
{
    const CBlockIndex& p{*b.pprev};
    const int64_t m_parent{p.GetBlockTimeMax()};
    const int64_t g{p.nHeight > 0 ? std::min<int64_t>(m_parent - p.pprev->GetBlockTimeMax(), CLAMP) : SPACING};
    const int64_t e{std::max<int64_t>(0, b.GetBlockTime() - m_parent - CLAMP)};
    arith_uint256 ref, got, limit;
    ref.SetCompact(p.nBits);
    got.SetCompact(b.nBits);
    limit.SetCompact(UintToArith256(params.powLimit).GetCompact());
    const double exact{std::log2(ref.getdouble()) + static_cast<double>(RelativeExponent(g, e, params)) / 65536.0};
    if (got >= limit || exact >= std::log2(limit.getdouble())) return;
    acc.sum += std::log2(got.getdouble()) - exact;
    ++acc.blocks;
}

/**
 * One trial of a cycle or split row under one rule. Both rules replay the same needs (the same streams per miner). honest_only is
 * the baseline arm of the row: the same pause on an honest miner of share 1, and no attacker (the same streams, so CRN with the row).
 * trace, if set, receives the first 20 accepted blocks with real time at or after the end of the pause.
 */
CycleTrial RunCycleTrial(bool relative, const Row& row, uint64_t trial, bool honest_only = false, Trace* trace = nullptr,
                         bool honest_stamps = false)
{
    Chain chain{relative, HALF_LIFE};
    std::mt19937_64 rng_h{Derive(row.id, trial, 0)};
    std::mt19937_64 rng_a{Derive(row.id, trial, 1)};
    Warmup(chain, rng_h, true);
    const int64_t t_warm{chain.Tip().GetBlockTime()};
    const Schedule attacker_active{{{NEG_INF_TIME, 1.0}, {t_warm + 1, 0.0}, {t_warm + row.pause, 1.0}}};
    const Schedule flat{};
    AttackerState st;
    const Racer honest{honest_only ? 1.0 : 1.0 - row.alpha, honest_only ? &attacker_active : &flat,
                       [](int64_t t, int64_t mtp) { return std::max(t, mtp + 1); }};
    // honest_stamps (diagnostic (d) control): the attacker keeps its schedule and its needs, and stamps every block honestly.
    const Racer attacker{honest_only ? 0.0 : row.alpha, &attacker_active, [&](int64_t t, int64_t mtp) -> int64_t {
                             if (honest_stamps) return std::max(t, mtp + 1);
                             return std::max(AttackerStamp(row.strategy, st, t, mtp), mtp + 1);
                         }};
    std::exponential_distribution<double> exp1{1.0};
    std::vector<int64_t> reals;
    reals.reserve(WINDOW + 1);
    int64_t clock{t_warm}, t_first{0}, t_end{0};
    int64_t mined{0}, attacker_blocks{0};
    if (trace != nullptr) trace->resume = t_warm + row.pause;
    // E, S and the honest blocks are measured on the first WINDOW + 1 blocks. The run goes on past WINDOW only until 7 days after the
    // pause (the day counts), so a fast run is not cut short; those extra blocks change no rate statistic.
    const int64_t day7{t_warm + row.pause + 7 * DAY};
    bool measured{false};
    int64_t mined_w{0}, attacker_w{0}, t_end_w{0};
    bool truncated{false};
    for (int64_t n{0}; n <= WINDOW || (clock < day7 && n < 4 * WINDOW); ++n) {
        const double need_h{exp1(rng_h)};
        const double need_a{exp1(rng_a)};
        const Found f{Race(chain, clock + 1, need_h, need_a, honest, attacker)};
        if (f.timeout) {
            truncated = true;
            t_end = f.time;
            break;
        }
        chain.Accept(f.stamp, f.time);
        reals.push_back(f.time);
        if (trace != nullptr && f.time >= trace->resume && trace->blocks.size() < 30) {
            const CBlockIndex& b{chain.Tip()};
            const CBlockIndex& p{*b.pprev};
            const int64_t m_parent{p.GetBlockTimeMax()};
            const int64_t g{p.nHeight > 0 ? std::min<int64_t>(m_parent - p.pprev->GetBlockTimeMax(), CLAMP) : SPACING};
            const int64_t e{std::max<int64_t>(0, b.GetBlockTime() - m_parent - CLAMP)};
            trace->blocks.push_back({f.stamp, f.time, b.nBits, Log2Ratio(chain, b.nBits), f.attacker, b.GetBlockTimeMax(), g, e});
        }
        if (n == 0) {
            t_first = f.time;
        } else {
            ++mined;
            if (f.attacker) ++attacker_blocks;
        }
        if (f.attacker) AttackerWon(row.strategy, st, f.stamp);
        clock = f.time;
        t_end = f.time;
        if (n == WINDOW) {
            measured = true;
            mined_w = mined;
            attacker_w = attacker_blocks;
            t_end_w = t_end;
        }
    }
    if (!measured) {  // a timeout before the window ends: the rates are measured up to the timeout (the cap)
        mined_w = mined;
        attacker_w = attacker_blocks;
        t_end_w = t_end;
    }
    if (relative) {
        for (size_t i{1}; i < chain.blocks.size(); ++i) AddRuleBias(chain.blocks[i], chain.params, g_rule_bias);
    }
    WalkAccepted(chain, WARM, reals);
    const double span{static_cast<double>(t_end_w - t_first)};
    CycleTrial out;
    out.truncated = truncated;
    out.e = static_cast<double>(mined_w) * SPACING / span;
    out.s = static_cast<double>(attacker_w) * SPACING / (span * row.alpha);
    out.n24 = CountN24(reals, t_warm + row.pause);
    out.c1 = CountWindow(reals, t_warm + row.pause, DAY);
    out.c3 = CountWindow(reals, t_warm + row.pause, 3 * DAY);
    out.c7 = CountWindow(reals, t_warm + row.pause, 7 * DAY);
    out.covered7 = !truncated && clock >= day7;
    out.honest_blocks = mined_w - attacker_w;
    return out;
}

struct GriefTrial {
    double t_with{0};
    double t_without{0};
    bool with_timeout{false};
    bool without_timeout{false};
    RuleBias bias;  // the relative blocks of both arms (GATE_BIAS per row; not in the reduced run's global sum)
};

/**
 * One griefing trial. Both arms share the warm-up and the first post-stall block (honest, share 0.99). The with arm's next
 * block is the hostile one (share 0.01, stamped MTP + 1 or real + 7,200), then 144 honest blocks; the without arm's next
 * blocks are honest. T is the real time from the hostile block (with) or from the first post-stall block (without) to the
 * 144th block after it. Each arm draws the same needs for the same block index.
 */
GriefTrial RunGriefTrial(const Row& row, uint64_t trial)
{
    GriefTrial out;
    for (const bool with : {true, false}) {
        Chain chain{true, HALF_LIFE};
        std::mt19937_64 rng_h{Derive(row.id, trial, 0)};
        std::mt19937_64 rng_a{Derive(row.id, trial, 1)};
        Warmup(chain, rng_h, true);
        const int64_t t_warm{chain.Tip().GetBlockTime()};
        const int64_t stall{row.pause};
        const Schedule honest_active{{{NEG_INF_TIME, 1.0}, {t_warm + 1, 0.0}, {t_warm + stall, 1.0}}};
        const Schedule flat{};
        const Racer honest{0.99, &honest_active, [](int64_t t, int64_t mtp) { return std::max(t, mtp + 1); }};
        const Racer hostile{0.01, &flat, [&row](int64_t t, int64_t mtp) {
                                return row.hostile_real_plus ? std::max(t + FUTURE_LIMIT, mtp + 1) : mtp + 1;
                            }};
        std::exponential_distribution<double> exp1{1.0};
        std::vector<int64_t> times;
        std::vector<int64_t> reals;
        // Block 1: honest only, the first post-stall block.
        const double need_h1{exp1(rng_h)};
        const double need_a1{exp1(rng_a)};
        (void)need_a1;
        const Found first{Alone(chain, t_warm + 1, need_h1, honest)};
        if (first.timeout) {
            (with ? out.with_timeout : out.without_timeout) = true;
            continue;
        }
        chain.Accept(first.stamp, first.time);
        AddRuleBias(chain.Tip(), chain.params, out.bias);
        reals.push_back(first.time);
        // Block 2: hostile (with) or honest (without).
        const double need_h2{exp1(rng_h)};
        const double need_a2{exp1(rng_a)};
        const Found second{with ? Alone(chain, first.time + 1, need_a2, hostile) : Alone(chain, first.time + 1, need_h2, honest)};
        if (second.timeout) {
            (with ? out.with_timeout : out.without_timeout) = true;
            continue;
        }
        chain.Accept(second.stamp, second.time);
        AddRuleBias(chain.Tip(), chain.params, out.bias);
        reals.push_back(second.time);
        int64_t clock{second.time};
        bool timed_out{false};
        for (int64_t k{0}; k < 144; ++k) {
            const double need_h{exp1(rng_h)};
            const double need_a{exp1(rng_a)};
            (void)need_a;
            const Found f{Alone(chain, clock + 1, need_h, honest)};
            if (f.timeout) {
                timed_out = true;
                break;
            }
            chain.Accept(f.stamp, f.time);
            AddRuleBias(chain.Tip(), chain.params, out.bias);
            reals.push_back(f.time);
            clock = f.time;
        }
        if (timed_out) {
            (with ? out.with_timeout : out.without_timeout) = true;
            continue;
        }
        WalkAccepted(chain, WARM, reals);
        const int64_t reference{with ? second.time : first.time};
        (with ? out.t_with : out.t_without) = static_cast<double>(clock - reference);
    }
    return out;
}

/** Percentile-bootstrap helpers (type 7 quantiles, 2,000 resamples of trial indices, pairs kept together). */
double Quantile(std::vector<double> x, double p)
{
    std::sort(x.begin(), x.end());
    const double h{static_cast<double>(x.size() - 1) * p};
    const size_t lo{static_cast<size_t>(std::floor(h))};
    const size_t hi{std::min(lo + 1, x.size() - 1)};
    return x[lo] + (h - static_cast<double>(lo)) * (x[hi] - x[lo]);
}

struct Interval {
    double point;
    double lo;
    double hi;
};

/** Median of x with its 95 % percentile interval. */
Interval BootstrapMedian(const std::vector<double>& x, uint64_t seed)
{
    std::mt19937_64 rng{seed};
    std::uniform_int_distribution<size_t> pick{0, x.size() - 1};
    std::vector<double> sample(x.size());
    std::vector<double> medians;
    medians.reserve(2000);
    for (int b{0}; b < 2000; ++b) {
        for (double& v : sample) v = x[pick(rng)];
        medians.push_back(Quantile(sample, 0.5));
    }
    return {Quantile(x, 0.5), Quantile(medians, 0.025), Quantile(medians, 0.975)};
}

/** Median of a - b over paired trials, with its interval (the pairs are resampled together). */
Interval BootstrapPairedDiff(const std::vector<double>& a, const std::vector<double>& b, uint64_t seed)
{
    std::vector<double> d(a.size());
    for (size_t i{0}; i < a.size(); ++i) d[i] = a[i] - b[i];
    return BootstrapMedian(d, seed);
}

/** Mean of a - b over paired trials, with its 95 % interval (the pairs are resampled together). */
Interval BootstrapMeanDiff(const std::vector<double>& a, const std::vector<double>& b, uint64_t seed)
{
    std::vector<double> d(a.size());
    for (size_t i{0}; i < a.size(); ++i) d[i] = a[i] - b[i];
    std::mt19937_64 rng{seed};
    std::uniform_int_distribution<size_t> pick{0, d.size() - 1};
    std::vector<double> means;
    means.reserve(2000);
    for (int rep{0}; rep < 2000; ++rep) {
        double sum{0};
        for (size_t i{0}; i < d.size(); ++i) sum += d[pick(rng)];
        means.push_back(sum / static_cast<double>(d.size()));
    }
    const double point{std::accumulate(d.begin(), d.end(), 0.0) / static_cast<double>(d.size())};
    return {point, Quantile(means, 0.025), Quantile(means, 0.975)};
}

/** Median of the ratio num / den, recomputed in each replicate (pairs kept together). */
Interval BootstrapRatioOfMedians(const std::vector<double>& num, const std::vector<double>& den, uint64_t seed)
{
    std::mt19937_64 rng{seed};
    std::uniform_int_distribution<size_t> pick{0, num.size() - 1};
    std::vector<double> sn(num.size()), sd(den.size());
    std::vector<double> ratios;
    ratios.reserve(2000);
    for (int b{0}; b < 2000; ++b) {
        for (size_t i{0}; i < num.size(); ++i) {
            const size_t j{pick(rng)};
            sn[i] = num[j];
            sd[i] = den[j];
        }
        ratios.push_back(Quantile(sn, 0.5) / Quantile(sd, 0.5));
    }
    return {Quantile(num, 0.5) / Quantile(den, 0.5), Quantile(ratios, 0.025), Quantile(ratios, 0.975)};
}

/** Gate criteria of a cycle or split row (E and S), with the paired alternative against absolute ASERT. */
struct CycleVerdict {
    Interval e_rel, e_diff, s_rel, s_diff;
    bool pass_e, pass_s, flagged;
};

CycleVerdict JudgeCycle(const std::vector<CycleTrial>& rel, const std::vector<CycleTrial>& abs, uint64_t seed)
{
    std::vector<double> er, ea, sr, sa;
    bool flagged{false};
    for (size_t i{0}; i < rel.size(); ++i) {
        er.push_back(rel[i].e);
        ea.push_back(abs[i].e);
        sr.push_back(rel[i].s);
        sa.push_back(abs[i].s);
        flagged = flagged || rel[i].truncated || abs[i].truncated;
    }
    CycleVerdict v;
    v.e_rel = BootstrapMedian(er, seed);
    v.e_diff = BootstrapPairedDiff(er, ea, seed + 1);
    v.s_rel = BootstrapMedian(sr, seed + 2);
    v.s_diff = BootstrapPairedDiff(sr, sa, seed + 3);
    v.pass_e = v.e_rel.hi <= 1.01 || v.e_diff.hi <= 0.01;
    v.pass_s = v.s_rel.hi <= 1.01 || v.s_diff.hi <= 0.01;
    v.flagged = flagged;
    return v;
}

/**
 * A1 (MNH-6.7, CTO #5030 option b). The alpha = 1.0 family: paired diffs of the pausing strategy over the honest baseline with the same
 * pause (both under revision 5, the same-pause baseline of RunCycleTrial). Judged: E (a rate) at most 0.01 on its 95 % upper bound, and
 * the paired excess in blocks over the first day (c1) and over the first seven days (c7) at most 8 blocks on its 95 % upper bound each
 * (ADR 0004, section 9). N24 (the first-day count over 144) is printed beside its old bound 0.01 and not judged.
 */
struct PauseVerdict {
    Interval e_diff, c1_diff, c7_diff, n24_diff;
    bool pass;
};
/** A1 bounds (MNH-6.7): the E upper bound of a pause row, and the block excess upper bound of c1 and of c7. */
constexpr double PAUSE_E_BOUND{0.01};
constexpr double PAUSE_BLOCK_BOUND{8.0};

std::vector<double> Column(const std::vector<CycleTrial>& v, double CycleTrial::*field)
{
    std::vector<double> x;
    x.reserve(v.size());
    for (const CycleTrial& t : v) x.push_back(t.*field);
    return x;
}

/** A1 (MNH-6.7): pass iff the E diff's 95 % upper bound is at most 0.01 and the c1 and c7 block excesses are each at most 8. */
PauseVerdict JudgePause(const std::vector<CycleTrial>& strategy, const std::vector<CycleTrial>& base, uint64_t seed)
{
    PauseVerdict v;
    v.e_diff = BootstrapPairedDiff(Column(strategy, &CycleTrial::e), Column(base, &CycleTrial::e), seed);
    v.c1_diff = BootstrapPairedDiff(Column(strategy, &CycleTrial::c1), Column(base, &CycleTrial::c1), seed + 5);
    v.c7_diff = BootstrapPairedDiff(Column(strategy, &CycleTrial::c7), Column(base, &CycleTrial::c7), seed + 6);
    v.n24_diff = BootstrapPairedDiff(Column(strategy, &CycleTrial::n24), Column(base, &CycleTrial::n24), seed + 1);
    v.pass = v.e_diff.hi <= PAUSE_E_BOUND && v.c1_diff.hi <= PAUSE_BLOCK_BOUND && v.c7_diff.hi <= PAUSE_BLOCK_BOUND;
    return v;
}

std::string Fmt(const Interval& i)
{
    return strprintf("%.4f [%.4f, %.4f]", i.point, i.lo, i.hi);
}

size_t CountTimeouts(const std::vector<CycleTrial>& v)
{
    return static_cast<size_t>(std::count_if(v.begin(), v.end(), [](const CycleTrial& t) { return t.truncated; }));
}

int64_t SumHonest(const std::vector<CycleTrial>& v)
{
    int64_t n{0};
    for (const CycleTrial& t : v) n += t.honest_blocks;
    return n;
}

/** The rows of the gate grid, in a fixed order (the row index seeds its streams). */
std::vector<Row> GateRows()
{
    std::vector<Row> rows;
    const std::vector<Strategy> cycles{
        {"cycle u=1 d=1", Game::RevCycle, 1, 1, 0}, {"cycle u=1 d=5", Game::RevCycle, 1, 5, 0},
        {"cycle u=1 d=10", Game::RevCycle, 1, 10, 0}, {"cycle u=5 d=6", Game::RevCycle, 5, 6, 0},
        {"split rise k=2", Game::SplitRise, 0, 2, 0}, {"split rise k=3", Game::SplitRise, 0, 3, 0},
        {"split rise k=4", Game::SplitRise, 0, 4, 0}, {"split rise k=5", Game::SplitRise, 0, 5, 0},
    };
    uint64_t id{0};
    for (const double alpha : {0.5, 0.9, 1.0}) {
        for (const int64_t pause : {int64_t{4 * 3600}, DAY, 7 * DAY}) {
            for (const Strategy& s : cycles) {
                Strategy with_pause{s};
                with_pause.pause = pause;
                // The alpha = 1.0 cycles other than (1, 1) are the rows whose absolute arm stalls at the cap (diagnostic (f)): judged on honest.
                const bool honest_judged{alpha == 1.0 && s.game == Game::RevCycle && s.name != "cycle u=1 d=1"};
                rows.push_back({strprintf("%s alpha=%.2f pause=%ds", s.name, alpha, pause), false, alpha, pause, with_pause, false, id++,
                                honest_judged});
            }
        }
    }
    for (const int64_t stall : {int64_t{4 * 3600}, DAY, 7 * DAY}) {
        for (const bool real_plus : {false, true}) {
            rows.push_back({strprintf("griefing stall=%ds hostile=%s", stall, real_plus ? "real+7200" : "MTP+1"), true, 0.01, stall,
                            Strategy{}, real_plus, id++});
        }
    }
    // alpha = 0.97: the cycle (1, 1) and the split rises, appended last so the seeds of the rows above do not move.
    for (const int64_t pause : {int64_t{4 * 3600}, DAY, 7 * DAY}) {
        for (const size_t j : {size_t{0}, size_t{4}, size_t{5}, size_t{6}, size_t{7}}) {
            Strategy with_pause{cycles[j]};
            with_pause.pause = pause;
            rows.push_back({strprintf("%s alpha=%.2f pause=%ds", cycles[j].name, 0.97, pause), false, 0.97, pause, with_pause, false, id++});
        }
    }
    return rows;
}

/** Honest pause (h): deterministic. The first post-pause block of honest miners, under both rules, from the same stamps. */
struct PauseRow {
    int64_t pause;
    double first_rel, first_abs;    // log2(T / T0) of the first post-pause block
    double second_rel, second_abs;  // log2(T / T0) of the second post-pause block
};

PauseRow HonestPause(int64_t pause)
{
    Chain rel{true, HALF_LIFE};
    Chain abs{false, HALF_LIFE};
    std::mt19937_64 rng{1};
    Warmup(rel, rng, true);
    Warmup(abs, rng, true);
    const int64_t t_warm{rel.Tip().GetBlockTime()};
    const Schedule paused{{{NEG_INF_TIME, 1.0}, {t_warm + 1, 0.0}, {t_warm + pause, 1.0}}};
    const int64_t t{Arrive(rel, t_warm + 1, 1.0, paused, 1.0)};
    rel.Accept(t, t);
    abs.Accept(t, t);
    arith_uint256 target_rel, target_abs;
    target_rel.SetCompact(rel.Tip().nBits);
    target_abs.SetCompact(abs.Tip().nBits);
    const double first_rel{std::log2(target_rel.getdouble() / rel.anchor)};
    const double first_abs{std::log2(target_abs.getdouble() / abs.anchor)};
    // The second resumed block, one target spacing later: absolute ASERT reads its parent's time, so it first eases here.
    const int64_t t2{t + SPACING};
    const uint32_t abs_bits{abs.BitsAt(t2)};
    rel.Accept(t2, t2);
    abs.Accept(t2, t2);
    target_rel.SetCompact(rel.Tip().nBits);
    target_abs.SetCompact(abs_bits);
    const double second_rel{std::log2(target_rel.getdouble() / rel.anchor)};
    const double second_abs{std::log2(target_abs.getdouble() / abs.anchor)};
    return {pause, first_rel, first_abs, second_rel, second_abs};
}

/** The revision this binary was built from, as bitcoin-build-info.h records it: the tag, else the commit (MNH-6.1.1 r3). */
std::string GateBuildRevision()
{
#if defined(BUILD_GIT_TAG)
    return BUILD_GIT_TAG;
#elif defined(BUILD_GIT_COMMIT)
    return BUILD_GIT_COMMIT;
#else
    return "unknown";
#endif
}

/** The GATE_HEADER line every table starts with (MNH-6.1.1 r3): the seed the run used, the build revision, and the mode. */
std::string GateHeaderLine(uint64_t seed, const std::string& mode)
{
    return strprintf("GATE_HEADER seed=%u revision=%s mode=%s", seed, GateBuildRevision(), mode);
}

/** The GATE_BIAS line of one row: the layout the gate prints and the fresh-seed checker reads. */
std::string GateBiasLine(const std::string& name, int blocks, double mean, double lo, double hi)
{
    return strprintf("GATE_BIAS row=%s blocks=%d mean_log2=%.4e band=(%.4e, %.4e)", name, blocks, mean, lo, hi);
}

/** Trials of one row of a full gate run (gate_revision5 with MNH_ASERT_GATE_FULL=1); the reduced run uses 12. */
constexpr size_t FULL_TRIALS{300};

/** The aggregate GATE_BIAS line that ends every table: the gate's total over the cycle and split rows (MNH-6.1.1 r4). */
std::string GateTotalLine(int64_t blocks, double mean)
{
    return strprintf("GATE_BIAS blocks=%d mean_log2=%.4e band=(%.1e, %.1e)", blocks, mean, RULE_BIAS_LOW, RULE_BIAS_HIGH);
}

/** Number of rows of a family in GateRows(): 39 cycle, 48 split rise, 6 griefing. */
size_t FamilySize(const std::string& family)
{
    size_t n{0};
    for (const Row& row : GateRows()) n += RowFamily(row.name) == family ? 1 : 0;
    return n;
}

/** The calibrated band of the row with this name, or nullptr when ROW_BANDS has no such row. */
const RowBand* FindBand(const std::string& name)
{
    for (const RowBand& band : ROW_BANDS) {
        if (name == band.name) return &band;
    }
    return nullptr;
}

/** Splits a GATE_BIAS row line into its name, blocks, mean and the band endpoints as the table prints them (MNH-6.1.1.1: raw text, no reparse); false when the line does not have the GateBiasLine layout. */
bool ParseBiasLine(const std::string& ln, std::string& name, int64_t& blocks, double& mean, std::string& lo, std::string& hi)
{
    const std::string tag{"GATE_BIAS row="};
    if (ln.compare(0, tag.size(), tag) != 0 || ln.back() != ')') return false;
    const size_t band_at{ln.rfind(" band=(")};
    if (band_at == std::string::npos) return false;
    const size_t mean_at{ln.rfind(" mean_log2=", band_at)};
    if (mean_at == std::string::npos) return false;
    const size_t blocks_at{ln.rfind(" blocks=", mean_at)};
    const size_t comma{ln.find(", ", band_at)};
    if (blocks_at == std::string::npos || comma == std::string::npos) return false;
    name = ln.substr(tag.size(), blocks_at - tag.size());
    const std::optional<int64_t> parsed{ToIntegral<int64_t>(ln.substr(blocks_at + 8, mean_at - blocks_at - 8))};
    if (!parsed) return false;
    blocks = *parsed;
    mean = ParseClassicDouble(ln.substr(mean_at + 11, band_at - mean_at - 11));
    lo = ln.substr(band_at + 7, comma - band_at - 7);
    hi = ln.substr(comma + 2, ln.size() - comma - 3);
    return true;
}

/**
 * Blocks of one cycle or split row in FreshFixture: exactly the inclusive lower bound of the blocks of a full run, so the fixture sits on
 * the edge the checks must accept (a regression to a strict bound rejects it).
 */
constexpr int64_t FIXTURE_ROW_BLOCKS{static_cast<int64_t>(FULL_TRIALS) * (WARM + 1)};

/** Blocks of one griefing row in a full run: both arms of every trial, 2 pre-loop blocks plus 144 (RunGriefTrial). */
constexpr int64_t FIXTURE_GRIEF_BLOCKS{2 * (2 + 144) * static_cast<int64_t>(FULL_TRIALS)};

/**
 * A full-run table as the gate writes it (MNH-6.1.1 r3): the header, then one GATE_BIAS line per row of GateRows(), each at its
 * honest centre, except that the rows named in halves sit that many half-widths above it, and the aggregate GATE_BIAS total line the
 * gate ends the table with (MNH-6.1.1 r4: cycle and split rows at FIXTURE_ROW_BLOCKS, griefing rows at FIXTURE_GRIEF_BLOCKS; the
 * checker reads only the blocks= of that total line, so its mean_log2 is 0.0).
 */
std::vector<std::string> FreshFixture(uint64_t seed, const std::map<std::string, double>& halves = {}, const std::string& mode = "full")
{
    std::vector<std::string> lines{GateHeaderLine(seed, mode)};
    int64_t total{0};
    for (const Row& row : GateRows()) {
        const RowBand* band{FindBand(row.name)};
        Assert(band != nullptr);
        const double half{RowHalfWidth(*band, FamilySize(RowFamily(row.name)))};
        const auto shift{halves.find(row.name)};
        const double mean{band->centre + (shift == halves.end() ? 0.0 : shift->second) * half};
        const int64_t blocks{row.griefing ? FIXTURE_GRIEF_BLOCKS : FIXTURE_ROW_BLOCKS};
        if (!row.griefing) total += blocks;
        lines.push_back(GateBiasLine(row.name, static_cast<int>(blocks), mean, band->centre - half, band->centre + half));
    }
    lines.push_back(GateTotalLine(total, 0.0));
    return lines;
}

/** Parses a GATE_HEADER line (MNH-6.1.1 r3): the seed, the revision and the mode; false when it does not have that layout. */
bool ParseHeaderLine(const std::string& ln, uint64_t& seed, std::string& revision, std::string& mode)
{
    const std::string tag{"GATE_HEADER "};
    if (ln.compare(0, tag.size(), tag) != 0) return false;
    bool have_seed{false}, have_revision{false}, have_mode{false};
    std::istringstream fields{ln.substr(tag.size())};
    for (std::string field; fields >> field;) {
        if (field.rfind("seed=", 0) == 0) {
            const std::optional<uint64_t> parsed{ToIntegral<uint64_t>(field.substr(5))};
            if (!parsed) return false;
            seed = *parsed;
            have_seed = true;
        } else if (field.rfind("revision=", 0) == 0) {
            revision = field.substr(9);
            have_revision = true;
        } else if (field.rfind("mode=", 0) == 0) {
            mode = field.substr(5);
            have_mode = true;
        } else {
            return false;
        }
    }
    return have_seed && have_revision && have_mode;
}

/**
 * True when a band endpoint's text in the table is the exact %.4e print of the committed one (MNH-6.1.1 r4, LOW-2 of the r3 review: no
 * tolerance, the gate prints the band with %.4e and the table must carry that text; MNH-6.1.1.1: the text is compared as it stands,
 * with no reparse, so a non-canonical spelling of the same value such as `2.90470e-07` fails).
 */
bool PrintedEqual(const std::string& printed, double expected)
{
    return printed == strprintf("%.4e", expected);
}

/** One fresh-seed table after its checks (MNH-6.1.1 r3). An empty error means the table is accepted as a full run. */
struct FreshTable {
    std::string error;
    uint64_t seed{0};
    std::map<std::string, bool> family_out;  // family -> some row beyond its half-width
    int gross_rows{0};                       // rows beyond 1.5 half-widths
};

/**
 * Checks the lines of one table against the committed bands (MNH-6.1.1 r3, decision #4805): the header (every header the same, a full
 * run), each row of GateRows() once, its centre and half-width from ROW_BANDS and the formula (a printed band must equal them).
 */
FreshTable CheckFreshTable(const std::vector<std::string>& lines)
{
    FreshTable table;
    const std::vector<Row> rows{GateRows()};
    bool header{false};
    std::string revision, mode;
    // The blocks of a full-mode run, from the gate's own numbers (MNH-6.1.1 r4, decision #4859): FULL_TRIALS trials of WARM warmup blocks
    // plus a run that stops at 4 x WINDOW (RunCycleTrial), and of griefing rows the two arms of 2 + 144 blocks (RunGriefTrial).
    const int64_t lo_blocks{static_cast<int64_t>(FULL_TRIALS) * (WARM + 1)};
    const int64_t hi_blocks{static_cast<int64_t>(FULL_TRIALS) * (WARM + 4 * WINDOW + 1)};
    const int64_t grief_blocks{2 * (2 + 144) * static_cast<int64_t>(FULL_TRIALS)};
    bool have_total{false};
    int64_t table_total{0}, row_sum{0};
    std::map<std::string, int64_t> row_blocks;  // non-griefing row -> its blocks, for the bounds check
    std::set<std::string> names;
    for (const std::string& ln : lines) {
        if (ln.rfind("GATE_HEADER ", 0) == 0) {
            uint64_t seed{0};
            std::string rev, md;
            if (!ParseHeaderLine(ln, seed, rev, md)) {
                table.error = "malformed header: " + ln;
                return table;
            }
            if (header && (seed != table.seed || rev != revision || md != mode)) {
                table.error = "headers of one table disagree";
                return table;
            }
            table.seed = seed;
            revision = rev;
            mode = md;
            header = true;
            continue;
        }
        if (ln.rfind("GATE_BIAS blocks=", 0) == 0) {
            // The aggregate line that ends every table: the gate's total over the cycle and split rows (griefing rows are judged on
            // their own per-trial sum and never reach g_rule_bias).
            const size_t end{ln.find(" mean_log2=")};
            const std::optional<int64_t> parsed{end == std::string::npos ? std::nullopt : ToIntegral<int64_t>(ln.substr(17, end - 17))};
            if (!parsed.has_value()) {
                table.error = "malformed total line: " + ln;
                return table;
            }
            if (have_total) {
                table.error = "two GATE_BIAS total lines";
                return table;
            }
            table_total = *parsed;
            have_total = true;
            continue;
        }
        if (ln.rfind("GATE_BIAS row=", 0) != 0) continue;
        std::string name;
        int64_t blocks{0};
        double mean{0.0};
        std::string printed_lo, printed_hi;
        if (!ParseBiasLine(ln, name, blocks, mean, printed_lo, printed_hi)) {
            table.error = "malformed row line: " + ln;
            return table;
        }
        const bool known{std::any_of(rows.begin(), rows.end(), [&](const Row& r) { return r.name == name; })};
        const RowBand* band{FindBand(name)};
        if (!known || band == nullptr) {
            table.error = "unknown row " + name;
            return table;
        }
        if (!names.insert(name).second) {
            table.error = "duplicate row " + name;
            return table;
        }
        const std::string family{RowFamily(name)};
        const double centre{band->centre}, half{RowHalfWidth(*band, FamilySize(family))};
        if (!PrintedEqual(printed_lo, centre - half) || !PrintedEqual(printed_hi, centre + half)) {
            table.error = strprintf("band of row %s differs from ROW_BANDS", name);
            return table;
        }
        // Blocks (MNH-6.1.1 r4, decision #4859): a griefing row holds both arms of every trial; the other rows are summed for the
        // table's own total and checked against the bounds of a full run.
        if (family == "griefing" && blocks != grief_blocks) {
            table.error = strprintf("griefing row %s has %d blocks, want %d", name, blocks, grief_blocks);
            return table;
        }
        if (family != "griefing") {
            row_sum += blocks;
            row_blocks[name] = blocks;
        }
        const double dev{std::abs(mean - centre)};
        table.family_out[family] = table.family_out[family] || dev > half;
        if (dev > half) BOOST_TEST_MESSAGE(strprintf("FRESH_OUT row=%s dev_over_half=%.3f", name, dev / half));
        if (dev > 1.5 * half) ++table.gross_rows;
    }
    if (!header) {
        table.error = "no GATE_HEADER line";
    } else if (mode != "full") {
        table.error = "mode " + mode + ", want full";
    } else if (names.size() != rows.size()) {
        table.error = strprintf("%d unique rows, want %d", static_cast<int>(names.size()), static_cast<int>(rows.size()));
    } else if (!have_total) {
        table.error = "no GATE_BIAS total line";
    } else if (row_sum != table_total) {
        table.error = strprintf("cycle and split rows sum to %d blocks, table total says %d", row_sum, table_total);
    } else {
        for (const auto& entry : row_blocks) {
            if (entry.second < lo_blocks || entry.second > hi_blocks) {
                table.error =
                    strprintf("row %s has %d blocks, outside [%d, %d]", entry.first, entry.second, lo_blocks, hi_blocks);
                break;
            }
        }
    }
    return table;
}

/** The fresh-seed verdict over checked tables (MNH-6.1.1 r3). An empty error means the tables are acceptable as the fresh seeds. */
struct FreshVerdict {
    std::string error;
    std::vector<FreshTable> tables;
    int out_pairs{0}, n{0}, gross_rows{0};
    bool pass{false};
};

FreshVerdict CheckFreshTables(const std::vector<std::vector<std::string>>& tables)
{
    FreshVerdict v;
    std::set<uint64_t> seeds;
    for (const std::vector<std::string>& lines : tables) {
        v.tables.push_back(CheckFreshTable(lines));
        const FreshTable& t{v.tables.back()};
        if (!t.error.empty()) {
            v.error = t.error;
            return v;
        }
        if (!seeds.insert(t.seed).second) {
            v.error = strprintf("seed %u repeats", t.seed);
            return v;
        }
        for (const uint64_t calibration : CALIBRATION_SEED_VALUES) {
            if (t.seed == calibration) {
                v.error = strprintf("seed %u is a calibration seed", t.seed);
                return v;
            }
        }
    }
    if (tables.size() < 5) {
        v.error = strprintf("%d fresh seeds, want at least 5", static_cast<int>(tables.size()));
        return v;
    }
    std::set<std::string> families;
    for (const Row& row : GateRows()) families.insert(RowFamily(row.name));
    v.n = static_cast<int>(families.size() * tables.size());
    for (const FreshTable& t : v.tables) {
        v.gross_rows += t.gross_rows;
        for (const auto& entry : t.family_out) v.out_pairs += entry.second ? 1 : 0;
    }
    v.pass = FreshSeedPasses(v.out_pairs, v.n, v.gross_rows);
    return v;
}

/**
 * The five fresh-seed tables that the negative cases take as their starting point (MNH-6.1.5): every table generated by
 * FreshFixture at one of the fresh proof seeds, never typed by hand; a case mutates one table of the five.
 */
std::vector<std::vector<std::string>> FreshTables()
{
    std::vector<std::vector<std::string>> tables;
    for (const uint64_t seed : {3141592653589ULL, 2718281828459ULL, 1618033988749ULL, 1414213562373ULL, 1732050807568ULL}) {
        tables.push_back(FreshFixture(seed));
    }
    return tables;
}

/**
 * The three fresh-seed cases in one named suite (MNH-6.1.1 r4, HIGH-1 of the r3 review): add_boost_test registers one ctest entry
 * per BOOST_AUTO_TEST_SUITE name of the file, so plain ctest runs them instead of skipping the top-level cases.
 */
BOOST_AUTO_TEST_SUITE(mnh_asert_relative_sim_tests_freshseed)

BOOST_AUTO_TEST_CASE(mnh_asert_fresh_seed_acceptance)
{
    BOOST_CHECK(FreshSeedPasses(0, 15, 0));
    BOOST_CHECK(FreshSeedPasses(1, 15, 0));
    BOOST_CHECK(FreshSeedPasses(2, 15, 0));
    BOOST_CHECK(!FreshSeedPasses(3, 15, 0));
    BOOST_CHECK(!FreshSeedPasses(1, 15, 1));  // one row beyond 1.5 half-widths fails by itself
    BOOST_CHECK(!FreshSeedPasses(2, 15, 1));
    BOOST_CHECK_EQUAL(FRESH_FAMILY_RATE, 0.05);
    BOOST_CHECK_CLOSE(BinomialTailAtLeast(2, 15, FRESH_FAMILY_RATE), 0.170953, 0.01);
    BOOST_CHECK_CLOSE(BinomialTailAtLeast(3, 15, FRESH_FAMILY_RATE), 0.0362, 0.1);
}

/**
 * The fresh-seed coverage check (CTO #4709, MNH-6.1.1 r3) over the full runs named in MNH_ASERT_FRESH_TABLES, comma-separated, one
 * GATE table per fresh seed. Without the variable the test does nothing: the verdict it prints is the one in the report.
 */
BOOST_AUTO_TEST_CASE(mnh_asert_fresh_seed_coverage)
{
    const char* list{std::getenv("MNH_ASERT_FRESH_TABLES")};
    if (list == nullptr) return;
    std::vector<std::string> paths;
    {
        std::stringstream ss{list};
        std::string item;
        while (std::getline(ss, item, ',')) paths.push_back(item);
    }
    std::vector<std::vector<std::string>> tables;
    for (const std::string& path : paths) {
        std::ifstream in{path};
        BOOST_REQUIRE_MESSAGE(in.is_open(), "fresh table not readable: " + path);
        std::vector<std::string> lines;
        for (std::string ln; std::getline(in, ln);) lines.push_back(ln);
        tables.push_back(std::move(lines));
    }
    const FreshVerdict v{CheckFreshTables(tables)};
    BOOST_REQUIRE_MESSAGE(v.error.empty(), "fresh tables rejected: " + v.error);
    for (size_t k{0}; k < paths.size(); ++k) {
        BOOST_TEST_MESSAGE(strprintf("FRESH_TABLE table=%s seed=%u gross_rows=%d", paths[k], v.tables[k].seed, v.tables[k].gross_rows));
    }
    BOOST_TEST_MESSAGE(strprintf("FRESH_COVERAGE seeds=%d n=%d x=%d P(X>=x)=%.4f gross_rows=%d verdict=%s", static_cast<int>(paths.size()), v.n,
                                 v.out_pairs, BinomialTailAtLeast(v.out_pairs, v.n, FRESH_FAMILY_RATE), v.gross_rows, v.pass ? "pass" : "fail"));
    BOOST_CHECK_EQUAL(v.n, 15);
    BOOST_CHECK_MESSAGE(v.pass, "fresh-seed coverage fails");
}

/** Negative and positive fixtures of the fresh-seed checker (MNH-6.1.1 r3): each case changes one thing of the gate's own layout. */
BOOST_AUTO_TEST_CASE(mnh_asert_fresh_table_negative)
{
    const std::vector<uint64_t> fresh{3141592653589ULL, 2718281828459ULL, 1618033988749ULL, 1414213562373ULL, 1732050807568ULL};
    const std::string cycle1{"cycle u=1 d=1 alpha=0.50 pause=14400s"};
    const auto five{[&] {
        std::vector<std::vector<std::string>> tables;
        for (const uint64_t seed : fresh) tables.push_back(FreshFixture(seed));
        return tables;
    }};
    const RowBand* band1{FindBand(cycle1)};
    Assert(band1 != nullptr);
    const double c1{band1->centre}, h1{RowHalfWidth(*band1, FamilySize("cycle"))};

    // The five fresh seeds at their honest centres: accepted, no row out.
    {
        const FreshVerdict v{CheckFreshTables(five())};
        BOOST_CHECK_MESSAGE(v.error.empty(), v.error);
        BOOST_CHECK(v.pass);
        BOOST_CHECK_EQUAL(v.out_pairs, 0);
        BOOST_CHECK_EQUAL(v.gross_rows, 0);
    }
    // The gross multiplier 1.5: a row at 1.6 half-widths fails by itself; at 1.4 it is out, but marginal.
    {
        auto t{five()};
        t[0] = FreshFixture(fresh[0], {{cycle1, 1.6}});
        const FreshVerdict v{CheckFreshTables(t)};
        BOOST_CHECK_EQUAL(v.gross_rows, 1);
        BOOST_CHECK(!v.pass);
    }
    {
        auto t{five()};
        t[0] = FreshFixture(fresh[0], {{cycle1, 1.4}});
        const FreshVerdict v{CheckFreshTables(t)};
        BOOST_CHECK(v.error.empty());
        BOOST_CHECK_EQUAL(v.gross_rows, 0);
        BOOST_CHECK_EQUAL(v.out_pairs, 1);
        BOOST_CHECK(v.pass);
    }
    // The 93-row requirement: a 92-row table and a table without rows fail. The 92-row table keeps its total equal to the sum of its
    // rows, so only the row count can reject it (the r3 review's mutation M2 goes red on exactly that).
    {
        auto lines{FreshFixture(fresh[0])};
        lines.erase(lines.end() - 2);  // the last GATE_BIAS row line, above the total
        lines.back() = GateTotalLine(static_cast<int64_t>(FamilySize("cycle") + FamilySize("split rise")) * FIXTURE_ROW_BLOCKS -
                                         FIXTURE_ROW_BLOCKS,
                                     0.0);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto t{five()};
        t[0] = {GateHeaderLine(fresh[0], "full")};
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    // Seeds: a repeated seed, a calibration seed, and fewer than five tables fail.
    {
        auto t{five()};
        t[1] = FreshFixture(fresh[0]);
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto t{five()};
        t[4] = FreshFixture(1234567890123ULL);
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto t{five()};
        t.pop_back();
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    // Rows: an unknown name, a duplicate row, and a band printed differently from ROW_BANDS fail.
    {
        auto lines{FreshFixture(fresh[0])};
        lines[1] = GateBiasLine("cycle u=9 d=9 alpha=0.50 pause=14400s", static_cast<int>(FIXTURE_ROW_BLOCKS), c1, c1 - h1, c1 + h1);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines[2] = lines[1];
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines[1] = GateBiasLine(cycle1, static_cast<int>(FIXTURE_ROW_BLOCKS), c1, -1.0, 1.0);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    // Blocks (MNH-6.1.1 r4, decision #4859): the cycle and split rows must sum to the table's own GATE_BIAS total, every griefing row
    // holds 2 x (2 + 144) x trials, and every row lies inside [trials x (WARM + 1), trials x (WARM + 4 x WINDOW + 1)]. One case per
    // check (plus blocks=1 on one row), so each check has a case that only it can reject.
    const int64_t cs_rows{static_cast<int64_t>(FamilySize("cycle") + FamilySize("split rise"))};
    {
        // blocks=1 on one cycle row: below the sum of the rows and outside the bounds.
        auto lines{FreshFixture(fresh[0])};
        lines[1] = GateBiasLine(cycle1, 1, c1, c1 - h1, c1 + h1);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        // the table's total one block above what its rows sum to: only the sum check rejects it.
        auto lines{FreshFixture(fresh[0])};
        lines.back() = GateTotalLine(cs_rows * FIXTURE_ROW_BLOCKS + 1, 0.0);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        // a griefing row two blocks short of 2 x (2 + 144) x trials: only the griefing check rejects it.
        auto lines{FreshFixture(fresh[0])};
        size_t grief_at{1};
        while (grief_at < lines.size() && lines[grief_at].rfind("GATE_BIAS row=griefing", 0) != 0) ++grief_at;
        Assert(grief_at < lines.size());
        std::string gname;
        int64_t gblocks{0};
        double gmean{0.0};
        std::string glo, ghi;  // the endpoint text as printed (MNH-6.1.1.1: ParseBiasLine does not reparse it)
        BOOST_REQUIRE(ParseBiasLine(lines[grief_at], gname, gblocks, gmean, glo, ghi));
        lines[grief_at] =
            strprintf("GATE_BIAS row=%s blocks=%d mean_log2=%.4e band=(%s, %s)", gname, static_cast<int>(gblocks - 2), gmean, glo, ghi);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        // a row above the upper bound, with the total kept equal to the row sum: only the bounds check rejects it.
        const int64_t hi_blocks{static_cast<int64_t>(FULL_TRIALS) * (WARM + 4 * WINDOW + 1)};
        auto lines{FreshFixture(fresh[0])};
        lines[1] = GateBiasLine(cycle1, static_cast<int>(hi_blocks + 1), c1, c1 - h1, c1 + h1);
        lines.back() = GateTotalLine(cs_rows * FIXTURE_ROW_BLOCKS + (hi_blocks + 1 - FIXTURE_ROW_BLOCKS), 0.0);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        // a band endpoint one unit of its last printed digit off: inside the old one-digit tolerance (LOW-2 of the r3 review), outside
        // the exact %.4e text. The endpoint is perturbed in the direction that keeps it inside that tolerance.
        const double endpoint{c1 - h1};
        const double step{std::pow(10.0, std::floor(std::log10(std::abs(endpoint))) - 4)};
        const double printed{ParseClassicDouble(strprintf("%.4e", endpoint))};
        const double perturbed{printed + (printed <= endpoint ? step : -step)};
        auto lines{FreshFixture(fresh[0])};
        lines[1] = GateBiasLine(cycle1, static_cast<int>(FIXTURE_ROW_BLOCKS), c1, perturbed, c1 + h1);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        // MNH-6.1.1.1: this row's lower endpoint respelled with the same value: the committed `2.9047e-07` written as
        // `2.90470e-07` parses to the same double, so a comparison of the reformatted values accepts it; the table text
        // must equal strprintf("%.4e", committed) exactly, with no reparse.
        const std::string canonical{strprintf("%.4e", c1 - h1)};
        BOOST_REQUIRE_EQUAL(canonical, std::string{"2.9047e-07"});
        BOOST_REQUIRE(ParseClassicDouble("2.90470e-07") == ParseClassicDouble(canonical));
        auto lines{FreshFixture(fresh[0])};
        const std::string needle{"band=(" + canonical};
        const size_t at{lines[1].find(needle)};
        BOOST_REQUIRE(at != std::string::npos);
        lines[1].replace(at + 6, canonical.size(), "2.90470e-07");
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        // 93 rows but no aggregate total line: only the total-line guard rejects it (the rows themselves are all valid).
        auto lines{FreshFixture(fresh[0])};
        lines.pop_back();
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        // a cycle row one block below the lower bound, with the total kept equal to the row sum: only the bounds check rejects it.
        auto lines{FreshFixture(fresh[0])};
        lines[1] = GateBiasLine(cycle1, static_cast<int>(FIXTURE_ROW_BLOCKS - 1), c1, c1 - h1, c1 + h1);
        lines.back() = GateTotalLine(cs_rows * FIXTURE_ROW_BLOCKS - 1, 0.0);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    // Header: a table without it fails; two different headers in one table fail; two identical headers (two shards) pass.
    {
        auto lines{FreshFixture(fresh[0])};
        lines.erase(lines.begin());
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines.insert(lines.begin() + 1, GateHeaderLine(fresh[1], "full"));
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines.insert(lines.begin() + 1, GateHeaderLine(fresh[0], "full"));
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(CheckFreshTables(t).error.empty());
    }
    // A reduced run is not a fresh table.
    {
        auto t{five()};
        t[0] = FreshFixture(fresh[0], {}, "reduced");
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    // Malformed lines: a header without its mode, one with an unknown field, one with a bad seed, a row without its band, a band whose
    // upper end is not the committed one, and two headers of one seed that disagree on the mode or on the revision.
    {
        auto lines{FreshFixture(fresh[0])};
        lines[0] = strprintf("GATE_HEADER seed=%u revision=test", fresh[0]);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines[0] = strprintf("GATE_HEADER seed=%u revision=test mode=full extra=1", fresh[0]);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines[0] = "GATE_HEADER seed=notanumber revision=test mode=full";
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines[1] = strprintf("GATE_BIAS row=%s blocks=100 mean_log2=%.4e", cycle1, c1);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines[1] = GateBiasLine(cycle1, 100, c1, c1 - h1, c1 + 2 * h1);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines.insert(lines.begin() + 1, GateHeaderLine(fresh[0], "reduced"));
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines.insert(lines.begin() + 1, strprintf("GATE_HEADER seed=%u revision=other mode=full", fresh[0]));
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    // The malformed row lines of the parser: no band, no mean, no blocks, no separator between the band's ends; the malformed headers
    // without their seed or their revision; and of the r4 blocks checks a row with a non-integer blocks=, a total line with a
    // non-integer blocks= or without its mean_log2, and a table with two total lines.
    {
        auto lines{FreshFixture(fresh[0])};
        lines[1] = strprintf("GATE_BIAS row=%s blocks=notanumber mean_log2=%.4e band=(%.4e, %.4e)", cycle1, c1, c1 - h1, c1 + h1);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines.back() = "GATE_BIAS blocks=notanumber mean_log2=0.0e+00 band=(0e+00, 1e+00)";
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines.back() = strprintf("GATE_BIAS blocks=%d", cs_rows * FIXTURE_ROW_BLOCKS);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines.push_back(GateTotalLine(cs_rows * FIXTURE_ROW_BLOCKS, 0.0));
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines[1] = strprintf("GATE_BIAS row=%s blocks=100 mean_log2=%.4e)", cycle1, c1);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines[1] = strprintf("GATE_BIAS row=%s blocks=100 band=(%.4e, %.4e)", cycle1, c1 - h1, c1 + h1);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines[1] = strprintf("GATE_BIAS row=%s mean_log2=%.4e band=(%.4e, %.4e)", cycle1, c1, c1 - h1, c1 + h1);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines[1] = strprintf("GATE_BIAS row=%s blocks=100 mean_log2=%.4e band=(%.4e %.4e)", cycle1, c1, c1 - h1, c1 + h1);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines[0] = "GATE_HEADER revision=test mode=full";
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
    {
        auto lines{FreshFixture(fresh[0])};
        lines[0] = strprintf("GATE_HEADER seed=%u mode=full", fresh[0]);
        auto t{five()};
        t[0] = lines;
        BOOST_CHECK(!CheckFreshTables(t).error.empty());
    }
}

/**
 * MNH-6.1.5 (review MEDIUM of MNH-6.1.4): this row's upper endpoint respelled with a different text that parses to the same double
 * (the upper-endpoint twin of the respelled lower endpoint in mnh_asert_fresh_table_negative): the table must be refused, so an
 * implementation that never checks upper endpoints (mutation: drop ` || !PrintedEqual(printed_hi, centre + half)`) stays red.
 */
BOOST_AUTO_TEST_CASE(mnh_asert_fresh_table_upper_endpoint_spelling)
{
    const std::string cycle1{"cycle u=1 d=1 alpha=0.50 pause=14400s"};
    const RowBand* band1{FindBand(cycle1)};
    Assert(band1 != nullptr);
    const double c1{band1->centre}, h1{RowHalfWidth(*band1, FamilySize("cycle"))};
    const std::string canonical{strprintf("%.4e", c1 + h1)};
    BOOST_REQUIRE_EQUAL(canonical, std::string{"3.2491e-07"});
    const size_t mantissa_end{canonical.find('e')};
    BOOST_REQUIRE(mantissa_end != std::string::npos);
    const std::string respelled{canonical.substr(0, mantissa_end) + "0" + canonical.substr(mantissa_end)};
    BOOST_REQUIRE(respelled != canonical);
    BOOST_REQUIRE(ParseClassicDouble(respelled) == ParseClassicDouble(canonical));
    auto tables{FreshTables()};
    std::vector<std::string>& lines{tables[0]};
    const std::string needle{", " + canonical + ")"};
    const size_t at{lines[1].find(needle)};
    BOOST_REQUIRE(at != std::string::npos);
    lines[1].replace(at + 2, canonical.size(), respelled);
    BOOST_CHECK(!CheckFreshTables(tables).error.empty());
}

/**
 * MNH-6.1.5 (review MEDIUM of MNH-6.1.4): this row's lower endpoint followed by a trailing space, so its text is not the exact
 * `%.4e` print even though it parses to the same double: the table must be refused, so an implementation of PrintedEqual that also
 * accepts the canonical print plus a space (mutation: `printed == canonical || printed == canonical + " "`) stays red.
 */
BOOST_AUTO_TEST_CASE(mnh_asert_fresh_table_endpoint_trailing_space)
{
    const std::string cycle1{"cycle u=1 d=1 alpha=0.50 pause=14400s"};
    const RowBand* band1{FindBand(cycle1)};
    Assert(band1 != nullptr);
    const double c1{band1->centre}, h1{RowHalfWidth(*band1, FamilySize("cycle"))};
    const std::string canonical{strprintf("%.4e", c1 - h1)};
    BOOST_REQUIRE_EQUAL(canonical, std::string{"2.9047e-07"});
    BOOST_REQUIRE(ParseClassicDouble(canonical + " ") == ParseClassicDouble(canonical));
    auto tables{FreshTables()};
    std::vector<std::string>& lines{tables[0]};
    const std::string needle{"band=(" + canonical};
    const size_t at{lines[1].find(needle)};
    BOOST_REQUIRE(at != std::string::npos);
    lines[1].replace(at + 6, canonical.size(), canonical + " ");
    BOOST_CHECK(!CheckFreshTables(tables).error.empty());
}

BOOST_AUTO_TEST_SUITE_END()

/** Parses MNH_ASERT_GATE_SHARD=k/n into k and n; a malformed value leaves the whole grid (0/1) in place. */
void ParseShard(const char* spec, size_t& k, size_t& n)
{
    const std::string s{spec};
    const size_t slash{s.find('/')};
    if (slash == std::string::npos) return;
    const std::optional<size_t> parsed_k{ToIntegral<size_t>(s.substr(0, slash))};
    const std::optional<size_t> parsed_n{ToIntegral<size_t>(s.substr(slash + 1))};
    if (parsed_k && parsed_n && *parsed_n > 0) {
        k = *parsed_k;
        n = *parsed_n;
    }
}

/** Rows of a shard k of n (MNH_ASERT_GATE_SHARD=k/n), for running the grid on two processes. */
bool InShard(size_t index, size_t k, size_t n)
{
    return n <= 1 || index % n == k;
}

/** A genesis-anchor sprint run (CTO #4571): the nBits and stamps of the blocks after genesis, and the calibration anchor. */
struct SprintRun {
    int64_t start;
    double anchor;
    std::vector<int64_t> stamps;
    std::vector<uint32_t> bits;
};

/**
 * Honest miners at constant hash (one expected block per arrival, no randomness) on a chain whose genesis (time 0) sits at powLimit.
 * The chain starts days x 86,400 s after genesis; with days = 0 it starts at 1 s. Arrivals are at most one per second, as everywhere
 * in this file: a block mined at powLimit would otherwise need sub-second stamps, and the sprint count is the same either way
 * (absolute ASERT loses 600 - 1 s of schedule per block, and 600 s per block in the limit of same-second stamps).
 */
SprintRun RunSprint(bool relative, int64_t days, int64_t horizon)
{
    // Genesis at powLimit (the consensus anchor); honest hash rate at the calibration powLimit >> 20, as in gate-final.
    arith_uint256 calibration{UintToArith256(CChainParams::Main()->GetConsensus().powLimit)};
    calibration >>= 20;
    const uint32_t powlimit_bits{UintToArith256(CChainParams::Main()->GetConsensus().powLimit).GetCompact()};
    Chain chain{relative, HALF_LIFE, powlimit_bits, calibration.GetCompact()};
    const int64_t start{days == 0 ? 1 : days * DAY};
    SprintRun run{start, chain.anchor, {}, {}};
    while (chain.Tip().GetBlockTime() < start + horizon) {
        const int64_t from{std::max(chain.Tip().GetBlockTime() + 1, start)};
        const int64_t t{Arrive(chain, from, 1.0, Schedule{}, 1.0)};
        chain.Accept(t, t);
        run.stamps.push_back(t);
        run.bits.push_back(chain.Tip().nBits);
    }
    return run;
}

/** Blocks stamped in the first 24 h after the chain start. */
int64_t SprintN24(const SprintRun& run)
{
    return std::count_if(run.stamps.begin(), run.stamps.end(), [&](int64_t t) { return t < run.start + DAY; });
}

/** Seconds from the start to the first block whose target implies a spacing of at least 540 s (within 10 % of 600 s): 600 x anchor / target. */
int64_t SprintTimeTo600(const SprintRun& run)
{
    for (size_t i{0}; i < run.stamps.size(); ++i) {
        arith_uint256 target;
        target.SetCompact(run.bits[i]);
        if (SPACING * run.anchor / target.getdouble() >= 540.0) return run.stamps[i] - run.start;
    }
    return INF_TIME;
}

/** Ease half-life E of revision 5 (pow.cpp ASERT_EASE_HALF_LIFE), for the simulation-only rule of diagnostic (f). */
constexpr int64_t RELATIVE_EASE_HALF_LIFE{43200};

/** One block of a diagnostic chain: stamp, high-water clock m, nBits (0 when not kept), log2(T / T0), and the terms g and e. */
struct DriftRecord {
    int64_t time;
    int64_t high;
    uint32_t bits;
    double log2;
    int64_t g;
    int64_t e;
};

/** Honest drift on the consensus rule: f0 absolute ASERT, f1 revision 5 as implemented (GetNextWorkRequired). */
class ConsensusDrift {
public:
    Chain chain;
    std::vector<DriftRecord> records;

    explicit ConsensusDrift(bool relative, std::optional<uint32_t> genesis_bits = std::nullopt) : chain{relative, HALF_LIFE, genesis_bits}
    {
        records.push_back({0, 0, chain.Tip().nBits, 0.0, 0, 0});
    }

    int64_t TipTime() const { return chain.Tip().GetBlockTime(); }
    double Ratio(int64_t stamp) const { return chain.Base(stamp); }

    void Accept(int64_t stamp)
    {
        const DriftRecord& p{records.back()};
        const size_t n{records.size()};
        int64_t g{0};
        int64_t e{0};
        if (chain.params.fAsertRelative) {
            g = n == 1 ? SPACING : std::min<int64_t>(p.high - records[n - 2].high, CLAMP);
            e = std::max<int64_t>(0, stamp - p.high - CLAMP);
        }
        chain.Accept(stamp, stamp);
        const CBlockIndex& tip{chain.Tip()};
        records.push_back({stamp, tip.GetBlockTimeMax(), tip.nBits, Log2Ratio(chain, tip.nBits), g, e});
    }
};

/** The Main chain's parameters with the half-life of the diagnostics (HALF_LIFE), as the consensus rule reads them. */
Consensus::Params DriftParams()
{
    Consensus::Params params{CChainParams::Main()->GetConsensus()};
    params.nAsertHalfLife = HALF_LIFE;
    return params;
}

/**
 * Honest drift on the simulation-only rules of diagnostic (f). exact = true is f2: revision 5 with the exponent in real arithmetic
 * (log2 carried in double; no rounding of the exponent, no integer factor, no compact rounding), ease term kept. exact = false is the
 * consensus integer arithmetic (ScaleRelativeTarget, RelativeExponent) with the cap C kept and the ease term e disabled: f3 when
 * compact_nbits is true (nBits rounded to compact after every step, as in the chain), f4 when it is false (the full 256-bit target is
 * carried, so f4 - f3 is the effect of compact rounding alone).
 */
class RuleDrift {
public:
    const bool exact;
    const bool compact;
    const bool nearest;
    const Consensus::Params consensus;
    const arith_uint256 powlimit;
    const double anchor;
    const double log2_limit;
    std::vector<DriftRecord> records;
    std::vector<arith_uint256> targets;

    struct Next {
        uint32_t bits;
        double log2;
        double ratio;
        int64_t g;
        int64_t e;
        arith_uint256 target;
    };

    RuleDrift(bool exact_exponent, double anchor_target, uint32_t anchor_bits, bool compact_nbits = true, bool round_nearest = false)
        : exact{exact_exponent},
          compact{compact_nbits},
          nearest{round_nearest},
          consensus{DriftParams()},
          powlimit{UintToArith256(consensus.powLimit)},
          anchor{anchor_target},
          log2_limit{std::log2(powlimit.getdouble() / anchor_target)}
    {
        records.push_back({0, 0, anchor_bits, 0.0, 0, 0});
        arith_uint256 start;
        start.SetCompact(anchor_bits);
        targets.push_back(start);
    }

    int64_t TipTime() const { return records.back().time; }

    Next NextFor(int64_t stamp) const
    {
        const size_t n{records.size()};
        const DriftRecord& p{records.back()};
        const int64_t g{n == 1 ? SPACING : std::min<int64_t>(p.high - records[n - 2].high, CLAMP)};
        if (exact) {
            const int64_t e{std::max<int64_t>(0, stamp - p.high - CLAMP)};
            const double l{std::min(p.log2 + static_cast<double>(g - SPACING) / HALF_LIFE + static_cast<double>(e) / RELATIVE_EASE_HALF_LIFE, log2_limit)};
            return {0, l, std::exp2(l), g, e, arith_uint256{}};
        }
        arith_uint256 ref{targets.back()};
        if (compact) ref.SetCompact(p.bits);
        arith_uint256 next{ScaleRelativeTarget(ref, RelativeExponent(g, 0, consensus), powlimit)};
        const uint32_t bits{nearest ? EncodeNearestCompact(next, powlimit) : next.GetCompact()};
        if (compact) next.SetCompact(bits);
        return {bits, std::log2(next.getdouble() / anchor), next.getdouble() / anchor, g, 0, next};
    }

    double Ratio(int64_t stamp) const { return NextFor(stamp).ratio; }

    void Accept(int64_t stamp)
    {
        const Next nx{NextFor(stamp)};
        records.push_back({stamp, std::max(records.back().high, stamp), nx.bits, nx.log2, nx.g, nx.e});
        targets.push_back(nx.target);
    }
};

/**
 * Honest miners at constant hash (share 1, no pause) mine from the tip until it passes end. The need of block k is the k-th draw of a
 * generator with the given seed, so every variant sees the same draws (common random numbers).
 */
template <typename Drift>
void RunHonestDrift(Drift& drift, uint64_t seed, int64_t end)
{
    std::mt19937_64 rng{seed};
    std::exponential_distribution<double> exp1{1.0};
    const Schedule flat{};
    while (drift.TipTime() < end) {
        const int64_t tip{drift.TipTime()};
        const double need{exp1(rng)};
        const int64_t t{ArriveWith(tip, [&](int64_t s) { return drift.Ratio(s); }, tip + 1, need, flat, 1.0)};
        drift.Accept(t);
    }
}

/** Blocks stamped at or before each horizon, and the time average of log2(T / T0) over [0, horizon]. */
struct DriftSummary {
    std::vector<double> count;
    std::vector<double> log2;
};

DriftSummary SummarizeDrift(const std::vector<DriftRecord>& records, const std::vector<int64_t>& horizons)
{
    DriftSummary out;
    for (const int64_t h : horizons) {
        double n{0};
        double acc{0};
        double cur{0};
        int64_t prev{0};
        for (size_t i{1}; i < records.size() && records[i].time <= h; ++i) {
            acc += cur * static_cast<double>(records[i].time - prev);
            prev = records[i].time;
            cur = records[i].log2;
            n += 1;
        }
        acc += cur * static_cast<double>(h - prev);
        out.count.push_back(n);
        out.log2.push_back(acc / static_cast<double>(h));
    }
    return out;
}

/** Events of a record sequence: blocks whose gap reached the cap C, blocks with e > 0, blocks stamped before their parent's high-water clock. */
struct DriftEvents {
    int64_t cap{0};
    int64_t ease{0};
    int64_t behind{0};
};

DriftEvents CountEvents(const std::vector<DriftRecord>& records)
{
    DriftEvents ev;
    for (size_t i{1}; i < records.size(); ++i) {
        ev.cap += records[i].g == CLAMP;
        ev.ease += records[i].e > 0;
        ev.behind += records[i].time < records[i - 1].high;
    }
    return ev;
}

bool SameSequence(const std::vector<DriftRecord>& a, const std::vector<DriftRecord>& b)
{
    if (a.size() != b.size()) return false;
    for (size_t i{0}; i < a.size(); ++i) {
        if (a[i].time != b[i].time || a[i].bits != b[i].bits) return false;
    }
    return true;
}

} // namespace

BOOST_AUTO_TEST_SUITE(mnh_asert_relative_sim_tests)

BOOST_AUTO_TEST_CASE(stamp_and_limit_checks)
{
    // Candidates: MTP + 1 and real + 7,200 are valid; MTP and real + 7,201 are not. A violation asserts, it is never clamped.
    // Debug builds (ABORT_ON_FAILED_ASSUME) abort on CHECK_NONFATAL; the mock turns that off here, as util_check_tests does.
    test_only_CheckFailuresAreExceptionsNotAborts mock_checks{};
    BOOST_CHECK(ValidStamp(501, 500, 1000));
    BOOST_CHECK(ValidStamp(8200, 500, 1000));
    BOOST_CHECK(!ValidStamp(500, 500, 1000));
    BOOST_CHECK(!ValidStamp(8201, 500, 1000));
    Chain chain{true, HALF_LIFE};
    BOOST_CHECK_THROW(chain.Accept(0, 0), NonFatalCheckError);            // MTP of the genesis is 0
    BOOST_CHECK_THROW(chain.Accept(FUTURE_LIMIT + 1, 0), NonFatalCheckError);
    BOOST_CHECK_NO_THROW(chain.Accept(1, 0));
    BOOST_CHECK_NO_THROW(chain.Accept(chain.Tip().GetMedianTimePast() + 1, 0));
    BOOST_CHECK_NO_THROW(chain.Accept(FUTURE_LIMIT + 1, 1));
    BOOST_CHECK(chain.AtPowLimit(UintToArith256(chain.params.powLimit).GetCompact()) ==
                !chain.AtPowLimit(UintToArith256(chain.params.powLimit).GetCompact() - 1));
}

BOOST_AUTO_TEST_CASE(honest_pause_second_block_is_harder_under_revision5)
{
    // Honest pauses of 4 h, 1 d and 7 d (reported). Asserted: the second post-pause target (the first block after the pause on which
    // absolute ASERT eases) is harder under revision 5 than under absolute ASERT fed with the same stamps (witness W3 at full scale).
    // The first post-pause block is not compared: absolute ASERT reads its parent's time there, so it carries no ease.
    for (const int64_t pause : {int64_t{4 * 3600}, DAY, 7 * DAY}) {
        const PauseRow r{HonestPause(pause)};
        BOOST_TEST_CONTEXT("honest pause " << pause << " s") {
            // Doublings: the first block is easier under revision 5 by first_rel - first_abs (absolute has no ease there); the second
            // block is harder under revision 5 by second_abs - second_rel.
            BOOST_TEST_MESSAGE(strprintf("HONEST_PAUSE pause=%d first: relative=%.4f absolute=%.4f easier_rel_by=%.4f; "
                                         "second: relative=%.4f absolute=%.4f harder_rel_by=%.4f",
                                         pause, r.first_rel, r.first_abs, r.first_rel - r.first_abs, r.second_rel, r.second_abs,
                                         r.second_abs - r.second_rel));
            BOOST_CHECK_LT(r.second_rel, r.second_abs);
        }
    }
}

BOOST_AUTO_TEST_CASE(genesis_anchor_sprint)
{
    // CTO #4571: honest miners at constant hash, from powLimit, on a chain started D days after its genesis. Reported per D: the blocks in
    // the first 24 h and the time until the implied spacing reaches 600 s (within 10 %). Control: absolute ASERT, whose schedule is D days
    // behind, sprints about 144 x D blocks above its own honest ramp (day 0). Asserted for revision 5: at most 8 blocks above its own honest
    // ramp (the N24 bound of #4555), i.e. the sprint is removed. No fix is made here; a failure is reported to the coordinator.
    constexpr int64_t horizon{3 * DAY};
    const auto hours{[](int64_t s) { return s >= INF_TIME ? -1.0 : static_cast<double>(s) / 3600.0; }};
    const SprintRun ramp_rel{RunSprint(true, 0, horizon)};
    const SprintRun ramp_abs{RunSprint(false, 0, horizon)};
    const int64_t n24_ramp_rel{SprintN24(ramp_rel)};
    const int64_t n24_ramp_abs{SprintN24(ramp_abs)};
    BOOST_TEST_MESSAGE(strprintf("SPRINT D=0 honest ramp: revision5 N24=%d TTS=%.3f h | absolute N24=%d TTS=%.3f h", n24_ramp_rel,
                                 hours(SprintTimeTo600(ramp_rel)), n24_ramp_abs, hours(SprintTimeTo600(ramp_abs))));
    for (const int64_t days : {int64_t{1}, int64_t{7}, int64_t{30}}) {
        const SprintRun rel{RunSprint(true, days, horizon)};
        const SprintRun abs{RunSprint(false, days, horizon)};
        const int64_t n_rel{SprintN24(rel)};
        const int64_t n_abs{SprintN24(abs)};
        BOOST_TEST_MESSAGE(strprintf("SPRINT D=%d revision5: N24=%d excess=%d (bound 8) TTS=%.3f h | absolute: N24=%d excess=%d "
                                     "(control about 144 x D = %d) TTS=%.3f h",
                                     days, n_rel, n_rel - n24_ramp_rel, hours(SprintTimeTo600(rel)), n_abs, n_abs - n24_ramp_abs,
                                     144 * days, hours(SprintTimeTo600(abs))));
        if (days == 1) {
            for (size_t i{0}; i < 12; ++i) {
                arith_uint256 target_rel, target_abs;
                target_rel.SetCompact(rel.bits[i]);
                target_abs.SetCompact(abs.bits[i]);
                BOOST_TEST_MESSAGE(strprintf("SPRINT_TRACE D=1 block=%d t=%d revision5 log2=%.4f absolute log2=%.4f", i + 1,
                                             rel.stamps[i] - rel.start, std::log2(target_rel.getdouble() / rel.anchor),
                                             std::log2(target_abs.getdouble() / abs.anchor)));
            }
        }
        BOOST_TEST_CONTEXT("genesis-anchor sprint, D = " << days << " days") {
            BOOST_CHECK_LE(n_rel - n24_ramp_rel, 8);
            BOOST_CHECK_GE(n_abs - n24_ramp_abs, 130 * days);
        }
    }
}

BOOST_AUTO_TEST_CASE(honest_drift_diagnostic_f_worst_octave)
{
    // Diagnostic (f), worst octave (CTO #4580, point 1). The genesis target is 2^199, the smallest compact mantissa of its byte band:
    // 2^199 is 0x1a008000, because the 24-bit mantissa 0x800000 has the sign bit set and GetCompact keeps 16 bits there, so the
    // truncation of the target is largest. The genesis is the anchor (pow.cpp), so the honest chain sits at this target. Same
    // procedure and common random numbers as honest_drift_diagnostic_f; variants f0 absolute, f1 revision 5, f3 without ease,
    // f4 without compaction. Full run (300 trials, 90 d):
    //   MNH_ASERT_DIAG_F_FULL=1 build/bin/test_bitcoin --run_test=mnh_asert_relative_sim_tests/honest_drift_diagnostic_f_worst_octave --log_level=message
    // Pass criterion at 90 days (CTO #4573, #4580): |f1 - f0| <= 1 block.
    constexpr uint64_t stream{0xD1A6F};
    const bool full{std::getenv("MNH_ASERT_DIAG_F_FULL") != nullptr};
    const int trials{full ? 300 : 3};
    const int64_t days{full ? 90 : 7};
    const int64_t end{days * DAY};

    arith_uint256 genesis_target{1};
    genesis_target <<= 199;
    const uint32_t genesis_bits{genesis_target.GetCompact()};
    const Chain probe{false, HALF_LIFE, genesis_bits};
    const double anchor{probe.anchor};
    const uint32_t anchor_bits{probe.Tip().nBits};
    BOOST_TEST_MESSAGE(strprintf("DIAG_F worst_octave genesis nBits=0x%08x (target 2^199)", genesis_bits));

    const char* const names[4]{"f0_absolute", "f1_revision5", "f3_no_ease", "f4_no_ease_no_compact"};
    const std::vector<int64_t> horizons{end};
    std::vector<std::array<DriftSummary, 4>> sums(trials);
    for (int trial{0}; trial < trials; ++trial) {
        const uint64_t seed{Derive(stream, static_cast<uint64_t>(trial), 0)};
        ConsensusDrift f0{false, genesis_bits};
        RunHonestDrift(f0, seed, end);
        ConsensusDrift f1{true, genesis_bits};
        RunHonestDrift(f1, seed, end);
        RuleDrift f3{false, anchor, anchor_bits, true, true};
        RunHonestDrift(f3, seed, end);
        RuleDrift f4{false, anchor, anchor_bits, false};
        RunHonestDrift(f4, seed, end);
        const std::array<const std::vector<DriftRecord>*, 4> recs{&f0.records, &f1.records, &f3.records, &f4.records};
        for (size_t v{0}; v < 4; ++v) sums[trial][v] = SummarizeDrift(*recs[v], horizons);
    }

    std::vector<double> base;
    for (int t{0}; t < trials; ++t) base.push_back(sums[t][0].count[0]);
    for (size_t v{1}; v < 4; ++v) {
        std::vector<double> x;
        for (int t{0}; t < trials; ++t) x.push_back(sums[t][v].count[0]);
        const Interval diff{BootstrapMeanDiff(x, base, Derive(stream, 0xB007, static_cast<uint64_t>(days * 10 + static_cast<int64_t>(v))))};
        BOOST_TEST_MESSAGE(strprintf("DIAG_F worst_octave days=%d %s diff_vs_f0=%.4f [%.4f, %.4f] per_7d=%.5f", days, names[v], diff.point,
                                     diff.lo, diff.hi, diff.point / (static_cast<double>(days) / 7.0)));
        if (v == 1 && full) BOOST_CHECK_LE(std::abs(diff.point), 1.0);
    }
    std::vector<double> c3;
    std::vector<double> c4;
    for (int t{0}; t < trials; ++t) {
        c3.push_back(sums[t][2].count[0]);
        c4.push_back(sums[t][3].count[0]);
    }
    const Interval compaction{BootstrapMeanDiff(c4, c3, Derive(stream, 0xC0FF, static_cast<uint64_t>(days * 10)))};
    BOOST_TEST_MESSAGE(strprintf("DIAG_F worst_octave compaction days=%d f4_minus_f3 blocks=%.4f [%.4f, %.4f]", days, compaction.point,
                                 compaction.lo, compaction.hi));
}

/**
 * Honest blocks lie inside the permitted-transition bounds on both sides (CTO #4590: the relative rule always rounds). The consensus
 * path and the integer harness with rounding (RuleDrift, nearest) give the same records.
 */
BOOST_AUTO_TEST_CASE(honest_blocks_inside_bounds)
{
    Consensus::Params params{DriftParams()};
    params.fAsertRelative = true;
    const int64_t end{3 * DAY};
    const Chain probe{false, HALF_LIFE};
    int64_t blocks{0};
    int outside{0};
    int mismatch{0};
    for (int trial{0}; trial < 40; ++trial) {
        const uint64_t seed{Derive(0x0B0B, static_cast<uint64_t>(trial), 1)};
        ConsensusDrift drift{true};
        RunHonestDrift(drift, seed, end);
        const std::vector<DriftRecord>& rec{drift.records};
        for (size_t k{1}; k < rec.size(); ++k) {
            ++blocks;
            if (!PermittedDifficultyTransition(params, static_cast<int64_t>(k), rec[k - 1].bits, rec[k].bits, rec[k - 1].high, rec[k].time)) {
                ++outside;
            }
        }
        RuleDrift harness{false, probe.anchor, probe.Tip().nBits, true, true};
        RunHonestDrift(harness, seed, end);
        if (!SameSequence(rec, harness.records)) ++mismatch;
    }
    BOOST_TEST_MESSAGE(strprintf("honest blocks=%d outside_bounds=%d consensus_vs_harness_mismatch_trials=%d", blocks, outside, mismatch));
    BOOST_CHECK_EQUAL(outside, 0);
    BOOST_CHECK_EQUAL(mismatch, 0);
}

BOOST_AUTO_TEST_CASE(honest_drift_rounding_diagnostic)
{
    // Diagnostic (CTO #4590): the relative rule rounds nBits to nearest, ties up (consensus). Per row, on the same draws, genesis and
    // anchor: f0 absolute (consensus), f1 revision 5 (consensus, rounded), f1r the integer harness rounded (must reproduce f1 in every
    // trial), f1t the same harness truncated (the former consensus; the reference of the truncation effect). Rows: genesis 2^199
    // (0x1a008000); genesis powLimit >> 20 (as in honest_drift_diagnostic_f); the octave [2^204, 2^205) and the byte band [2^200, 2^208),
    // the last two with one log-uniform genesis per trial, shared by its variants. Full run (300 trials, 90 d):
    //   MNH_ASERT_DIAG_F_FULL=1 build/bin/test_bitcoin --run_test=mnh_asert_relative_sim_tests/honest_drift_rounding_diagnostic --log_level=message
    constexpr uint64_t stream{0xD1A6F};
    const bool full{std::getenv("MNH_ASERT_DIAG_F_FULL") != nullptr};
    const int trials{full ? 300 : 3};
    const int64_t days{full ? 90 : 7};
    const int64_t end{days * DAY};
    const std::vector<int64_t> horizons{end};

    arith_uint256 worst_target{1};
    worst_target <<= 199;
    const uint32_t worst_bits{worst_target.GetCompact()};
    const uint32_t default_bits{Chain{false, HALF_LIFE}.Tip().nBits};
    const auto log_uniform_bits{[&](int trial, int64_t lo_exp, int64_t span) {
        const double u{static_cast<double>(Derive(stream, static_cast<uint64_t>(trial), 7) >> 11) * 0x1.0p-53};
        const double log2_target{static_cast<double>(lo_exp) + static_cast<double>(span) * u};
        const int e{static_cast<int>(std::floor(log2_target))};
        arith_uint256 t{static_cast<uint64_t>(std::exp2(log2_target - e) * 0x1.0p52)};
        t <<= (e - 52);
        return t.GetCompact();
    }};

    const auto run_row{[&](int row, const char* name, const auto& genesis_for) {
        std::vector<double> c0;
        std::vector<double> c1;
        std::vector<double> c1r;
        std::vector<double> ct;
        int mismatch{0};
        for (int trial{0}; trial < trials; ++trial) {
            const uint64_t seed{Derive(stream, static_cast<uint64_t>(trial), 0)};
            const uint32_t bits{genesis_for(trial)};
            const Chain probe{false, HALF_LIFE, bits};
            const double anchor{probe.anchor};
            ConsensusDrift f0{false, bits};
            RunHonestDrift(f0, seed, end);
            ConsensusDrift f1{true, bits};
            RunHonestDrift(f1, seed, end);
            RuleDrift f1t{false, anchor, bits};
            RunHonestDrift(f1t, seed, end);
            RuleDrift f1r{false, anchor, bits, true, true};
            RunHonestDrift(f1r, seed, end);
            if (!SameSequence(f1.records, f1r.records)) ++mismatch;
            c0.push_back(SummarizeDrift(f0.records, horizons).count[0]);
            c1.push_back(SummarizeDrift(f1.records, horizons).count[0]);
            c1r.push_back(SummarizeDrift(f1r.records, horizons).count[0]);
            ct.push_back(SummarizeDrift(f1t.records, horizons).count[0]);
        }
        const auto seed_of{[&](uint64_t k) { return Derive(stream, 0xB007, static_cast<uint64_t>(row) * 10 + k); }};
        const Interval truncated{BootstrapMeanDiff(ct, c0, seed_of(1))};
        const Interval rounded{BootstrapMeanDiff(c1r, c0, seed_of(2))};
        const Interval effect{BootstrapMeanDiff(c1r, ct, seed_of(3))};
        const double weeks{static_cast<double>(days) / 7.0};
        BOOST_TEST_MESSAGE(strprintf("DIAG_B %s days=%d trials=%d harness_mismatch=%d", name, days, trials, mismatch));
        BOOST_TEST_MESSAGE(strprintf("DIAG_B %s truncated (f1t) f1t_minus_f0=%.4f [%.4f, %.4f] per_7d=%.5f", name, truncated.point, truncated.lo,
                                     truncated.hi, truncated.point / weeks));
        BOOST_TEST_MESSAGE(strprintf("DIAG_B %s rounded f1r_minus_f0=%.4f [%.4f, %.4f] per_7d=%.5f", name, rounded.point, rounded.lo,
                                     rounded.hi, rounded.point / weeks));
        BOOST_TEST_MESSAGE(strprintf("DIAG_B %s rounding_effect f1_minus_f1t=%.4f [%.4f, %.4f]", name, effect.point, effect.lo, effect.hi));
        BOOST_CHECK_EQUAL(mismatch, 0);
    }};

    run_row(0, "worst_2^199_0x1a008000", [&](int) { return worst_bits; });
    run_row(1, "anchor_default_powlimit_shr20", [&](int) { return default_bits; });
    run_row(2, "octave_2^204_2^205", [&](int trial) { return log_uniform_bits(trial, 204, 1); });
    run_row(3, "band_2^200_2^208", [&](int trial) { return log_uniform_bits(trial, 200, 8); });
}

BOOST_AUTO_TEST_CASE(honest_drift_diagnostic_f)
{
    // Diagnostic (f) of CTO #4573: honest drift from equilibrium (genesis target = anchor), constant hash, no pause, honest stamps.
    // Variants on common random numbers: f0 absolute ASERT, f1 revision 5 as implemented, f2 revision 5 with the exponent exact,
    // f3 revision 5 as implemented with the cap kept and the ease term off, f4 f3 with the target kept uncompacted (no nBits rounding),
    // so f4 - f3 is the compaction bias. Reported: blocks by each horizon, the paired difference
    // to f0 (mean, 95 % bootstrap interval), that difference as a rate per 7 days, and the time-averaged log2(T / T0).
    // Reduced run (default ctest): 3 trials, horizons 1 and 7 d. Full run, as in REPORT-MNH-6.1-impl.md section 13:
    //   MNH_ASERT_DIAG_F_FULL=1 MNH_ASERT_DIAG_F=<file.tsv> build/bin/test_bitcoin \
    //       --run_test=mnh_asert_relative_sim_tests/honest_drift_diagnostic_f --log_level=message
    // (300 trials, horizons 1, 7, 30 and 90 d). Asserted in both: f3 reproduces the consensus nBits of f1 in every trial without an ease term.
    constexpr uint64_t stream{0xD1A6F};
    const bool full{std::getenv("MNH_ASERT_DIAG_F_FULL") != nullptr};
    const int trials{full ? 300 : 3};
    const std::vector<int64_t> days{full ? std::vector<int64_t>{1, 7, 30, 90} : std::vector<int64_t>{1, 7}};
    std::vector<int64_t> horizons;
    for (const int64_t d : days) horizons.push_back(d * DAY);
    const int64_t end{horizons.back()};

    const Chain probe{false, HALF_LIFE};
    const double anchor{probe.anchor};
    const uint32_t anchor_bits{probe.Tip().nBits};

    std::ofstream tsv;
    if (const char* path{std::getenv("MNH_ASERT_DIAG_F")}) {
        tsv.open(path);
        BOOST_REQUIRE(tsv.good());
        tsv << "trial\tvariant\tdays\tblocks\tlog2_avg\n";
    }
    const char* const names[5]{"f0_absolute", "f1_revision5", "f2_exact_exponent", "f3_no_ease", "f4_no_ease_no_compact"};

    std::vector<std::array<DriftSummary, 5>> sums(trials);
    std::array<DriftEvents, 5> events{};
    int trials_f3_differs{0};
    std::vector<DriftRecord> trace;
    for (int trial{0}; trial < trials; ++trial) {
        const uint64_t seed{Derive(stream, static_cast<uint64_t>(trial), 0)};
        ConsensusDrift f0{false};
        RunHonestDrift(f0, seed, end);
        ConsensusDrift f1{true};
        RunHonestDrift(f1, seed, end);
        RuleDrift f2{true, anchor, anchor_bits};
        RunHonestDrift(f2, seed, end);
        RuleDrift f3{false, anchor, anchor_bits, true, true};
        RunHonestDrift(f3, seed, end);
        RuleDrift f4{false, anchor, anchor_bits, false};
        RunHonestDrift(f4, seed, end);

        const std::array<const std::vector<DriftRecord>*, 5> recs{&f0.records, &f1.records, &f2.records, &f3.records, &f4.records};
        for (size_t v{0}; v < 5; ++v) {
            sums[trial][v] = SummarizeDrift(*recs[v], horizons);
            if (v > 0) {
                const DriftEvents ev{CountEvents(*recs[v])};
                events[v].cap += ev.cap;
                events[v].ease += ev.ease;
                events[v].behind += ev.behind;
            }
            if (tsv.is_open()) {
                for (size_t h{0}; h < days.size(); ++h) {
                    tsv << trial << '\t' << names[v] << '\t' << days[h] << '\t' << sums[trial][v].count[h] << '\t' << sums[trial][v].log2[h] << '\n';
                }
            }
        }
        const bool f1_ease{CountEvents(f1.records).ease > 0};
        if (!f1_ease) BOOST_CHECK(SameSequence(f1.records, f3.records));
        if (!SameSequence(f1.records, f3.records)) ++trials_f3_differs;
        if (trial == 0) trace = f1.records;
    }

    const auto mean{[](const std::vector<double>& x) { return std::accumulate(x.begin(), x.end(), 0.0) / static_cast<double>(x.size()); }};
    for (size_t h{0}; h < days.size(); ++h) {
        std::vector<double> base;
        std::vector<double> base_log2;
        for (int t{0}; t < trials; ++t) {
            base.push_back(sums[t][0].count[h]);
            base_log2.push_back(sums[t][0].log2[h]);
        }
        BOOST_TEST_MESSAGE(strprintf("DIAG_F days=%d %s blocks=%.3f log2_avg=%.6f", days[h], names[0], mean(base), mean(base_log2)));
        for (size_t v{1}; v < 5; ++v) {
            std::vector<double> x;
            std::vector<double> x_log2;
            for (int t{0}; t < trials; ++t) {
                x.push_back(sums[t][v].count[h]);
                x_log2.push_back(sums[t][v].log2[h]);
            }
            const Interval diff{BootstrapMeanDiff(x, base, Derive(stream, 0xB007, static_cast<uint64_t>(days[h] * 10 + static_cast<int64_t>(v))))};
            BOOST_TEST_MESSAGE(strprintf("DIAG_F days=%d %s blocks=%.3f diff_vs_f0=%.4f [%.4f, %.4f] per_7d=%.5f log2_avg=%.6f", days[h],
                                         names[v], mean(x), diff.point, diff.lo, diff.hi, diff.point / (static_cast<double>(days[h]) / 7.0),
                                         mean(x_log2)));
            // Pass criterion of revision 5 at 90 days (CTO #4573 constraints): |f1 - f0| <= 1 block.
            if (v == 1 && days[h] == 90) BOOST_CHECK_LE(std::abs(diff.point), 1.0);
        }
        std::vector<double> c3;
        std::vector<double> c4;
        for (int t{0}; t < trials; ++t) {
            c3.push_back(sums[t][3].count[h]);
            c4.push_back(sums[t][4].count[h]);
        }
        const Interval compaction{BootstrapMeanDiff(c4, c3, Derive(stream, 0xC0FF, static_cast<uint64_t>(days[h] * 10)))};
        BOOST_TEST_MESSAGE(strprintf("DIAG_F compaction days=%d f4_minus_f3 blocks=%.4f [%.4f, %.4f] per_7d=%.5f", days[h], compaction.point,
                                     compaction.lo, compaction.hi, compaction.point / (static_cast<double>(days[h]) / 7.0)));
    }
    for (size_t v{1}; v < 5; ++v) {
        BOOST_TEST_MESSAGE(strprintf("DIAG_F events %s cap_hits=%d ease_blocks=%d stamped_before_high=%d", names[v], events[v].cap,
                                     events[v].ease, events[v].behind));
    }
    BOOST_TEST_MESSAGE(strprintf("DIAG_F trials_f3_differs_from_f1=%d of %d", trials_f3_differs, trials));
    for (size_t k{1}; k < trace.size() && k <= 20; ++k) {
        BOOST_TEST_MESSAGE(strprintf("DIAG_F_TRACE f1 block=%d time=%d gap=%d high=%d g=%d e=%d log2=%.6f bits=%08x", k, trace[k].time,
                                     trace[k].time - trace[k - 1].time, trace[k].high, trace[k].g, trace[k].e, trace[k].log2, trace[k].bits));
    }
}

/** Medians over the relative-arm trials of a row (GATE_MED): the quantities the reduced run is bounded on (CTO #4610, item 3). */
struct Medians {
    double e, s, n24, c1, c3, c7;
};

Medians MediansOf(const std::vector<CycleTrial>& trials)
{
    const auto median{[&](double CycleTrial::*field) { return BootstrapMedian(Column(trials, field), 0).point; }};
    return {median(&CycleTrial::e), median(&CycleTrial::s), median(&CycleTrial::n24), median(&CycleTrial::c1), median(&CycleTrial::c3),
            median(&CycleTrial::c7)};
}

/** Full-run medians of one sampled row (every ninth row of GateRows, 300 trials, MASTER_SEED). */
struct Anchor {
    const char* name;
    Medians m;
};

/** Filled from the full run (MNH_ASERT_GATE_FULL=1, unsharded). The reduced run must lie within 2x of each value. */
const std::vector<Anchor> ANCHORS{
    // Rows 0, 9, ..., 90 of GateRows() (every ninth row) from the full run (300 trials, MASTER_SEED), as printed in
    // doc/menhir/gate-revision5-rows.txt. Row 72 is a griefing row (ratio verdict, no medians) and has no anchor.
    {"cycle u=1 d=1 alpha=0.50 pause=14400s", {1.005448, 0.998046, 1.1250, 162.0000, 450.0000, 1026.0000}},
    {"cycle u=1 d=5 alpha=0.50 pause=86400s", {1.003338, 0.934870, 1.1250, 162.0000, 450.0000, 1027.0000}},
    {"cycle u=1 d=10 alpha=0.50 pause=604800s", {1.002176, 0.507083, 1.1111, 160.0000, 448.0000, 1024.0000}},
    {"cycle u=5 d=6 alpha=0.90 pause=14400s", {1.008139, 1.006701, 1.1944, 172.0000, 460.0000, 1036.0000}},
    {"split rise k=2 alpha=0.90 pause=86400s", {1.008195, 0.957292, 1.3542, 195.0000, 483.0000, 1059.0000}},
    {"split rise k=3 alpha=0.90 pause=604800s", {1.008613, 0.525543, 1.3542, 195.0000, 483.0000, 1058.0000}},
    {"split rise k=4 alpha=1.00 pause=14400s", {1.017205, 1.017205, 1.2292, 177.0000, 466.0000, 1042.0000}},
    {"split rise k=5 alpha=1.00 pause=86400s", {1.064107, 1.064107, 1.8472, 266.0000, 553.0000, 1129.0000}},
    {"split rise k=4 alpha=0.97 pause=14400s", {1.014958, 1.013392, 1.2222, 176.0000, 464.0000, 1041.0000}},
    {"split rise k=3 alpha=0.97 pause=604800s", {1.015222, 0.541884, 1.4931, 215.0000, 503.0000, 1079.0000}},
};

/** Reduced-run check of one row against its anchor: every median within 2x of the full run (CTO #4610, item 3). */
void CheckAnchor(const std::string& name, const Medians& m)
{
    for (const Anchor& a : ANCHORS) {
        if (name != a.name) continue;
        const auto within{[](double got, double want) { return got >= want / 2 && got <= want * 2; }};
        const bool ok{within(m.e, a.m.e) && within(m.s, a.m.s) && within(m.n24, a.m.n24) && within(m.c1, a.m.c1) && within(m.c3, a.m.c3) &&
                      within(m.c7, a.m.c7)};
        BOOST_CHECK_MESSAGE(ok, strprintf("GATE_MED %s outside 2x of its full run: e=%.6f s=%.6f n24=%.4f c1=%.4f c3=%.4f c7=%.4f", name,
                                          m.e, m.s, m.n24, m.c1, m.c3, m.c7));
        return;
    }
    BOOST_ERROR(strprintf("no full-run anchor for row %s", name));
}

/**
 * The gate (revision 5, #4542 defaults). Reduced trials run in the default ctest on a subset of rows and print their verdicts without
 * asserting them (12 trials cannot judge a 300-trial bound). The full grid (300 trials, every row) asserts every verdict, and is run as
 *
 *   MNH_ASERT_GATE_FULL=1 MNH_ASERT_GATE=<file> [MNH_ASERT_GATE_SHARD=k/3] build/bin/test_bitcoin \
 *       --run_test=mnh_asert_relative_sim_tests/gate_revision5
 *
 * (three shards k = 0, 1, 2 run in parallel, each writing its own file). Judgements: the alpha = 0.5 and 0.9 cycle and split rows on E and S
 * against absolute ASERT (JudgeCycle); the griefing rows on the ratio of medians; the alpha = 1.0 cycles other than (1, 1) against honest
 * at the same pause (#4549), with the absolute arm printed as censored; the split rises and the cycle (1, 1) at alpha >= 0.97 on E and S
 * against absolute ASERT, and on the paired N24 excess over absolute ASERT of at most 8 blocks (#4552, #4555). The full run also asserts
 * the signed mean error per block of every row (GATE_BIAS row=..., band per row family, ROW_BANDS, MNH-6.1.1 r2); the reduced run keeps
 * its global GATE_BIAS band.
 *
 * A table that passes the fresh-seed checker is trusted gate output: the checker verifies the layout against the committed bands and the
 * gate's own block counts, and beyond that structure its provenance is the seed and build revision of its GATE_HEADER, which reproduce it.
 */
BOOST_AUTO_TEST_CASE(gate_revision5)
{
    BOOST_TEST_MESSAGE("GATE encoder=nearest_ties_up");
    const bool full{std::getenv("MNH_ASERT_GATE_FULL") != nullptr};
    const size_t trials{full ? FULL_TRIALS : 12U};
    size_t shard_k{0}, shard_n{1};
    if (const char* sh{std::getenv("MNH_ASERT_GATE_SHARD")}) {
        ParseShard(sh, shard_k, shard_n);
    }
    std::ofstream table;
    if (const char* path{std::getenv("MNH_ASERT_GATE")}) table.open(path, std::ios::app);
    if (table.is_open()) table << GateHeaderLine(GateMasterSeed(), full ? "full" : "reduced") << '\n';
    BOOST_TEST_MESSAGE(strprintf("GATE master_seed=0x%016x trials=%d shard=%d/%d", GateMasterSeed(), trials, shard_k, shard_n));
    const std::vector<Row> rows{GateRows()};
    g_rule_bias = {};
    BOOST_CHECK_EQUAL(rows.size(), 93U);
    size_t judged_rows{0}, control_rows{0};
    for (size_t i{0}; i < rows.size(); ++i) {
        const Row& row{rows[i]};
        if (!full && i % 9 != 0) continue;  // reduced: one row in nine
        if (!InShard(i, shard_k, shard_n)) continue;
        ++judged_rows;
        // Per-row signed mean error (MNH-6.1.1). A cycle row's blocks are the increment of the global sum over the row; a griefing
        // row's blocks are summed per trial. The full run asserts each row within 1.5 half-widths of its band (CTO #4709); the reduced
        // run does not print it.
        const RuleBias before{g_rule_bias};
        const auto judge_bias{[&](RuleBias bias) {
            if (!full) return;
            const RowBand* band{nullptr};
            for (const RowBand& b : ROW_BANDS) {
                if (row.name == b.name) band = &b;
            }
            BOOST_REQUIRE_MESSAGE(band != nullptr, "GATE_BIAS: no calibrated band for row " + row.name);
            const std::string family{RowFamily(row.name)};
            size_t n_family{0};
            for (const Row& r : rows) {
                if (RowFamily(r.name) == family) ++n_family;
            }
            const double half{RowHalfWidth(*band, n_family)};
            const double mean{bias.blocks > 0 ? bias.sum / static_cast<double>(bias.blocks) : 0.0};
            const std::string line{GateBiasLine(row.name, bias.blocks, mean, band->centre - half, band->centre + half)};
            BOOST_TEST_MESSAGE(line);
            if (table.is_open()) table << line << '\n';
            // B (MNH-6.7, CTO #5030): the row is judged on its settled drift; the band above is reported beside it, not judged.
            const double drift{DriftBlocks90(mean)};
            const std::string drift_line{GateDriftLine(row.name, bias.blocks, drift)};
            BOOST_TEST_MESSAGE(drift_line);
            if (table.is_open()) table << drift_line << '\n';
            BOOST_CHECK_MESSAGE(bias.blocks > 0 && std::abs(drift) <= DRIFT_BOUND_BLOCKS, drift_line);
        }};
        if (row.griefing) {
            std::vector<double> with, without;
            bool with_timeout{false}, without_timeout{false};
            RuleBias bias;
            for (size_t t{0}; t < trials; ++t) {
                const GriefTrial g{RunGriefTrial(row, t)};
                bias.sum += g.bias.sum;
                bias.blocks += g.bias.blocks;
                with.push_back(g.t_with);
                without.push_back(g.t_without);
                with_timeout = with_timeout || g.with_timeout;
                without_timeout = without_timeout || g.without_timeout;
            }
            const Interval ratio{BootstrapRatioOfMedians(with, without, Derive(row.id, 0xB007, 0))};
            const bool pass{ratio.hi <= 1.10 && !(with_timeout && !without_timeout)};
            const std::string line{strprintf("GATE %s ratio=%.4f [%.4f, %.4f] pass=%d timeouts_with=%d", row.name, ratio.point, ratio.lo, ratio.hi, pass, with_timeout)};
            BOOST_TEST_MESSAGE(line);
            if (table.is_open()) table << line << '\n';
            if (full) BOOST_CHECK_MESSAGE(pass, line);
            judge_bias(bias);
            continue;
        }
        std::vector<CycleTrial> rel, abs;
        for (size_t t{0}; t < trials; ++t) {
            rel.push_back(RunCycleTrial(true, row, t));
            abs.push_back(RunCycleTrial(false, row, t));
        }
        const Medians med{MediansOf(rel)};
        const std::string med_line{strprintf("GATE_MED %s e=%.6f s=%.6f n24=%.4f c1=%.4f c3=%.4f c7=%.4f", row.name, med.e, med.s, med.n24,
                                             med.c1, med.c3, med.c7)};
        BOOST_TEST_MESSAGE(med_line);
        if (table.is_open()) table << med_line << '\n';
        if (!full) CheckAnchor(row.name, med);
        if (row.alpha >= 0.97) {
            std::vector<CycleTrial> base;
            for (size_t t{0}; t < trials; ++t) base.push_back(RunCycleTrial(true, row, t, true));
            const uint64_t seed{Derive(row.id, 0xB007, 0)};
            const PauseVerdict p{JudgePause(rel, base, seed)};
            if (row.honest_judged) {
                // #4549, MNH-6.7 (CTO #5030 option b): judged against the same-pause honest baseline (E upper bound at most 0.01, the c1 and c7 block excess at most 8 blocks). The
                // absolute arm is printed with its censoring: it reaches the 100-day cap in every trial (diagnostic (f)), so it judges nothing.
                const Interval e_abs{BootstrapMedian(Column(abs, &CycleTrial::e), seed + 4)};
                const Interval e_rel{BootstrapMedian(Column(rel, &CycleTrial::e), seed + 2)};
                const std::string line{strprintf(
                    "GATE %s judged=honest pass=%d E_diff_base=%s c1_excess_base=%s c7_excess_base=%s N24_diff_base=%s (old bound 0.01, reported) | absolute (not judged): censored=%d of %d E_abs=%s E_rel=%s | timeouts rel=%d base=%d",
                    row.name, p.pass, Fmt(p.e_diff), Fmt(p.c1_diff), Fmt(p.c7_diff), Fmt(p.n24_diff), CountTimeouts(abs), trials, Fmt(e_abs), Fmt(e_rel), CountTimeouts(rel),
                    CountTimeouts(base))};
                BOOST_TEST_MESSAGE(line);
                if (table.is_open()) table << line << '\n';
                if (full) BOOST_CHECK_MESSAGE(p.pass, line);
                judge_bias({g_rule_bias.sum - before.sum, g_rule_bias.blocks - before.blocks});
                continue;
            }
            // alpha >= 0.97, split rises and the cycle (1, 1) (#4552, #4553, #4555): judged against absolute ASERT. E and S pass against
            // absolute as in the alpha 0.5 and 0.9 rows; the paired excess of revision 5 over absolute ASERT in blocks of the first day
            // (c1 = 144 N24) has a 95 % upper bound of at most 8 blocks. The day excess at 3 and 7 days is printed for the growth check.
            // The honest verdict is printed for the record and does not judge the row.
            const CycleVerdict abs_v{JudgeCycle(rel, abs, seed)};
            const Interval n_abs{BootstrapPairedDiff(Column(rel, &CycleTrial::c1), Column(abs, &CycleTrial::c1), seed + 9)};
            const Interval d3{BootstrapPairedDiff(Column(rel, &CycleTrial::c3), Column(abs, &CycleTrial::c3), seed + 10)};
            const Interval d7{BootstrapPairedDiff(Column(rel, &CycleTrial::c7), Column(abs, &CycleTrial::c7), seed + 11)};
            const bool n24_abs_pass{n_abs.hi <= 8.0};
            const bool absolute_pass{abs_v.pass_e && abs_v.pass_s};
            const bool pass{absolute_pass && n24_abs_pass};
            size_t uncovered{0};
            for (size_t t{0}; t < trials; ++t) {
                uncovered += static_cast<size_t>(!rel[t].covered7) + static_cast<size_t>(!abs[t].covered7);
            }
            // The honest arm of an absolute row is a control (CTO #4610, item 2): printed for the record, it does not judge the row.
            const std::string honest_label{p.pass ? "honest_pass=1" : "control, not judged"};
            if (!p.pass) ++control_rows;
            const std::string line{strprintf(
                "GATE %s judged=absolute pass=%d | E_diff_abs=%s S_diff_abs=%s pass_e=%d pass_s=%d | excess_1d_blocks=%s (limit 8) n24_abs_pass=%d | excess_3d_blocks=%s excess_7d_blocks=%s uncovered7=%d | honest: E_diff=%s N24_diff=%s %s | flagged=%d timeouts rel=%d abs=%d base=%d",
                row.name, pass, Fmt(abs_v.e_diff), Fmt(abs_v.s_diff), abs_v.pass_e, abs_v.pass_s, Fmt(n_abs), n24_abs_pass, Fmt(d3), Fmt(d7),
                uncovered, Fmt(p.e_diff), Fmt(p.n24_diff), honest_label.c_str(), abs_v.flagged, CountTimeouts(rel), CountTimeouts(abs),
                CountTimeouts(base))};
            BOOST_TEST_MESSAGE(line);
            if (table.is_open()) table << line << '\n';
            if (full) BOOST_CHECK_MESSAGE(pass, line);
            judge_bias({g_rule_bias.sum - before.sum, g_rule_bias.blocks - before.blocks});
            continue;
        }
        const CycleVerdict v{JudgeCycle(rel, abs, Derive(row.id, 0xB007, 0))};
        const std::string line{strprintf("GATE %s E_rel=%.4f [%.4f, %.4f] E_diff=%.4f [%.4f, %.4f] S_rel=%.4f [%.4f, %.4f] S_diff=%.4f [%.4f, %.4f] pass=%d flagged=%d",
                                         row.name, v.e_rel.point, v.e_rel.lo, v.e_rel.hi, v.e_diff.point, v.e_diff.lo, v.e_diff.hi,
                                         v.s_rel.point, v.s_rel.lo, v.s_rel.hi, v.s_diff.point, v.s_diff.lo, v.s_diff.hi,
                                         v.pass_e && v.pass_s, v.flagged)};
        BOOST_TEST_MESSAGE(line);
        if (table.is_open()) table << line << '\n';
        if (full) BOOST_CHECK_MESSAGE(v.pass_e && v.pass_s, line);
        judge_bias({g_rule_bias.sum - before.sum, g_rule_bias.blocks - before.blocks});
    }
    // B (MNH-6.7, CTO #5030): the settled drift in blocks per 90 days over every relative block of the run. The per-block mean is
    // printed above beside the MNH-6.1 band and is not judged.
    const double bias_mean{g_rule_bias.blocks > 0 ? g_rule_bias.sum / static_cast<double>(g_rule_bias.blocks) : 0.0};
    const std::string bias_line{GateTotalLine(g_rule_bias.blocks, bias_mean)};
    BOOST_TEST_MESSAGE(bias_line);
    if (table.is_open()) table << bias_line << '\n';
    const std::string drift_all{GateDriftLine("all", g_rule_bias.blocks, DriftBlocks90(bias_mean))};
    BOOST_TEST_MESSAGE(drift_all);
    if (table.is_open()) table << drift_all << '\n';
    BOOST_CHECK_MESSAGE(std::abs(DriftBlocks90(bias_mean)) <= DRIFT_BOUND_BLOCKS, drift_all);
    // The unsharded full grid: all 93 rows judged, of which exactly 21 absolute rows carry the control label (CTO #4610, item 2). MNH-6.7
    // (CTO #5030, A1 option b): the honest verdict is the new paired c1 and c7 judge, which passes 4 rows that were control rows under the
    // N24 judge (25 there).
    if (full && shard_n == 1) {
        BOOST_CHECK_EQUAL(judged_rows, 93U);
        BOOST_CHECK_EQUAL(control_rows, 21U);
    }
}

/**
 * Diagnostic of the nine alpha = 1.0 cycle rows (MNH_ASERT_DIAG=<file>): 300 trials of the strategy and of its honest baseline (the
 * same pause, the same CRN), under both rules, with the same bootstrap seed as the gate. Prints the medians with their 95 % intervals,
 * the paired diffs against the baseline, the timeouts, the honest blocks of the strategy arm, and the first 20 blocks after the pause
 * of (1, 5) at 7 d under absolute ASERT (trial 0).
 */
/**
 * Both sides of A1 and B (MNH-6.7, CTO #5030). Synthetic pause rows share their E and day counts with the base except the shift under
 * test; a shift that stays at or below the bound passes, one above it fails on c1 or on c7 alone. The N24 of each row is c1 / 144, so a
 * judge on N24 at 0.01 would fail the passing row of 6 blocks. B: a drift of 0.2 block over 90 days fails, and the real rows pass.
 */
BOOST_AUTO_TEST_CASE(a1_and_b_judges_both_sides)
{
    auto rows = [](double e, double c1, double c7) {
        std::vector<CycleTrial> v;
        for (int t{0}; t < 20; ++t) {
            CycleTrial x;
            x.e = e;
            x.c1 = c1;
            x.c7 = c7;
            x.n24 = c1 / 144.0;
            v.push_back(x);
        }
        return v;
    };
    const auto base{rows(1.0, 144.0, 1008.0)};
    BOOST_CHECK(JudgePause(rows(1.0, 150.0, 1008.0), base, 1).pass);   // c1 excess 6 <= 8, c7 0: passes
    BOOST_CHECK(JudgePause(rows(1.0, 144.0, 1014.0), base, 1).pass);   // c7 excess 6 <= 8, c1 0: passes
    BOOST_CHECK(!JudgePause(rows(1.0, 153.0, 1008.0), base, 1).pass);  // c1 excess 9 > 8: fails
    BOOST_CHECK(!JudgePause(rows(1.0, 144.0, 1017.0), base, 1).pass);  // c7 excess 9 > 8: fails
    BOOST_CHECK(!JudgePause(rows(1.02, 144.0, 1008.0), base, 1).pass); // E excess 0.02 > 0.01: fails

    // B: 0.2 block over 90 days is 2^m - 1 = 0.2 / 12,960 per block; the real 21,600 mean (-1.8673e-07) and the 43,200 mean (+1.2e-06) are inside.
    BOOST_CHECK_CLOSE(DriftBlocks90(std::log2(1.0 + 0.2 / BLOCKS_PER_90_DAYS)), 0.2, 1e-6);
    BOOST_CHECK(std::abs(DriftBlocks90(std::log2(1.0 + 0.2 / BLOCKS_PER_90_DAYS))) > DRIFT_BOUND_BLOCKS);
    BOOST_CHECK(std::abs(DriftBlocks90(-1.8673e-07)) <= DRIFT_BOUND_BLOCKS);
    BOOST_CHECK(std::abs(DriftBlocks90(1.2e-06)) <= DRIFT_BOUND_BLOCKS);
}

BOOST_AUTO_TEST_CASE(alpha1_gate_diagnostic)
{
    const char* path{std::getenv("MNH_ASERT_DIAG")};
    if (path == nullptr) return;
    std::ofstream table{path};
    BOOST_REQUIRE(table.good());
    auto emit = [&table](const std::string& line) {
        BOOST_TEST_MESSAGE(line);
        table << line << '\n';
    };
    const size_t trials{300};
    const std::vector<Row> rows{GateRows()};
    double CycleTrial::*kE{&CycleTrial::e};
    double CycleTrial::*kN{&CycleTrial::n24};
    double CycleTrial::*kS{&CycleTrial::s};
    for (const Row& row : rows) {
        if (row.griefing || row.alpha != 1.0) continue;
        std::vector<CycleTrial> rel, abs, base_rel, base_abs;
        for (size_t t{0}; t < trials; ++t) {
            rel.push_back(RunCycleTrial(true, row, t));
            abs.push_back(RunCycleTrial(false, row, t));
            base_rel.push_back(RunCycleTrial(true, row, t, true));
            base_abs.push_back(RunCycleTrial(false, row, t, true));
        }
        const uint64_t seed{Derive(row.id, 0xB007, 0)};
        const PauseVerdict judged{JudgePause(rel, base_rel, seed)};
        const CycleVerdict absolute{JudgeCycle(rel, abs, seed)};
        const Interval e_rel{BootstrapMedian(Column(rel, kE), seed + 2)};
        const Interval e_base_rel{BootstrapMedian(Column(base_rel, kE), seed + 3)};
        const Interval e_abs{BootstrapMedian(Column(abs, kE), seed + 4)};
        const Interval e_base_abs{BootstrapMedian(Column(base_abs, kE), seed + 5)};
        const Interval e_diff_abs{BootstrapPairedDiff(Column(abs, kE), Column(base_abs, kE), seed + 6)};
        const Interval n_rel{BootstrapMedian(Column(rel, kN), seed + 7)};
        const Interval n_base_rel{BootstrapMedian(Column(base_rel, kN), seed + 8)};
        const Interval n_abs{BootstrapMedian(Column(abs, kN), seed + 9)};
        const Interval n_base_abs{BootstrapMedian(Column(base_abs, kN), seed + 10)};
        const Interval n_diff_abs{BootstrapPairedDiff(Column(abs, kN), Column(base_abs, kN), seed + 11)};
        const Interval s_rel{BootstrapMedian(Column(rel, kS), seed + 12)};
        const Interval s_abs{BootstrapMedian(Column(abs, kS), seed + 13)};
        const Interval s_base_rel{BootstrapMedian(Column(base_rel, kS), seed + 14)};
        emit(strprintf("DIAG %s E rel=%s base_rel=%s diff_rel=%s abs=%s base_abs=%s diff_abs=%s", row.name, Fmt(e_rel),
                       Fmt(e_base_rel), Fmt(judged.e_diff), Fmt(e_abs), Fmt(e_base_abs), Fmt(e_diff_abs)));
        emit(strprintf("DIAG %s N24 rel=%s base_rel=%s diff_rel=%s abs=%s base_abs=%s diff_abs=%s", row.name, Fmt(n_rel),
                       Fmt(n_base_rel), Fmt(judged.n24_diff), Fmt(n_abs), Fmt(n_base_abs), Fmt(n_diff_abs)));
        emit(strprintf("DIAG %s S rel=%s base_rel=%s abs=%s", row.name, Fmt(s_rel), Fmt(s_base_rel), Fmt(s_abs)));
        emit(strprintf("DIAG %s timeouts rel=%d abs=%d base_rel=%d base_abs=%d honest_blocks rel=%d abs=%d",
                       row.name, CountTimeouts(rel), CountTimeouts(abs), CountTimeouts(base_rel), CountTimeouts(base_abs),
                       SumHonest(rel), SumHonest(abs)));
        emit(strprintf("DIAG %s verdict judged_pass=%d (E_diff hi=%.4f, N24_diff hi=%.4f) absolute_pass_e=%d", row.name,
                       judged.pass, judged.e_diff.hi, judged.n24_diff.hi, absolute.pass_e));
    }
    const auto trace_row{std::find_if(rows.begin(), rows.end(), [](const Row& r) {
        return r.name == strprintf("cycle u=1 d=5 alpha=%.2f pause=%ds", 1.0, 7 * DAY);
    })};
    BOOST_REQUIRE(trace_row != rows.end());
    Trace trace;
    RunCycleTrial(false, *trace_row, 0, false, &trace);
    for (size_t i{0}; i < trace.blocks.size(); ++i) {
        const TraceBlock& b{trace.blocks[i]};
        emit(strprintf("TRACE absolute %s trial=0 #%02d stamp=%d real=%d real_minus_resume=%d bits=0x%08x log2_T_over_T0=%.6f miner=%s",
                       trace_row->name, i + 1, b.stamp, b.real, b.real - trace.resume, b.bits, b.log2_ratio,
                       b.attacker ? "attacker" : "honest"));
    }
}

/**
 * Diagnostic (f) (MNH_ASERT_TRACE=<file>): the blocks that carry the paired excess of revision 5 over absolute ASERT, for the split rise
 * k = 3 and the cycle (1, 1) at alpha 0.97 with a 1-day pause. 300 trials, CRN: the same needs under both rules. For each of the first 10
 * accepted blocks after the pause: the medians over trials of its real time from the resume, its log2(T / T0), its attacker share, and,
 * under revision 5, the medians of its g and e (the rule's terms, evaluated on its parent).
 */
BOOST_AUTO_TEST_CASE(alpha97_trace_diagnostic)
{
    const char* path{std::getenv("MNH_ASERT_TRACE")};
    if (path == nullptr) return;
    std::ofstream table{path};
    BOOST_REQUIRE(table.good());
    auto emit = [&table](const std::string& line) {
        BOOST_TEST_MESSAGE(line);
        table << line << '\n';
    };
    const size_t K{10};
    const std::vector<Row> rows{GateRows()};
    for (const char* name : {"split rise k=3 alpha=0.97 pause=86400s", "cycle u=1 d=1 alpha=0.97 pause=86400s"}) {
        const auto it{std::find_if(rows.begin(), rows.end(), [name](const Row& r) { return r.name == name; })};
        BOOST_REQUIRE(it != rows.end());
        std::vector<std::vector<double>> real_r(K), real_a(K), log_r(K), log_a(K), att_r(K), att_a(K), g_r(K), e_r(K);
        for (size_t t{0}; t < 300; ++t) {
            Trace tr, ta;
            RunCycleTrial(true, *it, t, false, &tr);
            RunCycleTrial(false, *it, t, false, &ta);
            for (size_t k{0}; k < K; ++k) {
                if (k < tr.blocks.size()) {
                    const TraceBlock& b{tr.blocks[k]};
                    real_r[k].push_back(static_cast<double>(b.real - tr.resume));
                    log_r[k].push_back(b.log2_ratio);
                    att_r[k].push_back(b.attacker ? 1.0 : 0.0);
                    g_r[k].push_back(static_cast<double>(b.g));
                    e_r[k].push_back(static_cast<double>(b.e));
                }
                if (k < ta.blocks.size()) {
                    const TraceBlock& b{ta.blocks[k]};
                    real_a[k].push_back(static_cast<double>(b.real - ta.resume));
                    log_a[k].push_back(b.log2_ratio);
                    att_a[k].push_back(b.attacker ? 1.0 : 0.0);
                }
            }
        }
        const auto med = [](const std::vector<double>& x) { return x.empty() ? 0.0 : Quantile(x, 0.5); };
        const auto share = [](const std::vector<double>& x, auto pred) {
            return x.empty() ? 0.0 : static_cast<double>(std::count_if(x.begin(), x.end(), pred)) / static_cast<double>(x.size());
        };
        for (size_t k{0}; k < K; ++k) {
            emit(strprintf("TRACE97 %s block=%02d n_rel=%d n_abs=%d real_rel=%.0f real_abs=%.0f log2_rel=%.4f log2_abs=%.4f "
                           "attacker_rel=%.2f attacker_abs=%.2f g_rel=%.0f e_rel=%.0f e_pos_rel=%.3f mean_e_rel=%.0f g_zero_rel=%.3f",
                           it->name, k + 1, real_r[k].size(), real_a[k].size(), med(real_r[k]), med(real_a[k]), med(log_r[k]),
                           med(log_a[k]), med(att_r[k]), med(att_a[k]), med(g_r[k]), med(e_r[k]),
                           share(e_r[k], [](double v) { return v > 0; }),
                           e_r[k].empty() ? 0.0 : std::accumulate(e_r[k].begin(), e_r[k].end(), 0.0) / static_cast<double>(e_r[k].size()),
                           share(g_r[k], [](double v) { return v == 0; })));
        }
    }
}

/**
 * Diagnostic (c) (MNH_ASERT_DIAG_C=<file>, optional MNH_ASERT_GATE_SHARD=k/n): the split rises and the cycle (1, 1) at alpha 0.5, 0.9 and
 * 0.97 under revision 5, each paired against its honest baseline with the same pause (300 trials, CRN). The honest remainder mines during
 * the strategy, its blocks stamped max(real time, MTP + 1), as in the gate. Prints the medians with their 95 % intervals, the paired
 * differences, and the timeouts. Only the rule's condition is read from this file: every alpha <= 0.9 row must have UB <= 0.01 on both E and N24.
 */
BOOST_AUTO_TEST_CASE(alpha_split_cycle_diagnostic)
{
    const char* path{std::getenv("MNH_ASERT_DIAG_C")};
    if (path == nullptr) return;
    std::ofstream table{path};
    BOOST_REQUIRE(table.good());
    size_t shard_k{0}, shard_n{1};
    if (const char* sh{std::getenv("MNH_ASERT_GATE_SHARD")}) ParseShard(sh, shard_k, shard_n);
    const size_t trials{300};
    size_t selected{0};
    for (const Row& row : GateRows()) {
        const bool split_or_cycle11{row.strategy.game == Game::SplitRise || (row.strategy.x == 1 && row.strategy.n == 1)};
        if (row.griefing || row.alpha >= 1.0 || !split_or_cycle11) continue;
        if (!InShard(selected++, shard_k, shard_n)) continue;
        std::vector<CycleTrial> rel, base;
        for (size_t t{0}; t < trials; ++t) {
            rel.push_back(RunCycleTrial(true, row, t));
            base.push_back(RunCycleTrial(true, row, t, true));
        }
        const uint64_t seed{Derive(row.id, 0xB007, 0)};
        const PauseVerdict v{JudgePause(rel, base, seed)};
        const Interval e_rel{BootstrapMedian(Column(rel, &CycleTrial::e), seed + 2)};
        const Interval e_base{BootstrapMedian(Column(base, &CycleTrial::e), seed + 3)};
        const Interval n_rel{BootstrapMedian(Column(rel, &CycleTrial::n24), seed + 7)};
        const Interval n_base{BootstrapMedian(Column(base, &CycleTrial::n24), seed + 8)};
        const std::string line{strprintf("DIAGC %s E rel=%s base=%s diff=%s | N24 rel=%s base=%s diff=%s | timeouts rel=%d base=%d | honest_blocks rel=%d | honest_rule_pass=%d",
                                         row.name, Fmt(e_rel), Fmt(e_base), Fmt(v.e_diff), Fmt(n_rel), Fmt(n_base), Fmt(v.n24_diff),
                                         CountTimeouts(rel), CountTimeouts(base), SumHonest(rel), v.pass)};
        BOOST_TEST_MESSAGE(line);
        table << line << '\n';
    }
}

/**
 * Diagnostic (d) (MNH_ASERT_DIAG_D=<file>, optional MNH_ASERT_GATE_SHARD=k/n): the control of diagnostic (c) at alpha 0.9 and 0.97 under
 * revision 5. The control keeps the strategy's schedule and needs (the attacker leaves for the same pause and comes back, the honest remainder
 * mines throughout) but stamps every attacker block honestly, max(real time, MTP + 1). The paired difference strategy minus control is the
 * part of the gain that the stamps alone produce. 300 trials; the two arms share their streams (CRN).
 */
BOOST_AUTO_TEST_CASE(alpha_stamp_control_diagnostic)
{
    const char* path{std::getenv("MNH_ASERT_DIAG_D")};
    if (path == nullptr) return;
    std::ofstream table{path};
    BOOST_REQUIRE(table.good());
    size_t shard_k{0}, shard_n{1};
    if (const char* sh{std::getenv("MNH_ASERT_GATE_SHARD")}) ParseShard(sh, shard_k, shard_n);
    const size_t trials{300};
    size_t selected{0};
    for (const Row& row : GateRows()) {
        const bool split_or_cycle11{row.strategy.game == Game::SplitRise || (row.strategy.x == 1 && row.strategy.n == 1)};
        if (row.griefing || (row.alpha != 0.9 && row.alpha != 0.97) || !split_or_cycle11) continue;
        if (!InShard(selected++, shard_k, shard_n)) continue;
        std::vector<CycleTrial> strat, control;
        for (size_t t{0}; t < trials; ++t) {
            strat.push_back(RunCycleTrial(true, row, t));
            control.push_back(RunCycleTrial(true, row, t, false, nullptr, true));
        }
        const uint64_t seed{Derive(row.id, 0xB007, 0)};
        const Interval e_diff{BootstrapPairedDiff(Column(strat, &CycleTrial::e), Column(control, &CycleTrial::e), seed)};
        const Interval n_diff{BootstrapPairedDiff(Column(strat, &CycleTrial::n24), Column(control, &CycleTrial::n24), seed + 1)};
        const Interval e_strat{BootstrapMedian(Column(strat, &CycleTrial::e), seed + 2)};
        const Interval e_ctrl{BootstrapMedian(Column(control, &CycleTrial::e), seed + 3)};
        const Interval n_strat{BootstrapMedian(Column(strat, &CycleTrial::n24), seed + 4)};
        const Interval n_ctrl{BootstrapMedian(Column(control, &CycleTrial::n24), seed + 5)};
        const std::string line{strprintf("DIAGD %s E strat=%s control=%s diff=%s | N24 strat=%s control=%s diff=%s | timeouts strat=%d control=%d",
                                         row.name, Fmt(e_strat), Fmt(e_ctrl), Fmt(e_diff), Fmt(n_strat), Fmt(n_ctrl), Fmt(n_diff),
                                         CountTimeouts(strat), CountTimeouts(control))};
        BOOST_TEST_MESSAGE(line);
        table << line << std::endl;
    }
}

/**
 * One trial of diagnostic (e): the attacker mines at share alpha from the start of the window, with no pause. With future_stamps, each of
 * its blocks is stamped at the future limit, real time + 7,200 s; otherwise honestly, max(real time, MTP + 1) (the control). The honest
 * racer is the same in both arms, and the arms share their streams (CRN). Returns E of the trial, N24 as in the gate (blocks in
 * [start, start + 24 h) over 144), and the main-chain blocks in [start, start + d days) for d = 1, 3 and 7. truncated marks a window
 * that does not reach 7 days or a race that hit its cap.
 */
struct FutureTrial {
    double e{0};
    double n24{0};
    std::array<double, 3> days{};
    bool truncated{false};
};

FutureTrial RunFutureTrial(bool relative, double alpha, uint64_t id, uint64_t trial, bool future_stamps)
{
    Chain chain{relative, HALF_LIFE};
    std::mt19937_64 rng_h{Derive(id, trial, 0)};
    std::mt19937_64 rng_a{Derive(id, trial, 1)};
    Warmup(chain, rng_h, true);
    const int64_t start{chain.Tip().GetBlockTime()};
    const Schedule flat{};
    const Racer honest{1.0 - alpha, &flat, [](int64_t t, int64_t mtp) { return std::max(t, mtp + 1); }};
    const Racer attacker{alpha, &flat, [future_stamps](int64_t t, int64_t mtp) {
                             return std::max(future_stamps ? t + FUTURE_LIMIT : t, mtp + 1);
                         }};
    std::exponential_distribution<double> exp1{1.0};
    std::vector<int64_t> reals;
    reals.reserve(WINDOW + 1);
    int64_t clock{start}, t_first{0}, t_end{0};
    int64_t mined{0};
    FutureTrial out;
    for (int64_t n{0}; n <= WINDOW; ++n) {
        const double need_h{exp1(rng_h)};
        const double need_a{exp1(rng_a)};
        const Found f{Race(chain, clock + 1, need_h, need_a, honest, attacker)};
        if (f.timeout) {
            out.truncated = true;
            t_end = f.time;
            break;
        }
        chain.Accept(f.stamp, f.time);
        reals.push_back(f.time);
        if (n == 0) {
            t_first = f.time;
        } else {
            ++mined;
        }
        clock = f.time;
        t_end = f.time;
    }
    WalkAccepted(chain, WARM, reals);
    constexpr std::array<int64_t, 3> spans{1, 3, 7};
    for (size_t i{0}; i < spans.size(); ++i) {
        size_t count{0};
        for (const int64_t r : reals) {
            if (r >= start && r < start + spans[i] * DAY) ++count;
        }
        out.days[i] = static_cast<double>(count);
    }
    out.e = static_cast<double>(mined) * SPACING / static_cast<double>(t_end - t_first);
    out.n24 = CountN24(reals, start);
    out.truncated = out.truncated || t_end - start < 7 * DAY;
    return out;
}

/**
 * Diagnostic (e) (MNH_ASERT_DIAG_E=<file>, optional MNH_ASERT_GATE_SHARD=k/n): the future-limit stamp without a pause, at alpha 0.9 and
 * 0.97, under absolute ASERT and under revision 5. Strategy: every attacker block stamped real time + 7,200 s, the attacker mining from the
 * start. Control: the same schedule and streams with honest stamps. The paired difference strategy minus control gives E, N24 (the gate's
 * normalisation, times 144 is the day-1 excess in blocks) and the excess blocks in the first 1, 3 and 7 days. 300 trials, CRN, 95 % paired
 * bootstrap intervals.
 */
BOOST_AUTO_TEST_CASE(future_stamp_diagnostic)
{
    const char* path{std::getenv("MNH_ASERT_DIAG_E")};
    if (path == nullptr) return;
    std::ofstream table{path};
    BOOST_REQUIRE(table.good());
    size_t shard_k{0}, shard_n{1};
    if (const char* sh{std::getenv("MNH_ASERT_GATE_SHARD")}) ParseShard(sh, shard_k, shard_n);
    const size_t trials{300};
    size_t selected{0};
    const auto column{[](const std::vector<FutureTrial>& v, const auto get) {
        std::vector<double> x;
        x.reserve(v.size());
        for (const FutureTrial& t : v) x.push_back(get(t));
        return x;
    }};
    for (const double alpha : {0.9, 0.97}) {
        for (const bool relative : {false, true}) {
            if (!InShard(selected++, shard_k, shard_n)) continue;
            const uint64_t id{Derive(0xE0, static_cast<uint64_t>(alpha * 100 + 0.5), 0)};
            std::vector<FutureTrial> strat, control;
            for (size_t t{0}; t < trials; ++t) {
                strat.push_back(RunFutureTrial(relative, alpha, id, t, true));
                control.push_back(RunFutureTrial(relative, alpha, id, t, false));
            }
            const uint64_t seed{Derive(id, 0xB007, 0)};
            const auto e_of{[](const FutureTrial& t) { return t.e; }};
            const auto n_of{[](const FutureTrial& t) { return t.n24; }};
            const Interval e_diff{BootstrapPairedDiff(column(strat, e_of), column(control, e_of), seed)};
            const Interval n_diff{BootstrapPairedDiff(column(strat, n_of), column(control, n_of), seed + 1)};
            std::array<Interval, 3> day_diff;
            for (size_t i{0}; i < day_diff.size(); ++i) {
                const auto d_of{[i](const FutureTrial& t) { return t.days[i]; }};
                day_diff[i] = BootstrapPairedDiff(column(strat, d_of), column(control, d_of), seed + 10 + i);
            }
            const std::string line{strprintf("DIAGE alpha=%.2f rule=%s E diff=%s | N24 diff=%s | excess_blocks d1=%s d3=%s d7=%s | truncated strat=%d control=%d",
                                             alpha, relative ? "revision5" : "absolute", Fmt(e_diff), Fmt(n_diff), Fmt(day_diff[0]),
                                             Fmt(day_diff[1]), Fmt(day_diff[2]),
                                             static_cast<int>(std::count_if(strat.begin(), strat.end(), [](const FutureTrial& t) { return t.truncated; })),
                                             static_cast<int>(std::count_if(control.begin(), control.end(), [](const FutureTrial& t) { return t.truncated; })))};
            BOOST_TEST_MESSAGE(line);
            table << line << std::endl;
        }
    }
}

/**
 * Trace of split k = 5 at a one-day pause (MNH_ASERT_TRACE=<file>): the first 30 accepted blocks after the pause on trial 0, under
 * revision 5 and under absolute ASERT on the same needs. Columns: stamp, m (own high-water clock), g and e (relative rule), log2(T / T0),
 * real time, miner.
 */
BOOST_AUTO_TEST_CASE(split5_trace_one_day)
{
    const char* path{std::getenv("MNH_ASERT_TRACE")};
    if (path == nullptr) return;
    std::ofstream table{path};
    BOOST_REQUIRE(table.good());
    const std::vector<Row> rows{GateRows()};
    const auto split{std::find_if(rows.begin(), rows.end(), [](const Row& r) {
        return r.name == strprintf("split rise k=5 alpha=%.2f pause=%ds", 1.0, DAY);
    })};
    BOOST_REQUIRE(split != rows.end());
    for (const bool relative : {true, false}) {
        Trace trace;
        RunCycleTrial(relative, *split, 0, false, &trace);
        for (size_t i{0}; i < trace.blocks.size(); ++i) {
            const TraceBlock& b{trace.blocks[i]};
            const std::string line{strprintf("TRACE %s %s trial=0 #%02d stamp=%d m=%d g=%d e=%d log2_T_over_T0=%.6f real=%d real_minus_resume=%d miner=%s",
                                             relative ? "relative" : "absolute", split->name, i + 1, b.stamp, b.m, b.g, b.e, b.log2_ratio,
                                             b.real, b.real - trace.resume, b.attacker ? "attacker" : "honest")};
            BOOST_TEST_MESSAGE(line);
            table << line << '\n';
        }
    }
}

BOOST_AUTO_TEST_CASE(mnh_asert_relative_measure)
{
    const char* path{std::getenv("MNH_ASERT_MEASURE")};
    if (path == nullptr) return;  // the stochastic measurements run on request only
    std::ofstream out{path};
    BOOST_REQUIRE(out.good());
    std::vector<int64_t> half_lives{3600, 7200, 21600, 43200};
    if (const char* only{std::getenv("MNH_ASERT_HALFLIFE")}) half_lives = {ToIntegral<int64_t>(only).value_or(0)};
    uint64_t seeds{1500};
    if (const char* n{std::getenv("MNH_ASERT_SEEDS")}) seeds = ToIntegral<uint64_t>(n).value_or(0);
    for (const bool relative : {true, false}) {
        for (const int64_t h : half_lives) {
            for (uint64_t seed{1}; relative && seed <= seeds; ++seed) {
                RunRecovery(out, relative, h, seed, 10.0, "up");
                RunRecovery(out, relative, h, seed, 0.1, "down");
                RunDrop(out, relative, h, seed);
                for (const int64_t days : {1, 3, 7}) RunPause(out, relative, h, seed, days, false);
                RunSteady(out, relative, h, seed);
                for (const int64_t limit : {FUTURE_LIMIT, int64_t{3600}, int64_t{1800}, int64_t{600}}) {
                    RunForwardDating(out, relative, h, seed, limit);
                }
            }
            for (const int64_t days : {1, 3, 7}) RunPause(out, relative, h, 1, days, true);
            if (!relative) continue;  // the absolute rule is measured for the bursts only
            RunEasing(out, true, h);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()

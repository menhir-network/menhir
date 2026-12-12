// Copyright (c) 2026 The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// MNH-6.3: private-chain timestamp race, measured. Contract: specs/MNH-6.3-impl.md (CTO model #4537, amended #4538); the
// transition table, the controls and the run record are in doc/menhir/selfish-timestamp-race.md.
//
// Two miners: an attacker with share alpha and an honest population with 1 - alpha. Every block is a CBlockIndex on a real
// chain, and every target comes from GetNextWorkRequired: absolute ASERT and revision 5 through their own rule, the 2,016-block
// rule through its Bitcoin branch (ASERT off). Time advances in 1 s steps. At each second every miner's hazard grows by
// share / 600 s * target / anchor, the target being the one of its own candidate's stamp on the tip it mines on; a block is
// found when the hazard reaches an exponential(1) draw from the miner's stream.
//
// Speed: between two events the target of a candidate is constant wherever the consensus rule does not read the candidate's
// stamp: always on absolute ASERT and on the Bitcoin rule (both read the parent only), and on revision 5 while the ease term
// is zero. Race::Step() integrates the hazard of such a run of seconds in closed form; Race::TickSecond() is the per-second
// reference. The unit test batched_engine_matches_per_second_reference runs both on the same seeds.
//
// The default ctest runs the unit tests and the controls at reduced size. The grid runs only with MNH_SELFISH_TRIALS set, the
// full controls only with MNH_SELFISH_CONTROL set (see doc/menhir/selfish-timestamp-race.md for the environment).

#include <arith_uint256.h>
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
#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <fstream>
#include <limits>
#include <source_location>
#include <optional>
#include <random>
#include <sstream>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

constexpr int64_t SPACING{600};
constexpr int64_t FUTURE_LIMIT{7200};
/** The revision 5 clamp C of pow.cpp (ASERT_RELATIVE_CLAMP): the ease term is zero for stamps up to m(P) + C. */
constexpr int64_t RELATIVE_CLAMP{14400};
constexpr int64_t WARM_BLOCKS{2016};
constexpr int64_t SHORT_WINDOW{2016};
constexpr int64_t LONG_WINDOW{20160};
constexpr int64_t INF_TIME{std::numeric_limits<int64_t>::max() / 4};
/** Master seed of the grid when MNH_SELFISH_SEED is unset. */
constexpr uint64_t MASTER_SEED{0x4d4e48};

enum class Rule : uint8_t { kAbsolute, kRelative, kBitcoin, kFixed };
enum class Policy : uint8_t { kNone, kP0, kP1, kP2, kP3, kP4 };
/** Work: the node's fork choice. Length: the control 3 mutant, the same table counted in blocks. */
enum class Metric : uint8_t { kWork, kLength };
/** How a candidate's stamp depends on the second t: floor = max(t, MTP + 1); latest = t + 7,200; constant = MTP + 1. */
enum class StampKind : uint8_t { kFloor, kLatest, kConstant };

const char* RuleName(Rule rule)
{
    constexpr std::array<const char*, 4> names{"absolute", "relative", "bitcoin", "fixed"};
    return names[static_cast<size_t>(rule)];
}

const char* PolicyName(Policy policy)
{
    constexpr std::array<const char*, 6> names{"none", "P0", "P1", "P2", "P3", "P4"};
    return names[static_cast<size_t>(policy)];
}

/** The stamp kind of an attacker candidate. The honest population and P0 use the floor; first is the first private block of a fork. */
StampKind KindOf(Policy policy, bool first)
{
    if (policy == Policy::kP1) return StampKind::kLatest;
    if (policy == Policy::kP2) return StampKind::kConstant;
    if (policy == Policy::kP3) return first ? StampKind::kLatest : StampKind::kConstant;
    if (policy == Policy::kP4) return first ? StampKind::kConstant : StampKind::kLatest;
    return StampKind::kFloor;   // none and P0
}

/** The stamp of a candidate with the given kind at second t, on a tip with median time past mtp. */
int64_t StampAt(StampKind kind, int64_t t, int64_t mtp)
{
    if (kind == StampKind::kLatest) return t + FUTURE_LIMIT;
    if (kind == StampKind::kConstant) return mtp + 1;
    return std::max<int64_t>(t, mtp + 1);   // floor
}

/** The SplitMix64 finaliser. */
uint64_t Mix(uint64_t x)
{
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

/**
 * Key of one miner's stream: a fold of Mix over the fields, in this order: master seed, rule, half-life (s), alpha and gamma in
 * ppm, policy, window (main-chain blocks), trial, miner (0 the honest population, 1 the attacker). The metric is not a field:
 * the control 3 mutant reads the same streams as the grid.
 */
uint64_t StreamKey(uint64_t master, Rule rule, int64_t half_life, int64_t alpha_ppm, int64_t gamma_ppm, Policy policy, int64_t window, uint64_t trial, uint64_t miner)
{
    uint64_t h{master};
    for (const uint64_t field : {uint64_t(rule), uint64_t(half_life), uint64_t(alpha_ppm), uint64_t(gamma_ppm), uint64_t(policy),
                                 uint64_t(window), trial, miner}) {
        h = Mix(h ^ field);
    }
    return h;
}

/** One miner's stream of exponential(1) draws. */
class Stream
{
public:
    explicit Stream(uint64_t key) : m_rng{key} {}

    /** -log(U) with U uniform on (0, 1]: 53 bits of the engine per draw. */
    double Exp1()
    {
        const double u{(static_cast<double>(m_rng() >> 11) + 1.0) * 0x1.0p-53};
        return -std::log(u);
    }

private:
    std::mt19937_64 m_rng;
};

/**
 * The consensus parameters of a rule: Menhir main with the half-life of the cell; ASERT off for the Bitcoin rule and for the
 * fixed-difficulty control (kFixed: the Bitcoin rule with fPowNoRetargeting, so the target never leaves the anchor's).
 */
Consensus::Params MakeParams(Rule rule, int64_t half_life)
{
    Consensus::Params params{CChainParams::Main()->GetConsensus()};
    params.nAsertHalfLife = rule == Rule::kBitcoin || rule == Rule::kFixed ? 0 : half_life;
    params.fAsertRelative = rule == Rule::kRelative;
    params.fPowNoRetargeting = rule == Rule::kFixed;
    return params;
}

/**
 * One trial. The public chain ends at pub: the honest population's tip. The attacker's branch priv runs from the fork point on;
 * when a race is on, its prefix up to race_tip is published and the honest population splits by gamma between pub and race_tip.
 * Table() and the Apply functions are the transition table of the contract; the clocks are the hazard of each miner.
 */
class Race
{
public:
    /** Counts over one measurement window (the main-chain blocks after the warm-up). */
    struct Window {
        int64_t main_blocks{0};
        int64_t attacker_main_blocks{0};
        int64_t orphans{0};
        int64_t elapsed_s{0};
        int64_t honest_stamps_bound{0};
        int64_t honest_blocks{0};

        bool operator==(const Window&) const = default;
    };

    /** One miner's hazard: the tip it mines on (nullptr: inactive), its share, the hazard accumulated since the last block or tip
     *  change, the draw that it must reach, its rate per second and the last second up to which that rate is constant. */
    struct Clock {
        const CBlockIndex* tip{nullptr};
        double share{0};
        double acc{0};
        double need{0};
        double rate{0};
        int64_t horizon{0};
        int64_t mtp{0};
    };

    Race(const Consensus::Params& params, Metric metric, double alpha, double gamma, Policy policy, uint64_t honest_key, uint64_t attacker_key)
        : m_params{params},
          m_metric{metric},
          m_alpha{alpha},
          m_gamma{gamma},
          m_policy{policy},
          m_honest_rng{honest_key},
          m_attacker_rng{attacker_key}
    {
        // The anchor is the genesis block, calibrated at powLimit >> 20 as in the revision 5 measurements of MNH-6.1.
        arith_uint256 calibration{UintToArith256(m_params.powLimit)};
        calibration >>= 20;
        const uint32_t bits{calibration.GetCompact()};
        arith_uint256 anchor;
        anchor.SetCompact(bits);
        m_anchor = anchor.getdouble();
        CBlockIndex& genesis{m_index.emplace_back()};
        genesis.nHeight = 0;
        genesis.nTime = 0;
        genesis.nBits = bits;
        genesis.nChainWork = GetBlockProof(genesis);
        SetHighWaterClock(genesis);
        genesis.BuildSkip();
        m_pub = &genesis;
    }

    /** true: the per-second reference (TickSecond); false: the batched engine (Step), the default. */
    void SetPerSecond(bool per_second) { m_per_second = per_second; }

    /** Records one line per block event of the window (MNH_SELFISH_TRACE): see Record(). */
    void SetTracing(bool tracing) { m_trace_on = tracing; }
    const std::vector<std::string>& Trace() const { return m_trace; }

    // ---- state -------------------------------------------------------------------------------------------------------

    void SetNow(int64_t now) { m_now = now; }
    CBlockIndex& Public() const { return *m_pub; }
    const std::vector<CBlockIndex*>& Private() const { return m_priv; }
    bool InRace() const { return m_race_tip != nullptr; }
    const CBlockIndex* RaceTip() const { return m_race_tip; }
    const Clock& HonestPubClock() const { return m_honest_pub; }
    const Clock& HonestRaceClock() const { return m_honest_race; }
    int64_t HonestBlocks() const { return m_honest_blocks; }
    int64_t HonestBound() const { return m_honest_bound; }

    /** The attacker's tip: the tip of its branch, or the public tip when it has none. */
    CBlockIndex* AttackerTip() const { return m_priv.empty() ? m_pub : m_priv.back(); }

    /** The score of a chain: its cumulative work (the node's nChainWork), or its height under the control 3 mutant. */
    arith_uint256 Score(const CBlockIndex& block) const
    {
        if (m_metric == Metric::kWork) return block.nChainWork;
        return arith_uint256{static_cast<uint64_t>(block.nHeight)};
    }

    /** The table's h: the score of one block at the tip. */
    arith_uint256 Increment(const CBlockIndex& tip) const { return Score(tip) - Score(*tip.pprev); }

    /** Fork choice between two tips: 1 when a is preferred, -1 when b is, 0 on a tie (the race). */
    int Compare(const CBlockIndex& a, const CBlockIndex& b) const
    {
        const arith_uint256 sa{Score(a)};
        const arith_uint256 sb{Score(b)};
        if (sa > sb) return 1;
        if (sb > sa) return -1;
        return 0;
    }

    // ---- stamps and targets ------------------------------------------------------------------------------------------

    /** The honest stamp on tip, mined now: real time, or MTP + 1 when that is later. */
    int64_t HonestStamp(const CBlockIndex& tip) const { return StampAt(StampKind::kFloor, m_now, tip.GetMedianTimePast()); }

    /**
     * The attacker's candidate stamp on tip, mined now, under its policy. P0 (and the control without withholding) is the honest
     * stamp; P1 the latest valid stamp, mining time + 7,200; P2 the earliest, MTP + 1; P3 is P1 and P4 is P2 for the first private
     * block of a fork (first = true), the reverse afterwards.
     */
    int64_t AttackerStamp(const CBlockIndex& tip, bool first) const { return StampAt(KindOf(m_policy, first), m_now, tip.GetMedianTimePast()); }

    /** nBits of a block stamped stamp on parent, through GetNextWorkRequired. */
    uint32_t BitsFor(const CBlockIndex& parent, int64_t stamp) const
    {
        CBlockHeader header{};
        header.nTime = static_cast<uint32_t>(stamp);
        return GetNextWorkRequired(&parent, &header, m_params);
    }

    /** The attacker's candidate target at this second, from its own stamp on its tip. */
    uint32_t AttackerBits() const
    {
        const CBlockIndex& tip{*AttackerTip()};
        return BitsFor(tip, AttackerStamp(tip, m_priv.empty()));
    }

    /** Target over the anchor's target: the hazard of a share-1 miner is this / 600 s. */
    double Ratio(uint32_t bits) const
    {
        arith_uint256 target;
        target.SetCompact(bits);
        return target.getdouble() / m_anchor;
    }

    // ---- chain -------------------------------------------------------------------------------------------------------

    /** A block of the trial on parent. The caller decides when it is published. */
    CBlockIndex* Extend(CBlockIndex& parent, int64_t stamp, uint32_t bits, bool attacker)
    {
        CBlockIndex& block{m_index.emplace_back()};
        block.pprev = &parent;
        block.nHeight = parent.nHeight + 1;
        block.nTime = static_cast<uint32_t>(stamp);
        block.nBits = bits;
        block.nChainWork = parent.nChainWork + GetBlockProof(block);
        SetHighWaterClock(block);
        block.BuildSkip();
        m_created.push_back(&block);
        if (attacker) m_attacker_blocks.insert(&block);
        return &block;
    }

    /**
     * Publication at real time m_now. Each block's stamp is above the MTP of its own chain and at most FUTURE_LIMIT ahead of now.
     * Asserted, never clamped: a violation throws NonFatalCheckError.
     */
    void PublishPrefix(const std::vector<CBlockIndex*>& blocks) const
    {
        // Explicit throws, not CHECK_NONFATAL: a debug build (G_ABORT_ON_FAILED_ASSUME) aborts on the latter.
        for (const CBlockIndex* block : blocks) {
            const int64_t stamp{block->GetBlockTime()};
            if (stamp < block->pprev->GetMedianTimePast() + 1) {
                throw NonFatalCheckError{"publication: stamp not above the MTP of its own chain", std::source_location::current()};
            }
            if (stamp > m_now + FUTURE_LIMIT) {
                throw NonFatalCheckError{"publication: stamp beyond real time + 7,200", std::source_location::current()};
            }
        }
    }

    // ---- transitions -------------------------------------------------------------------------------------------------

    /**
     * T2 to T6: an honest block has just extended the public tip while a private branch exists. D = private - public since the
     * fork point, and h = one block at the public tip's target, both in the metric; evaluated after the honest block.
     */
    void Table()
    {
        m_race_tip = nullptr;                                       // T2 to T6 end the race or start a new one below
        const arith_uint256 pub{Score(*m_pub)};
        const arith_uint256 priv{Score(*m_priv.back())};
        const arith_uint256 h{Increment(*m_pub)};
        if (priv > pub + h) {                                       // T2: D > h
            size_t i{0};
            while (Score(*m_priv[i]) < pub) ++i;                    // the shortest prefix with work >= the public chain's
            PublishPrefix(std::vector<CBlockIndex*>(m_priv.begin(), m_priv.begin() + i + 1));
            if (Score(*m_priv[i]) > pub) {                          // strictly greater: every honest miner switches
                m_pub = m_priv[i];
                m_priv.erase(m_priv.begin(), m_priv.begin() + i + 1);
            } else {                                                // equal: gamma race, the rest stays withheld
                m_race_tip = m_priv[i];
            }
        } else if (priv > pub) {                                    // T3: 0 < D <= h
            PublishPrefix(m_priv);
            m_pub = m_priv.back();
            m_priv.clear();
        } else if (priv == pub) {                                   // T4: D = 0, gamma race on the whole branch
            PublishPrefix(m_priv);
            m_race_tip = m_priv.back();
        } else {                                                    // T6: D < 0, the private branch is abandoned
            m_priv.clear();
        }
    }

    /**
     * An honest block on the public tip. In a tie (T5: no withheld suffix) the honest branch wins and the attacker's is orphaned.
     * Otherwise the attacker's branch, with its withheld suffix, is still ahead of the new public tip: the table decides, one
     * block released per honest block while the lead is above two (T2), or the whole branch published at lead two (T3).
     * T7 when no private branch exists.
     */
    void ApplyHonestOnPub(CBlockIndex& block)
    {
        if (InRace() && m_race_tip == m_priv.back()) {
            m_pub = &block;
            m_priv.clear();
            m_race_tip = nullptr;
            return;
        }
        m_pub = &block;
        if (!m_priv.empty()) Table();
    }

    /**
     * An honest block on the attacker's published tip, during a race (T5, gamma). In a tie it extends the whole attacker branch.
     * With a withheld suffix it is an honest block on a public tip of the attacker's branch: the table decides, as above.
     */
    void ApplyHonestOnRaceTip(CBlockIndex& block)
    {
        if (m_race_tip == m_priv.back()) {
            m_pub = &block;
            m_priv.clear();
            m_race_tip = nullptr;
            return;
        }
        m_pub = &block;
        Table();
    }

    /**
     * An attacker block on its tip. T1: withheld. In a tie (T5: no withheld suffix) the attacker's branch wins and is published
     * whole. With a withheld suffix the lead only grows, so the block is withheld as well.
     */
    void ApplyAttacker(CBlockIndex& block)
    {
        if (m_policy == Policy::kNone) {                            // control 1: no withholding
            PublishPrefix({&block});
            m_pub = &block;
            return;
        }
        if (InRace() && m_race_tip == m_priv.back()) {              // T5: the attacker publishes its whole branch
            m_priv.push_back(&block);
            PublishPrefix(m_priv);
            m_pub = &block;
            m_priv.clear();
            m_race_tip = nullptr;
            return;
        }
        m_priv.push_back(&block);                                   // T1: withheld
    }

    // ---- mining ------------------------------------------------------------------------------------------------------

    /** An honest block on parent, mined now and published at once. */
    CBlockIndex& MineHonest(CBlockIndex& parent)
    {
        const int64_t stamp{HonestStamp(parent)};
        CBlockIndex& block{*Extend(parent, stamp, BitsFor(parent, stamp), false)};
        PublishPrefix({&block});
        ++m_honest_blocks;
        if (stamp > m_now) ++m_honest_bound;
        return block;
    }

    /** The attacker's block on its tip, mined now under its policy. */
    CBlockIndex& MineAttacker()
    {
        CBlockIndex& tip{*AttackerTip()};
        const int64_t stamp{AttackerStamp(tip, m_priv.empty())};
        return *Extend(tip, stamp, BitsFor(tip, stamp), true);
    }

    // ---- hazard clocks -----------------------------------------------------------------------------------------------

    /** The due clock of a and b that crossed its draw first (see FireDue); nullptr when neither is due. */
    static Clock* Earliest(Clock* a, Clock* b)
    {
        if (a == nullptr || !Due(*a)) return b != nullptr && Due(*b) ? b : nullptr;
        if (b == nullptr || !Due(*b)) return a;
        return (a->acc - a->need) / a->rate >= (b->acc - b->need) / b->rate ? a : b;
    }

    /** Sets the tips and shares of the three clocks, and the rate and horizon of each active one for the second m_now + 1. */
    void Sync()
    {
        const bool race{InRace()};
        Refresh(m_honest_pub, m_pub, race ? (1 - m_alpha) * (1 - m_gamma) : 1 - m_alpha, m_honest_rng);
        Refresh(m_honest_race, race ? m_race_tip : nullptr, (1 - m_alpha) * m_gamma, m_honest_rng);
        Refresh(m_attacker, AttackerTip(), m_alpha, m_attacker_rng);
        for (Clock* c : Clocks()) {
            if (Active(*c)) Recompute(*c, c == &m_attacker);
        }
    }

    /** The per-second reference: one second of hazard for each active clock, then the blocks that the hazard reaches. */
    void TickSecond()
    {
        Sync();
        for (Clock* c : Clocks()) {
            if (Active(*c)) c->acc += c->rate;
        }
        ++m_now;
        while (FireDue()) {}
    }

    /**
     * The batched engine: the hazard of the next run of seconds with a constant rate is summed in closed form, up to the first
     * block of any clock or the end of the run, whichever is earlier. The same seconds as TickSecond, one call per event.
     */
    void Step()
    {
        Sync();
        if (FireDue()) return;
        int64_t horizon{INF_TIME};
        int64_t cross{INF_TIME};
        for (Clock* c : Clocks()) {
            if (!Active(*c)) continue;
            horizon = std::min(horizon, c->horizon);
            const double steps{std::ceil((c->need - c->acc) / c->rate)};
            cross = std::min(cross, m_now + static_cast<int64_t>(std::max(steps, 1.0)));
        }
        if (cross <= horizon) {
            Advance(cross);
            FireDue();           // the clock that reached its draw, in the order of TickSecond
        } else {
            Advance(horizon);
        }
    }

    /**
     * Warm-up of 2,016 honest blocks, then the window of the given number of main-chain blocks. The withheld branch at the end of
     * the window is not counted (neither main nor orphan).
     */
    Window Run(int64_t window)
    {
        const double alpha{m_alpha};
        m_alpha = 0;
        while (m_pub->nHeight < WARM_BLOCKS) Next();
        m_alpha = alpha;
        const int64_t start_height{m_pub->nHeight};
        m_trace_start = start_height;
        m_tracing = m_trace_on;
        const int64_t start_time{m_now};
        const size_t start_created{m_created.size()};
        const int64_t start_honest{m_honest_blocks};
        const int64_t start_bound{m_honest_bound};
        while (m_pub->nHeight < start_height + window) Next();

        Window w;
        w.main_blocks = m_pub->nHeight - start_height;
        std::unordered_set<const CBlockIndex*> main;
        for (const CBlockIndex* b{m_pub}; b->nHeight > start_height; b = b->pprev) {
            main.insert(b);
            if (m_attacker_blocks.count(b)) ++w.attacker_main_blocks;
        }
        for (size_t i{start_created}; i < m_created.size(); ++i) {
            const CBlockIndex* b{m_created[i]};
            if (main.count(b) == 0 && std::find(m_priv.begin(), m_priv.end(), b) == m_priv.end()) ++w.orphans;
        }
        w.elapsed_s = m_now - start_time;
        w.honest_stamps_bound = m_honest_bound - start_bound;
        w.honest_blocks = m_honest_blocks - start_honest;
        return w;
    }

private:
    void Next()
    {
        if (m_per_second) {
            TickSecond();
        } else {
            Step();
        }
    }

    std::array<Clock*, 3> Clocks() { return {&m_honest_pub, &m_honest_race, &m_attacker}; }

    static bool Active(const Clock& c) { return c.tip != nullptr && c.share > 0; }
    static bool Due(const Clock& c) { return Active(c) && c.acc >= c.need; }

    /** The clock of the given miner restarts when its tip or its share changes: a new draw from the miner's stream. */
    static void Refresh(Clock& c, const CBlockIndex* tip, double share, Stream& rng)
    {
        if (tip == nullptr) share = 0;
        if (c.tip == tip && c.share == share) return;
        if (c.tip != tip) c.mtp = tip ? tip->GetMedianTimePast() : 0;
        c.tip = tip;
        c.share = share;
        c.acc = 0;
        c.need = tip ? rng.Exp1() : 0;
    }

    /** The rate of a clock for the second m_now + 1, and the last second up to which that rate stays the same. */
    void Recompute(Clock& c, bool attacker)
    {
        const int64_t t{m_now + 1};
        const StampKind kind{attacker ? KindOf(m_policy, m_priv.empty()) : StampKind::kFloor};
        c.rate = c.share / SPACING * Ratio(BitsFor(*c.tip, StampAt(kind, t, c.mtp)));
        c.horizon = ConstantUntil(*c.tip, kind, t);
    }

    /**
     * The last second, from t on, for which a candidate of this kind on tip has the same target. Absolute ASERT and the Bitcoin
     * rule read the parent only; revision 5 reads the candidate's stamp only through the ease term, which is zero up to m(P) + C.
     */
    int64_t ConstantUntil(const CBlockIndex& tip, StampKind kind, int64_t t) const
    {
        if (!m_params.fAsertRelative) return INF_TIME;
        const int64_t limit{static_cast<int64_t>(tip.GetBlockTimeMax()) + RELATIVE_CLAMP};
        if (kind == StampKind::kConstant) return INF_TIME;
        if (kind == StampKind::kLatest) return t + FUTURE_LIMIT <= limit ? limit - FUTURE_LIMIT : t;
        return t <= limit ? limit : t;   // floor
    }

    /**
     * Fires the clock whose hazard has reached its draw first. Clocks due in the same second are ordered by when they crossed:
     * the one with the larger overshoot in seconds, (acc - need) / rate, crossed earlier in that second.
     */
    bool FireDue()
    {
        Clock* first{nullptr};
        for (Clock* c : Clocks()) first = Earliest(first, c);
        if (first == nullptr) return false;
        Fire(*first);
        Sync();
        return true;
    }

    void Fire(Clock& c)
    {
        c.acc = 0;
        c.tip = nullptr;   // Sync draws the next hazard of this miner
        if (&c == &m_honest_pub) {
            ApplyHonestOnPub(MineHonest(*m_pub));
            if (m_tracing) Record('P');
        } else if (&c == &m_honest_race) {
            ApplyHonestOnRaceTip(MineHonest(*m_race_tip));
            if (m_tracing) Record('Q');
        } else {
            ApplyAttacker(MineAttacker());
            if (m_tracing) Record('A');
        }
    }

    /**
     * One trace line after a block event: the event (A attacker block, P honest block on the public tip, Q honest block on the
     * race tip), the attacker's unpublished blocks, the tie flag (state 0'), and while no private branch is held, the attacker
     * and honest blocks of the main chain since the trace start (-1 otherwise).
     */
    void Record(char event)
    {
        int64_t lead{static_cast<int64_t>(m_priv.size())};
        bool tie{false};
        if (InRace()) {
            lead = m_priv.end() - std::find(m_priv.begin(), m_priv.end(), m_race_tip) - 1;
            tie = lead == 0;
        }
        int64_t attacker_main{-1};
        int64_t honest_main{-1};
        if (m_priv.empty()) {
            attacker_main = 0;
            honest_main = 0;
            for (const CBlockIndex* b{m_pub}; b->nHeight > m_trace_start; b = b->pprev) {
                if (m_attacker_blocks.count(b)) ++attacker_main; else ++honest_main;
            }
        }
        m_trace.push_back(strprintf("%c %d %d %d %d", event, lead, tie ? 1 : 0, attacker_main, honest_main));
    }

    /** Moves the clock to second until: the hazard of each active clock grows by its rate over the seconds passed. */
    void Advance(int64_t until)
    {
        const double seconds{static_cast<double>(until - m_now)};
        for (Clock* c : Clocks()) {
            if (Active(*c)) c->acc += c->rate * seconds;
        }
        m_now = until;
    }

    Consensus::Params m_params;
    Metric m_metric;
    double m_alpha;
    double m_gamma;
    Policy m_policy;
    double m_anchor{0};
    int64_t m_now{0};
    bool m_per_second{false};
    std::deque<CBlockIndex> m_index;
    std::vector<CBlockIndex*> m_created;
    std::unordered_set<const CBlockIndex*> m_attacker_blocks;
    CBlockIndex* m_pub{nullptr};
    std::vector<CBlockIndex*> m_priv;
    CBlockIndex* m_race_tip{nullptr};
    Clock m_honest_pub;
    Clock m_honest_race;
    Clock m_attacker;
    Stream m_honest_rng;
    Stream m_attacker_rng;
    int64_t m_honest_blocks{0};
    int64_t m_honest_bound{0};
    bool m_trace_on{false};   // requested by SetTracing
    bool m_tracing{false};    // recording: from the window's first block on (not the warm-up)
    int64_t m_trace_start{0};
    std::vector<std::string> m_trace;
};


/** One cell: rule and half-life, alpha, gamma, policy and window (main-chain blocks after the warm-up). */
struct Cell {
    Rule rule;
    int64_t half_life;
    double alpha;
    double gamma;
    Policy policy;
    int64_t window;
};

constexpr std::array<double, 7> GRID_ALPHA{0.10, 0.20, 0.25, 0.30, 1.0 / 3.0, 0.40, 0.45};
constexpr std::array<double, 3> GRID_GAMMA{0.0, 0.5, 1.0};
constexpr std::array<std::pair<Rule, int64_t>, 5> GRID_RULES{{{Rule::kAbsolute, 7200}, {Rule::kAbsolute, 43200},
                                                             {Rule::kRelative, 7200}, {Rule::kRelative, 43200}, {Rule::kBitcoin, 0}}};
constexpr std::array<Policy, 5> GRID_POLICIES{{Policy::kP0, Policy::kP1, Policy::kP2, Policy::kP3, Policy::kP4}};
constexpr std::array<int64_t, 2> GRID_WINDOWS{{SHORT_WINDOW, LONG_WINDOW}};

/** The contract's grid: 5 rule and half-life pairs x 7 alphas x 3 gammas x 5 policies x 2 windows = 1,050 cells. */
std::vector<Cell> GridCells()
{
    std::vector<Cell> cells;
    for (const auto& [rule, half_life] : GRID_RULES)
        for (const double alpha : GRID_ALPHA)
            for (const double gamma : GRID_GAMMA)
                for (const Policy policy : GRID_POLICIES)
                    for (const int64_t window : GRID_WINDOWS) cells.push_back({rule, half_life, alpha, gamma, policy, window});
    return cells;
}

/**
 * The controls. 1: no withholding (policy none) on every rule, alpha, gamma and window. 2: P0 under the Bitcoin rule (the
 * Eyal and Sirer closed form). 3: the length mutant on absolute ASERT, 2 h, alpha 0.30, gamma 0.5, long window, P0 and P1
 * (run with the length metric). 4: the Bitcoin rule under P0 to P4 (L = 0 within the interval).
 */
std::vector<Cell> ControlCells(int64_t control)
{
    std::vector<Cell> cells;
    switch (control) {
    case 1:
        for (const auto& [rule, half_life] : GRID_RULES)
            for (const double alpha : GRID_ALPHA)
                for (const double gamma : GRID_GAMMA)
                    for (const int64_t window : GRID_WINDOWS) cells.push_back({rule, half_life, alpha, gamma, Policy::kNone, window});
        break;
    case 2:
    case 4:
        for (const Policy policy : GRID_POLICIES) {
            if (control == 2 && policy != Policy::kP0) continue;
            for (const double alpha : GRID_ALPHA)
                for (const double gamma : GRID_GAMMA)
                    for (const int64_t window : GRID_WINDOWS) {
                        cells.push_back({control == 2 ? Rule::kFixed : Rule::kBitcoin, 0, alpha, gamma, policy, window});
                    }
        }
        break;
    case 3:
        cells.push_back({Rule::kAbsolute, 7200, 0.30, 0.5, Policy::kP0, LONG_WINDOW});
        cells.push_back({Rule::kAbsolute, 7200, 0.30, 0.5, Policy::kP1, LONG_WINDOW});
        break;
    }
    return cells;
}

/** One trial of one cell: both miners' streams are keyed by the cell and the trial. */
Race::Window RunTrial(const Cell& cell, Metric metric, uint64_t master, uint64_t trial, bool per_second = false,
                      std::vector<std::string>* trace = nullptr)
{
    const int64_t alpha_ppm{std::llround(cell.alpha * 1e6)};
    const int64_t gamma_ppm{std::llround(cell.gamma * 1e6)};
    Race race{MakeParams(cell.rule, cell.half_life), metric, cell.alpha, cell.gamma, cell.policy,
              StreamKey(master, cell.rule, cell.half_life, alpha_ppm, gamma_ppm, cell.policy, cell.window, trial, 0),
              StreamKey(master, cell.rule, cell.half_life, alpha_ppm, gamma_ppm, cell.policy, cell.window, trial, 1)};
    race.SetPerSecond(per_second);
    race.SetTracing(trace != nullptr);
    const Race::Window w{race.Run(cell.window)};
    if (trace != nullptr) *trace = race.Trace();
    return w;
}

/** The CSV header of the contract: the comment line with the master seed, then the column names. */
std::string CsvHeader(uint64_t master)
{
    return strprintf("# mnh-selfish-race v1 seed=%u\n", master) +
           "rule,half_life,alpha,gamma,policy,window,trial,main_blocks,attacker_main_blocks,orphans,elapsed_s,honest_stamps_bound,honest_blocks\n";
}

void RunCells(std::ostream& out, const std::vector<Cell>& cells, Metric metric, uint64_t master, uint64_t first, uint64_t trials)
{
    for (const Cell& cell : cells) {
        for (uint64_t trial{first}; trial < first + trials; ++trial) {
            const Race::Window w{RunTrial(cell, metric, master, trial)};
            out << strprintf("%s,%d,%.6f,%.2f,%s,%d,%d,%d,%d,%d,%d,%d,%d\n", RuleName(cell.rule), cell.half_life, cell.alpha,
                             cell.gamma, PolicyName(cell.policy), cell.window, trial, w.main_blocks, w.attacker_main_blocks,
                             w.orphans, w.elapsed_s, w.honest_stamps_bound, w.honest_blocks)
                << std::flush;
        }
    }
}

std::optional<int64_t> EnvInt(const char* name)
{
    const char* value{std::getenv(name)};
    if (value == nullptr) return std::nullopt;
    return ToIntegral<int64_t>(value);
}

std::string EnvString(const char* name, const char* fallback)
{
    const char* value{std::getenv(name)};
    return value != nullptr ? std::string{value} : std::string{fallback};
}

/**
 * A double of a cell key or of MNH_SELFISH_TRACE_ALPHA/MNH_SELFISH_TRACE_GAMMA, parsed in the classic locale (MNH-6.3.1:
 * no std::stod). A string that is not exactly one number throws with the name of the variable instead of reading 0.
 */
double NamedDouble(const std::string& text, const char* name)
{
    bool complete{false};
    const double value{ParseClassicDouble(text, &complete)};
    if (!complete) throw std::runtime_error{strprintf("%s does not parse as one number: '%s'", name, text)};
    return value;
}

/** The integer field of a cell key: ToIntegral (MNH-6.3.1: no std::stoll), throwing with the name of the field. */
int64_t NamedInt(const std::string& text, const char* name)
{
    const auto value{ToIntegral<int64_t>(text)};
    if (!value) throw std::runtime_error{strprintf("%s does not parse as an integer: '%s'", name, text)};
    return *value;
}

/**
 * Diagnostic selection of round 4 (CTO #4668). only = "rule,half_life,alpha,gamma,policy" keeps the cells with those values
 * (alpha and gamma to ppm); length replaces the window (main-chain blocks) of the kept cells. Empty and unset are no-ops.
 */
bool CellIs(const Cell& c, const std::string& only)
{
    std::istringstream in{only};
    std::string rule, half_life, alpha, gamma, policy;
    std::getline(in, rule, ',');
    std::getline(in, half_life, ',');
    std::getline(in, alpha, ',');
    std::getline(in, gamma, ',');
    std::getline(in, policy, ',');
    return rule == RuleName(c.rule) && NamedInt(half_life, "MNH_SELFISH_ONLY half_life") == c.half_life
        && std::llround(NamedDouble(alpha, "MNH_SELFISH_ONLY alpha") * 1e6) == std::llround(c.alpha * 1e6)
        && std::llround(NamedDouble(gamma, "MNH_SELFISH_ONLY gamma") * 1e6) == std::llround(c.gamma * 1e6)
        && policy == PolicyName(c.policy);
}

std::vector<Cell> DiagnosticCells(std::vector<Cell> cells, const std::string& only, std::optional<int64_t> length)
{
    if (!only.empty()) std::erase_if(cells, [&](const Cell& c) { return !CellIs(c, only); });
    if (length) {
        for (Cell& c : cells) c.window = *length;
    }
    return cells;
}

/** MNH_SELFISH_CELLS=k/n keeps the cells whose index is k mod n (k < n): the shards of the grid runs. */
std::vector<Cell> Shard(std::vector<Cell> cells)
{
    const char* spec{std::getenv("MNH_SELFISH_CELLS")};
    if (spec == nullptr) return cells;
    const std::string s{spec};
    const auto slash{s.find('/')};
    const auto k{ToIntegral<size_t>(s.substr(0, slash))};
    const auto n{ToIntegral<size_t>(s.substr(slash + 1))};   // no '/': the parse of the whole value, and k < n then fails
    BOOST_REQUIRE(k && n && *n > 0 && *k < *n);
    std::vector<Cell> kept;
    for (size_t i{0}; i < cells.size(); ++i) {
        if (i % *n == *k) kept.push_back(cells[i]);
    }
    return kept;
}

} // namespace

BOOST_AUTO_TEST_SUITE(mnh_selfish_race_tests)

namespace {

/** A block with the given stamp and nBits on parent; the default nBits of the calibration gives one unit of work. */
CBlockIndex& Block(Race& race, CBlockIndex& parent, int64_t stamp, uint32_t bits, bool attacker = false)
{
    return *race.Extend(parent, stamp, bits, attacker);
}

/** nBits of parent's target times num / den: work is den / num times that of parent's block. */
uint32_t Scaled(const CBlockIndex& parent, uint64_t num, uint64_t den)
{
    arith_uint256 target;
    target.SetCompact(parent.nBits);
    target = target * arith_uint256{num};
    target = target / arith_uint256{den};
    return target.GetCompact();
}

} // namespace

// T1: an attacker block is withheld: the private branch grows, the public tip does not move.
BOOST_AUTO_TEST_CASE(transition_t1_withholds)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    race.ApplyAttacker(Block(race, g, 900, g.nBits, true));
    BOOST_CHECK_EQUAL(race.Private().size(), 1U);
    BOOST_CHECK(&race.Public() == &g);
    BOOST_CHECK(!race.InRace());
}

// T2, strictly greater: the shortest prefix that exceeds the public work is published, the honest miners switch to it and
// the withheld suffix stays on top of it.
BOOST_AUTO_TEST_CASE(transition_t2_strict_partial_publication)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& a1{Block(race, g, 900, Scaled(g, 1, 2), true)};   // work 2 units
    CBlockIndex& a2{Block(race, a1, 1500, g.nBits, true)};         // work 1 unit
    race.ApplyAttacker(a1);
    race.ApplyAttacker(a2);
    CBlockIndex& h1{Block(race, g, 1000, g.nBits)};                // one unit of honest work
    race.ApplyHonestOnPub(h1);
    BOOST_CHECK(&race.Public() == &a1);
    BOOST_CHECK_EQUAL(race.Private().size(), 1U);
    BOOST_CHECK(race.Private()[0] == &a2);
    BOOST_CHECK(!race.InRace());
}

// T2, equal: the prefix that matches the public work is published and the gamma race starts; the rest stays withheld.
BOOST_AUTO_TEST_CASE(transition_t2_equal_starts_race)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& a1{Block(race, g, 900, g.nBits, true)};
    CBlockIndex& a2{Block(race, a1, 1500, g.nBits, true)};
    CBlockIndex& a3{Block(race, a2, 2100, g.nBits, true)};
    race.ApplyAttacker(a1);
    race.ApplyAttacker(a2);
    race.ApplyAttacker(a3);
    CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
    race.ApplyHonestOnPub(h1);
    BOOST_CHECK(&race.Public() == &h1);
    BOOST_CHECK(race.InRace());
    BOOST_CHECK(race.RaceTip() == &a1);
    BOOST_CHECK_EQUAL(race.Private().size(), 3U);
}

// T3: 0 < D <= h: the whole private branch is published and the honest miners switch to it.
BOOST_AUTO_TEST_CASE(transition_t3_publishes_whole_branch)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& a1{Block(race, g, 900, g.nBits, true)};
    CBlockIndex& a2{Block(race, a1, 1500, g.nBits, true)};
    race.ApplyAttacker(a1);
    race.ApplyAttacker(a2);
    CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
    race.ApplyHonestOnPub(h1);
    BOOST_CHECK(&race.Public() == &a2);
    BOOST_CHECK(race.Private().empty());
    BOOST_CHECK(!race.InRace());
}

// T4: D = 0 exactly: the whole private branch is published and the gamma race starts on its tip.
BOOST_AUTO_TEST_CASE(transition_t4_tie_starts_race)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& a1{Block(race, g, 900, g.nBits, true)};
    race.ApplyAttacker(a1);
    CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
    race.ApplyHonestOnPub(h1);
    BOOST_CHECK(&race.Public() == &h1);
    BOOST_CHECK(race.InRace());
    BOOST_CHECK(race.RaceTip() == &a1);
}

// T5, the attacker finds a block during the race: its branch wins.
BOOST_AUTO_TEST_CASE(transition_t5_attacker_wins_race)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& a1{Block(race, g, 900, g.nBits, true)};
    race.ApplyAttacker(a1);
    CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
    race.ApplyHonestOnPub(h1);
    CBlockIndex& a2{Block(race, *race.AttackerTip(), 1100, g.nBits, true)};
    race.ApplyAttacker(a2);
    BOOST_CHECK(&race.Public() == &a2);
    BOOST_CHECK(race.Private().empty());
    BOOST_CHECK(!race.InRace());
}

// T5, an honest block on the attacker's published tip, with no withheld suffix: the attacker's branch wins with that block.
BOOST_AUTO_TEST_CASE(transition_t5_honest_on_attacker_tip)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& a1{Block(race, g, 900, g.nBits, true)};
    race.ApplyAttacker(a1);
    CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
    race.ApplyHonestOnPub(h1);
    CBlockIndex& h2{Block(race, a1, 1100, g.nBits)};
    race.ApplyHonestOnRaceTip(h2);
    BOOST_CHECK(&race.Public() == &h2);
    BOOST_CHECK(race.Private().empty());
    BOOST_CHECK(!race.InRace());
}

// T5, an honest block on the attacker's published tip while a withheld suffix exists: the suffix wins, the block is an orphan.
BOOST_AUTO_TEST_CASE(transition_t5_honest_on_attacker_tip_with_suffix)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& a1{Block(race, g, 900, g.nBits, true)};
    CBlockIndex& a2{Block(race, a1, 1500, g.nBits, true)};
    CBlockIndex& a3{Block(race, a2, 2100, g.nBits, true)};
    race.ApplyAttacker(a1);
    race.ApplyAttacker(a2);
    race.ApplyAttacker(a3);
    CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
    race.ApplyHonestOnPub(h1);
    CBlockIndex& h2{Block(race, a1, 1100, g.nBits)};
    race.ApplyHonestOnRaceTip(h2);
    BOOST_CHECK(&race.Public() == &a3);
    BOOST_CHECK(race.Private().empty());
    BOOST_CHECK(!race.InRace());
}

// T5, an honest block on the public tip during the race: the honest branch wins, the attacker's is orphaned.
BOOST_AUTO_TEST_CASE(transition_t5_honest_on_public_tip)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& a1{Block(race, g, 900, g.nBits, true)};
    race.ApplyAttacker(a1);
    CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
    race.ApplyHonestOnPub(h1);
    CBlockIndex& h2{Block(race, h1, 1100, g.nBits)};
    race.ApplyHonestOnPub(h2);
    BOOST_CHECK(&race.Public() == &h2);
    BOOST_CHECK(race.Private().empty());
    BOOST_CHECK(!race.InRace());
}

// T6: the lead goes from ahead (D > 0) to behind (D < 0) in one honest block of more work than D; no equality in between.
BOOST_AUTO_TEST_CASE(transition_t6_ahead_to_behind)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& a1{Block(race, g, 900, Scaled(g, 2, 1), true)};   // half a unit of work
    race.ApplyAttacker(a1);
    BOOST_CHECK(race.Score(a1) > race.Score(g));                    // ahead before the honest block
    CBlockIndex& h1{Block(race, g, 1000, g.nBits)};                 // one unit
    race.ApplyHonestOnPub(h1);
    BOOST_CHECK(race.Score(a1) < race.Score(h1));                   // behind after it
    BOOST_CHECK(race.Private().empty());
    BOOST_CHECK(&race.Public() == &h1);
    BOOST_CHECK(!race.InRace());
}

// T7: no private branch: an honest block is simply the new public tip.
BOOST_AUTO_TEST_CASE(transition_t7_no_private_branch)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
    race.ApplyHonestOnPub(h1);
    BOOST_CHECK(&race.Public() == &h1);
    BOOST_CHECK(race.Private().empty());
    BOOST_CHECK(!race.InRace());
}

// Publication: the validity assert runs on the path of the transition table, and a valid publication passes.
BOOST_AUTO_TEST_CASE(publication_validity)
{
    // P1 stamp at T + 7,201 on a block published at T: outside the future limit, the assert fires on the T4 publication.
    {
        Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP1, 1, 2};
        race.SetNow(1000);
        CBlockIndex& g{race.Public()};
        CBlockIndex& a1{Block(race, g, 1000 + 7201, g.nBits, true)};
        race.ApplyAttacker(a1);
        CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
        BOOST_CHECK_THROW(race.ApplyHonestOnPub(h1), NonFatalCheckError);
    }
    // A stamp equal to the MTP of its own chain: not above it, so the same path fails.
    {
        Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP2, 1, 2};
        race.SetNow(1000);
        CBlockIndex& g{race.Public()};
        CBlockIndex& a1{Block(race, g, 0, g.nBits, true)};
        race.ApplyAttacker(a1);
        CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
        BOOST_CHECK_THROW(race.ApplyHonestOnPub(h1), NonFatalCheckError);
    }
    // A stamp at T + 7,200 above the MTP of its chain: valid, the same path passes.
    {
        Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP1, 1, 2};
        race.SetNow(1000);
        CBlockIndex& g{race.Public()};
        CBlockIndex& a1{Block(race, g, 1000 + 7200, g.nBits, true)};
        race.ApplyAttacker(a1);
        CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
        BOOST_CHECK_NO_THROW(race.ApplyHonestOnPub(h1));
        BOOST_CHECK(race.InRace());
    }
}

// Honest stamp: six future-stamped ancestors put the MTP above real time; an immediate honest arrival is stamped MTP + 1,
// and the binding is counted.
BOOST_AUTO_TEST_CASE(honest_stamp_binds_on_future_ancestors)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex* tip{&race.Public()};
    for (int64_t i{0}; i < 6; ++i) tip = &Block(race, *tip, 5000 + i, race.Public().nBits);
    race.ApplyHonestOnPub(*tip);
    BOOST_CHECK_EQUAL(race.HonestStamp(*tip), tip->GetMedianTimePast() + 1);
    BOOST_CHECK_EQUAL(race.HonestStamp(*tip), 5003);
    const CBlockIndex& mined{race.MineHonest(*tip)};
    BOOST_CHECK_EQUAL(mined.GetBlockTime(), 5003);
    BOOST_CHECK_EQUAL(race.HonestBlocks(), 1);
    BOOST_CHECK_EQUAL(race.HonestBound(), 1);
}

// Revision 5: the attacker's target comes from its own candidate stamp. With the stall ease straddling the threshold, P1
// (stamp now + 7,200) and P2 (stamp MTP + 1) give different targets at the same step.
BOOST_AUTO_TEST_CASE(revision5_target_from_candidate_stamp)
{
    Race race{MakeParams(Rule::kRelative, 7200), Metric::kWork, 0.3, 0.5, Policy::kP1, 1, 2};
    race.SetNow(100000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& tip{Block(race, g, 80000, g.nBits)};
    race.ApplyHonestOnPub(tip);
    const int64_t mtp{tip.GetMedianTimePast()};
    const uint32_t bits_p1{race.BitsFor(tip, 100000 + FUTURE_LIMIT)};
    const uint32_t bits_p2{race.BitsFor(tip, mtp + 1)};
    BOOST_CHECK(bits_p1 != bits_p2);
    BOOST_CHECK_EQUAL(race.AttackerBits(), bits_p1);
}

// Fork choice: the longer chain with less work loses under work and wins under length (the mutant).
BOOST_AUTO_TEST_CASE(fork_choice_picks_greater_work)
{
    for (const Metric metric : {Metric::kWork, Metric::kLength}) {
        Race race{MakeParams(Rule::kAbsolute, 7200), metric, 0.3, 0.5, Policy::kP0, 1, 2};
        race.SetNow(1000);
        CBlockIndex& g{race.Public()};
        CBlockIndex& p1{Block(race, g, 600, g.nBits)};
        CBlockIndex& p2{Block(race, p1, 1200, g.nBits)};
        CBlockIndex& a1{Block(race, g, 600, Scaled(g, 2, 1), true)};   // half a unit each
        CBlockIndex& a2{Block(race, a1, 1200, Scaled(g, 2, 1), true)};
        CBlockIndex& a3{Block(race, a2, 1800, Scaled(g, 2, 1), true)};
        const int expected{metric == Metric::kWork ? -1 : 1};
        BOOST_CHECK_EQUAL(race.Compare(a3, p2), expected);
    }
}

// Tie: equal scores compare as 0 (the race of T4 and of T2 equal starts from a tie).
BOOST_AUTO_TEST_CASE(fork_choice_tie_compares_equal)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& p1{Block(race, g, 600, g.nBits)};
    BOOST_CHECK_EQUAL(race.Compare(p1, p1), 0);
    BOOST_CHECK_EQUAL(race.Compare(p1, g), 1);
    BOOST_CHECK_EQUAL(race.Compare(g, p1), -1);
}

// T2, equal, after two honest blocks: the prefix search passes the first attacker block (less work than the public chain) and stops at
// the second, which matches it: the gamma race starts on that block, and the two remaining blocks stay withheld.
BOOST_AUTO_TEST_CASE(transition_t2_equal_after_two_honest_blocks)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
    race.ApplyHonestOnPub(h1);                          // T7: no private branch yet
    CBlockIndex* a{&g};                                 // the attacker's fork point is the genesis
    for (int64_t i{0}; i < 4; ++i) {
        a = &Block(race, *a, 900 + 100 * i, g.nBits, true);
        race.ApplyAttacker(*a);
    }
    CBlockIndex& h2{Block(race, h1, 1100, g.nBits)};
    race.ApplyHonestOnPub(h2);                          // public work 2 units against 4 withheld
    BOOST_CHECK(race.InRace());
    BOOST_CHECK(race.RaceTip() == race.Private()[1]);
    BOOST_CHECK_EQUAL(race.Private().size(), 4U);
}

// Gamma: on a tie the honest population splits by gamma, so gamma 0 leaves the race clock idle and gamma 1 the public clock.
BOOST_AUTO_TEST_CASE(gamma_splits_honest_population_on_tie)
{
    for (const double gamma : {0.0, 0.5, 1.0}) {
        Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, gamma, Policy::kP0, 1, 2};
        race.SetNow(1000);
        CBlockIndex& g{race.Public()};
        CBlockIndex& a1{Block(race, g, 900, g.nBits, true)};
        race.ApplyAttacker(a1);
        CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
        race.ApplyHonestOnPub(h1);
        race.Sync();
        BOOST_CHECK(std::abs(race.HonestPubClock().share - 0.7 * (1 - gamma)) < 1e-12);
        BOOST_CHECK(std::abs(race.HonestRaceClock().share - 0.7 * gamma) < 1e-12);
    }
}

// Policy stamps on a hand-built chain: genesis at 0 and a block stamped 500, so MTP = 500 and MTP + 1 = 501.
BOOST_AUTO_TEST_CASE(policy_stamps_on_hand_built_chain)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    CBlockIndex& g{race.Public()};
    race.SetNow(1000);
    CBlockIndex& tip{Block(race, g, 500, g.nBits)};
    BOOST_CHECK_EQUAL(tip.GetMedianTimePast(), 500);
    // 1. P0 at real time later than the floor: real time.
    Race p0{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    p0.SetNow(1000);
    BOOST_CHECK_EQUAL(p0.AttackerStamp(tip, true), 1000);
    // 2. P0 at real time behind the floor: the floor binds.
    p0.SetNow(400);
    BOOST_CHECK_EQUAL(p0.AttackerStamp(tip, true), 501);
    // 3. P1: mining time + 7,200.
    Race p1{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP1, 1, 2};
    p1.SetNow(1000);
    BOOST_CHECK_EQUAL(p1.AttackerStamp(tip, true), 8200);
    // 4. P2: MTP + 1.
    Race p2{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP2, 1, 2};
    p2.SetNow(1000);
    BOOST_CHECK_EQUAL(p2.AttackerStamp(tip, false), 501);
    // 5. P3 and P4 swap P1 and P2 for the first private block of a fork.
    Race p3{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP3, 1, 2};
    Race p4{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP4, 1, 2};
    p3.SetNow(1000);
    p4.SetNow(1000);
    BOOST_CHECK_EQUAL(p3.AttackerStamp(tip, true), 8200);
    BOOST_CHECK_EQUAL(p3.AttackerStamp(tip, false), 501);
    BOOST_CHECK_EQUAL(p4.AttackerStamp(tip, true), 501);
    BOOST_CHECK_EQUAL(p4.AttackerStamp(tip, false), 8200);
}

// Controls at reduced size, in the default run: no withholding never orphans a block and mines the window exactly.
BOOST_AUTO_TEST_CASE(mnh_selfish_race_controls_reduced)
{
    for (const auto& [rule, half_life] : GRID_RULES) {
        const Cell cell{rule, half_life, 0.30, 0.5, Policy::kNone, SHORT_WINDOW};
        const Race::Window w{RunTrial(cell, Metric::kWork, MASTER_SEED, 0)};
        BOOST_CHECK_EQUAL(w.main_blocks, SHORT_WINDOW);
        BOOST_CHECK_EQUAL(w.orphans, 0);
        BOOST_CHECK(w.attacker_main_blocks <= w.main_blocks);
    }
}

// The grid and the full controls run only on request: MNH_SELFISH_TRIALS (grid) or MNH_SELFISH_CONTROL (controls), with
// MNH_SELFISH_CSV for the output. The header is written once per file.
// Round 4 diagnostic selection: one cell by its values, and its run length; unset, the cells are unchanged.
BOOST_AUTO_TEST_CASE(diagnostic_cell_selection)
{
    std::vector<Cell> short_control1;
    for (const Cell& c : ControlCells(1)) {
        if (c.window == SHORT_WINDOW) short_control1.push_back(c);
    }
    const auto one{DiagnosticCells(short_control1, "relative,43200,0.10,1.0,none", std::nullopt)};
    BOOST_REQUIRE_EQUAL(one.size(), 1);
    BOOST_CHECK(one[0].rule == Rule::kRelative && one[0].half_life == 43200 && one[0].policy == Policy::kNone);
    BOOST_CHECK_EQUAL(one[0].window, SHORT_WINDOW);
    const auto longer{DiagnosticCells(short_control1, "relative,43200,0.10,1.0,none", 40320)};
    BOOST_REQUIRE_EQUAL(longer.size(), 1);
    BOOST_CHECK_EQUAL(longer[0].window, 40320);
    BOOST_CHECK_EQUAL(DiagnosticCells(short_control1, "relative,43200,0.20,1.0,none", std::nullopt).size(), 1);
    BOOST_CHECK(DiagnosticCells(short_control1, "relative,3600,0.10,1.0,none", std::nullopt).empty());
    BOOST_CHECK_EQUAL(DiagnosticCells(short_control1, "", std::nullopt).size(), short_control1.size());

    std::vector<Cell> short_control2;
    for (const Cell& c : ControlCells(2)) {
        if (c.window == SHORT_WINDOW) short_control2.push_back(c);
    }
    const auto fixed{DiagnosticCells(short_control2, "fixed,0,0.10,0.5,P0", 80640)};
    BOOST_REQUIRE_EQUAL(fixed.size(), 1);
    BOOST_CHECK(fixed[0].rule == Rule::kFixed && fixed[0].policy == Policy::kP0);
    BOOST_CHECK_EQUAL(fixed[0].window, 80640);
}

// MNH-6.3.1: the number fields parse in the classic locale and a value that is not exactly one number is rejected (the flag
// the Named* helpers read), instead of std::stod/std::stoll throwing for an empty field and accepting junk after a number.
BOOST_AUTO_TEST_CASE(cell_key_numbers_reject_junk)
{
    bool complete{false};
    BOOST_CHECK_EQUAL(ParseClassicDouble("0.30", &complete), 0.30);
    BOOST_CHECK(complete);
    BOOST_CHECK_EQUAL(ParseClassicDouble("0.00", &complete), 0.0);
    BOOST_CHECK(complete);
    BOOST_CHECK_EQUAL(ParseClassicDouble("1.0", &complete), 1.0);
    BOOST_CHECK(complete);
    BOOST_CHECK_EQUAL(ParseClassicDouble("junk", &complete), 0.0);
    BOOST_CHECK(!complete);
    BOOST_CHECK_EQUAL(ParseClassicDouble("", &complete), 0.0);
    BOOST_CHECK(!complete);
    BOOST_CHECK_EQUAL(ParseClassicDouble("0.30junk", &complete), 0.30);   // the leading number is not the whole field
    BOOST_CHECK(!complete);
    BOOST_CHECK(ToIntegral<int64_t>("43200").value_or(-1) == 43200);
    BOOST_CHECK(!ToIntegral<int64_t>("43200junk"));
    BOOST_CHECK(!ToIntegral<int64_t>(""));
}

// MNH-6.3.1 r2: the rejection of a bad number field is asserted through the selection path itself (CellIs -> NamedInt and
// NamedDouble, where MNH_SELFISH_ONLY is consumed), not on the parsers directly: each key is the committed absolute/7200
// grid key with one field broken, and the failure has to name that field. Testing the parsers alone is what let a
// half-life parse that truncates junk pass: only this call site proves that the selection refuses the key.
BOOST_AUTO_TEST_CASE(cell_selection_rejects_malformed_numbers)
{
    const std::vector<Cell> grid{GridCells()};
    const std::vector<std::pair<std::string, std::string>> bad_keys{
        {"absolute,7200junk,0.100000,0.00,P0,2016", "MNH_SELFISH_ONLY half_life does not parse as an integer: '7200junk'"},
        {"absolute,7200,0.100000junk,0.00,P0,2016", "MNH_SELFISH_ONLY alpha does not parse as one number: '0.100000junk'"},
        {"absolute,7200,0.100000,0.00junk,P0,2016", "MNH_SELFISH_ONLY gamma does not parse as one number: '0.00junk'"},
    };
    for (const auto& [key, failure] : bad_keys) {
        BOOST_CHECK_EXCEPTION(DiagnosticCells(grid, key, std::nullopt), std::runtime_error, [&](const std::exception& e) {
            return std::string{e.what()}.find(failure) != std::string::npos;
        });
    }
    // the same key with every field intact still selects the two windows: the selection itself is unchanged
    BOOST_CHECK_EQUAL(DiagnosticCells(grid, "absolute,7200,0.100000,0.00,P0,2016", std::nullopt).size(), 2);
}

// MNH-6.3.1: the keys of the round 4 grid still select the same cells, one per (rule, half life) pair of grid.csv: the two
// windows of that rule, half life, alpha, gamma and policy (the window field of the key is not part of the selection).
BOOST_AUTO_TEST_CASE(grid_keys_select_the_same_cells)
{
    const std::vector<std::string> keys{
        "absolute,7200,0.100000,0.00,P0,2016",
        "absolute,43200,0.100000,0.00,P0,2016",
        "relative,7200,0.100000,0.00,P0,2016",
        "relative,43200,0.100000,0.00,P0,2016",
        "bitcoin,0,0.100000,0.00,P0,2016",
    };
    for (const std::string& key : keys) {
        const std::vector<Cell> cells{DiagnosticCells(GridCells(), key, std::nullopt)};
        BOOST_REQUIRE_MESSAGE(cells.size() == 2, key << " selects " << cells.size() << " cells, expected the 2 windows");
        const size_t first_comma{key.find(',')};
        const size_t second_comma{key.find(',', first_comma + 1)};
        const int64_t half_life{ToIntegral<int64_t>(key.substr(first_comma + 1, second_comma - first_comma - 1)).value_or(-1)};
        for (const Cell& c : cells) {
            BOOST_CHECK_EQUAL(RuleName(c.rule), key.substr(0, first_comma));
            BOOST_CHECK_EQUAL(c.half_life, half_life);
            BOOST_CHECK_EQUAL(c.alpha, 0.10);
            BOOST_CHECK_EQUAL(c.gamma, 0.0);
            BOOST_CHECK(c.policy == Policy::kP0);
            BOOST_CHECK(c.window == SHORT_WINDOW || c.window == LONG_WINDOW);
        }
        BOOST_CHECK(cells[0].window != cells[1].window);
    }
}

BOOST_AUTO_TEST_CASE(mnh_selfish_race_grid)
{
    const auto trials{EnvInt("MNH_SELFISH_TRIALS")};
    const auto control{EnvInt("MNH_SELFISH_CONTROL")};
    const bool requested{trials.has_value() || control.has_value()};
    if (!requested) return;
    const char* path{std::getenv("MNH_SELFISH_CSV")};
    BOOST_REQUIRE(path != nullptr);
    const uint64_t master{static_cast<uint64_t>(EnvInt("MNH_SELFISH_SEED").value_or(MASTER_SEED))};
    const Metric metric{EnvString("MNH_SELFISH_METRIC", "work") == "length" ? Metric::kLength : Metric::kWork};
    std::vector<Cell> cells{control ? ControlCells(*control) : GridCells()};
    if (const auto window{EnvInt("MNH_SELFISH_WINDOW")}; window) {
        std::erase_if(cells, [&](const Cell& c) { return c.window != *window; });
    }
    cells = DiagnosticCells(cells, EnvString("MNH_SELFISH_ONLY", ""), EnvInt("MNH_SELFISH_LENGTH"));
    if (EnvInt("MNH_SELFISH_FIXED_DIFFICULTY").value_or(0) == 1) {   // diagnostic: the Bitcoin rule cells at fixed difficulty
        for (Cell& c : cells) {
            if (c.rule == Rule::kBitcoin) c.rule = Rule::kFixed;
        }
    }
    cells = Shard(cells);
    std::ofstream out{path, std::ios::app};
    BOOST_REQUIRE(out.good());
    if (out.tellp() == 0) out << CsvHeader(master);
    RunCells(out, cells, metric, master, static_cast<uint64_t>(EnvInt("MNH_SELFISH_FIRST").value_or(0)),
             static_cast<uint64_t>(trials.value_or(1)));
}


// Stamp independence: absolute ASERT and the Bitcoin rule read the parent only, so a candidate's stamp does not move its target.
BOOST_AUTO_TEST_CASE(absolute_and_bitcoin_targets_ignore_candidate_stamp)
{
    for (const Rule rule : {Rule::kAbsolute, Rule::kBitcoin}) {
        Race race{MakeParams(rule, 7200), Metric::kWork, 0.3, 0.5, Policy::kP1, 1, 2};
        race.SetNow(100000);
        CBlockIndex& g{race.Public()};
        CBlockIndex& tip{Block(race, g, 99000, g.nBits)};
        const uint32_t bits{race.BitsFor(tip, tip.GetMedianTimePast() + 1)};
        BOOST_CHECK(race.BitsFor(tip, 100000) == bits);
        BOOST_CHECK(race.BitsFor(tip, 100000 + FUTURE_LIMIT) == bits);
        BOOST_CHECK(race.BitsFor(tip, 0) == bits);
    }
}

// Revision 5: the ease term is zero for candidate stamps up to m(P) + C, so the target is constant there and changes just above.
BOOST_AUTO_TEST_CASE(revision5_target_constant_up_to_clamp)
{
    Race race{MakeParams(Rule::kRelative, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(100000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& tip{Block(race, g, 80000, g.nBits)};
    const int64_t limit{static_cast<int64_t>(tip.GetBlockTimeMax()) + RELATIVE_CLAMP};
    BOOST_CHECK(race.BitsFor(tip, limit) == race.BitsFor(tip, limit - 1000));
    BOOST_CHECK(race.BitsFor(tip, limit + 1) != race.BitsFor(tip, limit));
}

// The batched engine integrates the same seconds as the per-second reference: on the same seeds the windows are identical.
BOOST_AUTO_TEST_CASE(batched_engine_matches_per_second_reference)
{
    for (const Cell& cell : {Cell{Rule::kAbsolute, 7200, 0.30, 0.5, Policy::kP1, SHORT_WINDOW},
                             Cell{Rule::kRelative, 7200, 0.30, 0.5, Policy::kP0, SHORT_WINDOW},
                             Cell{Rule::kRelative, 7200, 0.30, 0.5, Policy::kP1, SHORT_WINDOW},
                             Cell{Rule::kRelative, 7200, 0.30, 0.5, Policy::kP2, SHORT_WINDOW},
                             Cell{Rule::kRelative, 7200, 0.30, 0.5, Policy::kP3, SHORT_WINDOW},
                             Cell{Rule::kBitcoin, 0, 0.30, 0.5, Policy::kP2, SHORT_WINDOW}}) {
        const Race::Window batched{RunTrial(cell, Metric::kWork, MASTER_SEED, 0, false)};
        const Race::Window reference{RunTrial(cell, Metric::kWork, MASTER_SEED, 0, true)};
        BOOST_CHECK(batched == reference);
        BOOST_CHECK_GE(batched.main_blocks, SHORT_WINDOW);
    }
}

// The attacker's branch is ahead of the public tip after a release with equal work (lead > 2): a release is one block per
// honest block, so an honest block on the public tip is not the end of the race while withheld blocks remain.
BOOST_AUTO_TEST_CASE(suffix_lead_two_honest_on_public_publishes_all)
{
    Race race{MakeParams(Rule::kBitcoin, 0), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex& a1{Block(race, g, 900, g.nBits, true)};
    race.ApplyAttacker(a1);
    CBlockIndex& a2{Block(race, *race.AttackerTip(), 950, g.nBits, true)};
    race.ApplyAttacker(a2);
    CBlockIndex& a3{Block(race, *race.AttackerTip(), 980, g.nBits, true)};
    race.ApplyAttacker(a3);
    CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
    race.ApplyHonestOnPub(h1);
    BOOST_REQUIRE(race.InRace());
    BOOST_CHECK(race.RaceTip() == &a1);
    BOOST_CHECK_EQUAL(race.Private().size(), 3U);
    race.SetNow(1100);
    CBlockIndex& h2{Block(race, h1, 1100, g.nBits)};
    race.ApplyHonestOnPub(h2);
    BOOST_CHECK(&race.Public() == &a3);
    BOOST_CHECK(race.Private().empty());
    BOOST_CHECK(!race.InRace());
}

// Lead 4 at the race start leaves a suffix of three: an honest block on the attacker's race tip releases one more block.
BOOST_AUTO_TEST_CASE(suffix_lead_three_honest_on_race_tip_releases_one)
{
    Race race{MakeParams(Rule::kBitcoin, 0), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex* tip{&g};
    for (int64_t t{900}; t < 904; ++t) {
        tip = &Block(race, *tip, t, g.nBits, true);
        race.ApplyAttacker(*tip);
    }
    CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
    race.ApplyHonestOnPub(h1);
    BOOST_REQUIRE(race.InRace());
    CBlockIndex& a1{*race.Private()[0]};
    BOOST_CHECK(race.RaceTip() == &a1);
    race.SetNow(1100);
    CBlockIndex& b{Block(race, a1, 1100, g.nBits)};
    race.ApplyHonestOnRaceTip(b);
    BOOST_CHECK(&race.Public() == &b);
    BOOST_CHECK_EQUAL(race.Private().size(), 4U);
    BOOST_REQUIRE(race.InRace());
    BOOST_CHECK(race.RaceTip() == race.Private()[1]);
}

// With a withheld suffix after a release, an attacker block is withheld as well: the attacker's branch only publishes
// whole when the race is a tie (no suffix).
BOOST_AUTO_TEST_CASE(suffix_attacker_block_is_withheld)
{
    Race race{MakeParams(Rule::kBitcoin, 0), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    race.SetNow(1000);
    CBlockIndex& g{race.Public()};
    CBlockIndex* tip{&g};
    for (int64_t t{900}; t < 903; ++t) {
        tip = &Block(race, *tip, t, g.nBits, true);
        race.ApplyAttacker(*tip);
    }
    CBlockIndex& h1{Block(race, g, 1000, g.nBits)};
    race.ApplyHonestOnPub(h1);
    BOOST_REQUIRE(race.InRace());
    CBlockIndex& a4{Block(race, *race.AttackerTip(), 1001, g.nBits, true)};
    race.ApplyAttacker(a4);
    BOOST_CHECK(&race.Public() == &h1);
    BOOST_CHECK(race.InRace());
    BOOST_CHECK_EQUAL(race.Private().size(), 4U);
}

// Fixed difficulty (control 2): the Bitcoin rule retargets at the 2,016-block boundary, the fixed rule keeps the anchor's nBits.
BOOST_AUTO_TEST_CASE(fixed_rule_keeps_difficulty_across_retarget)
{
    for (const Rule rule : {Rule::kBitcoin, Rule::kFixed}) {
        Race race{MakeParams(rule, 0), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
        CBlockIndex* tip{&race.Public()};
        const uint32_t bits{tip->nBits};
        for (int64_t h{1}; h < 2016; ++h) tip = &Block(race, *tip, 3600 * h, bits);
        BOOST_REQUIRE_EQUAL(tip->nHeight, 2015);
        const uint32_t next{race.BitsFor(*tip, 3600 * 2016 + 1)};
        if (rule == Rule::kFixed) {
            BOOST_CHECK_EQUAL(next, bits);
        } else {
            BOOST_CHECK(next != bits);
        }
    }
}

// Every event of the window is recorded once (the trace the MNH_SELFISH_TRACE run writes and the independent MC replays).
BOOST_AUTO_TEST_CASE(trace_has_one_line_per_block_event)
{
    const Cell cell{Rule::kFixed, 0, 0.30, 0.5, Policy::kP0, SHORT_WINDOW};
    std::vector<std::string> trace;
    const Race::Window w{RunTrial(cell, Metric::kWork, MASTER_SEED, 0, false, &trace)};
    BOOST_CHECK(!trace.empty());
    for (const std::string& line : trace) {
        BOOST_CHECK(line.size() > 2 && (line[0] == 'A' || line[0] == 'P' || line[0] == 'Q'));
    }
    BOOST_CHECK_GE(w.main_blocks, SHORT_WINDOW);
}

// MNH_SELFISH_TRACE=path: the trace of one trial of a control 2 cell (fixed difficulty, P0, the short window), for the diff
// against the independent MC. MNH_SELFISH_TRACE_ALPHA, MNH_SELFISH_TRACE_GAMMA and MNH_SELFISH_FIRST select the cell and trial.
BOOST_AUTO_TEST_CASE(mnh_selfish_race_trace)
{
    const char* path{std::getenv("MNH_SELFISH_TRACE")};
    if (path == nullptr) return;
    const Cell cell{Rule::kFixed, 0, NamedDouble(EnvString("MNH_SELFISH_TRACE_ALPHA", "0.30"), "MNH_SELFISH_TRACE_ALPHA"),
                    NamedDouble(EnvString("MNH_SELFISH_TRACE_GAMMA", "0.5"), "MNH_SELFISH_TRACE_GAMMA"), Policy::kP0,
                    SHORT_WINDOW};
    const uint64_t master{static_cast<uint64_t>(EnvInt("MNH_SELFISH_SEED").value_or(MASTER_SEED))};
    std::vector<std::string> trace;
    RunTrial(cell, Metric::kWork, master, static_cast<uint64_t>(EnvInt("MNH_SELFISH_FIRST").value_or(0)), false, &trace);
    std::ofstream out{path};
    BOOST_REQUIRE(out.good());
    out << strprintf("# mnh-selfish-trace v1 seed=%u alpha=%.6f gamma=%.2f\n", master, cell.alpha, cell.gamma);
    for (const std::string& line : trace) out << line << "\n";
}

// Same-second ties: when two clocks are due in the same second, the one that crossed its draw first (the larger overshoot in
// seconds, (acc - need) / rate) fires first. A fixed order (honest first) would favour the honest population by about 1/600.
BOOST_AUTO_TEST_CASE(same_second_tie_goes_to_earliest_crossing)
{
    Race race{MakeParams(Rule::kAbsolute, 7200), Metric::kWork, 0.3, 0.5, Policy::kP0, 1, 2};
    Race::Clock honest;
    honest.tip = &race.Public();
    honest.share = 0.7;
    honest.rate = 1e-3;
    honest.need = 1.0;
    honest.acc = 1.2;                       // crossed 0.2 / rate before the end of the second
    Race::Clock attacker;
    attacker.tip = &race.Public();
    attacker.share = 0.3;
    attacker.rate = 1e-3;
    attacker.need = 1.0;
    attacker.acc = 1.5;                     // crossed 0.5 / rate before the end of the second: earlier
    BOOST_CHECK(Race::Earliest(&honest, &attacker) == &attacker);
    BOOST_CHECK(Race::Earliest(&attacker, &honest) == &attacker);
    Race::Clock idle;                       // not due
    BOOST_CHECK(Race::Earliest(&idle, &honest) == &honest);
    BOOST_CHECK(Race::Earliest(&idle, &idle) == nullptr);
}

BOOST_AUTO_TEST_SUITE_END()

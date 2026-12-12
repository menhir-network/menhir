// Copyright (c) 2026 The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <chainparams.h>
#include <common/args.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <interfaces/mining.h>
#include <kernel/chainparams.h>
#include <node/miner.h>
#include <node/mining_types.h>
#include <pow.h>
#include <primitives/block.h>
#include <script/script.h>
#include <test/util/mining.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/time.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace {
struct RelativeMnhRegtest : public TestingSetup {
    RelativeMnhRegtest() : TestingSetup{ChainType::MNHREGTEST, {.extra_args = {"-mnhasert=21600", "-mnhasertrelative=1"}}} {}
};
} // namespace

BOOST_AUTO_TEST_SUITE(mnh80_tests)

// MNH-80 item 2 (AUD-20261204-2): on a chain with the relative rule the bits of a candidate depend on its own time,
// so waitNext must hand a new template when only the clock moved the required bits, on every chain: this fixture
// clears fPowAllowMinDifficultyBlocks (main and test do not set it) so the minimum-difficulty branch cannot mask the
// check. A block submitted through submitSolution with any timestamp in the range of item 1 is accepted and one past
// the range is refused for its bits. Shape of the audit's probes/aud_tmp_tests.cpp case
// mining_interface_under_the_stall_ease.
BOOST_FIXTURE_TEST_CASE(mining_interface_under_the_stall_ease, RelativeMnhRegtest)
{
    Consensus::Params& consensus{const_cast<Consensus::Params&>(m_node.chainman->GetParams().GetConsensus())};
    consensus.fPowAllowMinDifficultyBlocks = false;
    BOOST_REQUIRE_EQUAL(consensus.fAsertRelative, true);
    BOOST_REQUIRE_EQUAL(consensus.nAsertHalfLife, 21600);
    auto mining{interfaces::MakeMining(m_node, /*wait_loaded=*/false)};
    const CScript payout{CScript() << OP_2 << std::vector<unsigned char>(32, 0x42)};
    const node::BlockCreateOptions options{.coinbase_output_script = payout};
    int64_t now{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockTime()) + 1000};

    const auto grind = [&](CBlock& block) {
        block.hashMerkleRoot = BlockMerkleRoot(block);
        block.nNonce = 0;
        GrindBlockProof(block, WITH_LOCK(::cs_main, return m_node.chainman->ActiveHeight()) + 1, consensus);
    };
    // Forty blocks one second apart: the target leaves powLimit, so the ease can move it.
    for (int i = 0; i < 40; ++i) {
        SetMockTime(std::chrono::seconds{++now});
        auto tmpl{mining->createNewBlock(options, /*cooldown=*/false)};
        BOOST_REQUIRE(tmpl);
        CBlock block{tmpl->getBlock()};
        grind(block);
        std::string reason, debug;
        BOOST_REQUIRE_MESSAGE(mining->submitBlock(block, reason, debug), reason + " " + debug);
    }
    const CBlockIndex* tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    const int64_t m{tip->GetBlockTimeMax()};

    // Before the stall ease the template's bits cover every time up to m(P) + 14400, and the clock at m(P) + 7200
    // leaves the edge (m(P) + 14400) exactly 7200 s ahead: [mintime, maxtime] of item 1 with room for every roll.
    SetMockTime(std::chrono::seconds{m + 7200});
    auto tmpl{mining->createNewBlock(options, /*cooldown=*/false)};
    BOOST_REQUIRE(tmpl);
    const CBlockHeader header{tmpl->getBlockHeader()};
    const CBlock base{tmpl->getBlock()};
    BOOST_REQUIRE_EQUAL(header.nTime, m + 7200);

    // The clock alone has not moved the required bits yet: waitNext hands nothing back, the false side of the check.
    BOOST_CHECK(!tmpl->waitNext({.timeout = MillisecondsDouble{0}, .fee_threshold = MAX_MONEY}));

    // Once the clock reaches the stall ease, waitNext must return the new bits: the clock alone changed them.
    SetMockTime(std::chrono::seconds{m + 18000});
    auto fresh{mining->createNewBlock(options, /*cooldown=*/false)};
    BOOST_REQUIRE(fresh);
    auto next{tmpl->waitNext({.timeout = MillisecondsDouble{0}, .fee_threshold = MAX_MONEY})};
    BOOST_REQUIRE(next);
    BOOST_CHECK_EQUAL(next->getBlockHeader().nBits, fresh->getBlockHeader().nBits);

    // Within the range (the template's time, +1, +60, +600): accepted, each on the restored tip.
    for (const int roll : {0, 1, 60, 600}) {
        CBlock block{base};
        block.nTime = header.nTime + roll;
        grind(block);
        std::string reason, debug;
        BOOST_REQUIRE_MESSAGE(mining->submitBlock(block, reason, debug), reason + " " + debug);
        LOCK(::cs_main);
        BlockValidationState state;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, m_node.chainman->ActiveChain().Tip()));
    }
    // Past the range (m(P) + 14401 has easier bits than the template's): refused for its bits.
    CBlock block{base};
    block.nTime = m + 14401;
    grind(block);
    std::string reason, debug;
    BOOST_CHECK(!mining->submitBlock(block, reason, debug));
    BOOST_CHECK_EQUAL(reason, "bad-diffbits");
    SetMockTime(std::chrono::seconds{0});
}

// MNH-80 item 3: a chain without the relative rule keeps the Mining interface of upstream: waitNext brings no template
// for the clock alone inside regtest's twenty-minute minimum-difficulty window, and submitSolution takes a rolled
// timestamp with the template's bits, as it always did.
BOOST_FIXTURE_TEST_CASE(upstream_mining_interface_unchanged, RegTestingSetup)
{
    const Consensus::Params& consensus{m_node.chainman->GetParams().GetConsensus()};
    BOOST_REQUIRE_EQUAL(consensus.fAsertRelative, false);
    BOOST_REQUIRE_EQUAL(consensus.nAsertHalfLife, 0);
    auto mining{interfaces::MakeMining(m_node, /*wait_loaded=*/false)};
    const CScript payout{CScript() << OP_2 << std::vector<unsigned char>(32, 0x42)};
    const node::BlockCreateOptions options{.coinbase_output_script = payout};
    // The clock starts at the real one: regtest compares it with the tip's own time in the
    // minimum-difficulty branch, and the genesis time of 2011 would open that branch at once.
    const int64_t t{TicksSinceEpoch<std::chrono::seconds>(NodeClock::now()) + 1000};
    SetMockTime(std::chrono::seconds{t});

    const auto grind = [&](CBlock& block) {
        block.hashMerkleRoot = BlockMerkleRoot(block);
        block.nNonce = 0;
        GrindBlockProof(block, WITH_LOCK(::cs_main, return m_node.chainman->ActiveHeight()) + 1, consensus);
    };
    // One block, so the tip's time is the current clock and not the genesis time.
    {
        auto tmpl{mining->createNewBlock(options, /*cooldown=*/false)};
        BOOST_REQUIRE(tmpl);
        CBlock block{tmpl->getBlock()};
        grind(block);
        std::string reason, debug;
        BOOST_REQUIRE_MESSAGE(mining->submitBlock(block, reason, debug), reason + " " + debug);
    }
    auto tmpl{mining->createNewBlock(options, /*cooldown=*/false)};
    BOOST_REQUIRE(tmpl);

    // Six hundred seconds ahead: upstream renews a template for the clock only after twenty minutes, and the bits
    // do not depend on the candidate's time here, so waitNext has nothing to hand back.
    SetMockTime(std::chrono::seconds{t + 600});
    auto next{tmpl->waitNext({.timeout = MillisecondsDouble{0}, .fee_threshold = MAX_MONEY})};
    BOOST_CHECK(!next);

    // The same rolled timestamp through submitSolution: accepted, upstream's behaviour.
    CBlock block{tmpl->getBlock()};
    block.nTime = tmpl->getBlockHeader().nTime + 600;
    grind(block);
    std::string reason, debug;
    BOOST_REQUIRE_MESSAGE(tmpl->submitSolution(block.nVersion, block.nTime, block.nNonce, block.vtx[0], reason, debug), reason + " " + debug);
    SetMockTime(std::chrono::seconds{0});
}

// MNH-80.1 item 3: during a stall of the relative rule, waitNext hands a new template at a tick exactly when the bits for
// the clock differ from the held template's bits: once per bits change. Measured from m(P) + 14000 to m(P) + 15000 (the
// ease edge is m(P) + 14400), with the minimum-difficulty setting as configured (upstream's twenty-minute rule then
// renews on every tick) and cleared (as on main and test, where only the bits renew). The counts are logged.
BOOST_FIXTURE_TEST_CASE(waitnext_renews_once_per_bits_change, RelativeMnhRegtest)
{
    Consensus::Params& consensus{const_cast<Consensus::Params&>(m_node.chainman->GetParams().GetConsensus())};
    BOOST_REQUIRE_EQUAL(consensus.fAsertRelative, true);
    auto mining{interfaces::MakeMining(m_node, /*wait_loaded=*/false)};
    const CScript payout{CScript() << OP_2 << std::vector<unsigned char>(32, 0x42)};
    const node::BlockCreateOptions options{.coinbase_output_script = payout};
    int64_t now{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockTime()) + 1000};

    const auto grind = [&](CBlock& block) {
        block.hashMerkleRoot = BlockMerkleRoot(block);
        block.nNonce = 0;
        GrindBlockProof(block, WITH_LOCK(::cs_main, return m_node.chainman->ActiveHeight()) + 1, consensus);
    };
    // Forty blocks one second apart: the target leaves powLimit, so the ease can move it.
    for (int i = 0; i < 40; ++i) {
        SetMockTime(std::chrono::seconds{++now});
        auto tmpl{mining->createNewBlock(options, /*cooldown=*/false)};
        BOOST_REQUIRE(tmpl);
        CBlock block{tmpl->getBlock()};
        grind(block);
        std::string reason, debug;
        BOOST_REQUIRE_MESSAGE(mining->submitBlock(block, reason, debug), reason + " " + debug);
    }
    const CBlockIndex* tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    const int64_t m{tip->GetBlockTimeMax()};
    const bool configured{consensus.fPowAllowMinDifficultyBlocks};

    for (const bool min_difficulty : {configured, false}) {
        consensus.fPowAllowMinDifficultyBlocks = min_difficulty;
        SetMockTime(std::chrono::seconds{m + 14000});
        auto held{mining->createNewBlock(options, /*cooldown=*/false)};
        BOOST_REQUIRE(held);
        int renewals{0};
        int bits_changes{0};
        int mismatches{0};
        for (int64_t t{m + 14001}; t <= m + 15000; ++t) {
            SetMockTime(std::chrono::seconds{t});
            CBlockHeader candidate{held->getBlockHeader()};
            candidate.nTime = t;
            const unsigned int bits_now{WITH_LOCK(::cs_main, return GetNextWorkRequired(tip, &candidate, consensus))};
            const bool bits_moved{bits_now != held->getBlockHeader().nBits};
            const bool min_difficulty_due{min_difficulty && t > tip->GetBlockTime() + 20 * 60};
            auto next{held->waitNext({.timeout = MillisecondsDouble{0}, .fee_threshold = MAX_MONEY})};
            if (bits_moved) ++bits_changes;
            if (next) ++renewals;
            if ((next != nullptr) != (bits_moved || min_difficulty_due)) ++mismatches;
            if (next) held = std::move(next);
        }
        BOOST_TEST_MESSAGE("waitNext on the stall, min-difficulty " << (min_difficulty ? "as configured" : "cleared") << ": "
                           << renewals << " renewals, " << bits_changes << " bits changes, over 1000 ticks");
        BOOST_CHECK_EQUAL(mismatches, 0);
        BOOST_CHECK_GT(bits_changes, 0);
    }
    consensus.fPowAllowMinDifficultyBlocks = configured;
    SetMockTime(std::chrono::seconds{0});
}

BOOST_AUTO_TEST_SUITE_END()

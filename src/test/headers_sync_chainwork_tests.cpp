// Copyright (c) 2022-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <headerssync.h>
#include <net_processing.h>
#include <pow.h>
#include <test/util/common.h>
#include <test/util/mnh_asert_chain.h>
#include <test/util/setup_common.h>
#include <test/util/time.h>
#include <validation.h>

#include <cstddef>
#include <vector>

#include <boost/test/unit_test.hpp>

using State = HeadersSyncState::State;

// Standard set of checks common to all scenarios. Macro keeps failure lines at the call-site.
#define CHECK_RESULT(result_expression, hss, exp_state, exp_success, exp_request_more,                   \
                     exp_headers_size, exp_pow_validated_prev, exp_locator_hash)                         \
    do {                                                                                                 \
        const auto result{result_expression};                                                            \
        BOOST_REQUIRE_EQUAL(hss.GetState(), exp_state);                                                  \
        BOOST_CHECK_EQUAL(result.success, exp_success);                                                  \
        BOOST_CHECK_EQUAL(result.request_more, exp_request_more);                                        \
        BOOST_CHECK_EQUAL(result.pow_validated_headers.size(), exp_headers_size);                        \
        const std::optional<uint256> pow_validated_prev_opt{exp_pow_validated_prev};                     \
        if (pow_validated_prev_opt) {                                                                    \
            BOOST_CHECK_EQUAL(result.pow_validated_headers.at(0).hashPrevBlock, pow_validated_prev_opt); \
        } else {                                                                                         \
            BOOST_CHECK_EQUAL(exp_headers_size, 0);                                                      \
        }                                                                                                \
        const std::optional<uint256> locator_hash_opt{exp_locator_hash};                                 \
        if (locator_hash_opt) {                                                                          \
            BOOST_CHECK_EQUAL(hss.NextHeadersRequestLocator().vHave.at(0), locator_hash_opt);            \
        } else {                                                                                         \
            BOOST_CHECK_EQUAL(exp_state, State::FINAL);                                                  \
        }                                                                                                \
    } while (false)

constexpr size_t TARGET_BLOCKS{15'000};
constexpr arith_uint256 CHAIN_WORK{TARGET_BLOCKS * 2};

// Subtract MAX_HEADERS_RESULTS (2000 headers/message) + an arbitrary smaller
// value (123) so our redownload buffer is well below the number of blocks
// required to reach the CHAIN_WORK threshold, to behave similarly to mainnet.
constexpr size_t REDOWNLOAD_BUFFER_SIZE{TARGET_BLOCKS - (MAX_HEADERS_RESULTS + 123)};
constexpr size_t COMMITMENT_PERIOD{600}; // Somewhat close to mainnet.

struct HeadersGeneratorSetup : public RegTestingSetup {
    const CBlock& genesis{Params().GenesisBlock()};
    CBlockIndex& chain_start{WITH_LOCK(::cs_main, return *Assert(m_node.chainman->m_blockman.LookupBlockIndex(genesis.GetHash())))};

    // Generate headers for two different chains (using differing merkle roots
    // to ensure the headers are different).
    const std::vector<CBlockHeader>& FirstChain()
    {
        // Block header hash target is half of max uint256 (2**256 / 2), expressible
        // roughly as the coefficient 0x7fffff with the exponent 0x20 (32 bytes).
        // This implies around every 2nd hash attempt should succeed, which
        // is why CHAIN_WORK == TARGET_BLOCKS * 2.
        assert(genesis.nBits == 0x207fffff);

        // Subtract 1 since the genesis block also contributes work so we reach
        // the CHAIN_WORK target.
        static const auto first_chain{GenerateHeaders(/*count=*/TARGET_BLOCKS - 1, genesis.GetHash(),
                genesis.nVersion, genesis.nTime, /*merkle_root=*/uint256::ZERO, genesis.nBits)};
        return first_chain;
    }
    const std::vector<CBlockHeader>& SecondChain()
    {
        // Subtract 2 to keep total work below the target.
        static const auto second_chain{GenerateHeaders(/*count=*/TARGET_BLOCKS - 2, genesis.GetHash(),
                genesis.nVersion, genesis.nTime, /*merkle_root=*/uint256::ONE, genesis.nBits)};
        return second_chain;
    }

    HeadersSyncState CreateState()
    {
        return {/*id=*/0,
                Params().GetConsensus(),
                HeadersSyncParams{
                    .commitment_period = COMMITMENT_PERIOD,
                    .redownload_buffer_size = REDOWNLOAD_BUFFER_SIZE,
                },
                chain_start,
                /*minimum_required_work=*/CHAIN_WORK};
    }

private:
    /** Search for a nonce to meet (regtest) proof of work */
    void FindProofOfWork(CBlockHeader& starting_header);
    /**
     * Generate headers in a chain that build off a given starting hash, using
     * the given nVersion, advancing time by 1 second from the starting
     * prev_time, and with a fixed merkle root hash.
     */
    std::vector<CBlockHeader> GenerateHeaders(size_t count,
            uint256 prev_hash, int32_t nVersion, uint32_t prev_time,
            const uint256& merkle_root, uint32_t nBits);
};

void HeadersGeneratorSetup::FindProofOfWork(CBlockHeader& starting_header)
{
    while (!CheckProofOfWork(starting_header.GetHash(), starting_header.nBits, Params().GetConsensus())) {
        ++starting_header.nNonce;
    }
}

std::vector<CBlockHeader> HeadersGeneratorSetup::GenerateHeaders(
        const size_t count, uint256 prev_hash, const int32_t nVersion,
        uint32_t prev_time, const uint256& merkle_root, const uint32_t nBits)
{
    std::vector<CBlockHeader> headers(count);
    for (auto& next_header : headers) {
        next_header.nVersion = nVersion;
        next_header.hashPrevBlock = prev_hash;
        next_header.hashMerkleRoot = merkle_root;
        next_header.nTime = ++prev_time;
        next_header.nBits = nBits;

        FindProofOfWork(next_header);
        prev_hash = next_header.GetHash();
    }
    return headers;
}

// In this test, we construct two sets of headers from genesis, one with
// sufficient proof of work and one without.
// 1. We deliver the first set of headers and verify that the headers sync state
//    updates to the REDOWNLOAD phase successfully.
//    Then we deliver the second set of headers and verify that they fail
//    processing (presumably due to commitments not matching).
// 2. Verify that repeating with the first set of headers in both phases is
//    successful.
// 3. Repeat the second set of headers in both phases to demonstrate behavior
//    when the chain a peer provides has too little work.
BOOST_FIXTURE_TEST_SUITE(headers_sync_chainwork_tests, HeadersGeneratorSetup)

BOOST_AUTO_TEST_CASE(sneaky_redownload)
{
    const auto& first_chain{FirstChain()};
    const auto& second_chain{SecondChain()};

    // Feed the first chain to HeadersSyncState, by delivering 1 header
    // initially and then the rest.
    HeadersSyncState hss{CreateState()};

    // Just feed one header and check state.
    // Pretend the message is still "full", so we don't abort.
    CHECK_RESULT(hss.ProcessNextHeaders({{first_chain.front()}}, /*full_headers_message=*/true),
        hss, /*exp_state=*/State::PRESYNC,
        /*exp_success=*/true, /*exp_request_more=*/true,
        /*exp_headers_size=*/0, /*exp_pow_validated_prev=*/std::nullopt,
        /*exp_locator_hash=*/first_chain.front().GetHash());

    // This chain should look valid, and we should have met the proof-of-work
    // requirement during PRESYNC and transitioned to REDOWNLOAD.
    CHECK_RESULT(hss.ProcessNextHeaders(std::span{first_chain}.subspan(1), true),
        hss, /*exp_state=*/State::REDOWNLOAD,
        /*exp_success=*/true, /*exp_request_more=*/true,
        /*exp_headers_size=*/0, /*exp_pow_validated_prev=*/std::nullopt,
        /*exp_locator_hash=*/genesis.GetHash());

    // Below is the number of commitment bits that must randomly match between
    // the two chains for this test to spuriously fail. 1 / 2^25 =
    // 1 in 33'554'432 (somewhat less due to HeadersSyncState::m_commit_offset).
    static_assert(TARGET_BLOCKS / COMMITMENT_PERIOD == 25);

    // Try to sneakily feed back the second chain during REDOWNLOAD.
    CHECK_RESULT(hss.ProcessNextHeaders(second_chain, true),
        hss, /*exp_state=*/State::FINAL,
        /*exp_success=*/false, // Foiled! We detected mismatching headers.
        /*exp_request_more=*/false,
        /*exp_headers_size=*/0, /*exp_pow_validated_prev=*/std::nullopt,
        /*exp_locator_hash=*/std::nullopt);
}

BOOST_AUTO_TEST_CASE(happy_path)
{
    const auto& first_chain{FirstChain()};

    // Headers message that moves us to the next state doesn't need to be full.
    for (const bool full_headers_message : {false, true}) {
        // This time we feed the first chain twice.
        HeadersSyncState hss{CreateState()};

        // Sufficient work transitions us from PRESYNC to REDOWNLOAD:
        const auto genesis_hash{genesis.GetHash()};
        CHECK_RESULT(hss.ProcessNextHeaders(first_chain, full_headers_message),
            hss, /*exp_state=*/State::REDOWNLOAD,
            /*exp_success=*/true, /*exp_request_more=*/true,
            /*exp_headers_size=*/0, /*exp_pow_validated_prev=*/std::nullopt,
            /*exp_locator_hash=*/genesis_hash);

        // Process only so that the internal threshold isn't exceeded, meaning
        // validated headers shouldn't be returned yet:
        CHECK_RESULT(hss.ProcessNextHeaders({first_chain.begin(), REDOWNLOAD_BUFFER_SIZE}, true),
            hss, /*exp_state=*/State::REDOWNLOAD,
            /*exp_success=*/true, /*exp_request_more=*/true,
            /*exp_headers_size=*/0, /*exp_pow_validated_prev=*/std::nullopt,
            /*exp_locator_hash=*/first_chain[REDOWNLOAD_BUFFER_SIZE - 1].GetHash());

        // We start receiving headers for permanent storage before completing:
        CHECK_RESULT(hss.ProcessNextHeaders({{first_chain[REDOWNLOAD_BUFFER_SIZE]}}, true),
            hss, /*exp_state=*/State::REDOWNLOAD,
            /*exp_success=*/true, /*exp_request_more=*/true,
            /*exp_headers_size=*/1, /*exp_pow_validated_prev=*/genesis_hash,
            /*exp_locator_hash=*/first_chain[REDOWNLOAD_BUFFER_SIZE].GetHash());

        // Feed in remaining headers, meeting the work threshold again and
        // completing the REDOWNLOAD phase:
        CHECK_RESULT(hss.ProcessNextHeaders({first_chain.begin() + REDOWNLOAD_BUFFER_SIZE + 1, first_chain.end()}, full_headers_message),
            hss, /*exp_state=*/State::FINAL,
            /*exp_success=*/true, /*exp_request_more=*/false,
            // All headers except the one already returned above:
            /*exp_headers_size=*/first_chain.size() - 1, /*exp_pow_validated_prev=*/first_chain.front().GetHash(),
            /*exp_locator_hash=*/std::nullopt);
    }
}

BOOST_AUTO_TEST_CASE(too_little_work)
{
    const auto& second_chain{SecondChain()};

    // Verify that just trying to process the second chain would not succeed
    // (too little work).
    HeadersSyncState hss{CreateState()};
    BOOST_REQUIRE_EQUAL(hss.GetState(), State::PRESYNC);

    // Pretend just the first message is "full", so we don't abort.
    CHECK_RESULT(hss.ProcessNextHeaders({{second_chain.front()}}, true),
        hss, /*exp_state=*/State::PRESYNC,
        /*exp_success=*/true, /*exp_request_more=*/true,
        /*exp_headers_size=*/0, /*exp_pow_validated_prev=*/std::nullopt,
        /*exp_locator_hash=*/second_chain.front().GetHash());

    // Tell the sync logic that the headers message was not full, implying no
    // more headers can be requested. For a low-work-chain, this should cause
    // the sync to end with no headers for acceptance.
    CHECK_RESULT(hss.ProcessNextHeaders(std::span{second_chain}.subspan(1), false),
        hss, /*exp_state=*/State::FINAL,
        // Nevertheless, no validation errors should have been detected with the
        // chain:
        /*exp_success=*/true,
        /*exp_request_more=*/false,
        /*exp_headers_size=*/0, /*exp_pow_validated_prev=*/std::nullopt,
        /*exp_locator_hash=*/std::nullopt);
}

BOOST_AUTO_TEST_CASE(system_clock_lagging_behind_chain_start)
{
    FakeNodeClock clock{(chain_start.GetBlockTime() - MAX_FUTURE_BLOCK_TIME) * 1s};
    BOOST_CHECK_NO_THROW(CreateState());

    clock -= 1s;
    BOOST_CHECK_THROW(CreateState(), HeadersSyncState::SystemClockError);
}

namespace {

// MNH-6.1 revision 5 (CTO #4610, item 6, M4): the relative rule reads the high-water clock m(P) of the parent in presync and in
// redownload. The chain: genesis, block 1 stamped 10,000 s after genesis, and the chain start (block 2) stamped 2,000 s after
// genesis. So m(start) = 10,000 s while the raw time of the start is 2,000 s, and a candidate at m(start) + 15,400 s has the ease
// term e = 1,000 s on the high-water clock and 9,000 s on the raw time.
constexpr int64_t CLOCK_GENESIS_TIME{1'700'000'000};

/** Chain of the clock-backwards scenario, with the given nBits on every block (ADR 0004, section 6). */
void BuildBackwardsClockChain(Chain& chain, uint32_t bits)
{
    chain.Append(CLOCK_GENESIS_TIME + 10'000, bits);
    chain.Append(CLOCK_GENESIS_TIME + 2'000, bits);
}

/** nBits of the easiest step of the relative rule from a parent with parent_bits and high-water clock high_water, for a candidate at t. */
uint32_t EasiestRelativeBits(uint32_t parent_bits, int64_t high_water, int64_t t, const Consensus::Params& params)
{
    const int64_t e{std::max<int64_t>(0, t - high_water - CLAMP)};
    const arith_uint256 limit{UintToArith256(params.powLimit)};
    return EncodeNearestCompact(ScaleRelativeTarget(TargetOf(parent_bits), RelativeExponent(CLAMP, e, params), limit), limit);
}

/** A header directly after parent, with the given time and nBits. */
CBlockHeader HeaderAfter(const CBlockIndex& parent, int64_t time, uint32_t bits)
{
    CBlockHeader header{};
    header.hashPrevBlock = parent.GetBlockHash();
    header.nTime = static_cast<uint32_t>(time);
    header.nBits = bits;
    return header;
}

HeadersSyncParams ClockSyncParams() { return {.commitment_period = 600, .redownload_buffer_size = 1000}; }

} // namespace

BOOST_AUTO_TEST_CASE(relative_presync_clock_is_the_high_water_mark)
{
    const Consensus::Params params{MainParams(true)};
    const uint32_t bits{arith_uint256{PowLimit() >> 10}.GetCompact()};
    Chain chain{CLOCK_GENESIS_TIME, bits};
    BuildBackwardsClockChain(chain, bits);
    const CBlockIndex& start{chain.Tip()};
    const int64_t t{start.GetBlockTimeMax() + CLAMP + 1'000};
    const uint32_t easiest{EasiestRelativeBits(start.nBits, start.GetBlockTimeMax(), t, params)};
    BOOST_REQUIRE_LT(easiest & 0x007fffffU, 0x007fffffU);  // the next compact value up keeps the exponent

    // Control: the easiest step on the high-water clock passes presync.
    const CBlockHeader easiest_header{HeaderAfter(start, t, easiest)};
    HeadersSyncState accepted{/*id=*/0, params, ClockSyncParams(), start, /*minimum_required_work=*/arith_uint256{}};
    BOOST_CHECK(accepted.ProcessNextHeaders({{easiest_header}}, /*full_headers_message=*/true).success);

    // One compact step easier than that bound is refused. A presync that reads the raw parent time (mutations c and d) admits it.
    const CBlockHeader refused{HeaderAfter(start, t, easiest + 1)};
    HeadersSyncState rejected{/*id=*/0, params, ClockSyncParams(), start, /*minimum_required_work=*/arith_uint256{}};
    BOOST_CHECK(!rejected.ProcessNextHeaders({{refused}}, /*full_headers_message=*/true).success);
}

BOOST_AUTO_TEST_CASE(relative_redownload_clock_is_the_high_water_mark)
{
    const Consensus::Params params{MainParams(true)};
    const uint32_t bits{arith_uint256{PowLimit() >> 10}.GetCompact()};
    Chain chain{CLOCK_GENESIS_TIME, bits};
    BuildBackwardsClockChain(chain, bits);
    const CBlockIndex& start{chain.Tip()};
    const int64_t t{start.GetBlockTimeMax() + CLAMP + 1'000};
    const uint32_t easiest{EasiestRelativeBits(start.nBits, start.GetBlockTimeMax(), t, params)};
    BOOST_REQUIRE_LT(easiest & 0x007fffffU, 0x007fffffU);
    const CBlockHeader easiest_header{HeaderAfter(start, t, easiest)};
    const CBlockHeader refused{HeaderAfter(start, t, easiest + 1)};

    // Control: presync accepts the easiest step (minimum work 0 moves the sync to REDOWNLOAD), and the redownload replays it.
    HeadersSyncState replayed{/*id=*/0, params, ClockSyncParams(), start, /*minimum_required_work=*/arith_uint256{}};
    BOOST_REQUIRE(replayed.ProcessNextHeaders({{easiest_header}}, /*full_headers_message=*/true).success);
    BOOST_REQUIRE_EQUAL(replayed.GetState(), State::REDOWNLOAD);
    BOOST_CHECK(replayed.ProcessNextHeaders({{easiest_header}}, /*full_headers_message=*/true).success);

    // The redownload refuses one compact step easier than the high-water bound. A redownload that reads the raw parent time
    // (mutation c) admits it.
    HeadersSyncState rejected{/*id=*/0, params, ClockSyncParams(), start, /*minimum_required_work=*/arith_uint256{}};
    BOOST_REQUIRE(rejected.ProcessNextHeaders({{easiest_header}}, /*full_headers_message=*/true).success);
    BOOST_CHECK(!rejected.ProcessNextHeaders({{refused}}, /*full_headers_message=*/true).success);
}

namespace {
/** The header after parent, given as a header: a chain of headers that the test feeds without indexing them. */
CBlockHeader ChildHeader(const CBlockHeader& parent, int64_t time, uint32_t bits)
{
    CBlockHeader header{};
    header.hashPrevBlock = parent.GetHash();
    header.nTime = static_cast<uint32_t>(time);
    header.nBits = bits;
    return header;
}
} // namespace

// MNH-75 (AUD-20261202-9, H02): presync takes the clock of its permitted transitions from the high-water mark. The second
// header goes back 500 s, so its raw time is below the mark, and the third header's ease is still measured from the mark.
// A presync that reads the raw time of the last header admits one compact step above the bound.
BOOST_AUTO_TEST_CASE(relative_presync_clock_survives_a_backwards_header)
{
    const Consensus::Params params{MainParams(true)};
    const uint32_t bits{arith_uint256{PowLimit() >> 10}.GetCompact()};
    Chain chain{CLOCK_GENESIS_TIME, bits};
    BuildBackwardsClockChain(chain, bits);
    const CBlockIndex& start{chain.Tip()};
    const int64_t t{start.GetBlockTimeMax() + CLAMP + 1'000};
    const int64_t back{t - 500};
    const int64_t t3{t + CLAMP + 1'000};
    const uint32_t bits1{EasiestRelativeBits(start.nBits, start.GetBlockTimeMax(), t, params)};
    const CBlockHeader h1{HeaderAfter(start, t, bits1)};
    const uint32_t bits2{EasiestRelativeBits(bits1, t, back, params)};
    const CBlockHeader h2{ChildHeader(h1, back, bits2)};
    const uint32_t easiest3{EasiestRelativeBits(bits2, t, t3, params)};
    BOOST_REQUIRE_LT(easiest3 & 0x007fffffU, 0x007fffffU);

    // Minimum work out of reach: every header stays in presync.
    const auto presync_accepts{[&](const CBlockHeader& third) {
        HeadersSyncState state{/*id=*/0, params, ClockSyncParams(), start, /*minimum_required_work=*/arith_uint256{1} << 255};
        return state.ProcessNextHeaders({{h1}}, /*full_headers_message=*/true).success &&
               state.ProcessNextHeaders({{h2}}, /*full_headers_message=*/true).success &&
               state.ProcessNextHeaders({{third}}, /*full_headers_message=*/true).success;
    }};
    BOOST_CHECK(presync_accepts(ChildHeader(h2, t3, easiest3)));
    BOOST_CHECK(!presync_accepts(ChildHeader(h2, t3, easiest3 + 1)));
}

// MNH-75 (AUD-20261202-9, H04): the same chain through the redownload. The minimum work is reached at h2, so presync ends
// there, the redownload replays h1 and h2, and then checks the third header against its own high-water mark.
BOOST_AUTO_TEST_CASE(relative_redownload_clock_survives_a_backwards_header)
{
    const Consensus::Params params{MainParams(true)};
    const uint32_t bits{arith_uint256{PowLimit() >> 10}.GetCompact()};
    Chain chain{CLOCK_GENESIS_TIME, bits};
    BuildBackwardsClockChain(chain, bits);
    const CBlockIndex& start{chain.Tip()};
    const int64_t t{start.GetBlockTimeMax() + CLAMP + 1'000};
    const int64_t back{t - 500};
    const int64_t t3{t + CLAMP + 1'000};
    const uint32_t bits1{EasiestRelativeBits(start.nBits, start.GetBlockTimeMax(), t, params)};
    const CBlockHeader h1{HeaderAfter(start, t, bits1)};
    const uint32_t bits2{EasiestRelativeBits(bits1, t, back, params)};
    const CBlockHeader h2{ChildHeader(h1, back, bits2)};
    const uint32_t easiest3{EasiestRelativeBits(bits2, t, t3, params)};
    BOOST_REQUIRE_LT(easiest3 & 0x007fffffU, 0x007fffffU);
    const arith_uint256 minimum_work{start.nChainWork + GetBlockProof(h1) + GetBlockProof(h2)};

    const auto redownload_accepts{[&](const CBlockHeader& third) {
        HeadersSyncState state{/*id=*/0, params, ClockSyncParams(), start, minimum_work};
        if (!state.ProcessNextHeaders({{h1}}, /*full_headers_message=*/true).success) return false;
        if (!state.ProcessNextHeaders({{h2}}, /*full_headers_message=*/true).success) return false;
        if (state.GetState() != State::REDOWNLOAD) return false;
        // One batch: the replayed headers are released only after the batch, so the third header is checked against h2.
        const std::vector<CBlockHeader> replay{h1, h2, third};
        return state.ProcessNextHeaders(replay, /*full_headers_message=*/true).success;
    }};
    BOOST_CHECK(redownload_accepts(ChildHeader(h2, t3, easiest3)));
    BOOST_CHECK(!redownload_accepts(ChildHeader(h2, t3, easiest3 + 1)));
}

BOOST_AUTO_TEST_CASE(upstream_regtest_headers_sync_unchanged)
{
    // The other side (CTO #4610, item 6): regtest keeps the upstream rule (no half-life, no relative flag, minimum difficulty
    // allowed), so the same backwards-clock chain and the same one-step-easier header pass presync as before MNH-6.1.
    const Consensus::Params params{Params().GetConsensus()};
    BOOST_REQUIRE(!params.fAsertRelative);
    BOOST_REQUIRE_EQUAL(params.nAsertHalfLife, 0);
    const uint32_t bits{arith_uint256{PowLimit() >> 10}.GetCompact()};
    Chain chain{CLOCK_GENESIS_TIME, bits};
    BuildBackwardsClockChain(chain, bits);
    const CBlockIndex& start{chain.Tip()};
    const int64_t t{start.GetBlockTimeMax() + CLAMP + 1'000};
    const uint32_t easiest{EasiestRelativeBits(start.nBits, start.GetBlockTimeMax(), t, MainParams(true))};
    const CBlockHeader easier{HeaderAfter(start, t, easiest + 1)};
    HeadersSyncState hss{/*id=*/0, params, ClockSyncParams(), start, /*minimum_required_work=*/arith_uint256{}};
    BOOST_CHECK(hss.ProcessNextHeaders({{easier}}, /*full_headers_message=*/true).success);
}

BOOST_AUTO_TEST_SUITE_END()

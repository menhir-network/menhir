// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// MNH-7: emission floor (D5). The floor is a consensus parameter, nSubsidyFloor;
// chains that do not set it keep the upstream subsidy bit for bit. The supply
// totals that the floor makes unbounded are accumulated with checked int64
// arithmetic (doc/menhir/adr/0003-unbounded-supply.md).

#include <coins.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <index/coinstatsindex.h>
#include <interfaces/chain.h>
#include <kernel/chain.h>
#include <kernel/chainparams.h>
#include <kernel/coinstats.h>
#include <node/context.h>
#include <primitives/transaction.h>
#include <rpc/blockchain.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <script/script.h>
#include <txdb.h>
#include <uint256.h>
#include <undo.h>
#include <univalue.h>
#include <util/overflow.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <vector>

static constexpr CAmount FLOOR{78'125'000}; // 0.78125 MNH

BOOST_AUTO_TEST_SUITE(mnh_emission_tests)

// The table of the ticket, computed by the orchestrator and hard-coded here:
// {height, subsidy at height, sum of subsidies over 0..height}, in satoshis.
struct Milestone {
    int height;
    CAmount subsidy;
    CAmount sum;
};
static const Milestone MAIN_INTERVAL_MILESTONES[]{
    {0, 5'000'000'000, 5'000'000'000},
    {209'999, 5'000'000'000, 1'050'000'000'000'000},
    {210'000, 2'500'000'000, 1'050'002'500'000'000},
    {1'049'999, 312'500'000, 2'034'375'000'000'000},
    {1'050'000, 156'250'000, 2'034'375'156'250'000},
    {1'259'999, 156'250'000, 2'067'187'500'000'000},
    {1'260'000, FLOOR, 2'067'187'578'125'000},
    {1'469'999, FLOOR, 2'083'593'750'000'000},
    {1'470'000, FLOOR, 2'083'593'828'125'000}, // upstream: 39'062'500
    {1'679'999, FLOOR, 2'100'000'000'000'000},
    {1'680'000, FLOOR, 2'100'000'078'125'000},
    {2'260'000, FLOOR, 2'145'312'578'125'000}, // upstream: 4'882'812
};

BOOST_AUTO_TEST_CASE(emission_floor_table)
{
    // A copy of the Menhir main consensus parameters with the floor set explicitly: main carries it
    // since MNH-7 r3, the copy keeps this table independent of the chain it is read from.
    Consensus::Params params{CChainParams::Main()->GetConsensus()};
    params.nSubsidyFloor = FLOOR;

    size_t next{0};
    CAmount sum{0};
    for (int height = 0; height <= MAIN_INTERVAL_MILESTONES[std::size(MAIN_INTERVAL_MILESTONES) - 1].height; ++height) {
        const CAmount subsidy{GetBlockSubsidy(height, params)};
        sum += subsidy;
        if (next < std::size(MAIN_INTERVAL_MILESTONES) && MAIN_INTERVAL_MILESTONES[next].height == height) {
            BOOST_TEST_CONTEXT("height " << height) {
                BOOST_CHECK_EQUAL(subsidy, MAIN_INTERVAL_MILESTONES[next].subsidy);
                BOOST_CHECK_EQUAL(sum, MAIN_INTERVAL_MILESTONES[next].sum);
            }
            ++next;
        }
    }
    BOOST_CHECK_EQUAL(next, std::size(MAIN_INTERVAL_MILESTONES));

    // 64 halvings: the early return of 0 no longer bypasses the floor.
    BOOST_CHECK_EQUAL(GetBlockSubsidy(64 * 210'000, params), FLOOR);
}

BOOST_AUTO_TEST_CASE(emission_table_no_floor_twin)
{
    // The same heights on testnet4, the upstream chain with the mainnet interval and no floor:
    // upstream behaviour, bit for bit.
    const auto chain{CChainParams::TestNet4()};
    const Consensus::Params& params{chain->GetConsensus()};
    BOOST_CHECK_EQUAL(params.nSubsidyFloor, 0);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(0, params), 5'000'000'000);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(210'000, params), 2'500'000'000);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(1'260'000, params), 78'125'000);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(1'470'000, params), 39'062'500);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(1'680'000, params), 19'531'250);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(2'260'000, params), 4'882'812);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(64 * 210'000, params), 0);
}

BOOST_AUTO_TEST_CASE(emission_floor_mnhregtest)
{
    // mnhregtest sets the floor and keeps the regtest halving interval 150, so the floor binds from height 900.
    const auto chain{CChainParams::MnhRegTest()};
    const Consensus::Params& params{chain->GetConsensus()};
    BOOST_CHECK_EQUAL(params.nSubsidyFloor, FLOOR);
    BOOST_CHECK_EQUAL(params.nSubsidyHalvingInterval, 150);

    const std::pair<int, CAmount> subsidies[]{
        {149, 5'000'000'000},
        {150, 2'500'000'000},
        {899, 156'250'000},
        {900, FLOOR},
        {1049, FLOOR},
        {1050, FLOOR},
        {2000, FLOOR},
        {64 * 150, FLOOR}, // 64 halvings: upstream would be 0
    };
    for (const auto& [height, expected] : subsidies) {
        BOOST_TEST_CONTEXT("height " << height) {
            BOOST_CHECK_EQUAL(GetBlockSubsidy(height, params), expected);
        }
    }

    CAmount sum{0};
    for (int height = 0; height <= 1050; ++height) {
        sum += GetBlockSubsidy(height, params);
        if (height == 899) BOOST_CHECK_EQUAL(sum, 1'476'562'500'000);  // 14,765.625 MNH
    }
    BOOST_CHECK_EQUAL(sum, 1'488'359'375'000); // 0..1050: 14,883.59375 MNH
}

BOOST_AUTO_TEST_CASE(emission_regression_rows)
{
    // Upstream regtest, no floor: the twin of every mnhregtest row above.
    const auto chain{CChainParams::RegTest()};
    const Consensus::Params& params{chain->GetConsensus()};
    BOOST_CHECK_EQUAL(params.nSubsidyFloor, 0);
    BOOST_CHECK_EQUAL(params.nSubsidyHalvingInterval, 150);

    BOOST_CHECK_EQUAL(GetBlockSubsidy(149, params), 5'000'000'000);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(150, params), 2'500'000'000);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(899, params), 156'250'000);
    // Heights 900-1049 pay 0.78125 with or without the floor: 6 halvings land exactly on it.
    BOOST_CHECK_EQUAL(GetBlockSubsidy(900, params), 78'125'000);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(1049, params), 78'125'000);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(1050, params), 39'062'500);
    BOOST_CHECK_EQUAL(GetBlockSubsidy(2000, params), 610'351);
    // 64 halvings: the early return. The shifted subsidy is already 0 from height 4950 (33 halvings).
    BOOST_CHECK_EQUAL(GetBlockSubsidy(64 * 150, params), 0);
}

BOOST_AUTO_TEST_CASE(mnh_floor_on_every_menhir_chain)
{
    // Every ChainType: a chain with the Menhir P2MR flag carries the floor, any
    // other chain has none.
    const std::vector<std::unique_ptr<const CChainParams>> chains = [] {
        std::vector<std::unique_ptr<const CChainParams>> all;
        all.push_back(CChainParams::Main());
        all.push_back(CChainParams::TestNet());
        all.push_back(CChainParams::TestNet4());
        all.push_back(CChainParams::SigNet());
        all.push_back(CChainParams::RegTest());
        all.push_back(CChainParams::MnhRegTest());
        return all;
    }();
    for (const auto& chain : chains) {
        const Consensus::Params& consensus{chain->GetConsensus()};
        BOOST_TEST_CONTEXT("chain " << chain->GetChainTypeString()) {
            if (consensus.p2mr) {
                BOOST_CHECK_EQUAL(consensus.nSubsidyFloor, FLOOR);
            } else {
                BOOST_CHECK_EQUAL(consensus.nSubsidyFloor, 0);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(max_money_per_transaction_bound)
{
    // MAX_MONEY stays 21,000,000 MNH as a per-value and per-transaction bound (#4359).
    const auto check = [](CAmount value, bool valid) {
        CMutableTransaction mtx;
        mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        mtx.vout.emplace_back(value, CScript() << OP_TRUE);
        TxValidationState state;
        const bool result{CheckTransaction(CTransaction{mtx}, state)};
        BOOST_CHECK_EQUAL(result, valid);
        if (!valid) {
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-vout-toolarge");
        }
    };
    check(MAX_MONEY, true);
    check(MAX_MONEY + 1, false);
}

// The supply accumulators (kernel/coinstats.h CheckedSupplyAdd, used by the
// coinstatsindex for every running total, and by the utxo_total_supply fuzz
// harness): totals above MAX_MONEY are accepted, int64 overflow is the defined
// error and leaves the accumulator unchanged.
BOOST_AUTO_TEST_CASE(supply_accumulator_checked)
{
    CAmount acc{0};
    BOOST_CHECK(kernel::CheckedSupplyAdd(acc, MAX_MONEY, "test"));
    BOOST_CHECK(kernel::CheckedSupplyAdd(acc, MAX_MONEY, "test"));
    BOOST_CHECK_EQUAL(acc, 42'000'000 * COIN); // above 21,000,000 MNH: accepted
    BOOST_CHECK(kernel::CheckedSupplyAdd(acc, -COIN, "test")); // spends subtract
    BOOST_CHECK_EQUAL(acc, 41'999'999 * COIN);

    acc = std::numeric_limits<CAmount>::max() - COIN;
    BOOST_CHECK(!kernel::CheckedSupplyAdd(acc, 2 * COIN, "test"));
    BOOST_CHECK_EQUAL(acc, std::numeric_limits<CAmount>::max() - COIN); // unchanged

    acc = std::numeric_limits<CAmount>::min() + COIN;
    BOOST_CHECK(!kernel::CheckedSupplyAdd(acc, -2 * COIN, "test"));
    BOOST_CHECK_EQUAL(acc, std::numeric_limits<CAmount>::min() + COIN); // unchanged
}

// MNH-7 F3: the exact int64 boundary of CheckedSupplyAdd. A sum that lands on
// INT64_MAX is accepted; one satoshi more is the overflow, and the total stays put.
BOOST_AUTO_TEST_CASE(supply_accumulator_int64_boundary)
{
    constexpr CAmount max{std::numeric_limits<CAmount>::max()};
    constexpr CAmount x{COIN};
    CAmount acc{max - x};
    BOOST_CHECK(kernel::CheckedSupplyAdd(acc, x, "test"));
    BOOST_CHECK_EQUAL(acc, max);
    BOOST_CHECK(!kernel::CheckedSupplyAdd(acc, 1, "test"));
    BOOST_CHECK_EQUAL(acc, max);

    // The same at the negative end.
    constexpr CAmount min{std::numeric_limits<CAmount>::min()};
    acc = min + x;
    BOOST_CHECK(kernel::CheckedSupplyAdd(acc, -x, "test"));
    BOOST_CHECK_EQUAL(acc, min);
    BOOST_CHECK(!kernel::CheckedSupplyAdd(acc, -1, "test"));
    BOOST_CHECK_EQUAL(acc, min);
}

// The UTXO total without -coinstatsindex: ComputeUTXOStats over the coins view.
BOOST_FIXTURE_TEST_CASE(utxo_total_supply_checked, ChainTestingSetup)
{
    LoadVerifyActivateChainstate();
    auto& chainman{*m_node.chainman};
    const uint256 genesis_hash{WITH_LOCK(chainman.GetMutex(), return chainman.ActiveChain().Genesis()->GetBlockHash())};

    CCoinsViewDB view{DBParams{.path = "", .cache_bytes = 1_MiB, .memory_only = true}, CoinsViewOptions{}};
    const CScript spk{CScript() << OP_TRUE};

    // 30,000,000 MNH in two coins: above MAX_MONEY, accepted.
    {
        CCoinsViewCache cache{&view, /*deterministic=*/true};
        cache.SetBestBlock(genesis_hash);
        cache.AddCoin(COutPoint{Txid::FromUint256(uint256::ONE), 0}, Coin{CTxOut{15'000'000 * COIN, spk}, 1, false}, /*possible_overwrite=*/false);
        cache.AddCoin(COutPoint{Txid::FromUint256(uint256::ONE), 1}, Coin{CTxOut{15'000'000 * COIN, spk}, 1, false}, /*possible_overwrite=*/false);
        cache.Flush();
    }
    {
        const auto stats{kernel::ComputeUTXOStats(kernel::CoinStatsHashType::NONE, view, chainman.m_blockman, {})};
        BOOST_REQUIRE(stats.has_value());
        BOOST_REQUIRE(stats->total_amount.has_value());
        BOOST_CHECK_EQUAL(*stats->total_amount, 30'000'000 * COIN);
        // gettxoutsetinfo renders it.
        BOOST_CHECK_EQUAL(TotalAmountOrThrow(*stats), 30'000'000 * COIN);
    }

    // Coins that push the total over int64: the defined error. Each coin is
    // 2e17 sat (2,000,000,000 MNH), above MAX_MONEY; 47 of them exceed
    // INT64_MAX (47 x 2e17 = 9.4e18). The total becomes unavailable and
    // gettxoutsetinfo returns an RPC error.
    {
        CCoinsViewCache cache{&view, /*deterministic=*/true};
        cache.SetBestBlock(genesis_hash);
        for (uint32_t i = 0; i < 47; ++i) {
            cache.AddCoin(COutPoint{Txid::FromUint256(uint256::ONE), i + 2}, Coin{CTxOut{2'000'000'000 * COIN, spk}, 1, false}, /*possible_overwrite=*/false);
        }
        cache.Flush();
    }
    {
        const auto stats{kernel::ComputeUTXOStats(kernel::CoinStatsHashType::NONE, view, chainman.m_blockman, {})};
        BOOST_REQUIRE(stats.has_value());
        BOOST_CHECK(!stats->total_amount.has_value());
        try {
            TotalAmountOrThrow(*stats);
            BOOST_FAIL("expected an RPC error for an overflowed total_amount");
        } catch (UniValue& e) {
            BOOST_CHECK_EQUAL(e["code"].getInt<int>(), RPC_MISC_ERROR);
            BOOST_CHECK_EQUAL(e["message"].get_str(), "total_amount overflowed int64; the supply total is unavailable");
        }
    }
}

// Reaches the private running totals and CustomAppend of CoinStatsIndex (friend in index/coinstatsindex.h).
class CoinStatsIndexTest
{
public:
    static constexpr CAmount CoinStatsIndex::* kTotalAmount{&CoinStatsIndex::m_total_amount};
    static constexpr CAmount CoinStatsIndex::* kTotalSubsidy{&CoinStatsIndex::m_total_subsidy};
    static constexpr CAmount CoinStatsIndex::* kUnspendablesGenesisBlock{&CoinStatsIndex::m_total_unspendables_genesis_block};
    static constexpr CAmount CoinStatsIndex::* kUnspendablesBip30{&CoinStatsIndex::m_total_unspendables_bip30};
    static constexpr CAmount CoinStatsIndex::* kUnspendablesScripts{&CoinStatsIndex::m_total_unspendables_scripts};
    static constexpr CAmount CoinStatsIndex::* kUnspendablesUnclaimedRewards{&CoinStatsIndex::m_total_unspendables_unclaimed_rewards};

    static bool Append(CoinStatsIndex& index, const interfaces::BlockInfo& block) { return index.CustomAppend(block); }
};

// The regtest chain with the Menhir subsidy floor: every height the tests use pays a nonzero subsidy.
struct MnhRegTestSetup : TestingSetup {
    MnhRegTestSetup() : TestingSetup{ChainType::MNHREGTEST} {}
};

static const uint256 kHash0{uint256::ONE};
static const uint256 kHash1{"0000000000000000000000000000000000000000000000000000000000000002"};

// A block for CustomAppend at height > 0: vtx[0] is a coinbase paying `coinbase_outs`; when `spent` is not
// empty, vtx[1] spends one undo coin per value in it, and `undo` receives the matching undo data.
static CBlock MakeCraftedBlock(const std::vector<CTxOut>& coinbase_outs, const std::vector<CAmount>& spent, CBlockUndo& undo)
{
    CBlock block;
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint{});
    coinbase.vout = coinbase_outs;
    block.vtx.push_back(MakeTransactionRef(coinbase));
    if (!spent.empty()) {
        CMutableTransaction spend;
        CTxUndo tx_undo;
        for (uint32_t i{0}; i < spent.size(); ++i) {
            spend.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), i});
            tx_undo.vprevout.emplace_back(CTxOut{spent[i], CScript() << OP_TRUE}, /*nHeightIn=*/1, /*fCoinBaseIn=*/false);
        }
        block.vtx.push_back(MakeTransactionRef(spend));
        undo.vtxundo.push_back(std::move(tx_undo));
    }
    return block;
}

// Appends one block through the friend seam; `prev` is null for the genesis block (height 0).
static bool AppendCrafted(CoinStatsIndex& index, const uint256& hash, const uint256* prev, int height, const CBlock* data = nullptr, const CBlockUndo* undo = nullptr)
{
    interfaces::BlockInfo block{hash};
    block.prev_hash = prev;
    block.height = height;
    block.data = data;
    block.undo_data = undo;
    return CoinStatsIndexTest::Append(index, block);
}

// MNH-7 F1: the six checks of CoinStatsIndex::CustomAppend, plus the BIP30 one. A running total starts at 0 and
// needs more than INT64_MAX satoshi to overflow, so each test seeds one total near INT64_MAX and crosses it with
// crafted block data. The failing add returns false and leaves the total unchanged.
BOOST_FIXTURE_TEST_CASE(coinstats_overflow_total_subsidy, MnhRegTestSetup)
{
    CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, /*f_memory=*/true};
    const CAmount seed{std::numeric_limits<CAmount>::max() - 1};
    index.*CoinStatsIndexTest::kTotalSubsidy = seed;
    // Genesis subsidy: the first check of CustomAppend (line 115).
    BOOST_CHECK(!AppendCrafted(index, kHash0, nullptr, 0));
    BOOST_CHECK_EQUAL(index.*CoinStatsIndexTest::kTotalSubsidy, seed);
}

BOOST_FIXTURE_TEST_CASE(coinstats_overflow_unspendables_genesis_block, MnhRegTestSetup)
{
    CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, /*f_memory=*/true};
    const CAmount seed{std::numeric_limits<CAmount>::max() - 1};
    index.*CoinStatsIndexTest::kUnspendablesGenesisBlock = seed;
    BOOST_CHECK(!AppendCrafted(index, kHash0, nullptr, 0));
    BOOST_CHECK_EQUAL(index.*CoinStatsIndexTest::kUnspendablesGenesisBlock, seed);
}

BOOST_FIXTURE_TEST_CASE(coinstats_overflow_unspendables_bip30, MnhRegTestSetup)
{
    CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, /*f_memory=*/true};
    BOOST_REQUIRE(AppendCrafted(index, kHash0, nullptr, 0));
    // Height 91722 is a block IsBIP30Unspendable names: its coinbase is the duplicate, and its subsidy is the add.
    const uint256 bip30_hash{"00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e"};
    BOOST_REQUIRE_GT(GetBlockSubsidy(91722, Params().GetConsensus()), 0);
    const CAmount seed{std::numeric_limits<CAmount>::max() - 1};
    index.*CoinStatsIndexTest::kUnspendablesBip30 = seed;
    CBlockUndo undo;
    const CBlock block{MakeCraftedBlock({}, {}, undo)};
    BOOST_CHECK(!AppendCrafted(index, bip30_hash, &kHash0, 91722, &block));
    BOOST_CHECK_EQUAL(index.*CoinStatsIndexTest::kUnspendablesBip30, seed);
}

BOOST_FIXTURE_TEST_CASE(coinstats_overflow_unspendables_scripts, MnhRegTestSetup)
{
    CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, /*f_memory=*/true};
    BOOST_REQUIRE(AppendCrafted(index, kHash0, nullptr, 0));
    const CAmount seed{std::numeric_limits<CAmount>::max() - 1};
    index.*CoinStatsIndexTest::kUnspendablesScripts = seed;
    // A 2 sat OP_RETURN output is unspendable: the add that crosses INT64_MAX.
    CBlockUndo undo;
    const CBlock block{MakeCraftedBlock({CTxOut{2, CScript() << OP_RETURN}}, {}, undo)};
    BOOST_CHECK(!AppendCrafted(index, kHash1, &kHash0, 1, &block));
    BOOST_CHECK_EQUAL(index.*CoinStatsIndexTest::kUnspendablesScripts, seed);
}

BOOST_FIXTURE_TEST_CASE(coinstats_overflow_total_amount_add, MnhRegTestSetup)
{
    CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, /*f_memory=*/true};
    BOOST_REQUIRE(AppendCrafted(index, kHash0, nullptr, 0));
    const CAmount seed{std::numeric_limits<CAmount>::max() - 1};
    index.*CoinStatsIndexTest::kTotalAmount = seed;
    // A spendable 2 sat coinbase output: the add that crosses INT64_MAX (line 158).
    CBlockUndo undo;
    const CBlock block{MakeCraftedBlock({CTxOut{2, CScript() << OP_TRUE}}, {}, undo)};
    BOOST_CHECK(!AppendCrafted(index, kHash1, &kHash0, 1, &block));
    BOOST_CHECK_EQUAL(index.*CoinStatsIndexTest::kTotalAmount, seed);
}

BOOST_FIXTURE_TEST_CASE(coinstats_overflow_total_amount_spend, MnhRegTestSetup)
{
    CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, /*f_memory=*/true};
    BOOST_REQUIRE(AppendCrafted(index, kHash0, nullptr, 0));
    const CAmount seed{std::numeric_limits<CAmount>::min() + 1};
    index.*CoinStatsIndexTest::kTotalAmount = seed;
    // Spending a 2 sat coin subtracts it: the subtraction from INT64_MIN + 1 is the overflow (line 175).
    CBlockUndo undo;
    const CBlock block{MakeCraftedBlock({}, {2}, undo)};
    BOOST_CHECK(!AppendCrafted(index, kHash1, &kHash0, 1, &block, &undo));
    BOOST_CHECK_EQUAL(index.*CoinStatsIndexTest::kTotalAmount, seed);
}

BOOST_FIXTURE_TEST_CASE(coinstats_overflow_unspendables_unclaimed_rewards, MnhRegTestSetup)
{
    CoinStatsIndex index{interfaces::MakeChain(m_node), 1_MiB, /*f_memory=*/true};
    BOOST_REQUIRE(AppendCrafted(index, kHash0, nullptr, 0));
    const CAmount seed{std::numeric_limits<CAmount>::max() - 1};
    index.*CoinStatsIndexTest::kUnspendablesUnclaimedRewards = seed;
    // Spending INT64_MAX balances the block, so its unclaimed amount is one subsidy plus one sat (line 192).
    CBlockUndo undo;
    const CBlock block{MakeCraftedBlock({}, {std::numeric_limits<CAmount>::max()}, undo)};
    BOOST_CHECK(!AppendCrafted(index, kHash1, &kHash0, 1, &block, &undo));
    BOOST_CHECK_EQUAL(index.*CoinStatsIndexTest::kUnspendablesUnclaimedRewards, seed);
}

//! Adds `count` coins of `value` paying OP_TRUE to the active chainstate's cache, numbered from `first`.
//! The RPCs below flush that cache to the coins DB before they read the set.
static void AddOpTrueCoins(Chainstate& chainstate, uint32_t first, uint32_t count, CAmount value)
{
    LOCK(::cs_main);
    CCoinsViewCache& tip{chainstate.CoinsTip()};
    for (uint32_t i{first}; i < first + count; ++i) {
        tip.AddCoin(COutPoint{Txid::FromUint256(uint256::ONE), i}, Coin{CTxOut{value, CScript() << OP_TRUE}, 1, false}, /*possible_overwrite=*/false);
    }
}

//! Runs an RPC through the command table, as the HTTP server does: returns the result, or throws the error object.
static UniValue CallRpc(node::NodeContext& node, const std::string& method, const UniValue& params)
{
    JSONRPCRequest request;
    request.context = &node;
    request.strMethod = method;
    request.params = params;
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    return tableRPC.execute(request);
}

static bool IsOverflowError(const UniValue& err)
{
    return err.find_value("code").getInt<int>() == RPC_MISC_ERROR &&
           err.find_value("message").get_str() == "total_amount overflowed int64; the supply total is unavailable";
}

// MNH-7 F2 (O2): gettxoutsetinfo renders an overflowed total as RPC_MISC_ERROR, through the RPC call site.
BOOST_FIXTURE_TEST_CASE(gettxoutsetinfo_overflowed_total, TestChain100Setup)
{
    Chainstate& chainstate{m_node.chainman->ActiveChainstate()};
    UniValue params{UniValue::VARR};
    params.push_back("none");
    AddOpTrueCoins(chainstate, /*first=*/0, /*count=*/2, 15'000'000 * COIN);
    BOOST_CHECK(CallRpc(m_node, "gettxoutsetinfo", params).exists("total_amount"));
    // 47 coins of 2e17 sat: the total passes INT64_MAX.
    AddOpTrueCoins(chainstate, /*first=*/2, /*count=*/47, 2'000'000'000 * COIN);
    BOOST_CHECK_EXCEPTION(CallRpc(m_node, "gettxoutsetinfo", params), UniValue, IsOverflowError);
}

// MNH-7 F4: scantxoutset sums the coins it returns with CheckedSupplyAdd and reports an overflow the same way.
BOOST_FIXTURE_TEST_CASE(scantxoutset_overflowed_total, TestChain100Setup)
{
    Chainstate& chainstate{m_node.chainman->ActiveChainstate()};
    UniValue scanobjects{UniValue::VARR};
    scanobjects.push_back("raw(51)");
    UniValue params{UniValue::VARR};
    params.push_back("start");
    params.push_back(scanobjects);
    AddOpTrueCoins(chainstate, /*first=*/0, /*count=*/2, 15'000'000 * COIN);
    UniValue found{CallRpc(m_node, "scantxoutset", params)};
    BOOST_CHECK_EQUAL(found.find_value("unspents").size(), 2U);
    // 47 coins of 2e17 sat: the scanned total passes INT64_MAX.
    AddOpTrueCoins(chainstate, /*first=*/2, /*count=*/47, 2'000'000'000 * COIN);
    BOOST_CHECK_EXCEPTION(CallRpc(m_node, "scantxoutset", params), UniValue, IsOverflowError);
}

BOOST_AUTO_TEST_SUITE_END()

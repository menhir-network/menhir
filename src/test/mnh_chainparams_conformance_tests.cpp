// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// MNH-102: the consensus and policy parameters of the Menhir chains, row by row against DESIGN.md, section "Chain
// parameters". The tables below mirror that section: one initializer per row, in the row's order. A cell that DESIGN
// gives as "(upstream)" is the upstream value of its parent chain (#6057) and is asserted here at that value.

#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <kernel/chainparams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace {

/** One row per field of Consensus::Params; the vDeployments entry of its one deployment is split into six rows. */
struct ExpectedConsensus {
    uint256 hashGenesisBlock;
    int nSubsidyHalvingInterval;
    size_t script_flag_exceptions; //!< number of entries
    int BIP34Height;
    uint256 BIP34Hash;
    int BIP65Height;
    int BIP66Height;
    int CSVHeight;
    int SegwitHeight;
    int MinBIP9WarningHeight;
    int testdummy_bit;
    int64_t testdummy_nStartTime;
    int64_t testdummy_nTimeout;
    int testdummy_min_activation_height;
    uint32_t testdummy_threshold;
    uint32_t testdummy_period;
    uint256 powLimit;
    bool fPowAllowMinDifficultyBlocks;
    bool enforce_BIP94;
    bool fPowNoRetargeting;
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    uint256 nMinimumChainWork;
    uint256 defaultAssumeValid;
    bool signet_blocks;
    std::vector<uint8_t> signet_challenge;
    bool pq_only_outputs;
    bool p2mr;
    bool p2mr_operand_limit;
    bool witness_prune_supported;
    uint256 witness_prune_anchor;
    int32_t nAuxpowVersionBit;
    uint16_t nAuxpowChainId;
    int nAuxpowStartHeight;
    CAmount nSubsidyFloor;
    int64_t nAsertHalfLife;
    bool fAsertRelative;
    int64_t nTestAlgoHeight;
};

/** The Menhir policy parameters of a chain, one row each (CChainParams and HeadersSyncParams). */
struct ExpectedPolicy {
    bool punish_consensus_invalid_tx; //!< PunishConsensusInvalidTx()
    bool mnh_reorg_restore;           //!< MnhReorgRestore()
    unsigned int disconnected_tx_pool_bytes; //!< DisconnectedTxPoolBytes()
    bool cut_off_presync_restart;     //!< CutOffPresyncRestart()
    bool mlkem_transport;             //!< MlkemTransport()
    bool swap_offers;                 //!< SwapOffers()
    bool mnh_consolidation;           //!< MnhConsolidation()
    size_t redownload_buffer_size;    //!< HeadersSync().redownload_buffer_size
    size_t commitment_period;         //!< HeadersSync().commitment_period
};

void CheckConsensus(const Consensus::Params& c, const ExpectedConsensus& e)
{
    // Exhaustiveness: the binding names every data member of Consensus::Params, in declaration order. A field added to
    // the struct breaks the build here until the field has a name, a row in DESIGN.md and a check below.
    const auto& [hashGenesisBlock, nSubsidyHalvingInterval, script_flag_exceptions, BIP34Height, BIP34Hash,
                 BIP65Height, BIP66Height, CSVHeight, SegwitHeight, MinBIP9WarningHeight, vDeployments, powLimit,
                 fPowAllowMinDifficultyBlocks, enforce_BIP94, fPowNoRetargeting, nPowTargetSpacing,
                 nPowTargetTimespan, nMinimumChainWork, defaultAssumeValid, signet_blocks, signet_challenge,
                 pq_only_outputs, p2mr, p2mr_operand_limit, witness_prune_supported, witness_prune_anchor,
                 nAuxpowVersionBit, nAuxpowChainId, nAuxpowStartHeight, nSubsidyFloor, nAsertHalfLife,
                 fAsertRelative, nTestAlgoHeight] = c;
    BOOST_CHECK_EQUAL(vDeployments.size(), 1U); // a second deployment needs its own rows
    const auto& testdummy{vDeployments[Consensus::DEPLOYMENT_TESTDUMMY]};
    BOOST_CHECK(hashGenesisBlock == e.hashGenesisBlock);
    BOOST_CHECK_EQUAL(nSubsidyHalvingInterval, e.nSubsidyHalvingInterval);
    BOOST_CHECK_EQUAL(script_flag_exceptions.size(), e.script_flag_exceptions);
    BOOST_CHECK_EQUAL(BIP34Height, e.BIP34Height);
    BOOST_CHECK(BIP34Hash == e.BIP34Hash);
    BOOST_CHECK_EQUAL(BIP65Height, e.BIP65Height);
    BOOST_CHECK_EQUAL(BIP66Height, e.BIP66Height);
    BOOST_CHECK_EQUAL(CSVHeight, e.CSVHeight);
    BOOST_CHECK_EQUAL(SegwitHeight, e.SegwitHeight);
    BOOST_CHECK_EQUAL(MinBIP9WarningHeight, e.MinBIP9WarningHeight);
    BOOST_CHECK_EQUAL(testdummy.bit, e.testdummy_bit);
    BOOST_CHECK_EQUAL(testdummy.nStartTime, e.testdummy_nStartTime);
    BOOST_CHECK_EQUAL(testdummy.nTimeout, e.testdummy_nTimeout);
    BOOST_CHECK_EQUAL(testdummy.min_activation_height, e.testdummy_min_activation_height);
    BOOST_CHECK_EQUAL(testdummy.threshold, e.testdummy_threshold);
    BOOST_CHECK_EQUAL(testdummy.period, e.testdummy_period);
    BOOST_CHECK(powLimit == e.powLimit);
    BOOST_CHECK_EQUAL(fPowAllowMinDifficultyBlocks, e.fPowAllowMinDifficultyBlocks);
    BOOST_CHECK_EQUAL(enforce_BIP94, e.enforce_BIP94);
    BOOST_CHECK_EQUAL(fPowNoRetargeting, e.fPowNoRetargeting);
    BOOST_CHECK_EQUAL(nPowTargetSpacing, e.nPowTargetSpacing);
    BOOST_CHECK_EQUAL(nPowTargetTimespan, e.nPowTargetTimespan);
    BOOST_CHECK(nMinimumChainWork == e.nMinimumChainWork);
    BOOST_CHECK(defaultAssumeValid == e.defaultAssumeValid);
    BOOST_CHECK_EQUAL(signet_blocks, e.signet_blocks);
    BOOST_CHECK(signet_challenge == e.signet_challenge);
    BOOST_CHECK_EQUAL(pq_only_outputs, e.pq_only_outputs);
    BOOST_CHECK_EQUAL(p2mr, e.p2mr);
    BOOST_CHECK_EQUAL(p2mr_operand_limit, e.p2mr_operand_limit);
    BOOST_CHECK_EQUAL(witness_prune_supported, e.witness_prune_supported);
    BOOST_CHECK(witness_prune_anchor == e.witness_prune_anchor);
    BOOST_CHECK_EQUAL(nAuxpowVersionBit, e.nAuxpowVersionBit);
    BOOST_CHECK_EQUAL(nAuxpowChainId, e.nAuxpowChainId);
    BOOST_CHECK_EQUAL(nAuxpowStartHeight, e.nAuxpowStartHeight);
    BOOST_CHECK_EQUAL(nSubsidyFloor, e.nSubsidyFloor);
    BOOST_CHECK_EQUAL(nAsertHalfLife, e.nAsertHalfLife);
    BOOST_CHECK_EQUAL(fAsertRelative, e.fAsertRelative);
    BOOST_CHECK_EQUAL(nTestAlgoHeight, e.nTestAlgoHeight);
}

void CheckPolicy(const CChainParams& p, const ExpectedPolicy& e)
{
    BOOST_CHECK_EQUAL(p.PunishConsensusInvalidTx(), e.punish_consensus_invalid_tx);
    BOOST_CHECK_EQUAL(p.MnhReorgRestore(), e.mnh_reorg_restore);
    BOOST_CHECK_EQUAL(p.DisconnectedTxPoolBytes(), e.disconnected_tx_pool_bytes);
    BOOST_CHECK_EQUAL(p.CutOffPresyncRestart(), e.cut_off_presync_restart);
    BOOST_CHECK_EQUAL(p.MlkemTransport(), e.mlkem_transport);
    BOOST_CHECK_EQUAL(p.SwapOffers(), e.swap_offers);
    BOOST_CHECK_EQUAL(p.MnhConsolidation(), e.mnh_consolidation);
    BOOST_CHECK_EQUAL(p.HeadersSync().redownload_buffer_size, e.redownload_buffer_size);
    BOOST_CHECK_EQUAL(p.HeadersSync().commitment_period, e.commitment_period);
}

// DESIGN.md "Chain parameters", column main.
const ExpectedConsensus kMainConsensus{
    .hashGenesisBlock = uint256{"00000000765c63aea629e48fc9452e19ce591b889151cc57cd88869f9ad680cd"},
    .nSubsidyHalvingInterval = 210000,
    .script_flag_exceptions = 0,
    .BIP34Height = 1,
    .BIP34Hash = uint256{},
    .BIP65Height = 1,
    .BIP66Height = 1,
    .CSVHeight = 1,
    .SegwitHeight = 0,
    .MinBIP9WarningHeight = 0,
    .testdummy_bit = 28,
    .testdummy_nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE,
    .testdummy_nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT,   // upstream
    .testdummy_min_activation_height = 0,                           // upstream
    .testdummy_threshold = 1815,                                    // upstream
    .testdummy_period = 2016,                                       // upstream
    .powLimit = uint256{"00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
    .fPowAllowMinDifficultyBlocks = false,
    .enforce_BIP94 = false,                                         // upstream
    .fPowNoRetargeting = false,                                     // upstream
    .nPowTargetSpacing = 600,
    .nPowTargetTimespan = 14 * 24 * 60 * 60,                        // upstream
    .nMinimumChainWork = uint256{},
    .defaultAssumeValid = uint256{},
    .signet_blocks = false,                                         // upstream
    .signet_challenge = {},                                         // upstream
    .pq_only_outputs = true,
    .p2mr = true,
    .p2mr_operand_limit = true,
    .witness_prune_supported = true,
    .witness_prune_anchor = uint256{},
    .nAuxpowVersionBit = 8,
    .nAuxpowChainId = 0x4d5e,
    .nAuxpowStartHeight = 1,
    .nSubsidyFloor = 78125000,
    .nAsertHalfLife = 21600,
    .fAsertRelative = true,
    .nTestAlgoHeight = 0,
};

const ExpectedPolicy kMainPolicy{
    .punish_consensus_invalid_tx = true,
    .mnh_reorg_restore = true,
    .disconnected_tx_pool_bytes = 40'000'000,
    .cut_off_presync_restart = true,
    .mlkem_transport = true,
    .swap_offers = false,
    .mnh_consolidation = true,
    .redownload_buffer_size = 15400,
    .commitment_period = 649,                                       // upstream
};

// DESIGN.md "Chain parameters", column test.
const ExpectedConsensus kTestConsensus{
    .hashGenesisBlock = uint256{"00000141eca2f0bd7e6d59a19f8b8d3520b37fb9580f46bdae0bb5fc03c9c57b"},
    .nSubsidyHalvingInterval = 210000,
    .script_flag_exceptions = 0,
    .BIP34Height = 1,
    .BIP34Hash = uint256{},
    .BIP65Height = 1,
    .BIP66Height = 1,
    .CSVHeight = 1,
    .SegwitHeight = 0,
    .MinBIP9WarningHeight = 0,
    .testdummy_bit = 28,
    .testdummy_nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE,
    .testdummy_nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT,   // upstream
    .testdummy_min_activation_height = 0,                           // upstream
    .testdummy_threshold = 1512,                                    // upstream
    .testdummy_period = 2016,                                       // upstream
    .powLimit = uint256{"000001ffff000000000000000000000000000000000000000000000000000000"},
    .fPowAllowMinDifficultyBlocks = false,
    .enforce_BIP94 = false,                                         // upstream
    .fPowNoRetargeting = false,                                     // upstream
    .nPowTargetSpacing = 600,
    .nPowTargetTimespan = 14 * 24 * 60 * 60,                        // upstream
    .nMinimumChainWork = uint256{"0000000000000000000000000000000000000000000000000000000198d1f4df"}, // MNH-13.6 (#6539)
    .defaultAssumeValid = uint256{"dfa417a5b42533631222213a6fb1ac5b2ec1e4635c0e3eafc846fc55b1d0f410"}, // height 159, MNH-13.6 (#6539)
    .signet_blocks = false,                                         // upstream
    .signet_challenge = {},                                         // upstream
    .pq_only_outputs = true,
    .p2mr = true,
    .p2mr_operand_limit = true,
    .witness_prune_supported = true,
    .witness_prune_anchor = uint256{},
    .nAuxpowVersionBit = 8,
    .nAuxpowChainId = 0x4d7e,
    .nAuxpowStartHeight = 1,
    .nSubsidyFloor = 78125000,
    .nAsertHalfLife = 21600,
    .fAsertRelative = true,
    .nTestAlgoHeight = 0,
};

const ExpectedPolicy kTestPolicy{
    .punish_consensus_invalid_tx = true,
    .mnh_reorg_restore = true,
    .disconnected_tx_pool_bytes = 40'000'000,
    .cut_off_presync_restart = true,
    .mlkem_transport = true,
    .swap_offers = true,
    .mnh_consolidation = true,
    .redownload_buffer_size = 14613,
    .commitment_period = 682,                                       // upstream
};

// DESIGN.md "Chain parameters", column mnhdevnet. The genesis is per devnet (DESIGN, "Chain `mnhdevnet`"), so the hash
// below is the one of the genesis that MakeDevnet builds from its test input. The other fields are a devnet with the
// defaults of its options (spacing 600 s, half-life 21,600 s, the testnet powLimit).
const ExpectedConsensus kDevnetConsensus{
    .hashGenesisBlock = uint256{"0000004a7725ae0d511e24cda54fb94075b5b1874c27f6bf1084df5a8c93428f"},
    .nSubsidyHalvingInterval = 210000,
    .script_flag_exceptions = 0,
    .BIP34Height = 1,
    .BIP34Hash = uint256{},
    .BIP65Height = 1,
    .BIP66Height = 1,
    .CSVHeight = 1,
    .SegwitHeight = 0,
    .MinBIP9WarningHeight = 0,
    .testdummy_bit = 28,
    .testdummy_nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE,
    .testdummy_nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT,   // upstream
    .testdummy_min_activation_height = 0,                           // upstream
    .testdummy_threshold = 1512,                                    // upstream
    .testdummy_period = 2016,                                       // upstream
    .powLimit = uint256{"000001ffff000000000000000000000000000000000000000000000000000000"},
    .fPowAllowMinDifficultyBlocks = false,
    .enforce_BIP94 = false,                                         // upstream
    .fPowNoRetargeting = false,                                     // upstream
    .nPowTargetSpacing = 600,
    .nPowTargetTimespan = 14 * 24 * 60 * 60,                        // upstream
    .nMinimumChainWork = uint256{},
    .defaultAssumeValid = uint256{},
    .signet_blocks = false,                                         // upstream
    .signet_challenge = {},                                         // upstream
    .pq_only_outputs = true,
    .p2mr = true,
    .p2mr_operand_limit = false,
    .witness_prune_supported = true,
    .witness_prune_anchor = uint256{},
    .nAuxpowVersionBit = 8,
    .nAuxpowChainId = 0x4dd1,
    .nAuxpowStartHeight = 1,
    .nSubsidyFloor = 78125000,
    .nAsertHalfLife = 21600,
    .fAsertRelative = true,
    .nTestAlgoHeight = 0,
};

const ExpectedPolicy kDevnetPolicy{
    .punish_consensus_invalid_tx = true,                            // #6057 (AUD-20261202-4)
    .mnh_reorg_restore = true,                                      // #6057 (AUD-20261202-4)
    .disconnected_tx_pool_bytes = 40'000'000,                       // #6057 (AUD-20261202-4)
    .cut_off_presync_restart = true,                                // #6057 (AUD-20261202-4)
    .mlkem_transport = true,                                        // #6057 (AUD-20261202-4)
    .swap_offers = true,
    .mnh_consolidation = true,
    .redownload_buffer_size = 14613,
    .commitment_period = 682,                                       // upstream
};

// DESIGN.md "Chain parameters", column mnhregtest. Its values are upstream regtest's (base f0de87f040) except the
// Menhir rows, which carry the Phase 1 contract and the option defaults.
const ExpectedConsensus kMnhRegTestConsensus{
    .hashGenesisBlock = uint256{"0de7ab905988de616730a0be0eb48d3156a819229714d6c7b3ab4b26ad7912f4"},
    .nSubsidyHalvingInterval = 150,
    .script_flag_exceptions = 0,
    .BIP34Height = 1,
    .BIP34Hash = uint256{},
    .BIP65Height = 1,
    .BIP66Height = 1,
    .CSVHeight = 1,
    .SegwitHeight = 0,
    .MinBIP9WarningHeight = 0,
    .testdummy_bit = 28,
    .testdummy_nStartTime = 0,
    .testdummy_nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT,
    .testdummy_min_activation_height = 0,
    .testdummy_threshold = 108,
    .testdummy_period = 144,
    .powLimit = uint256{"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
    .fPowAllowMinDifficultyBlocks = true,
    .enforce_BIP94 = false,
    .fPowNoRetargeting = true,
    .nPowTargetSpacing = 600,
    .nPowTargetTimespan = 24 * 60 * 60,
    .nMinimumChainWork = uint256{},
    .defaultAssumeValid = uint256{},
    .signet_blocks = false,
    .signet_challenge = {},
    .pq_only_outputs = true,
    .p2mr = true,
    .p2mr_operand_limit = true,
    .witness_prune_supported = true,
    .witness_prune_anchor = uint256{},
    .nAuxpowVersionBit = 8,
    .nAuxpowChainId = 0x4dd1,
    .nAuxpowStartHeight = 1,
    .nSubsidyFloor = 78125000,
    .nAsertHalfLife = 0,
    .fAsertRelative = false,
    .nTestAlgoHeight = 0,
};

const ExpectedPolicy kMnhRegTestPolicy{
    .punish_consensus_invalid_tx = true,
    .mnh_reorg_restore = true,
    .disconnected_tx_pool_bytes = 40'000'000,
    .cut_off_presync_restart = true,
    .mlkem_transport = true,
    .swap_offers = true,
    .mnh_consolidation = true,
    .redownload_buffer_size = 7017,
    .commitment_period = 275,
};

/**
 * mnhdevnet with the defaults of its options (MNH-58, mnhdevnet::Resolve). The genesis time, nonce and bits are the
 * test input of the devnet row; the stored genesis hash is checked by CChainParams::MnhDevnet, which throws otherwise.
 */
std::unique_ptr<const CChainParams> MakeDevnet()
{
    CChainParams::MnhDevnetOptions opts{};
    opts.genesis.time = 1795564800;
    opts.genesis.nonce = 10843567;
    opts.genesis.bits = 0x1e01ffff;
    opts.genesis.spacing = 600;
    opts.genesis.half_life = 21600;
    opts.genesis.pow_limit = uint256{"000001ffff000000000000000000000000000000000000000000000000000000"};
    opts.genesis.hash = uint256{"0000004a7725ae0d511e24cda54fb94075b5b1874c27f6bf1084df5a8c93428f"};
    return CChainParams::MnhDevnet(opts);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(mnh_chainparams_conformance_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(main_matches_design)
{
    SelectParams(ChainType::MAIN);
    BOOST_TEST_CONTEXT("main") {
        CheckConsensus(Params().GetConsensus(), kMainConsensus);
        CheckPolicy(Params(), kMainPolicy);
    }
}

BOOST_AUTO_TEST_CASE(test_matches_design)
{
    SelectParams(ChainType::TESTNET);
    BOOST_TEST_CONTEXT("test") {
        CheckConsensus(Params().GetConsensus(), kTestConsensus);
        CheckPolicy(Params(), kTestPolicy);
    }
}

BOOST_AUTO_TEST_CASE(mnhdevnet_matches_design)
{
    const auto devnet{MakeDevnet()};
    BOOST_TEST_CONTEXT("mnhdevnet") {
        CheckConsensus(devnet->GetConsensus(), kDevnetConsensus);
        CheckPolicy(*devnet, kDevnetPolicy);
    }
}

BOOST_AUTO_TEST_CASE(mnhregtest_matches_design)
{
    SelectParams(ChainType::MNHREGTEST);
    BOOST_TEST_CONTEXT("mnhregtest") {
        CheckConsensus(Params().GetConsensus(), kMnhRegTestConsensus);
        CheckPolicy(Params(), kMnhRegTestPolicy);
    }
}

BOOST_AUTO_TEST_SUITE_END()

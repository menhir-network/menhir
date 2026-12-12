// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <common/args.h>
#include <consensus/params.h>
#include <kernel/chainparams.h>
#include <kernel/messagestartchars.h>
#include <mnhdevnet_genesis.h>
#include <pow.h>
#include <primitives/block.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/fs.h>
#include <util/string.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

/** Contract literals of mnhdevnet (MNH-58), pinned here. */
const MessageStartChars kDevnetMagic{0xd4, 0xce, 0xc8, 0xd3};
constexpr uint16_t kDevnetP2PPort{29446};
constexpr uint16_t kDevnetRPCPort{29445};
constexpr uint32_t kDevnetAuxChainId{0x4dd1};
const std::string kDevnetHRP{"mnhdev"};
const Bytes kDevnetPubkey{36}, kDevnetScript{40}, kDevnetSecret{164};
const Bytes kDevnetExtPub{0x04, 0x4d, 0x44, 0x50}, kDevnetExtSec{0x04, 0x4d, 0x44, 0x53};

/** The testnet powLimit: the default of mnhdevnet, and a CPU needs about 2^23 hashes per block at it. */
const uint256 kTestnetPowLimit{"000001ffff000000000000000000000000000000000000000000000000000000"};
/** A powLimit that a CPU passes in about 2^16 hashes: the short-interval variant of the tests. */
const uint256 kEasyPowLimit{"0000ffff00000000000000000000000000000000000000000000000000000000"};
constexpr uint32_t kGenesisTime{1795564800};

/** The chain datadir of mnhdevnet below a datadir root: root/mnhdevnet. */
fs::path ChainDir(const fs::path& root)
{
    return root / "mnhdevnet";
}

/**
 * Chain parameters of mnhdevnet started with a datadir root and command-line style options, through the same path as
 * menhird: the global args select the network (its datadir is root/mnhdevnet), then the parameters are read from them.
 */
std::unique_ptr<const CChainParams> DevnetParams(const fs::path& root, const std::vector<std::string>& opts)
{
    gArgs.ClearArgs();
    fs::create_directories(root);
    gArgs.ForceSetArg("-datadir", fs::PathToString(root));
    for (const std::string& o : opts) {
        const auto eq{o.find('=')};
        gArgs.ForceSetArg(o.substr(0, eq), o.substr(eq + 1));
    }
    gArgs.ClearPathCache();
    SelectBaseParams(ChainType::MNHDEVNET);
    return CreateChainParams(gArgs, ChainType::MNHDEVNET);
}

/** Parameters of mnhdevnet built directly from fields, without a datadir: the kernel path. */
std::unique_ptr<const CChainParams> KernelParams(uint32_t time, int64_t spacing, int64_t half_life, const uint256& pow_limit)
{
    CChainParams::MnhDevnetOptions opts{};
    opts.genesis.time = time;
    opts.genesis.spacing = spacing;
    opts.genesis.half_life = half_life;
    opts.genesis.pow_limit = pow_limit;
    opts.genesis.bits = UintToArith256(pow_limit).GetCompact();
    opts.genesis.nonce = MnhDevnetSearchNonce(time, opts.genesis.bits, pow_limit);
    opts.genesis.hash = MnhDevnetGenesisBlock(time, opts.genesis.nonce, opts.genesis.bits).GetHash();
    return CChainParams::MnhDevnet(opts);
}

std::string ReadFile(const fs::path& p)
{
    std::ifstream in{p.std_path(), std::ios::binary};
    return {std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

void WriteFile(const fs::path& p, const std::string& text)
{
    fs::create_directories(p.parent_path());
    std::ofstream out{p.std_path(), std::ios::binary | std::ios::trunc};
    out << text;
}

/** Replaces the first occurrence of `from` in the stored genesis file by `to`; the literal must be present. */
void EditStored(const fs::path& file, const std::string& from, const std::string& to)
{
    std::string text{ReadFile(file)};
    const auto at{text.find(from)};
    BOOST_REQUIRE_MESSAGE(at != std::string::npos, "literal not in the stored file: " + from);
    text.replace(at, from.size(), to);
    WriteFile(file, text);
}

/** Expected error of a refused start: the message names the problem. */
#define BOOST_CHECK_REFUSED(expr, text) \
    BOOST_CHECK_EXCEPTION(expr, std::runtime_error, [=](const std::runtime_error& e) { return std::string{e.what()}.find(text) != std::string::npos; })

} // namespace

BOOST_FIXTURE_TEST_SUITE(mnhdevnet_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(chain_type_names)
{
    BOOST_CHECK_EQUAL(ChainTypeToString(ChainType::MNHDEVNET), "mnhdevnet");
    BOOST_CHECK(ChainTypeFromString("mnhdevnet") == ChainType::MNHDEVNET);
    BOOST_CHECK(ChainTypeFromString("mnhdev") == std::nullopt);
    const auto params{KernelParams(kGenesisTime, 600, 7200, kTestnetPowLimit)};
    BOOST_CHECK_EQUAL(params->GetChainTypeString(), "mnhdevnet");
    BOOST_CHECK(params->GetChainType() == ChainType::MNHDEVNET);
    BOOST_CHECK(params->IsTestChain());
    BOOST_CHECK(GetNetworkForMagic(kDevnetMagic) == ChainType::MNHDEVNET);
}

BOOST_AUTO_TEST_CASE(identity_is_distinct)
{
    const auto dev{KernelParams(kGenesisTime, 600, 7200, kTestnetPowLimit)};
    BOOST_CHECK(dev->MessageStart() == kDevnetMagic);
    BOOST_CHECK_EQUAL(dev->GetDefaultPort(), kDevnetP2PPort);
    BOOST_CHECK_EQUAL(dev->Bech32HRP(), kDevnetHRP);
    BOOST_CHECK(dev->Base58Prefix(CChainParams::PUBKEY_ADDRESS) == kDevnetPubkey);
    BOOST_CHECK(dev->Base58Prefix(CChainParams::SCRIPT_ADDRESS) == kDevnetScript);
    BOOST_CHECK(dev->Base58Prefix(CChainParams::SECRET_KEY) == kDevnetSecret);
    BOOST_CHECK(dev->Base58Prefix(CChainParams::EXT_PUBLIC_KEY) == kDevnetExtPub);
    BOOST_CHECK(dev->Base58Prefix(CChainParams::EXT_SECRET_KEY) == kDevnetExtSec);
    BOOST_CHECK(dev->DNSSeeds().empty());
    BOOST_CHECK(dev->FixedSeeds().empty());
    BOOST_CHECK_EQUAL(dev->GetConsensus().nAuxpowChainId, kDevnetAuxChainId);
    BOOST_CHECK_EQUAL(dev->GetConsensus().nAuxpowStartHeight, 1); // MNH-101 (#5995): AuxPoW from height 1
    BOOST_CHECK_EQUAL(CreateBaseChainParams(ChainType::MNHDEVNET)->RPCPort(), kDevnetRPCPort);
    BOOST_CHECK_EQUAL(CreateBaseChainParams(ChainType::MNHDEVNET)->DataDir(), "mnhdevnet");

    // Every other chain, as its own parameters say (the base chains are read from their own build).
    for (const ChainType other : {ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST, ChainType::MNHREGTEST}) {
        BOOST_TEST_CONTEXT(ChainTypeToString(other)) {
            SelectParams(other);
            const CChainParams& p{Params()};
            BOOST_CHECK(p.MessageStart() != kDevnetMagic);
            BOOST_CHECK(p.GetDefaultPort() != kDevnetP2PPort);
            BOOST_CHECK(CreateBaseChainParams(other)->RPCPort() != kDevnetRPCPort);
            BOOST_CHECK(p.Bech32HRP() != kDevnetHRP);
            BOOST_CHECK(p.Base58Prefix(CChainParams::PUBKEY_ADDRESS) != kDevnetPubkey);
            BOOST_CHECK(p.Base58Prefix(CChainParams::SCRIPT_ADDRESS) != kDevnetScript);
            BOOST_CHECK(p.Base58Prefix(CChainParams::SECRET_KEY) != kDevnetSecret);
            BOOST_CHECK(p.Base58Prefix(CChainParams::EXT_PUBLIC_KEY) != kDevnetExtPub);
            BOOST_CHECK(p.Base58Prefix(CChainParams::EXT_SECRET_KEY) != kDevnetExtSec);
            // MNH-11.2 (DESIGN, merged mining): mnhregtest and mnhdevnet are both local chains with chain ID 0x4dd1, which
            // has no clash requirement; the chains that merge-mine with Bitcoin must stay apart from it.
            if (other == ChainType::MNHREGTEST) {
                BOOST_CHECK_EQUAL(p.GetConsensus().nAuxpowChainId, kDevnetAuxChainId);
            } else {
                BOOST_CHECK(p.GetConsensus().nAuxpowChainId != kDevnetAuxChainId);
            }
        }
    }
    BOOST_CHECK(GetNetworkForMagic(kDevnetMagic) == ChainType::MNHDEVNET);
}

BOOST_AUTO_TEST_CASE(other_chains_pinned)
{
    // Key fields of the chains that exist before MNH-58, as they are at the base: a change here is a defect.
    SelectParams(ChainType::MAIN);
    BOOST_CHECK(Params().MessageStart() == (MessageStartChars{0xd4, 0xce, 0xc8, 0xd0}));
    BOOST_CHECK_EQUAL(Params().GetDefaultPort(), 29333);
    BOOST_CHECK_EQUAL(Params().GetConsensus().nAuxpowChainId, 0x4d5e);
    BOOST_CHECK_EQUAL(Params().GetConsensus().nAuxpowStartHeight, 1); // MNH-101 (#5995)
    BOOST_CHECK(Params().GetConsensus().powLimit == uint256{"00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"});
    BOOST_CHECK_EQUAL(Params().GetConsensus().nAsertHalfLife, 21600); // MNH-6.7 (#5019, #5030): 6 h
    BOOST_CHECK_EQUAL(Params().Bech32HRP(), "mnh");
    SelectParams(ChainType::TESTNET);
    BOOST_CHECK(Params().MessageStart() == (MessageStartChars{0xd4, 0xce, 0xc8, 0xd1}));
    BOOST_CHECK_EQUAL(Params().GetDefaultPort(), 29335);
    BOOST_CHECK_EQUAL(Params().GetConsensus().nAuxpowChainId, 0x4d7e);
    BOOST_CHECK_EQUAL(Params().GetConsensus().nAuxpowStartHeight, 1); // MNH-101 (#5995)
    BOOST_CHECK(Params().GetConsensus().powLimit == uint256{"000001ffff000000000000000000000000000000000000000000000000000000"});
    BOOST_CHECK_EQUAL(Params().Bech32HRP(), "tmnh");
    SelectParams(ChainType::MNHREGTEST);
    BOOST_CHECK(Params().MessageStart() == (MessageStartChars{0xd4, 0xce, 0xc8, 0xd2}));
    BOOST_CHECK_EQUAL(Params().GetDefaultPort(), 29444);
    BOOST_CHECK_EQUAL(Params().Bech32HRP(), "mnhrt");
    BOOST_CHECK(Params().GenesisBlock().GetHash() == uint256{"0de7ab905988de616730a0be0eb48d3156a819229714d6c7b3ab4b26ad7912f4"});
}

BOOST_AUTO_TEST_CASE(consensus_copied_from_testnet)
{
    SelectParams(ChainType::TESTNET);
    const Consensus::Params t{Params().GetConsensus()};
    // MNH-6.7 (#5030): the copy of testnet's consensus takes the new half-life, as the equality with t below requires.
    const auto dev{KernelParams(kGenesisTime, 600, 21600, kTestnetPowLimit)};
    const Consensus::Params& d{dev->GetConsensus()};
    BOOST_CHECK_EQUAL(d.signet_blocks, t.signet_blocks);
    BOOST_CHECK_EQUAL(d.nSubsidyHalvingInterval, t.nSubsidyHalvingInterval);
    BOOST_CHECK_EQUAL(d.BIP34Height, t.BIP34Height);
    BOOST_CHECK(d.BIP34Hash == t.BIP34Hash);
    BOOST_CHECK_EQUAL(d.BIP65Height, t.BIP65Height);
    BOOST_CHECK_EQUAL(d.BIP66Height, t.BIP66Height);
    BOOST_CHECK_EQUAL(d.CSVHeight, t.CSVHeight);
    BOOST_CHECK_EQUAL(d.SegwitHeight, t.SegwitHeight);
    BOOST_CHECK_EQUAL(d.MinBIP9WarningHeight, t.MinBIP9WarningHeight);
    BOOST_CHECK(d.powLimit == t.powLimit);
    BOOST_CHECK_EQUAL(d.nPowTargetTimespan, t.nPowTargetTimespan);
    BOOST_CHECK_EQUAL(d.nPowTargetSpacing, t.nPowTargetSpacing);
    BOOST_CHECK_EQUAL(d.fPowAllowMinDifficultyBlocks, t.fPowAllowMinDifficultyBlocks);
    BOOST_CHECK_EQUAL(d.enforce_BIP94, t.enforce_BIP94);
    BOOST_CHECK_EQUAL(d.fPowNoRetargeting, t.fPowNoRetargeting);
    BOOST_CHECK_EQUAL(d.pq_only_outputs, t.pq_only_outputs);
    BOOST_CHECK_EQUAL(d.p2mr, t.p2mr);
    // MNH-91 (#5918, #5919): the operand limit is not on the live mnhdevnet; testnet, which the consensus above is copied from, has it.
    BOOST_CHECK(!d.p2mr_operand_limit);
    BOOST_CHECK(t.p2mr_operand_limit);
    BOOST_CHECK_EQUAL(d.nSubsidyFloor, t.nSubsidyFloor);
    BOOST_CHECK_EQUAL(d.nAsertHalfLife, t.nAsertHalfLife);
    BOOST_CHECK_EQUAL(d.nAuxpowVersionBit, t.nAuxpowVersionBit);
    // MNH-13.6 (#6539): testnet's launch minimum chain work and assume-valid block are not copied to a private devnet (DESIGN.md).
    BOOST_CHECK(d.nMinimumChainWork == uint256{});
    BOOST_CHECK(d.defaultAssumeValid == uint256{});
    BOOST_CHECK(t.nMinimumChainWork != uint256{});
    BOOST_CHECK(t.defaultAssumeValid != uint256{});
    for (size_t i{0}; i < Consensus::MAX_VERSION_BITS_DEPLOYMENTS; ++i) {
        BOOST_CHECK_EQUAL(d.vDeployments[i].bit, t.vDeployments[i].bit);
        BOOST_CHECK_EQUAL(d.vDeployments[i].nStartTime, t.vDeployments[i].nStartTime);
        BOOST_CHECK_EQUAL(d.vDeployments[i].nTimeout, t.vDeployments[i].nTimeout);
        BOOST_CHECK_EQUAL(d.vDeployments[i].min_activation_height, t.vDeployments[i].min_activation_height);
        BOOST_CHECK_EQUAL(d.vDeployments[i].threshold, t.vDeployments[i].threshold);
        BOOST_CHECK_EQUAL(d.vDeployments[i].period, t.vDeployments[i].period);
    }
    BOOST_CHECK_EQUAL(dev->MlkemTransport(), Params().MlkemTransport());
    BOOST_CHECK_EQUAL(dev->PruneAfterHeight(), 1000);
    BOOST_CHECK_EQUAL(dev->HeadersSync().commitment_period, 682);
    BOOST_CHECK_EQUAL(dev->HeadersSync().redownload_buffer_size, 14613);
    BOOST_CHECK(dev->GetAvailableSnapshotHeights().empty());
    BOOST_CHECK_EQUAL(dev->TxData().nTime, 0);
}

BOOST_AUTO_TEST_CASE(genesis_defaults_are_stored_and_kept)
{
    const fs::path root{m_path_root / "defaults"};
    const auto first{DevnetParams(root, {"-mnhdevnetgenesistime=" + util::ToString(kGenesisTime)})};
    const uint256 hash{first->GenesisBlock().GetHash()};
    BOOST_CHECK_EQUAL(first->GenesisBlock().nTime, kGenesisTime);
    BOOST_CHECK_EQUAL(first->GetConsensus().nPowTargetSpacing, 600);
    BOOST_CHECK_EQUAL(first->GetConsensus().nAsertHalfLife, 21600); // MNH-6.7 (#5019, #5030): the default of a fresh devnet
    BOOST_CHECK(first->GetConsensus().powLimit == kTestnetPowLimit);
    BOOST_CHECK_EQUAL(first->GenesisBlock().nBits, 0x1e01ffffU);
    const fs::path stored{ChainDir(root) / mnhdevnet::GENESIS_FILE};
    BOOST_REQUIRE(fs::exists(stored));
    const std::string text{ReadFile(stored)};

    // A restart with no option reads the stored genesis and writes nothing.
    const auto again{DevnetParams(root, {})};
    BOOST_CHECK(again->GenesisBlock().GetHash() == hash);
    BOOST_CHECK_EQUAL(again->GenesisBlock().nBits, 0x1e01ffffU);
    BOOST_CHECK_EQUAL(ReadFile(stored), text);

    // A restart with the same time agrees and is accepted.
    const auto same{DevnetParams(root, {"-mnhdevnetgenesistime=" + util::ToString(kGenesisTime)})};
    BOOST_CHECK(same->GenesisBlock().GetHash() == hash);
}

BOOST_AUTO_TEST_CASE(explicit_short_variant_is_stored)
{
    const fs::path root{m_path_root / "short"};
    const std::vector<std::string> opts{
        "-mnhdevnetgenesistime=" + util::ToString(kGenesisTime),
        "-mnhdevnetspacing=1",
        "-mnhdevnethalflife=12",
        "-mnhdevnetpowlimit=" + kEasyPowLimit.GetHex(),
    };
    const auto first{DevnetParams(root, opts)};
    BOOST_CHECK_EQUAL(first->GetConsensus().nPowTargetSpacing, 1);
    BOOST_CHECK_EQUAL(first->GetConsensus().nAsertHalfLife, 12);
    BOOST_CHECK(first->GetConsensus().powLimit == kEasyPowLimit);
    BOOST_CHECK_EQUAL(first->GenesisBlock().nBits, UintToArith256(kEasyPowLimit).GetCompact());

    // Restart with the same options, and restart with none: the stored values decide.
    BOOST_CHECK(DevnetParams(root, opts)->GenesisBlock().GetHash() == first->GenesisBlock().GetHash());
    const auto bare{DevnetParams(root, {})};
    BOOST_CHECK(bare->GenesisBlock().GetHash() == first->GenesisBlock().GetHash());
    BOOST_CHECK_EQUAL(bare->GetConsensus().nPowTargetSpacing, 1);
    BOOST_CHECK_EQUAL(bare->GetConsensus().nAsertHalfLife, 12);
    BOOST_CHECK(bare->GetConsensus().powLimit == kEasyPowLimit);
}

BOOST_AUTO_TEST_CASE(explicit_options_must_agree_with_the_stored_genesis)
{
    const fs::path root{m_path_root / "disagree"};
    const std::vector<std::string> opts{
        "-mnhdevnetgenesistime=" + util::ToString(kGenesisTime),
        "-mnhdevnetspacing=1",
        "-mnhdevnethalflife=12",
        "-mnhdevnetpowlimit=" + kEasyPowLimit.GetHex(),
    };
    (void)DevnetParams(root, opts);
    BOOST_CHECK_REFUSED(DevnetParams(root, {"-mnhdevnetgenesistime=" + util::ToString(kGenesisTime + 1)}), "disagrees with the stored genesis time");
    BOOST_CHECK_REFUSED(DevnetParams(root, {"-mnhdevnetspacing=2"}), "disagrees with the stored spacing");
    BOOST_CHECK_REFUSED(DevnetParams(root, {"-mnhdevnethalflife=13"}), "disagrees with the stored half-life");
    BOOST_CHECK_REFUSED(DevnetParams(root, {"-mnhdevnetpowlimit=" + kTestnetPowLimit.GetHex()}), "disagrees with the stored powLimit");
}

BOOST_AUTO_TEST_CASE(edited_genesis_file_is_refused)
{
    const fs::path root{m_path_root / "edited"};
    (void)DevnetParams(root, {"-mnhdevnetgenesistime=" + util::ToString(kGenesisTime), "-mnhdevnetspacing=1", "-mnhdevnethalflife=12", "-mnhdevnetpowlimit=" + kEasyPowLimit.GetHex()});
    const fs::path stored{ChainDir(root) / mnhdevnet::GENESIS_FILE};
    const std::string original{ReadFile(stored)};

    // Each edit is applied to a fresh copy of the original file.
    const auto refused = [&](const std::string& from, const std::string& to, const std::string& text) {
        WriteFile(stored, original);
        EditStored(stored, from, to);
        BOOST_CHECK_REFUSED(DevnetParams(root, {}), text);
        WriteFile(stored, original);
    };
    refused("\"nonce\": ", "\"nonce\": 9", "does not match its genesis fields");
    refused("\"hash\": \"", "\"hash\": \"0", "is not a valid genesis file");
    refused("\"spacing\": 1", "\"spacing\": 2", "checksum does not match");
    refused("\"half_life\": 12", "\"half_life\": 13", "checksum does not match");
    refused("\"pow_limit\": \"0000ffff", "\"pow_limit\": \"0000fffe", "checksum does not match");
    refused("\"time\": 1795564800", "\"time\": 1795564801", "does not match its genesis fields");

    // The original file still starts the chain.
    BOOST_CHECK(DevnetParams(root, {})->GenesisBlock().nTime == kGenesisTime);
}

BOOST_AUTO_TEST_CASE(first_start_needs_a_genesis_time)
{
    BOOST_CHECK_REFUSED(DevnetParams(m_path_root / "notime", {}), "-mnhdevnetgenesistime=<unix> is required on the first start");
    BOOST_CHECK(!fs::exists(ChainDir(m_path_root / "notime")));
}

BOOST_AUTO_TEST_CASE(malformed_option_values_are_refused)
{
    const fs::path root{m_path_root / "badopts"};
    BOOST_CHECK_REFUSED(DevnetParams(root, {"-mnhdevnetgenesistime=abc"}), "-mnhdevnetgenesistime must be a unix time");
    BOOST_CHECK_REFUSED(DevnetParams(root, {"-mnhdevnetgenesistime=-1"}), "-mnhdevnetgenesistime must be a unix time");
    BOOST_CHECK_REFUSED(DevnetParams(root, {"-mnhdevnetgenesistime=1795564800", "-mnhdevnetspacing=0"}), "-mnhdevnetspacing must be");
    BOOST_CHECK_REFUSED(DevnetParams(root, {"-mnhdevnetgenesistime=1795564800", "-mnhdevnethalflife=x"}), "-mnhdevnethalflife must be");
    BOOST_CHECK_REFUSED(DevnetParams(root, {"-mnhdevnetgenesistime=1795564800", "-mnhdevnetpowlimit=zz"}), "-mnhdevnetpowlimit must be");
    BOOST_CHECK_REFUSED(DevnetParams(root, {"-mnhdevnetgenesistime=1795564800", "-mnhdevnetpowlimit=" + uint256{}.GetHex()}), "-mnhdevnetpowlimit must be");
    BOOST_CHECK(!fs::exists(ChainDir(root)));
}

BOOST_AUTO_TEST_CASE(unreadable_genesis_file_is_refused)
{
    const fs::path root{m_path_root / "unreadable"};
    fs::create_directories(ChainDir(root) / mnhdevnet::GENESIS_FILE);
    BOOST_CHECK_REFUSED(DevnetParams(root, {}), "cannot be read");
}

BOOST_AUTO_TEST_CASE(stored_file_parse_errors)
{
    const fs::path root{m_path_root / "parse"};
    const fs::path stored{ChainDir(root) / mnhdevnet::GENESIS_FILE};
    (void)DevnetParams(root, {"-mnhdevnetgenesistime=" + util::ToString(kGenesisTime)});
    const std::string good{ReadFile(stored)};
    std::string err;
    BOOST_CHECK(mnhdevnet::Parse(good, err).has_value());
    BOOST_CHECK(!mnhdevnet::Parse("not json", err));
    BOOST_CHECK(!mnhdevnet::Parse("[1,2]", err));
    BOOST_CHECK(!mnhdevnet::Parse("{}", err));
    BOOST_CHECK(!mnhdevnet::Parse("{\"time\": \"x\"}", err));
    BOOST_CHECK(!mnhdevnet::Parse(good.substr(0, good.find("\"nonce\"")) + good.substr(good.find("\"bits\"")), err));
    BOOST_CHECK(!mnhdevnet::Parse(good.substr(0, good.find("\"hash\"")) + "\"hash\": \"zz\", \"checksum\": \"00\"}", err));
    BOOST_CHECK(!mnhdevnet::Parse(good.substr(0, good.find("\"time\"")) + "\"time\": 4294967296" + good.substr(good.find(",", good.find("\"time\"")) ), err));
    BOOST_CHECK(!mnhdevnet::Parse(good.substr(0, good.find("\"pow_limit\"")) + "\"pow_limit\": \"zz\"" + good.substr(good.find(",", good.find("\"pow_limit\"")) ), err));
    BOOST_CHECK(!mnhdevnet::Parse(good.substr(0, good.find("\"checksum\"")) + "\"checksum\": 7}", err));
    BOOST_CHECK(!mnhdevnet::Parse(good.substr(0, good.find("\"time\"")) + "\"time\": 1.5" + good.substr(good.find(",", good.find("\"time\"")) ), err));
    BOOST_CHECK(!mnhdevnet::Parse(good.substr(0, good.find("\"spacing\"")) + "\"spacing\": \"600\"" + good.substr(good.find(",", good.find("\"spacing\"")) ), err));
}

BOOST_AUTO_TEST_CASE(kernel_refuses_inconsistent_genesis)
{
    CChainParams::MnhDevnetOptions good{};
    good.genesis.time = kGenesisTime;
    good.genesis.spacing = 600;
    good.genesis.half_life = 7200;
    good.genesis.pow_limit = kTestnetPowLimit;
    good.genesis.bits = 0x1e01ffffU;
    good.genesis.nonce = *std::optional<uint32_t>{MnhDevnetSearchNonce(good.genesis.time, good.genesis.bits, good.genesis.pow_limit)};
    good.genesis.hash = MnhDevnetGenesisBlock(good.genesis.time, good.genesis.nonce, good.genesis.bits).GetHash();
    BOOST_CHECK(CChainParams::MnhDevnet(good));

    auto bad_hash{good};
    bad_hash.genesis.hash = uint256{"0000000000000000000000000000000000000000000000000000000000000001"};
    BOOST_CHECK_REFUSED(CChainParams::MnhDevnet(bad_hash), "does not match its genesis fields");

    auto bad_bits{good};
    bad_bits.genesis.bits = 0x1d00ffffU;
    bad_bits.genesis.hash = MnhDevnetGenesisBlock(bad_bits.genesis.time, bad_bits.genesis.nonce, bad_bits.genesis.bits).GetHash();
    BOOST_CHECK_REFUSED(CChainParams::MnhDevnet(bad_bits), "bits are not the compact powLimit");

    auto no_work{good};
    no_work.genesis.nonce = 0;
    no_work.genesis.hash = MnhDevnetGenesisBlock(no_work.genesis.time, 0, no_work.genesis.bits).GetHash();
    BOOST_CHECK_REFUSED(CChainParams::MnhDevnet(no_work), "genesis does not meet its target");

    auto zero_spacing{good};
    zero_spacing.genesis.spacing = 0;
    BOOST_CHECK_REFUSED(CChainParams::MnhDevnet(zero_spacing), "spacing and half-life must be positive");
    auto zero_half{good};
    zero_half.genesis.half_life = 0;
    BOOST_CHECK_REFUSED(CChainParams::MnhDevnet(zero_half), "spacing and half-life must be positive");
    auto zero_limit{good};
    zero_limit.genesis.pow_limit = uint256{};
    BOOST_CHECK_REFUSED(CChainParams::MnhDevnet(zero_limit), "powLimit must be nonzero");
}

BOOST_AUTO_TEST_CASE(search_finds_the_lowest_nonce_or_none)
{
    const uint32_t bits{UintToArith256(kEasyPowLimit).GetCompact()};
    const uint32_t nonce{MnhDevnetSearchNonce(kGenesisTime, bits, kEasyPowLimit)};
    BOOST_CHECK(CheckProofOfWork(MnhDevnetGenesisBlock(kGenesisTime, nonce, bits).GetHash(), bits, [&] {
        Consensus::Params p; p.powLimit = kEasyPowLimit; return p; }()));
    for (uint32_t n{0}; n < nonce; ++n) {
        BOOST_REQUIRE(!CheckProofOfWork(MnhDevnetGenesisBlock(kGenesisTime, n, bits).GetHash(), bits, [&] {
            Consensus::Params p; p.powLimit = kEasyPowLimit; return p; }()));
    }
    BOOST_CHECK_THROW(MnhDevnetSearchNonce(kGenesisTime, 0x1e01ffffU, kTestnetPowLimit, 1), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(restart_keeps_the_first_target)
{
    // The stored genesis is the ASERT anchor: block 1 gets the same target before and after a restart.
    const fs::path root{m_path_root / "restart"};
    const auto first{DevnetParams(root, {"-mnhdevnetgenesistime=" + util::ToString(kGenesisTime), "-mnhdevnetspacing=1", "-mnhdevnethalflife=12", "-mnhdevnetpowlimit=" + kEasyPowLimit.GetHex()})};
    const auto target_of_block1 = [](const CChainParams& p) {
        CBlockIndex genesis{};
        genesis.nHeight = 0;
        genesis.nTime = p.GenesisBlock().nTime;
        genesis.nTimeMax = genesis.nTime;  // the high-water clock of the anchor: m(X) = max(m(parent), X.time)
        genesis.nBits = p.GenesisBlock().nBits;
        CBlockIndex block1{};
        block1.pprev = &genesis;
        block1.pskip = &genesis;
        block1.nHeight = 1;
        block1.nTime = genesis.nTime + 1;
        block1.nTimeMax = std::max(genesis.nTimeMax, block1.nTime);
        block1.nBits = genesis.nBits;
        CBlockHeader header{};
        header.nTime = block1.nTime;
        return GetNextWorkRequired(&block1, &header, p.GetConsensus());
    };
    const unsigned int before{target_of_block1(*first)};
    const auto second{DevnetParams(root, {})};
    BOOST_CHECK_EQUAL(target_of_block1(*second), before);
    BOOST_CHECK_EQUAL(second->GenesisBlock().nBits, first->GenesisBlock().nBits);
}

// MNH-6.7 (CTO #5019, #5030): the ASERT half-life of every chain of the inventory, read from CChainParams: 6 h (21,600 s)
// on Menhir main, test and the mnhdevnet default; 0 on the three chains that keep the upstream retarget; mnhregtest
// only from -mnhasert; a devnet started with an explicit half-life keeps it. The value is not a literal of the chain
// construction here, so a chain that misses the change fails in this test.
BOOST_AUTO_TEST_CASE(asert_half_life_of_every_chain)
{
    constexpr int64_t MENHIR_HALF_LIFE{21600};

    BOOST_TEST_CONTEXT("Menhir main and test") {
        BOOST_CHECK_EQUAL(CChainParams::Main()->GetConsensus().nAsertHalfLife, MENHIR_HALF_LIFE);
        BOOST_CHECK_EQUAL(CChainParams::TestNet()->GetConsensus().nAsertHalfLife, MENHIR_HALF_LIFE);
    }

    // TestNet4, signet and regtest never set the field, so the upstream retarget is untouched (Bitcoin's regtest
    // here, not mnhregtest).
    for (const auto& chain : {CChainParams::TestNet4(), CChainParams::SigNet(), CChainParams::RegTest()}) {
        BOOST_CHECK_EQUAL(chain->GetConsensus().nAsertHalfLife, 0);
    }

    // mnhregtest takes the value only from -mnhasert (src/chainparams.cpp, init help "default: unset"): 0 without
    // it, the given seconds with it. The arguments are its own object, so the global ones are left as they were.
    ArgsManager args;
    BOOST_CHECK_EQUAL(CreateChainParams(args, ChainType::MNHREGTEST)->GetConsensus().nAsertHalfLife, 0);
    args.ForceSetArg("-mnhasert", "43200");
    // The given seconds, whatever the Menhir chains use: mnhregtest's value is its own (MNH-6.7).
    BOOST_CHECK_EQUAL(CreateChainParams(args, ChainType::MNHREGTEST)->GetConsensus().nAsertHalfLife, 43200);

    // mnhdevnet: the default of a fresh datadir, and an explicit half-life, which the stored genesis keeps.
    const auto devnet{DevnetParams(m_path_root / "half_life_default", {"-mnhdevnetgenesistime=" + util::ToString(kGenesisTime)})};
    BOOST_CHECK_EQUAL(devnet->GetConsensus().nAsertHalfLife, MENHIR_HALF_LIFE);
    const auto explicit_half_life{DevnetParams(m_path_root / "half_life_explicit", {"-mnhdevnetgenesistime=" + util::ToString(kGenesisTime), "-mnhdevnethalflife=12"})};
    BOOST_CHECK_EQUAL(explicit_half_life->GetConsensus().nAsertHalfLife, 12);
}

BOOST_AUTO_TEST_SUITE_END()

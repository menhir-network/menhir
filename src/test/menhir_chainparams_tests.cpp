// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <base58.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <chainparamsseeds.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <key.h>
#include <key_io.h>
#include <kernel/chainparams.h>
#include <kernel/messagestartchars.h>
#include <net.h>
#include <pow.h>
#include <primitives/block.h>
#include <pubkey.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <variant>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

/** Base58 version bytes of the five classes, in CChainParams::Base58Type order. */
struct Prefixes {
    Bytes pubkey;
    Bytes script;
    Bytes secret;
    Bytes ext_pub;
    Bytes ext_sec;
};

/** Contract literals (DESIGN.md, Phase 2 contract) of one Menhir chain. */
struct MenhirChain {
    ChainType chain;
    MessageStartChars magic;
    uint16_t p2p_port;
    uint16_t rpc_port;
    std::string datadir;
    std::string hrp;
    Prefixes base58;
    uint256 pow_limit;
    bool min_difficulty;
    int64_t asert_half_life; //!< MNH-6: ADR 0004 (provisional, #4457)
    uint32_t bits;
    uint32_t nonce;
    uint256 genesis_hash;
    uint256 merkle_root;
    std::string scriptsig_hex;
    int32_t aux_bit;
    uint16_t aux_chain_id;
    uint256 min_chain_work;
    uint256 assume_valid;
    std::vector<std::string> dns_seeds;
    uint64_t assumed_blockchain_size;
    uint64_t assumed_chain_state_size;
};

const MenhirChain kMain{
    .chain = ChainType::MAIN,
    .magic = {0xd4, 0xce, 0xc8, 0xd0},
    .p2p_port = 29333,
    .rpc_port = 29332,
    .datadir = "",
    .hrp = "mnh",
    .base58 = {{50}, {55}, {178}, {0x04, 0x4d, 0x4e, 0x50}, {0x04, 0x4d, 0x4e, 0x53}},
    .pow_limit = uint256{"00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
    .min_difficulty = false,
    .asert_half_life = 21600,
    .bits = 0x1d00ffff,
    .nonce = 1589696644U,
    .genesis_hash = uint256{"00000000765c63aea629e48fc9452e19ce591b889151cc57cd88869f9ad680cd"},
    .merkle_root = uint256{"ea85705b64c70fcb62784b109fae96a47afe5a7a63a35c4b62c84e4252632d4a"},
    .scriptsig_hex = "04ffff001d0104334d656e686972206d61696e2070726f766973696f6e616c2067656e657369732c207265706c61636564206279204d4e482d3238",
    .aux_bit = 8,
    .aux_chain_id = 0x4d5e,
    .min_chain_work = uint256{},
    .assume_valid = uint256{},
    .dns_seeds = {},
    .assumed_blockchain_size = 897,
    .assumed_chain_state_size = 14,
};

const MenhirChain kTest{
    .chain = ChainType::TESTNET,
    .magic = {0xd4, 0xce, 0xc8, 0xd1},
    .p2p_port = 29335,
    .rpc_port = 29334,
    .datadir = "mnhtest",
    .hrp = "tmnh",
    .base58 = {{65}, {68}, {193}, {0x04, 0x54, 0x4e, 0x50}, {0x04, 0x54, 0x4e, 0x53}},
    .pow_limit = uint256{"000001ffff000000000000000000000000000000000000000000000000000000"},
    .min_difficulty = false, // MNH-6: ASERT replaces minimum-difficulty blocks (ADR 0004)
    .asert_half_life = 21600,
    .bits = 0x1e01ffff,
    .nonce = 2495864,
    .genesis_hash = uint256{"00000141eca2f0bd7e6d59a19f8b8d3520b37fb9580f46bdae0bb5fc03c9c57b"},
    .merkle_root = uint256{"6daa50c158f3f031a087ad8852c3aeb49eb586b95a19ab16be616737d9a6c08f"},
    .scriptsig_hex = "04ffff001d0104304d656e68697220746573746e657420323032362d31312d32353a206f6e6520617373756d7074696f6e2c205348412d32",
    .aux_bit = 8,
    .aux_chain_id = 0x4d7e,
    // MNH-13.6 (#6539): block 159, 100 below live tip 259 measured on 2026-12-10.
    .min_chain_work = uint256{"0000000000000000000000000000000000000000000000000000000198d1f4df"},
    .assume_valid = uint256{"dfa417a5b42533631222213a6fb1ac5b2ec1e4635c0e3eafc846fc55b1d0f410"},
    .dns_seeds = {"seed.testnet.menhir-network.com."},
    .assumed_blockchain_size = 1,
    .assumed_chain_state_size = 1,
};

const std::array<const MenhirChain*, 2> kMenhirChains{&kMain, &kTest};

/** Bitcoin main and testnet version bytes, used only as foreign vectors. */
const Prefixes kBitcoinMain{{0}, {5}, {128}, {0x04, 0x88, 0xB2, 0x1E}, {0x04, 0x88, 0xAD, 0xE4}};
const Prefixes kBitcoinTestnet{{111}, {196}, {239}, {0x04, 0x35, 0x87, 0xCF}, {0x04, 0x35, 0x83, 0x94}};

/** mnhregtest version bytes (MNH-15.1, #4578 T9): shared with no chain, regtest's included. */
const Prefixes kMnhRegTest{{80}, {83}, {208}, {0x04, 0x52, 0x4e, 0x50}, {0x04, 0x52, 0x4e, 0x53}};

std::string Base58Check(const Bytes& prefix, std::span<const unsigned char> payload)
{
    Bytes data{prefix};
    data.insert(data.end(), payload.begin(), payload.end());
    return EncodeBase58Check(data);
}

/** One base58 string per class, all carrying the same payload, under the given version bytes. */
struct Encoded {
    std::string pubkey;
    std::string script;
    std::string secret;
    std::string ext_pub;
    std::string ext_sec;
};

Encoded EncodeWith(const Prefixes& p)
{
    const Bytes hash(20, 0x42);
    Bytes secret(32, 0x11);
    secret.push_back(0x01); // compressed flag
    CExtKey ext;
    ext.SetSeed(std::vector<std::byte>(32, std::byte{0x22}));
    unsigned char raw_prv[BIP32_EXTKEY_SIZE];
    ext.Encode(raw_prv);
    unsigned char raw_pub[BIP32_EXTKEY_SIZE];
    ext.Neuter().Encode(raw_pub);
    return {
        .pubkey = Base58Check(p.pubkey, hash),
        .script = Base58Check(p.script, hash),
        .secret = Base58Check(p.secret, secret),
        .ext_pub = Base58Check(p.ext_pub, raw_pub),
        .ext_sec = Base58Check(p.ext_sec, raw_prv),
    };
}

std::array<const Bytes*, 5> Classes(const Prefixes& p)
{
    return {&p.pubkey, &p.script, &p.secret, &p.ext_pub, &p.ext_sec};
}

/** The version bytes the code builds for one chain, read from its params. */
Prefixes BuiltPrefixes(ChainType chain)
{
    SelectParams(chain);
    const CChainParams& params{Params()};
    return Prefixes{params.Base58Prefix(CChainParams::PUBKEY_ADDRESS),
                    params.Base58Prefix(CChainParams::SCRIPT_ADDRESS),
                    params.Base58Prefix(CChainParams::SECRET_KEY),
                    params.Base58Prefix(CChainParams::EXT_PUBLIC_KEY),
                    params.Base58Prefix(CChainParams::EXT_SECRET_KEY)};
}

/** Pre-activation chain identities that must stay as they are at the base. */
struct UnchangedChain {
    ChainType chain;
    MessageStartChars magic;
    uint256 genesis_hash;
};

const std::array<UnchangedChain, 4> kUnchanged{{
    {ChainType::REGTEST, {0xfa, 0xbf, 0xb5, 0xda}, uint256{"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"}},
    {ChainType::MNHREGTEST, {0xd4, 0xce, 0xc8, 0xd2}, uint256{"0de7ab905988de616730a0be0eb48d3156a819229714d6c7b3ab4b26ad7912f4"}},
    {ChainType::TESTNET4, {0x1c, 0x16, 0x3f, 0x28}, uint256{"00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"}},
    {ChainType::SIGNET, {0x0a, 0x03, 0xcf, 0x40}, uint256{"00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"}},
}};

} // namespace

BOOST_FIXTURE_TEST_SUITE(menhir_chainparams_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(network_identity)
{
    for (const MenhirChain* lit : kMenhirChains) {
        BOOST_TEST_CONTEXT(ChainTypeToString(lit->chain)) {
            SelectParams(lit->chain);
            const CChainParams& params{Params()};
            BOOST_CHECK(params.MessageStart() == lit->magic);
            BOOST_CHECK_EQUAL(params.GetDefaultPort(), lit->p2p_port);
            BOOST_CHECK_EQUAL(CreateBaseChainParams(lit->chain)->RPCPort(), lit->rpc_port);
            BOOST_CHECK_EQUAL(CreateBaseChainParams(lit->chain)->DataDir(), lit->datadir);
            BOOST_CHECK_EQUAL(params.Bech32HRP(), lit->hrp);
            BOOST_CHECK(params.Base58Prefix(CChainParams::PUBKEY_ADDRESS) == lit->base58.pubkey);
            BOOST_CHECK(params.Base58Prefix(CChainParams::SCRIPT_ADDRESS) == lit->base58.script);
            BOOST_CHECK(params.Base58Prefix(CChainParams::SECRET_KEY) == lit->base58.secret);
            BOOST_CHECK(params.Base58Prefix(CChainParams::EXT_PUBLIC_KEY) == lit->base58.ext_pub);
            BOOST_CHECK(params.Base58Prefix(CChainParams::EXT_SECRET_KEY) == lit->base58.ext_sec);
            BOOST_CHECK(GetNetworkForMagic(lit->magic) == lit->chain);
        }
    }
}

BOOST_AUTO_TEST_CASE(consensus_literals)
{
    for (const MenhirChain* lit : kMenhirChains) {
        BOOST_TEST_CONTEXT(ChainTypeToString(lit->chain)) {
            SelectParams(lit->chain);
            const Consensus::Params& c{Params().GetConsensus()};
            BOOST_CHECK(c.pq_only_outputs);
            BOOST_CHECK(c.p2mr);
            BOOST_CHECK_EQUAL(c.BIP34Height, 1);
            BOOST_CHECK(c.BIP34Hash == uint256{});
            BOOST_CHECK_EQUAL(c.BIP65Height, 1);
            BOOST_CHECK_EQUAL(c.BIP66Height, 1);
            BOOST_CHECK_EQUAL(c.CSVHeight, 1);
            BOOST_CHECK_EQUAL(c.SegwitHeight, 0);
            BOOST_CHECK_EQUAL(c.MinBIP9WarningHeight, 0);
            BOOST_CHECK(c.script_flag_exceptions.empty());
            BOOST_CHECK_EQUAL(c.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime, Consensus::BIP9Deployment::NEVER_ACTIVE);
            BOOST_CHECK(c.powLimit == lit->pow_limit);
            BOOST_CHECK_EQUAL(c.fPowAllowMinDifficultyBlocks, lit->min_difficulty);
            BOOST_CHECK_EQUAL(c.nAsertHalfLife, lit->asert_half_life);
            BOOST_CHECK(c.nMinimumChainWork == lit->min_chain_work);
            BOOST_CHECK(c.defaultAssumeValid == lit->assume_valid);
            // Reserved for merged mining (#4314): fields set, no deployment uses the bit.
            BOOST_CHECK_EQUAL(c.nAuxpowVersionBit, lit->aux_bit);
            BOOST_CHECK_EQUAL(c.nAuxpowChainId, lit->aux_chain_id);
            for (const auto& dep : c.vDeployments) {
                BOOST_CHECK(dep.bit != lit->aux_bit);
            }
            BOOST_CHECK(Params().DNSSeeds() == lit->dns_seeds);
            BOOST_CHECK_EQUAL(Params().AssumedBlockchainSize(), lit->assumed_blockchain_size);
            BOOST_CHECK_EQUAL(Params().AssumedChainStateSize(), lit->assumed_chain_state_size);
            if (lit->chain == ChainType::TESTNET) {
                const std::vector<uint8_t> mnhtest_seeds(std::begin(chainparams_seed_mnhtest), std::end(chainparams_seed_mnhtest));
                BOOST_CHECK(Params().FixedSeeds() == mnhtest_seeds);
            } else {
                BOOST_CHECK(Params().FixedSeeds().empty());
            }
            BOOST_CHECK(Params().GetAvailableSnapshotHeights().empty());
            BOOST_CHECK_EQUAL(Params().TxData().nTime, 0);
            BOOST_CHECK_EQUAL(Params().TxData().tx_count, 0);
            BOOST_CHECK_EQUAL(Params().TxData().dTxRate, 0.0);
        }
    }
}

BOOST_AUTO_TEST_CASE(genesis_literals)
{
    for (const MenhirChain* lit : kMenhirChains) {
        BOOST_TEST_CONTEXT(ChainTypeToString(lit->chain)) {
            SelectParams(lit->chain);
            const Consensus::Params& c{Params().GetConsensus()};
            const CBlock& genesis{Params().GenesisBlock()};
            BOOST_CHECK(genesis.GetHash() == lit->genesis_hash);
            BOOST_CHECK(genesis.hashMerkleRoot == lit->merkle_root);
            BOOST_CHECK(c.hashGenesisBlock == lit->genesis_hash);
            BOOST_CHECK_EQUAL(genesis.nVersion, 1);
            BOOST_CHECK_EQUAL(genesis.nTime, 1795564800U);
            BOOST_CHECK_EQUAL(genesis.nBits, lit->bits);
            BOOST_CHECK_EQUAL(genesis.nNonce, lit->nonce);
            BOOST_CHECK(CheckProofOfWork(genesis.GetHash(), genesis.nBits, c));
            BOOST_REQUIRE_EQUAL(genesis.vtx.size(), 1U);
            const CTransaction& coinbase{*genesis.vtx[0]};
            BOOST_REQUIRE_EQUAL(coinbase.vin.size(), 1U);
            BOOST_CHECK_EQUAL(HexStr(coinbase.vin[0].scriptSig), lit->scriptsig_hex);
            BOOST_REQUIRE_EQUAL(coinbase.vout.size(), 1U);
            BOOST_CHECK_EQUAL(coinbase.vout[0].nValue, 50 * COIN);
            BOOST_CHECK(coinbase.vout[0].scriptPubKey == (CScript() << OP_RETURN));
            BOOST_CHECK_EQUAL(HexStr(coinbase.vout[0].scriptPubKey), "6a");
        }
    }
}

BOOST_AUTO_TEST_CASE(base58_classes_decode_only_on_their_chain)
{
    struct Issuer {
        std::string name;
        Encoded encoded;
        std::optional<ChainType> owner; // empty: a foreign (Bitcoin) prefix
    };
    const std::array<Issuer, 5> issuers{{
        {"menhir main", EncodeWith(kMain.base58), ChainType::MAIN},
        {"menhir test", EncodeWith(kTest.base58), ChainType::TESTNET},
        {"menhir regtest", EncodeWith(kMnhRegTest), ChainType::MNHREGTEST},
        {"bitcoin main", EncodeWith(kBitcoinMain), std::nullopt},
        {"bitcoin regtest", EncodeWith(kBitcoinTestnet), ChainType::REGTEST},
    }};
    // The Menhir chains and regtest decode, so mnhregtest and regtest are each checked against the other.
    const std::array<ChainType, 4> decoders{ChainType::MAIN, ChainType::TESTNET, ChainType::MNHREGTEST, ChainType::REGTEST};
    for (const ChainType decoder : decoders) {
        SelectParams(decoder);
        for (const Issuer& issuer : issuers) {
            BOOST_TEST_CONTEXT("decoder " << ChainTypeToString(decoder) << ", issuer " << issuer.name) {
                const bool expect{issuer.owner == decoder};
                const CTxDestination pkh{DecodeDestination(issuer.encoded.pubkey)};
                BOOST_CHECK_EQUAL(std::holds_alternative<PKHash>(pkh), expect);
                const CTxDestination sh{DecodeDestination(issuer.encoded.script)};
                BOOST_CHECK_EQUAL(std::holds_alternative<ScriptHash>(sh), expect);
                BOOST_CHECK_EQUAL(DecodeSecret(issuer.encoded.secret).IsValid(), expect);
                BOOST_CHECK_EQUAL(DecodeExtPubKey(issuer.encoded.ext_pub).pubkey.IsValid(), expect);
                BOOST_CHECK_EQUAL(DecodeExtKey(issuer.encoded.ext_sec).key.IsValid(), expect);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(base58_prefixes_pairwise_distinct)
{
    // The Menhir sides are read from the params the code builds, not from the literals: a code change that makes
    // two classes equal must fail here.
    const Prefixes main_code{BuiltPrefixes(ChainType::MAIN)};
    const Prefixes test_code{BuiltPrefixes(ChainType::TESTNET)};
    const Prefixes mnhregtest_code{BuiltPrefixes(ChainType::MNHREGTEST)};
    const std::array<const Prefixes*, 5> all{&main_code, &test_code, &mnhregtest_code, &kBitcoinMain, &kBitcoinTestnet};
    for (size_t i{0}; i < all.size(); ++i) {
        for (size_t j{i + 1}; j < all.size(); ++j) {
            const auto a{Classes(*all[i])};
            const auto b{Classes(*all[j])};
            for (size_t k{0}; k < a.size(); ++k) {
                BOOST_CHECK(*a[k] != *b[k]);
            }
        }
    }
}

// MNH-15.1: the version bytes the code builds for mnhregtest are the literals of kMnhRegTest.
BOOST_AUTO_TEST_CASE(mnhregtest_base58_literals)
{
    const Prefixes built{BuiltPrefixes(ChainType::MNHREGTEST)};
    BOOST_CHECK(built.pubkey == kMnhRegTest.pubkey);
    BOOST_CHECK(built.script == kMnhRegTest.script);
    BOOST_CHECK(built.secret == kMnhRegTest.secret);
    BOOST_CHECK(built.ext_pub == kMnhRegTest.ext_pub);
    BOOST_CHECK(built.ext_sec == kMnhRegTest.ext_sec);
}

// MNH-15.1: the upstream chains keep the upstream version bytes; only mnhregtest changed.
BOOST_AUTO_TEST_CASE(upstream_base58_unchanged)
{
    for (const ChainType chain : {ChainType::REGTEST, ChainType::TESTNET4, ChainType::SIGNET}) {
        BOOST_TEST_CONTEXT(ChainTypeToString(chain)) {
            const Prefixes built{BuiltPrefixes(chain)};
            BOOST_CHECK(built.pubkey == kBitcoinTestnet.pubkey);
            BOOST_CHECK(built.script == kBitcoinTestnet.script);
            BOOST_CHECK(built.secret == kBitcoinTestnet.secret);
            BOOST_CHECK(built.ext_pub == kBitcoinTestnet.ext_pub);
            BOOST_CHECK(built.ext_sec == kBitcoinTestnet.ext_sec);
        }
    }
}

BOOST_AUTO_TEST_CASE(unchanged_chains)
{
    for (const UnchangedChain& lit : kUnchanged) {
        BOOST_TEST_CONTEXT(ChainTypeToString(lit.chain)) {
            SelectParams(lit.chain);
            BOOST_CHECK(Params().MessageStart() == lit.magic);
            BOOST_CHECK(Params().GenesisBlock().GetHash() == lit.genesis_hash);
            // MNH-11.2: mnhregtest is the one chain of this list with merged mining (bit 8, chain ID 0x4dd1). Regtest,
            // testnet4 and signet keep 0 and 0. AuxPoW starts at height 1 on mnhregtest (MNH-101); the others never (INT_MAX).
            if (lit.chain == ChainType::MNHREGTEST) {
                BOOST_CHECK_EQUAL(Params().GetConsensus().nAuxpowVersionBit, 8);
                BOOST_CHECK_EQUAL(Params().GetConsensus().nAuxpowChainId, 0x4dd1);
            } else {
                BOOST_CHECK_EQUAL(Params().GetConsensus().nAuxpowVersionBit, 0);
                BOOST_CHECK_EQUAL(Params().GetConsensus().nAuxpowChainId, 0);
            }
            BOOST_CHECK_EQUAL(Params().GetConsensus().nAuxpowStartHeight, lit.chain == ChainType::MNHREGTEST ? 1 : std::numeric_limits<int>::max());
        }
    }
}

// MNH-10.1: the punishment of consensus-invalid transactions is set on the Menhir chains, and not on upstream regtest.
BOOST_AUTO_TEST_CASE(punish_consensus_invalid_tx_is_menhir_only)
{
    for (const MenhirChain* lit : kMenhirChains) {
        BOOST_TEST_CONTEXT(ChainTypeToString(lit->chain)) {
            SelectParams(lit->chain);
            BOOST_CHECK(Params().PunishConsensusInvalidTx());
        }
    }
    SelectParams(ChainType::REGTEST);
    BOOST_CHECK(!Params().PunishConsensusInvalidTx());
}

BOOST_AUTO_TEST_CASE(reorg_restore_pool_limit)
{
    // MNH-10.2 (#4562): the reorg disconnect pool holds 40,000,000 bytes on each Menhir chain, 20,000,000 upstream.
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::MNHREGTEST}) {
        BOOST_TEST_CONTEXT(ChainTypeToString(chain)) {
            SelectParams(chain);
            BOOST_CHECK(Params().MnhReorgRestore());
            BOOST_CHECK_EQUAL(Params().DisconnectedTxPoolBytes(), 40'000'000U);
        }
    }
    for (const ChainType chain : {ChainType::REGTEST, ChainType::TESTNET4, ChainType::SIGNET}) {
        BOOST_TEST_CONTEXT(ChainTypeToString(chain)) {
            SelectParams(chain);
            BOOST_CHECK(!Params().MnhReorgRestore());
            BOOST_CHECK_EQUAL(Params().DisconnectedTxPoolBytes(), 20'000'000U);
        }
    }
}

// MNH-76: a peer whose headers sync failed is cut off from a new presync on the Menhir chains, and not on upstream chains.
BOOST_AUTO_TEST_CASE(cut_off_presync_restart_is_menhir_only)
{
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::MNHREGTEST}) {
        BOOST_TEST_CONTEXT(ChainTypeToString(chain)) {
            SelectParams(chain);
            BOOST_CHECK(Params().CutOffPresyncRestart());
        }
    }
    for (const ChainType chain : {ChainType::REGTEST, ChainType::TESTNET4, ChainType::SIGNET}) {
        BOOST_TEST_CONTEXT(ChainTypeToString(chain)) {
            SelectParams(chain);
            BOOST_CHECK(!Params().CutOffPresyncRestart());
        }
    }
}

// MNH-13.6: DNS seeds, assume-valid, minimum chain work and assumed sizes stay at their base values on every chain
// other than test.
BOOST_AUTO_TEST_CASE(other_chains_launch_fields_unchanged)
{
    struct LaunchFields {
        ChainType chain;
        std::vector<std::string> dns_seeds;
        uint256 min_chain_work;
        uint256 assume_valid;
        uint64_t assumed_blockchain_size;
        uint64_t assumed_chain_state_size;
    };
    const std::array<LaunchFields, 5> unchanged{{
        {ChainType::MAIN, {}, uint256{}, uint256{}, 897, 14},
        {ChainType::TESTNET4,
         {"seed.testnet4.bitcoin.sprovoost.nl.", "seed.testnet4.wiz.biz."},
         uint256{"000000000000000000000000000000000000000000000e346a558455ade8eca9"},
         uint256{"0000000021df65b91665a342e26ceb05e54826ad7d8fcd40316230058fa3b865"},
         31, 2},
        {ChainType::SIGNET,
         {"seed.signet.bitcoin.sprovoost.nl.", "seed.signet.achownodes.xyz."},
         uint256{"00000000000000000000000000000000000000000000000000001090e9dc1520"},
         uint256{"00000002a5e0ba0498f1e9f4591af0b66b63c654665efe65206fd0ae7bbaf923"},
         25, 5},
        {ChainType::REGTEST, {"dummySeed.invalid."}, uint256{}, uint256{}, 0, 0},
        {ChainType::MNHREGTEST, {}, uint256{}, uint256{}, 0, 0},
    }};
    const auto check = [](const CChainParams& params, const LaunchFields& lit) {
        BOOST_CHECK(params.DNSSeeds() == lit.dns_seeds);
        BOOST_CHECK(params.GetConsensus().nMinimumChainWork == lit.min_chain_work);
        BOOST_CHECK(params.GetConsensus().defaultAssumeValid == lit.assume_valid);
        BOOST_CHECK_EQUAL(params.AssumedBlockchainSize(), lit.assumed_blockchain_size);
        BOOST_CHECK_EQUAL(params.AssumedChainStateSize(), lit.assumed_chain_state_size);
    };
    for (const LaunchFields& lit : unchanged) {
        BOOST_TEST_CONTEXT(ChainTypeToString(lit.chain)) {
            SelectParams(lit.chain);
            check(Params(), lit);
        }
    }
    BOOST_TEST_CONTEXT("mnhdevnet") {
        CChainParams::MnhDevnetOptions opts{};
        opts.genesis.time = 1795564800;
        opts.genesis.nonce = 10843567;
        opts.genesis.bits = 0x1e01ffff;
        opts.genesis.spacing = 600;
        opts.genesis.half_life = 21600;
        opts.genesis.pow_limit = uint256{"000001ffff000000000000000000000000000000000000000000000000000000"};
        opts.genesis.hash = uint256{"0000004a7725ae0d511e24cda54fb94075b5b1874c27f6bf1084df5a8c93428f"};
        const auto devnet{CChainParams::MnhDevnet(opts)};
        check(*devnet, {ChainType::MNHDEVNET, {}, uint256{}, uint256{}, 0, 0});
    }
}

// MNH-13.2: the Menhir test chain loads its fixed seeds from chainparams_seed_mnhtest (contrib/seeds/nodes_mnhtest.txt),
// and no Bitcoin list. The list is empty until MNH-13.6 fills it.
BOOST_AUTO_TEST_CASE(mnhtest_fixed_seeds_are_the_mnhtest_array)
{
    SelectParams(ChainType::TESTNET);
    const std::vector<uint8_t> array(std::begin(chainparams_seed_mnhtest), std::end(chainparams_seed_mnhtest));
    BOOST_CHECK(Params().FixedSeeds() == array);
    const auto from_chain{ConvertSeeds(Params().FixedSeeds())};
    const auto from_array{ConvertSeeds(array)};
    BOOST_REQUIRE_EQUAL(from_chain.size(), from_array.size());
    for (size_t i{0}; i < from_chain.size(); ++i) {
        BOOST_CHECK_EQUAL(from_chain[i].ToStringAddrPort(), from_array[i].ToStringAddrPort());
    }
}

// MNH-13.2: ConvertSeeds, the node's decoder of fixed seeds, reads the array that contrib/seeds/generate-seeds.py emits
// for two loopback entries, 127.0.0.1:29335 and [::1]:29335.
BOOST_AUTO_TEST_CASE(fixed_seeds_fixture_decodes_to_loopback)
{
    static constexpr uint8_t fixture[]{
        0x01,0x04,0x7f,0x00,0x00,0x01,0x72,0x97,
        0x02,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x72,0x97,
    };
    const auto addrs{ConvertSeeds(std::vector<uint8_t>(std::begin(fixture), std::end(fixture)))};
    BOOST_REQUIRE_EQUAL(addrs.size(), 2);
    BOOST_CHECK_EQUAL(addrs[0].ToStringAddrPort(), "127.0.0.1:29335");
    BOOST_CHECK_EQUAL(addrs[1].ToStringAddrPort(), "[::1]:29335");
}

BOOST_AUTO_TEST_SUITE_END()

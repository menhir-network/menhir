// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bech32.h>
#include <chainparamsbase.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <kernel/chainparams.h>
#include <kernel/messagestartchars.h>
#include <pow.h>
#include <primitives/block.h>
#include <script/script.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

BOOST_AUTO_TEST_SUITE(mnhregtest_tests)

BOOST_AUTO_TEST_CASE(chain_type_name)
{
    BOOST_CHECK_EQUAL(ChainTypeToString(ChainType::MNHREGTEST), "mnhregtest");
    BOOST_CHECK(ChainTypeFromString("mnhregtest") == ChainType::MNHREGTEST);
}

BOOST_AUTO_TEST_CASE(chain_params)
{
    const auto params{CChainParams::MnhRegTest()};
    BOOST_CHECK_EQUAL(params->GetChainTypeString(), "mnhregtest");
    BOOST_CHECK(params->GetChainType() == ChainType::MNHREGTEST);
    BOOST_CHECK(params->MessageStart() == (MessageStartChars{0xd4, 0xce, 0xc8, 0xd2}));
    BOOST_CHECK_EQUAL(params->GetDefaultPort(), 29444);
    BOOST_CHECK_EQUAL(params->Bech32HRP(), "mnhrt");
    BOOST_CHECK_EQUAL(CreateBaseChainParams(ChainType::MNHREGTEST)->RPCPort(), 29443);
    BOOST_CHECK_EQUAL(CreateBaseChainParams(ChainType::MNHREGTEST)->DataDir(), "mnhregtest");
    BOOST_CHECK(params->GetConsensus().pq_only_outputs);
    BOOST_CHECK(params->GetConsensus().p2mr);
    // Regtest behaviour is kept: mockable time, on-demand mining, test chain.
    BOOST_CHECK(params->IsMockableChain());
    BOOST_CHECK(params->MineBlocksOnDemand());
    BOOST_CHECK(params->IsTestChain());
    BOOST_CHECK(params->DefaultConsistencyChecks());
    BOOST_CHECK(params->GetConsensus().SegwitHeight == 0);
    BOOST_CHECK(GetNetworkForMagic(params->MessageStart()) == ChainType::MNHREGTEST);
}

BOOST_AUTO_TEST_CASE(pq_flags_only_on_menhir_chains)
{
    // MNH-5: main and test are Menhir chains now (see menhir_chainparams_tests.cpp); the upstream list is what remains.
    std::vector<std::unique_ptr<const CChainParams>> upstream;
    upstream.push_back(CChainParams::TestNet4());
    upstream.push_back(CChainParams::SigNet());
    upstream.push_back(CChainParams::RegTest());
    for (const auto& params : upstream) {
        BOOST_CHECK(!params->GetConsensus().pq_only_outputs);
        BOOST_CHECK(!params->GetConsensus().p2mr);
    }
    std::vector<std::unique_ptr<const CChainParams>> menhir;
    menhir.push_back(CChainParams::Main());
    menhir.push_back(CChainParams::TestNet());
    for (const auto& params : menhir) {
        BOOST_CHECK(params->GetConsensus().pq_only_outputs);
        BOOST_CHECK(params->GetConsensus().p2mr);
    }
}

BOOST_AUTO_TEST_CASE(genesis_block)
{
    const auto params{CChainParams::MnhRegTest()};
    const CBlock& genesis{params->GenesisBlock()};
    BOOST_CHECK(genesis.GetHash() == uint256{"0de7ab905988de616730a0be0eb48d3156a819229714d6c7b3ab4b26ad7912f4"});
    BOOST_CHECK(genesis.hashMerkleRoot == uint256{"d21326dde949eddac3577e3a8eb0637e9a22aeb7231ddda7097cde9eb001f26f"});
    BOOST_CHECK(params->GetConsensus().hashGenesisBlock == genesis.GetHash());
    BOOST_CHECK_EQUAL(genesis.nVersion, 1);
    BOOST_CHECK_EQUAL(genesis.nTime, 1795478400U);
    BOOST_CHECK_EQUAL(genesis.nBits, 0x207fffffU);
    BOOST_CHECK(CheckProofOfWork(genesis.GetHash(), genesis.nBits, params->GetConsensus()));

    BOOST_REQUIRE_EQUAL(genesis.vtx.size(), 1U);
    const CTransaction& coinbase{*genesis.vtx[0]};
    BOOST_REQUIRE_EQUAL(coinbase.vout.size(), 1U);
    BOOST_CHECK_EQUAL(coinbase.vout[0].nValue, 50 * COIN);
    BOOST_CHECK(coinbase.vout[0].scriptPubKey == (CScript() << OP_RETURN));
    const auto& sig{coinbase.vin[0].scriptSig};
    const std::string_view sig_view{reinterpret_cast<const char*>(sig.data()), sig.size()};
    BOOST_CHECK(sig_view.find("Menhir 2026-11-24: one assumption, SHA-2") != std::string_view::npos);
}

BOOST_AUTO_TEST_CASE(is_pay_to_merkle_root)
{
    const std::vector<unsigned char> root(32, 0x11);
    BOOST_CHECK((CScript() << OP_2 << root).IsPayToMerkleRoot());
    // 33-byte and 35-byte scripts: a 31-byte and a 33-byte push after OP_2.
    BOOST_CHECK(!(CScript() << OP_2 << std::vector<unsigned char>(31, 0x11)).IsPayToMerkleRoot());
    BOOST_CHECK(!(CScript() << OP_2 << std::vector<unsigned char>(33, 0x11)).IsPayToMerkleRoot());
    // Other witness versions with a 32-byte push.
    BOOST_CHECK(!(CScript() << OP_1 << root).IsPayToMerkleRoot());
    BOOST_CHECK(!(CScript() << OP_3 << root).IsPayToMerkleRoot());
    BOOST_CHECK(!CScript().IsPayToMerkleRoot());
}

BOOST_AUTO_TEST_CASE(bech32m_witness_v2_round_trip)
{
    std::vector<uint8_t> program(32);
    for (size_t i = 0; i < program.size(); ++i) program[i] = static_cast<uint8_t>(i);

    std::vector<uint8_t> data{2}; // witness version 2
    const bool to_5bit{ConvertBits<8, 5, true>([&](unsigned char c) { data.push_back(c); }, program.begin(), program.end())};
    BOOST_REQUIRE(to_5bit);
    const std::string addr{bech32::Encode(bech32::Encoding::BECH32M, "mnhrt", data)};
    BOOST_CHECK(addr.starts_with("mnhrt1z"));

    const auto dec{bech32::Decode(addr)};
    BOOST_CHECK(dec.encoding == bech32::Encoding::BECH32M);
    BOOST_CHECK_EQUAL(dec.hrp, "mnhrt");
    BOOST_REQUIRE(!dec.data.empty());
    BOOST_CHECK_EQUAL(dec.data[0], 2);

    std::vector<uint8_t> decoded;
    const bool to_8bit{ConvertBits<5, 8, false>([&](unsigned char c) { decoded.push_back(c); }, dec.data.begin() + 1, dec.data.end())};
    BOOST_REQUIRE(to_8bit);
    BOOST_CHECK(decoded == program);
}

BOOST_AUTO_TEST_SUITE_END()

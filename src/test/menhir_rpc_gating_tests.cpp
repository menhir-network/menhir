// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// MNH-47: the P2MR gate and the chain-aware name of a script type in RPC output.
//
// The gate reads consensus.p2mr and never consensus.pq_only_outputs, so both flags are fixtures in both
// directions: a chain with p2mr and without pq_only_outputs must refuse nothing, a chain with pq_only_outputs
// and without p2mr must refuse every P2MR RPC and signing path.
//
// The signer is called directly with p2mr false and true: false leaves the input unsigned, fails and records an
// error naming P2MR; true produces the witness that verifies with SCRIPT_VERIFY_P2MR. ECDSA signing with p2mr
// false is unchanged.

#include <addresstype.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <core_io.h>
#include <crypto/slhdsa.h>
#include <key.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <array>
#include <map>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(menhir_rpc_gating_tests, BasicTestingSetup)

namespace {

constexpr CAmount SPEND_AMOUNT{1000};

//! The two chain parameter fixtures of MNH-47, both directions of the two flags.
Consensus::Params P2MRChain()
{
    Consensus::Params params{};
    params.p2mr = true;
    params.pq_only_outputs = false;
    return params;
}

Consensus::Params PQOnlyChain()
{
    Consensus::Params params{};
    params.p2mr = false;
    params.pq_only_outputs = true;
    return params;
}

struct TestKey {
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
};

//! Deterministic SLH-DSA key: the seed is one byte repeated.
TestKey MakeKey(unsigned char tag)
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    seed.fill(tag);
    TestKey key;
    slhdsa::KeyGen(seed, key.sk, key.pk);
    return key;
}

//! The single-key P2MR output of pubkey: OP_2 <leaf hash of <0x01 || pubkey> OP_CHECKSIG>.
CScript P2MROutput(const TestKey& key)
{
    const uint256 root{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, P2MRSingleKeyLeaf(key.pk))};
    return GetScriptForDestination(WitnessUnknown{2, std::vector<unsigned char>(root.begin(), root.end())});
}

//! One input, one output paying the P2MR script; enough for the sighash the signer covers.
CMutableTransaction SpendTo(const CScript& spk)
{
    CMutableTransaction tx;
    tx.vin.emplace_back();
    tx.vout.emplace_back(SPEND_AMOUNT, spk);
    return tx;
}

BOOST_AUTO_TEST_CASE(gate_helper_reads_p2mr_not_pq_only_outputs)
{
    BOOST_CHECK(Consensus::P2MRActive(P2MRChain()));
    BOOST_CHECK(!Consensus::P2MRActive(PQOnlyChain()));

    // The flags are independent: neither alone decides, and p2mr alone decides.
    Consensus::Params only_p2mr{};
    only_p2mr.p2mr = true;
    only_p2mr.pq_only_outputs = false;
    BOOST_CHECK(Consensus::P2MRActive(only_p2mr));

    Consensus::Params only_pq_only{};
    only_pq_only.p2mr = false;
    only_pq_only.pq_only_outputs = true;
    BOOST_CHECK(!Consensus::P2MRActive(only_pq_only));
}

BOOST_AUTO_TEST_CASE(presentation_mapping_for_both_flag_values)
{
    // decision #4371: Solver keeps its label on every chain, the RPC output does not.
    std::vector<std::vector<unsigned char>> solns;
    const CScript v2{GetScriptForDestination(WitnessUnknown{2, std::vector<unsigned char>(32, 0xab)})};
    BOOST_CHECK(Solver(v2, solns) == TxoutType::WITNESS_V2_P2MR);

    BOOST_CHECK_EQUAL(ScriptTypeNameForRPC(TxoutType::WITNESS_V2_P2MR, P2MRChain()), "witness_v2_p2mr");
    BOOST_CHECK_EQUAL(ScriptTypeNameForRPC(TxoutType::WITNESS_V2_P2MR, PQOnlyChain()), "witness_unknown");

    // Every other type keeps its name on both chains.
    for (const TxoutType type : {TxoutType::NONSTANDARD, TxoutType::PUBKEY, TxoutType::PUBKEYHASH,
                                 TxoutType::SCRIPTHASH, TxoutType::MULTISIG, TxoutType::NULL_DATA,
                                 TxoutType::WITNESS_V0_KEYHASH, TxoutType::WITNESS_V0_SCRIPTHASH,
                                 TxoutType::WITNESS_V1_TAPROOT, TxoutType::WITNESS_UNKNOWN, TxoutType::ANCHOR}) {
        BOOST_CHECK_EQUAL(ScriptTypeNameForRPC(type, P2MRChain()), ScriptTypeNameForRPC(type, PQOnlyChain()));
    }
}

BOOST_AUTO_TEST_CASE(signer_refuses_p2mr_when_the_chain_is_inactive)
{
    const TestKey key{MakeKey(0x47)};
    const CScript spk{P2MROutput(key)};

    FlatSigningProvider provider;
    AddP2MRSingleKey(provider, *SLHSecretKey::FromBytes(key.sk)); // the secret and the tree of its single-key leaf

    const CMutableTransaction tx{SpendTo(spk)};
    // BIP-341 signing needs the precomputed transaction data, as SignTransaction builds it for every spend.
    const CTransaction tx_const{tx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx_const, /*spent_outputs=*/{CTxOut{SPEND_AMOUNT, spk}}, /*force=*/true);
    const MutableTransactionSignatureCreator creator{tx, /*input_idx=*/0, SPEND_AMOUNT, &txdata,
                                                     {.sighash_type = SIGHASH_DEFAULT}};

    SignatureData refused;
    BOOST_CHECK(!ProduceSignature(provider, creator, spk, refused, /*p2mr=*/false));
    BOOST_CHECK(!refused.complete);
    BOOST_CHECK(refused.scriptWitness.IsNull()); // no P2MR witness is produced
    const bool has_error{refused.p2mr_error.has_value()};
    BOOST_CHECK(has_error);
    if (has_error) BOOST_CHECK_EQUAL(refused.p2mr_error->original, "P2MR is not active on this chain");

    SignatureData signed_input;
    BOOST_CHECK(ProduceSignature(provider, creator, spk, signed_input, /*p2mr=*/true));
    BOOST_CHECK(signed_input.complete); // the self-verification inside ProduceSignature used SCRIPT_VERIFY_P2MR
    BOOST_CHECK(!signed_input.p2mr_error.has_value());
    BOOST_CHECK_EQUAL(signed_input.scriptWitness.stack.size(), 3U);
    // [SLH-DSA signature (16224 bytes for SIGHASH_DEFAULT), leaf, control block]
    BOOST_CHECK_EQUAL(signed_input.scriptWitness.stack[0].size(), 16224U);
}

BOOST_AUTO_TEST_CASE(sign_transaction_reports_the_p2mr_refusal)
{
    // The SignTransaction path: the refusal travels in input_errors instead of being re-verified.
    const TestKey key{MakeKey(0x48)};
    const CScript spk{P2MROutput(key)};

    FlatSigningProvider provider;
    AddP2MRSingleKey(provider, *SLHSecretKey::FromBytes(key.sk)); // the secret and the tree of its single-key leaf

    CMutableTransaction tx{SpendTo(spk)};
    std::map<COutPoint, Coin> coins;
    coins.emplace(tx.vin[0].prevout, Coin{CTxOut{SPEND_AMOUNT, spk}, /*height=*/1, /*fCoinBase=*/false});

    std::map<int, bilingual_str> input_errors;
    const bool complete{SignTransaction(tx, &provider, coins, {.sighash_type = SIGHASH_DEFAULT, .p2mr = false}, input_errors)};

    BOOST_CHECK(!complete);
    BOOST_CHECK_EQUAL(input_errors.count(0), 1U);
    if (input_errors.count(0)) BOOST_CHECK_EQUAL(input_errors.at(0).original, "P2MR is not active on this chain");
}

BOOST_AUTO_TEST_CASE(ecdsa_signing_is_unaffected_by_the_p2mr_flag)
{
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);

    FlatSigningProvider provider;
    provider.keys.emplace(key.GetPubKey().GetID(), key);
    provider.pubkeys.emplace(key.GetPubKey().GetID(), key.GetPubKey());

    const CScript spk{GetScriptForDestination(PKHash{key.GetPubKey()})};
    const CMutableTransaction tx{SpendTo(spk)};
    const MutableTransactionSignatureCreator creator{tx, /*input_idx=*/0, SPEND_AMOUNT,
                                                     {.sighash_type = SIGHASH_ALL}};

    SignatureData sigdata;
    BOOST_CHECK(ProduceSignature(provider, creator, spk, sigdata, /*p2mr=*/false));
    BOOST_CHECK(sigdata.complete);
    BOOST_CHECK(!sigdata.p2mr_error.has_value());
}

} // namespace

BOOST_AUTO_TEST_SUITE_END()

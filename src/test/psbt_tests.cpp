// Copyright (c) 2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <key.h>
#include <psbt.h>
#include <script/descriptor.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(psbt_tests, BasicTestingSetup)

static PSBTProprietary MakeProprietary(uint64_t subtype, uint8_t key_data, uint8_t value)
{
    return PSBTProprietary{
        .subtype = subtype,
        .identifier = {'p', 's', 'b', 't'},
        .key = {key_data},
        .value = {value},
    };
}

void CheckTimeLock(const std::string& base64_psbt, std::optional<uint32_t> timelock)
{
    util::Result<PartiallySignedTransaction> psbt = DecodeBase64PSBT(base64_psbt);
    BOOST_CHECK(psbt);

    std::optional<uint32_t> computed_timelock = psbt->ComputeTimeLock();
    std::optional<CMutableTransaction> tx = psbt->GetUnsignedTx();
    if (timelock) {
        BOOST_CHECK(computed_timelock);
        BOOST_CHECK_EQUAL(*computed_timelock, *timelock);
        BOOST_CHECK(tx);
        BOOST_CHECK_EQUAL(tx->nLockTime, *timelock);
    } else {
        BOOST_CHECK(!computed_timelock);
        BOOST_CHECK(!tx);
    }
}

BOOST_AUTO_TEST_CASE(psbt2_timelock_test)
{
    CheckTimeLock("cHNidP8BAgQCAAAAAQQBAQEFAQIB+wQCAAAAAAEOIAsK2SFBnByHGXNdctxzn56p4GONH+TB7vD5lECEgV/IAQ8EAAAAAAABAwgACK8vAAAAAAEEFgAUxDD2TEdW2jENvRoIVXLvKZkmJywAAQMIi73rCwAAAAABBBYAFE3Rk6yWSlasG54cyoRU/i9HT4UTAA==", 0);
    CheckTimeLock("cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAAAAQ4gOhs7PIN9ZInqejHY5sfdUDwAG+8+BpWOdXSAjWjKeKUBDwQAAAAAAAEDCE+TNXcAAAAAAQQWABQLE1LKzQPPaqG388jWOIZxs0peEQA=", 0);
    CheckTimeLock("cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAABEgQQJwAAAAEOIDobOzyDfWSJ6nox2ObH3VA8ABvvPgaVjnV0gI1oynilAQ8EAAAAAAABAwhPkzV3AAAAAAEEFgAUCxNSys0Dz2qht/PI1jiGcbNKXhEA", 10000);
    CheckTimeLock("cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAABEgQQJwAAAAEOIDobOzyDfWSJ6nox2ObH3VA8ABvvPgaVjnV0gI1oynilAQ8EAAAAAAESBCgjAAAAAQMIT5M1dwAAAAABBBYAFAsTUsrNA89qobfzyNY4hnGzSl4RAA==", 10000);
    CheckTimeLock("cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAABEgQQJwAAAAEOIDobOzyDfWSJ6nox2ObH3VA8ABvvPgaVjnV0gI1oynilAQ8EAAAAAAERBIyNxGIBEgQoIwAAAAEDCE+TNXcAAAAAAQQWABQLE1LKzQPPaqG388jWOIZxs0peEQA=", 10000);
    CheckTimeLock("cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAABEQSLjcRiARIEECcAAAABDiA6Gzs8g31kiep6Mdjmx91QPAAb7z4GlY51dICNaMp4pQEPBAAAAAABEQSMjcRiARIEKCMAAAABAwhPkzV3AAAAAAEEFgAUCxNSys0Dz2qht/PI1jiGcbNKXhEA", 10000);
    CheckTimeLock("cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAABEQSLjcRiAAEOIDobOzyDfWSJ6nox2ObH3VA8ABvvPgaVjnV0gI1oynilAQ8EAAAAAAERBIyNxGIBEgQoIwAAAAEDCE+TNXcAAAAAAQQWABQLE1LKzQPPaqG388jWOIZxs0peEQA=", 1657048460);
    CheckTimeLock("cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAABEQSLjcRiARIEECcAAAABDiA6Gzs8g31kiep6Mdjmx91QPAAb7z4GlY51dICNaMp4pQEPBAAAAAABEQSMjcRiAAEDCE+TNXcAAAAAAQQWABQLE1LKzQPPaqG388jWOIZxs0peEQA=", 1657048460);
    CheckTimeLock("cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAAAAQ4gOhs7PIN9ZInqejHY5sfdUDwAG+8+BpWOdXSAjWjKeKUBDwQAAAAAAREEjI3EYgABAwhPkzV3AAAAAAEEFgAUCxNSys0Dz2qht/PI1jiGcbNKXhEA", 1657048460);
    CheckTimeLock("cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiAPdY2/vU2nwWyKMwnDyB4RAPVh6mRttbAXUsSF4b3enwEPBAEAAAABEgQQJwAAAAEOIDobOzyDfWSJ6nox2ObH3VA8ABvvPgaVjnV0gI1oynilAQ8EAAAAAAERBIyNxGIAAQMIT5M1dwAAAAABBBYAFAsTUsrNA89qobfzyNY4hnGzSl4RAA==", std::nullopt);
    CheckTimeLock("cHNidP8BAgQCAAAAAQMEAAAAAAEEAQIBBQEBAfsEAgAAAAABDiA6Gzs8g31kiep6Mdjmx91QPAAb7z4GlY51dICNaMp4pQEPBAAAAAABEQSMjcRiAAEOIA91jb+9TafBbIozCcPIHhEA9WHqZG21sBdSxIXhvd6fAQ8EAQAAAAESBBAnAAAAAQMIT5M1dwAAAAABBBYAFAsTUsrNA89qobfzyNY4hnGzSl4RAA==", std::nullopt);
}

BOOST_AUTO_TEST_CASE(psbt2_addinput)
{
    FastRandomContext rng(/*fDeterministic=*/true);

    CMutableTransaction mtx;
    PartiallySignedTransaction psbt(mtx, /*version=*/2);
    psbt.m_tx_modifiable.emplace();
    psbt.m_tx_modifiable->set(0, true);
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 0);

    // Same PSBT version is required
    uint256 txid;
    rng.fillrand(MakeWritableByteSpan(txid));
    PSBTInput psbtin_v0(/*psbt_version=*/0, Txid::FromUint256(txid), /*prev_out=*/0);
    BOOST_CHECK(!psbt.AddInput(psbtin_v0));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 0);
    rng.fillrand(MakeWritableByteSpan(txid));
    PSBTInput psbtin(/*psbt_version=*/2, Txid::FromUint256(txid), /*prev_out=*/0);
    BOOST_CHECK(psbt.AddInput(psbtin));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 1);

    // Duplicates are not allowed
    BOOST_CHECK(!psbt.AddInput(psbtin));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 1);

    // Input with a unique txid is allowed
    rng.fillrand(MakeWritableByteSpan(txid));
    PSBTInput psbtin2(/*psbt_version=*/2, Txid::FromUint256(txid), /*prev_out=*/0);
    BOOST_CHECK(psbt.AddInput(psbtin2));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 2);

    // Disabling inputs modifiable flag prevents adding new inputs
    psbt.m_tx_modifiable->set(0, false);
    rng.fillrand(MakeWritableByteSpan(txid));
    PSBTInput psbtin3(/*psbt_version=*/2, Txid::FromUint256(txid), /*prev_out=*/0);
    BOOST_CHECK(!psbt.AddInput(psbtin3));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 2);
    psbt.m_tx_modifiable->set(0, true);

    // Make sure that timelock compatibility checks are working
    // No previous required timelocks, new input with both height and time timelocks is allowed
    rng.fillrand(MakeWritableByteSpan(txid));
    PSBTInput psbtin4(/*psbt_version=*/2, Txid::FromUint256(txid), /*prev_out=*/0);
    psbtin4.time_locktime = LOCKTIME_THRESHOLD;
    psbtin4.height_locktime = 100;
    BOOST_CHECK(psbt.AddInput(psbtin4));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 3);

    // Input with only a time timelock is allowed
    rng.fillrand(MakeWritableByteSpan(txid));
    PSBTInput psbtin5(/*psbt_version=*/2, Txid::FromUint256(txid), /*prev_out=*/0);
    psbtin5.time_locktime = LOCKTIME_THRESHOLD + 1;
    BOOST_CHECK(psbt.AddInput(psbtin5));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 4);

    // Input with only a height timelock is not allowed because of previous
    rng.fillrand(MakeWritableByteSpan(txid));
    PSBTInput psbtin6(/*psbt_version=*/2, Txid::FromUint256(txid), /*prev_out=*/0);
    psbtin6.height_locktime = 100;
    BOOST_CHECK(!psbt.AddInput(psbtin6));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 4);

    // Adding an input that already has a signature is allowed
    rng.fillrand(MakeWritableByteSpan(txid));
    PSBTInput psbtin7(/*psbt_version=*/2, Txid::FromUint256(txid), /*prev_out=*/0);
    psbtin7.final_script_sig << OP_1;
    BOOST_CHECK(psbt.AddInput(psbtin7));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 5);

    // Same thing, but with other things that have signatures
    psbtin7.final_script_sig.clear();
    psbtin7.final_script_witness.stack.emplace_back();
    BOOST_CHECK(!psbt.AddInput(psbtin7));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 5);
    psbtin7.final_script_witness.SetNull();
    psbtin7.partial_sigs.emplace();
    BOOST_CHECK(!psbt.AddInput(psbtin7));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 5);
    psbtin7.partial_sigs.clear();
    psbtin7.m_tap_key_sig.push_back(0);
    BOOST_CHECK(!psbt.AddInput(psbtin7));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 5);
    psbtin7.m_tap_key_sig.clear();
    psbtin7.m_tap_script_sigs.emplace();
    BOOST_CHECK(!psbt.AddInput(psbtin7));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 5);
    psbtin7.m_tap_script_sigs.clear();
    psbtin7.m_musig2_partial_sigs.emplace();
    BOOST_CHECK(!psbt.AddInput(psbtin7));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 5);

    // Adding an input that changes the timelock is no longer allowed
    rng.fillrand(MakeWritableByteSpan(txid));
    PSBTInput psbtin8(/*psbt_version=*/2, Txid::FromUint256(txid), /*prev_out=*/0);
    psbtin8.time_locktime = LOCKTIME_THRESHOLD + 2;
    BOOST_CHECK(!psbt.AddInput(psbtin8));
    BOOST_CHECK_EQUAL(psbt.inputs.size(), 5);
}

BOOST_AUTO_TEST_CASE(psbt2_addoutput)
{
    CMutableTransaction mtx;
    PartiallySignedTransaction psbt(mtx, /*version=*/2);
    psbt.m_tx_modifiable.emplace();
    psbt.m_tx_modifiable->set(1, true);
    BOOST_CHECK_EQUAL(psbt.outputs.size(), 0);

    // Same PSBT version is required
    PSBTOutput psbtout_v0(/*psbt_version=*/0, /*amount=*/1, CScript());
    BOOST_CHECK(!psbt.AddOutput(psbtout_v0));
    BOOST_CHECK_EQUAL(psbt.outputs.size(), 0);
    PSBTOutput psbtout(/*psbt_version=*/2, /*amount=*/1, CScript());
    BOOST_CHECK(psbt.AddOutput(psbtout));
    BOOST_CHECK_EQUAL(psbt.outputs.size(), 1);

    // Disabling outputs modifiable flag prevents adding new outputs
    psbt.m_tx_modifiable->set(1, false);
    PSBTOutput psbtout2(/*psbt_version=*/2, /*amount=*/1, CScript());
    BOOST_CHECK(!psbt.AddOutput(psbtout2));
    BOOST_CHECK_EQUAL(psbt.outputs.size(), 1);
    psbt.m_tx_modifiable->set(1, true);
    PSBTOutput psbtout3(/*psbt_version=*/2, /*amount=*/1, CScript());
    BOOST_CHECK(psbt.AddOutput(psbtout3));
    BOOST_CHECK_EQUAL(psbt.outputs.size(), 2);
}

BOOST_AUTO_TEST_CASE(merge_proprietary_fields)
{
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{});
    tx.vout.emplace_back(0, CScript{});

    PartiallySignedTransaction left(tx);
    PartiallySignedTransaction right(tx);

    const auto left_prop = MakeProprietary(/*subtype=*/1, /*key_data=*/0x01, /*value=*/0xaa);
    const auto right_prop = MakeProprietary(/*subtype=*/2, /*key_data=*/0x02, /*value=*/0xbb);

    left.m_proprietary.insert(left_prop);
    left.inputs[0].m_proprietary.insert(left_prop);
    left.outputs[0].m_proprietary.insert(left_prop);

    right.m_proprietary.insert(right_prop);
    right.inputs[0].m_proprietary.insert(right_prop);
    right.outputs[0].m_proprietary.insert(right_prop);

    BOOST_REQUIRE(left.Merge(right));

    BOOST_REQUIRE_EQUAL(left.m_proprietary.size(), 2U);
    BOOST_REQUIRE_EQUAL(left.inputs[0].m_proprietary.size(), 2U);
    BOOST_REQUIRE_EQUAL(left.outputs[0].m_proprietary.size(), 2U);

    const auto global_it = left.m_proprietary.find(right_prop);
    BOOST_REQUIRE(global_it != left.m_proprietary.end());
    BOOST_CHECK(global_it->value == right_prop.value);

    const auto input_it = left.inputs[0].m_proprietary.find(right_prop);
    BOOST_REQUIRE(input_it != left.inputs[0].m_proprietary.end());
    BOOST_CHECK(input_it->value == right_prop.value);

    const auto output_it = left.outputs[0].m_proprietary.find(right_prop);
    BOOST_REQUIRE(output_it != left.outputs[0].m_proprietary.end());
    BOOST_CHECK(output_it->value == right_prop.value);
}

struct PSBTOutputTest {
    CPubKey pubkey;
    FlatSigningProvider provider;
    CScript script_pubkey;

    explicit PSBTOutputTest(std::string descriptor)
    {
        CKey key{GenerateRandomKey()};
        pubkey = key.GetPubKey();
        provider.keys.emplace(pubkey.GetID(), key);

        util::ReplaceAll(descriptor, "<KEY>", HexStr(pubkey));
        std::string error;
        auto descriptors{Parse(descriptor, provider, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_MESSAGE(!descriptors.empty(), error);
        std::vector<CScript> output_scripts;
        BOOST_REQUIRE(descriptors[0]->Expand(/*pos=*/0, provider, output_scripts, provider));
        BOOST_REQUIRE_EQUAL(output_scripts.size(), 1);
        script_pubkey = output_scripts[0];
    }

    PSBTOutput UpdateOutput(bool has_input) const
    {
        CMutableTransaction tx;
        if (has_input) tx.vin.emplace_back();
        tx.vout.emplace_back(0, script_pubkey);
        PartiallySignedTransaction psbt{tx};
        UpdatePSBTOutput(provider, psbt, 0);
        return psbt.outputs[0];
    }
};

BOOST_AUTO_TEST_CASE(update_psbt_output_keypaths)
{
    for (bool has_input : {false, true}) {
        for (const auto& descriptor : {"pkh(<KEY>)", "wpkh(<KEY>)"}) {
            PSBTOutputTest test{descriptor};
            auto out{test.UpdateOutput(has_input)};
            BOOST_CHECK(out.hd_keypaths.contains(test.pubkey));
            BOOST_CHECK(out.redeem_script.empty());
            BOOST_CHECK(out.witness_script.empty());
        }
    }
}

BOOST_AUTO_TEST_CASE(update_psbt_output_redeem_script)
{
    for (bool has_input : {false, true}) {
        PSBTOutputTest test{"sh(wpkh(<KEY>))"};
        auto out{test.UpdateOutput(has_input)};
        BOOST_CHECK(out.redeem_script == GetScriptForDestination(WitnessV0KeyHash{test.pubkey}));
        BOOST_CHECK(out.hd_keypaths.contains(test.pubkey));
    }
}

BOOST_AUTO_TEST_CASE(update_psbt_output_witness_script)
{
    for (bool has_input : {false, true}) {
        PSBTOutputTest test{"wsh(pk(<KEY>))"};
        auto out{test.UpdateOutput(has_input)};
        BOOST_CHECK(out.witness_script == GetScriptForRawPubKey(test.pubkey));
        BOOST_CHECK(out.hd_keypaths.contains(test.pubkey));
    }
}

BOOST_AUTO_TEST_CASE(update_psbt_output_miniscript_timelock)
{
    for (bool has_input : {false, true}) {
        PSBTOutputTest test{"wsh(and_v(v:pk(<KEY>),older(144)))"};
        auto out{test.UpdateOutput(has_input)};
        BOOST_CHECK(GetScriptForDestination(WitnessV0ScriptHash{out.witness_script}) == test.script_pubkey);
        BOOST_CHECK(out.hd_keypaths.contains(test.pubkey));
    }
}

BOOST_AUTO_TEST_CASE(update_psbt_output_taproot)
{
    for (bool has_input : {false, true}) {
        PSBTOutputTest test{"rawtr(<KEY>)"};
        auto out{test.UpdateOutput(has_input)};
        BOOST_CHECK(out.m_tap_bip32_paths.contains(XOnlyPubKey{test.pubkey}));
        BOOST_CHECK(out.hd_keypaths.empty());
    }
}

//! SLH-DSA key of a P2MR leaf in its 49-byte form: algorithm id 0x01 and a public key filled with `fill` (MNH-8.4).
static P2MRKey MakeP2MRKey(unsigned char fill)
{
    P2MRKey key;
    key[0] = 0x01;
    std::fill(key.begin() + 1, key.end(), fill);
    return key;
}

static uint256 MakeLeafHash(unsigned char fill)
{
    return uint256{std::vector<unsigned char>(32, fill)};
}

//! Writes a PSBT map as Serialize does, ends it with the separator and reads it back into read.
template <typename Map>
static void WriteAndRead(const Map& written, Map& read)
{
    DataStream ss{};
    written.Serialize(ss);
    read.Unserialize(ss);
    BOOST_CHECK(ss.empty());
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_input_fields_round_trip)
{
    // A single-leaf and a depth-one leaf, and one signature per (key, leaf hash) of each of the two sizes.
    std::vector<unsigned char> depth_one(33, 0x44);
    depth_one[0] = 0xc1;
    PSBTInput written{0, Txid{}, 0};
    written.m_p2mr_leaves.emplace(std::vector<unsigned char>{0xc1}, std::vector<unsigned char>{0x51, 0xc0});
    written.m_p2mr_leaves.emplace(depth_one, std::vector<unsigned char>{0x52, 0x51, 0xc0});
    written.m_p2mr_script_sigs.emplace(std::make_pair(MakeP2MRKey(0x11), MakeLeafHash(0x07)), std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE, 0x22));
    written.m_p2mr_script_sigs.emplace(std::make_pair(MakeP2MRKey(0x11), MakeLeafHash(0x08)), std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE + 1, 0x33));
    // A field of a type that no BIP defines is kept as it is (BIP 174).
    written.unknown.emplace(std::vector<unsigned char>{0x22}, std::vector<unsigned char>{0x01, 0x02});

    PSBTInput read{0, Txid{}, 0};
    WriteAndRead(written, read);
    BOOST_CHECK(read == written);
    BOOST_CHECK_EQUAL(read.m_p2mr_leaves.size(), 2U);
    BOOST_CHECK_EQUAL(read.m_p2mr_script_sigs.size(), 2U);
    BOOST_CHECK(read.HasSignatures());
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_output_fields_round_trip)
{
    PSBTOutput written{0, 0, CScript{}};
    written.m_p2mr_tree.emplace_back(uint8_t{1}, uint8_t{0xc0}, std::vector<unsigned char>{0x51});
    written.m_p2mr_tree.emplace_back(uint8_t{1}, uint8_t{0xc0}, std::vector<unsigned char>{0x52});
    KeyOriginInfo origin{};
    origin.path = {0x80000000 | 1023, 0x80000000 | 1};
    written.m_p2mr_bip32_paths.emplace(MakeP2MRKey(0x55), std::make_pair(std::set<uint256>{MakeLeafHash(0x07)}, origin));

    PSBTOutput read{0, 0, CScript{}};
    WriteAndRead(written, read);
    BOOST_CHECK(read == written);
    BOOST_CHECK_EQUAL(read.m_p2mr_tree.size(), 2U);
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_malformed_fields_are_refused)
{
    const uint256 leaf{MakeLeafHash(0x07)};
    const auto refuse_input = [](const PSBTInput& bad) {
        DataStream ss{};
        bad.Serialize(ss);
            PSBTInput read{0, Txid{}, 0};
        BOOST_CHECK_THROW(read.Unserialize(ss), std::ios_base::failure);
    };
    const auto refuse_output = [](const PSBTOutput& bad) {
        DataStream ss{};
        bad.Serialize(ss);
            PSBTOutput read{0, 0, CScript{}};
        BOOST_CHECK_THROW(read.Unserialize(ss), std::ios_base::failure);
    };

    // A control block that does not start with 0xc1, one whose size is not 1 + 32m, and a leaf version other than 0xc0.
    { PSBTInput bad{0, Txid{}, 0}; bad.m_p2mr_leaves.emplace(std::vector<unsigned char>{0xc0}, std::vector<unsigned char>{0x51, 0xc0}); refuse_input(bad); }
    { PSBTInput bad{0, Txid{}, 0}; bad.m_p2mr_leaves.emplace(std::vector<unsigned char>{0xc1, 0x00}, std::vector<unsigned char>{0x51, 0xc0}); refuse_input(bad); }
    { PSBTInput bad{0, Txid{}, 0}; bad.m_p2mr_leaves.emplace(std::vector<unsigned char>{0xc1}, std::vector<unsigned char>{0x51, 0xc1}); refuse_input(bad); }
    // A signature of neither 16,224 nor 16,225 bytes, and a key whose algorithm id is not 0x01.
    { PSBTInput bad{0, Txid{}, 0}; bad.m_p2mr_script_sigs.emplace(std::make_pair(MakeP2MRKey(0x11), leaf), std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE - 1, 0x22)); refuse_input(bad); }
    { P2MRKey key{MakeP2MRKey(0x11)}; key[0] = 0x03; PSBTInput bad{0, Txid{}, 0}; bad.m_p2mr_script_sigs.emplace(std::make_pair(key, leaf), std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE, 0x22)); refuse_input(bad); }
    // An output tree with a leaf version other than 0xc0, and one that is not a complete tree (a lone leaf at depth one).
    { PSBTOutput bad{0, 0, CScript{}}; bad.m_p2mr_tree.emplace_back(uint8_t{0}, uint8_t{0xc1}, std::vector<unsigned char>{0x51}); refuse_output(bad); }
    { PSBTOutput bad{0, 0, CScript{}}; bad.m_p2mr_tree.emplace_back(uint8_t{1}, uint8_t{0xc0}, std::vector<unsigned char>{0x51}); refuse_output(bad); }
}

//! The serialized bytes of a PSBT map, separator included.
template <typename Map>
static std::vector<unsigned char> SerializeBytes(const Map& map)
{
    std::vector<unsigned char> bytes;
    VectorWriter writer{bytes, 0};
    map.Serialize(writer);
    return bytes;
}

//! True if bytes starts with prefix.
static bool StartsWith(const std::vector<unsigned char>& bytes, const std::vector<unsigned char>& prefix)
{
    return bytes.size() >= prefix.size() && std::equal(prefix.begin(), prefix.end(), bytes.begin());
}

//! A PSBT field as BIP 174 writes it: the key with its length in front, then the value with its length in front.
static std::vector<unsigned char> P2MRRawField(const std::vector<unsigned char>& key, const std::vector<unsigned char>& value)
{
    std::vector<unsigned char> field{static_cast<unsigned char>(key.size())};
    field.insert(field.end(), key.begin(), key.end());
    field.push_back(static_cast<unsigned char>(value.size()));
    field.insert(field.end(), value.begin(), value.end());
    return field;
}

static void P2MRAppend(std::vector<unsigned char>& dst, const std::vector<unsigned char>& src)
{
    dst.insert(dst.end(), src.begin(), src.end());
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_fields_are_mnh_proprietary_keys)
{
    // MEDIUM-3 (#6143): the P2MR fields are proprietary keys (0xfc) with identifier "mnh", so no BIP-174 registry number is
    // taken. A key is 0xfc, the identifier length 0x03, "mnh", the subtype, then the key data; the key carries its own length
    // in front, as every PSBT key does.
    PSBTInput leaf_in{0, Txid{}, 0};
    leaf_in.m_p2mr_leaves.emplace(std::vector<unsigned char>{0xc1}, std::vector<unsigned char>{0x51, 0xc0});
    BOOST_CHECK(StartsWith(SerializeBytes(leaf_in), {0x07, 0xfc, 0x03, 'm', 'n', 'h', 0x00, 0xc1}));

    PSBTInput sig_in{0, Txid{}, 0};
    sig_in.m_p2mr_script_sigs.emplace(std::make_pair(MakeP2MRKey(0x11), MakeLeafHash(0x07)), std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE, 0x22));
    BOOST_CHECK(StartsWith(SerializeBytes(sig_in), {0x57, 0xfc, 0x03, 'm', 'n', 'h', 0x01, 0x01, 0x11}));

    PSBTOutput tree_out{0, 0, CScript{}};
    tree_out.m_p2mr_tree.emplace_back(uint8_t{0}, uint8_t{0xc0}, std::vector<unsigned char>{0x51});
    BOOST_CHECK(StartsWith(SerializeBytes(tree_out), {0x06, 0xfc, 0x03, 'm', 'n', 'h', 0x00}));

    PSBTOutput origin_out{0, 0, CScript{}};
    origin_out.m_p2mr_bip32_paths.emplace(MakeP2MRKey(0x55), std::make_pair(std::set<uint256>{}, KeyOriginInfo{}));
    BOOST_CHECK(StartsWith(SerializeBytes(origin_out), {0x37, 0xfc, 0x03, 'm', 'n', 'h', 0x01, 0x01, 0x55}));
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_combine_keeps_leaves_and_signatures)
{
    // One PSBT carries the leaf and the other the signature, as two wallets would; the combination carries both.
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint{Txid{}, 0});
    mtx.vout.emplace_back(COIN, CScript() << OP_TRUE);
    PartiallySignedTransaction with_leaf{mtx, 0};
    PartiallySignedTransaction with_sig{mtx, 0};
    with_leaf.inputs.at(0).m_p2mr_leaves.emplace(std::vector<unsigned char>{0xc1}, std::vector<unsigned char>{0x51, 0xc0});
    with_sig.inputs.at(0).m_p2mr_script_sigs.emplace(std::make_pair(MakeP2MRKey(0x11), MakeLeafHash(0x07)), std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE, 0x22));

    // The PSBT without the leaf comes first: the combination copies its first PSBT and merges the others into it.
    const auto combined{CombinePSBTs({with_sig, with_leaf})};
    BOOST_REQUIRE(combined);
    BOOST_CHECK_EQUAL(combined->inputs.at(0).m_p2mr_leaves.size(), 1U);
    BOOST_CHECK_EQUAL(combined->inputs.at(0).m_p2mr_script_sigs.size(), 1U);
    BOOST_CHECK(combined->inputs.at(0).HasSignatures());
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_out_of_range_fields_are_refused)
{
    const auto refuse_output = [](const PSBTOutput& bad) {
        DataStream ss{};
        bad.Serialize(ss);
        PSBTOutput read{0, 0, CScript{}};
        BOOST_CHECK_THROW(read.Unserialize(ss), std::ios_base::failure);
    };
    // A leaf of depth 129, deeper than any control block allows; an output origin whose key is of algorithm id 0x03.
    { PSBTOutput bad{0, 0, CScript{}}; bad.m_p2mr_tree.emplace_back(uint8_t{129}, uint8_t{0xc0}, std::vector<unsigned char>{0x51}); refuse_output(bad); }
    { PSBTOutput bad{0, 0, CScript{}}; P2MRKey key{MakeP2MRKey(0x55)}; key[0] = 0x03; bad.m_p2mr_bip32_paths.emplace(key, std::make_pair(std::set<uint256>{MakeLeafHash(0x07)}, KeyOriginInfo{})); refuse_output(bad); }
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_registry_numbers_are_unknown_fields)
{
    // The r1 numbers are not P2MR fields any more: 0x20 is PSBT_IN_SP_TWEAK of BIP-376, and no BIP defines 0x21, 0x0b or 0x0c
    // in this tree. A field of a type that is not known is kept as it is (BIP 174), so these fields read back unchanged.
    const P2MRKey p2mr_key{MakeP2MRKey(0x11)};
    std::vector<unsigned char> leaf_key{0x20, 0xc1};
    std::vector<unsigned char> sig_key{0x21};
    sig_key.insert(sig_key.end(), p2mr_key.begin(), p2mr_key.end());
    sig_key.insert(sig_key.end(), 32, 0x07);
    std::vector<unsigned char> in_bytes;
    P2MRAppend(in_bytes, P2MRRawField(leaf_key, {0x51, 0xc0}));
    P2MRAppend(in_bytes, P2MRRawField(sig_key, {0x01}));
    in_bytes.push_back(0x00);
    DataStream in_ss{std::as_bytes(std::span{in_bytes})};
    PSBTInput in_read{0, Txid{}, 0};
    in_read.Unserialize(in_ss);
    BOOST_CHECK(in_read.m_p2mr_leaves.empty());
    BOOST_CHECK(in_read.m_p2mr_script_sigs.empty());
    BOOST_CHECK_EQUAL(in_read.unknown.size(), 2U);
    BOOST_CHECK(SerializeBytes(in_read) == in_bytes);

    std::vector<unsigned char> tree_key{0x0b};
    std::vector<unsigned char> origin_key{0x0c};
    origin_key.insert(origin_key.end(), p2mr_key.begin(), p2mr_key.end());
    std::vector<unsigned char> out_bytes;
    P2MRAppend(out_bytes, P2MRRawField(tree_key, {0x00, 0xc0, 0x01, 0x51}));
    P2MRAppend(out_bytes, P2MRRawField(origin_key, {0x00}));
    out_bytes.push_back(0x00);
    DataStream out_ss{std::as_bytes(std::span{out_bytes})};
    PSBTOutput out_read{0, 0, CScript{}};
    out_read.Unserialize(out_ss);
    BOOST_CHECK(out_read.m_p2mr_tree.empty());
    BOOST_CHECK(out_read.m_p2mr_bip32_paths.empty());
    BOOST_CHECK_EQUAL(out_read.unknown.size(), 2U);
    BOOST_CHECK(SerializeBytes(out_read) == out_bytes);
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_other_proprietary_fields_are_kept)
{
    // Proprietary fields of another identifier, and of "mnh" with a subtype that is not a P2MR field, stay proprietary and are
    // written back byte for byte. "mnh" sorts before "xyz", which is the order Serialize writes them in.
    const std::vector<unsigned char> mnh_key{0xfc, 0x03, 'm', 'n', 'h', 0x02, 0xcc};
    const std::vector<unsigned char> xyz_key{0xfc, 0x03, 'x', 'y', 'z', 0x00, 0xaa, 0xbb};
    std::vector<unsigned char> in_bytes;
    P2MRAppend(in_bytes, P2MRRawField(mnh_key, {0x03}));
    P2MRAppend(in_bytes, P2MRRawField(xyz_key, {0x01, 0x02}));
    in_bytes.push_back(0x00);
    DataStream in_ss{std::as_bytes(std::span{in_bytes})};
    PSBTInput in_read{0, Txid{}, 0};
    in_read.Unserialize(in_ss);
    BOOST_CHECK(in_read.m_p2mr_leaves.empty());
    BOOST_CHECK(in_read.m_p2mr_script_sigs.empty());
    BOOST_CHECK_EQUAL(in_read.m_proprietary.size(), 2U);
    BOOST_CHECK(SerializeBytes(in_read) == in_bytes);

    std::vector<unsigned char> out_bytes;
    P2MRAppend(out_bytes, P2MRRawField(mnh_key, {0x03}));
    P2MRAppend(out_bytes, P2MRRawField(xyz_key, {0x01, 0x02}));
    out_bytes.push_back(0x00);
    DataStream out_ss{std::as_bytes(std::span{out_bytes})};
    PSBTOutput out_read{0, 0, CScript{}};
    out_read.Unserialize(out_ss);
    BOOST_CHECK(out_read.m_p2mr_tree.empty());
    BOOST_CHECK(out_read.m_p2mr_bip32_paths.empty());
    BOOST_CHECK_EQUAL(out_read.m_proprietary.size(), 2U);
    BOOST_CHECK(SerializeBytes(out_read) == out_bytes);
}

//! Appends a compact size of n, for the lengths of the PSBT fields of these tests (n is at most 0xffff).
static void P2MRAppendCompactSize(std::vector<unsigned char>& dst, size_t n)
{
    if (n < 0xfd) {
        dst.push_back(static_cast<unsigned char>(n));
    } else {
        dst.push_back(0xfd);
        dst.push_back(static_cast<unsigned char>(n & 0xff));
        dst.push_back(static_cast<unsigned char>(n >> 8));
    }
}

//! Appends a PSBT field: its key and its value, each with a compact-size length.
static void P2MRAppendField(std::vector<unsigned char>& dst, const std::vector<unsigned char>& key, const std::vector<unsigned char>& value)
{
    P2MRAppendCompactSize(dst, key.size());
    P2MRAppend(dst, key);
    P2MRAppendCompactSize(dst, value.size());
    P2MRAppend(dst, value);
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_fields_are_written_in_key_order)
{
    // MNH-8.4.1 (NIT-1 of the MNH-8.4 r2 review): the "mnh" fields are proprietary entries, so a BIP-174 reader writes them in key
    // order with the other proprietary entries of the map. "abc" sorts before "mnh" and "xyz" after it: a map written in that
    // order is read and written back byte for byte.
    const std::vector<unsigned char> abc_key{0xfc, 0x03, 'a', 'b', 'c', 0x00};
    const std::vector<unsigned char> abc_value{0x01, 0x02};
    const std::vector<unsigned char> xyz_key{0xfc, 0x03, 'x', 'y', 'z', 0x00};
    const std::vector<unsigned char> xyz_value{0x03};
    const std::vector<unsigned char> leaf_key{0xfc, 0x03, 'm', 'n', 'h', 0x00, 0xc1};
    const std::vector<unsigned char> leaf_value{0x51, 0xc0};
    const P2MRKey p2mr_key{MakeP2MRKey(0x11)};
    const uint256 sig_leaf{MakeLeafHash(0x07)};
    std::vector<unsigned char> sig_key{0xfc, 0x03, 'm', 'n', 'h', 0x01};
    sig_key.insert(sig_key.end(), p2mr_key.begin(), p2mr_key.end());
    sig_key.insert(sig_key.end(), sig_leaf.begin(), sig_leaf.end());
    const std::vector<unsigned char> sig_value(slhdsa::SIGNATURE_SIZE, 0x22);

    PSBTInput written{0, Txid{}, 0};
    written.m_proprietary.insert(PSBTProprietary{0, std::vector<unsigned char>{'a', 'b', 'c'}, abc_key, abc_value});
    written.m_proprietary.insert(PSBTProprietary{0, std::vector<unsigned char>{'x', 'y', 'z'}, xyz_key, xyz_value});
    written.m_p2mr_leaves.emplace(std::vector<unsigned char>{0xc1}, leaf_value);
    written.m_p2mr_script_sigs.emplace(std::make_pair(p2mr_key, sig_leaf), sig_value);

    // The fields in key order: abc, the leaf (subtype 0x00), the signature (subtype 0x01), xyz, then the separator
    std::vector<unsigned char> in_expected;
    P2MRAppendField(in_expected, abc_key, abc_value);
    P2MRAppendField(in_expected, leaf_key, leaf_value);
    P2MRAppendField(in_expected, sig_key, sig_value);
    P2MRAppendField(in_expected, xyz_key, xyz_value);
    in_expected.push_back(0x00);
    BOOST_CHECK(SerializeBytes(written) == in_expected);

    PSBTInput in_read{0, Txid{}, 0};
    DataStream in_ss{std::as_bytes(std::span{in_expected})};
    in_read.Unserialize(in_ss);
    BOOST_CHECK(in_ss.empty());
    BOOST_CHECK_EQUAL(in_read.m_proprietary.size(), 2U);
    BOOST_CHECK_EQUAL(in_read.m_p2mr_leaves.size(), 1U);
    BOOST_CHECK_EQUAL(in_read.m_p2mr_script_sigs.size(), 1U);
    BOOST_CHECK(SerializeBytes(in_read) == in_expected);

    // The output: the tree (subtype 0x00: depth 0, leaf version 0xc0, script OP_1) between abc and xyz
    const std::vector<unsigned char> tree_key{0xfc, 0x03, 'm', 'n', 'h', 0x00};
    const std::vector<unsigned char> tree_value{0x00, 0xc0, 0x01, 0x51};
    PSBTOutput out_written{0, 0, CScript{}};
    out_written.m_proprietary.insert(PSBTProprietary{0, std::vector<unsigned char>{'a', 'b', 'c'}, abc_key, abc_value});
    out_written.m_proprietary.insert(PSBTProprietary{0, std::vector<unsigned char>{'x', 'y', 'z'}, xyz_key, xyz_value});
    out_written.m_p2mr_tree.emplace_back(uint8_t{0}, uint8_t{0xc0}, std::vector<unsigned char>{0x51});
    std::vector<unsigned char> out_expected;
    P2MRAppendField(out_expected, abc_key, abc_value);
    P2MRAppendField(out_expected, tree_key, tree_value);
    P2MRAppendField(out_expected, xyz_key, xyz_value);
    out_expected.push_back(0x00);
    BOOST_CHECK(SerializeBytes(out_written) == out_expected);

    PSBTOutput out_read{0, 0, CScript{}};
    DataStream out_ss{std::as_bytes(std::span{out_expected})};
    out_read.Unserialize(out_ss);
    BOOST_CHECK(out_ss.empty());
    BOOST_CHECK_EQUAL(out_read.m_p2mr_tree.size(), 1U);
    BOOST_CHECK_EQUAL(out_read.m_proprietary.size(), 2U);
    BOOST_CHECK(SerializeBytes(out_read) == out_expected);
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_signature_hash_byte_zero_is_refused)
{
    // A 16,225-byte signature ends with its hash type, which is not 0x00 (LOW-1, #6143). A 16,224-byte signature has no hash
    // type byte, so its last byte is part of the signature.
    const auto input_with_sig = [](size_t size, unsigned char last) {
        std::vector<unsigned char> sig(size, 0x22);
        sig.back() = last;
        PSBTInput in{0, Txid{}, 0};
        in.m_p2mr_script_sigs.emplace(std::make_pair(MakeP2MRKey(0x11), MakeLeafHash(0x07)), std::move(sig));
        return in;
    };
    {
        DataStream ss{};
        input_with_sig(slhdsa::SIGNATURE_SIZE + 1, 0x00).Serialize(ss);
        PSBTInput read{0, Txid{}, 0};
        BOOST_CHECK_THROW(read.Unserialize(ss), std::ios_base::failure);
    }
    {
        PSBTInput read{0, Txid{}, 0};
        WriteAndRead(input_with_sig(slhdsa::SIGNATURE_SIZE + 1, 0x01), read);
        BOOST_CHECK(read.m_p2mr_script_sigs.size() == 1U);
    }
    {
        PSBTInput read{0, Txid{}, 0};
        WriteAndRead(input_with_sig(slhdsa::SIGNATURE_SIZE, 0x00), read);
        BOOST_CHECK(read.m_p2mr_script_sigs.size() == 1U);
    }
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_malformed_mnh_fields_are_refused)
{
    // The key data and the framing of the "mnh" fields that no other test reaches (MNH-8.4, #6143): raw bytes, one field each.
    const auto refuse_input = [](const std::vector<unsigned char>& field) {
        std::vector<unsigned char> bytes{field};
        bytes.push_back(0x00);
        DataStream ss{std::as_bytes(std::span{bytes})};
        PSBTInput read{0, Txid{}, 0};
        BOOST_CHECK_THROW(read.Unserialize(ss), std::ios_base::failure);
    };
    const auto refuse_output = [](const std::vector<unsigned char>& field) {
        std::vector<unsigned char> bytes{field};
        bytes.push_back(0x00);
        DataStream ss{std::as_bytes(std::span{bytes})};
        PSBTOutput read{0, 0, CScript{}};
        BOOST_CHECK_THROW(read.Unserialize(ss), std::ios_base::failure);
    };
    const std::vector<unsigned char> leaf_key{0xfc, 0x03, 'm', 'n', 'h', 0x00};
    const std::vector<unsigned char> sig_key{0xfc, 0x03, 'm', 'n', 'h', 0x01};
    const std::vector<unsigned char> tree_key{0xfc, 0x03, 'm', 'n', 'h', 0x00};
    const std::vector<unsigned char> origin_key{0xfc, 0x03, 'm', 'n', 'h', 0x01};

    // An input leaf without its control block.
    refuse_input(P2MRRawField(leaf_key, {0x51, 0xc0}));
    // A partial signature whose key data is 48 bytes, not the 49-byte key and the 32-byte leaf hash.
    std::vector<unsigned char> short_sig_key{sig_key};
    short_sig_key.insert(short_sig_key.end(), 48, 0x11);
    refuse_input(P2MRRawField(short_sig_key, {0x01}));

    // An output tree with key data, and an empty output tree.
    std::vector<unsigned char> tree_with_data{tree_key};
    tree_with_data.push_back(0x01);
    refuse_output(P2MRRawField(tree_with_data, {0x00, 0xc0, 0x01, 0x51}));
    refuse_output(P2MRRawField(tree_key, {}));

    // An output origin whose key data is not 49 bytes.
    std::vector<unsigned char> short_origin_key{origin_key};
    short_origin_key.insert(short_origin_key.end(), {0x01, 0x11});
    refuse_output(P2MRRawField(short_origin_key, {0x01, 0x01}));
    // An output origin whose value length (1) is shorter than its leaf hashes (the count byte and one 32-byte hash).
    std::vector<unsigned char> full_origin_key{origin_key};
    const P2MRKey origin_p2mr_key{MakeP2MRKey(0x55)};
    full_origin_key.insert(full_origin_key.end(), origin_p2mr_key.begin(), origin_p2mr_key.end());
    std::vector<unsigned char> short_length_field{static_cast<unsigned char>(full_origin_key.size())};
    P2MRAppend(short_length_field, full_origin_key);
    P2MRAppend(short_length_field, {0x01, 0x01});
    short_length_field.insert(short_length_field.end(), 32, 0x07);
    refuse_output(short_length_field);
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_leaf_scripts_are_bounded)
{
    // A leaf script of more than 400,000 bytes (MAX_STANDARD_TX_WEIGHT) is refused, in an input and in an output tree; exactly
    // 400,000 bytes is accepted (LOW-2, #6143).
    const auto input_with_script = [](size_t script_size) {
        std::vector<unsigned char> value(script_size, 0x51);
        value.push_back(0xc0);
        PSBTInput in{0, Txid{}, 0};
        in.m_p2mr_leaves.emplace(std::vector<unsigned char>{0xc1}, std::move(value));
        return in;
    };
    const auto output_with_script = [](size_t script_size) {
        PSBTOutput out{0, 0, CScript{}};
        out.m_p2mr_tree.emplace_back(uint8_t{0}, uint8_t{0xc0}, std::vector<unsigned char>(script_size, 0x51));
        return out;
    };
    {
        PSBTInput read{0, Txid{}, 0};
        WriteAndRead(input_with_script(400'000), read);
        BOOST_CHECK_EQUAL(read.m_p2mr_leaves.size(), 1U);
    }
    {
        PSBTOutput read{0, 0, CScript{}};
        WriteAndRead(output_with_script(400'000), read);
        BOOST_CHECK_EQUAL(read.m_p2mr_tree.size(), 1U);
    }
    {
        DataStream ss{};
        input_with_script(400'001).Serialize(ss);
        PSBTInput read{0, Txid{}, 0};
        BOOST_CHECK_THROW(read.Unserialize(ss), std::ios_base::failure);
    }
    {
        DataStream ss{};
        output_with_script(400'001).Serialize(ss);
        PSBTOutput read{0, 0, CScript{}};
        BOOST_CHECK_THROW(read.Unserialize(ss), std::ios_base::failure);
    }
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_output_origin_is_carried_by_signature_data)
{
    // A wallet that owns an output reads its origin into SignatureData and writes it back unchanged.
    PSBTOutput written{0, 0, CScript{}};
    KeyOriginInfo origin{};
    origin.path = {0x80000000 | 1023};
    written.m_p2mr_bip32_paths.emplace(MakeP2MRKey(0x55), std::make_pair(std::set<uint256>{MakeLeafHash(0x07)}, origin));
    SignatureData sigdata;
    written.FillSignatureData(sigdata);
    BOOST_CHECK_EQUAL(sigdata.p2mr_misc_pubkeys.size(), 1U);
    PSBTOutput back{0, 0, CScript{}};
    back.FromSignatureData(sigdata);
    BOOST_CHECK(back.m_p2mr_bip32_paths == written.m_p2mr_bip32_paths);
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_partial_sig_sighash_must_match)
{
    // A P2MR partial signature is 16,224 bytes with SIGHASH_DEFAULT and 16,225 bytes with a hash type. A request for another
    // hash type refuses one of 16,224 bytes.
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint{Txid{}, 0});
    mtx.vout.emplace_back(COIN, CScript() << OP_TRUE);
    PartiallySignedTransaction psbt{mtx, 0};
    psbt.inputs.at(0).witness_utxo = CTxOut{COIN, CScript() << OP_2 << std::vector<unsigned char>(32, 0x09)};
    psbt.inputs.at(0).m_p2mr_script_sigs.emplace(std::make_pair(MakeP2MRKey(0x11), MakeLeafHash(0x07)), std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE, 0x22));
    const auto res{SignPSBTInput(DUMMY_SIGNING_PROVIDER, psbt, /*index=*/0, /*txdata=*/nullptr, {.sighash_type = SIGHASH_ALL})};
    BOOST_CHECK(!res);
    BOOST_CHECK(!res && res.error() == PSBTError::SIGHASH_MISMATCH);
}

BOOST_AUTO_TEST_CASE(psbt_p2mr_signature_data_merges_leaves_and_signatures)
{
    SignatureData have;
    SignatureData more;
    more.p2mr_leaves.push_back(P2MRLeaf{CScript() << OP_TRUE, std::vector<unsigned char>{0xc1}});
    more.p2mr_script_sigs.emplace(std::make_pair(MakeP2MRKey(0x11), MakeLeafHash(0x07)), std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE, 0x22));
    more.p2mr_misc_pubkeys.emplace(MakeP2MRKey(0x11), std::make_pair(std::set<uint256>{MakeLeafHash(0x07)}, KeyOriginInfo{}));
    have.MergeSignatureData(more);
    BOOST_CHECK_EQUAL(have.p2mr_leaves.size(), 1U);
    BOOST_CHECK_EQUAL(have.p2mr_script_sigs.size(), 1U);
    BOOST_CHECK_EQUAL(have.p2mr_misc_pubkeys.size(), 1U);
    // A second merge of the same leaf adds nothing.
    have.MergeSignatureData(more);
    BOOST_CHECK_EQUAL(have.p2mr_leaves.size(), 1U);
}

BOOST_AUTO_TEST_SUITE_END()

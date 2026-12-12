// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// MNH-52 (HIGH-2): the RPCs that create or sign with an SLH-DSA secret reach their guards and secure buffers. Each test
// reads two per-thread counters around one call: the CleanseOnExit guards that finished (support/cleanse.h) and the
// secure allocations made (support/allocators/secure.h). Production code does not read them. A test fails when the
// guard or the secure buffer at its site is removed or replaced by a plain one.

#include <consensus/params.h>
#include <core_io.h>
#include <index/blockfilterindex.h>
#include <interfaces/chain.h>
#include <interfaces/mining.h>
#include <node/context.h>
#include <crypto/slhdsa.h>
#include <primitives/transaction.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <script/descriptor.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <support/allocators/secure.h>
#include <support/cleanse.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/byte_units.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <string>
#include <vector>

namespace {

//! Runs one RPC through the table, the way a JSON-RPC caller passes its parameters.
UniValue CallRPC(node::NodeContext& node, const std::string& method, const UniValue& params)
{
    JSONRPCRequest request;
    request.context = &node;
    request.strMethod = method;
    request.params = params;
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    try {
        return tableRPC.execute(request);
    } catch (const UniValue& objError) {
        throw std::runtime_error(objError.write());
    }
}

//! The counters at one moment; the difference of two snapshots is what one call did.
struct Counters {
    size_t cleanse;
    size_t secure;
    size_t wipe;
};

Counters Snapshot() { return {g_cleanse_on_exit_runs, g_secure_allocations, g_p2mr_secret_wipes}; }

Counters Since(const Counters& before)
{
    const Counters now{Snapshot()};
    return {now.cleanse - before.cleanse, now.secure - before.secure, now.wipe - before.wipe};
}

//! The single-key SLH-DSA secret of a fixed seed, as the hex the RPCs take.
std::string SecretHex(uint8_t fill)
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    seed.fill(fill);
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    slhdsa::KeyGen(seed, sk, pk);
    return HexStr(sk);
}

//! The descriptor `mr(slh(...))` of SecretHex(fill), with its checksum as the descriptor RPCs take it.
std::string SecretDescriptor(uint8_t fill)
{
    const std::string text{"mr(slh(" + SecretHex(fill) + "))"};
    return text + "#" + GetDescriptorChecksum(text);
}

//! A PSBT that spends one output of an unknown transaction into one data output, as the descriptor RPCs take it.
std::string CreatePsbt(node::NodeContext& node)
{
    UniValue input{UniValue::VOBJ};
    input.pushKV("txid", Txid::FromUint256(uint256::ONE).ToString());
    input.pushKV("vout", 0);
    UniValue inputs{UniValue::VARR};
    inputs.push_back(input);
    UniValue data_output{UniValue::VOBJ};
    data_output.pushKV("data", "00");
    UniValue outputs{UniValue::VARR};
    outputs.push_back(data_output);
    UniValue create_params{UniValue::VARR};
    create_params.push_back(inputs);
    create_params.push_back(outputs);
    return CallRPC(node, "createpsbt", create_params).get_str();
}

/** A basic block filter index of the test chain, in memory, held while the test runs: scanblocks reads it. */
class TestBlockFilterIndex
{
public:
    explicit TestBlockFilterIndex(node::NodeContext& node)
    {
        BOOST_REQUIRE(InitBlockFilterIndex([&node] { return interfaces::MakeChain(node); }, BlockFilterType::BASIC, 1_MiB, /*f_memory=*/true, /*f_wipe=*/false));
    }
    ~TestBlockFilterIndex() { DestroyBlockFilterIndex(BlockFilterType::BASIC); }
    TestBlockFilterIndex(const TestBlockFilterIndex&) = delete;
    TestBlockFilterIndex& operator=(const TestBlockFilterIndex&) = delete;
};

} // namespace

struct SecretGuardTestingSetup : public TestingSetup {
    SecretGuardTestingSetup() : TestingSetup{ChainType::MNHREGTEST} {}
};

BOOST_FIXTURE_TEST_SUITE(menhir_secret_guard_tests, SecretGuardTestingSetup)

// createslhdsakey, random seed: the secret key is built in a secure buffer and its hex is wiped after the reply copy.
BOOST_AUTO_TEST_CASE(createslhdsakey_random_seed_uses_secure_memory_and_wipes_its_hex)
{
    const Counters used{Snapshot()};
    const UniValue out{CallRPC(m_node, "createslhdsakey", UniValue{UniValue::VARR})};
    const Counters delta{Since(used)};
    BOOST_TEST_MESSAGE("createslhdsakey random: cleanse=" << delta.cleanse << " secure=" << delta.secure);
    BOOST_CHECK_EQUAL(out["seckey"].get_str().size(), 2 * slhdsa::SECRET_KEY_SIZE);
    BOOST_CHECK_EQUAL(delta.cleanse, 1U); // seckey_guard: the hex of the secret key
    BOOST_CHECK_EQUAL(delta.secure, 2U);  // the seed and the secret key of SLHSecretKey
}

// createslhdsakey, given seed: the seed text is parsed into a guarded byte vector, then copied into the secure seed.
BOOST_AUTO_TEST_CASE(createslhdsakey_given_seed_wipes_the_parsed_bytes)
{
    UniValue params{UniValue::VARR};
    params.push_back(SecretHex(0x21).substr(0, 2 * slhdsa::SEED_SIZE));
    const Counters used{Snapshot()};
    const UniValue out{CallRPC(m_node, "createslhdsakey", params)};
    const Counters delta{Since(used)};
    BOOST_TEST_MESSAGE("createslhdsakey given: cleanse=" << delta.cleanse << " secure=" << delta.secure);
    BOOST_CHECK_EQUAL(delta.cleanse, 2U); // bytes_guard (the parsed seed) and seckey_guard (the reply hex)
    BOOST_CHECK_EQUAL(delta.secure, 2U);
}

// output_script.cpp:404: a given seed is refused unless it is exactly 2 * SEED_SIZE hex characters.
BOOST_AUTO_TEST_CASE(createslhdsakey_given_seed_refuses_bad_hex_and_length)
{
    const std::string short_hex(2 * slhdsa::SEED_SIZE - 2, 'a');
    const std::string not_hex(2 * slhdsa::SEED_SIZE, 'g');
    for (const std::string& bad : {short_hex, not_hex}) {
        UniValue params{UniValue::VARR};
        params.push_back(bad);
        BOOST_CHECK_THROW(CallRPC(m_node, "createslhdsakey", params), std::runtime_error);
    }
}

// signrawtransactionwithkey: each slh: key is decoded into a guarded byte vector before it reaches the keystore.
BOOST_AUTO_TEST_CASE(signrawtransactionwithkey_wipes_the_decoded_slh_key)
{
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    mtx.vout.emplace_back(1000, CScript{} << OP_TRUE);
    UniValue keys{UniValue::VARR};
    keys.push_back("slh:" + SecretHex(0x21));
    UniValue params{UniValue::VARR};
    params.push_back(EncodeHexTx(CTransaction{mtx}));
    params.push_back(keys);
    const Counters used{Snapshot()};
    const UniValue out{CallRPC(m_node, "signrawtransactionwithkey", params)};
    const Counters delta{Since(used)};
    BOOST_TEST_MESSAGE("signrawtransactionwithkey: cleanse=" << delta.cleanse);
    BOOST_CHECK(out.exists("hex"));
    BOOST_CHECK_EQUAL(delta.cleanse, 1U); // bytes_guard of the one slh: key
    BOOST_CHECK_EQUAL(delta.wipe, 1U);    // keystore: the one slh: key
}

// MNH-8.7, MNH-8.10: each site that parses an SLH-DSA secret into a provider runs its guard on every exit path, declared
// right after the provider. The wipe count is the number of secrets the guard removed from the provider it is bound to, not
// the guard runs: each test asserts the secrets its parse put in that provider. The wiped secret is cleansed by SLHSecretKey
// either way (see the report).
BOOST_AUTO_TEST_CASE(getdescriptorinfo_wipes_its_parsed_provider)
{
    UniValue params{UniValue::VARR};
    params.push_back(SecretDescriptor(0x31));
    const Counters used{Snapshot()};
    const UniValue out{CallRPC(m_node, "getdescriptorinfo", params)};
    const Counters delta{Since(used)};
    BOOST_TEST_MESSAGE("getdescriptorinfo: wipe=" << delta.wipe);
    BOOST_CHECK(out["hasprivatekeys"].get_bool());
    BOOST_CHECK_EQUAL(delta.wipe, 1U); // provider: the parsed secret
}

// Text after the mr() tree makes the descriptor fail before any of its keys is parsed: the provider gets no secret, so the
// count is 0 and the error path has no secret to wipe. The success path is getdescriptorinfo_wipes_its_parsed_provider.
BOOST_AUTO_TEST_CASE(getdescriptorinfo_failed_parse_leaves_no_secret_to_wipe)
{
    UniValue params{UniValue::VARR};
    params.push_back("mr(slh(" + SecretHex(0x31) + "))x");
    const Counters used{Snapshot()};
    BOOST_CHECK_THROW(CallRPC(m_node, "getdescriptorinfo", params), std::runtime_error);
    BOOST_CHECK_EQUAL(Since(used).wipe, 0U);
}

BOOST_AUTO_TEST_CASE(deriveaddresses_wipes_its_parsed_provider)
{
    UniValue params{UniValue::VARR};
    params.push_back(SecretDescriptor(0x32));
    const Counters used{Snapshot()};
    const UniValue out{CallRPC(m_node, "deriveaddresses", params)};
    const Counters delta{Since(used)};
    BOOST_TEST_MESSAGE("deriveaddresses: wipe=" << delta.wipe);
    BOOST_CHECK_EQUAL(out.size(), 1U);
    BOOST_CHECK_EQUAL(delta.wipe, 1U); // key_provider: the parsed secret
}

// F3: the range check fails after the descriptor parsed: the secret of key_provider is wiped on that error path too.
BOOST_AUTO_TEST_CASE(deriveaddresses_wipes_its_parsed_provider_on_a_range_error)
{
    UniValue params{UniValue::VARR};
    params.push_back(SecretDescriptor(0x40));
    UniValue range{UniValue::VARR};
    range.push_back(0);
    range.push_back(1);
    params.push_back(range);
    const Counters used{Snapshot()};
    BOOST_CHECK_THROW(CallRPC(m_node, "deriveaddresses", params), std::runtime_error); // an un-ranged descriptor takes no range
    BOOST_CHECK_EQUAL(Since(used).wipe, 1U);
}

// utxoupdatepsbt and descriptorprocesspsbt take the descriptors of the call and parse them into one provider each.
BOOST_AUTO_TEST_CASE(utxoupdatepsbt_wipes_its_parsed_provider)
{
    UniValue input{UniValue::VOBJ};
    input.pushKV("txid", Txid::FromUint256(uint256::ONE).ToString());
    input.pushKV("vout", 0);
    UniValue inputs{UniValue::VARR};
    inputs.push_back(input);
    UniValue data_output{UniValue::VOBJ};
    data_output.pushKV("data", "00");
    UniValue outputs{UniValue::VARR};
    outputs.push_back(data_output);
    UniValue create_params{UniValue::VARR};
    create_params.push_back(inputs);
    create_params.push_back(outputs);
    const std::string psbt{CallRPC(m_node, "createpsbt", create_params).get_str()};

    UniValue descs{UniValue::VARR};
    descs.push_back(SecretDescriptor(0x33));
    UniValue params{UniValue::VARR};
    params.push_back(psbt);
    params.push_back(descs);
    const Counters used{Snapshot()};
    CallRPC(m_node, "utxoupdatepsbt", params);
    BOOST_CHECK_EQUAL(Since(used).wipe, 1U);
}

BOOST_AUTO_TEST_CASE(descriptorprocesspsbt_wipes_its_parsed_provider)
{
    UniValue input{UniValue::VOBJ};
    input.pushKV("txid", Txid::FromUint256(uint256::ONE).ToString());
    input.pushKV("vout", 0);
    UniValue inputs{UniValue::VARR};
    inputs.push_back(input);
    UniValue data_output{UniValue::VOBJ};
    data_output.pushKV("data", "00");
    UniValue outputs{UniValue::VARR};
    outputs.push_back(data_output);
    UniValue create_params{UniValue::VARR};
    create_params.push_back(inputs);
    create_params.push_back(outputs);
    const std::string psbt{CallRPC(m_node, "createpsbt", create_params).get_str()};

    UniValue descs{UniValue::VARR};
    descs.push_back(SecretDescriptor(0x34));
    UniValue params{UniValue::VARR};
    params.push_back(psbt);
    params.push_back(descs);
    const Counters used{Snapshot()};
    CallRPC(m_node, "descriptorprocesspsbt", params);
    BOOST_CHECK_EQUAL(Since(used).wipe, 1U);
}

BOOST_AUTO_TEST_CASE(scantxoutset_wipes_the_provider_of_each_scan_object)
{
    UniValue scan_object{UniValue::VOBJ};
    scan_object.pushKV("desc", SecretDescriptor(0x35));
    UniValue scan_objects{UniValue::VARR};
    scan_objects.push_back(scan_object);
    UniValue params{UniValue::VARR};
    params.push_back("start");
    params.push_back(scan_objects);
    const Counters used{Snapshot()};
    CallRPC(m_node, "scantxoutset", params);
    BOOST_CHECK_EQUAL(Since(used).wipe, 1U); // one scan object: one provider
}

// generatetodescriptor and generateblock share getScriptFromDescriptor, which parses the descriptor into one provider.
BOOST_AUTO_TEST_CASE(generatetodescriptor_wipes_its_parsed_provider)
{
    m_node.mining = interfaces::MakeMining(m_node);
    UniValue params{UniValue::VARR};
    params.push_back(0);
    params.push_back(SecretDescriptor(0x36));
    const Counters used{Snapshot()};
    const UniValue out{CallRPC(m_node, "generatetodescriptor", params)};
    BOOST_CHECK(out.empty());
    BOOST_CHECK_EQUAL(Since(used).wipe, 1U);
}


BOOST_AUTO_TEST_CASE(generateblock_wipes_its_parsed_provider)
{
    m_node.mining = interfaces::MakeMining(m_node);
    UniValue params{UniValue::VARR};
    params.push_back(SecretDescriptor(0x37));
    params.push_back(UniValue{UniValue::VARR});
    const Counters used{Snapshot()};
    const UniValue out{CallRPC(m_node, "generateblock", params)};
    BOOST_CHECK(out.exists("hash"));
    BOOST_CHECK_EQUAL(Since(used).wipe, 1U);
}

// MNH-8.10 (F2): scanblocks parses each scan object into the provider of its own pass, which the guard wipes when that pass
// ends. scanblocks reads the block filter index, so the test holds an in-memory basic index while it runs.
BOOST_AUTO_TEST_CASE(scanblocks_wipes_the_provider_of_each_scan_object)
{
    const TestBlockFilterIndex index{m_node};
    UniValue scan_objects{UniValue::VARR};
    scan_objects.push_back(SecretDescriptor(0x38));
    UniValue params{UniValue::VARR};
    params.push_back("start");
    params.push_back(scan_objects);
    const Counters used{Snapshot()};
    CallRPC(m_node, "scanblocks", params);
    BOOST_CHECK_EQUAL(Since(used).wipe, 1U); // one scan object: one provider
}

// F3: the second scan object does not parse, after the first pass has wiped the provider of the first one.
BOOST_AUTO_TEST_CASE(scanblocks_wipes_the_first_provider_when_a_later_scan_object_fails)
{
    const TestBlockFilterIndex index{m_node};
    UniValue scan_objects{UniValue::VARR};
    scan_objects.push_back(SecretDescriptor(0x39));
    scan_objects.push_back("not-a-descriptor");
    UniValue params{UniValue::VARR};
    params.push_back("start");
    params.push_back(scan_objects);
    const Counters used{Snapshot()};
    BOOST_CHECK_THROW(CallRPC(m_node, "scanblocks", params), std::runtime_error);
    BOOST_CHECK_EQUAL(Since(used).wipe, 1U);
}

// MNH-8.10 (F2): getdescriptoractivity parses each scan object the same way; with no block named, only the scan objects parse.
BOOST_AUTO_TEST_CASE(getdescriptoractivity_wipes_the_provider_of_each_scan_object)
{
    UniValue scan_objects{UniValue::VARR};
    scan_objects.push_back(SecretDescriptor(0x3A));
    UniValue params{UniValue::VARR};
    params.push_back(UniValue{UniValue::VARR});
    params.push_back(scan_objects);
    const Counters used{Snapshot()};
    CallRPC(m_node, "getdescriptoractivity", params);
    BOOST_CHECK_EQUAL(Since(used).wipe, 1U); // one scan object: one provider
}

// F3: the second scan object does not parse, after the first pass has wiped the provider of the first one.
BOOST_AUTO_TEST_CASE(getdescriptoractivity_wipes_the_first_provider_when_a_later_scan_object_fails)
{
    UniValue scan_objects{UniValue::VARR};
    scan_objects.push_back(SecretDescriptor(0x3B));
    scan_objects.push_back("not-a-descriptor");
    UniValue params{UniValue::VARR};
    params.push_back(UniValue{UniValue::VARR});
    params.push_back(scan_objects);
    const Counters used{Snapshot()};
    BOOST_CHECK_THROW(CallRPC(m_node, "getdescriptoractivity", params), std::runtime_error);
    BOOST_CHECK_EQUAL(Since(used).wipe, 1U);
}

// F3: scantxoutset, the second scan object does not parse, after the first pass has wiped the provider of the first one.
BOOST_AUTO_TEST_CASE(scantxoutset_wipes_the_first_provider_when_a_later_scan_object_fails)
{
    UniValue good{UniValue::VOBJ};
    good.pushKV("desc", SecretDescriptor(0x3D));
    UniValue scan_objects{UniValue::VARR};
    scan_objects.push_back(good);
    scan_objects.push_back("not-a-descriptor");
    UniValue params{UniValue::VARR};
    params.push_back("start");
    params.push_back(scan_objects);
    const Counters used{Snapshot()};
    BOOST_CHECK_THROW(CallRPC(m_node, "scantxoutset", params), std::runtime_error);
    BOOST_CHECK_EQUAL(Since(used).wipe, 1U);
}

// F3: utxoupdatepsbt, the second descriptor does not parse, after the first one put its secret in the provider.
BOOST_AUTO_TEST_CASE(utxoupdatepsbt_wipes_its_provider_when_a_later_descriptor_fails)
{
    UniValue descs{UniValue::VARR};
    descs.push_back(SecretDescriptor(0x3E));
    descs.push_back("not-a-descriptor");
    UniValue params{UniValue::VARR};
    params.push_back(CreatePsbt(m_node));
    params.push_back(descs);
    const Counters used{Snapshot()};
    BOOST_CHECK_THROW(CallRPC(m_node, "utxoupdatepsbt", params), std::runtime_error);
    BOOST_CHECK_EQUAL(Since(used).wipe, 1U);
}

// F3: descriptorprocesspsbt, the second descriptor does not parse, after the first one put its secret in the provider.
BOOST_AUTO_TEST_CASE(descriptorprocesspsbt_wipes_its_provider_when_a_later_descriptor_fails)
{
    UniValue descs{UniValue::VARR};
    descs.push_back(SecretDescriptor(0x3F));
    descs.push_back("not-a-descriptor");
    UniValue params{UniValue::VARR};
    params.push_back(CreatePsbt(m_node));
    params.push_back(descs);
    const Counters used{Snapshot()};
    BOOST_CHECK_THROW(CallRPC(m_node, "descriptorprocesspsbt", params), std::runtime_error);
    BOOST_CHECK_EQUAL(Since(used).wipe, 1U);
}

// F3: signrawtransactionwithkey, the second key does not decode, after the first slh: key is in the keystore.
BOOST_AUTO_TEST_CASE(signrawtransactionwithkey_wipes_the_keystore_when_a_later_key_is_invalid)
{
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    mtx.vout.emplace_back(1000, CScript{} << OP_TRUE);
    UniValue keys{UniValue::VARR};
    keys.push_back("slh:" + SecretHex(0x21));
    keys.push_back("slh:not-hex");
    UniValue params{UniValue::VARR};
    params.push_back(EncodeHexTx(CTransaction{mtx}));
    params.push_back(keys);
    const Counters used{Snapshot()};
    BOOST_CHECK_THROW(CallRPC(m_node, "signrawtransactionwithkey", params), std::runtime_error);
    BOOST_CHECK_EQUAL(Since(used).wipe, 1U);
}

// A mining descriptor with text after its mr() tree fails before any key is parsed: no secret reaches the provider (count 0).
BOOST_AUTO_TEST_CASE(generatetodescriptor_failed_parse_leaves_no_secret_to_wipe)
{
    m_node.mining = interfaces::MakeMining(m_node);
    UniValue params{UniValue::VARR};
    params.push_back(0);
    params.push_back("mr(slh(" + SecretHex(0x36) + "))x");
    const Counters used{Snapshot()};
    BOOST_CHECK_THROW(CallRPC(m_node, "generatetodescriptor", params), std::runtime_error);
    BOOST_CHECK_EQUAL(Since(used).wipe, 0U);
}

BOOST_AUTO_TEST_CASE(generateblock_failed_parse_leaves_no_secret_to_wipe)
{
    m_node.mining = interfaces::MakeMining(m_node);
    UniValue params{UniValue::VARR};
    params.push_back("mr(slh(" + SecretHex(0x37) + "))x");
    params.push_back(UniValue{UniValue::VARR});
    const Counters used{Snapshot()};
    BOOST_CHECK_THROW(CallRPC(m_node, "generateblock", params), std::runtime_error);
    BOOST_CHECK_EQUAL(Since(used).wipe, 0U);
}

BOOST_AUTO_TEST_SUITE_END()

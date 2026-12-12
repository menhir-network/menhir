// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// signp2mrleaf (MNH-34) through the RPC table. The transaction has two inputs that spend the two leaves of one P2MR
// tree. Every signature is checked by VerifyScript with SCRIPT_VERIFY_P2MR on the witness the caller would build, and
// its sighash is compared with the message the interpreter computes for the same input. The mutation table is BIP 341
// read against the message: which committed data changes the sighash, per hash type.

#include <consensus/amount.h>
#include <core_io.h>
#include <crypto/slhdsa.h>
#include <primitives/transaction.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <support/cleanse.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

using Bytes = std::vector<unsigned char>;

constexpr script_verify_flags P2MR_FLAGS{script_verify_flags{SCRIPT_VERIFY_P2SH} | SCRIPT_VERIFY_WITNESS |
                                         SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_NULLDUMMY | SCRIPT_VERIFY_P2MR};
constexpr CAmount AMOUNT_0{3000};
constexpr CAmount AMOUNT_1{4000};
constexpr unsigned char CONTROL_BASE{0xc1}; // leaf version 0xc0 | 1; the control block then holds one sibling hash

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

//! Control block of a leaf of a two-leaf tree: 0xc1 || sibling hash.
Bytes Control(const uint256& sibling)
{
    Bytes control{CONTROL_BASE};
    control.insert(control.end(), sibling.begin(), sibling.end());
    return control;
}

//! The two leaves of the tree: each is the single-key template of one key (31 01 <pk> ac).
struct Tree {
    TestKey key_a{MakeKey(0x31)};
    TestKey key_b{MakeKey(0x32)};
    CScript leaf_a{P2MRSingleKeyLeaf(key_a.pk)};
    CScript leaf_b{P2MRSingleKeyLeaf(key_b.pk)};
    uint256 hash_a{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf_a)};
    uint256 hash_b{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf_b)};
    uint256 root{ComputeTapbranchHash(hash_a, hash_b)};
    CScript spk{CScript() << OP_2 << Bytes(root.begin(), root.end())};
    Bytes control_a{Control(hash_b)};
    Bytes control_b{Control(hash_a)};
};

//! Input 0 spends a P2MR output of the tree (outpoint tag 1), input 1 another (outpoint tag 2). Both pay OP_TRUE.
CMutableTransaction MakeTx()
{
    CMutableTransaction tx;
    tx.version = 2;
    uint256 tag1;
    tag1.SetNull();
    tag1.data()[0] = 1;
    uint256 tag2;
    tag2.SetNull();
    tag2.data()[0] = 2;
    tx.vin.emplace_back(COutPoint(Txid::FromUint256(tag1), 0));
    tx.vin.emplace_back(COutPoint(Txid::FromUint256(tag2), 1));
    tx.vout.emplace_back(1000, CScript() << OP_TRUE);
    tx.vout.emplace_back(2000, CScript() << OP_TRUE);
    return tx;
}

//! Spent outputs in input order, as the caller gives them: both are outputs of the tree.
std::vector<CTxOut> SpentOutputs(const Tree& tree, CAmount amount_1 = AMOUNT_1)
{
    return {CTxOut(AMOUNT_0, tree.spk), CTxOut(amount_1, tree.spk)};
}

//! prevtxs entry for one spent output.
UniValue Prevtx(const COutPoint& out, const CTxOut& spent)
{
    UniValue entry{UniValue::VOBJ};
    entry.pushKV("txid", out.hash.ToString());
    entry.pushKV("vout", static_cast<int64_t>(out.n));
    entry.pushKV("scriptPubKey", HexStr(spent.scriptPubKey));
    entry.pushKV("amount", ValueFromAmount(spent.nValue));
    return entry;
}

//! prevtxs of tx in the order given by reverse (false: input order; true: reversed input order).
UniValue Prevtxs(const CMutableTransaction& tx, const std::vector<CTxOut>& spent, bool reverse = false)
{
    UniValue list{UniValue::VARR};
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const size_t idx{reverse ? tx.vin.size() - 1 - i : i};
        list.push_back(Prevtx(tx.vin[idx].prevout, spent[idx]));
    }
    return list;
}

//! signp2mrleaf through the RPC table, the way a JSON-RPC caller passes its parameters.
UniValue CallSign(const UniValue& params)
{
    JSONRPCRequest request;
    request.strMethod = "signp2mrleaf";
    request.params = params;
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    try {
        return tableRPC.execute(request);
    } catch (const UniValue& objError) {
        throw std::runtime_error(objError.write());
    }
}

UniValue SignParams(const CMutableTransaction& tx, uint32_t input_index, const TestKey& key, const UniValue& prevtxs,
                    const CScript& leaf, const std::string& sighash)
{
    UniValue params{UniValue::VARR};
    params.push_back(EncodeHexTx(CTransaction{tx}));
    params.push_back(static_cast<int64_t>(input_index));
    params.push_back("slh:" + HexStr(key.sk));
    params.push_back(prevtxs);
    params.push_back(HexStr(leaf));
    params.push_back(sighash);
    return params;
}

//! The message the interpreter computes for input nIn of tx, which spends the spent outputs through the leaf.
uint256 InterpreterMessage(const CTransaction& tx, const std::vector<CTxOut>& spent, uint32_t nIn, const uint256& leaf_hash,
                           uint8_t hash_type)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>(spent), /*force=*/true); // unsigned: no witness, see the RPC
    ScriptExecutionData execdata;
    execdata.m_tapleaf_hash = leaf_hash;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    execdata.m_codeseparator_pos_init = true;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    uint256 msg;
    BOOST_REQUIRE(SignatureHashSchnorr(msg, execdata, tx, nIn, hash_type, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL));
    return msg;
}

//! Verifies input nIn of tx (its witness already set) against the spent output. Returns the script error.
ScriptError VerifyInput(const CMutableTransaction& mtx, uint32_t nIn, const std::vector<CTxOut>& spent)
{
    const CTransaction tx{mtx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>(spent));
    const GenericTransactionSignatureChecker<CTransaction> checker{&tx, nIn, spent[nIn].nValue, txdata, MissingDataBehavior::FAIL};
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    const bool ok{VerifyScript(CScript{}, spent[nIn].scriptPubKey, &tx.vin[nIn].scriptWitness, P2MR_FLAGS, checker, &err)};
    BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
    return err;
}

struct HashTypeCase {
    std::string name;
    uint8_t byte;
};

const std::vector<HashTypeCase> HASH_TYPES{
    {"DEFAULT", SIGHASH_DEFAULT},
    {"ALL", SIGHASH_ALL},
    {"NONE", SIGHASH_NONE},
    {"SINGLE", SIGHASH_SINGLE},
    {"ALL|ANYONECANPAY", SIGHASH_ALL | SIGHASH_ANYONECANPAY},
    {"NONE|ANYONECANPAY", SIGHASH_NONE | SIGHASH_ANYONECANPAY},
    {"SINGLE|ANYONECANPAY", SIGHASH_SINGLE | SIGHASH_ANYONECANPAY},
};

//! The data a mutation changes. Each one is applied to a copy of the transaction and the spent outputs.
enum class Mutation { OUTPUT_0_AMOUNT, OUTPUT_1_AMOUNT, INPUT_1_OUTPOINT, LEAF };

//! BIP 341 for signing input 0 with the given hash type: does the mutation change the message?
//! DEFAULT behaves as ALL. NONE commits to no output and SINGLE to the output with the input's index (output 0 for
//! input 0). Without ANYONECANPAY every input's outpoint is committed; with it only the signed input's. The leaf
//! hash is always in the message.
bool ExpectChanged(uint8_t hash_type, Mutation mutation)
{
    const uint8_t output_type{static_cast<uint8_t>(hash_type & 0x1f)};
    const bool anyone_can_pay{(hash_type & SIGHASH_ANYONECANPAY) != 0};
    if (mutation == Mutation::OUTPUT_0_AMOUNT) return output_type != SIGHASH_NONE;
    if (mutation == Mutation::OUTPUT_1_AMOUNT) return output_type != SIGHASH_NONE && output_type != SIGHASH_SINGLE;
    if (mutation == Mutation::INPUT_1_OUTPOINT) return !anyone_can_pay;
    return true; // Mutation::LEAF
}

} // namespace

struct SignTestingSetup : public TestingSetup {
    SignTestingSetup() : TestingSetup{ChainType::MNHREGTEST} {}
};

BOOST_FIXTURE_TEST_SUITE(menhir_signp2mrleaf_tests, SignTestingSetup)

BOOST_AUTO_TEST_CASE(signs_every_hash_type_and_leaf)
{
    const Tree tree;
    CMutableTransaction tx{MakeTx()};
    const std::vector<CTxOut> spent{SpentOutputs(tree)};
    const std::array<const TestKey*, 2> keys{&tree.key_a, &tree.key_b};
    const std::array<const CScript*, 2> leaves{&tree.leaf_a, &tree.leaf_b};
    const std::array<const Bytes*, 2> controls{&tree.control_a, &tree.control_b};
    const std::array<uint256, 2> hashes{tree.hash_a, tree.hash_b};

    for (const HashTypeCase& type : HASH_TYPES) {
        for (uint32_t i = 0; i < 2; ++i) {
            const std::string where{type.name + " input " + std::to_string(i)};
            const UniValue out{CallSign(SignParams(tx, i, *keys[i], Prevtxs(tx, spent), *leaves[i], type.name))};
            const Bytes sig{ParseHex(out["signature"].get_str())};
            const size_t expected_size{type.byte == SIGHASH_DEFAULT ? slhdsa::SIGNATURE_SIZE : slhdsa::SIGNATURE_SIZE + 1};
            BOOST_CHECK_MESSAGE(sig.size() == expected_size, where);
            if (type.byte != SIGHASH_DEFAULT) BOOST_CHECK_MESSAGE(sig.back() == type.byte, where);
            BOOST_CHECK_EQUAL(out["leaf_hash"].get_str(), HexStr(hashes[i]));
            BOOST_CHECK_EQUAL(out["sighash"].get_str(), HexStr(InterpreterMessage(CTransaction{tx}, spent, i, hashes[i], type.byte)));

            // The same signature, placed as the witness the spend would carry, is valid under P2MR.
            CMutableTransaction signed_tx{tx};
            signed_tx.vin[i].scriptWitness.stack = {sig, Bytes(leaves[i]->begin(), leaves[i]->end()), *controls[i]};
            BOOST_CHECK_EQUAL(VerifyInput(signed_tx, i, spent), SCRIPT_ERR_OK);

            // The order of prevtxs does not matter: the message uses the inputs' order.
            const UniValue reversed{CallSign(SignParams(tx, i, *keys[i], Prevtxs(tx, spent, /*reverse=*/true), *leaves[i], type.name))};
            BOOST_CHECK_EQUAL(reversed["sighash"].get_str(), out["sighash"].get_str());
        }
    }
}

// rawtransaction.cpp:928: a key that is not "slh:" followed by 192 hex characters is refused before it is decoded.
BOOST_AUTO_TEST_CASE(signp2mrleaf_refuses_malformed_slh_keys)
{
    const Tree tree;
    CMutableTransaction tx{MakeTx()};
    const std::vector<CTxOut> spent{SpentOutputs(tree)};
    const UniValue params{SignParams(tx, 0, tree.key_a, Prevtxs(tx, spent), tree.leaf_a, HASH_TYPES.front().name)};
    const std::string key{params[2].get_str()};
    const std::array<std::string, 3> bad_keys{
        key.substr(4),                              // without the "slh:" prefix
        key.substr(0, key.size() - 2),              // one byte short
        "slh:" + std::string(key.size() - 4, 'g'),  // not hex
    };
    for (const std::string& bad : bad_keys) {
        UniValue refused{UniValue::VARR};
        for (size_t j{0}; j < params.size(); ++j) refused.push_back(j == 2 ? UniValue{bad} : params[j]);
        BOOST_CHECK_THROW(CallSign(refused), std::runtime_error);
    }
    BOOST_CHECK_NO_THROW(CallSign(params));
}

BOOST_AUTO_TEST_CASE(creator_appends_the_hash_type_to_the_slh_signature)
{
    // CreateSLHDSASig is the primitive the wallet signs with. The RPC above has its own copy of the
    // append (rawtransaction.cpp), so this case is what pins it in the creator.
    const Tree tree;
    const CMutableTransaction tx{MakeTx()};
    const std::vector<CTxOut> spent{SpentOutputs(tree)};
    PrecomputedTransactionData txdata;
    txdata.Init(CTransaction{tx}, std::vector<CTxOut>(spent), /*force=*/true);

    for (const HashTypeCase& type : HASH_TYPES) {
        SignOptions options;
        options.sighash_type = type.byte;
        const MutableTransactionSignatureCreator creator{tx, /*input_idx=*/0, spent[0].nValue, &txdata, options};
        std::vector<unsigned char> sig;
        BOOST_CHECK_MESSAGE(creator.CreateSLHDSASig(*SLHSecretKey::FromBytes(tree.key_a.sk), tree.hash_a, sig), type.name);
        const size_t expected_size{type.byte == SIGHASH_DEFAULT ? slhdsa::SIGNATURE_SIZE : slhdsa::SIGNATURE_SIZE + 1};
        BOOST_CHECK_MESSAGE(sig.size() == expected_size, type.name);
        if (type.byte != SIGHASH_DEFAULT) BOOST_CHECK_MESSAGE(!sig.empty() && sig.back() == type.byte, type.name);
    }
}

BOOST_AUTO_TEST_CASE(sighash_mutations_follow_bip341)
{
    const Tree tree;
    const CMutableTransaction base{MakeTx()};
    const std::vector<CTxOut> spent{SpentOutputs(tree)};

    for (const HashTypeCase& type : HASH_TYPES) {
        const UniValue base_out{CallSign(SignParams(base, 0, tree.key_a, Prevtxs(base, spent), tree.leaf_a, type.name))};
        const std::string base_sighash{base_out["sighash"].get_str()};

        for (const Mutation mutation : {Mutation::OUTPUT_0_AMOUNT, Mutation::OUTPUT_1_AMOUNT, Mutation::INPUT_1_OUTPOINT, Mutation::LEAF}) {
            CMutableTransaction mutated{base};
            std::vector<CTxOut> mutated_spent{spent};
            std::string sighash;
            switch (mutation) {
            case Mutation::OUTPUT_0_AMOUNT: mutated.vout[0].nValue += 1; break;
            case Mutation::OUTPUT_1_AMOUNT: mutated.vout[1].nValue += 1; break;
            case Mutation::INPUT_1_OUTPOINT: mutated.vin[1].prevout.n = 7; break;
            case Mutation::LEAF: break;
            }
            if (mutation == Mutation::LEAF) {
                // Another leaf of the same tree: the leaf hash enters the message. Its key is not the signed one, so
                // the RPC refuses it; the interpreter message is the one that is compared.
                sighash = HexStr(InterpreterMessage(CTransaction{base}, spent, 0, tree.hash_b, type.byte));
            } else {
                const UniValue out{CallSign(SignParams(mutated, 0, tree.key_a, Prevtxs(mutated, mutated_spent), tree.leaf_a, type.name))};
                sighash = out["sighash"].get_str();
            }
            const bool changed{sighash != base_sighash};
            BOOST_CHECK_MESSAGE(changed == ExpectChanged(type.byte, mutation), type.name << " mutation " << static_cast<int>(mutation));
        }
    }
}

BOOST_AUTO_TEST_CASE(wrong_key_signature_is_rejected)
{
    // key_b signs the message of leaf_a. The signature is well formed; it is not the key the leaf commits to.
    const Tree tree;
    const CMutableTransaction tx{MakeTx()};
    const std::vector<CTxOut> spent{SpentOutputs(tree)};
    const uint256 msg{InterpreterMessage(CTransaction{tx}, spent, 0, tree.hash_a, SIGHASH_DEFAULT)};
    std::array<unsigned char, slhdsa::ADDRND_SIZE> addrnd{};
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig{};
    BOOST_REQUIRE(slhdsa::Sign(std::span{msg.begin(), msg.end()}, {}, tree.key_b.sk, addrnd, sig));

    CMutableTransaction signed_tx{tx};
    signed_tx.vin[0].scriptWitness.stack = {Bytes(sig.begin(), sig.end()), Bytes(tree.leaf_a.begin(), tree.leaf_a.end()), tree.control_a};
    BOOST_CHECK_EQUAL(VerifyInput(signed_tx, 0, spent), SCRIPT_ERR_SLHDSA_SIG);
}

BOOST_AUTO_TEST_CASE(key_outside_leaf_is_refused)
{
    // The leaf commits to key_b only: signing with key_a must be refused before any signature is made.
    const Tree tree;
    const CMutableTransaction tx{MakeTx()};
    const std::vector<CTxOut> spent{SpentOutputs(tree)};
    BOOST_CHECK_EXCEPTION(CallSign(SignParams(tx, 0, tree.key_a, Prevtxs(tx, spent), tree.leaf_b, "DEFAULT")),
                          std::runtime_error, [](const std::runtime_error& e) {
                              return std::string{e.what()}.find("key not in leaf") != std::string::npos;
                          });
}
BOOST_AUTO_TEST_CASE(signs_same_input_with_fresh_addrnd)
{
    // Hedged signing: every signature draws a fresh addrnd, so two signatures of the same input differ, and both verify.
    const Tree tree;
    const CMutableTransaction tx{MakeTx()};
    const std::vector<CTxOut> spent{SpentOutputs(tree)};
    const UniValue first{CallSign(SignParams(tx, 0, tree.key_a, Prevtxs(tx, spent), tree.leaf_a, "DEFAULT"))};
    const UniValue second{CallSign(SignParams(tx, 0, tree.key_a, Prevtxs(tx, spent), tree.leaf_a, "DEFAULT"))};
    const Bytes sig_first{ParseHex(first["signature"].get_str())};
    const Bytes sig_second{ParseHex(second["signature"].get_str())};
    BOOST_CHECK(sig_first != sig_second);
    for (const Bytes& sig : {sig_first, sig_second}) {
        CMutableTransaction signed_tx{tx};
        signed_tx.vin[0].scriptWitness.stack = {sig, Bytes(tree.leaf_a.begin(), tree.leaf_a.end()), tree.control_a};
        BOOST_CHECK_EQUAL(VerifyInput(signed_tx, 0, spent), SCRIPT_ERR_OK);
    }
}


// MNH-52 (HIGH-2): the key the call decodes from the request is held in a guarded byte vector, wiped on every exit. The
// counter of finished CleanseOnExit guards (support/cleanse.h) is read around the call; removing that guard makes it 0.
BOOST_AUTO_TEST_CASE(signp2mrleaf_wipes_the_decoded_key_on_every_call)
{
    const Tree tree;
    CMutableTransaction tx{MakeTx()};
    const std::vector<CTxOut> spent{SpentOutputs(tree)};
    const size_t before{g_cleanse_on_exit_runs};
    const UniValue out{CallSign(SignParams(tx, 0, tree.key_a, Prevtxs(tx, spent), tree.leaf_a, "DEFAULT"))};
    BOOST_TEST_MESSAGE("signp2mrleaf cleanse runs: " << g_cleanse_on_exit_runs - before);
    BOOST_CHECK(out.exists("signature"));
    BOOST_CHECK_EQUAL(g_cleanse_on_exit_runs - before, 1U); // sk_bytes_guard
}

BOOST_AUTO_TEST_SUITE_END()

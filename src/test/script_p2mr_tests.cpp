// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// P2MR (witness version 2) script rules of MNH-3, checked row by row against the table of the MNH-3 spec.
// Every case asserts the exact ScriptError. The signatures are SLH-DSA-SHA2-192s signatures over the BIP-341
// message that the node computes for the spend. The message itself is checked against the Python oracle vectors
// in p2mr_sighash.json (case p2mr_sighash_vectors).

#include <chainparams.h>
#include <coins.h>
#include <consensus/amount.h>
#include <crypto/slhdsa.h>
#include <hash.h>
#include <key.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <pubkey.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <test/data/p2mr_sighash.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(script_p2mr_tests, BasicTestingSetup)

namespace {

using Bytes = std::vector<unsigned char>;

constexpr CAmount SPEND_AMOUNT{1000};
constexpr unsigned char ALG_SLHDSA{0x01};
constexpr unsigned char LEAF_VERSION_P2MR{0xc0};
constexpr unsigned char CONTROL_P2MR{0xc1}; // leaf version | 1, single-leaf tree
//! The flags of the mempool preflight (validation.cpp): policy, with P2MR.
constexpr script_verify_flags POLICY_FLAGS{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR};

//! Consensus flags of a chain with P2MR, and the same without P2MR (upstream witness version 2 behaviour).
constexpr script_verify_flags CONSENSUS_FLAGS{script_verify_flags{SCRIPT_VERIFY_P2SH} | SCRIPT_VERIFY_WITNESS |
                                              SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_NULLDUMMY | SCRIPT_VERIFY_P2MR};
constexpr script_verify_flags NO_P2MR_FLAGS{script_verify_flags{SCRIPT_VERIFY_P2SH} | SCRIPT_VERIFY_WITNESS |
                                            SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_NULLDUMMY};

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

const TestKey& KeyA()
{
    static const TestKey key{MakeKey(0x11)};
    return key;
}

const TestKey& KeyB()
{
    static const TestKey key{MakeKey(0x22)};
    return key;
}

//! Public key of the single-key template: algorithm id || PK (49 bytes).
Bytes SlhPubkey(const TestKey& key)
{
    Bytes pubkey{ALG_SLHDSA};
    pubkey.insert(pubkey.end(), key.pk.begin(), key.pk.end());
    return pubkey;
}

//! Single-key template leaf: 31 01 <48-byte key> ac.
CScript SingleKeyLeaf(const TestKey& key)
{
    return CScript() << SlhPubkey(key) << OP_CHECKSIG;
}

uint256 LeafHash(const CScript& leaf, unsigned char leaf_version = LEAF_VERSION_P2MR)
{
    return ComputeTapleafHash(leaf_version, leaf);
}

//! scriptPubKey of a P2MR output with the given root: OP_2 <root>.
CScript P2MROutput(const uint256& root)
{
    return CScript() << OP_2 << Bytes(root.begin(), root.end());
}

uint256 TagHash(unsigned char tag)
{
    uint256 hash;
    std::fill(hash.begin(), hash.end(), tag);
    return hash;
}

//! One input spending a P2MR output of SPEND_AMOUNT, one output. The tag changes the transaction.
CMutableTransaction SpendTx(unsigned char tag)
{
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(COutPoint(Txid::FromUint256(TagHash(tag)), 0));
    tx.vout.emplace_back(SPEND_AMOUNT - 100, CScript() << OP_TRUE);
    return tx;
}

CScriptWitness MakeWitness(std::vector<Bytes> stack)
{
    CScriptWitness witness;
    witness.stack = std::move(stack);
    return witness;
}

//! BIP-341/342 message M of input 0 of tx, which spends spk through the leaf with hash leaf_hash.
uint256 SpendMessage(const CTransaction& tx, const CScript& spk, const uint256& leaf_hash, uint8_t hash_type,
                     const Bytes& annex = {})
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {CTxOut(SPEND_AMOUNT, spk)}, /*force=*/true);
    ScriptExecutionData execdata;
    execdata.m_tapleaf_hash = leaf_hash;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    execdata.m_codeseparator_pos_init = true;
    execdata.m_annex_init = true;
    execdata.m_annex_present = !annex.empty();
    if (!annex.empty()) execdata.m_annex_hash = (HashWriter{} << annex).GetSHA256();
    uint256 msg;
    BOOST_REQUIRE(SignatureHashSchnorr(msg, execdata, tx, 0, hash_type, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL));
    return msg;
}

//! FIPS 205 pure signature over msg, deterministic. The BIP-341 hash type byte is appended unless it is DEFAULT.
Bytes SlhSign(const TestKey& key, const uint256& msg, uint8_t hash_type)
{
    const Bytes message(msg.begin(), msg.end());
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig;
    BOOST_REQUIRE(slhdsa::Sign(message, {}, key.sk, {}, sig));
    Bytes out(sig.begin(), sig.end());
    if (hash_type != SIGHASH_DEFAULT) out.push_back(hash_type);
    return out;
}

//! Witness [sig] [leaf] [control] [annex?] for a spend of spk through leaf, signed by key over tx (leaf version 0xc0).
CScriptWitness SpendWitness(const TestKey& key, const CMutableTransaction& tx, const CScript& spk, const CScript& leaf,
                            const Bytes& control, uint8_t hash_type = SIGHASH_DEFAULT, const Bytes& annex = {})
{
    const uint256 msg{SpendMessage(CTransaction{tx}, spk, LeafHash(leaf), hash_type, annex)};
    std::vector<Bytes> stack{SlhSign(key, msg, hash_type), Bytes(leaf.begin(), leaf.end()), control};
    if (!annex.empty()) stack.push_back(annex);
    return MakeWitness(std::move(stack));
}

//! Verifies input 0 of tx, which spends spk with scriptSig script_sig (empty by default), with flags. Returns the
//! script error (SCRIPT_ERR_OK on success).
ScriptError VerifyWithFlags(const CMutableTransaction& tx, const CScript& spk, script_verify_flags flags,
                            const CScript& script_sig = CScript{})
{
    const CTransaction txc{tx};
    // Same call as the mempool and block paths (no force): readiness must come from the witness and the prevout.
    PrecomputedTransactionData txdata;
    txdata.Init(txc, {CTxOut(SPEND_AMOUNT, spk)});
    const GenericTransactionSignatureChecker<CTransaction> checker{&txc, 0, SPEND_AMOUNT, txdata, MissingDataBehavior::FAIL};
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    const bool ok{VerifyScript(script_sig, spk, &txc.vin[0].scriptWitness, flags, checker, &err)};
    BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
    return err;
}

//! Verifies a spend with flags. With SCRIPT_VERIFY_P2MR the same spend is also checked without it (spec flag-off rule):
//! witness version 2 is then an unknown program, so the result is success, or the upgradable-witness error when that
//! is discouraged. Every row of the table is therefore checked on both sides.
ScriptError VerifySpend(const CMutableTransaction& tx, const CScript& spk, script_verify_flags flags)
{
    const ScriptError err{VerifyWithFlags(tx, spk, flags)};
    if (flags & SCRIPT_VERIFY_P2MR) {
        const script_verify_flags off{flags & ~SCRIPT_VERIFY_P2MR};
        const ScriptError expected_off{(flags & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM) ?
                                           SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM :
                                           SCRIPT_ERR_OK};
        BOOST_CHECK_EQUAL(VerifyWithFlags(tx, spk, off), expected_off);
    }
    return err;
}

//! A P2MR output paying to the single-key leaf of KeyA(), and the transaction that spends it.
struct SingleKeyCase {
    CScript leaf;
    CScript spk;
    CMutableTransaction tx;
};

SingleKeyCase MakeSingleKeyCase(unsigned char tx_tag = 1)
{
    SingleKeyCase c;
    c.leaf = SingleKeyLeaf(KeyA());
    c.spk = P2MROutput(LeafHash(c.leaf));
    c.tx = SpendTx(tx_tag);
    return c;
}

} // namespace

BOOST_AUTO_TEST_CASE(p2mr_valid_single_key_spend)
{
    auto c = MakeSingleKeyCase();
    c.tx.vin[0].scriptWitness = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_signed_input_serialized_size)
{
    auto c = MakeSingleKeyCase();
    c.tx.vin[0].scriptWitness = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR});
    BOOST_REQUIRE_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    const auto& witness = c.tx.vin[0].scriptWitness;
    BOOST_CHECK_EQUAL(GetSerializeSize(witness.stack), 16282);
    // Input base serialization weighs four times its 41 bytes; witness is discounted.
    const auto input_vsize{(41 * 4 + GetSerializeSize(witness.stack) + 3) / 4};
    BOOST_CHECK_EQUAL(input_vsize, 4112);
    const CTransaction signed_tx{c.tx};
    const auto other_base_bytes{GetSerializeSize(TX_NO_WITNESS(signed_tx)) - 41};
    BOOST_CHECK_EQUAL(GetVirtualTransactionSize(signed_tx), 4132);
    BOOST_CHECK_EQUAL(GetVirtualTransactionSize(signed_tx), other_base_bytes + input_vsize);
    BOOST_CHECK_EQUAL(GetDustThreshold(CTxOut{0, c.spk}, CFeeRate{DUST_RELAY_TX_FEE}, true),
                      3 * (GetSerializeSize(CTxOut{0, c.spk}) + input_vsize));
}

BOOST_AUTO_TEST_CASE(p2mr_signature_wrong_is_slhdsa_sig)
{
    auto c = MakeSingleKeyCase();
    // One flipped bit.
    auto flipped = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR});
    flipped.stack[0][1000] ^= 0x01;
    c.tx.vin[0].scriptWitness = flipped;
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_SLHDSA_SIG);

    // Signature of another key.
    c.tx.vin[0].scriptWitness = SpendWitness(KeyB(), c.tx, c.spk, c.leaf, {CONTROL_P2MR});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_SLHDSA_SIG);

    // Signature of another transaction (same key and leaf, different input).
    const CMutableTransaction other_tx{SpendTx(2)};
    c.tx.vin[0].scriptWitness = SpendWitness(KeyA(), other_tx, c.spk, c.leaf, {CONTROL_P2MR});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_SLHDSA_SIG);
}

BOOST_AUTO_TEST_CASE(p2mr_signature_size_is_slhdsa_sig_size)
{
    auto c = MakeSingleKeyCase();
    const auto good = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR});

    auto short_sig = good;
    short_sig.stack[0].pop_back(); // 16,223 bytes
    c.tx.vin[0].scriptWitness = short_sig;
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_SLHDSA_SIG_SIZE);

    auto long_sig = good;
    long_sig.stack[0].push_back(0x11);
    long_sig.stack[0].push_back(0x11); // 16,226 bytes
    c.tx.vin[0].scriptWitness = long_sig;
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_SLHDSA_SIG_SIZE);
}

BOOST_AUTO_TEST_CASE(p2mr_hash_type_byte)
{
    auto c = MakeSingleKeyCase();
    const auto default_sig = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR});
    // 16,225 bytes whose last byte is 0x00 (DEFAULT must not carry a byte) or 0x04 (not a BIP-341 hash type).
    for (const unsigned char bad : {0x00, 0x04}) {
        auto w = default_sig;
        w.stack[0].push_back(bad);
        c.tx.vin[0].scriptWitness = w;
        BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_SCHNORR_SIG_HASHTYPE);
    }
    // An explicit SIGHASH_ALL signature (16,225 bytes, last byte 0x01) is valid.
    c.tx.vin[0].scriptWitness = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR}, SIGHASH_ALL);
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_empty_signature_checksig_is_eval_false)
{
    auto c = MakeSingleKeyCase();
    c.tx.vin[0].scriptWitness = MakeWitness({Bytes{}, Bytes(c.leaf.begin(), c.leaf.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_EVAL_FALSE);
}

BOOST_AUTO_TEST_CASE(p2mr_empty_signature_checksigverify_fails)
{
    const CScript leaf{CScript() << SlhPubkey(KeyA()) << OP_CHECKSIGVERIFY << OP_1};
    auto c = MakeSingleKeyCase();
    c.spk = P2MROutput(LeafHash(leaf));
    c.tx.vin[0].scriptWitness = MakeWitness({Bytes{}, Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_CHECKSIGVERIFY);
}

BOOST_AUTO_TEST_CASE(p2mr_32_byte_key_is_p2mr_ec_pubkey)
{
    // A BIP-340 x-only key. The script fails whatever the signature, a valid Schnorr one included.
    CKey schnorr_key;
    schnorr_key.MakeNewKey(true);
    const XOnlyPubKey xonly{schnorr_key.GetPubKey()};
    const Bytes xonly_bytes(xonly.begin(), xonly.end());
    const CScript leaf{CScript() << xonly_bytes << OP_CHECKSIG};

    auto c = MakeSingleKeyCase();
    c.spk = P2MROutput(LeafHash(leaf));
    const uint256 msg{SpendMessage(CTransaction{c.tx}, c.spk, LeafHash(leaf), SIGHASH_DEFAULT)};
    std::array<unsigned char, 64> schnorr_sig;
    BOOST_REQUIRE(schnorr_key.SignSchnorr(msg, schnorr_sig, nullptr, {}));

    c.tx.vin[0].scriptWitness = MakeWitness({Bytes(schnorr_sig.begin(), schnorr_sig.end()), Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_P2MR_EC_PUBKEY);

    c.tx.vin[0].scriptWitness = MakeWitness({Bytes{}, Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_P2MR_EC_PUBKEY);
}

BOOST_AUTO_TEST_CASE(p2mr_empty_key_is_tapscript_empty_pubkey)
{
    const CScript leaf{CScript() << OP_0 << OP_CHECKSIG};
    auto c = MakeSingleKeyCase();
    c.spk = P2MROutput(LeafHash(leaf));
    c.tx.vin[0].scriptWitness = SpendWitness(KeyA(), c.tx, c.spk, leaf, {CONTROL_P2MR});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY);
}

BOOST_AUTO_TEST_CASE(p2mr_unknown_key_types_are_upgradable)
{
    // Key id 0x02 with 33 bytes, and key id 0x01 with 49 key bytes (50 in total): both unknown.
    Bytes id2(33, 0x22);
    id2[0] = 0x02;
    Bytes id1_long(50, 0x33);
    id1_long[0] = ALG_SLHDSA;
    constexpr auto DISCOURAGE{CONSENSUS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE};
    for (const Bytes& key : {id2, id1_long}) {
        const CScript leaf{CScript() << key << OP_CHECKSIG};
        auto c = MakeSingleKeyCase();
        c.spk = P2MROutput(LeafHash(leaf));
        // Non-empty signature: success by consensus, non-standard when discouraged.
        c.tx.vin[0].scriptWitness = MakeWitness({Bytes(slhdsa::SIGNATURE_SIZE, 0x11), Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
        BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, DISCOURAGE), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
        // Empty signature: false on the stack, success by consensus.
        c.tx.vin[0].scriptWitness = MakeWitness({Bytes{}, Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
        BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_EVAL_FALSE);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_test_algo_key_is_33_bytes_and_starts_0xfe)
{
    // MNH-20, AUD-20261204-9: under the test-only algorithm only a 33-byte key that starts 0xfe is a preimage key. A longer key with
    // the same first byte is an unknown key type: a non-empty signature succeeds by consensus, and is refused when
    // discouraged. The signature matches no preimage.
    constexpr auto TEST_ALGO{CONSENSUS_FLAGS | SCRIPT_VERIFY_MNH_TEST_ALGO};
    const Bytes sig(32, 0x11);

    Bytes key33(33, 0x44);
    key33[0] = 0xfe;
    const CScript leaf33{CScript() << key33 << OP_CHECKSIG};
    auto c33 = MakeSingleKeyCase();
    c33.spk = P2MROutput(LeafHash(leaf33));
    c33.tx.vin[0].scriptWitness = MakeWitness({sig, Bytes(leaf33.begin(), leaf33.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(c33.tx, c33.spk, TEST_ALGO), SCRIPT_ERR_SCHNORR_SIG);

    Bytes key34(34, 0x44);
    key34[0] = 0xfe;
    const CScript leaf34{CScript() << key34 << OP_CHECKSIG};
    auto c34 = MakeSingleKeyCase();
    c34.spk = P2MROutput(LeafHash(leaf34));
    c34.tx.vin[0].scriptWitness = MakeWitness({sig, Bytes(leaf34.begin(), leaf34.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(c34.tx, c34.spk, TEST_ALGO), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(VerifySpend(c34.tx, c34.spk, TEST_ALGO | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE),
                      SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
}

BOOST_AUTO_TEST_CASE(p2mr_test_algo_empty_signature_is_false_not_a_preimage)
{
    // MNH-20, AUD-20261204-9: an empty signature pushes false, as CHECKSIG does for every key type. It is not compared with the
    // preimage: this key is not the digest of the empty signature, and the script still ends in eval-false.
    constexpr auto TEST_ALGO{CONSENSUS_FLAGS | SCRIPT_VERIFY_MNH_TEST_ALGO};
    Bytes key(33, 0x44);
    key[0] = 0xfe;
    const CScript leaf{CScript() << key << OP_CHECKSIG};
    auto c = MakeSingleKeyCase();
    c.spk = P2MROutput(LeafHash(leaf));
    c.tx.vin[0].scriptWitness = MakeWitness({Bytes{}, Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, TEST_ALGO), SCRIPT_ERR_EVAL_FALSE);
}

BOOST_AUTO_TEST_CASE(p2mr_control_block_size)
{
    auto c = MakeSingleKeyCase();
    const auto leaf_bytes = Bytes(c.leaf.begin(), c.leaf.end());
    const auto good = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR});
    // The control block is 1 + 32m bytes: empty, and 34 bytes (33 + 1) are malformed.
    c.tx.vin[0].scriptWitness = MakeWitness({good.stack[0], leaf_bytes, {}});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE);
    Bytes control34(34, 0x00);
    control34[0] = CONTROL_P2MR;
    c.tx.vin[0].scriptWitness = MakeWitness({good.stack[0], leaf_bytes, control34});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE);
}

BOOST_AUTO_TEST_CASE(p2mr_control_bit_zero_must_be_set)
{
    auto c = MakeSingleKeyCase();
    c.tx.vin[0].scriptWitness = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {0xc0});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_P2MR_CONTROL_BIT);
}

BOOST_AUTO_TEST_CASE(p2mr_control_wrong_path)
{
    auto c = MakeSingleKeyCase();
    Bytes control(33, 0x07);
    control[0] = CONTROL_P2MR;
    c.tx.vin[0].scriptWitness = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, control);
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
}

BOOST_AUTO_TEST_CASE(p2mr_unknown_leaf_version)
{
    // Leaf version 0xc2: the script is not run. Success by consensus, non-standard when discouraged.
    const CScript leaf{SingleKeyLeaf(KeyA())};
    auto c = MakeSingleKeyCase();
    c.spk = P2MROutput(LeafHash(leaf, 0xc2));
    c.tx.vin[0].scriptWitness = MakeWitness({Bytes(slhdsa::SIGNATURE_SIZE, 0x11), Bytes(leaf.begin(), leaf.end()), {0xc3}});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION),
                      SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);
}

BOOST_AUTO_TEST_CASE(p2mr_witness_element_size_16384)
{
    // OP_DROP OP_TRUE: the element is only checked by the witness stack limit.
    const CScript leaf{CScript() << OP_DROP << OP_TRUE};
    auto c = MakeSingleKeyCase();
    c.spk = P2MROutput(LeafHash(leaf));
    c.tx.vin[0].scriptWitness = MakeWitness({Bytes(16384, 0x11), Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    c.tx.vin[0].scriptWitness = MakeWitness({Bytes(16385, 0x11), Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_PUSH_SIZE);
}

BOOST_AUTO_TEST_CASE(p2mr_push_above_520_bytes)
{
    // A 1,000-byte push: above the tapscript limit of 520, allowed by P2MR (limit 16,384).
    const CScript leaf{CScript() << Bytes(1000, 0x11) << OP_DROP << OP_TRUE};
    auto c = MakeSingleKeyCase();
    c.spk = P2MROutput(LeafHash(leaf));
    c.tx.vin[0].scriptWitness = MakeWitness({Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_two_leaf_tree)
{
    const TestKey& key1{KeyA()};
    const TestKey& key2{KeyB()};
    const CScript leaf1{SingleKeyLeaf(key1)};
    const CScript leaf2{SingleKeyLeaf(key2)};
    const uint256 h1{LeafHash(leaf1)};
    const uint256 h2{LeafHash(leaf2)};
    const CScript spk{P2MROutput(ComputeTapbranchHash(h1, h2))};

    auto tx = SpendTx(1);
    // Control blocks carry the sibling hash.
    Bytes control1{CONTROL_P2MR};
    control1.insert(control1.end(), h2.begin(), h2.end());
    tx.vin[0].scriptWitness = SpendWitness(key1, tx, spk, leaf1, control1);
    BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);

    Bytes control2{CONTROL_P2MR};
    control2.insert(control2.end(), h1.begin(), h1.end());
    tx.vin[0].scriptWitness = SpendWitness(key2, tx, spk, leaf2, control2);
    BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_checksigadd_two_of_two)
{
    const CScript leaf{CScript() << SlhPubkey(KeyA()) << OP_CHECKSIG << SlhPubkey(KeyB()) << OP_CHECKSIGADD << OP_2 << OP_NUMEQUAL};
    const CScript spk{P2MROutput(LeafHash(leaf))};
    auto tx = SpendTx(1);
    const uint256 msg{SpendMessage(CTransaction{tx}, spk, LeafHash(leaf), SIGHASH_DEFAULT)};
    tx.vin[0].scriptWitness = MakeWitness({SlhSign(KeyB(), msg, SIGHASH_DEFAULT), SlhSign(KeyA(), msg, SIGHASH_DEFAULT),
                                           Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_annex_present)
{
    auto c = MakeSingleKeyCase();
    const Bytes annex{0x50, 0x01, 0x02};
    c.tx.vin[0].scriptWitness = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR}, SIGHASH_DEFAULT, annex);
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_validation_weight)
{
    // 20 unknown-key checks with non-empty signatures cost 20 * 50 = 1,000 of budget; the witness pays 50 + its size.
    Bytes unknown(33, 0x22);
    unknown[0] = 0x02;
    CScript leaf;
    for (int i = 0; i < 20; ++i) leaf << unknown << OP_CHECKSIGVERIFY;
    leaf << OP_1;
    auto c = MakeSingleKeyCase();
    c.spk = P2MROutput(LeafHash(leaf));
    std::vector<Bytes> stack(20, Bytes{0x01});
    stack.push_back(Bytes(leaf.begin(), leaf.end()));
    stack.push_back({CONTROL_P2MR});
    c.tx.vin[0].scriptWitness = MakeWitness(stack);
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
}

BOOST_AUTO_TEST_CASE(p2mr_flag_off_keeps_upstream_witness_v2)
{
    // Without SCRIPT_VERIFY_P2MR witness version 2 is an unknown witness program: the P2MR verifier is not reached.
    auto c = MakeSingleKeyCase();
    const auto good = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR});
    const auto leaf_bytes = Bytes(c.leaf.begin(), c.leaf.end());
    const std::vector<CScriptWitness> witnesses{
        good,
        MakeWitness({good.stack[0], leaf_bytes, {}}),         // malformed control block
        MakeWitness({good.stack[0], leaf_bytes, {0xc0}}),     // control bit clear
        MakeWitness({Bytes(slhdsa::SIGNATURE_SIZE, 0x11), leaf_bytes, {0xc2}}), // leaf 0xc2 with a bogus signature
    };
    for (const auto& w : witnesses) {
        c.tx.vin[0].scriptWitness = w;
        BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, NO_P2MR_FLAGS), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, NO_P2MR_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM),
                          SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_branch_is_version_2_with_a_32_byte_program)
{
    // interpreter.cpp:2082 takes the P2MR branch only for witness version 2 with a 32-byte program. Version 3, and a
    // 33-byte program at version 2, are unknown programs: with the discouraged flag they fail with the upgradable
    // error, not with the empty-witness error of the P2MR branch; without it they succeed (the flag-off rule).
    auto c = MakeSingleKeyCase();
    const std::vector<CScript> unknown_programs{
        CScript() << OP_3 << Bytes(32, 0x22),
        CScript() << OP_2 << Bytes(33, 0x22),
    };
    for (const CScript& spk : unknown_programs) {
        BOOST_CHECK_EQUAL(VerifySpend(c.tx, spk, CONSENSUS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM),
                          SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
        BOOST_CHECK_EQUAL(VerifySpend(c.tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_program_inside_p2sh_is_not_p2mr)
{
    // interpreter.cpp:2082 requires !is_p2sh: a witness program wrapped in P2SH is an unknown program, the same as
    // without the P2MR flag, and never reaches the P2MR verifier (which refuses the empty witness).
    const CScript redeem{CScript() << OP_2 << Bytes(32, 0x33)};
    const uint160 redeem_hash{Hash160(redeem)};
    const CScript spk{CScript() << OP_HASH160 << Bytes(redeem_hash.begin(), redeem_hash.end()) << OP_EQUAL};
    const CScript script_sig{CScript() << Bytes(redeem.begin(), redeem.end())};
    CMutableTransaction tx{SpendTx(5)};
    tx.vin[0].scriptSig = script_sig;
    BOOST_CHECK_EQUAL(VerifyWithFlags(tx, spk, CONSENSUS_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM,
                                      script_sig),
                      SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    BOOST_CHECK_EQUAL(VerifyWithFlags(tx, spk, NO_P2MR_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM,
                                      script_sig),
                      SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    BOOST_CHECK_EQUAL(VerifyWithFlags(tx, spk, CONSENSUS_FLAGS, script_sig), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_psbt_flag_follows_the_chain)
{
    // MNH-8.1 (P1): PSBT verification sets SCRIPT_VERIFY_P2MR only on a chain with P2MR. Elsewhere the same OP_2
    // output keeps its upstream meaning, so a valid SLH-DSA witness does not verify there.
    auto c = MakeSingleKeyCase();
    const CScriptWitness good{SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR})};
    const CScriptWitness bogus{MakeWitness({Bytes(slhdsa::SIGNATURE_SIZE, 0x11), Bytes(c.leaf.begin(), c.leaf.end()), {CONTROL_P2MR}})};

    const CScript wpkh_spk{CScript() << OP_0 << std::vector<unsigned char>(20, 0x22)};
    const CScriptWitness wpkh_witness{MakeWitness({Bytes(71, 0x30), Bytes(33, 0x02)})};
    const auto psbt_verifies = [&](ChainType chain, const CScript& spk, const CScriptWitness& witness) {
        SelectParams(chain);
        PartiallySignedTransaction psbt{c.tx};
        psbt.inputs[0].witness_utxo = CTxOut(SPEND_AMOUNT, spk);
        psbt.inputs[0].final_script_witness = witness;
        // Precomputed with force, as PrecomputePSBTData does: the unsigned transaction has no witness.
        PrecomputedTransactionData txdata;
        txdata.Init(CTransaction{c.tx}, {CTxOut(SPEND_AMOUNT, spk)}, /*force=*/true);
        return PSBTInputSignedAndVerified(psbt, 0, &txdata);
    };
    // mnhregtest: P2MR is on, so the valid signature verifies and the bogus one does not.
    BOOST_CHECK(psbt_verifies(ChainType::MNHREGTEST, c.spk, good));
    BOOST_CHECK(!psbt_verifies(ChainType::MNHREGTEST, c.spk, bogus));
    // A witness v0 output is not P2MR: the flag stays off for it, and a wrong signature still fails.
    BOOST_CHECK(!psbt_verifies(ChainType::MNHREGTEST, wpkh_spk, wpkh_witness));
    // regtest (upstream) keeps P2MR off, so the OP_2 output is an unknown witness version, which STANDARD flags discourage.
    BOOST_CHECK(!psbt_verifies(ChainType::REGTEST, c.spk, good));
    BOOST_CHECK(!psbt_verifies(ChainType::REGTEST, c.spk, bogus));
    // main has P2MR on since MNH-5 (DESIGN.md, "Both: ... p2mr on"): the valid signature verifies there.
    BOOST_CHECK(psbt_verifies(ChainType::MAIN, c.spk, good));
    SelectParams(ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(p2mr_descriptor_private_keys_need_the_leaf_secret)
{
    // Descriptor::HavePrivateKeys is true only when the provider holds the SLH-DSA secret of the descriptor's leaf.
    const TestKey& key{KeyA()};
    FlatSigningProvider parsed;
    std::string error;
    auto descs = Parse("mr(slh(" + HexStr(key.pk) + "))", parsed, error);
    BOOST_REQUIRE(error.empty());
    BOOST_REQUIRE_EQUAL(descs.size(), 1U);

    FlatSigningProvider empty;
    BOOST_CHECK(!descs[0]->HavePrivateKeys(empty));

    FlatSigningProvider with_secret;
    P2MRKey leaf{0x01};
    std::copy(key.pk.begin(), key.pk.end(), leaf.begin() + 1);
    with_secret.p2mr_secret_keys[leaf] = *SLHSecretKey::FromBytes(key.sk);
    BOOST_CHECK(descs[0]->HavePrivateKeys(with_secret));
}

BOOST_AUTO_TEST_CASE(fillable_signing_provider_empty_lookups)
{
    // An empty provider knows no key and no script, and its listings are empty.
    FillableSigningProvider provider;
    BOOST_CHECK(!provider.HaveKey(CKeyID{}));
    BOOST_CHECK(!provider.HaveCScript(CScriptID{}));
    BOOST_CHECK(provider.GetKeys().empty());
    BOOST_CHECK(provider.GetCScripts().empty());
}

BOOST_AUTO_TEST_CASE(p2mr_base_checker_rejects_slhdsa)
{
    // The base checker verifies no SLH-DSA signature; the deferring wrapper forwards that answer.
    const CScript leaf{SingleKeyLeaf(KeyA())};
    ScriptExecutionData execdata;
    execdata.m_tapleaf_hash = LeafHash(leaf);
    execdata.m_tapleaf_hash_init = true;
    const Bytes sig(slhdsa::SIGNATURE_SIZE, 0x11);
    const Bytes pubkey{SlhPubkey(KeyA())};
    const BaseSignatureChecker base;
    BOOST_CHECK(!base.CheckSLHDSASignature(sig, pubkey, SigVersion::TAPSCRIPT, execdata));
    const DeferringSignatureChecker deferring{base};
    BOOST_CHECK(!deferring.CheckSLHDSASignature(sig, pubkey, SigVersion::TAPSCRIPT, execdata));
}

BOOST_AUTO_TEST_CASE(p2mr_signer_needs_the_key_and_a_real_creator)
{
    // Without the key the producer gives up. With the key, the dummy creator (MNH-8.1, size estimation) fills the
    // witness with a placeholder of the size of a real SLH-DSA signature, and the real creator's witness is the same shape.
    const TestKey& key{KeyA()};
    const CScript leaf{SingleKeyLeaf(key)};
    const uint256 root{LeafHash(leaf)};
    const CScript spk{P2MROutput(root)};
    SignatureData sigdata;
    BOOST_CHECK(!ProduceSignature(SigningProvider{}, DUMMY_SIGNATURE_CREATOR, spk, sigdata, /*p2mr=*/true));
    BOOST_CHECK(sigdata.scriptWitness.IsNull());

    FlatSigningProvider provider;
    AddP2MRSingleKey(provider, *SLHSecretKey::FromBytes(key.sk));
    BOOST_CHECK(ProduceSignature(provider, DUMMY_SIGNATURE_CREATOR, spk, sigdata, /*p2mr=*/true));
    BOOST_REQUIRE_EQUAL(sigdata.scriptWitness.stack.size(), 3U);
    BOOST_CHECK_EQUAL(sigdata.scriptWitness.stack[0].size(), slhdsa::SIGNATURE_SIZE);
    BOOST_CHECK(sigdata.scriptWitness.stack[1] == std::vector<unsigned char>(leaf.begin(), leaf.end()));
}

BOOST_AUTO_TEST_CASE(p2mr_signer_hedged_randomness_makes_each_signature_unique)
{
    // MNH-48 G01: hedged signing takes a fresh addrnd per signature (MNH-3), so two signatures of the same
    // message by the same key differ, and both verify.
    const SingleKeyCase c{MakeSingleKeyCase(/*tx_tag=*/7)};
    const TestKey& key{KeyA()};
    const uint256 leaf_hash{LeafHash(c.leaf)};
    const CTransaction tx{c.tx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {CTxOut(SPEND_AMOUNT, c.spk)}, /*force=*/true);
    const MutableTransactionSignatureCreator creator{c.tx, 0, SPEND_AMOUNT, &txdata, SignOptions{}};

    std::vector<unsigned char> sig1;
    std::vector<unsigned char> sig2;
    const SLHSecretKey sk{*SLHSecretKey::FromBytes(key.sk)};
    BOOST_REQUIRE(creator.CreateSLHDSASig(sk, leaf_hash, sig1));
    BOOST_REQUIRE(creator.CreateSLHDSASig(sk, leaf_hash, sig2));
    BOOST_REQUIRE_EQUAL(sig1.size(), slhdsa::SIGNATURE_SIZE);
    BOOST_CHECK(sig1 != sig2);

    const uint256 msg{SpendMessage(tx, c.spk, leaf_hash, SIGHASH_DEFAULT)};
    const std::span<const unsigned char> message{msg.begin(), msg.end()};
    BOOST_CHECK(slhdsa::Verify(message, {}, sig1, std::span<const unsigned char, slhdsa::PUBLIC_KEY_SIZE>{key.pk}));
    BOOST_CHECK(slhdsa::Verify(message, {}, sig2, std::span<const unsigned char, slhdsa::PUBLIC_KEY_SIZE>{key.pk}));
}

BOOST_AUTO_TEST_CASE(p2mr_signer_refuses_a_key_registered_under_a_foreign_root)
{
    // MNH-48 G02: the signer checks that the leaf of the key it found hashes to the output's root. A key
    // registered under a foreign root (key A under B's root) is refused: no witness is produced. The matching
    // key for the same output signs, so the refusal is about the root, not about signing itself.
    const TestKey& key_a{KeyA()};
    const TestKey& key_b{KeyB()};
    const CScript leaf_a{SingleKeyLeaf(key_a)};
    const uint256 root_a{LeafHash(leaf_a)};
    const uint256 root_b{LeafHash(SingleKeyLeaf(key_b))};
    BOOST_REQUIRE(root_a != root_b);

    const CMutableTransaction tx{SpendTx(/*tag=*/3)};
    const CTransaction txc{tx};
    const CScript foreign_spk{P2MROutput(root_b)};
    PrecomputedTransactionData txdata;
    txdata.Init(txc, {CTxOut(SPEND_AMOUNT, foreign_spk)}, /*force=*/true);
    const MutableTransactionSignatureCreator creator{tx, 0, SPEND_AMOUNT, &txdata, SignOptions{}};

    // The map is keyed by the 49-byte leaf key 0x01 || pubkey (LeafKeyOf in descriptor.cpp), not by the root.
    P2MRKey b_leaf_key{0x01};
    std::copy(key_b.pk.begin(), key_b.pk.end(), b_leaf_key.begin() + 1);

    FlatSigningProvider foreign;
    AddP2MRSingleKey(foreign, *SLHSecretKey::FromBytes(key_b.sk)); // B's tree for root_b
    foreign.p2mr_secret_keys[b_leaf_key] = *SLHSecretKey::FromBytes(key_a.sk); // key A stored under B's leaf key
    SignatureData refused;
    // p2mr=true: the chain is active, so only the root check can refuse here (not the P2MR gate).
    BOOST_CHECK(!ProduceSignature(foreign, creator, foreign_spk, refused, /*p2mr=*/true));
    // sign.cpp sets the witness before it verifies the result, so the refusal shows as an incomplete signature.
    BOOST_CHECK(!refused.complete);

    FlatSigningProvider matching;
    AddP2MRSingleKey(matching, *SLHSecretKey::FromBytes(key_b.sk)); // B's tree and key B under B's leaf key
    SignatureData signed_ok;
    BOOST_CHECK(ProduceSignature(matching, creator, foreign_spk, signed_ok, /*p2mr=*/true));
    BOOST_CHECK(!signed_ok.scriptWitness.IsNull());
}

BOOST_AUTO_TEST_CASE(p2mr_signer_skips_a_leaf_whose_control_misses_the_root)
{
    // MNH-59 OG02 (sign.cpp:725): a leaf the provider lists under the output's root, whose control block does not
    // reconstruct that root, is not a leaf of the tree. Its control block is the shorter one, so the shortest-control
    // rule would choose it: only the root check keeps it out. The signer must spend through leaf A.
    const TestKey& key_a{KeyA()};
    const TestKey& key_b{KeyB()};
    const CScript leaf_a{SingleKeyLeaf(key_a)};
    const CScript leaf_b{SingleKeyLeaf(key_b)};
    const uint256 h_a{LeafHash(leaf_a)};
    const uint256 h_b{LeafHash(leaf_b)};
    const uint256 root{ComputeTapbranchHash(h_a, h_b)};
    const CScript spk{P2MROutput(root)};
    Bytes control_a{CONTROL_P2MR};
    control_a.insert(control_a.end(), h_b.begin(), h_b.end());

    FlatSigningProvider provider;
    provider.p2mr_secret_keys.emplace(*P2MRLeafKey(leaf_a), *SLHSecretKey::FromBytes(key_a.sk));
    provider.p2mr_secret_keys.emplace(*P2MRLeafKey(leaf_b), *SLHSecretKey::FromBytes(key_b.sk));
    // Leaf B's control block is the bare single-leaf one: it hashes to leaf B itself, not to the root.
    provider.p2mr_trees.emplace(root, std::vector<P2MRLeaf>{{leaf_a, control_a}, {leaf_b, {CONTROL_P2MR}}});

    CMutableTransaction tx{SpendTx(4)};
    PrecomputedTransactionData txdata;
    txdata.Init(CTransaction{tx}, {CTxOut(SPEND_AMOUNT, spk)}, /*force=*/true);
    const MutableTransactionSignatureCreator creator{tx, 0, SPEND_AMOUNT, &txdata, SignOptions{}};
    SignatureData signed_spend;
    BOOST_CHECK(ProduceSignature(provider, creator, spk, signed_spend, /*p2mr=*/true));
    BOOST_REQUIRE_EQUAL(signed_spend.scriptWitness.stack.size(), 3U);
    BOOST_CHECK(signed_spend.scriptWitness.stack[1] == Bytes(leaf_a.begin(), leaf_a.end()));
    BOOST_CHECK(signed_spend.scriptWitness.stack[2] == control_a);
    tx.vin[0].scriptWitness = signed_spend.scriptWitness;
    BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_error_string_sig_size)
{
    BOOST_CHECK_EQUAL(ScriptErrorString(SCRIPT_ERR_SLHDSA_SIG_SIZE), "SLH-DSA signature has an invalid size");
}

namespace {

//! A coins view in which input 0 of tx spends a coin of SPEND_AMOUNT paying to spk.
void AddSpentCoin(CCoinsViewCache& view, const CMutableTransaction& tx, const CScript& spk)
{
    view.AddCoin(tx.vin[0].prevout, Coin(CTxOut(SPEND_AMOUNT, spk), /*nHeightIn=*/1, /*fCoinBaseIn=*/false),
                 /*possible_overwrite=*/false);
}

uint256 Hash32(const std::string& hex)
{
    const Bytes raw{ParseHex(hex)};
    BOOST_REQUIRE_EQUAL(raw.size(), 32U);
    uint256 out;
    std::copy(raw.begin(), raw.end(), out.begin());
    return out;
}

} // namespace

BOOST_AUTO_TEST_CASE(p2mr_sighash_vectors)
{
    // The TapSighash of every committed vector (contrib/menhir/gen_p2mr_sighash_vectors.py, upstream Python oracle).
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::p2mr_sighash));
    size_t count{0};
    for (const UniValue& v : data["vectors"].getValues()) {
        const std::string where{"vector " + std::to_string(count) + " hash_type " + std::to_string(v["hash_type"].getInt<int>()) +
                                " input " + std::to_string(v["input_index"].getInt<int>())};
        CMutableTransaction tx;
        tx.version = v["version"].getInt<int32_t>();
        tx.nLockTime = v["locktime"].getInt<uint32_t>();
        for (const UniValue& in : v["inputs"].getValues()) {
            tx.vin.emplace_back(COutPoint(Txid::FromUint256(Hash32(in["txid"].get_str())), in["vout"].getInt<uint32_t>()),
                                CScript(), in["sequence"].getInt<uint32_t>());
        }
        for (const UniValue& out : v["outputs"].getValues()) {
            const Bytes script{ParseHex(out["script"].get_str())};
            tx.vout.emplace_back(out["value"].getInt<int64_t>(), CScript(script.begin(), script.end()));
        }
        std::vector<CTxOut> spent;
        for (const UniValue& s : v["spent"].getValues()) {
            const Bytes script{ParseHex(s["script"].get_str())};
            spent.emplace_back(s["value"].getInt<int64_t>(), CScript(script.begin(), script.end()));
        }

        const Bytes leaf{ParseHex(v["leaf"].get_str())};
        ScriptExecutionData execdata;
        execdata.m_tapleaf_hash = LeafHash(CScript(leaf.begin(), leaf.end()), static_cast<unsigned char>(v["leaf_version"].getInt<int>()));
        execdata.m_tapleaf_hash_init = true;
        execdata.m_codeseparator_pos = v["codeseparator_pos"].getInt<uint32_t>();
        execdata.m_codeseparator_pos_init = true;
        execdata.m_annex_init = true;
        execdata.m_annex_present = !v["annex"].isNull(); // m_annex_present has no default: set it on both paths
        if (execdata.m_annex_present) {
            const Bytes annex{ParseHex(v["annex"].get_str())};
            execdata.m_annex_hash = (HashWriter{} << annex).GetSHA256();
        }

        // force: the BIP-341 readiness of the prevouts is not under test here (VerifySpend covers it); the message is.
        PrecomputedTransactionData txdata;
        txdata.Init(CTransaction{tx}, std::move(spent), /*force=*/true);
        uint256 sighash;
        BOOST_REQUIRE_MESSAGE(SignatureHashSchnorr(sighash, execdata, CTransaction{tx}, v["input_index"].getInt<uint32_t>(),
                                                   static_cast<uint8_t>(v["hash_type"].getInt<int>()), SigVersion::TAPSCRIPT,
                                                   txdata, MissingDataBehavior::FAIL), where);
        const Bytes got(sighash.begin(), sighash.end());
        BOOST_CHECK_MESSAGE(HexStr(got) == v["sighash"].get_str(), where << ": " << HexStr(got) << " != " << v["sighash"].get_str());
        ++count;
    }
    BOOST_CHECK_EQUAL(count, 140U);
}

BOOST_AUTO_TEST_CASE(p2mr_policy_standard_spend)
{
    auto c = MakeSingleKeyCase();
    c.tx.vin[0].scriptWitness = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR});
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    AddSpentCoin(view, c.tx, c.spk);
    BOOST_CHECK(IsWitnessStandard(CTransaction{c.tx}, view, /*p2mr=*/true));
    BOOST_CHECK(ValidateInputsStandardness(CTransaction{c.tx}, view, /*p2mr=*/true).IsValid());
    // On a chain without P2MR, witness version 2 is an unknown program: non-standard.
    BOOST_CHECK(!ValidateInputsStandardness(CTransaction{c.tx}, view, /*p2mr=*/false).IsValid());
}

BOOST_AUTO_TEST_CASE(p2mr_policy_annex_is_nonstandard)
{
    // Consensus accepts an annex; policy refuses it for P2MR spends, as for Taproot.
    auto c = MakeSingleKeyCase();
    const Bytes annex{0x50, 0x01, 0x02};
    c.tx.vin[0].scriptWitness = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR}, SIGHASH_DEFAULT, annex);
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    AddSpentCoin(view, c.tx, c.spk);
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK(!IsWitnessStandard(CTransaction{c.tx}, view, /*p2mr=*/true));
}

BOOST_AUTO_TEST_CASE(p2mr_policy_annex_rule_needs_the_p2mr_chain)
{
    // policy.cpp:326 applies the annex refusal to P2MR spends only: without P2MR the version 2 output is an unknown
    // program, and IsWitnessStandard does not judge its annex.
    auto c = MakeSingleKeyCase();
    const Bytes annex{0x50, 0x01, 0x02};
    c.tx.vin[0].scriptWitness = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR}, SIGHASH_DEFAULT, annex);
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    AddSpentCoin(view, c.tx, c.spk);
    BOOST_CHECK(!IsWitnessStandard(CTransaction{c.tx}, view, /*p2mr=*/true));
    BOOST_CHECK(IsWitnessStandard(CTransaction{c.tx}, view, /*p2mr=*/false));
}

BOOST_AUTO_TEST_CASE(p2mr_policy_unknown_leaf_and_key_are_nonstandard)
{
    // The standard script flags turn the upgradable checks on: leaf version 0xc2 and an unknown key are refused.
    constexpr script_verify_flags STANDARD_P2MR{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR};
    auto c = MakeSingleKeyCase();
    const CScript leaf_c2{SingleKeyLeaf(KeyA())};
    c.spk = P2MROutput(LeafHash(leaf_c2, 0xc2));
    c.tx.vin[0].scriptWitness = MakeWitness({Bytes(slhdsa::SIGNATURE_SIZE, 0x11), Bytes(leaf_c2.begin(), leaf_c2.end()), {0xc3}});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, STANDARD_P2MR), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);

    Bytes unknown_key(33, 0x22);
    unknown_key[0] = 0x02;
    const CScript leaf_unknown{CScript() << unknown_key << OP_CHECKSIG};
    c.spk = P2MROutput(LeafHash(leaf_unknown));
    c.tx.vin[0].scriptWitness = MakeWitness({Bytes(slhdsa::SIGNATURE_SIZE, 0x11), Bytes(leaf_unknown.begin(), leaf_unknown.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, STANDARD_P2MR), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
}

BOOST_AUTO_TEST_CASE(p2mr_policy_element_16384_is_standard)
{
    // The element limit is the consensus one (16,384): a spend with an element of that size is standard.
    const CScript leaf{CScript() << OP_DROP << OP_TRUE};
    auto c = MakeSingleKeyCase();
    c.spk = P2MROutput(LeafHash(leaf));
    c.tx.vin[0].scriptWitness = MakeWitness({Bytes(16384, 0x11), Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    AddSpentCoin(view, c.tx, c.spk);
    BOOST_CHECK(IsWitnessStandard(CTransaction{c.tx}, view, /*p2mr=*/true));
    BOOST_CHECK(ValidateInputsStandardness(CTransaction{c.tx}, view, /*p2mr=*/true).IsValid());
}

namespace {

//! P2MR spend of a leaf that needs no signature: the witness is [leaf] [control], no other stack items.
ScriptError LeafSpendError(const CScript& leaf)
{
    auto c = MakeSingleKeyCase();
    c.spk = P2MROutput(LeafHash(leaf));
    c.tx.vin[0].scriptWitness = MakeWitness({Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    return VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS);
}

//! The leaf pushes an element of size bytes, hashes it with op, drops the hash and succeeds.
ScriptError HashLeafError(opcodetype op, size_t size)
{
    return LeafSpendError(CScript() << Bytes(size, 0x11) << op << OP_DROP << OP_TRUE);
}

//! Upstream tapscript (no SCRIPT_VERIFY_P2MR, SigVersion::TAPSCRIPT): the same leaf, run by EvalScript.
ScriptError TapscriptLeafError(const CScript& script, const std::vector<Bytes>& initial_stack)
{
    std::vector<Bytes> stack{initial_stack};
    ScriptExecutionData execdata;
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    const bool ok{EvalScript(stack, script, NO_P2MR_FLAGS, BaseSignatureChecker{}, SigVersion::TAPSCRIPT, execdata, &err)};
    BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
    return err;
}

//! Hash input limit of one opcode on P2MR: 520 passes, 521 and 16,384 fail with the new error.
void CheckP2MRHashLimit(opcodetype op)
{
    BOOST_CHECK_EQUAL(HashLeafError(op, 520), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(HashLeafError(op, 521), SCRIPT_ERR_P2MR_HASH_INPUT_SIZE);
    BOOST_CHECK_EQUAL(HashLeafError(op, 16384), SCRIPT_ERR_P2MR_HASH_INPUT_SIZE);
}

} // namespace

BOOST_AUTO_TEST_CASE(p2mr_hash_ripemd160_input_limit)
{
    CheckP2MRHashLimit(OP_RIPEMD160);
}

BOOST_AUTO_TEST_CASE(p2mr_hash_sha1_input_limit)
{
    CheckP2MRHashLimit(OP_SHA1);
}

BOOST_AUTO_TEST_CASE(p2mr_hash_sha256_input_limit)
{
    CheckP2MRHashLimit(OP_SHA256);
}

BOOST_AUTO_TEST_CASE(p2mr_hash160_input_limit)
{
    CheckP2MRHashLimit(OP_HASH160);
}

BOOST_AUTO_TEST_CASE(p2mr_hash256_input_limit)
{
    CheckP2MRHashLimit(OP_HASH256);
}

BOOST_AUTO_TEST_CASE(p2mr_push_16384_dropped_without_hash_passes)
{
    // The element limit for pushes stays 16,384 under P2MR: only hashing is bounded.
    BOOST_CHECK_EQUAL(LeafSpendError(CScript() << Bytes(16384, 0x11) << OP_DROP << OP_TRUE), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_hash_input_error_string)
{
    BOOST_CHECK_EQUAL(ScriptErrorString(SCRIPT_ERR_P2MR_HASH_INPUT_SIZE), "Hash opcode input exceeds 520 bytes");
}

BOOST_AUTO_TEST_CASE(tapscript_without_p2mr_hash_limit_unchanged)
{
    // Upstream tapscript: a 521-byte push is refused by the push limit before any hash runs, and every hash
    // opcode accepts an input of any size it is handed (a 521-byte initial stack item is hashed).
    const std::vector<opcodetype> ops{OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_HASH160, OP_HASH256};
    for (const opcodetype op : ops) {
        BOOST_CHECK_EQUAL(TapscriptLeafError(CScript() << Bytes(520, 0x11) << op << OP_DROP << OP_TRUE, {}), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(TapscriptLeafError(CScript() << Bytes(521, 0x11) << op << OP_DROP << OP_TRUE, {}), SCRIPT_ERR_PUSH_SIZE);
        BOOST_CHECK_EQUAL(TapscriptLeafError(CScript() << op << OP_DROP << OP_TRUE, {Bytes(521, 0x11)}), SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_leaf_key_rejects_other_shapes)
{
    // A single-key leaf is exactly <0x31 0x01 pk> OP_CHECKSIG (51 bytes); anything else is not a key leaf.
    const CScript leaf{SingleKeyLeaf(KeyA())};
    BOOST_REQUIRE(P2MRLeafKey(leaf).has_value());
    BOOST_CHECK(!P2MRLeafKey(CScript(leaf) << OP_TRUE));
    const auto raw = [](unsigned char push, unsigned char alg, unsigned char closing) {
        Bytes bytes(51, 0x00);
        bytes[0] = push;
        bytes[1] = alg;
        bytes.back() = closing;
        return CScript(bytes.begin(), bytes.end());
    };
    BOOST_CHECK(!P2MRLeafKey(raw(0x30, 0x01, OP_CHECKSIG)));
    BOOST_CHECK(!P2MRLeafKey(raw(0x31, 0x01, OP_CHECKSIGADD)));
    BOOST_CHECK(!P2MRLeafKey(raw(0x31, 0x02, OP_CHECKSIG)));
}

BOOST_AUTO_TEST_CASE(p2mr_root_from_control_rejects_malformed)
{
    const uint256 leaf_hash{LeafHash(SingleKeyLeaf(KeyA()))};
    // A single-leaf control block is <0xc1>: the root is the leaf hash itself.
    BOOST_CHECK(P2MRRootFromControl(leaf_hash, Bytes{CONTROL_P2MR}) == leaf_hash);
    // Empty; more than 128 nodes; not 1 + 32*m bytes; leaf version other than 0xc0 with bit 0 set.
    BOOST_CHECK(!P2MRRootFromControl(leaf_hash, Bytes{}));
    Bytes too_deep(1 + 32 * (TAPROOT_CONTROL_MAX_NODE_COUNT + 1), 0x00);
    too_deep[0] = CONTROL_P2MR;
    BOOST_CHECK(!P2MRRootFromControl(leaf_hash, too_deep));
    BOOST_CHECK(!P2MRRootFromControl(leaf_hash, Bytes(2, CONTROL_P2MR)));
    BOOST_CHECK(!P2MRRootFromControl(leaf_hash, Bytes{LEAF_VERSION_P2MR}));
}

BOOST_AUTO_TEST_CASE(p2mr_base_provider_has_no_keys)
{
    const SigningProvider base;
    BOOST_CHECK(!base.GetP2MRSecretKey(P2MRKey{}));
    BOOST_CHECK(!base.GetP2MRTree(TagHash(0x01)));
}

BOOST_AUTO_TEST_CASE(p2mr_multi_provider_searches_every_provider)
{
    const TestKey& key{KeyA()};
    const uint256 root{LeafHash(SingleKeyLeaf(key))};
    FlatSigningProvider owner;
    AddP2MRSingleKey(owner, *SLHSecretKey::FromBytes(key.sk));
    const Bytes pub{SlhPubkey(key)};
    P2MRKey pkey{};
    std::copy(pub.begin(), pub.end(), pkey.begin());

    // The key and the tree are found in the second provider; the first one holds nothing.
    MultiSigningProvider multi;
    multi.AddProvider(std::make_unique<FlatSigningProvider>());
    multi.AddProvider(std::make_unique<FlatSigningProvider>(owner));
    BOOST_CHECK(multi.GetP2MRSecretKey(pkey) == *SLHSecretKey::FromBytes(key.sk));
    BOOST_CHECK(multi.GetP2MRTree(root).has_value());
    BOOST_CHECK(!multi.GetP2MRSecretKey(P2MRKey{}));
    BOOST_CHECK(!multi.GetP2MRTree(TagHash(0x01)));
}

BOOST_AUTO_TEST_CASE(p2mr_creator_without_txdata_cannot_sign)
{
    // Without the precomputed data of the spend there is no BIP-341 message, so nothing is signed.
    const TestKey& key{KeyA()};
    const uint256 root{LeafHash(SingleKeyLeaf(key))};
    const CMutableTransaction tx{SpendTx(7)};
    const MutableTransactionSignatureCreator creator{tx, /*input_idx=*/0, SPEND_AMOUNT, SignOptions{}};
    Bytes sig;
    BOOST_CHECK(!creator.CreateSLHDSASig(*SLHSecretKey::FromBytes(key.sk), root, sig));
    BOOST_CHECK(sig.empty());

    FlatSigningProvider provider;
    AddP2MRSingleKey(provider, *SLHSecretKey::FromBytes(key.sk));
    SignatureData sigdata;
    BOOST_CHECK(!ProduceSignature(provider, creator, P2MROutput(root), sigdata, /*p2mr=*/true));
    BOOST_CHECK(sigdata.scriptWitness.stack.empty());
}

BOOST_AUTO_TEST_CASE(p2mr_signer_picks_the_shortest_usable_leaf)
{
    // Tree branch(branch(P, Q), R): P and Q sit at depth 2 (65-byte control blocks), R at depth 1 (33 bytes).
    const TestKey& key_p{KeyA()};
    const TestKey& key_q{KeyB()};
    const TestKey key_r{MakeKey(0x33)};
    const CScript leaf_p{SingleKeyLeaf(key_p)};
    const CScript leaf_q{SingleKeyLeaf(key_q)};
    const CScript leaf_r{SingleKeyLeaf(key_r)};
    const uint256 hp{LeafHash(leaf_p)};
    const uint256 hq{LeafHash(leaf_q)};
    const uint256 hr{LeafHash(leaf_r)};
    const uint256 inner{ComputeTapbranchHash(hp, hq)};
    const uint256 root{ComputeTapbranchHash(inner, hr)};
    const auto control = [](std::initializer_list<uint256> siblings) {
        Bytes out{CONTROL_P2MR};
        for (const uint256& sibling : siblings) out.insert(out.end(), sibling.begin(), sibling.end());
        return out;
    };
    const P2MRLeaf entry_p{leaf_p, control({hq, hr})};
    const P2MRLeaf entry_q{leaf_q, control({hp, hr})};
    const P2MRLeaf entry_r{leaf_r, control({inner})};
    // A script that is not a key leaf, and a key leaf whose control block does not reconstruct the root.
    const P2MRLeaf not_a_key{CScript() << OP_TRUE, control({hp, hr})};
    const P2MRLeaf bad_control{leaf_p, control({TagHash(0x55)})};

    // Signs input 0 of a spend of root with the given leaves, in the given order, and checks the witness verifies.
    const auto sign = [&](std::vector<P2MRLeaf> leaves) {
        FlatSigningProvider provider;
        AddP2MRSingleKey(provider, *SLHSecretKey::FromBytes(key_p.sk));
        AddP2MRSingleKey(provider, *SLHSecretKey::FromBytes(key_q.sk));
        AddP2MRSingleKey(provider, *SLHSecretKey::FromBytes(key_r.sk));
        provider.p2mr_trees[root] = std::move(leaves);
        const CScript spk{P2MROutput(root)};
        CMutableTransaction tx{SpendTx(9)};
        PrecomputedTransactionData txdata;
        txdata.Init(CTransaction{tx}, {CTxOut(SPEND_AMOUNT, spk)}, /*force=*/true);
        const MutableTransactionSignatureCreator creator{tx, /*input_idx=*/0, SPEND_AMOUNT, &txdata, SignOptions{}};
        SignatureData sigdata;
        BOOST_REQUIRE(ProduceSignature(provider, creator, spk, sigdata, /*p2mr=*/true));
        tx.vin[0].scriptWitness = MakeWitness(sigdata.scriptWitness.stack);
        BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
        return sigdata.scriptWitness.stack;
    };
    const auto spent_leaf = [](const std::vector<Bytes>& stack) {
        return stack.size() == 3 ? CScript(stack[1].begin(), stack[1].end()) : CScript();
    };

    // The non-key leaf and the leaf with a wrong control block are skipped; the shortest control block wins.
    BOOST_CHECK(spent_leaf(sign({not_a_key, bad_control, entry_p, entry_q, entry_r})) == leaf_r);
    // A longer control block seen after the shortest one is not taken, and a shorter one seen after a longer one is.
    BOOST_CHECK(spent_leaf(sign({entry_r, entry_p})) == leaf_r);
    BOOST_CHECK(spent_leaf(sign({entry_p, entry_r})) == leaf_r);
    // Equal control blocks: the smaller leaf hash wins whichever comes first.
    const CScript smaller{hp <= hq ? leaf_p : leaf_q};
    BOOST_CHECK(spent_leaf(sign({entry_p, entry_q})) == smaller);
    BOOST_CHECK(spent_leaf(sign({entry_q, entry_p})) == smaller);
}

// MNH-10.1: PreflightP2MRInputs runs the checks that need no signature over every input before any script
// (doc/menhir/invalid-signature-punishment.md). Each case asserts the error it returns and the input it names.
namespace {

ScriptError Preflight(const CMutableTransaction& tx, const std::vector<CTxOut>& prevouts, unsigned int& failing, script_verify_flags flags = CONSENSUS_FLAGS)
{
    return PreflightP2MRInputs(CTransaction{tx}, prevouts, flags, failing);
}

//! The P2MR output of SPEND_AMOUNT for a single-leaf tree, and the prevout a spend of it carries.
CTxOut P2MRPrevout(const CScript& leaf)
{
    return CTxOut(SPEND_AMOUNT, P2MROutput(LeafHash(leaf)));
}

//! Witness [element] [leaf] [control]: the element is the only item of the remaining stack.
CScriptWitness LeafWitness(Bytes element, const CScript& leaf, Bytes control = {CONTROL_P2MR})
{
    return MakeWitness({std::move(element), Bytes(leaf.begin(), leaf.end()), std::move(control)});
}

//! Bytes of a signature-sized item. The preflight never reads signatures, so the content is irrelevant.
Bytes Garbage(size_t size)
{
    return Bytes(size, 0x5a);
}

} // namespace


namespace {

//! Witness budget of the leaf being executed: BIP-342's 50 plus the serialized witness, leaf and control block included.
int64_t Budget(const std::vector<Bytes>& stack)
{
    return VALIDATION_WEIGHT_OFFSET + static_cast<int64_t>(GetSerializeSize(stack));
}

//! Inserts one padding element before the leaf and the control block (the last two elements), sized so that the budget
//! is exactly target. The budget is linear in the padding size, so a few corrections reach it.
std::vector<Bytes> PadToBudget(std::vector<Bytes> stack, int64_t target)
{
    const size_t pos{stack.size() - 2};
    stack.insert(stack.begin() + pos, Bytes{});
    for (int i = 0; i < 8 && Budget(stack) != target; ++i) {
        const auto size{static_cast<int64_t>(stack[pos].size()) + target - Budget(stack)};
        BOOST_REQUIRE(size >= 0 && size <= static_cast<int64_t>(MAX_P2MR_ELEMENT_SIZE));
        stack[pos].resize(static_cast<size_t>(size));
    }
    BOOST_REQUIRE_EQUAL(Budget(stack), target);
    return stack;
}

//! Verifies input index of tx against spent (one output per input) with flags. Returns the script error.
ScriptError VerifyInputAt(const CMutableTransaction& tx, unsigned int index, const std::vector<CTxOut>& spent, script_verify_flags flags)
{
    const CTransaction txc{tx};
    PrecomputedTransactionData txdata;
    txdata.Init(txc, std::vector<CTxOut>(spent));
    const GenericTransactionSignatureChecker<CTransaction> checker{&txc, index, spent[index].nValue, txdata, MissingDataBehavior::FAIL};
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    const bool ok{VerifyScript(CScript{}, spent[index].scriptPubKey, &txc.vin[index].scriptWitness, flags, checker, &err)};
    BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
    return err;
}

//! BIP-341/342 message of input index of tx (SIGHASH_DEFAULT, no annex) spending the outputs of spent through leaf_hash.
uint256 MessageAt(const CTransaction& tx, unsigned int index, const std::vector<CTxOut>& spent, const uint256& leaf_hash)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>(spent), /*force=*/true);
    ScriptExecutionData execdata;
    execdata.m_tapleaf_hash = leaf_hash;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    execdata.m_codeseparator_pos_init = true;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    uint256 msg;
    BOOST_REQUIRE(SignatureHashSchnorr(msg, execdata, tx, index, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL));
    return msg;
}

//! Control block of a two-leaf tree: the single-leaf prefix and the hash of the sibling leaf.
Bytes SiblingControl(const uint256& sibling)
{
    Bytes control{CONTROL_P2MR};
    control.insert(control.end(), sibling.begin(), sibling.end());
    return control;
}

} // namespace

BOOST_AUTO_TEST_CASE(p2mr_preflight_oversized_element_in_later_input_precedes_signature)
{
    const CScript leaf{SingleKeyLeaf(KeyA())};
    const CTxOut prevout{P2MRPrevout(leaf)};
    CMutableTransaction tx{SpendTx(3)};
    tx.vin.emplace_back(COutPoint(Txid::FromUint256(TagHash(4)), 0));
    // Input 0 carries a wrong signature; input 1 has an element one byte over the limit.
    tx.vin[0].scriptWitness = LeafWitness(Garbage(slhdsa::SIGNATURE_SIZE), leaf);
    tx.vin[1].scriptWitness = LeafWitness(Garbage(MAX_P2MR_ELEMENT_SIZE + 1), leaf);
    unsigned int failing{99};
    BOOST_CHECK_EQUAL(Preflight(tx, {prevout, prevout}, failing), SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK_EQUAL(failing, 1U);
    // With the element at the limit, nothing is refused: the signature of input 0 is left to the scripts.
    tx.vin[1].scriptWitness = LeafWitness(Garbage(MAX_P2MR_ELEMENT_SIZE), leaf);
    BOOST_CHECK_EQUAL(Preflight(tx, {prevout, prevout}, failing), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_preflight_element_limit_is_exact)
{
    const CScript leaf{SingleKeyLeaf(KeyA())};
    const CTxOut prevout{P2MRPrevout(leaf)};
    CMutableTransaction tx{SpendTx(5)};
    unsigned int failing{99};
    tx.vin[0].scriptWitness = LeafWitness(Garbage(MAX_P2MR_ELEMENT_SIZE), leaf);
    BOOST_CHECK_EQUAL(Preflight(tx, {prevout}, failing), SCRIPT_ERR_OK);
    tx.vin[0].scriptWitness = LeafWitness(Garbage(MAX_P2MR_ELEMENT_SIZE + 1), leaf);
    BOOST_CHECK_EQUAL(Preflight(tx, {prevout}, failing), SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK_EQUAL(failing, 0U);
}

BOOST_AUTO_TEST_CASE(p2mr_preflight_push_after_signature_opcode)
{
    // CHECKSIG, then a push one byte over the limit: the leaf can never succeed, so the preflight refuses it before the
    // signature is checked.
    const CScript over{CScript() << SlhPubkey(KeyA()) << OP_CHECKSIG << Bytes(MAX_P2MR_ELEMENT_SIZE + 1, 0x01) << OP_DROP};
    const CScript at_limit{CScript() << SlhPubkey(KeyA()) << OP_CHECKSIG << Bytes(MAX_P2MR_ELEMENT_SIZE, 0x01) << OP_DROP};
    CMutableTransaction tx{SpendTx(6)};
    unsigned int failing{99};
    tx.vin[0].scriptWitness = LeafWitness(Garbage(slhdsa::SIGNATURE_SIZE), over);
    BOOST_CHECK_EQUAL(Preflight(tx, {P2MRPrevout(over)}, failing), SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK_EQUAL(failing, 0U);
    tx.vin[0].scriptWitness = LeafWitness(Garbage(slhdsa::SIGNATURE_SIZE), at_limit);
    BOOST_CHECK_EQUAL(Preflight(tx, {P2MRPrevout(at_limit)}, failing), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_preflight_op_success_overrides_stack_checks)
{
    // ExecuteWitnessScript returns success at an OP_SUCCESSx before any stack check: the oversized element is not refused.
    const CScript leaf{CScript() << OP_RESERVED << Bytes(MAX_P2MR_ELEMENT_SIZE + 1, 0x01) << OP_DROP}; // OP_RESERVED is OP_SUCCESS80
    CMutableTransaction tx{SpendTx(7)};
    unsigned int failing{99};
    tx.vin[0].scriptWitness = LeafWitness(Garbage(MAX_P2MR_ELEMENT_SIZE + 1), leaf);
    BOOST_CHECK_EQUAL(Preflight(tx, {P2MRPrevout(leaf)}, failing), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_preflight_unknown_leaf_version_is_not_stack_checked)
{
    // Leaf version 0xc2 has no stack checks: VerifyScript decides it (success or upgradable), so the preflight does not refuse it.
    const CScript leaf{SingleKeyLeaf(KeyA())};
    CMutableTransaction tx{SpendTx(8)};
    unsigned int failing{99};
    tx.vin[0].scriptWitness = LeafWitness(Garbage(MAX_P2MR_ELEMENT_SIZE + 1), leaf, {0xc3});
    BOOST_CHECK_EQUAL(Preflight(tx, {P2MRPrevout(leaf)}, failing), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_preflight_control_block_format)
{
    const CScript leaf{SingleKeyLeaf(KeyA())};
    const CTxOut prevout{P2MRPrevout(leaf)};
    CMutableTransaction tx{SpendTx(9)};
    unsigned int failing{99};
    tx.vin[0].scriptWitness = LeafWitness(Garbage(slhdsa::SIGNATURE_SIZE), leaf, {0xc1, 0x00}); // size 2
    BOOST_CHECK_EQUAL(Preflight(tx, {prevout}, failing), SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE);
    tx.vin[0].scriptWitness = LeafWitness(Garbage(slhdsa::SIGNATURE_SIZE), leaf, {0xc0}); // control bit clear
    BOOST_CHECK_EQUAL(Preflight(tx, {prevout}, failing), SCRIPT_ERR_P2MR_CONTROL_BIT);
}

BOOST_AUTO_TEST_CASE(p2mr_preflight_stack_count)
{
    const CScript leaf{SingleKeyLeaf(KeyA())};
    CMutableTransaction tx{SpendTx(10)};
    unsigned int failing{99};
    std::vector<Bytes> stack(MAX_STACK_SIZE, Bytes{0x01});
    stack.emplace_back(Bytes(leaf.begin(), leaf.end()));
    stack.emplace_back(Bytes{CONTROL_P2MR});
    tx.vin[0].scriptWitness = MakeWitness(stack); // 1000 remaining items: at the limit
    BOOST_CHECK_EQUAL(Preflight(tx, {P2MRPrevout(leaf)}, failing), SCRIPT_ERR_OK);
    stack.insert(stack.begin(), Bytes{0x01});
    tx.vin[0].scriptWitness = MakeWitness(stack); // 1001 remaining items
    BOOST_CHECK_EQUAL(Preflight(tx, {P2MRPrevout(leaf)}, failing), SCRIPT_ERR_STACK_SIZE);
}

BOOST_AUTO_TEST_CASE(p2mr_preflight_leaves_other_inputs_to_verify_script)
{
    const CScript leaf{SingleKeyLeaf(KeyA())};
    CMutableTransaction tx{SpendTx(11)};
    unsigned int failing{99};
    const Bytes over(MAX_P2MR_ELEMENT_SIZE + 1, 0x01);
    // A non-empty scriptSig, a non-witness prevout, and flags without P2MR: none is decided by the preflight.
    tx.vin[0].scriptSig = CScript() << OP_1;
    tx.vin[0].scriptWitness = LeafWitness(over, leaf);
    BOOST_CHECK_EQUAL(Preflight(tx, {P2MRPrevout(leaf)}, failing), SCRIPT_ERR_OK);
    tx.vin[0].scriptSig = CScript();
    BOOST_CHECK_EQUAL(Preflight(tx, {CTxOut(SPEND_AMOUNT, CScript() << OP_TRUE)}, failing), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Preflight(tx, {P2MRPrevout(leaf)}, failing, NO_P2MR_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_preflight_refuses_upgradable_keys_under_policy)
{
    // The key of OP_CHECKSIG, OP_CHECKSIGVERIFY or OP_CHECKSIGADD is the value pushed right before it. A key that is neither
    // empty, 32 bytes nor SLH-DSA-SHA2-192s is upgradable: under the policy flag the preflight refuses it over the leaf, before
    // any signature is checked (MNH-10.1 r3). Small-integer keys (OP_1..OP_16, OP_1NEGATE) are keys too.
    const std::vector<CScript> upgradable{
        CScript() << OP_1 << OP_CHECKSIG,
        CScript() << OP_1NEGATE << OP_CHECKSIG,
        CScript() << OP_16 << OP_CHECKSIGVERIFY,
        CScript() << Bytes{0x02, 0x00} << OP_CHECKSIGADD,
        CScript() << Bytes(1 + slhdsa::PUBLIC_KEY_SIZE, 0x02) << OP_CHECKSIG,
    };
    const script_verify_flags policy{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR};
    for (const CScript& code : upgradable) {
        const CScript leaf{code};
        const CTxOut prevout{P2MRPrevout(leaf)};
        CMutableTransaction tx{SpendTx(6)};
        tx.vin[0].scriptWitness = LeafWitness(Garbage(slhdsa::SIGNATURE_SIZE), leaf);
        unsigned int failing{99};
        BOOST_CHECK_EQUAL(Preflight(tx, {prevout}, failing, policy), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
        BOOST_CHECK_EQUAL(failing, 0U);
        // Without the policy flag the preflight refuses nothing: an upgradable key is valid for consensus.
        BOOST_CHECK_EQUAL(Preflight(tx, {prevout}, failing), SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_preflight_leaves_empty_and_ec_keys_to_the_script)
{
    // An empty key and a 32-byte key keep their own script errors, and a known SLH-DSA key is not upgradable: the preflight
    // refuses none of them, even under the policy flag.
    const std::vector<CScript> others{
        CScript() << OP_0 << OP_CHECKSIG,
        CScript() << Bytes(32, 0x01) << OP_CHECKSIG,
        CScript() << SlhPubkey(KeyA()) << OP_CHECKSIG,
    };
    const script_verify_flags policy{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR};
    for (const CScript& code : others) {
        const CScript leaf{code};
        const CTxOut prevout{P2MRPrevout(leaf)};
        CMutableTransaction tx{SpendTx(7)};
        tx.vin[0].scriptWitness = LeafWitness(Garbage(slhdsa::SIGNATURE_SIZE), leaf);
        unsigned int failing{99};
        BOOST_CHECK_EQUAL(Preflight(tx, {prevout}, failing, policy), SCRIPT_ERR_OK);
    }
}

namespace {

//! Witness [sig] [leaf] [control] of input 0 of tx, which spends spent (one output per input) through leaf: SpendWitness takes
//! a single prevout, so this signs over the whole transaction.
CScriptWitness SpendWitnessAt0(const TestKey& key, const CMutableTransaction& tx, const std::vector<CTxOut>& spent, const CScript& leaf)
{
    const uint256 msg{MessageAt(CTransaction{tx}, 0, spent, LeafHash(leaf))};
    return MakeWitness({SlhSign(key, msg, SIGHASH_DEFAULT), Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
}

//! Test-only checker: it counts the SLH-DSA checks the scripts run and answers each one as the real checker does.
class CountingChecker final : public DeferringSignatureChecker
{
public:
    explicit CountingChecker(const BaseSignatureChecker& checker) : DeferringSignatureChecker(checker) {}

    bool CheckSLHDSASignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, SigVersion sigversion,
                              ScriptExecutionData& execdata, ScriptError* serror = nullptr) const override
    {
        ++m_checks;
        return DeferringSignatureChecker::CheckSLHDSASignature(sig, pubkey, sigversion, execdata, serror);
    }

    int Checks() const { return m_checks; }

private:
    mutable int m_checks{0};
};

//! Runs the script of input index of tx against spent with flags. Returns the script error and the number of SLH-DSA checks run.
std::pair<ScriptError, int> VerifyCounted(const CMutableTransaction& tx, unsigned int index, const std::vector<CTxOut>& spent,
                                          script_verify_flags flags)
{
    const CTransaction txc{tx};
    PrecomputedTransactionData txdata;
    txdata.Init(txc, std::vector<CTxOut>(spent));
    const GenericTransactionSignatureChecker<CTransaction> real{&txc, index, spent[index].nValue, txdata, MissingDataBehavior::FAIL};
    const CountingChecker counting{real};
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    VerifyScript(CScript{}, spent[index].scriptPubKey, &txc.vin[index].scriptWitness, flags, counting, &err);
    return {err, counting.Checks()};
}

} // namespace

BOOST_AUTO_TEST_CASE(p2mr_preflight_verifies_no_signature_before_a_refusal)
{
    // MNH-10.1 r4 (review r2), the verification observable. Input 0 carries a valid SLH-DSA signature; input 1 has an upgradable
    // key, refused under the policy flag. As the mempool does (validation.cpp), PreflightP2MRInputs runs first and the scripts
    // run only when it passes. The counter records every SLH-DSA check that runs: none with the preflight in place.
    const CScript leaf0{SingleKeyLeaf(KeyA())};
    const CScript leaf1{CScript() << Bytes{0x02, 0x00} << OP_CHECKSIG};
    const std::vector<CTxOut> spent{P2MRPrevout(leaf0), P2MRPrevout(leaf1)};
    CMutableTransaction tx{SpendTx(12)};
    tx.vin.emplace_back(COutPoint(Txid::FromUint256(TagHash(13)), 0));
    tx.vin[0].scriptWitness = SpendWitnessAt0(KeyA(), tx, spent, leaf0);
    tx.vin[1].scriptWitness = LeafWitness(Garbage(slhdsa::SIGNATURE_SIZE), leaf1);
    const script_verify_flags policy{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR};

    unsigned int failing{99};
    const ScriptError pre{Preflight(tx, spent, failing, policy)};
    BOOST_CHECK_EQUAL(pre, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
    BOOST_CHECK_EQUAL(failing, 1U);
    int checks{0};
    if (pre == SCRIPT_ERR_OK) {
        for (unsigned int i = 0; i < tx.vin.size(); ++i) {
            const auto [err, count] = VerifyCounted(tx, i, spent, policy);
            checks += count;
            if (err != SCRIPT_ERR_OK) break;
        }
    }
    BOOST_CHECK_EQUAL(checks, 0);
}

BOOST_AUTO_TEST_CASE(p2mr_preflight_follows_the_key_through_stack_preserving_opcodes)
{
    // MNH-10.1 r4 (review r2): the key of a check is the top element when the check runs. The search follows it through the
    // stack-preserving opcodes (NOP, two NOPs, DUP, OVER, SWAP, ROT, TUCK) and through the witness items the leaf starts with,
    // so a key that reaches the top that way is refused like a key pushed right before the check.
    const Bytes sig{Garbage(slhdsa::SIGNATURE_SIZE)};
    const Bytes up{0x02, 0x00}; // algorithm id 0x02: upgradable
    struct Case {
        CScript leaf;
        std::vector<Bytes> initial; // the witness items under the leaf, bottom first
    };
    const std::vector<Case> cases{
        {CScript() << up << OP_NOP << OP_CHECKSIG, {sig}},
        {CScript() << up << OP_NOP << OP_NOP << OP_CHECKSIG, {sig}},
        {CScript() << up << OP_NOP << OP_CHECKSIGVERIFY, {sig}},
        {CScript() << OP_0 << up << OP_NOP << OP_CHECKSIGADD, {sig}},
        {CScript() << up << OP_DUP << OP_CHECKSIG, {sig}},
        {CScript() << up << OP_1 << OP_OVER << OP_CHECKSIG, {sig}},
        {CScript() << up << OP_1 << OP_SWAP << OP_CHECKSIG, {sig}},
        {CScript() << up << OP_1 << OP_2 << OP_ROT << OP_CHECKSIG, {sig}},
        {CScript() << OP_1 << up << OP_TUCK << OP_CHECKSIG, {sig}},
        {CScript() << OP_CHECKSIG, {sig, up}},
        {CScript() << up << OP_CODESEPARATOR << OP_CHECKSIG, {sig}},
        {CScript() << up << OP_1 << OP_2 << OP_2DROP << OP_CHECKSIG, {sig}},
        {CScript() << OP_1 << up << OP_NIP << OP_CHECKSIG, {sig}},
        {CScript() << OP_1 << up << OP_2DUP << OP_CHECKSIG, {sig}},
        {CScript() << OP_1 << OP_2 << up << OP_3DUP << OP_CHECKSIG, {sig}},
        {CScript() << up << OP_1 << OP_2 << OP_2OVER << OP_CHECKSIG, {sig}},
        {CScript() << OP_1 << up << OP_1 << OP_2 << OP_2SWAP << OP_CHECKSIG, {sig}},
        {CScript() << OP_1 << up << OP_1 << OP_2 << OP_3 << OP_4 << OP_2ROT << OP_CHECKSIG, {sig}},
        {CScript() << up << OP_IFDUP << OP_CHECKSIG, {sig}},
        {CScript() << up << OP_0 << OP_IFDUP << OP_DROP << OP_CHECKSIG, {sig}},
        // A key pushed after an opcode the search does not model is known again: only the elements under that opcode are not.
        {CScript() << up << OP_NOT << OP_IFDUP << up << OP_CHECKSIG, {sig}},
    };
    const script_verify_flags policy{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR};
    for (const Case& c : cases) {
        const CTxOut prevout{P2MRPrevout(c.leaf)};
        CMutableTransaction tx{SpendTx(14)};
        std::vector<Bytes> stack{c.initial};
        stack.emplace_back(c.leaf.begin(), c.leaf.end());
        stack.push_back({CONTROL_P2MR});
        tx.vin[0].scriptWitness = MakeWitness(std::move(stack));
        unsigned int failing{99};
        BOOST_CHECK_EQUAL(Preflight(tx, {prevout}, failing, policy), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
        BOOST_CHECK_EQUAL(failing, 0U);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_preflight_leaves_keys_after_other_opcodes_to_the_script)
{
    // The search ends at an opcode it does not model (OP_NOT, OP_SIZE, OP_CHECKLOCKTIMEVERIFY, the IF family): the key left
    // after it is unknown, so the preflight refuses nothing and the script decides. Under the policy flag a NOP1 fails with
    // DISCOURAGE_UPGRADABLE_NOPS, so it ends the search too.
    const Bytes sig{Garbage(slhdsa::SIGNATURE_SIZE)};
    const Bytes up{0x02, 0x00};
    const std::vector<CScript> leaves{
        CScript() << up << OP_NOT << OP_CHECKSIG,
        CScript() << up << OP_SIZE << OP_DROP << OP_CHECKSIG,
        CScript() << up << OP_NOP1 << OP_CHECKSIG,
        // IFDUP of an unknown element: the search ends there, and the key of the check after it is not known.
        CScript() << up << OP_NOT << OP_IFDUP << OP_CHECKSIG,
    };
    const script_verify_flags policy{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR};
    for (const CScript& leaf : leaves) {
        const CTxOut prevout{P2MRPrevout(leaf)};
        CMutableTransaction tx{SpendTx(15)};
        tx.vin[0].scriptWitness = LeafWitness(sig, leaf);
        unsigned int failing{99};
        BOOST_CHECK_EQUAL(Preflight(tx, {prevout}, failing, policy), SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_preflight_nops_follow_the_key_only_without_the_policy_flag)
{
    // OP_NOP1 and OP_NOP4 to OP_NOP10 are no-ops unless SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS is set: then the script fails at
    // them, and the search ends there (MNH-10.1 r4). OP_NOP2 and OP_NOP3 are OP_CHECKLOCKTIMEVERIFY and OP_CHECKSEQUENCEVERIFY.
    const Bytes sig{Garbage(slhdsa::SIGNATURE_SIZE)};
    const Bytes up{0x02, 0x00};
    const std::vector<opcodetype> nops{OP_NOP1, OP_NOP4, OP_NOP5, OP_NOP6, OP_NOP7, OP_NOP8, OP_NOP9, OP_NOP10};
    const script_verify_flags policy{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR};
    const script_verify_flags without_nops{policy & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS};
    for (const opcodetype nop : nops) {
        const CScript leaf{CScript() << up << nop << OP_CHECKSIG};
        const CTxOut prevout{P2MRPrevout(leaf)};
        CMutableTransaction tx{SpendTx(16)};
        tx.vin[0].scriptWitness = LeafWitness(sig, leaf);
        unsigned int failing{99};
        BOOST_CHECK_EQUAL(Preflight(tx, {prevout}, failing, without_nops), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
        BOOST_CHECK_EQUAL(failing, 0U);
        BOOST_CHECK_EQUAL(Preflight(tx, {prevout}, failing, policy), SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_weight_single_check_both_signature_sizes)
{
    // One SLH-DSA check is charged 16,224 whatever the signature size: 16,224 bytes, and 16,225 with a hash type byte.
    auto c = MakeSingleKeyCase();
    c.tx.vin[0].scriptWitness = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR});
    BOOST_CHECK_EQUAL(c.tx.vin[0].scriptWitness.stack[0].size(), slhdsa::SIGNATURE_SIZE);
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    c.tx.vin[0].scriptWitness = SpendWitness(KeyA(), c.tx, c.spk, c.leaf, {CONTROL_P2MR}, SIGHASH_ALL);
    BOOST_CHECK_EQUAL(c.tx.vin[0].scriptWitness.stack[0].size(), slhdsa::SIGNATURE_SIZE + 1);
    BOOST_CHECK_EQUAL(VerifySpend(c.tx, c.spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_weight_two_inputs_each_charged_once)
{
    // Two inputs, one SLH-DSA check each: every input has its own budget, so both verify.
    const CScript leaf{SingleKeyLeaf(KeyA())};
    const uint256 leaf_hash{LeafHash(leaf)};
    const CScript spk{P2MROutput(leaf_hash)};
    CMutableTransaction tx{SpendTx(1)};
    tx.vin.emplace_back(COutPoint(Txid::FromUint256(TagHash(2)), 1));
    const std::vector<CTxOut> spent{CTxOut(SPEND_AMOUNT, spk), CTxOut(SPEND_AMOUNT, spk)};
    for (unsigned int i = 0; i < 2; ++i) {
        const Bytes sig{SlhSign(KeyA(), MessageAt(CTransaction{tx}, i, spent, leaf_hash), SIGHASH_DEFAULT)};
        tx.vin[i].scriptWitness = MakeWitness({sig, Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    }
    for (unsigned int i = 0; i < 2; ++i) BOOST_CHECK_EQUAL(VerifyInputAt(tx, i, spent, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_weight_double_check_is_charged_twice)
{
    // OP_DUP <key> OP_CHECKSIGVERIFY <key> OP_CHECKSIG checks one signature twice: 2 * 16,224 of budget. Under the
    // BIP-342 charge of 50 it needed no padding; with the SLH-DSA charge the witness must cover 2 * 16,224 - 50 bytes.
    const CScript leaf{CScript() << OP_DROP << OP_DUP << SlhPubkey(KeyA()) << OP_CHECKSIGVERIFY << SlhPubkey(KeyA()) << OP_CHECKSIG};
    const CScript spk{P2MROutput(LeafHash(leaf))};
    const Bytes script(leaf.begin(), leaf.end());
    // Literal budgets, not the constant: two checks of 16,224 are 32,448 (review r1 MEDIUM 2). One byte less is 32,447.
    const int64_t two_checks{32448};
    for (const uint8_t hash_type : std::array<uint8_t, 2>{SIGHASH_DEFAULT, SIGHASH_ALL}) {
        auto tx = SpendTx(1);
        const Bytes sig{SlhSign(KeyA(), SpendMessage(CTransaction{tx}, spk, LeafHash(leaf), hash_type), hash_type)};
        // No padding: the empty element is the padding of the DROP.
        tx.vin[0].scriptWitness = MakeWitness({sig, Bytes{}, script, {CONTROL_P2MR}});
        BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
        // One byte short of the second charge: 32,447.
        tx.vin[0].scriptWitness = MakeWitness(PadToBudget({sig, script, {CONTROL_P2MR}}, 32447));
        BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
        // Exactly enough.
        tx.vin[0].scriptWitness = MakeWitness(PadToBudget({sig, script, {CONTROL_P2MR}}, two_checks));
        BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_weight_over_budget_fails_before_the_signature_is_verified)
{
    // Five unknown-key checks (5 * 50) on a one-byte signature, then an SLH-DSA check. The budget left, about 16,100, is
    // below the 16,224 of the last check, so the node fails on the budget and does not verify the signature: the
    // signature below is corrupted, and the error is the budget error, not SCRIPT_ERR_SLHDSA_SIG.
    CScript leaf;
    for (int i = 0; i < 4; ++i) leaf << OP_DUP << OP_2 << OP_CHECKSIGVERIFY;
    leaf << OP_2 << OP_CHECKSIGVERIFY << SlhPubkey(KeyA()) << OP_CHECKSIG;
    const CScript spk{P2MROutput(LeafHash(leaf))};
    auto tx = SpendTx(1);
    Bytes sig{SlhSign(KeyA(), SpendMessage(CTransaction{tx}, spk, LeafHash(leaf), SIGHASH_DEFAULT), SIGHASH_DEFAULT)};
    sig[0] ^= 0xff;
    tx.vin[0].scriptWitness = MakeWitness({sig, Bytes{0x01}, Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
    // The valid signature fails on the budget in the same way.
    sig[0] ^= 0xff;
    tx.vin[0].scriptWitness = MakeWitness({sig, Bytes{0x01}, Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
}

BOOST_AUTO_TEST_CASE(p2mr_weight_htlc_claim_and_refund)
{
    // MNH-34 HTLC: a claim leaf (32-byte preimage, OP_SHA256, key A) and a refund leaf (locktime 100, key B).
    const Bytes preimage(32, 0x5a);
    uint256 hashlock;
    CSHA256().Write(preimage.data(), preimage.size()).Finalize(hashlock.begin());
    const CScript claim{CScript() << OP_SIZE << 32 << OP_EQUALVERIFY << OP_SHA256 << Bytes(hashlock.begin(), hashlock.end())
                                  << OP_EQUALVERIFY << SlhPubkey(KeyA()) << OP_CHECKSIG};
    const CScript refund{CScript() << 100 << OP_CHECKLOCKTIMEVERIFY << OP_DROP << SlhPubkey(KeyB()) << OP_CHECKSIG};
    const uint256 hc{LeafHash(claim)};
    const uint256 hr{LeafHash(refund)};
    const CScript spk{P2MROutput(ComputeTapbranchHash(hc, hr))};

    auto tx = SpendTx(1);
    const Bytes sig{SlhSign(KeyA(), SpendMessage(CTransaction{tx}, spk, hc, SIGHASH_DEFAULT), SIGHASH_DEFAULT)};
    tx.vin[0].scriptWitness = MakeWitness({sig, preimage, Bytes(claim.begin(), claim.end()), SiblingControl(hr)});
    BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);

    auto refund_tx = SpendTx(2);
    refund_tx.nLockTime = 100;
    refund_tx.vin[0].nSequence = 0;
    refund_tx.vin[0].scriptWitness = SpendWitness(KeyB(), refund_tx, spk, refund, SiblingControl(hc));
    BOOST_CHECK_EQUAL(VerifySpend(refund_tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_weight_vault_two_leaves)
{
    // Vault shape (MNH-36 is not written yet): an everyday key behind OP_CHECKSEQUENCEVERIFY (10), and a recovery key
    // with no delay, in one two-leaf tree.
    const CScript everyday{CScript() << 10 << OP_CHECKSEQUENCEVERIFY << OP_DROP << SlhPubkey(KeyA()) << OP_CHECKSIG};
    const CScript recovery{CScript() << SlhPubkey(KeyB()) << OP_CHECKSIG};
    const uint256 he{LeafHash(everyday)};
    const uint256 hrec{LeafHash(recovery)};
    const CScript spk{P2MROutput(ComputeTapbranchHash(he, hrec))};

    auto spend_everyday = SpendTx(1);
    spend_everyday.vin[0].nSequence = 10;
    spend_everyday.vin[0].scriptWitness = SpendWitness(KeyA(), spend_everyday, spk, everyday, SiblingControl(hrec));
    BOOST_CHECK_EQUAL(VerifySpend(spend_everyday, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);

    auto spend_recovery = SpendTx(2);
    spend_recovery.vin[0].scriptWitness = SpendWitness(KeyB(), spend_recovery, spk, recovery, SiblingControl(he));
    BOOST_CHECK_EQUAL(VerifySpend(spend_recovery, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_weight_two_of_three_with_one_empty_signature)
{
    // 2-of-3 with OP_CHECKSIGADD. The empty signature of key C is not checked, so it is not charged: two checks, 2 * 16,224.
    const TestKey key_c{MakeKey(0x33)};
    const CScript leaf{CScript() << SlhPubkey(KeyA()) << OP_CHECKSIG << SlhPubkey(KeyB()) << OP_CHECKSIGADD
                                 << SlhPubkey(key_c) << OP_CHECKSIGADD << OP_2 << OP_NUMEQUAL};
    const CScript spk{P2MROutput(LeafHash(leaf))};
    auto tx = SpendTx(1);
    const uint256 msg{SpendMessage(CTransaction{tx}, spk, LeafHash(leaf), SIGHASH_DEFAULT)};
    tx.vin[0].scriptWitness = MakeWitness({Bytes{}, SlhSign(KeyB(), msg, SIGHASH_DEFAULT), SlhSign(KeyA(), msg, SIGHASH_DEFAULT),
                                           Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_weight_unknown_key_charges_50)
{
    // Three checks with an unknown key (a one-byte key, OP_2) on a one-byte signature: 3 * 50 = 150 of budget, on both sides.
    const CScript leaf{CScript() << OP_DROP << OP_DUP << OP_2 << OP_CHECKSIGVERIFY << OP_DUP << OP_2 << OP_CHECKSIGVERIFY
                                 << OP_2 << OP_CHECKSIG};
    const CScript spk{P2MROutput(LeafHash(leaf))};
    const Bytes script(leaf.begin(), leaf.end());
    auto tx = SpendTx(1);
    tx.vin[0].scriptWitness = MakeWitness(PadToBudget({Bytes{0x01}, script, {CONTROL_P2MR}}, 150));
    BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    tx.vin[0].scriptWitness = MakeWitness(PadToBudget({Bytes{0x01}, script, {CONTROL_P2MR}}, 149));
    BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
}

BOOST_AUTO_TEST_CASE(p2mr_weight_bip342_tapscript_unchanged)
{
    // Witness v1 tapscript without SCRIPT_VERIFY_P2MR: one Schnorr key checked twice costs 2 * 50 and is valid there.
    std::array<unsigned char, 32> seed{};
    seed.fill(0x44);
    CKey key;
    key.Set(seed.begin(), seed.end(), /*fCompressedIn=*/true);
    const XOnlyPubKey internal{key.GetPubKey()};
    const CScript leaf{CScript() << OP_DUP << Bytes(internal.begin(), internal.end()) << OP_CHECKSIGVERIFY
                                 << Bytes(internal.begin(), internal.end()) << OP_CHECKSIG};
    const uint256 leaf_hash{LeafHash(leaf)};
    const auto tweaked{internal.CreateTapTweak(&leaf_hash)};
    BOOST_REQUIRE(tweaked.has_value());
    const CScript spk{CScript() << OP_1 << Bytes(tweaked->first.begin(), tweaked->first.end())};
    Bytes control{static_cast<unsigned char>(LEAF_VERSION_P2MR | (tweaked->second ? 1 : 0))};
    control.insert(control.end(), internal.begin(), internal.end());

    auto tx = SpendTx(1);
    const uint256 msg{SpendMessage(CTransaction{tx}, spk, leaf_hash, SIGHASH_DEFAULT)};
    std::array<unsigned char, 64> sig;
    BOOST_REQUIRE(key.SignSchnorr(msg, sig, /*merkle_root=*/nullptr, uint256::ZERO));
    tx.vin[0].scriptWitness = MakeWitness({Bytes(sig.begin(), sig.end()), Bytes(leaf.begin(), leaf.end()), control});
    BOOST_CHECK_EQUAL(VerifyWithFlags(tx, spk, NO_P2MR_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(p2mr_sign_transaction_across_keystores)
{
    // MNH-57.7.1: a descriptor wallet signs a transaction once per ScriptPubKeyMan, and a pass holds only its own keys.
    // Input 0 is signed by the first pass, input 1 by the second. The second pass checks input 0 again: with
    // SignOptions::p2mr (set from the chain by DescriptorScriptPubKeyMan) that check must include SCRIPT_VERIFY_P2MR,
    // or the witness version is reserved and input 0 keeps an error. Without P2MR (upstream) the P2MR inputs are refused
    // with the error they had before.
    const TestKey& key_a{KeyA()};
    const TestKey& key_b{KeyB()};
    const CScript spk_a{P2MROutput(LeafHash(SingleKeyLeaf(key_a)))};
    const CScript spk_b{P2MROutput(LeafHash(SingleKeyLeaf(key_b)))};
    const COutPoint out_a{Txid::FromUint256(TagHash(0x41)), 0};
    const COutPoint out_b{Txid::FromUint256(TagHash(0x42)), 0};
    const std::map<COutPoint, Coin> coins{
        {out_a, Coin{CTxOut(SPEND_AMOUNT, spk_a), 1, false}},
        {out_b, Coin{CTxOut(SPEND_AMOUNT, spk_b), 1, false}},
    };
    FlatSigningProvider keys_a;
    AddP2MRSingleKey(keys_a, *SLHSecretKey::FromBytes(key_a.sk));
    FlatSigningProvider keys_b;
    AddP2MRSingleKey(keys_b, *SLHSecretKey::FromBytes(key_b.sk));

    CMutableTransaction spend;
    spend.version = 2;
    spend.vin.emplace_back(out_a);
    spend.vin.emplace_back(out_b);
    spend.vout.emplace_back(2 * SPEND_AMOUNT - 200, CScript() << OP_TRUE);

    // One pass per keystore, as CWallet::SignTransaction runs them: the same transaction and the same error map.
    const auto two_passes = [&](bool p2mr, std::map<int, bilingual_str>& errors) {
        CMutableTransaction mtx{spend};
        SignOptions options;
        options.p2mr = p2mr;
        (void)SignTransaction(mtx, &keys_a, coins, options, errors);
        (void)SignTransaction(mtx, &keys_b, coins, options, errors);
        return mtx;
    };

    // A chain with P2MR: both inputs sign with no error, and each witness verifies on its own output.
    std::map<int, bilingual_str> errors;
    const CMutableTransaction signed_tx{two_passes(/*p2mr=*/true, errors)};
    BOOST_CHECK(errors.empty());
    const CTransaction ctx{signed_tx};
    PrecomputedTransactionData txdata;
    txdata.Init(ctx, {CTxOut(SPEND_AMOUNT, spk_a), CTxOut(SPEND_AMOUNT, spk_b)}, /*force=*/true);
    for (unsigned int i{0}; i < 2; ++i) {
        const CScript& spk{i == 0 ? spk_a : spk_b};
        ScriptError serror{SCRIPT_ERR_UNKNOWN_ERROR};
        const bool ok{VerifyScript(signed_tx.vin[i].scriptSig, spk, &signed_tx.vin[i].scriptWitness, CONSENSUS_FLAGS,
                                   TransactionSignatureChecker(&ctx, i, SPEND_AMOUNT, txdata, MissingDataBehavior::FAIL), &serror)};
        BOOST_CHECK_MESSAGE(ok, "input " << i << ": " << ScriptErrorString(serror));
    }

    // A chain without P2MR: the P2MR inputs are still refused, with the error an upstream chain gives them.
    std::map<int, bilingual_str> upstream;
    (void)two_passes(/*p2mr=*/false, upstream);
    BOOST_CHECK_EQUAL(upstream.size(), 2U);
    for (const int i : {0, 1}) {
        BOOST_CHECK(upstream.count(i) == 1);
        BOOST_CHECK_EQUAL(upstream.at(i).original, "P2MR is not active on this chain");
    }
}

// MNH-75 (AUD-20261202-9, I03): outside P2MR a tapscript key of 49 bytes that starts with 0x01 is an unknown key type and
// costs BIP-342's 50 units. The SLH-DSA charge is for P2MR only, on the chain with the parameter and on the chain without it.
BOOST_AUTO_TEST_CASE(tapscript_49_byte_key_outside_p2mr_is_charged_as_unknown)
{
    Bytes key(1 + slhdsa::PUBLIC_KEY_SIZE, 0x5A);
    key[0] = ALG_SLHDSA;
    const CScript leaf{CScript() << key << OP_CHECKSIG};
    const XOnlyPubKey internal{ParseHex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")};
    const uint256 root{LeafHash(leaf)};
    const auto tweaked{internal.CreateTapTweak(&root)};
    BOOST_REQUIRE(tweaked);
    const CScript spk{CScript() << OP_1 << Bytes(tweaked->first.begin(), tweaked->first.end())};
    const Bytes internal_bytes(internal.begin(), internal.end());
    Bytes control{static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | (tweaked->second ? 1 : 0))};
    control.insert(control.end(), internal_bytes.begin(), internal_bytes.end());

    CMutableTransaction tx{SpendTx(1)};
    tx.vin[0].scriptWitness = MakeWitness({Bytes{0x01}, Bytes(leaf.begin(), leaf.end()), control});
    BOOST_CHECK_EQUAL(VerifyWithFlags(tx, spk, NO_P2MR_FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(VerifyWithFlags(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
}

// MNH-75 (AUD-20261202-9, I10): a P2MR leaf at depth 128, the deepest a control block allows (4,097 bytes), passes the
// preflight of the mempool and verifies; at depth 129 the preflight refuses the control block.
BOOST_AUTO_TEST_CASE(p2mr_depth_128_passes_the_preflight_and_129_does_not)
{
    const SingleKeyCase c{MakeSingleKeyCase()};
    for (const size_t depth : {size_t{128}, size_t{129}}) {
        Bytes control{CONTROL_P2MR};
        uint256 node{LeafHash(c.leaf)};
        for (size_t i = 0; i < depth; ++i) {
            const uint256 sibling{TagHash(static_cast<unsigned char>(i + 1))};
            control.insert(control.end(), sibling.begin(), sibling.end());
            const Bytes a(node.begin(), node.end());
            const Bytes b(sibling.begin(), sibling.end());
            node = ComputeTapbranchHash(a, b);
        }
        const CScript spk{P2MROutput(node)};
        CMutableTransaction tx{SpendTx(static_cast<unsigned char>(depth))};
        tx.vin[0].scriptWitness = SpendWitness(KeyA(), tx, spk, c.leaf, control);
        unsigned int failing{0};
        const ScriptError preflight{PreflightP2MRInputs(CTransaction{tx}, std::vector<CTxOut>{CTxOut(SPEND_AMOUNT, spk)}, POLICY_FLAGS, failing)};
        if (depth == 128) {
            BOOST_CHECK_EQUAL(preflight, SCRIPT_ERR_OK);
            BOOST_CHECK_EQUAL(VerifySpend(tx, spk, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
        } else {
            BOOST_CHECK_EQUAL(preflight, SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE);
        }
    }
}

// MNH-75 (AUD-20261202-9, I08): the preflight is for witness version 2 only. A version 1 output whose leaf pushes an
// upgradable key in a branch that does not run is not refused by it; the same leaf under version 2 is.
BOOST_AUTO_TEST_CASE(p2mr_preflight_applies_to_witness_version_2_only)
{
    Bytes upgradable(1 + slhdsa::PUBLIC_KEY_SIZE, 0x5A);
    upgradable[0] = 0x02;
    // <0x02 + 48 bytes> CHECKSIG: an upgradable key that the preflight names and refuses on version 2.
    const CScript leaf{CScript() << upgradable << OP_CHECKSIG};
    const Bytes control{CONTROL_P2MR};
    const CScriptWitness witness{MakeWitness({Bytes(slhdsa::SIGNATURE_SIZE, 0x5A), Bytes(leaf.begin(), leaf.end()), control})};
    const CScript spk_v2{P2MROutput(LeafHash(leaf))};
    const CScript spk_v1{CScript() << OP_1 << Bytes(32, 0x42)};

    CMutableTransaction tx_v2{SpendTx(3)};
    tx_v2.vin[0].scriptWitness = witness;
    CMutableTransaction tx_v1{SpendTx(4)};
    tx_v1.vin[0].scriptWitness = witness;
    unsigned int failing{0};
    BOOST_CHECK_EQUAL(PreflightP2MRInputs(CTransaction{tx_v2}, std::vector<CTxOut>{CTxOut(SPEND_AMOUNT, spk_v2)}, POLICY_FLAGS, failing),
                      SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
    BOOST_CHECK_EQUAL(PreflightP2MRInputs(CTransaction{tx_v1}, std::vector<CTxOut>{CTxOut(SPEND_AMOUNT, spk_v1)}, POLICY_FLAGS, failing),
                      SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_SUITE_END()

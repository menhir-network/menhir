// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// MNH-91 (#5918): the P2MR operand limit with the move exemption (SCRIPT_VERIFY_P2MR_OPERAND_SIZE,
// SCRIPT_ERR_P2MR_ELEMENT_OPERAND_SIZE). The rule and its table are doc/menhir/element-rule.md, from the MNH-14.3 prototype.
// Each operand position of each opcode of the table is run with a 521-byte
// element, which the rule refuses where the table checks it, and with a 520-byte element, whose result is pinned to the
// exact ScriptError of the table's row (success where the row can succeed, the existing error otherwise). Precedence,
// the chain gate, the v1 tapscript limits, the signature exemptions, the standard-policy preflight of an upgradable key
// and the miniscript wrappers that move or test a signature are pinned to their exact ScriptError. Signatures are
// SLH-DSA-SHA2-192s signatures over the leaf they are used in.

#include <consensus/amount.h>
#include <crypto/sha256.h>
#include <crypto/slhdsa.h>
#include <hash.h>
#include <kernel/chainparams.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <coins.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <validation.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(script_p2mr_element_tests, BasicTestingSetup)

namespace {

using Bytes = std::vector<unsigned char>;

constexpr CAmount SPEND_AMOUNT{1000};
constexpr unsigned char ALG_SLHDSA{0x01};
constexpr unsigned char CONTROL_P2MR{0xc1}; // leaf version | 1, single-leaf tree
constexpr size_t MAX_OPERAND{MAX_SCRIPT_ELEMENT_SIZE};      // 520
constexpr size_t OVER_OPERAND{MAX_SCRIPT_ELEMENT_SIZE + 1}; // 521
constexpr ScriptError OPERAND_ERR{SCRIPT_ERR_P2MR_ELEMENT_OPERAND_SIZE};

//! Consensus flags of a chain with P2MR (as in script_p2mr_tests.cpp), without and with the operand limit.
constexpr script_verify_flags RULE_OFF{script_verify_flags{SCRIPT_VERIFY_P2SH} | SCRIPT_VERIFY_WITNESS |
                                       SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_NULLDUMMY | SCRIPT_VERIFY_P2MR};
constexpr script_verify_flags RULE_ON{RULE_OFF | SCRIPT_VERIFY_P2MR_OPERAND_SIZE};
//! The same with CHECKLOCKTIMEVERIFY and CHECKSEQUENCEVERIFY active, as on mnhregtest from height 1.
constexpr script_verify_flags LOCKTIME_OFF{RULE_OFF | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY};
constexpr script_verify_flags LOCKTIME_ON{RULE_ON | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY};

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

//! A 49-byte key of an algorithm that is not SLH-DSA: an upgradable key.
Bytes UpgradableKey()
{
    Bytes key{0x02};
    key.resize(49, 0x33);
    return key;
}

uint256 LeafHash(const CScript& leaf)
{
    return ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf);
}

//! scriptPubKey of a P2MR output with the given root: OP_2 <root>.
CScript P2MROutput(const uint256& root)
{
    return CScript() << OP_2 << Bytes(root.begin(), root.end());
}

//! One input spending a P2MR output of SPEND_AMOUNT, one output. The tag changes the transaction.
CMutableTransaction SpendTx(unsigned char tag)
{
    CMutableTransaction tx;
    tx.version = 2;
    uint256 txid;
    std::fill(txid.begin(), txid.end(), tag);
    tx.vin.emplace_back(COutPoint(Txid::FromUint256(txid), 0));
    tx.vout.emplace_back(SPEND_AMOUNT - 100, CScript() << OP_TRUE);
    return tx;
}

//! BIP-341/342 message of input 0 of tx, which spends spk through the leaf with hash leaf_hash.
uint256 SpendMessage(const CTransaction& tx, const CScript& spk, const uint256& leaf_hash)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {CTxOut(SPEND_AMOUNT, spk)}, /*force=*/true);
    ScriptExecutionData execdata;
    execdata.m_tapleaf_hash = leaf_hash;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    execdata.m_codeseparator_pos_init = true;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    uint256 msg;
    BOOST_REQUIRE(SignatureHashSchnorr(msg, execdata, tx, 0, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL));
    return msg;
}

//! FIPS 205 pure signature over msg, deterministic.
Bytes SlhSign(const TestKey& key, const uint256& msg)
{
    const Bytes message(msg.begin(), msg.end());
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig;
    BOOST_REQUIRE(slhdsa::Sign(message, {}, key.sk, {}, sig));
    return Bytes(sig.begin(), sig.end());
}

//! The signature of key over the spend of RunLeaf's transaction through leaf: the signature a valid witness carries.
Bytes SignSpend(const TestKey& key, const CScript& leaf)
{
    const CScript spk{P2MROutput(LeafHash(leaf))};
    const CMutableTransaction tx{SpendTx(7)};
    return SlhSign(key, SpendMessage(CTransaction{tx}, spk, LeafHash(leaf)));
}

//! Verifies input 0 of tx, which spends spk with the witness already set on tx, with flags. Returns the script error.
ScriptError VerifyWithFlags(const CMutableTransaction& tx, const CScript& spk, script_verify_flags flags)
{
    const CTransaction txc{tx};
    PrecomputedTransactionData txdata;
    txdata.Init(txc, {CTxOut(SPEND_AMOUNT, spk)});
    const GenericTransactionSignatureChecker<CTransaction> checker{&txc, 0, SPEND_AMOUNT, txdata, MissingDataBehavior::FAIL};
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    const bool ok{VerifyScript(CScript{}, spk, &txc.vin[0].scriptWitness, flags, checker, &err)};
    BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
    return err;
}

//! Verifies a P2MR spend with flags. The same spend without SCRIPT_VERIFY_P2MR is an unknown witness version 2 program,
//! so it succeeds (no DISCOURAGE flag for witness programs is set here).
ScriptError VerifySpend(const CMutableTransaction& tx, const CScript& spk, script_verify_flags flags)
{
    const ScriptError err{VerifyWithFlags(tx, spk, flags)};
    BOOST_CHECK_EQUAL(VerifyWithFlags(tx, spk, flags & ~SCRIPT_VERIFY_P2MR), SCRIPT_ERR_OK);
    return err;
}

//! The witness items below the leaf of a spend of a P2MR output of leaf (leaf version 0xc0, control 0xc1): inputs are
//! bottom to top, the leaf and the control block follow them.
ScriptError RunLeaf(const std::vector<Bytes>& inputs, const CScript& leaf, script_verify_flags flags)
{
    const CScript spk{P2MROutput(LeafHash(leaf))};
    CMutableTransaction tx{SpendTx(7)};
    std::vector<Bytes> stack{inputs};
    stack.emplace_back(leaf.begin(), leaf.end());
    stack.push_back(Bytes{CONTROL_P2MR});
    tx.vin[0].scriptWitness.stack = std::move(stack);
    return VerifySpend(tx, spk, flags);
}

//! The stack of a leaf that reads depth operands: the element at position pos (from the top) has size bytes, the others
//! hold the truthy value 0x01.
std::vector<Bytes> OperandStack(unsigned int depth, unsigned int pos, size_t size)
{
    std::vector<Bytes> stack(depth, Bytes{0x01});
    stack[depth - 1 - pos] = Bytes(size, 0x01);
    return stack;
}

//! depth copies of err: the expected 520-byte result of an opcode whose every position fails the same way.
std::vector<ScriptError> Each(unsigned int depth, ScriptError err)
{
    return std::vector<ScriptError>(depth, err);
}

//! Every operand position of an opcode that reads depth elements. checked has bit p set for each position the table of
//! the report checks. A 521-byte element is refused with the new error at a checked position and gives the flag-unset
//! result elsewhere. A 520-byte element gives max_expect[pos] with the rule on: the table's row, pinned to its exact
//! ScriptError (success where the row can succeed, the existing error where it cannot).
void CheckOperandRow(opcodetype op, unsigned int depth, unsigned int checked, const std::vector<ScriptError>& max_expect,
                     script_verify_flags on = RULE_ON, script_verify_flags off = RULE_OFF)
{
    BOOST_REQUIRE_EQUAL(max_expect.size(), depth);
    const CScript leaf{CScript() << op};
    for (unsigned int pos{0}; pos < depth; ++pos) {
        const bool is_checked{((checked >> pos) & 1) != 0};
        const ScriptError over_on{RunLeaf(OperandStack(depth, pos, OVER_OPERAND), leaf, on)};
        const ScriptError over_off{RunLeaf(OperandStack(depth, pos, OVER_OPERAND), leaf, off)};
        const ScriptError max_on{RunLeaf(OperandStack(depth, pos, MAX_OPERAND), leaf, on)};
        BOOST_TEST_CONTEXT("opcode " << int(op) << " position " << pos << " checked " << is_checked)
        {
            if (is_checked) {
                BOOST_CHECK_EQUAL(over_on, OPERAND_ERR);
            } else {
                BOOST_CHECK_EQUAL(over_on, over_off);
            }
            BOOST_CHECK_EQUAL(max_on, max_expect[pos]);
            BOOST_CHECK(over_off != OPERAND_ERR);
        }
    }
}

//! The mnhregtest chain: genesis and the block flags of its parameters.
struct MnhRegTestSetup : public TestingSetup {
    MnhRegTestSetup()
        : TestingSetup{ChainType::MNHREGTEST} {}
};

} // namespace

BOOST_AUTO_TEST_CASE(operand_rows_stack_ops)
{
    // TOALTSTACK leaves an empty final stack, which tapscript refuses with CLEANSTACK. The exempt moves (#5918) check
    // no operand: DROP, 2DROP, NIP, SWAP, ROT and 2SWAP have mask 0, so an oversized element gives the flag-unset result.
    // NIP keeps the 520-byte element (success).
    CheckOperandRow(OP_TOALTSTACK, 1, 0b1, {SCRIPT_ERR_CLEANSTACK});
    CheckOperandRow(OP_DROP, 1, 0b0, {SCRIPT_ERR_CLEANSTACK});
    CheckOperandRow(OP_2DROP, 2, 0b00, Each(2, SCRIPT_ERR_CLEANSTACK));
    CheckOperandRow(OP_NIP, 2, 0b00, {SCRIPT_ERR_OK, SCRIPT_ERR_OK});
    // Every op below adds items to the stack: the final stack is not one item (CLEANSTACK).
    CheckOperandRow(OP_DUP, 1, 0b1, {SCRIPT_ERR_CLEANSTACK});
    CheckOperandRow(OP_IFDUP, 1, 0b1, {SCRIPT_ERR_CLEANSTACK});
    CheckOperandRow(OP_OVER, 2, 0b10, Each(2, SCRIPT_ERR_CLEANSTACK));
    CheckOperandRow(OP_2DUP, 2, 0b11, Each(2, SCRIPT_ERR_CLEANSTACK));
    CheckOperandRow(OP_3DUP, 3, 0b111, Each(3, SCRIPT_ERR_CLEANSTACK));
    CheckOperandRow(OP_2OVER, 4, 0b1100, Each(4, SCRIPT_ERR_CLEANSTACK));
    CheckOperandRow(OP_SWAP, 2, 0b00, Each(2, SCRIPT_ERR_CLEANSTACK));
    CheckOperandRow(OP_ROT, 3, 0b000, Each(3, SCRIPT_ERR_CLEANSTACK));
    CheckOperandRow(OP_TUCK, 2, 0b11, Each(2, SCRIPT_ERR_CLEANSTACK));
    CheckOperandRow(OP_2SWAP, 4, 0b0000, Each(4, SCRIPT_ERR_CLEANSTACK));
    CheckOperandRow(OP_2ROT, 6, 0b111111, Each(6, SCRIPT_ERR_CLEANSTACK));
}

BOOST_AUTO_TEST_CASE(operand_rows_inspecting_ops)
{
    CheckOperandRow(OP_SIZE, 1, 0b1, {SCRIPT_ERR_CLEANSTACK}); // SIZE pushes the length: two items
    CheckOperandRow(OP_EQUAL, 2, 0b11, Each(2, SCRIPT_ERR_EVAL_FALSE));       // 520 bytes against 0x01: false
    CheckOperandRow(OP_EQUALVERIFY, 2, 0b11, Each(2, SCRIPT_ERR_EQUALVERIFY));
    CheckOperandRow(OP_VERIFY, 1, 0b1, {SCRIPT_ERR_CLEANSTACK});               // truthy, popped: empty final stack
    // Numeric opcodes decode their operands: 520 bytes is over the 4-byte script number limit.
    for (const opcodetype op : {OP_1ADD, OP_1SUB, OP_NEGATE, OP_ABS, OP_NOT, OP_0NOTEQUAL}) {
        CheckOperandRow(op, 1, 0b1, {SCRIPT_ERR_SCRIPTNUM});
    }
    for (const opcodetype op : {OP_ADD, OP_SUB, OP_BOOLAND, OP_BOOLOR, OP_NUMEQUAL, OP_NUMEQUALVERIFY, OP_NUMNOTEQUAL,
                                OP_LESSTHAN, OP_GREATERTHAN, OP_LESSTHANOREQUAL, OP_GREATERTHANOREQUAL, OP_MIN, OP_MAX}) {
        CheckOperandRow(op, 2, 0b11, Each(2, SCRIPT_ERR_SCRIPTNUM));
    }
    CheckOperandRow(OP_WITHIN, 3, 0b111, Each(3, SCRIPT_ERR_SCRIPTNUM));
    // Tapscript MINIMALIF: a condition must be empty or 0x01.
    CheckOperandRow(OP_IF, 1, 0b1, {SCRIPT_ERR_TAPSCRIPT_MINIMALIF});
    CheckOperandRow(OP_NOTIF, 1, 0b1, {SCRIPT_ERR_TAPSCRIPT_MINIMALIF});
}

BOOST_AUTO_TEST_CASE(operand_rows_hash_and_locktime_ops)
{
    // A 520-byte input is hashed: the result is the truthy digest.
    CheckOperandRow(OP_RIPEMD160, 1, 0b1, {SCRIPT_ERR_OK});
    CheckOperandRow(OP_SHA1, 1, 0b1, {SCRIPT_ERR_OK});
    CheckOperandRow(OP_SHA256, 1, 0b1, {SCRIPT_ERR_OK});
    CheckOperandRow(OP_HASH160, 1, 0b1, {SCRIPT_ERR_OK});
    CheckOperandRow(OP_HASH256, 1, 0b1, {SCRIPT_ERR_OK});
    // Locktime operands are at most 5 bytes: 520 bytes is a script number error.
    CheckOperandRow(OP_CHECKLOCKTIMEVERIFY, 1, 0b1, {SCRIPT_ERR_SCRIPTNUM}, LOCKTIME_ON, LOCKTIME_OFF);
    CheckOperandRow(OP_CHECKSEQUENCEVERIFY, 1, 0b1, {SCRIPT_ERR_SCRIPTNUM}, LOCKTIME_ON, LOCKTIME_OFF);
    // Without the locktime flags the opcodes are NOPs: no operand, no check, a 521-byte element is the final stack.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_CHECKLOCKTIMEVERIFY, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_CHECKSEQUENCEVERIFY, RULE_ON), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(operand_rows_signature_ops)
{
    // CHECKSIG: the public key (position 0) is checked; the signature (position 1) is exempt at any size. A 520-byte
    // key of unknown type with a non-empty signature succeeds (upgradable); a 1-byte key is unknown too.
    CheckOperandRow(OP_CHECKSIG, 2, 0b01, {SCRIPT_ERR_OK, SCRIPT_ERR_OK});
    // CHECKSIGVERIFY: the successful check is popped; the final stack is empty (CLEANSTACK).
    CheckOperandRow(OP_CHECKSIGVERIFY, 2, 0b01, Each(2, SCRIPT_ERR_CLEANSTACK));
    // CHECKSIGADD: the public key (0) and the number (1) are checked; the signature (2) is exempt. The number 0x01 + 1.
    CheckOperandRow(OP_CHECKSIGADD, 3, 0b011, {SCRIPT_ERR_OK, SCRIPT_ERR_SCRIPTNUM, SCRIPT_ERR_OK});
}

BOOST_AUTO_TEST_CASE(operand_checksig_cases)
{
    const CScript leaf{CScript() << SlhPubkey(KeyA()) << OP_CHECKSIG};
    const Bytes sig{SignSpend(KeyA(), leaf)};
    BOOST_REQUIRE_EQUAL(sig.size(), slhdsa::SIGNATURE_SIZE);
    // A valid 16,224-byte signature is accepted with the rule on, as with it off.
    BOOST_CHECK_EQUAL(RunLeaf({sig}, leaf, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({sig}, leaf, RULE_OFF), SCRIPT_ERR_OK);
    // 16,225 bytes: the last byte is read as a hash type (0x11 is not a BIP-341 one): the existing Schnorr hash-type error.
    Bytes hash_type_sig{sig};
    hash_type_sig.push_back(0x11);
    BOOST_CHECK_EQUAL(RunLeaf({hash_type_sig}, leaf, RULE_ON), SCRIPT_ERR_SCHNORR_SIG_HASHTYPE);
    BOOST_CHECK_EQUAL(RunLeaf({hash_type_sig}, leaf, RULE_OFF), SCRIPT_ERR_SCHNORR_SIG_HASHTYPE);
    // 16,226 bytes: the existing size error on both sides.
    Bytes long_sig{sig};
    long_sig.push_back(0x11);
    long_sig.push_back(0x11);
    BOOST_CHECK_EQUAL(RunLeaf({long_sig}, leaf, RULE_ON), SCRIPT_ERR_SLHDSA_SIG_SIZE);
    BOOST_CHECK_EQUAL(RunLeaf({long_sig}, leaf, RULE_OFF), SCRIPT_ERR_SLHDSA_SIG_SIZE);
    // Malformed: 16,224 zero bytes are a well-sized signature that does not verify: the existing verification error.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(slhdsa::SIGNATURE_SIZE, 0x00)}, leaf, RULE_ON), SCRIPT_ERR_SLHDSA_SIG);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(slhdsa::SIGNATURE_SIZE, 0x00)}, leaf, RULE_OFF), SCRIPT_ERR_SLHDSA_SIG);
    // A 100-byte signature in a witness of about 200 bytes: the validation weight of the check (16,224) is charged
    // before the size is read, and the budget (50 plus the witness size) is exceeded: the existing weight error.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(100, 0x01)}, leaf, RULE_ON), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(100, 0x01)}, leaf, RULE_OFF), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
    // Empty: CHECKSIG is false.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{}}, leaf, RULE_ON), SCRIPT_ERR_EVAL_FALSE);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{}}, leaf, RULE_OFF), SCRIPT_ERR_EVAL_FALSE);
    // Wrong signature (a valid signature of another key over the same leaf): the existing verification error.
    BOOST_CHECK_EQUAL(RunLeaf({SignSpend(KeyB(), leaf)}, leaf, RULE_ON), SCRIPT_ERR_SLHDSA_SIG);
    // Unknown (upgradable) key with a non-empty signature: success on both sides.
    BOOST_CHECK_EQUAL(RunLeaf({sig}, CScript() << UpgradableKey() << OP_CHECKSIG, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({sig}, CScript() << UpgradableKey() << OP_CHECKSIG, RULE_OFF), SCRIPT_ERR_OK);
    // A 521-byte public key is the new error with the rule on.
    BOOST_CHECK_EQUAL(RunLeaf({sig}, CScript() << Bytes(OVER_OPERAND, 0x01) << OP_CHECKSIG, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({sig}, CScript() << Bytes(OVER_OPERAND, 0x01) << OP_CHECKSIG, RULE_OFF), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(operand_checksigverify_cases)
{
    const CScript leaf{CScript() << SlhPubkey(KeyA()) << OP_CHECKSIGVERIFY << OP_1};
    const Bytes sig{SignSpend(KeyA(), leaf)};
    BOOST_REQUIRE_EQUAL(sig.size(), slhdsa::SIGNATURE_SIZE);
    BOOST_CHECK_EQUAL(RunLeaf({sig}, leaf, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({sig}, leaf, RULE_OFF), SCRIPT_ERR_OK);
    Bytes hash_type_sig{sig};
    hash_type_sig.push_back(0x11);
    BOOST_CHECK_EQUAL(RunLeaf({hash_type_sig}, leaf, RULE_ON), SCRIPT_ERR_SCHNORR_SIG_HASHTYPE);
    Bytes long_sig{sig};
    long_sig.push_back(0x11);
    long_sig.push_back(0x11);
    BOOST_CHECK_EQUAL(RunLeaf({long_sig}, leaf, RULE_ON), SCRIPT_ERR_SLHDSA_SIG_SIZE);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(100, 0x01)}, leaf, RULE_ON), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{}}, leaf, RULE_ON), SCRIPT_ERR_CHECKSIGVERIFY);
    BOOST_CHECK_EQUAL(RunLeaf({SignSpend(KeyB(), leaf)}, leaf, RULE_ON), SCRIPT_ERR_SLHDSA_SIG);
    BOOST_CHECK_EQUAL(RunLeaf({sig}, CScript() << UpgradableKey() << OP_CHECKSIGVERIFY << OP_1, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({sig}, CScript() << Bytes(OVER_OPERAND, 0x01) << OP_CHECKSIGVERIFY << OP_1, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({sig}, CScript() << Bytes(OVER_OPERAND, 0x01) << OP_CHECKSIGVERIFY << OP_1, RULE_OFF), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(operand_checksigadd_cases)
{
    // OP_0 <key> OP_CHECKSIGADD: the number starts at 0 and the signature is the bottom input.
    const CScript leaf{CScript() << OP_0 << SlhPubkey(KeyA()) << OP_CHECKSIGADD};
    const Bytes sig{SignSpend(KeyA(), leaf)};
    BOOST_REQUIRE_EQUAL(sig.size(), slhdsa::SIGNATURE_SIZE);
    BOOST_CHECK_EQUAL(RunLeaf({sig}, leaf, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({sig}, leaf, RULE_OFF), SCRIPT_ERR_OK);
    Bytes hash_type_sig{sig};
    hash_type_sig.push_back(0x11);
    BOOST_CHECK_EQUAL(RunLeaf({hash_type_sig}, leaf, RULE_ON), SCRIPT_ERR_SCHNORR_SIG_HASHTYPE);
    Bytes long_sig{sig};
    long_sig.push_back(0x11);
    long_sig.push_back(0x11);
    BOOST_CHECK_EQUAL(RunLeaf({long_sig}, leaf, RULE_ON), SCRIPT_ERR_SLHDSA_SIG_SIZE);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(100, 0x01)}, leaf, RULE_ON), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
    // Empty signature: the number stays 0, the final stack is false.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{}}, leaf, RULE_ON), SCRIPT_ERR_EVAL_FALSE);
    BOOST_CHECK_EQUAL(RunLeaf({SignSpend(KeyB(), leaf)}, leaf, RULE_ON), SCRIPT_ERR_SLHDSA_SIG);
    // Unknown key: the number is incremented.
    BOOST_CHECK_EQUAL(RunLeaf({sig}, CScript() << OP_0 << UpgradableKey() << OP_CHECKSIGADD, RULE_ON), SCRIPT_ERR_OK);
    // A 521-byte key, and a 521-byte number, are the new error at positions 0 and 1.
    BOOST_CHECK_EQUAL(RunLeaf({sig}, CScript() << OP_0 << Bytes(OVER_OPERAND, 0x01) << OP_CHECKSIGADD, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({sig, Bytes(OVER_OPERAND, 0x01)}, CScript() << SlhPubkey(KeyA()) << OP_CHECKSIGADD, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({sig, Bytes(OVER_OPERAND, 0x01)}, CScript() << SlhPubkey(KeyA()) << OP_CHECKSIGADD, RULE_OFF), SCRIPT_ERR_SCRIPTNUM);
}

BOOST_AUTO_TEST_CASE(operand_pick_and_roll)
{
    // The index is checked before it is decoded: a 521-byte index is the new error, not a numeric one.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{0x01}, Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_PICK, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{0x01}, Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_ROLL, RULE_ON), OPERAND_ERR);
    // Index 0 selects the top: a 521-byte top is refused.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_0 << OP_PICK, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_0 << OP_ROLL, RULE_ON), OPERAND_ERR);
    // Index 1 selects the element below the top: a 521-byte element there is refused.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01), Bytes{0x01}}, CScript() << OP_1 << OP_PICK, RULE_ON), OPERAND_ERR);
    // Index 0 leaves the element below the top unselected: it is not checked, so the result is the flag-unset result.
    const std::vector<Bytes> below{Bytes(OVER_OPERAND, 0x01), Bytes{0x01}};
    BOOST_CHECK_EQUAL(RunLeaf(below, CScript() << OP_0 << OP_PICK, RULE_ON), RunLeaf(below, CScript() << OP_0 << OP_PICK, RULE_OFF));
    // ROLL selects the element at depth n and shifts the n above it: the shifted ones are not operands.
    const std::vector<Bytes> shifted{Bytes{0x01}, Bytes(OVER_OPERAND, 0x01), Bytes{0x01}};
    BOOST_CHECK_EQUAL(RunLeaf(shifted, CScript() << OP_2 << OP_ROLL, RULE_ON), RunLeaf(shifted, CScript() << OP_2 << OP_ROLL, RULE_OFF));
    // PICK checks only the selected element: the shifted-over one stays unchecked as well.
    BOOST_CHECK_EQUAL(RunLeaf(shifted, CScript() << OP_2 << OP_PICK, RULE_ON), RunLeaf(shifted, CScript() << OP_2 << OP_PICK, RULE_OFF));
    // The selected element at depth 2 is the 521-byte one below: refused.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01), Bytes{0x01}, Bytes{0x01}}, CScript() << OP_2 << OP_ROLL, RULE_ON), OPERAND_ERR);
    // An index past the stack is the opcode's own error: the selected element is never read.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_5 << OP_PICK, RULE_ON), SCRIPT_ERR_INVALID_STACK_OPERATION);
}

BOOST_AUTO_TEST_CASE(operand_fromaltstack_unreachable)
{
    // TOALTSTACK checks its element on entry, so nothing over 520 bytes can reach the altstack: the rejection is at TOALTSTACK.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_TOALTSTACK << OP_FROMALTSTACK, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(MAX_OPERAND, 0x01)}, CScript() << OP_TOALTSTACK << OP_FROMALTSTACK, RULE_ON),
                      RunLeaf({Bytes(MAX_OPERAND, 0x01)}, CScript() << OP_TOALTSTACK << OP_FROMALTSTACK, RULE_OFF));
}

BOOST_AUTO_TEST_CASE(operand_unexecuted_branch_and_final_stack)
{
    // An oversized element under a branch that does not run is not an operand: the script succeeds.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_0 << OP_IF << OP_DROP << OP_ENDIF, RULE_ON), SCRIPT_ERR_OK);
    // The final stack is not an executed opcode: a truthy 521-byte top is accepted, as before.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_NOP, RULE_ON), SCRIPT_ERR_OK);
    // CLEANSTACK still applies to the count.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01), Bytes{0x01}}, CScript() << OP_NOP, RULE_ON), SCRIPT_ERR_CLEANSTACK);
}

BOOST_AUTO_TEST_CASE(operand_precedence)
{
    // Underflow is the opcode's own error, not the new one.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_2DROP, RULE_ON), SCRIPT_ERR_INVALID_STACK_OPERATION);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_CHECKSIG, RULE_ON), SCRIPT_ERR_INVALID_STACK_OPERATION);
    // An oversized push (16,385 bytes) is refused before any opcode runs, also in a skipped branch.
    BOOST_CHECK_EQUAL(RunLeaf({}, CScript() << Bytes(16385, 0x01) << OP_DROP, RULE_ON), SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK_EQUAL(RunLeaf({}, CScript() << OP_0 << OP_IF << Bytes(16385, 0x01) << OP_ENDIF, RULE_ON), SCRIPT_ERR_PUSH_SIZE);
    // The initial witness guard (16,384 bytes) comes before the rule.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(16385, 0x01)}, CScript() << OP_DROP, RULE_ON), SCRIPT_ERR_PUSH_SIZE);
    // MINIMALIF: a 521-byte condition is the new error; a non-minimal 2-byte condition is still MINIMALIF.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_IF << OP_ENDIF, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{0x01, 0x00}}, CScript() << OP_IF << OP_ENDIF, RULE_ON), SCRIPT_ERR_TAPSCRIPT_MINIMALIF);
    // Numeric parsing: a 521-byte numeric operand is the new error, not a numeric one.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01), Bytes{0x01}}, CScript() << OP_ADD, RULE_ON), OPERAND_ERR);
    // The P2MR hash-size error: a 521-byte input is the new error on the gated chain.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_SHA256, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_SHA256, RULE_OFF), SCRIPT_ERR_P2MR_HASH_INPUT_SIZE);
    // Numeric boundaries: a 5-byte CLTV operand is parsed, a 6-byte one is a numeric error, and both pass the rule.
    BOOST_CHECK(RunLeaf({Bytes(5, 0x01)}, CScript() << OP_CHECKLOCKTIMEVERIFY, LOCKTIME_ON) != SCRIPT_ERR_SCRIPTNUM);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(6, 0x01)}, CScript() << OP_CHECKLOCKTIMEVERIFY, LOCKTIME_ON), SCRIPT_ERR_SCRIPTNUM);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(5, 0x01)}, CScript() << OP_1ADD, RULE_ON), SCRIPT_ERR_SCRIPTNUM);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(4, 0x01)}, CScript() << OP_1ADD, RULE_ON), SCRIPT_ERR_OK);
    // OP_SUCCESS (80) succeeds before any opcode runs: no operand is checked.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, CScript() << OP_RESERVED, RULE_ON), SCRIPT_ERR_OK);
    // The combined stack limit (1,000 items) comes before the rule.
    BOOST_CHECK_EQUAL(RunLeaf(std::vector<Bytes>(1001, Bytes{0x01}), CScript() << OP_DROP, RULE_ON), SCRIPT_ERR_STACK_SIZE);
}

BOOST_AUTO_TEST_CASE(operand_precedence_checksig)
{
    const CScript leaf{CScript() << SlhPubkey(KeyA()) << OP_CHECKSIG};
    const Bytes sig{SignSpend(KeyA(), leaf)};
    // A 521-byte public key is the new error, before the key, budget and signature checks.
    const CScript big_key{CScript() << Bytes(OVER_OPERAND, 0x01) << OP_CHECKSIG};
    BOOST_CHECK_EQUAL(RunLeaf({sig}, big_key, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{0x01}}, big_key, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{}}, big_key, RULE_ON), OPERAND_ERR);
    // The same key, with the flag unset, is an upgradable key: it succeeds with a non-empty signature (as before).
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{0x01}}, big_key, RULE_OFF), SCRIPT_ERR_OK);
    // A 16,224-byte signature of the wrong key is the existing signature error; it is never the new one.
    BOOST_CHECK_EQUAL(RunLeaf({SignSpend(KeyB(), leaf)}, leaf, RULE_ON), SCRIPT_ERR_SLHDSA_SIG);
}

BOOST_AUTO_TEST_CASE(operand_signature_exempt_and_valid)
{
    // A signature is exempt at any size: the 16,226-byte signature above fails with the existing error on both sides.
    // The preflight of a standard policy refuses an upgradable key with a non-empty signature; consensus accepts it.
    const Bytes unknown_key{UpgradableKey()};
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{0x01}}, CScript() << unknown_key << OP_CHECKSIG, RULE_ON), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(operand_preflight_upgradable_key_unchanged)
{
    // An upgradable 49-byte key with a non-empty signature: consensus accepts it with the rule on and off; the standard
    // policy flag refuses it with the existing reason, identically with the rule on and off. The rule does not change
    // the mempool's reason; the mempool's preflight (PreflightP2MRInputs) is checked by feature_mnh_p2mr_operand_limit.py.
    const CScript leaf{CScript() << UpgradableKey() << OP_CHECKSIG};
    for (const script_verify_flags consensus : {RULE_OFF, RULE_ON}) {
        BOOST_CHECK_EQUAL(RunLeaf({Bytes{0x01}}, leaf, consensus), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(RunLeaf({Bytes{0x01}}, leaf, consensus | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE),
                          SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
    }
}

BOOST_AUTO_TEST_CASE(operand_v1_tapscript_unchanged)
{
    // A tapscript under witness v1 is not P2MR: the rule never applies, and its limits stay at 520 and 521 bytes.
    const CScript dup_leaf{CScript() << OP_DUP << OP_DROP << OP_DROP << OP_1};
    const uint256 leaf_hash{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, dup_leaf)};
    const auto tweak{XOnlyPubKey::NUMS_H.CreateTapTweak(&leaf_hash)};
    BOOST_REQUIRE(tweak.has_value());
    const CScript spk{CScript() << OP_1 << Bytes(tweak->first.begin(), tweak->first.end())};
    for (const script_verify_flags flags : {RULE_OFF, RULE_ON}) {
        const bool rule{(flags & SCRIPT_VERIFY_P2MR_OPERAND_SIZE) != 0};
        for (const size_t size : {MAX_OPERAND, OVER_OPERAND}) {
            CMutableTransaction tx{SpendTx(9)};
            Bytes control{static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | (tweak->second ? 1 : 0))};
            control.insert(control.end(), XOnlyPubKey::NUMS_H.begin(), XOnlyPubKey::NUMS_H.end());
            tx.vin[0].scriptWitness.stack = {Bytes(size, 0x01), Bytes(dup_leaf.begin(), dup_leaf.end()), control};
            const ScriptError err{VerifyWithFlags(tx, spk, flags)};
            BOOST_TEST_CONTEXT("size " << size << " rule " << rule)
            {
                BOOST_CHECK_EQUAL(err, size == MAX_OPERAND ? SCRIPT_ERR_OK : SCRIPT_ERR_PUSH_SIZE);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(operand_miniscript_wrapper_s_moves_a_signature)
{
    // sc:pk_k(A) = OP_SWAP <A> OP_CHECKSIG, W-type: its input is the signature, one below the top; the top is the
    // pass-through. The exempt OP_SWAP (#5918) moves the 16,224-byte signature without a copy, so the satisfaction is
    // accepted with the rule, as without it. OP_ADD stands for the parent.
    const CScript sc_leaf{CScript() << OP_SWAP << SlhPubkey(KeyA()) << OP_CHECKSIG << OP_ADD};
    const Bytes sc_sig{SignSpend(KeyA(), sc_leaf)};
    BOOST_CHECK_EQUAL(RunLeaf({sc_sig, Bytes{}}, sc_leaf, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({sc_sig, Bytes{}}, sc_leaf, RULE_OFF), SCRIPT_ERR_OK);
    // The move-free form, c:pk_k(A) = <A> OP_CHECKSIG (B-type, the same signature and key): accepted with the rule on.
    const CScript c_leaf{CScript() << SlhPubkey(KeyA()) << OP_CHECKSIG};
    const Bytes c_sig{SignSpend(KeyA(), c_leaf)};
    BOOST_CHECK_EQUAL(RunLeaf({c_sig}, c_leaf, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({c_sig}, c_leaf, RULE_OFF), SCRIPT_ERR_OK);
    // Empty signatures: both fail with EVAL_FALSE.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{}, Bytes{}}, sc_leaf, RULE_ON), SCRIPT_ERR_EVAL_FALSE);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{}}, c_leaf, RULE_ON), SCRIPT_ERR_EVAL_FALSE);
}
BOOST_AUTO_TEST_CASE(operand_miniscript_wrapper_s_pk_h_moves_a_signature)
{
    // sc:pk_h(A) = OP_SWAP OP_DUP OP_HASH160 <h> OP_EQUALVERIFY OP_CHECKSIG: the signature is the top (position 0) before
    // the swap; the exempt OP_SWAP moves it without a copy, so the satisfaction is accepted with the rule. Witness bottom to
    // top: the key, then the signature.
    const uint160 h{Hash160(SlhPubkey(KeyA()))};
    const CScript sc_leaf{CScript() << OP_SWAP << OP_DUP << OP_HASH160 << Bytes(h.begin(), h.end()) << OP_EQUALVERIFY << OP_CHECKSIG};
    const Bytes sc_sig{SignSpend(KeyA(), sc_leaf)};
    BOOST_CHECK_EQUAL(RunLeaf({SlhPubkey(KeyA()), sc_sig}, sc_leaf, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({SlhPubkey(KeyA()), sc_sig}, sc_leaf, RULE_OFF), SCRIPT_ERR_OK);
    // The move-free form, c:pk_h(A) = OP_DUP OP_HASH160 <h> OP_EQUALVERIFY OP_CHECKSIG: witness bottom to top is the
    // signature, then the key. The key is checked by DUP and CHECKSIG; the signature is exempt.
    const CScript c_leaf{CScript() << OP_DUP << OP_HASH160 << Bytes(h.begin(), h.end()) << OP_EQUALVERIFY << OP_CHECKSIG};
    const Bytes c_sig{SignSpend(KeyA(), c_leaf)};
    BOOST_CHECK_EQUAL(RunLeaf({c_sig, SlhPubkey(KeyA())}, c_leaf, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({c_sig, SlhPubkey(KeyA())}, c_leaf, RULE_OFF), SCRIPT_ERR_OK);
}
BOOST_AUTO_TEST_CASE(operand_miniscript_wrapper_j_tests_the_top)
{
    // j:c:pk_k(A) = OP_SIZE OP_0NOTEQUAL OP_IF <A> OP_CHECKSIG OP_ENDIF: SIZE takes the size of the top, which is the
    // signature the inner expression consumes, so the 16,224-byte signature is refused.
    const CScript j_leaf{CScript() << OP_SIZE << OP_0NOTEQUAL << OP_IF << SlhPubkey(KeyA()) << OP_CHECKSIG << OP_ENDIF};
    const Bytes j_sig{SignSpend(KeyA(), j_leaf)};
    BOOST_CHECK_EQUAL(RunLeaf({j_sig}, j_leaf, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({j_sig}, j_leaf, RULE_OFF), SCRIPT_ERR_OK);
    // The move-free form is c:pk_k(A) (the test above): the same signature, accepted with the rule on. An empty
    // signature is false in both: the j wrapper leaves the empty input, CHECKSIG pushes false.
    const CScript c_leaf{CScript() << SlhPubkey(KeyA()) << OP_CHECKSIG};
    const Bytes c_sig{SignSpend(KeyA(), c_leaf)};
    BOOST_CHECK_EQUAL(RunLeaf({c_sig}, c_leaf, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{}}, j_leaf, RULE_ON), SCRIPT_ERR_EVAL_FALSE);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{}}, c_leaf, RULE_ON), SCRIPT_ERR_EVAL_FALSE);
    // j:sha256(h): the preimage is the top, and its size is 32 in a valid satisfaction. A 521-byte preimage is refused
    // by SIZE (the rule) where it used to fail at EQUALVERIFY.
    uint256 digest;
    const Bytes preimage(32, 0x01);
    CSHA256().Write(preimage.data(), preimage.size()).Finalize(digest.begin());
    const CScript jh_leaf{CScript() << OP_SIZE << OP_0NOTEQUAL << OP_IF << OP_SIZE << 32 << OP_EQUALVERIFY << OP_SHA256
                                    << Bytes(digest.begin(), digest.end()) << OP_EQUAL << OP_ENDIF};
    BOOST_CHECK_EQUAL(RunLeaf({preimage}, jh_leaf, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, jh_leaf, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, jh_leaf, RULE_OFF), SCRIPT_ERR_EQUALVERIFY);
}

BOOST_AUTO_TEST_CASE(operand_miniscript_wrapper_a_moves_the_passthrough)
{
    // a:c:pk_k(A) = OP_TOALTSTACK <A> OP_CHECKSIG OP_FROMALTSTACK, W-type: the input is the signature, one below the
    // top. TOALTSTACK moves the top, the pass-through, so a valid satisfaction (a small pass-through) is accepted.
    const CScript a_leaf{CScript() << OP_TOALTSTACK << SlhPubkey(KeyA()) << OP_CHECKSIG << OP_FROMALTSTACK << OP_ADD};
    const Bytes sig{SignSpend(KeyA(), a_leaf)};
    BOOST_CHECK_EQUAL(RunLeaf({sig, Bytes{}}, a_leaf, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({sig, Bytes{}}, a_leaf, RULE_OFF), SCRIPT_ERR_OK);
    // A 521-byte pass-through is the TOALTSTACK refusal.
    BOOST_CHECK_EQUAL(RunLeaf({sig, Bytes(OVER_OPERAND, 0x01)}, a_leaf, RULE_ON), OPERAND_ERR);
}

BOOST_AUTO_TEST_CASE(operand_miniscript_thresh_with_s_child_and_multi_a)
{
    // thresh(2, c:pk_k(A), sc:pk_k(B)) = <A> OP_CHECKSIG OP_SWAP <B> OP_CHECKSIG OP_ADD OP_2 OP_EQUAL: the W child's
    // OP_SWAP moves B's signature, an exempt move (#5918), so the satisfaction is accepted with the rule.
    const CScript thresh{CScript() << SlhPubkey(KeyA()) << OP_CHECKSIG << OP_SWAP << SlhPubkey(KeyB()) << OP_CHECKSIG << OP_ADD
                                   << OP_2 << OP_EQUAL};
    const Bytes thresh_a{SignSpend(KeyA(), thresh)};
    const Bytes thresh_b{SignSpend(KeyB(), thresh)};
    BOOST_CHECK_EQUAL(RunLeaf({thresh_b, thresh_a}, thresh, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({thresh_b, thresh_a}, thresh, RULE_OFF), SCRIPT_ERR_OK);
    // The same thresh with OP_DUP on the W child's input (after the swap) copies B's signature: refused with the exact error.
    const CScript thresh_copy{CScript() << SlhPubkey(KeyA()) << OP_CHECKSIG << OP_SWAP << OP_DUP << OP_DROP << SlhPubkey(KeyB())
                                        << OP_CHECKSIG << OP_ADD << OP_2 << OP_EQUAL};
    BOOST_CHECK_EQUAL(RunLeaf({SignSpend(KeyB(), thresh_copy), SignSpend(KeyA(), thresh_copy)}, thresh_copy, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({SignSpend(KeyB(), thresh_copy), SignSpend(KeyA(), thresh_copy)}, thresh_copy, RULE_OFF), SCRIPT_ERR_OK);
    // The move-free form, multi_a(2, A, B) = <A> OP_CHECKSIG <B> OP_CHECKSIGADD OP_2 OP_NUMEQUAL: the signature of B
    // is at the exempt position of CHECKSIGADD. Accepted with the rule, the same policy.
    const CScript multi{CScript() << SlhPubkey(KeyA()) << OP_CHECKSIG << SlhPubkey(KeyB()) << OP_CHECKSIGADD << OP_2 << OP_NUMEQUAL};
    const Bytes multi_a{SignSpend(KeyA(), multi)};
    const Bytes multi_b{SignSpend(KeyB(), multi)};
    BOOST_CHECK_EQUAL(RunLeaf({multi_b, multi_a}, multi, RULE_ON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({multi_b, multi_a}, multi, RULE_OFF), SCRIPT_ERR_OK);
    // One signature short: both fail with EVAL_FALSE.
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{}, thresh_a}, thresh, RULE_ON), SCRIPT_ERR_EVAL_FALSE);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes{}, multi_a}, multi, RULE_ON), SCRIPT_ERR_EVAL_FALSE);
}
//! Exempt moves (#5918). The accepted leaf moves or removes an oversized element with the opcode, then checks a real
//! 16,224-byte SLH-DSA signature with CHECKSIGVERIFY. The copy leaf is the same leaf with OP_DUP OP_DROP on the signature
//! right after the opcode: the rule refuses the copy with the exact error, and without the rule both leaves run the same way.
static void CheckExemptMove(const char* name, const CScript& accept, const std::vector<Bytes>& accept_inputs,
                            const CScript& copy, const std::vector<Bytes>& copy_inputs)
{
    BOOST_TEST_CONTEXT(name)
    {
        BOOST_CHECK_EQUAL(RunLeaf(accept_inputs, accept, RULE_ON), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(RunLeaf(accept_inputs, accept, RULE_OFF), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(RunLeaf(copy_inputs, copy, RULE_ON), OPERAND_ERR);
        BOOST_CHECK_EQUAL(RunLeaf(copy_inputs, copy, RULE_OFF), SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(operand_exempt_moves_accept_and_copy_refused)
{
    const Bytes key{SlhPubkey(KeyA())};
    const Bytes one{0x01};
    const Bytes junk(slhdsa::SIGNATURE_SIZE, 0x01);
    // OP_SWAP: the signature is the top after the swap (witness: signature, 1).
    {
        const CScript accept{CScript() << OP_SWAP << key << OP_CHECKSIGVERIFY};
        const CScript copy{CScript() << OP_SWAP << OP_DUP << OP_DROP << key << OP_CHECKSIGVERIFY};
        CheckExemptMove("OP_SWAP", accept, {SignSpend(KeyA(), accept), one}, copy, {SignSpend(KeyA(), copy), one});
    }
    // OP_ROT: the signature is the bottom of three; after the rotation it is the top.
    {
        const CScript accept{CScript() << OP_ROT << key << OP_CHECKSIGVERIFY << OP_DROP};
        const CScript copy{CScript() << OP_ROT << OP_DUP << OP_DROP << key << OP_CHECKSIGVERIFY << OP_DROP};
        CheckExemptMove("OP_ROT", accept, {SignSpend(KeyA(), accept), one, one}, copy, {SignSpend(KeyA(), copy), one, one});
    }
    // OP_2SWAP: the signature is the bottom of four; after the swap it is second from the top, the key is the top.
    {
        const CScript accept{CScript() << OP_2SWAP << OP_CHECKSIGVERIFY << OP_DROP};
        const CScript copy{CScript() << OP_2SWAP << OP_SWAP << OP_DUP << OP_DROP << OP_SWAP << OP_CHECKSIGVERIFY << OP_DROP};
        CheckExemptMove("OP_2SWAP", accept, {SignSpend(KeyA(), accept), key, one, one}, copy, {SignSpend(KeyA(), copy), key, one, one});
    }
    // OP_NIP: the removed element is a second real signature (KeyB); the signature to check is the top.
    {
        const CScript accept{CScript() << OP_NIP << key << OP_CHECKSIGVERIFY << OP_1};
        const CScript copy{CScript() << OP_NIP << OP_DUP << OP_DROP << key << OP_CHECKSIGVERIFY << OP_1};
        CheckExemptMove("OP_NIP", accept, {SignSpend(KeyB(), accept), SignSpend(KeyA(), accept)}, copy,
                        {SignSpend(KeyB(), copy), SignSpend(KeyA(), copy)});
    }
    // OP_DROP: the dropped element is a real signature (KeyB) on top of the signature to check.
    {
        const CScript accept{CScript() << OP_DROP << key << OP_CHECKSIGVERIFY << OP_1};
        const CScript copy{CScript() << OP_DROP << OP_DUP << OP_DROP << key << OP_CHECKSIGVERIFY << OP_1};
        CheckExemptMove("OP_DROP", accept, {SignSpend(KeyA(), accept), SignSpend(KeyB(), accept)}, copy,
                        {SignSpend(KeyA(), copy), SignSpend(KeyB(), copy)});
    }
    // OP_2DROP: the two dropped elements are on top of the signature to check.
    {
        const CScript accept{CScript() << OP_2DROP << key << OP_CHECKSIGVERIFY << OP_1};
        const CScript copy{CScript() << OP_2DROP << OP_DUP << OP_DROP << key << OP_CHECKSIGVERIFY << OP_1};
        CheckExemptMove("OP_2DROP", accept, {SignSpend(KeyA(), accept), SignSpend(KeyB(), accept), junk}, copy,
                        {SignSpend(KeyA(), copy), SignSpend(KeyB(), copy), junk});
    }
}

BOOST_AUTO_TEST_CASE(operand_copy_opcodes_refused)
{
    // The copying opcodes stay refused with the exact error on the rule chain. Each leaf is valid without the rule.
    const Bytes big(slhdsa::SIGNATURE_SIZE, 0x01);
    const Bytes one{0x01};
    // OP_ROLL with n = 1 selects the element below the top (the signature) and copies it.
    BOOST_CHECK_EQUAL(RunLeaf({big, one, one}, CScript() << OP_ROLL << OP_DROP, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({big, one, one}, CScript() << OP_ROLL << OP_DROP, RULE_OFF), SCRIPT_ERR_OK);
    // OP_2ROT copies the bottom of six (position 5).
    const std::vector<Bytes> six{big, one, one, one, one, one};
    BOOST_CHECK_EQUAL(RunLeaf(six, CScript() << OP_2ROT << OP_DROP << OP_DROP << OP_DROP << OP_DROP << OP_DROP, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf(six, CScript() << OP_2ROT << OP_DROP << OP_DROP << OP_DROP << OP_DROP << OP_DROP, RULE_OFF), SCRIPT_ERR_OK);
    // OP_TUCK copies the top under the element below it: the signature at position 1 is copied.
    BOOST_CHECK_EQUAL(RunLeaf({big, one}, CScript() << OP_TUCK << OP_DROP << OP_DROP, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({big, one}, CScript() << OP_TUCK << OP_DROP << OP_DROP, RULE_OFF), SCRIPT_ERR_OK);
    // OP_TOALTSTACK copies the element to the altstack: refused at TOALTSTACK, and so is the pair.
    BOOST_CHECK_EQUAL(RunLeaf({big}, CScript() << OP_TOALTSTACK, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({big}, CScript() << OP_TOALTSTACK << OP_FROMALTSTACK, RULE_ON), OPERAND_ERR);
    BOOST_CHECK_EQUAL(RunLeaf({big}, CScript() << OP_TOALTSTACK << OP_FROMALTSTACK, RULE_OFF), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(operand_limit_parameter_by_chain)
{
    // The operand limit is set on the Menhir chains that carry it: main, test and mnhregtest. The live mnhdevnet (#5919)
    // and every upstream chain leave it unset.
    BOOST_CHECK(CChainParams::Main()->GetConsensus().p2mr_operand_limit);
    BOOST_CHECK(CChainParams::TestNet()->GetConsensus().p2mr_operand_limit);
    BOOST_CHECK(CChainParams::MnhRegTest()->GetConsensus().p2mr_operand_limit);
    BOOST_CHECK(!CChainParams::SigNet()->GetConsensus().p2mr_operand_limit);
    BOOST_CHECK(!CChainParams::RegTest()->GetConsensus().p2mr_operand_limit);
    BOOST_CHECK(!CChainParams::TestNet4()->GetConsensus().p2mr_operand_limit);
}
BOOST_FIXTURE_TEST_CASE(operand_regtest_gate_named, RegTestingSetup)
{
    // Named chain-gate test on regtest (the chain without the parameter). The P2MR flag is set for the leaf, as it is on
    // a P2MR chain; the block flags of regtest do not carry the operand limit, so a 521-byte copy runs as it did before
    // the rule. The gate-removed mutant (the rule on for every P2MR leaf) fails the first check.
    const CBlockIndex* tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    const script_verify_flags block_flags{GetBlockScriptFlags(*tip, *m_node.chainman)};
    BOOST_REQUIRE(!(block_flags & SCRIPT_VERIFY_P2MR_OPERAND_SIZE));
    const script_verify_flags flags{block_flags | SCRIPT_VERIFY_P2MR};
    const CScript leaf{CScript() << OP_DUP << OP_DROP << OP_DROP << OP_1};
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, leaf, flags), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(OVER_OPERAND, 0x01)}, leaf, flags & ~SCRIPT_VERIFY_P2MR_OPERAND_SIZE), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(RunLeaf({Bytes(MAX_OPERAND, 0x01)}, leaf, flags), SCRIPT_ERR_OK);
}

BOOST_FIXTURE_TEST_CASE(operand_signer_refuses_copy_witness_on_mnhregtest, MnhRegTestSetup)
{
    // The signer checks the witness of an input it cannot sign with the flags of its options (the final VerifyScript
    // of SignTransaction). The witness is a copy-based leaf with a valid 16,224-byte signature: refused with the operand
    // limit, accepted without it.
    BOOST_REQUIRE(Params().GetConsensus().p2mr_operand_limit);
    const CScript copy_leaf{CScript() << OP_DUP << OP_DROP << SlhPubkey(KeyA()) << OP_CHECKSIGVERIFY << OP_1};
    CMutableTransaction tx{SpendTx(7)};
    tx.vin[0].scriptWitness.stack = {SignSpend(KeyA(), copy_leaf), Bytes(copy_leaf.begin(), copy_leaf.end()), Bytes{CONTROL_P2MR}};
    const std::map<COutPoint, Coin> coins{{tx.vin[0].prevout, Coin{CTxOut{SPEND_AMOUNT, P2MROutput(LeafHash(copy_leaf))}, 1, false}}};
    const FlatSigningProvider keystore; // holds no key: nothing is signed, the witness is only checked
    CMutableTransaction refused{tx};
    std::map<int, bilingual_str> errors;
    BOOST_CHECK(!SignTransaction(refused, &keystore, coins, {.p2mr = true, .p2mr_operand_limit = true}, errors));
    BOOST_REQUIRE(errors.contains(0));
    BOOST_CHECK_EQUAL(errors.at(0).original, ScriptErrorString(OPERAND_ERR));
    CMutableTransaction accepted{tx};
    std::map<int, bilingual_str> errors_off;
    BOOST_CHECK(SignTransaction(accepted, &keystore, coins, {.p2mr = true}, errors_off));
    BOOST_CHECK(errors_off.empty());
}

BOOST_FIXTURE_TEST_CASE(operand_psbt_verification_on_mnhregtest, MnhRegTestSetup)
{
    // PSBTInputSignedAndVerified checks a final witness with the chain's flags (psbt.cpp). On mnhregtest a copy of a
    // 16,224-byte signature is refused, and the same signature moved by OP_SWAP (exempt, #5918) is accepted.
    BOOST_REQUIRE(Params().GetConsensus().p2mr_operand_limit);
    const auto verifies = [](const CScript& leaf, const std::vector<Bytes>& inputs) {
        CMutableTransaction tx{SpendTx(7)};
        PartiallySignedTransaction psbt{tx};
        const CScript spk{P2MROutput(LeafHash(leaf))};
        psbt.inputs[0].witness_utxo = CTxOut(SPEND_AMOUNT, spk);
        std::vector<Bytes> stack{inputs};
        stack.emplace_back(leaf.begin(), leaf.end());
        stack.push_back(Bytes{CONTROL_P2MR});
        psbt.inputs[0].final_script_witness.stack = std::move(stack);
        PrecomputedTransactionData txdata;
        txdata.Init(CTransaction{tx}, {CTxOut(SPEND_AMOUNT, spk)}, /*force=*/true);
        return PSBTInputSignedAndVerified(psbt, 0, &txdata);
    };
    const CScript copy{CScript() << OP_DUP << OP_DROP << SlhPubkey(KeyA()) << OP_CHECKSIGVERIFY << OP_1};
    BOOST_CHECK(!verifies(copy, {SignSpend(KeyA(), copy)}));
    const CScript move{CScript() << OP_SWAP << SlhPubkey(KeyA()) << OP_CHECKSIGVERIFY};
    BOOST_CHECK(verifies(move, {SignSpend(KeyA(), move), Bytes{0x01}}));
}

BOOST_FIXTURE_TEST_CASE(operand_limit_block_flags_regtest, RegTestingSetup)
{
    // Block validation takes the flag from the parameter: on regtest it stays unset.
    const CBlockIndex* tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    BOOST_CHECK(!(GetBlockScriptFlags(*tip, *m_node.chainman) & SCRIPT_VERIFY_P2MR_OPERAND_SIZE));
}

BOOST_FIXTURE_TEST_CASE(operand_limit_block_flags_mnhregtest, MnhRegTestSetup)
{
    // The genesis block of mnhregtest carries the flag, so every block of the chain is checked with it.
    const CBlockIndex* tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
    BOOST_CHECK(GetBlockScriptFlags(*tip, *m_node.chainman) & SCRIPT_VERIFY_P2MR_OPERAND_SIZE);
    BOOST_CHECK(GetBlockScriptFlags(*tip, *m_node.chainman) & SCRIPT_VERIFY_P2MR);
}

BOOST_AUTO_TEST_SUITE_END()

// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/slhdsa.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/fuzz/fuzz.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <span>
#include <vector>

// P2MR script-path fuzz target (MNH-21). Builds a P2MR output and a spending witness from the
// input and runs VerifyScript with the Menhir flags and with the upstream (no SCRIPT_VERIFY_P2MR)
// flags. Input layout, all integers big endian:
//
//   mode (1 byte):
//     0x01: raw leaf script (else the single-key template of the key below)
//     0x02: raw signature bytes (else a signature derived with the in-tree signer)
//     0x04: annex present
//     0x08: raw 32-byte root for the scriptPubKey (else the root is computed from the leaf and
//           the control path, so the commitment always matches)
//     0x10: control first byte = leaf version with bit 0 clear (else leaf version | 1)
//   leaf_version (1 byte) || control node count m (1 byte, so 0, 1, 128 and 129 are all one byte
//   away) || key seed (72 bytes, zero-padded) || control node bytes (32*m, zero-padded)
//   [annex: len (1 byte) || bytes]                          (mode 0x04)
//   [leaf: len (2 bytes) || bytes]                          (mode 0x01)
//   extra stack items: count (1 byte, mod 5) || count * (len (2 bytes) || bytes)
//   signature (mode 0x02): len (2 bytes) || bytes
//   signature (derived): mutation (1 byte, mod 5):
//     0: SIGHASH_DEFAULT signature (16,224 bytes)
//     1: signature over the next byte as hash type, byte appended (16,225 bytes)
//     2: SIGHASH_DEFAULT signature with one byte flipped at (2 bytes) % len
//     3: SIGHASH_DEFAULT signature truncated to (2 bytes) % (len + 1)
//     4: empty signature
//
// The derived signature signs the BIP-341 message of the spend with the deterministic mode of the
// tree (slhdsa::Sign with empty addrnd), so valid spends are reachable for every control shape.
//
// Asserts:
// - determinism: the same input twice gives the same result and the same ScriptError, under both
//   flag sets;
// - every successful spend under the Menhir flags has a control block of exactly 1 + 32m bytes
//   with 0 <= m <= 128 (the control block the interpreter used, annex rules applied);
// - when the executed leaf is the known SLH-DSA key template and the signature is a nonempty
//   16,225-byte one: success implies the appended hash type is one of 0x01, 0x02, 0x03, 0x81,
//   0x82, 0x83, and an explicit 0x00 byte fails.
// Success through an unknown leaf version, an unknown key type or a leaf with no signature check
// is valid consensus behaviour and not an assertion failure.
namespace {

using Bytes = std::vector<uint8_t>;

constexpr CAmount SPEND_AMOUNT{1000};
constexpr unsigned char ALG_SLHDSA{0x01};
constexpr unsigned char LEAF_VERSION_P2MR{0xc0};

constexpr script_verify_flags MENHIR_FLAGS{script_verify_flags{SCRIPT_VERIFY_P2SH} | SCRIPT_VERIFY_WITNESS |
                                          SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_NULLDUMMY | SCRIPT_VERIFY_P2MR};
//! MNH-91 (#5918): the operand limit is a refusal only; with it, the same spend is accepted only if MENHIR_FLAGS accepts it.
constexpr script_verify_flags MENHIR_OPERAND_FLAGS{MENHIR_FLAGS | SCRIPT_VERIFY_P2MR_OPERAND_SIZE};
constexpr script_verify_flags UPSTREAM_FLAGS{script_verify_flags{SCRIPT_VERIFY_P2SH} | SCRIPT_VERIFY_WITNESS |
                                             SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_NULLDUMMY};

//! The fixed transaction every spend of this target makes: one input, one output.
CMutableTransaction SpendTx()
{
    CMutableTransaction tx;
    tx.version = 2;
    uint256 prev;
    prev.begin()[0] = 0x4d; // 'M'
    tx.vin.emplace_back(COutPoint(Txid::FromUint256(prev), 0));
    tx.vout.emplace_back(SPEND_AMOUNT - 100, CScript() << OP_TRUE);
    return tx;
}

//! Folds the leaf hash with the control path; no bound on the node count (the bound is under test).
uint256 RootFromPath(std::span<const uint8_t> control, const uint256& leaf_hash)
{
    uint256 k{leaf_hash};
    for (size_t i{1}; i + 32 <= control.size(); i += 32) {
        k = ComputeTapbranchHash(k, control.subspan(i, 32));
    }
    return k;
}

uint256 Sighash(const CTransaction& tx, const CScript& spk, const uint256& leaf_hash, uint8_t hash_type,
                const Bytes& annex)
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
    if (!SignatureHashSchnorr(msg, execdata, tx, 0, hash_type, SigVersion::TAPSCRIPT, txdata,
                              MissingDataBehavior::FAIL)) {
        // An out-of-set hash type has no message; sign the DEFAULT one so the appended byte is
        // the only difference the interpreter sees.
        // SIGHASH_DEFAULT is valid in every tapscript, so this second signing cannot fail: asserted.
        [[maybe_unused]] const bool signed_default{SignatureHashSchnorr(
            msg, execdata, tx, 0, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL)};
        assert(signed_default);
    }
    return msg;
}

struct RunResult {
    bool ok;
    ScriptError err;
};

RunResult Run(const CMutableTransaction& tx, const CScript& spk, const CScriptWitness& witness,
              script_verify_flags flags)
{
    const CTransaction txc{tx};
    PrecomputedTransactionData txdata;
    txdata.Init(txc, {CTxOut(SPEND_AMOUNT, spk)});
    const GenericTransactionSignatureChecker<CTransaction> checker{&txc, 0, SPEND_AMOUNT, txdata,
                                                                   MissingDataBehavior::FAIL};
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    const bool ok{VerifyScript(CScript{}, spk, &witness, flags, checker, &err)};
    assert(ok == (err == SCRIPT_ERR_OK));
    return {ok, err};
}

} // namespace

FUZZ_TARGET(p2mr_script)
{
    std::span<const uint8_t> rest{buffer};
    const auto take = [&rest](size_t n) {
        n = std::min(n, rest.size());
        const auto out{rest.first(n)};
        rest = rest.subspan(n);
        return out;
    };
    const auto take_u16be = [&take](uint16_t fallback) {
        const auto b{take(2)};
        if (b.size() < 2) return fallback;
        return static_cast<uint16_t>((b[0] << 8) | b[1]);
    };

    const auto mode_field{take(1)};
    const uint8_t mode{mode_field.empty() ? uint8_t{0} : mode_field[0]};
    const bool raw_leaf{(mode & 0x01) != 0};
    const bool raw_sig{(mode & 0x02) != 0};
    const bool has_annex{(mode & 0x04) != 0};
    const bool raw_root{(mode & 0x08) != 0};
    const bool control_bit_clear{(mode & 0x10) != 0};

    const auto leaf_version_field{take(1)};
    const uint8_t leaf_version{leaf_version_field.empty() ? LEAF_VERSION_P2MR : leaf_version_field[0]};
    const auto node_count_field{take(1)};
    const size_t node_count{node_count_field.empty() ? size_t{0} : node_count_field[0]};

    std::array<uint8_t, slhdsa::SEED_SIZE> key_seed{};
    const auto key_field{take(key_seed.size())};
    std::copy(key_field.begin(), key_field.end(), key_seed.begin());
    std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> sk{};
    std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> pk{};
    slhdsa::KeyGen(key_seed, sk, pk);

    Bytes control;
    control.reserve(1 + 32 * node_count);
    control.push_back(control_bit_clear ? leaf_version : static_cast<uint8_t>(leaf_version | 1));
    const auto node_bytes{take(32 * node_count)};
    control.insert(control.end(), node_bytes.begin(), node_bytes.end());
    control.resize(1 + 32 * node_count, 0x00);

    Bytes annex;
    if (has_annex) {
        const auto annex_len_field{take(1)};
        const size_t annex_len{annex_len_field.empty() ? size_t{0} : annex_len_field[0]};
        const auto annex_bytes{take(annex_len)};
        annex.assign(annex_bytes.begin(), annex_bytes.end());
    }

    const uint8_t control_first_byte{control[0]};
    const uint8_t executed_leaf_version{static_cast<uint8_t>(control_first_byte & TAPROOT_LEAF_MASK)};

    Bytes leaf;
    if (raw_leaf) {
        const uint16_t leaf_len{take_u16be(0)};
        const auto leaf_bytes{take(leaf_len)};
        leaf.assign(leaf_bytes.begin(), leaf_bytes.end());
    } else {
        Bytes template_key{ALG_SLHDSA};
        template_key.insert(template_key.end(), pk.begin(), pk.end());
        const CScript template_leaf{CScript() << template_key << OP_CHECKSIG};
        leaf.assign(template_leaf.begin(), template_leaf.end());
    }

    std::vector<Bytes> extra_items;
    const auto extra_count_field{take(1)};
    const size_t extra_count{(extra_count_field.empty() ? size_t{0} : extra_count_field[0]) % 5};
    for (size_t i = 0; i < extra_count; ++i) {
        const uint16_t len{take_u16be(0)};
        const auto item{take(len)};
        extra_items.emplace_back(item.begin(), item.end());
    }

    // The output the spend pays to: the computed root commits to the leaf and the control path,
    // so the commitment check passes and the script itself is what decides.
    const uint256 leaf_hash{ComputeTapleafHash(executed_leaf_version, CScript(leaf.begin(), leaf.end()))};
    uint256 root;
    if (raw_root) {
        const auto root_bytes{take(32)};
        std::copy(root_bytes.begin(), root_bytes.end(), root.begin());
    } else {
        root = RootFromPath(control, leaf_hash);
    }
    const CScript spk{CScript() << OP_2 << Bytes(root.begin(), root.end())};

    Bytes sig;
    if (raw_sig) {
        const uint16_t sig_len{take_u16be(0)};
        const auto sig_bytes{take(sig_len)};
        sig.assign(sig_bytes.begin(), sig_bytes.end());
    } else {
        const auto mutation_field{take(1)};
        const uint8_t mutation{static_cast<uint8_t>((mutation_field.empty() ? uint8_t{0} : mutation_field[0]) % 5)};
        uint8_t sig_hash_type_byte{SIGHASH_DEFAULT};
        if (mutation == 1) {
            const auto hash_type_field{take(1)};
            sig_hash_type_byte = hash_type_field.empty() ? SIGHASH_ALL : hash_type_field[0];
        }
        const CMutableTransaction tx_for_msg{SpendTx()};
        const uint256 msg{Sighash(CTransaction{tx_for_msg}, spk, leaf_hash,
                                 mutation == 1 ? sig_hash_type_byte : SIGHASH_DEFAULT, annex)};
        const Bytes message(msg.begin(), msg.end());
        std::array<uint8_t, slhdsa::SIGNATURE_SIZE> raw{};
        const std::span<const uint8_t> no_addrnd{};
        if (slhdsa::Sign(message, {}, sk, no_addrnd, raw)) {
            sig.assign(raw.begin(), raw.end());
        }
        // An if/else chain, not a switch: the closing brace of a braced case gets its own
        // (always zero) coverage region.
        if (mutation == 1) {
            sig.push_back(sig_hash_type_byte);
        } else if (mutation == 2) {
            const size_t pos{take_u16be(0) % std::max<size_t>(sig.size(), 1)};
            if (!sig.empty()) sig[pos] ^= 0xff;
        } else if (mutation == 3) {
            if (!sig.empty()) sig.resize(take_u16be(0) % (sig.size() + 1));
        } else if (mutation == 4) {
            sig.clear();
        }
    }

    CMutableTransaction tx{SpendTx()};
    std::vector<Bytes> stack{extra_items.begin(), extra_items.end()};
    stack.push_back(sig);
    stack.push_back(leaf);
    stack.push_back(control);
    if (has_annex) stack.push_back(annex);
    CScriptWitness witness;
    witness.stack = std::move(stack);
    tx.vin[0].scriptWitness = witness;

    // The control block the interpreter uses: the annex is dropped only when it is non-empty and
    // starts with the annex tag; otherwise the last element is taken as the control block.
    const bool annex_dropped{has_annex && !annex.empty() && annex[0] == ANNEX_TAG};
    const Bytes& used_control{annex_dropped || !has_annex ? control : annex};

    const RunResult menhir{Run(tx, spk, witness, MENHIR_FLAGS)};
    const RunResult menhir_again{Run(tx, spk, witness, MENHIR_FLAGS)};
    assert(menhir.ok == menhir_again.ok && menhir.err == menhir_again.err);
    const RunResult upstream{Run(tx, spk, witness, UPSTREAM_FLAGS)};
    const RunResult upstream_again{Run(tx, spk, witness, UPSTREAM_FLAGS)};
    assert(upstream.ok == upstream_again.ok && upstream.err == upstream_again.err);
    const RunResult operand{Run(tx, spk, witness, MENHIR_OPERAND_FLAGS)};
    assert(!operand.ok || menhir.ok);
    assert(operand.ok || operand.err != SCRIPT_ERR_OK);

    if (menhir.ok) {
        // A successful P2MR spend proves a well-formed control block: exactly 1 + 32m bytes,
        // 0 <= m <= 128.
        assert(used_control.size() >= 1 && used_control.size() <= 1 + 32 * 128 &&
               (used_control.size() - 1) % 32 == 0);
    }

    // Known SLH-DSA key check with a nonempty 16,225-byte signature: the appended byte decides.
    const bool known_key_sig_check{!raw_leaf && executed_leaf_version == LEAF_VERSION_P2MR &&
                                   (annex_dropped || !has_annex) && sig.size() == slhdsa::SIGNATURE_SIZE + 1};
    if (known_key_sig_check) {
        const uint8_t appended{sig.back()};
        if (menhir.ok) {
            assert(appended == 0x01 || appended == 0x02 || appended == 0x03 || appended == 0x81 ||
                   appended == 0x82 || appended == 0x83);
        }
        if (appended == 0x00) assert(!menhir.ok);
    }
}

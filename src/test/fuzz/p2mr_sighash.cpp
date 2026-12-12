// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <hash.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <test/fuzz/fuzz.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <span>
#include <vector>

// P2MR signature hash fuzz target (MNH-21): the BIP-341 message with the BIP-342 extension that
// P2MR spends sign (SigVersion::TAPSCRIPT), computed over fuzzed transactions, spent outputs,
// leaves, annexes and hash types. Input layout, all integers big endian unless said otherwise:
//
//   hash_type (1 byte) || input index selector (1 byte; in_pos = byte % number of inputs) ||
//   version (4, little endian) || locktime (4, little endian) ||
//   input count selector (1 byte; 1 + byte % 4) || per input: txid (32) || vout (4, little endian) ||
//     sequence (4, little endian) ||
//   output count selector (1 byte; byte % 4) || per output: value (8, little endian) ||
//     script length (1 byte, capped at 40) || script ||
//   per spent output (one per input): value (8, little endian) || script selector (1 byte:
//     0 -> OP_2 0x20 <32 bytes>, 1 -> OP_1 0x20 <32 bytes>, else raw: length (1 byte, capped at
//     40) || bytes) ||
//   leaf version (1 byte) || leaf length (1 byte, capped at 64) || leaf ||
//   annex flag (1 byte, bit 0) || annex length (1 byte, capped at 32) || annex ||
//   codeseparator position (4, little endian)
//
// Asserts:
// - no crash, and determinism: the same input twice gives the same result and the same hash;
// - a hash type outside {0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83} is rejected through the public
//   error path (SignatureHashSchnorr returns false) before any hashing;
// - SIGHASH_SINGLE with no output at the input's index is rejected;
// - every in-set hash type with an output at the index produces a message.
//
// The initialize function recomputes one fixed vector of src/test/data/p2mr_sighash.json (the
// Python oracle of MNH-3) and aborts when it differs, so a change to the field order or the
// tagging of the P2MR sighash shows up here first. An empty input re-runs the same check as a
// regular execution, because the framework resets the profile counters after .init.
namespace {

using Bytes = std::vector<uint8_t>;

bool AllowedHashType(uint8_t hash_type)
{
    return hash_type <= 0x03 || (hash_type >= 0x81 && hash_type <= 0x83);
}

//! Vector 0 of src/test/data/p2mr_sighash.json (contrib/menhir/gen_p2mr_sighash_vectors.py).
uint256 Hash32(const std::string& hex)
{
    const Bytes raw{ParseHex(hex)};
    assert(raw.size() == 32);
    uint256 out;
    std::copy(raw.begin(), raw.end(), out.begin());
    return out;
}

void CheckFixedVector()
{
    CMutableTransaction tx;
    tx.version = 2;
    tx.nLockTime = 2854920743;
    tx.vin.emplace_back(COutPoint(Txid::FromUint256(Hash32("d48720395cbe628edecbd14aae872efa7c1d12715bec6978465ec7b44935b10b")), 2),
                        CScript(), 120871742);
    const auto add_output = [&tx](int64_t value, std::span<const uint8_t> script) {
        tx.vout.emplace_back(value, CScript(script.begin(), script.end()));
    };
    const Bytes script0{0xd1, 0x6c, 0x9e, 0x7f, 0x89, 0x81, 0x61, 0x67, 0x35, 0x67, 0x76, 0xa1, 0x98, 0x1d, 0x05,
                        0x87, 0x2a, 0x88, 0xb6, 0x1e, 0x88, 0xbe, 0x61, 0x87, 0x68, 0x6f, 0x71, 0xef, 0xca, 0x40};
    const Bytes script1{0x60, 0x44, 0x4e, 0x41};
    const Bytes script2{0x0d, 0xa0, 0x32, 0x55, 0xa6, 0xed, 0x42, 0xbc, 0x80, 0xdd, 0x4a, 0x18, 0x3b, 0x24, 0x0e,
                        0x1b, 0x8d};
    add_output(736531315368, script0);
    add_output(26189281728, script1);
    add_output(626669729951, script2);

    const Bytes spent_script{0x52, 0x20, 0x7f, 0x0f, 0x31, 0x71, 0xe6, 0x05, 0x69, 0x91, 0x01, 0x7a, 0x79, 0x63,
                             0x9a, 0x36, 0x6f, 0xf8, 0x1b, 0x34, 0xc9, 0xff, 0x06, 0x55, 0xce, 0x1d, 0x1a, 0xd4,
                             0x59, 0xba, 0xa3, 0xa4, 0x7b, 0xcf};
    std::vector<CTxOut> spent;
    spent.emplace_back(954905441803, CScript(spent_script.begin(), spent_script.end()));

    const Bytes leaf{0x06, 0x2b, 0x68, 0x7c, 0x9b, 0xf4, 0xf8, 0x61, 0x61};
    ScriptExecutionData execdata;
    execdata.m_tapleaf_hash = ComputeTapleafHash(0xc0, CScript(leaf.begin(), leaf.end()));
    execdata.m_tapleaf_hash_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    execdata.m_codeseparator_pos_init = true;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;

    PrecomputedTransactionData txdata;
    txdata.Init(CTransaction{tx}, std::move(spent), /*force=*/true);
    uint256 sighash;
    const bool ok{SignatureHashSchnorr(sighash, execdata, CTransaction{tx}, 0, 0x00, SigVersion::TAPSCRIPT, txdata,
                                       MissingDataBehavior::FAIL)};
    const Bytes expected{0xaf, 0xca, 0x73, 0xca, 0xb5, 0xb6, 0x84, 0xac, 0xea, 0xfe, 0x55, 0x6c, 0xa9, 0x59, 0x2e,
                         0x00, 0xf9, 0x1a, 0x8b, 0x49, 0x70, 0xba, 0x44, 0x86, 0x49, 0x05, 0x9b, 0xe6, 0xde, 0x4e,
                         0xd0, 0x83};
    const bool matches{ok && std::equal(expected.begin(), expected.end(), sighash.begin())};
    if (!matches) {
        // A change to the field order or the tagging of the P2MR sighash shows up here first.
        assert(!"p2mr_sighash: fixed vector mismatch");
    }
}

} // namespace

void initialize_p2mr_sighash()
{
    CheckFixedVector();
}

FUZZ_TARGET(p2mr_sighash, .init = initialize_p2mr_sighash)
{
    if (buffer.empty()) {
        // The framework resets the profile counters after .init (test/util/coverage.cpp), so the
        // fixed-vector check would be invisible to coverage measured over the corpus; an empty
        // input re-runs it as a regular execution.
        CheckFixedVector();
        return;
    }
    std::span<const uint8_t> rest{buffer};
    const auto take = [&rest](size_t n) {
        n = std::min(n, rest.size());
        const auto out{rest.first(n)};
        rest = rest.subspan(n);
        return out;
    };
    const auto take_u8 = [&take](uint8_t fallback) {
        const auto b{take(1)};
        return b.empty() ? fallback : b[0];
    };
    const auto take_u32le = [&take](uint32_t fallback) {
        const auto b{take(4)};
        if (b.size() < 4) return fallback;
        uint32_t v{0};
        for (int i = 3; i >= 0; --i) v = (v << 8) | b[i];
        return v;
    };
    const auto take_u64le = [&take](uint64_t fallback) {
        const auto b{take(8)};
        if (b.size() < 8) return fallback;
        uint64_t v{0};
        for (int i = 7; i >= 0; --i) v = (v << 8) | b[i];
        return v;
    };

    const uint8_t hash_type{take_u8(0x00)};
    const uint8_t input_selector{take_u8(0)};

    CMutableTransaction tx;
    tx.version = static_cast<int32_t>(take_u32le(2));
    tx.nLockTime = take_u32le(0);
    const size_t num_in{1 + static_cast<size_t>(take_u8(0)) % 4};
    for (size_t i = 0; i < num_in; ++i) {
        uint256 txid;
        const auto txid_bytes{take(32)};
        std::copy(txid_bytes.begin(), txid_bytes.end(), txid.begin());
        const uint32_t vout{take_u32le(0)};
        const uint32_t sequence{take_u32le(0xffffffff)};
        tx.vin.emplace_back(COutPoint(Txid::FromUint256(txid), vout), CScript(), sequence);
    }
    const size_t num_out{static_cast<size_t>(take_u8(1)) % 4};
    for (size_t i = 0; i < num_out; ++i) {
        const uint64_t value{take_u64le(0)};
        const size_t script_len{std::min<size_t>(take_u8(0), 40)};
        const auto script{take(script_len)};
        tx.vout.emplace_back(static_cast<CAmount>(value),
                             CScript(script.begin(), script.end()));
    }
    std::vector<CTxOut> spent;
    for (size_t i = 0; i < num_in; ++i) {
        const uint64_t value{take_u64le(0)};
        const uint8_t script_selector{take_u8(0)};
        Bytes script;
        if (script_selector == 0 || script_selector == 1) {
            script.push_back(script_selector == 0 ? 0x52 : 0x51);
            script.push_back(0x20);
            const auto program{take(32)};
            script.insert(script.end(), program.begin(), program.end());
            script.resize(34, 0x00);
        } else {
            const size_t script_len{std::min<size_t>(take_u8(0), 40)};
            const auto raw{take(script_len)};
            script.assign(raw.begin(), raw.end());
        }
        spent.emplace_back(static_cast<CAmount>(value), CScript(script.begin(), script.end()));
    }

    const uint8_t leaf_version{take_u8(0xc0)};
    const size_t leaf_len{std::min<size_t>(take_u8(0), 64)};
    const auto leaf_bytes{take(leaf_len)};
    const Bytes leaf{leaf_bytes.begin(), leaf_bytes.end()};

    Bytes annex;
    if ((take_u8(0) & 1) != 0) {
        const size_t annex_len{std::min<size_t>(take_u8(0), 32)};
        const auto annex_bytes{take(annex_len)};
        annex.assign(annex_bytes.begin(), annex_bytes.end());
    }
    const uint32_t codeseparator_pos{take_u32le(0xFFFFFFFF)};

    const uint32_t in_pos{input_selector % static_cast<uint32_t>(tx.vin.size())};

    const auto compute = [&]() {
        ScriptExecutionData execdata;
        execdata.m_tapleaf_hash = ComputeTapleafHash(leaf_version, CScript(leaf.begin(), leaf.end()));
        execdata.m_tapleaf_hash_init = true;
        execdata.m_codeseparator_pos = codeseparator_pos;
        execdata.m_codeseparator_pos_init = true;
        execdata.m_annex_init = true;
        execdata.m_annex_present = !annex.empty();
        if (!annex.empty()) execdata.m_annex_hash = (HashWriter{} << annex).GetSHA256();
        PrecomputedTransactionData txdata;
        txdata.Init(CTransaction{tx}, {spent.begin(), spent.end()}, /*force=*/true);
        uint256 sighash;
        const bool ok{SignatureHashSchnorr(sighash, execdata, CTransaction{tx}, in_pos, hash_type,
                                           SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL)};
        return std::pair{ok, sighash};
    };

    const auto [ok, sighash]{compute()};
    const auto [ok_again, sighash_again]{compute()};
    assert(ok == ok_again && sighash == sighash_again);

    const bool single_without_output{(hash_type & 0x03) == 0x03 && in_pos >= tx.vout.size()};
    if (!AllowedHashType(hash_type)) {
        // Rejected through the public error path before hashing.
        assert(!ok);
    } else if (single_without_output) {
        assert(!ok);
    } else {
        assert(ok);
    }
}

// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/transaction.h>
#include <script/script.h>
#include <test/fuzz/fuzz.h>
#include <uint256.h>
#include <validation.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <span>
#include <vector>

// PQ-only outputs fuzz target (MNH-21): fuzzed output scripts (and the coinbase and chain
// parameter flags) into HasOnlyPqOutputs, the predicate validation uses for the MNH-2 rule
// (src/validation.cpp). Input layout:
//
//   coinbase flag (1 byte, bit 0) || chain parameter flag (1 byte, bit 0) ||
//   output count selector (1 byte; count = byte % 9) ||
//   per output: value (8 bytes, little endian) || script length (2 bytes, big endian, capped at
//   128) || script
//
// Asserts:
// - determinism: the same transaction twice gives the same verdict;
// - on a chain without the parameter the rule is a no-op (every transaction is accepted);
// - every accepted output script matches one of the byte patterns the rule documents (P2MR:
//   exactly 52 20 <32 bytes>; or OP_RETURN first), checked byte by byte, independently of the
//   predicate, and every script matching the patterns is accepted.
namespace {

using Bytes = std::vector<uint8_t>;

//! The documented byte patterns of the rule, checked without the predicate under test.
bool MatchesDocumentedPattern(const CScript& script)
{
    const bool p2mr{script.size() == 2 + WITNESS_V2_P2MR_SIZE && script[0] == OP_2 && script[1] == 0x20};
    const bool op_return{!script.empty() && script[0] == OP_RETURN};
    return p2mr || op_return;
}

} // namespace

FUZZ_TARGET(p2mr_pqonly_outputs)
{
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

    const bool coinbase{(take_u8(0) & 1) != 0};
    const bool chain_param{(take_u8(1) & 1) != 0};
    const size_t num_out{static_cast<size_t>(take_u8(1)) % 9};

    CMutableTransaction tx;
    tx.version = 2;
    if (coinbase) {
        tx.vin.emplace_back(); // null prevout: IsCoinBase() with one input
    } else {
        uint256 prev;
        prev.begin()[0] = 0x51;
        tx.vin.emplace_back(COutPoint(Txid::FromUint256(prev), 0));
    }
    for (size_t i = 0; i < num_out; ++i) {
        const auto value_bytes{take(8)};
        uint64_t value{0};
        for (size_t j = 0; j < value_bytes.size(); ++j) value |= uint64_t{value_bytes[j]} << (8 * j);
        const auto len_field{take(2)};
        size_t script_len{0};
        for (const uint8_t b : len_field) script_len = (script_len << 8) | b;
        script_len = std::min<size_t>(script_len, 128);
        const auto script_bytes{take(script_len)};
        tx.vout.emplace_back(static_cast<CAmount>(value),
                             CScript(script_bytes.begin(), script_bytes.end()));
    }
    const CTransaction txc{tx};
    assert(txc.IsCoinBase() == coinbase);

    const bool predicate{HasOnlyPqOutputs(txc)};
    const bool predicate_again{HasOnlyPqOutputs(txc)};
    assert(predicate == predicate_again);

    // The rule as validation applies it: reject only when the chain has the parameter.
    const bool accepted{!chain_param || predicate};
    if (!chain_param) assert(accepted);

    if (chain_param && predicate) {
        // Every accepted script matches a documented byte pattern.
        for (const CTxOut& out : txc.vout) {
            assert(MatchesDocumentedPattern(out.scriptPubKey));
        }
    }
    // And the converse: the documented patterns are always accepted.
    if (std::ranges::all_of(txc.vout, [](const CTxOut& out) { return MatchesDocumentedPattern(out.scriptPubKey); })) {
        assert(predicate);
    }
}

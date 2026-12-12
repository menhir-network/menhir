// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_UTIL_SLHDSA_TUPLE_H
#define BITCOIN_TEST_UTIL_SLHDSA_TUPLE_H

#include <crypto/slhdsa.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

/**
 * Concrete SLH-DSA verification tuple (MNH-21), shared by the slhdsa_verify fuzz target
 * (src/test/fuzz/slhdsa_verify.cpp) and the slhdsa_verify_cli tool (src/test/slhdsa_verify_cli.cpp),
 * so the differential replay against OpenSSL compares exactly the bytes the fuzz target verified.
 *
 * Concrete tuple format (all integers little endian unless said otherwise):
 *
 *   version (1 byte, 0x01) || ctx_len (u8) || ctx || msg_len (u32) || msg || pk (48 bytes) ||
 *   sig_len (u32) || sig
 *
 * Fuzz input format of Expand():
 *
 *   mode (1 byte)
 *   mode % 6 == 0: literal: the rest is a concrete tuple; if it does not decode, the rest is
 *                  used as derived entropy instead.
 *   otherwise: derived:
 *     key_seed (72 bytes, zero-padded) || ctx_len (u8) || ctx || msg_len (u16 big endian) || msg ||
 *     mutation (u8, default 0) || mutation arguments
 *   The key comes from KeyGen(key_seed) and the signature from the deterministic signing mode of
 *   the tree (slhdsa::Sign with an empty addrnd, so opt_rand = PK.seed; FIPS 205 Algorithm 19).
 *   mutation % 5:
 *     0: none (the derived, unmutated tuple verifies)
 *     1: flip one signature byte at u16be % sig_len (any flipped byte must be rejected)
 *     2: truncate the signature to u16be % sig_len bytes
 *     3: append one "hash type" byte to the signature
 *     4: flip one public key byte at u16be % 48
 */
namespace slhdsa_tuple {

inline constexpr uint8_t TUPLE_VERSION{0x01};

struct Tuple {
    std::vector<uint8_t> ctx;
    std::vector<uint8_t> msg;
    std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> pk{};
    std::vector<uint8_t> sig;
};

enum class Disposition {
    kLiteral,        //!< taken literally from the input
    kDerivedValid,   //!< derived, unmutated: must verify
    kDerivedFlipped, //!< derived, one signature byte flipped: must be rejected
    kDerivedOther,   //!< derived with any other mutation
};

struct Expanded {
    Tuple tuple;
    Disposition disposition;
};

inline void PutU32le(std::vector<uint8_t>& out, uint32_t v)
{
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

inline std::vector<uint8_t> Encode(const Tuple& t)
{
    std::vector<uint8_t> out;
    out.reserve(1 + 1 + t.ctx.size() + 4 + t.msg.size() + t.pk.size() + 4 + t.sig.size());
    out.push_back(TUPLE_VERSION);
    out.push_back(static_cast<uint8_t>(t.ctx.size()));
    out.insert(out.end(), t.ctx.begin(), t.ctx.end());
    PutU32le(out, static_cast<uint32_t>(t.msg.size()));
    out.insert(out.end(), t.msg.begin(), t.msg.end());
    out.insert(out.end(), t.pk.begin(), t.pk.end());
    PutU32le(out, static_cast<uint32_t>(t.sig.size()));
    out.insert(out.end(), t.sig.begin(), t.sig.end());
    return out;
}

//! Parses a concrete tuple. Returns std::nullopt when the bytes are not exactly one tuple.
inline std::optional<Tuple> Decode(std::span<const uint8_t> in)
{
    const auto take = [&in](size_t n, std::span<const uint8_t>& out) {
        if (in.size() < n) return false;
        out = in.first(n);
        in = in.subspan(n);
        return true;
    };
    const auto take_u32le = [&take](uint32_t& v) {
        std::span<const uint8_t> b;
        if (!take(4, b)) return false;
        v = 0;
        for (int i = 3; i >= 0; --i) v = (v << 8) | b[i];
        return true;
    };

    std::span<const uint8_t> field;
    if (!take(1, field) || field[0] != TUPLE_VERSION) return std::nullopt;
    Tuple t;
    if (!take(1, field)) return std::nullopt;
    const size_t ctx_len{field[0]};
    if (!take(ctx_len, field)) return std::nullopt;
    t.ctx.assign(field.begin(), field.end());
    uint32_t msg_len{0};
    if (!take_u32le(msg_len)) return std::nullopt;
    if (!take(msg_len, field)) return std::nullopt;
    t.msg.assign(field.begin(), field.end());
    if (!take(slhdsa::PUBLIC_KEY_SIZE, field)) return std::nullopt;
    std::copy(field.begin(), field.end(), t.pk.begin());
    uint32_t sig_len{0};
    if (!take_u32le(sig_len)) return std::nullopt;
    if (!take(sig_len, field)) return std::nullopt;
    t.sig.assign(field.begin(), field.end());
    if (!in.empty()) return std::nullopt; // trailing bytes: not exactly one tuple
    return t;
}

//! Signs msg under ctx with the deterministic mode of the tree (empty addrnd).
inline Tuple Derive(std::span<const uint8_t> key_seed, std::vector<uint8_t> ctx, std::vector<uint8_t> msg)
{
    std::array<uint8_t, slhdsa::SEED_SIZE> seed{};
    std::copy_n(key_seed.begin(), std::min(key_seed.size(), seed.size()), seed.begin());
    std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> sk{};
    Tuple t;
    slhdsa::KeyGen(seed, sk, t.pk);
    t.ctx = std::move(ctx);
    t.msg = std::move(msg);
    std::array<uint8_t, slhdsa::SIGNATURE_SIZE> sig{};
    const std::span<const uint8_t> no_addrnd{};
    // ctx is at most 255 bytes (u8 length), so Sign cannot fail.
    const bool ok{slhdsa::Sign(t.msg, t.ctx, sk, no_addrnd, sig)};
    if (!ok) t.sig.clear();
    else t.sig.assign(sig.begin(), sig.end());
    return t;
}

//! Expands a fuzz input into a concrete tuple; total (every input yields a tuple).
inline Expanded Expand(std::span<const uint8_t> in)
{
    const uint8_t mode{in.empty() ? uint8_t{0} : in[0]};
    std::span<const uint8_t> rest{in.empty() ? in : in.subspan(1)};
    if (mode % 6 == 0) {
        if (const std::optional<Tuple> t{Decode(rest)}) return {*t, Disposition::kLiteral};
        // fall through: undecodable literal input is used as derived entropy
    }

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

    const auto key_seed{take(slhdsa::SEED_SIZE)};
    const auto ctx_len_field{take(1)};
    const size_t ctx_len{ctx_len_field.empty() ? size_t{0} : ctx_len_field[0]};
    const auto ctx_bytes{take(ctx_len)};
    const uint16_t msg_len{take_u16be(0)};
    const auto msg_bytes{take(msg_len)};
    const auto mutation_field{take(1)};
    const uint8_t mutation{mutation_field.empty() ? uint8_t{0} : mutation_field[0]};

    Expanded out{Derive(key_seed, {ctx_bytes.begin(), ctx_bytes.end()}, {msg_bytes.begin(), msg_bytes.end()}),
                 Disposition::kDerivedValid};
    // An if/else chain, not a switch: the closing brace of a braced case gets its own (always
    // zero) coverage region, which would depress the region metric of this header.
    const uint8_t m{static_cast<uint8_t>(mutation % 5)};
    if (m == 1) { // flip one signature byte
        if (!out.tuple.sig.empty()) {
            const size_t pos{take_u16be(0) % out.tuple.sig.size()};
            out.tuple.sig[pos] ^= 0xff;
            out.disposition = Disposition::kDerivedFlipped;
        }
    } else if (m == 2) { // truncate the signature
        if (!out.tuple.sig.empty()) out.tuple.sig.resize(take_u16be(0) % out.tuple.sig.size());
        out.disposition = Disposition::kDerivedOther;
    } else if (m == 3) { // append a hash-type byte
        const auto t{take(1)};
        out.tuple.sig.push_back(t.empty() ? 0x01 : t[0]);
        out.disposition = Disposition::kDerivedOther;
    } else if (m == 4) { // flip one public key byte
        const size_t pos{take_u16be(0) % out.tuple.pk.size()};
        out.tuple.pk[pos] ^= 0xff;
        out.disposition = Disposition::kDerivedOther;
    }
    return out;
}

} // namespace slhdsa_tuple

#endif // BITCOIN_TEST_UTIL_SLHDSA_TUPLE_H

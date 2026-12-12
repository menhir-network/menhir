// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa_count_cli (MNH-61): the compressions of SLH-DSA-SHA2-192s key generation and signing, one CSV row per
// (operation, sample, part, kind, family), on stdout. Built only with -DBUILD_MNH_TOOLS=ON -DMENHIR_SLHDSA_COUNT=ON.
//
//   slhdsa_count_cli <keygens> <signatures>
//
// Rows: op,sample,part,kind,family,executed,idle (idle is given for family sha256 only). After each signature, one
// row per hypertree layer: sign,<sample>,DIGIT,L<layer>,-,<sum of its WOTS+ digits>,0.
// Keys and messages come from SHA-256 of fixed labels and indices, so every run prints the same rows.
// Every signature is verified after its count is read, and the tool exits 1 if one does not verify.
// Numbers are parsed and printed with ToIntegral and tinyformat, which do not depend on the locale.

#ifndef MENHIR_SLHDSA_COUNT
#error "slhdsa_count_cli needs -DMENHIR_SLHDSA_COUNT=ON (cmake)"
#endif

#include <crypto/sha256.h>
#include <crypto/sha256_multi.h>
#include <crypto/slhdsa.h>
#include <crypto/slhdsa_count.h>
#include <tinyformat.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>
#include <span>
#include <string_view>

namespace {

constexpr const char* PART_NAMES[slhdsa_count::NUM_PARTS]{"FORS", "HT", "MSG", "SEED"};
constexpr const char* KIND_NAMES[slhdsa_count::NUM_KINDS]{"PRF", "FGEN", "FLEAF", "FSIGN", "FVER",
                                                          "H",   "T",    "PRFMSG", "HMSG", "SEEDBLOCK"};
constexpr const char* FAMILY_NAMES[slhdsa_count::NUM_FAMILIES]{"sha256", "sha512"};

/** SHA-256 of label, then the 32-bit index and a byte tag, big endian: a distinct 32-byte value per sample. */
std::array<unsigned char, 32> Derive(std::string_view label, uint32_t index, unsigned char tag)
{
    CSHA256 hasher;
    hasher.Write(reinterpret_cast<const unsigned char*>(label.data()), label.size());
    const std::array<unsigned char, 5> suffix{static_cast<unsigned char>(index >> 24),
                                              static_cast<unsigned char>(index >> 16),
                                              static_cast<unsigned char>(index >> 8),
                                              static_cast<unsigned char>(index), tag};
    hasher.Write(suffix.data(), suffix.size());
    std::array<unsigned char, 32> out{};
    hasher.Finalize(out.data());
    return out;
}

std::array<unsigned char, slhdsa::SEED_SIZE> SeedFor(std::string_view label, uint32_t index)
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    for (unsigned char part = 0; part < 3; ++part) {
        const auto d{Derive(label, index, part)};
        std::copy_n(d.begin(), slhdsa::SEED_SIZE / 3, seed.begin() + part * (slhdsa::SEED_SIZE / 3));
    }
    return seed;
}

void PrintRows(std::string_view op, uint32_t sample)
{
    for (size_t f = 0; f < slhdsa_count::NUM_FAMILIES; ++f) {
        for (size_t p = 0; p < slhdsa_count::NUM_PARTS; ++p) {
            for (size_t k = 0; k < slhdsa_count::NUM_KINDS; ++k) {
                const uint64_t executed{slhdsa_count::g_counters.executed[f][p][k]};
                const uint64_t idle{f == 0 ? slhdsa_count::g_counters.idle[p][k] : 0};
                tfm::format(std::cout, "%s,%d,%s,%s,%s,%d,%d\n", op, sample, PART_NAMES[p], KIND_NAMES[k],
                            FAMILY_NAMES[f], executed, idle);
            }
        }
    }
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 3) {
        tfm::format(std::cerr, "usage: %s <keygens> <signatures>\n", argv[0]);
        return 2;
    }
    const std::optional<uint32_t> keygens{ToIntegral<uint32_t>(argv[1])};
    const std::optional<uint32_t> signatures{ToIntegral<uint32_t>(argv[2])};
    if (!keygens || !signatures) {
        tfm::format(std::cerr, "ERROR: the counts must be unsigned integers that fit in 32 bits\n");
        return 2;
    }

    std::cout << "op,sample,part,kind,family,executed,idle\n";
    for (uint32_t i = 0; i < *keygens; ++i) {
        const auto seed{SeedFor("slhdsa keygen seed", i)};
        std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk{};
        std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk{};
        slhdsa_count::Reset();
        slhdsa::KeyGen(seed, sk, pk);
        PrintRows("keygen", i);
    }

    // One key pair signs every message; the layer digit sums depend on it and on each message.
    const auto key_seed{SeedFor("slhdsa signing key", 0)};
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk{};
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk{};
    slhdsa::KeyGen(key_seed, sk, pk);
    for (uint32_t i = 0; i < *signatures; ++i) {
        const auto message{Derive("slhdsa message", i, 0)};
        std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig{};
        slhdsa_count::Reset();
        if (!slhdsa::Sign(message, {}, sk, {}, sig)) {
            tfm::format(std::cerr, "ERROR: signing failed for sample %d\n", i);
            return 1;
        }
        PrintRows("sign", i);
        for (size_t layer = 0; layer < 7; ++layer) {
            tfm::format(std::cout, "sign,%d,DIGIT,L%d,-,%d,0\n", i, layer, slhdsa_count::g_counters.digit_sum[layer]);
        }
        if (!slhdsa::Verify(message, {}, sig, pk)) {
            tfm::format(std::cerr, "ERROR: signature %d does not verify\n", i);
            return 1;
        }
    }
    return 0;
}

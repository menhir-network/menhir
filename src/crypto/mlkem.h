// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#ifndef BITCOIN_CRYPTO_MLKEM_H
#define BITCOIN_CRYPTO_MLKEM_H

#include <cstddef>
#include <span>

namespace mlkem
{
/** FIPS 203 parameter set (Table 2): rank k, and the compression widths du and dv of the ciphertext vector u and of v.
 *  Both sets use eta1 = eta2 = 2. */
struct Params768 {
    static constexpr unsigned K{3}, DU{10}, DV{4};
};
struct Params1024 {
    static constexpr unsigned K{4}, DU{11}, DV{5};
};

/** ML-KEM with parameter set P. The sizes follow from P: encapsulation key 384k + 32, decapsulation key 768k + 96,
 *  ciphertext 32 (du k + dv), shared secret 32 bytes. */
template <typename P>
class Kem
{
public:
    static constexpr size_t PUBLIC_KEY_SIZE{384 * P::K + 32};
    static constexpr size_t SECRET_KEY_SIZE{768 * P::K + 96};
    static constexpr size_t CIPHERTEXT_SIZE{32 * (P::DU * P::K + P::DV)};

    // FIPS 203 input checks, including length and key canonicality/hash checks (sections 7.2 and 7.3).
    static bool CheckPublicKey(std::span<const unsigned char> ek);
    static bool CheckSecretKey(std::span<const unsigned char> dk);

    // Internal deterministic operations; callers supply independent random d, z and m.
    static void KeyGen(std::span<const unsigned char, 32> d, std::span<const unsigned char, 32> z,
                       std::span<unsigned char, PUBLIC_KEY_SIZE> ek, std::span<unsigned char, SECRET_KEY_SIZE> dk);
    static bool Encaps(std::span<const unsigned char, PUBLIC_KEY_SIZE> ek, std::span<const unsigned char, 32> m,
                       std::span<unsigned char, CIPHERTEXT_SIZE> c, std::span<unsigned char, 32> k);
    // Returns false without writing k for invalid lengths or a failed key check.
    // A valid-length but invalid ciphertext produces an implicit-rejection secret.
    static bool Decaps(std::span<const unsigned char> dk, std::span<const unsigned char> c,
                       std::span<unsigned char, 32> k);
};

/** ML-KEM-768 is kept for agility; the Menhir transport uses ML-KEM-1024 (ADR 0006). */
using MLKEM768 = Kem<Params768>;
using MLKEM1024 = Kem<Params1024>;
} // namespace mlkem

#endif // BITCOIN_CRYPTO_MLKEM_H

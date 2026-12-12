// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_SLHDSA_H
#define BITCOIN_CRYPTO_SLHDSA_H

#include <cstddef>
#include <span>

/**
 * SLH-DSA-SHA2-192s (FIPS 205): the only parameter set of Menhir.
 * n = 24, h = 63, d = 7, h' = 9, a = 14, k = 17, lg_w = 4, m = 39.
 */
namespace slhdsa {
/** SK.seed || SK.prf || PK.seed, 24 bytes each. */
inline constexpr size_t SEED_SIZE = 72;
/** PK.seed || PK.root. */
inline constexpr size_t PUBLIC_KEY_SIZE = 48;
/** SK.seed || SK.prf || PK.seed || PK.root. */
inline constexpr size_t SECRET_KEY_SIZE = 96;
inline constexpr size_t SIGNATURE_SIZE = 16224;
/** Size of opt_rand when it is not empty. */
inline constexpr size_t ADDRND_SIZE = 24;
/** Largest context of the pure interface. */
inline constexpr size_t MAX_CONTEXT_SIZE = 255;

/** FIPS 205 Algorithm 18 (slh_keygen_internal). */
void KeyGen(std::span<const unsigned char, SEED_SIZE> seed,
            std::span<unsigned char, SECRET_KEY_SIZE> sk, std::span<unsigned char, PUBLIC_KEY_SIZE> pk);

/**
 * FIPS 205 Algorithm 19 (slh_sign_internal).
 * addrnd: empty means deterministic (opt_rand = PK.seed); otherwise exactly ADDRND_SIZE bytes.
 * Returns false, leaving sig unspecified, if addrnd has any other size.
 */
bool SignInternal(std::span<const unsigned char> msg, std::span<const unsigned char, SECRET_KEY_SIZE> sk,
                  std::span<const unsigned char> addrnd, std::span<unsigned char, SIGNATURE_SIZE> sig);

/** FIPS 205 Algorithm 20 (slh_verify_internal). Any sig size other than SIGNATURE_SIZE returns false. */
bool VerifyInternal(std::span<const unsigned char> msg, std::span<const unsigned char> sig,
                    std::span<const unsigned char, PUBLIC_KEY_SIZE> pk);

/**
 * FIPS 205 Algorithms 22 and 24 (pure slh_sign / slh_verify).
 * ctx longer than MAX_CONTEXT_SIZE returns false.
 */
bool Sign(std::span<const unsigned char> msg, std::span<const unsigned char> ctx,
          std::span<const unsigned char, SECRET_KEY_SIZE> sk, std::span<const unsigned char> addrnd,
          std::span<unsigned char, SIGNATURE_SIZE> sig);

bool Verify(std::span<const unsigned char> msg, std::span<const unsigned char> ctx,
            std::span<const unsigned char> sig, std::span<const unsigned char, PUBLIC_KEY_SIZE> pk);
} // namespace slhdsa

#endif // BITCOIN_CRYPTO_SLHDSA_H

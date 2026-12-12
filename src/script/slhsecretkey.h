// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_SLHSECRETKEY_H
#define BITCOIN_SCRIPT_SLHSECRETKEY_H

#include <crypto/slhdsa.h>
#include <support/allocators/secure.h>
#include <support/cleanse.h>

#include <array>
#include <optional>
#include <span>


/**
 * SLH-DSA-SHA2-192s secret key (96 bytes) in locked memory. The block comes from the locked pool through
 * secure_allocator, so it is cleansed when freed, as CKey does for EC secrets (MNH-52).
 *
 * An empty key holds no block. Copies allocate their own block; a moved-from key is empty.
 */
class SLHSecretKey
{
    secure_unique_ptr<std::array<unsigned char, slhdsa::SECRET_KEY_SIZE>> m_data;

public:
    SLHSecretKey() = default;
    SLHSecretKey(const SLHSecretKey& other);
    SLHSecretKey& operator=(const SLHSecretKey& other);
    SLHSecretKey(SLHSecretKey&& other) noexcept = default;
    SLHSecretKey& operator=(SLHSecretKey&& other) noexcept;
    ~SLHSecretKey() = default;

    /** A key holding exactly the 96 bytes of `bytes`; nullopt for any other length. */
    static std::optional<SLHSecretKey> FromBytes(std::span<const unsigned char> bytes);

    /**
     * KeyGen (FIPS 205 Algorithm 18) writing the secret straight into a secure block, so the secret never exists
     * outside locked memory. The public key is written to `pubkey`.
     */
    static SLHSecretKey Generate(std::span<const unsigned char, slhdsa::SEED_SIZE> seed,
                                 std::span<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pubkey);

    bool IsValid() const { return m_data != nullptr; }

    /** Equal when both are empty or both hold the same 96 bytes; the bytes are compared without an early exit. */
    bool operator==(const SLHSecretKey& other) const;

    /** Read-only view of the 96 secret bytes. Asserts IsValid(). */
    std::span<const unsigned char, slhdsa::SECRET_KEY_SIZE> Span() const;
};

#endif // BITCOIN_SCRIPT_SLHSECRETKEY_H

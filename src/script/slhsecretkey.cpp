// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/slhsecretkey.h>

#include <util/check.h>

#include <algorithm>
#include <utility>

SLHSecretKey::SLHSecretKey(const SLHSecretKey& other)
{
    if (other.IsValid()) {
        m_data = make_secure_unique<std::array<unsigned char, slhdsa::SECRET_KEY_SIZE>>(*other.m_data);
    }
}

SLHSecretKey& SLHSecretKey::operator=(const SLHSecretKey& other)
{
    if (this == &other) return *this;
    if (other.IsValid()) {
        // The old block, if any, is freed (and cleansed) by the move assignment below.
        m_data = make_secure_unique<std::array<unsigned char, slhdsa::SECRET_KEY_SIZE>>(*other.m_data);
    } else {
        m_data.reset();
    }
    return *this;
}

SLHSecretKey& SLHSecretKey::operator=(SLHSecretKey&& other) noexcept
{
    if (this != &other) m_data = std::move(other.m_data);
    return *this;
}

std::optional<SLHSecretKey> SLHSecretKey::FromBytes(std::span<const unsigned char> bytes)
{
    if (bytes.size() != slhdsa::SECRET_KEY_SIZE) return std::nullopt;
    SLHSecretKey key;
    key.m_data = make_secure_unique<std::array<unsigned char, slhdsa::SECRET_KEY_SIZE>>();
    std::ranges::copy(bytes, key.m_data->begin());
    return std::optional<SLHSecretKey>(std::move(key));
}

SLHSecretKey SLHSecretKey::Generate(std::span<const unsigned char, slhdsa::SEED_SIZE> seed,
                                    std::span<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pubkey)
{
    SLHSecretKey key;
    key.m_data = make_secure_unique<std::array<unsigned char, slhdsa::SECRET_KEY_SIZE>>();
    slhdsa::KeyGen(seed, *key.m_data, pubkey);
    return key;
}

std::span<const unsigned char, slhdsa::SECRET_KEY_SIZE> SLHSecretKey::Span() const
{
    Assert(IsValid());
    return *m_data;
}

bool SLHSecretKey::operator==(const SLHSecretKey& other) const
{
    if (IsValid() != other.IsValid()) return false;
    if (!IsValid()) return true;
    unsigned char diff{0};
    for (size_t i{0}; i < slhdsa::SECRET_KEY_SIZE; ++i) diff |= (*m_data)[i] ^ (*other.m_data)[i];
    return diff == 0;
}

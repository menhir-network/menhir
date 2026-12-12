// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_SHA3_H
#define BITCOIN_CRYPTO_SHA3_H

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <span>

//! The Keccak-f[1600] transform.
void KeccakF(uint64_t (&st)[25]);

class SHA3_256
{
private:
    uint64_t m_state[25] = {0};
    unsigned char m_buffer[8];
    unsigned m_bufsize = 0;
    unsigned m_pos = 0;

    //! Sponge rate in bits.
    static constexpr unsigned RATE_BITS = 1088;

    //! Sponge rate expressed as a multiple of the buffer size.
    static constexpr unsigned RATE_BUFFERS = RATE_BITS / (8 * sizeof(m_buffer));

    static_assert(RATE_BITS % (8 * sizeof(m_buffer)) == 0, "Rate must be a multiple of 8 bytes");

public:
    static constexpr size_t OUTPUT_SIZE = 32;

    SHA3_256() = default;
    SHA3_256& Write(std::span<const unsigned char> data);
    SHA3_256& Finalize(std::span<unsigned char> output);
    SHA3_256& Reset();
};

/** Incremental Keccak sponge for SHAKE and SHA3-512. */
class KeccakSponge
{
    uint64_t m_state[25]{};
    size_t m_pos{0};
    size_t m_rate;
    unsigned char m_domain;
    bool m_squeezing{false};
public:
    explicit KeccakSponge(size_t rate, unsigned char domain) : m_rate(rate), m_domain(domain) {}
    void Write(std::span<const unsigned char> data);
    void Squeeze(std::span<unsigned char> out);
    void Reset();
};
class SHAKE128
{
    KeccakSponge m_sponge{168, 0x1f};
public:
    SHAKE128& Write(std::span<const unsigned char> data) { m_sponge.Write(data); return *this; }
    SHAKE128& Squeeze(std::span<unsigned char> out) { m_sponge.Squeeze(out); return *this; }
    SHAKE128& Reset() { m_sponge.Reset(); return *this; }
};
class SHAKE256
{
    KeccakSponge m_sponge{136, 0x1f};
public:
    SHAKE256& Write(std::span<const unsigned char> data) { m_sponge.Write(data); return *this; }
    SHAKE256& Squeeze(std::span<unsigned char> out) { m_sponge.Squeeze(out); return *this; }
    SHAKE256& Reset() { m_sponge.Reset(); return *this; }
};
class SHA3_512
{
    KeccakSponge m_sponge{72, 0x06};
public:
    static constexpr size_t OUTPUT_SIZE = 64;
    SHA3_512& Write(std::span<const unsigned char> data) { m_sponge.Write(data); return *this; }
    SHA3_512& Finalize(std::span<unsigned char> out) { assert(out.size() == OUTPUT_SIZE); m_sponge.Squeeze(out); return *this; }
    SHA3_512& Reset() { m_sponge.Reset(); return *this; }
};

#endif // BITCOIN_CRYPTO_SHA3_H

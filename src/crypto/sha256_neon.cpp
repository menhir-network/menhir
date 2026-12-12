// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Four-lane SHA-256 compression in NEON vector elements (MNH-27, ADR 0012): element k of every vector belongs to block k.
// Needs no SHA-256 instructions, so it serves arm64 CPUs without them; the CPUs with them use sha256_arm_shani::Transform4.

#include <cstddef>
#include <cstdint>

#if defined(__aarch64__) && defined(__ARM_NEON)

#include <arm_neon.h>

namespace sha256_neon {
namespace {

alignas(16) constexpr uint32_t K[64] = {
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
};

inline uint32_t BigEndian32(const unsigned char* p)
{
    return (uint32_t{p[0]} << 24) | (uint32_t{p[1]} << 16) | (uint32_t{p[2]} << 8) | uint32_t{p[3]};
}

/** Rotate right by R within each 32-bit element: the shift-right-insert form takes two instructions. */
template <int R>
inline uint32x4_t Ror(uint32x4_t x)
{
    return vsriq_n_u32(vshlq_n_u32(x, 32 - R), x, R);
}

inline uint32x4_t BigSigma0(uint32x4_t a) { return veorq_u32(veorq_u32(Ror<2>(a), Ror<13>(a)), Ror<22>(a)); }
inline uint32x4_t BigSigma1(uint32x4_t e) { return veorq_u32(veorq_u32(Ror<6>(e), Ror<11>(e)), Ror<25>(e)); }
inline uint32x4_t SmallSigma0(uint32x4_t w) { return veorq_u32(veorq_u32(Ror<7>(w), Ror<18>(w)), vshrq_n_u32(w, 3)); }
inline uint32x4_t SmallSigma1(uint32x4_t w) { return veorq_u32(veorq_u32(Ror<17>(w), Ror<19>(w)), vshrq_n_u32(w, 10)); }

} // namespace

void Compress4(const uint32_t state[8], const unsigned char* const blocks[4], uint32_t out[4][8])
{
    // Words of the four blocks, gathered by element: w[t][k] is word t of block k, big endian.
    uint32_t w[16][4];
    for (size_t k = 0; k < 4; ++k) {
        for (size_t t = 0; t < 16; ++t) w[t][k] = BigEndian32(blocks[k] + 4 * t);
    }
    uint32x4_t W[64];
    for (size_t t = 0; t < 16; ++t) W[t] = vld1q_u32(w[t]);
    for (size_t t = 16; t < 64; ++t) {
        W[t] = vaddq_u32(vaddq_u32(SmallSigma1(W[t - 2]), W[t - 7]), vaddq_u32(SmallSigma0(W[t - 15]), W[t - 16]));
    }

    uint32x4_t a = vdupq_n_u32(state[0]), b = vdupq_n_u32(state[1]), c = vdupq_n_u32(state[2]), d = vdupq_n_u32(state[3]);
    uint32x4_t e = vdupq_n_u32(state[4]), f = vdupq_n_u32(state[5]), g = vdupq_n_u32(state[6]), h = vdupq_n_u32(state[7]);
    const uint32x4_t start[8] = {a, b, c, d, e, f, g, h};
    for (size_t t = 0; t < 64; ++t) {
        // Ch(e, f, g) and Maj(a, b, c) as bit selects: where e is set take f, else g; Maj takes c where a and b differ, else a.
        const uint32x4_t t1 = vaddq_u32(vaddq_u32(vaddq_u32(h, BigSigma1(e)), vbslq_u32(e, f, g)),
                                        vaddq_u32(vdupq_n_u32(K[t]), W[t]));
        const uint32x4_t t2 = vaddq_u32(BigSigma0(a), vbslq_u32(veorq_u32(a, b), c, a));
        h = g;
        g = f;
        f = e;
        e = vaddq_u32(d, t1);
        d = c;
        c = b;
        b = a;
        a = vaddq_u32(t1, t2);
    }
    const uint32x4_t result[8] = {vaddq_u32(a, start[0]), vaddq_u32(b, start[1]), vaddq_u32(c, start[2]), vaddq_u32(d, start[3]),
                                  vaddq_u32(e, start[4]), vaddq_u32(f, start[5]), vaddq_u32(g, start[6]), vaddq_u32(h, start[7])};
    uint32_t lanes[8][4];
    for (size_t i = 0; i < 8; ++i) vst1q_u32(lanes[i], result[i]);
    for (size_t k = 0; k < 4; ++k) {
        for (size_t i = 0; i < 8; ++i) out[k][i] = lanes[i][k];
    }
}

} // namespace sha256_neon

#endif // __aarch64__ && __ARM_NEON

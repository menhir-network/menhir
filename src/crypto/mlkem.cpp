// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#include <crypto/mlkem.h>
#include <crypto/sha3.h>
#include <support/cleanse.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <utility>

namespace mlkem
{
namespace
{
constexpr unsigned Q = 3329;
using B32 = std::array<unsigned char, 32>;
using B64 = std::array<unsigned char, 64>;
using Poly = std::array<unsigned, 256>;
template <unsigned K>
using Vec = std::array<Poly, K>;
template <unsigned K>
using Mat = std::array<Vec<K>, K>;
// All callers bound x below 2^32. The reciprocal underestimates floor(x/Q)
// by at most one, so the unsigned high bit corrects it without division or a
// branch on a coefficient.
constexpr uint32_t Quotient(uint32_t x)
{
    const uint32_t q = (uint64_t{x} * 1290167U) >> 32;
    const uint32_t r = x - q * Q;
    return q + ((Q - 1U - r) >> 31);
}
constexpr unsigned Mod(uint32_t x) { return x - Quotient(x) * Q; }
constexpr unsigned Reverse(unsigned x)
{
    unsigned r = 0;
    for (int i = 0; i < 7; ++i) {
        r = (r << 1) | (x & 1);
        x >>= 1;
    }
    return r;
}
constexpr unsigned Power(unsigned e)
{
    unsigned r = 1;
    for (unsigned i = 0; i < e; ++i)
        r = Mod(r * 17);
    return r;
}
constexpr auto Zetas()
{
    std::array<unsigned, 256> r{};
    for (unsigned i = 0; i < 256; ++i)
        r[i] = Power(i);
    return r;
}
constexpr auto ZETA = Zetas();
// FIPS 203 algorithms 8-11. Twiddle indices depend only on loop counters.
void Ntt(Poly &f)
{
    unsigned k = 1;
    for (unsigned len = 128; len >= 2; len /= 2)
        for (unsigned start = 0; start < 256; start += 2 * len) {
            unsigned z = ZETA[Reverse(k++)];
            for (unsigned j = start; j < start + len; ++j) {
                unsigned t = Mod(z * f[j + len]);
                unsigned a = f[j];
                f[j] = Mod(a + t);
                f[j + len] = Mod(a + Q - t);
            }
        }
}
void InvNtt(Poly &f)
{
    unsigned k = 127;
    for (unsigned len = 2; len <= 128; len *= 2)
        for (unsigned start = 0; start < 256; start += 2 * len) {
            unsigned z = ZETA[Reverse(k--)];
            for (unsigned j = start; j < start + len; ++j) {
                unsigned a = f[j], b = f[j + len];
                f[j] = Mod(a + b);
                f[j + len] = Mod((b + Q - a) * z);
            }
        }
    for (auto &v : f)
        v = Mod(v * 3303);
}
Poly Mul(const Poly &a, const Poly &b)
{
    Poly r{};
    for (unsigned i = 0; i < 128; ++i) {
        unsigned z = ZETA[2 * Reverse(i) + 1], j = 2 * i;
        r[j] = Mod(uint64_t{a[j]} * b[j] + uint64_t{Mod(a[j + 1] * b[j + 1])} * z);
        r[j + 1] = Mod(uint64_t{a[j]} * b[j + 1] + uint64_t{a[j + 1]} * b[j]);
    }
    return r;
}
void Add(Poly &a, const Poly &b)
{
    for (unsigned i = 0; i < 256; ++i)
        a[i] = Mod(a[i] + b[i]);
}
template <unsigned K>
Poly Dot(const Vec<K> &a, const Vec<K> &b)
{
    Poly r{};
    for (unsigned i = 0; i < K; ++i) {
        Poly product = Mul(a[i], b[i]);
        Add(r, product);
        memory_cleanse(product.data(), sizeof(product));
    }
    return r;
}
void Encode(const Poly &p, unsigned bits, std::span<unsigned char> out)
{
    std::fill(out.begin(), out.end(), 0);
    for (unsigned i = 0; i < 256; ++i)
        for (unsigned j = 0; j < bits; ++j)
            out[(i * bits + j) / 8] |= ((p[i] >> j) & 1U) << ((i * bits + j) % 8);
}
// Writes p in place, so that no temporary holds a copy of a decoded secret.
void Decode(std::span<const unsigned char> in, unsigned bits, Poly &p)
{
    p.fill(0);
    for (unsigned i = 0; i < 256; ++i)
        for (unsigned j = 0; j < bits; ++j)
            p[i] |= ((in[(i * bits + j) / 8] >> ((i * bits + j) % 8)) & 1U) << j;
    if (bits == 12)
        for (auto &a : p)
            a = Mod(a);
}
// Rejection sampling uses rho, which is part of the public encapsulation key.
Poly SampleNtt(std::span<const unsigned char, 32> rho, unsigned char x, unsigned char y)
{
    SHAKE128 h;
    h.Write(rho);
    std::array<unsigned char, 2> suffix{x, y};
    h.Write(suffix);
    Poly p{};
    unsigned n = 0;
    std::array<unsigned char, 168> buf{};
    while (n < 256) {
        h.Squeeze(buf);
        for (unsigned i = 0; i < 168 && n < 256; i += 3) {
            unsigned a = buf[i] + 256 * (buf[i + 1] & 15), b = (buf[i + 1] >> 4) + 16 * buf[i + 2];
            if (a < Q)
                p[n++] = a;
            if (b < Q && n < 256)
                p[n++] = b;
        }
    }
    return p;
}
template <unsigned K>
Mat<K> Matrix(std::span<const unsigned char, 32> rho)
{
    Mat<K> a{};
    for (unsigned i = 0; i < K; ++i)
        for (unsigned j = 0; j < K; ++j)
            a[i][j] = SampleNtt(rho, j, i);
    return a;
}
// Both parameter sets use eta1 = eta2 = 2 (FIPS 203 Table 2).
void Noise(std::span<const unsigned char, 32> seed, unsigned char nonce, Poly &p)
{
    SHAKE256 h;
    h.Write(seed);
    h.Write(std::span<const unsigned char>{&nonce, 1});
    std::array<unsigned char, 128> buf{};
    h.Squeeze(buf);
    for (unsigned i = 0; i < 256; ++i) {
        unsigned b = (buf[i / 2] >> (4 * (i % 2))) & 15;
        p[i] = Q + (b & 1) + ((b >> 1) & 1) - ((b >> 2) & 1) - ((b >> 3) & 1);
        p[i] = Mod(p[i]);
    }
    memory_cleanse(buf.data(), buf.size());
    memory_cleanse(&h, sizeof(h));
}
B32 Hash(std::span<const unsigned char> x)
{
    B32 out{};
    SHA3_256().Write(x).Finalize(out);
    return out;
}
B64 Hash512(std::span<const unsigned char> x)
{
    B64 out{};
    SHA3_512 hash;
    hash.Write(x).Finalize(out);
    memory_cleanse(&hash, sizeof(hash));
    return out;
}
unsigned Compress(unsigned x, unsigned d) { return Quotient((x << d) + Q / 2) & ((1U << d) - 1); }
unsigned Decompress(unsigned x, unsigned d) { return (x * Q + (1U << (d - 1))) >> d; }
// Bytewise select of the implicit rejection secret (FIPS 203 Decaps): k = rejection where mask is all ones, g where
// it is zero. Unrolled at compile time: a loop would be vectorised with runtime alias checks, which are branches.
template <size_t... I>
void SelectBytes(std::span<unsigned char, 32> k, std::span<const unsigned char, 32> g,
                 std::span<const unsigned char, 32> rejection, unsigned mask, std::index_sequence<I...>)
{
    ((k[I] = (g[I] & ~mask) | (rejection[I] & mask)), ...);
}
// Out of line, so that contrib/menhir/check_mlkem_select.py checks its code alone. The loop this replaces was compiled
// inline into Decaps as a choice of two buffer pointers and a load (csel and ldr on arm64, cmov and movdqa on x86-64),
// a load whose address depends on the secret. The unrolled form is checked on both targets by that script.
__attribute__((noinline)) void SelectSecret(std::span<unsigned char, 32> k, std::span<const unsigned char, 32> g,
                                             std::span<const unsigned char, 32> rejection, unsigned mask)
{
    SelectBytes(k, g, rejection, mask, std::make_index_sequence<32>{});
}
// FIPS 203 K-PKE.Encrypt. The ciphertext is K vectors u of 32 du bytes each, then v of 32 dv bytes.
template <typename P>
void PkeEncrypt(std::span<const unsigned char> ek, std::span<const unsigned char, 32> m,
                std::span<const unsigned char, 32> rnd, std::span<unsigned char> c)
{
    constexpr unsigned K = P::K;
    Vec<K> t{}, y{}, e{};
    for (unsigned i = 0; i < K; ++i)
        Decode(ek.subspan(i * 384, 384), 12, t[i]);
    Mat<K> a = Matrix<K>(std::span<const unsigned char, 32>{ek.data() + 384 * K, 32});
    for (unsigned i = 0; i < K; ++i) {
        Noise(rnd, i, y[i]);
        Ntt(y[i]);
        Noise(rnd, i + K, e[i]);
    }
    Poly e2{}, mu{};
    Noise(rnd, 2 * K, e2);
    Decode(m, 1, mu);
    for (unsigned i = 0; i < K; ++i) {
        Vec<K> column{};
        for (unsigned j = 0; j < K; ++j)
            column[j] = a[j][i];
        Poly u = Dot<K>(column, y);
        InvNtt(u);
        Add(u, e[i]);
        for (auto &x : u)
            x = Compress(x, P::DU);
        Encode(u, P::DU, c.subspan(i * 32 * P::DU, 32 * P::DU));
        memory_cleanse(u.data(), sizeof(u));
    }
    Poly v = Dot<K>(t, y);
    InvNtt(v);
    Add(v, e2);
    for (unsigned i = 0; i < 256; ++i) {
        v[i] = Mod(v[i] + Decompress(mu[i], 1));
        v[i] = Compress(v[i], P::DV);
    }
    Encode(v, P::DV, c.subspan(32 * P::DU * K, 32 * P::DV));
    memory_cleanse(y.data(), sizeof(y));
    memory_cleanse(e.data(), sizeof(e));
    memory_cleanse(e2.data(), sizeof(e2));
    memory_cleanse(mu.data(), sizeof(mu));
    memory_cleanse(v.data(), sizeof(v));
}
// FIPS 203 K-PKE.Decrypt.
template <typename P>
B32 PkeDecrypt(std::span<const unsigned char> dk, std::span<const unsigned char> c)
{
    constexpr unsigned K = P::K;
    Vec<K> s{}, u{};
    for (unsigned i = 0; i < K; ++i) {
        Decode(dk.subspan(i * 384, 384), 12, s[i]);
        Decode(c.subspan(i * 32 * P::DU, 32 * P::DU), P::DU, u[i]);
        for (auto &x : u[i])
            x = Decompress(x, P::DU);
        Ntt(u[i]);
    }
    Poly v{};
    Decode(c.subspan(32 * P::DU * K, 32 * P::DV), P::DV, v);
    for (auto &x : v)
        x = Decompress(x, P::DV);
    Poly w = Dot<K>(s, u);
    InvNtt(w);
    for (unsigned i = 0; i < 256; ++i)
        w[i] = Compress(Mod(v[i] + Q - w[i]), 1);
    B32 m{};
    Encode(w, 1, m);
    memory_cleanse(s.data(), sizeof(s));
    memory_cleanse(u.data(), sizeof(u));
    memory_cleanse(v.data(), sizeof(v));
    memory_cleanse(w.data(), sizeof(w));
    return m;
}
} // namespace

// FIPS 203 sections 7.2 and 7.3.
template <typename P>
bool Kem<P>::CheckPublicKey(std::span<const unsigned char> ek)
{
    if (ek.size() != PUBLIC_KEY_SIZE)
        return false;
    unsigned bad = 0;
    for (size_t i = 0; i < 384 * P::K; i += 3) {
        unsigned a = ek[i] + 256 * (ek[i + 1] & 15), b = (ek[i + 1] >> 4) + 16 * ek[i + 2];
        bad |= (a >= Q) | (b >= Q);
    }
    return bad == 0;
}
template <typename P>
bool Kem<P>::CheckSecretKey(std::span<const unsigned char> dk)
{
    if (dk.size() != SECRET_KEY_SIZE)
        return false;
    B32 h = Hash(dk.subspan(384 * P::K, PUBLIC_KEY_SIZE));
    // This compares the hash of the public encapsulation key, so a plain comparison is safe.
    unsigned diff = 0;
    for (unsigned i = 0; i < 32; ++i)
        diff |= h[i] ^ dk[768 * P::K + 32 + i];
    return diff == 0;
}
template <typename P>
void Kem<P>::KeyGen(std::span<const unsigned char, 32> d, std::span<const unsigned char, 32> z,
                    std::span<unsigned char, PUBLIC_KEY_SIZE> ek, std::span<unsigned char, SECRET_KEY_SIZE> dk)
{
    constexpr unsigned K = P::K;
    // G(d || k): the rank k is the last input byte (FIPS 203 K-PKE.KeyGen).
    std::array<unsigned char, 33> input{};
    std::copy(d.begin(), d.end(), input.begin());
    input[32] = static_cast<unsigned char>(K);
    B64 g = Hash512(input);
    auto rho = std::span<const unsigned char, 32>{g.data(), 32};
    auto sigma = std::span<const unsigned char, 32>{g.data() + 32, 32};
    Mat<K> a = Matrix<K>(rho);
    Vec<K> s{}, e{};
    for (unsigned i = 0; i < K; ++i) {
        Noise(sigma, i, s[i]);
        Ntt(s[i]);
        Noise(sigma, i + K, e[i]);
        Ntt(e[i]);
        Encode(s[i], 12, dk.subspan(i * 384, 384));
    }
    for (unsigned i = 0; i < K; ++i) {
        Poly t = Dot<K>(a[i], s);
        Add(t, e[i]);
        Encode(t, 12, ek.subspan(i * 384, 384));
        memory_cleanse(t.data(), sizeof(t));
    }
    std::copy(rho.begin(), rho.end(), ek.begin() + 384 * K);
    std::copy(ek.begin(), ek.end(), dk.begin() + 384 * K);
    B32 h = Hash(ek);
    std::copy(h.begin(), h.end(), dk.begin() + 768 * K + 32);
    std::copy(z.begin(), z.end(), dk.begin() + 768 * K + 64);
    memory_cleanse(input.data(), input.size());
    memory_cleanse(g.data(), g.size());
    memory_cleanse(s.data(), sizeof(s));
    memory_cleanse(e.data(), sizeof(e));
}
template <typename P>
bool Kem<P>::Encaps(std::span<const unsigned char, PUBLIC_KEY_SIZE> ek, std::span<const unsigned char, 32> m,
                    std::span<unsigned char, CIPHERTEXT_SIZE> c, std::span<unsigned char, 32> k)
{
    if (!CheckPublicKey(ek))
        return false;
    B64 input{};
    std::copy(m.begin(), m.end(), input.begin());
    B32 h = Hash(ek);
    std::copy(h.begin(), h.end(), input.begin() + 32);
    B64 g = Hash512(input);
    std::copy_n(g.begin(), 32, k.begin());
    PkeEncrypt<P>(ek, m, std::span<const unsigned char, 32>{g.data() + 32, 32}, c);
    memory_cleanse(input.data(), input.size());
    memory_cleanse(g.data(), g.size());
    return true;
}
template <typename P>
bool Kem<P>::Decaps(std::span<const unsigned char> dk, std::span<const unsigned char> c,
                    std::span<unsigned char, 32> k)
{
    if (dk.size() != SECRET_KEY_SIZE || c.size() != CIPHERTEXT_SIZE || !CheckSecretKey(dk))
        return false;
    B32 m = PkeDecrypt<P>(dk.first(384 * P::K), c);
    B64 input{};
    std::copy(m.begin(), m.end(), input.begin());
    std::copy_n(dk.begin() + 768 * P::K + 32, 32, input.begin() + 32);
    B64 g = Hash512(input);
    std::array<unsigned char, CIPHERTEXT_SIZE> trial{};
    PkeEncrypt<P>(dk.subspan(384 * P::K, PUBLIC_KEY_SIZE), m, std::span<const unsigned char, 32>{g.data() + 32, 32},
                  trial);
    SHAKE256 shake;
    shake.Write(dk.subspan(768 * P::K + 64, 32));
    shake.Write(c);
    B32 rejection{};
    shake.Squeeze(rejection);
    unsigned diff = 0;
    for (unsigned i = 0; i < CIPHERTEXT_SIZE; ++i)
        diff |= c[i] ^ trial[i];
    // Implicit rejection: K is the rejection secret when c differs from the re-encryption, else g. No branch.
    unsigned mask = 0U - ((diff | (0U - diff)) >> 31);
    SelectSecret(k, std::span<const unsigned char, 32>{g.data(), 32}, rejection, mask);
    memory_cleanse(&diff, sizeof(diff));
    memory_cleanse(&mask, sizeof(mask));
    memory_cleanse(m.data(), m.size());
    memory_cleanse(input.data(), input.size());
    memory_cleanse(g.data(), g.size());
    memory_cleanse(trial.data(), trial.size());
    memory_cleanse(rejection.data(), rejection.size());
    memory_cleanse(&shake, sizeof(shake));
    return true;
}

template class Kem<Params768>;
template class Kem<Params1024>;
} // namespace mlkem

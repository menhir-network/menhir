// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Compression-function counters for the SLH-DSA hash count (MNH-61). Test builds only: every macro here expands to
// nothing unless MENHIR_SLHDSA_COUNT is defined (cmake -DMENHIR_SLHDSA_COUNT=ON), so the shipped binaries carry none of
// it. Single-threaded measurement only: the counters are plain globals.

#ifndef BITCOIN_CRYPTO_SLHDSA_COUNT_H
#define BITCOIN_CRYPTO_SLHDSA_COUNT_H

#define MNH_SLHDSA_COUNT_CAT2(a, b) a##b
#define MNH_SLHDSA_COUNT_CAT(a, b) MNH_SLHDSA_COUNT_CAT2(a, b)

#ifdef MENHIR_SLHDSA_COUNT

#include <array>
#include <cstddef>
#include <cstdint>

namespace slhdsa_count {

/** Where a compression belongs: the FORS signature, the hypertree (WOTS+ and XMSS), the message digest, or a seed state. */
enum class Part : size_t { kFors, kHt, kMsg, kSeed, kCount };

/** What a compression computes (FIPS 205 section 11.2.2 and algorithms 5 to 17). */
enum class Kind : size_t {
    kPrf,       //!< secret derivation on SK.seed: WOTS+ secrets, FORS leaf secrets, the FORS signature secret
    kFGen,      //!< WOTS+ public key chains (wots_pkGen)
    kFLeaf,     //!< FORS leaves: F on the FORS secret
    kFSign,     //!< WOTS+ signing chains (wots_sign), one step per message digit
    kFVer,      //!< WOTS+ chains of wots_pkFromSig, and the FORS leaf of fors_pkFromSig
    kH,         //!< tree nodes
    kT,         //!< public key compressions: T_len of WOTS+, T_k of FORS
    kPrfMsg,    //!< PRF_msg (HMAC-SHA-512)
    kHMsg,      //!< H_msg (SHA-512 inner hash and the MGF1 block)
    kSeedBlock, //!< the seed block of SeedState (SHA-256 and SHA-512)
    kCount,
};

/** Which compression function ran: 64-byte blocks (SHA-256) or 128-byte blocks (SHA-512). */
enum class Family : size_t { kSha256, kSha512, kCount };

constexpr size_t NUM_PARTS{static_cast<size_t>(Part::kCount)};
constexpr size_t NUM_KINDS{static_cast<size_t>(Kind::kCount)};
constexpr size_t NUM_FAMILIES{static_cast<size_t>(Family::kCount)};

struct Counters {
    /** Compressions executed, [family][part][kind]. A four-lane SHA-256 call counts its four lanes. */
    std::array<std::array<std::array<uint64_t, NUM_KINDS>, NUM_PARTS>, NUM_FAMILIES> executed{};
    /** SHA-256 lanes that computed a block nothing used (idle lanes of the multi-buffer chains), [part][kind]. */
    std::array<std::array<uint64_t, NUM_KINDS>, NUM_PARTS> idle{};
    /** Sum of the WOTS+ message digits signed in each hypertree layer (d = 7 layers). */
    std::array<uint64_t, 8> digit_sum{};
};

inline Counters g_counters{};
inline Part g_part{Part::kSeed};
inline Kind g_kind{Kind::kSeedBlock};
inline size_t g_layer{0};

/** Sets the part and the kind of the compressions made while it lives, and restores the previous ones. */
class Scope
{
    Part m_prev_part;
    Kind m_prev_kind;

public:
    Scope(Part part, Kind kind) : m_prev_part{g_part}, m_prev_kind{g_kind}
    {
        g_part = part;
        g_kind = kind;
    }
    ~Scope()
    {
        g_part = m_prev_part;
        g_kind = m_prev_kind;
    }
    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;
};

inline void Reset() { g_counters = Counters{}; }
inline void SetLayer(size_t layer) { g_layer = layer; }
inline void CountCompressions(Family family, uint64_t n)
{
    g_counters.executed[static_cast<size_t>(family)][static_cast<size_t>(g_part)][static_cast<size_t>(g_kind)] += n;
}
inline void CountIdleLane(bool busy)
{
    if (!busy) g_counters.idle[static_cast<size_t>(g_part)][static_cast<size_t>(g_kind)] += 1;
}
template <size_t N>
inline void RecordDigits(const std::array<unsigned, N>& digits)
{
    uint64_t sum{0};
    for (const unsigned d : digits) sum += d;
    g_counters.digit_sum[g_layer] += sum;
}

} // namespace slhdsa_count

#define MNH_SLHDSA_COUNT_SCOPE(part, kind) \
    ::slhdsa_count::Scope MNH_SLHDSA_COUNT_CAT(mnh_slhdsa_count_scope_, __LINE__) { (part), (kind) }
#define MNH_SLHDSA_COUNT_SHA256(n) ::slhdsa_count::CountCompressions(::slhdsa_count::Family::kSha256, (n))
#define MNH_SLHDSA_COUNT_SHA512(n) ::slhdsa_count::CountCompressions(::slhdsa_count::Family::kSha512, (n))
#define MNH_SLHDSA_COUNT_IDLE_LANE(busy) ::slhdsa_count::CountIdleLane(busy)
#define MNH_SLHDSA_COUNT_DIGITS(digits) ::slhdsa_count::RecordDigits(digits)
#define MNH_SLHDSA_COUNT_LAYER(layer) ::slhdsa_count::SetLayer(layer)

#else // !MENHIR_SLHDSA_COUNT

#define MNH_SLHDSA_COUNT_SCOPE(part, kind)
#define MNH_SLHDSA_COUNT_SHA256(n) ((void)0)
#define MNH_SLHDSA_COUNT_SHA512(n) ((void)0)
#define MNH_SLHDSA_COUNT_IDLE_LANE(busy) ((void)0)
#define MNH_SLHDSA_COUNT_DIGITS(digits) ((void)0)
#define MNH_SLHDSA_COUNT_LAYER(layer) ((void)0)

#endif // MENHIR_SLHDSA_COUNT

#endif // BITCOIN_CRYPTO_SLHDSA_COUNT_H

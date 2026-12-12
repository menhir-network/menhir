// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/slhdsa.h>

#include <crypto/hmac_sha512.h>
#include <crypto/sha256.h>
#include <crypto/sha256_multi.h>
#include <crypto/sha512.h>
#include <crypto/slhdsa_count.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace slhdsa {
namespace {

// FIPS 205 table 2, SLH-DSA-SHA2-192s.
constexpr size_t N{24};                                                // n
constexpr size_t TOTAL_HEIGHT{63};                                     // h
constexpr size_t LAYERS{7};                                            // d
constexpr size_t TREE_HEIGHT{9};                                       // h'
constexpr size_t FORS_HEIGHT{14};                                      // a
constexpr size_t FORS_TREES{17};                                       // k
constexpr unsigned LG_W{4};                                            // lg_w
constexpr uint32_t W{1U << LG_W};                                      // w
constexpr size_t WOTS_LEN1{8 * N / LG_W};                              // 48
constexpr size_t WOTS_LEN2{3};                                         // floor(log_w(len1 * (w - 1))) + 1
constexpr size_t WOTS_LEN{WOTS_LEN1 + WOTS_LEN2};                      // 51
constexpr size_t FORS_MD_BYTES{(FORS_TREES * FORS_HEIGHT + 7) / 8};    // 30
constexpr size_t TREE_IDX_BYTES{(TOTAL_HEIGHT - TREE_HEIGHT + 7) / 8}; // 7
constexpr size_t LEAF_IDX_BYTES{(TREE_HEIGHT + 7) / 8};                // 2 (h / d = 9 bits)
constexpr size_t WOTS_SIG_BYTES{WOTS_LEN * N};                         // 1224
constexpr size_t XMSS_SIG_BYTES{WOTS_SIG_BYTES + TREE_HEIGHT * N};     // 1440
constexpr size_t FORS_TREE_SIG_BYTES{(FORS_HEIGHT + 1) * N};           // 360
constexpr size_t FORS_SIG_BYTES{FORS_TREES * FORS_TREE_SIG_BYTES};     // 6120
constexpr size_t HT_SIG_BYTES{LAYERS * XMSS_SIG_BYTES};                // 10080
constexpr size_t M_BYTES{FORS_MD_BYTES + TREE_IDX_BYTES + LEAF_IDX_BYTES}; // m = 39

static_assert(SEED_SIZE == 3 * N && PUBLIC_KEY_SIZE == 2 * N && SECRET_KEY_SIZE == 4 * N);
static_assert(N + FORS_SIG_BYTES + HT_SIG_BYTES == SIGNATURE_SIZE);
static_assert(M_BYTES == 39);
static_assert(TREE_IDX_BYTES <= sizeof(uint64_t) && LEAF_IDX_BYTES <= sizeof(uint64_t));
static_assert(M_BYTES <= CSHA512::OUTPUT_SIZE, "MGF1 of H_msg is one SHA-512 block");

using Node = std::array<unsigned char, N>;

/** ADRS, FIPS 205 section 4.2: 32 bytes of big-endian words. */
enum AdrsType : uint32_t {
    WOTS_HASH = 0,
    WOTS_PK = 1,
    TREE = 2,
    FORS_TREE = 3,
    FORS_ROOTS = 4,
    WOTS_PRF = 5,
    FORS_PRF = 6,
};

class Adrs
{
    std::array<unsigned char, 32> m_bytes{};

    void Put32(size_t pos, uint32_t v)
    {
        for (size_t i = 0; i < 4; ++i) m_bytes[pos + i] = static_cast<unsigned char>(v >> (24 - 8 * i));
    }
    uint32_t Get32(size_t pos) const
    {
        uint32_t v{0};
        for (size_t i = 0; i < 4; ++i) v = (v << 8) | m_bytes[pos + i];
        return v;
    }

public:
    void SetLayer(uint32_t layer) { Put32(0, layer); }
    /** The 96-bit tree address; every index used here is below 2^63. */
    void SetTree(uint64_t tree)
    {
        std::fill(m_bytes.begin() + 4, m_bytes.begin() + 8, 0);
        for (size_t i = 0; i < 8; ++i) m_bytes[8 + i] = static_cast<unsigned char>(tree >> (56 - 8 * i));
    }
    /** setTypeAndClear: sets the type and zeroes the three type-specific words. */
    void SetType(AdrsType type)
    {
        Put32(16, type);
        std::fill(m_bytes.begin() + 20, m_bytes.end(), 0);
    }
    void SetKeyPair(uint32_t v) { Put32(20, v); }
    uint32_t KeyPair() const { return Get32(20); }
    /** The chain address and the tree height share word 6. */
    void SetTreeHeight(uint32_t v) { Put32(24, v); }
    void SetChain(uint32_t v) { Put32(24, v); }
    /** The hash address and the tree index share word 7. */
    void SetTreeIndex(uint32_t v) { Put32(28, v); }
    void SetHash(uint32_t v) { Put32(28, v); }
    uint32_t TreeIndex() const { return Get32(28); }

    /** ADRSc (FIPS 205 section 10.1): 22 bytes, used by F, PRF, H and T_l. */
    std::array<unsigned char, 22> Compressed() const
    {
        std::array<unsigned char, 22> c{};
        c[0] = m_bytes[3];
        std::copy(m_bytes.begin() + 8, m_bytes.begin() + 16, c.begin() + 1);
        c[9] = m_bytes[19];
        std::copy(m_bytes.begin() + 20, m_bytes.end(), c.begin() + 10);
        return c;
    }
};

/** SHA-256 initial hash value, FIPS 180-4 section 5.3.3. */
constexpr std::array<uint32_t, 8> SHA256_IV{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                             0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

/**
 * Hash state shared by every F, PRF, H and T_l call of one operation: the SHA-256 state after PK.seed || toByte(0, 64 - n)
 * (for F and PRF) and the SHA-512 hasher after PK.seed || toByte(0, 128 - n) (for H and T_l), computed once.
 */
struct SeedState {
    std::array<uint32_t, 8> sha256;
    CSHA512 sha512;

    explicit SeedState(std::span<const unsigned char> pk_seed)
    {
        MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kSeed, slhdsa_count::Kind::kSeedBlock);
        std::array<unsigned char, 64> seed_block{};
        std::copy(pk_seed.begin(), pk_seed.end(), seed_block.begin());
        sha256 = SHA256_IV;
        SHA256Transform(sha256.data(), seed_block.data(), 1);
        const std::array<unsigned char, 128 - N> pad512{};
        sha512.Write(pk_seed.data(), pk_seed.size()).Write(pad512.data(), pad512.size());
    }
};


void Feed(auto& sink, std::span<const unsigned char> data)
{
    if (!data.empty()) sink.Write(data.data(), data.size());
}

/**
 * M' of the pure interface (FIPS 205 algorithms 22 and 24) as three spans, fed to the hash objects one after another:
 * the framing toByte(0, 1) || toByte(|ctx|, 1), the context and the message. Nothing is concatenated, so no memory or
 * work grows with the message. The internal interface passes an empty prefix and an empty context.
 */
struct Framed {
    std::span<const unsigned char> prefix;
    std::span<const unsigned char> ctx;
    std::span<const unsigned char> msg;
};

void FeedFramed(auto& sink, const Framed& m)
{
    Feed(sink, m.prefix);
    Feed(sink, m.ctx);
    Feed(sink, m.msg);
}

/** ADRSc (22 bytes) plus the n-byte message of F and PRF: the input after the seed block. */
constexpr size_t F_INPUT{22 + N};
static_assert(F_INPUT + 1 + 8 <= 64, "the F input and its padding fit in one 64-byte block");

/** The one 64-byte block of an F or PRF call after the seed block, padded as FIPS 180-4 section 5.1.1 says. */
std::array<unsigned char, 64> FBlock(const Adrs& adrs, std::span<const unsigned char> m)
{
    std::array<unsigned char, 64> block{};
    const auto c{adrs.Compressed()};
    std::copy(c.begin(), c.end(), block.begin());
    std::copy(m.begin(), m.end(), block.begin() + 22);
    block[F_INPUT] = 0x80;
    // The message is the 64-byte seed block and F_INPUT bytes: its bit length, big endian, ends the block.
    constexpr uint64_t bits{(64 + F_INPUT) * 8};
    for (size_t i = 0; i < 8; ++i) block[56 + i] = static_cast<unsigned char>(bits >> (56 - 8 * i));
    return block;
}

/** The first n bytes of the big-endian digest whose words are s. */
void WordsToBytes(const uint32_t* s, unsigned char* out)
{
    for (size_t i = 0; i < N; ++i) out[i] = static_cast<unsigned char>(s[i / 4] >> (24 - 8 * (i % 4)));
}

/**
 * F (FIPS 205 section 11.2.2): Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || m)), one compression after the
 * seed block. During signing m is a WOTS+ or FORS secret or a value derived from one, so the block and the state are wiped.
 */
Node F(const SeedState& st, const Adrs& adrs, std::span<const unsigned char> m)
{
    auto block{FBlock(adrs, m)};
    std::array<uint32_t, 8> s{st.sha256};
    SHA256Transform(s.data(), block.data(), 1);
    Node out{};
    WordsToBytes(s.data(), out.data());
    memory_cleanse(block.data(), block.size());
    memory_cleanse(s.data(), sizeof(s));
    return out;
}

/** PRF (FIPS 205 section 11.2.2): the same block as F, with the secret seed as the message. */
Node Prf(const SeedState& st, const Adrs& adrs, const Node& sk_seed)
{
    return F(st, adrs, sk_seed);
}

/**
 * F on LANES independent inputs that share the seed state (MNH-27, ADR 0012): out[k] = F(st, adrs[k], m[k]). One
 * multi-buffer compression computes the four blocks together; every lane is wiped as F wipes its own.
 */
void F4(const SeedState& st, const std::array<Adrs, sha256_multi::LANES>& adrs,
        const std::array<Node, sha256_multi::LANES>& m, std::array<Node, sha256_multi::LANES>& out)
{
    std::array<std::array<unsigned char, 64>, sha256_multi::LANES> blocks{};
    const unsigned char* ptrs[sha256_multi::LANES];
    for (size_t k = 0; k < sha256_multi::LANES; ++k) {
        blocks[k] = FBlock(adrs[k], m[k]);
        ptrs[k] = blocks[k].data();
    }
    uint32_t words[sha256_multi::LANES][8];
    sha256_multi::Compress4(st.sha256.data(), ptrs, words);
    for (size_t k = 0; k < sha256_multi::LANES; ++k) WordsToBytes(words[k], out[k].data());
    memory_cleanse(blocks.data(), sizeof(blocks));
    memory_cleanse(words, sizeof(words));
}

/**
 * H and T_l (FIPS 205 section 11.2.2): Trunc_n(SHA-512(PK.seed || toByte(0, 128 - n) || ADRSc || m)). During signing m
 * holds WOTS+ public key elements or FORS nodes computed from secrets, so the hash state and the digest are wiped.
 */
Node H(const SeedState& st, const Adrs& adrs, std::span<const unsigned char> m)
{
    CSHA512 sha{st.sha512};
    const auto c{adrs.Compressed()};
    sha.Write(c.data(), c.size());
    Feed(sha, m);
    std::array<unsigned char, CSHA512::OUTPUT_SIZE> digest{};
    sha.Finalize(digest.data());
    Node out{};
    std::copy_n(digest.begin(), N, out.begin());
    memory_cleanse(digest.data(), digest.size());
    memory_cleanse(&sha, sizeof(sha));
    return out;
}

/** PRF_msg (FIPS 205 section 11.2.2): Trunc_n(HMAC-SHA-512(SK.prf, opt_rand || M)). */
Node PrfMsg(const Node& sk_prf, std::span<const unsigned char> opt_rand, const Framed& m)
{
    MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kMsg, slhdsa_count::Kind::kPrfMsg);
    CHMAC_SHA512 hmac{sk_prf.data(), sk_prf.size()};
    Feed(hmac, opt_rand);
    FeedFramed(hmac, m);
    std::array<unsigned char, CHMAC_SHA512::OUTPUT_SIZE> mac{};
    hmac.Finalize(mac.data());
    Node out{};
    std::copy_n(mac.begin(), N, out.begin());
    memory_cleanse(mac.data(), mac.size());
    memory_cleanse(&hmac, sizeof(hmac));
    return out;
}

/** H_msg (FIPS 205 section 11.2.2): MGF1-SHA-512(R || PK.seed || SHA-512(R || PK.seed || PK.root || M), m). */
std::array<unsigned char, M_BYTES> HMsg(std::span<const unsigned char> r, const Node& pk_seed, const Node& pk_root,
                                        const Framed& m)
{
    MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kMsg, slhdsa_count::Kind::kHMsg);
    CSHA512 inner;
    Feed(inner, r);
    Feed(inner, pk_seed);
    Feed(inner, pk_root);
    FeedFramed(inner, m);
    std::array<unsigned char, CSHA512::OUTPUT_SIZE> inner_digest{};
    inner.Finalize(inner_digest.data());

    // MGF1 with SHA-512 needs only the counter 0 block, since M_BYTES <= 64.
    CSHA512 mgf;
    Feed(mgf, r);
    Feed(mgf, pk_seed);
    Feed(mgf, inner_digest);
    const std::array<unsigned char, 4> counter{};
    Feed(mgf, counter);
    std::array<unsigned char, CSHA512::OUTPUT_SIZE> mask{};
    mgf.Finalize(mask.data());
    std::array<unsigned char, M_BYTES> out{};
    std::copy_n(mask.begin(), M_BYTES, out.begin());
    return out;
}

/** Big-endian integer of at most 8 bytes (toInt, FIPS 205 algorithm 2). */
uint64_t ToInt(std::span<const unsigned char> bytes)
{
    uint64_t v{0};
    for (const unsigned char b : bytes) v = (v << 8) | b;
    return v;
}

/** base_2b (FIPS 205 algorithm 4): OUT_LEN digits of b bits, most significant first. */
template <size_t OUT_LEN>
std::array<unsigned, OUT_LEN> Base2b(std::span<const unsigned char> x, unsigned b)
{
    std::array<unsigned, OUT_LEN> out{};
    size_t in{0};
    unsigned bits{0};
    uint32_t total{0};
    for (size_t o = 0; o < OUT_LEN; ++o) {
        while (bits < b) {
            total = (total << 8) | x[in++];
            bits += 8;
        }
        bits -= b;
        out[o] = (total >> bits) & ((1U << b) - 1);
    }
    return out;
}

/** The message digits of WOTS+ followed by their checksum digits (FIPS 205 algorithm 7). */
std::array<unsigned, WOTS_LEN> WotsDigits(std::span<const unsigned char> m)
{
    const auto msg_digits{Base2b<WOTS_LEN1>(m, LG_W)};
    uint32_t csum{0};
    for (const unsigned d : msg_digits) csum += W - 1 - d;
    // csum <<= (8 - ((len2 * lg_w) % 8)) % 8, then toByte(csum, ceil(len2 * lg_w / 8)).
    csum <<= (8 - (WOTS_LEN2 * LG_W) % 8) % 8;
    const std::array<unsigned char, 2> csum_bytes{static_cast<unsigned char>(csum >> 8),
                                                  static_cast<unsigned char>(csum)};
    const auto csum_digits{Base2b<WOTS_LEN2>(csum_bytes, LG_W)};

    std::array<unsigned, WOTS_LEN> digits{};
    std::copy(msg_digits.begin(), msg_digits.end(), digits.begin());
    std::copy(csum_digits.begin(), csum_digits.end(), digits.begin() + WOTS_LEN1);
    return digits;
}

/**
 * Advances WOTS+ chains in place (FIPS 205 algorithm 5, for each chain i): steps[i] applications of F from hash address
 * start[i] on, with chain address i, under the key pair and type of base. The chains run in LANES lanes; a lane that
 * finishes takes the next chain with steps left, so the lanes stay busy whatever the step counts are.
 */
void ChainsMulti(const SeedState& st, const Adrs& base, std::array<Node, WOTS_LEN>& x,
                 const std::array<uint32_t, WOTS_LEN>& start, const std::array<uint32_t, WOTS_LEN>& steps)
{
    struct Lane {
        uint32_t chain{0};
        uint32_t hash{0};
        uint32_t left{0};
        bool busy{false};
    };
    std::array<Lane, sha256_multi::LANES> lanes{};
    uint32_t next{0};
    const auto assign = [&](Lane& lane) {
        while (next < WOTS_LEN && steps[next] == 0) ++next; // a chain without steps keeps its value
        if (next == WOTS_LEN) {
            lane.busy = false;
            return;
        }
        lane = Lane{.chain = next, .hash = start[next], .left = steps[next], .busy = true};
        ++next;
    };
    for (auto& lane : lanes) assign(lane);

    // The lane inputs and outputs hold chain values, which are secret while the chains are signed: wiped at the end.
    std::array<Adrs, sha256_multi::LANES> adrs{};
    std::array<Node, sha256_multi::LANES> in{}, out{};
    while (std::any_of(lanes.begin(), lanes.end(), [](const Lane& l) { return l.busy; })) {
        for (size_t k = 0; k < sha256_multi::LANES; ++k) {
            adrs[k] = base;
            MNH_SLHDSA_COUNT_IDLE_LANE(lanes[k].busy);
            if (!lanes[k].busy) continue; // an idle lane computes a discarded block of zeros
            adrs[k].SetChain(lanes[k].chain);
            adrs[k].SetHash(lanes[k].hash);
            in[k] = x[lanes[k].chain];
        }
        F4(st, adrs, in, out);
        for (size_t k = 0; k < sha256_multi::LANES; ++k) {
            Lane& lane{lanes[k]};
            if (!lane.busy) continue;
            x[lane.chain] = out[k];
            ++lane.hash;
            if (--lane.left == 0) assign(lane);
        }
    }
    memory_cleanse(in.data(), sizeof(in));
    memory_cleanse(out.data(), sizeof(out));
}

/** The WOTS+ secret elements of the chains: sk[i] = PRF(SK.seed, ADRS of type WOTS_PRF with chain address i). */
std::array<Node, WOTS_LEN> WotsSecrets(const SeedState& st, const Node& sk_seed, const Adrs& sk_adrs)
{
    std::array<Node, WOTS_LEN> sk{};
    MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kHt, slhdsa_count::Kind::kPrf);
    for (uint32_t i = 0; i < WOTS_LEN; i += sha256_multi::LANES) {
        std::array<Adrs, sha256_multi::LANES> adrs{};
        std::array<Node, sha256_multi::LANES> seeds{}, out{};
        for (size_t k = 0; k < sha256_multi::LANES; ++k) {
            MNH_SLHDSA_COUNT_IDLE_LANE(i + k < WOTS_LEN);
            adrs[k] = sk_adrs;
            adrs[k].SetChain(std::min<uint32_t>(i + k, WOTS_LEN - 1));
            seeds[k] = sk_seed;
        }
        F4(st, adrs, seeds, out); // PRF is the block of F, see Prf
        for (size_t k = 0; k < sha256_multi::LANES && i + k < WOTS_LEN; ++k) sk[i + k] = out[k];
        memory_cleanse(seeds.data(), sizeof(seeds));
        memory_cleanse(out.data(), sizeof(out));
    }
    return sk;
}

/** T_l over the concatenation of several nodes, with the WOTS+ or FORS public key type. */
Node Compress(const SeedState& st, Adrs adrs, AdrsType type, std::span<const unsigned char> nodes)
{
    MNH_SLHDSA_COUNT_SCOPE(type == FORS_ROOTS ? slhdsa_count::Part::kFors : slhdsa_count::Part::kHt,
                           slhdsa_count::Kind::kT);
    const uint32_t key_pair{adrs.KeyPair()};
    adrs.SetType(type);
    adrs.SetKeyPair(key_pair);
    return H(st, adrs, nodes);
}

/** wots_pkGen (FIPS 205 algorithm 6). */
Node WotsPkGen(const SeedState& st, const Node& sk_seed, Adrs adrs)
{
    MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kHt, slhdsa_count::Kind::kFGen);
    Adrs sk_adrs{adrs};
    sk_adrs.SetType(WOTS_PRF);
    sk_adrs.SetKeyPair(adrs.KeyPair());
    auto chains{WotsSecrets(st, sk_seed, sk_adrs)};
    std::array<uint32_t, WOTS_LEN> start{}, steps{};
    steps.fill(W - 1);
    ChainsMulti(st, adrs, chains, start, steps);
    std::array<unsigned char, WOTS_LEN * N> tops{};
    for (uint32_t i = 0; i < WOTS_LEN; ++i) std::copy(chains[i].begin(), chains[i].end(), tops.begin() + i * N);
    for (auto& c : chains) memory_cleanse(c.data(), c.size());
    return Compress(st, adrs, WOTS_PK, tops);
}

/** wots_sign (FIPS 205 algorithm 7). */
void WotsSign(const SeedState& st, const Node& sk_seed, Adrs adrs, std::span<const unsigned char> m,
              std::span<unsigned char> sig)
{
    MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kHt, slhdsa_count::Kind::kFSign);
    const auto digits{WotsDigits(m)};
    MNH_SLHDSA_COUNT_DIGITS(digits);
    Adrs sk_adrs{adrs};
    sk_adrs.SetType(WOTS_PRF);
    sk_adrs.SetKeyPair(adrs.KeyPair());
    auto chains{WotsSecrets(st, sk_seed, sk_adrs)};
    std::array<uint32_t, WOTS_LEN> start{}, steps{};
    for (uint32_t i = 0; i < WOTS_LEN; ++i) steps[i] = digits[i];
    ChainsMulti(st, adrs, chains, start, steps);
    for (uint32_t i = 0; i < WOTS_LEN; ++i) std::copy(chains[i].begin(), chains[i].end(), sig.begin() + i * N);
    for (auto& c : chains) memory_cleanse(c.data(), c.size());
}

/** wots_pkFromSig (FIPS 205 algorithm 8). */
Node WotsPkFromSig(const SeedState& st, std::span<const unsigned char> sig, std::span<const unsigned char> m,
                   Adrs adrs)
{
    MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kHt, slhdsa_count::Kind::kFVer);
    const auto digits{WotsDigits(m)};
    std::array<Node, WOTS_LEN> x{};
    std::array<uint32_t, WOTS_LEN> start{}, steps{};
    for (uint32_t i = 0; i < WOTS_LEN; ++i) {
        std::copy_n(sig.begin() + i * N, N, x[i].begin());
        start[i] = digits[i];
        steps[i] = W - 1 - digits[i];
    }
    ChainsMulti(st, adrs, x, start, steps);
    std::array<unsigned char, WOTS_LEN * N> tops{};
    for (uint32_t i = 0; i < WOTS_LEN; ++i) std::copy(x[i].begin(), x[i].end(), tops.begin() + i * N);
    return Compress(st, adrs, WOTS_PK, tops);
}

/** Concatenation a || b of two nodes, the input of H in the tree computations. */
std::array<unsigned char, 2 * N> Pair(std::span<const unsigned char> a, std::span<const unsigned char> b)
{
    std::array<unsigned char, 2 * N> out{};
    std::copy(a.begin(), a.end(), out.begin());
    std::copy(b.begin(), b.end(), out.begin() + N);
    return out;
}

/** xmss_node (FIPS 205 algorithm 9): node i of height z in the XMSS tree at adrs. */
Node XmssNode(const SeedState& st, const Node& sk_seed, uint32_t i, uint32_t z, Adrs adrs)
{
    if (z == 0) {
        adrs.SetType(WOTS_HASH);
        adrs.SetKeyPair(i);
        return WotsPkGen(st, sk_seed, adrs);
    }
    const Node lnode{XmssNode(st, sk_seed, 2 * i, z - 1, adrs)};
    const Node rnode{XmssNode(st, sk_seed, 2 * i + 1, z - 1, adrs)};
    adrs.SetType(TREE);
    adrs.SetTreeHeight(z);
    adrs.SetTreeIndex(i);
    const auto pair{Pair(lnode, rnode)};
    MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kHt, slhdsa_count::Kind::kH);
    return H(st, adrs, pair);
}

/** xmss_sign (FIPS 205 algorithm 10): WOTS+ signature followed by the authentication path. */
void XmssSign(const SeedState& st, const Node& sk_seed, std::span<const unsigned char> m, uint32_t idx, Adrs adrs,
              std::span<unsigned char> sig)
{
    for (uint32_t j = 0; j < TREE_HEIGHT; ++j) {
        const uint32_t k{(idx >> j) ^ 1U};
        const Node auth{XmssNode(st, sk_seed, k, j, adrs)};
        std::copy(auth.begin(), auth.end(), sig.begin() + WOTS_SIG_BYTES + j * N);
    }
    adrs.SetType(WOTS_HASH);
    adrs.SetKeyPair(idx);
    WotsSign(st, sk_seed, adrs, m, sig.first(WOTS_SIG_BYTES));
}

/** xmss_pkFromSig (FIPS 205 algorithm 11): the root of the XMSS tree from its signature. */
Node XmssPkFromSig(const SeedState& st, uint32_t idx, std::span<const unsigned char> sig,
                   std::span<const unsigned char> m, Adrs adrs)
{
    adrs.SetType(WOTS_HASH);
    adrs.SetKeyPair(idx);
    Node node{WotsPkFromSig(st, sig.first(WOTS_SIG_BYTES), m, adrs)};
    adrs.SetType(TREE);
    adrs.SetTreeIndex(idx);
    for (uint32_t k = 0; k < TREE_HEIGHT; ++k) {
        const auto auth{sig.subspan(WOTS_SIG_BYTES + k * N, N)};
        adrs.SetTreeHeight(k + 1);
        std::array<unsigned char, 2 * N> pair{};
        if (((idx >> k) & 1U) == 0) {
            adrs.SetTreeIndex(adrs.TreeIndex() / 2);
            pair = Pair(node, auth);
        } else {
            adrs.SetTreeIndex((adrs.TreeIndex() - 1) / 2);
            pair = Pair(auth, node);
        }
        MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kHt, slhdsa_count::Kind::kH);
        node = H(st, adrs, pair);
    }
    return node;
}

/** ht_sign (FIPS 205 algorithm 12). */
void HtSign(const SeedState& st, const Node& sk_seed, std::span<const unsigned char> m, uint64_t idx_tree,
            uint32_t idx_leaf, std::span<unsigned char> sig)
{
    Adrs adrs;
    adrs.SetTree(idx_tree);
    MNH_SLHDSA_COUNT_LAYER(0);
    XmssSign(st, sk_seed, m, idx_leaf, adrs, sig.first(XMSS_SIG_BYTES));
    Node root{XmssPkFromSig(st, idx_leaf, sig.first(XMSS_SIG_BYTES), m, adrs)};
    for (uint32_t j = 1; j < LAYERS; ++j) {
        idx_leaf = static_cast<uint32_t>(idx_tree & ((uint64_t{1} << TREE_HEIGHT) - 1));
        idx_tree >>= TREE_HEIGHT;
        Adrs layer_adrs;
        layer_adrs.SetLayer(j);
        layer_adrs.SetTree(idx_tree);
        const auto layer_sig{sig.subspan(j * XMSS_SIG_BYTES, XMSS_SIG_BYTES)};
        MNH_SLHDSA_COUNT_LAYER(j);
        XmssSign(st, sk_seed, root, idx_leaf, layer_adrs, layer_sig);
        if (j < LAYERS - 1) root = XmssPkFromSig(st, idx_leaf, layer_sig, root, layer_adrs);
    }
}

/** ht_verify (FIPS 205 algorithm 13). */
bool HtVerify(const SeedState& st, std::span<const unsigned char> m, std::span<const unsigned char> sig,
              uint64_t idx_tree, uint32_t idx_leaf, const Node& pk_root)
{
    Adrs adrs;
    adrs.SetTree(idx_tree);
    Node node{XmssPkFromSig(st, idx_leaf, sig.first(XMSS_SIG_BYTES), m, adrs)};
    for (uint32_t j = 1; j < LAYERS; ++j) {
        idx_leaf = static_cast<uint32_t>(idx_tree & ((uint64_t{1} << TREE_HEIGHT) - 1));
        idx_tree >>= TREE_HEIGHT;
        Adrs layer_adrs;
        layer_adrs.SetLayer(j);
        layer_adrs.SetTree(idx_tree);
        node = XmssPkFromSig(st, idx_leaf, sig.subspan(j * XMSS_SIG_BYTES, XMSS_SIG_BYTES), node, layer_adrs);
    }
    return std::equal(node.begin(), node.end(), pk_root.begin());
}

/**
 * fors_sign (FIPS 205 algorithm 16): for each tree, one secret leaf and its authentication path. A tree is built once,
 * bottom-up, with its leaves computed four at a time (MNH-27, ADR 0012); the authentication path is read from the levels.
 * Node k of level z is the node of height z with global index (t << (FORS_HEIGHT - z)) + k, as fors_node computes it.
 */
void ForsSign(const SeedState& st, const Node& sk_seed, const Adrs& adrs, std::span<const unsigned char> md,
              std::span<unsigned char> sig)
{
    const auto indices{Base2b<FORS_TREES>(md, FORS_HEIGHT)};
    constexpr uint32_t LEAVES{1U << FORS_HEIGHT};
    std::array<std::vector<Node>, FORS_HEIGHT + 1> levels;
    for (uint32_t z = 0; z <= FORS_HEIGHT; ++z) levels[z].resize(LEAVES >> z);

    for (uint32_t t = 0; t < FORS_TREES; ++t) {
        const uint32_t first{t * LEAVES}; // global index of the first leaf of tree t
        for (uint32_t j = 0; j < LEAVES; j += sha256_multi::LANES) {
            std::array<Adrs, sha256_multi::LANES> prf_adrs{}, leaf_adrs{};
            std::array<Node, sha256_multi::LANES> seeds{}, secrets{}, leaves{};
            for (size_t k = 0; k < sha256_multi::LANES; ++k) {
                const uint32_t leaf{first + j + static_cast<uint32_t>(k)};
                prf_adrs[k] = adrs;
                prf_adrs[k].SetType(FORS_PRF);
                prf_adrs[k].SetKeyPair(adrs.KeyPair());
                prf_adrs[k].SetTreeIndex(leaf);
                seeds[k] = sk_seed;
                leaf_adrs[k] = adrs;
                leaf_adrs[k].SetTreeHeight(0);
                leaf_adrs[k].SetTreeIndex(leaf);
            }
            MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kFors, slhdsa_count::Kind::kPrf);
            F4(st, prf_adrs, seeds, secrets);
            MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kFors, slhdsa_count::Kind::kFLeaf);
            F4(st, leaf_adrs, secrets, leaves);
            for (size_t k = 0; k < sha256_multi::LANES; ++k) levels[0][j + k] = leaves[k];
            memory_cleanse(seeds.data(), sizeof(seeds));
            memory_cleanse(secrets.data(), sizeof(secrets));
        }
        for (uint32_t z = 1; z <= FORS_HEIGHT; ++z) {
            for (uint32_t k = 0; k < (LEAVES >> z); ++k) {
                Adrs node_adrs{adrs};
                node_adrs.SetTreeHeight(z);
                node_adrs.SetTreeIndex((t << (FORS_HEIGHT - z)) + k);
                const auto pair{Pair(levels[z - 1][2 * k], levels[z - 1][2 * k + 1])};
                MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kFors, slhdsa_count::Kind::kH);
                levels[z][k] = H(st, node_adrs, pair);
            }
        }

        const uint32_t idx{indices[t]};
        auto tree_sig{sig.subspan(t * FORS_TREE_SIG_BYTES, FORS_TREE_SIG_BYTES)};
        Adrs sk_adrs{adrs};
        sk_adrs.SetType(FORS_PRF);
        sk_adrs.SetKeyPair(adrs.KeyPair());
        sk_adrs.SetTreeIndex(first + idx);
        MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kFors, slhdsa_count::Kind::kPrf);
        Node sk{Prf(st, sk_adrs, sk_seed)};
        std::copy(sk.begin(), sk.end(), tree_sig.begin());
        memory_cleanse(sk.data(), sk.size());
        for (uint32_t j = 0; j < FORS_HEIGHT; ++j) {
            const uint32_t s{(idx >> j) ^ 1U};
            const auto& auth{levels[j][s]};
            std::copy(auth.begin(), auth.end(), tree_sig.begin() + (j + 1) * N);
        }
    }
    for (auto& level : levels) {
        for (auto& node : level) memory_cleanse(node.data(), node.size());
    }
}

/** fors_pkFromSig (FIPS 205 algorithm 17): the FORS public key from the FORS signature. */
Node ForsPkFromSig(const SeedState& st, std::span<const unsigned char> sig, std::span<const unsigned char> md,
                   Adrs adrs)
{
    const auto indices{Base2b<FORS_TREES>(md, FORS_HEIGHT)};
    std::array<unsigned char, FORS_TREES * N> roots{};
    for (uint32_t i = 0; i < FORS_TREES; ++i) {
        const auto tree_sig{sig.subspan(i * FORS_TREE_SIG_BYTES, FORS_TREE_SIG_BYTES)};
        adrs.SetTreeHeight(0);
        adrs.SetTreeIndex(static_cast<uint32_t>(i * (1U << FORS_HEIGHT) + indices[i]));
        MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kFors, slhdsa_count::Kind::kFVer);
        Node node{F(st, adrs, tree_sig.first(N))};
        for (uint32_t j = 0; j < FORS_HEIGHT; ++j) {
            const auto auth{tree_sig.subspan((j + 1) * N, N)};
            adrs.SetTreeHeight(j + 1);
            std::array<unsigned char, 2 * N> pair{};
            if (((indices[i] >> j) & 1U) == 0) {
                adrs.SetTreeIndex(adrs.TreeIndex() / 2);
                pair = Pair(node, auth);
            } else {
                adrs.SetTreeIndex((adrs.TreeIndex() - 1) / 2);
                pair = Pair(auth, node);
            }
            MNH_SLHDSA_COUNT_SCOPE(slhdsa_count::Part::kFors, slhdsa_count::Kind::kH);
            node = H(st, adrs, pair);
        }
        std::copy(node.begin(), node.end(), roots.begin() + i * N);
    }
    return Compress(st, adrs, FORS_ROOTS, roots);
}

/** slh_sign_internal (FIPS 205 algorithm 19) over M'. The addrnd size is checked before any message byte is hashed. */
bool SignFramed(const Framed& m, std::span<const unsigned char, SECRET_KEY_SIZE> sk,
                std::span<const unsigned char> addrnd, std::span<unsigned char, SIGNATURE_SIZE> sig)
{
    if (!addrnd.empty() && addrnd.size() != ADDRND_SIZE) return false;

    Node sk_seed{}, sk_prf{}, pk_seed{}, pk_root{};
    std::copy_n(sk.begin(), N, sk_seed.begin());
    std::copy_n(sk.begin() + N, N, sk_prf.begin());
    std::copy_n(sk.begin() + 2 * N, N, pk_seed.begin());
    std::copy_n(sk.begin() + 3 * N, N, pk_root.begin());
    const SeedState st{pk_seed};

    // R = PRF_msg(SK.prf, opt_rand, M'); opt_rand is PK.seed when no addrnd is given.
    const std::span<const unsigned char> opt_rand{addrnd.empty() ? std::span<const unsigned char>{pk_seed} : addrnd};
    const Node r{PrfMsg(sk_prf, opt_rand, m)};
    std::copy(r.begin(), r.end(), sig.begin());

    const auto digest{HMsg(r, pk_seed, pk_root, m)};
    const std::span<const unsigned char> md{digest.data(), FORS_MD_BYTES};
    const uint64_t idx_tree{ToInt(std::span{digest}.subspan(FORS_MD_BYTES, TREE_IDX_BYTES)) &
                            ((uint64_t{1} << (TOTAL_HEIGHT - TREE_HEIGHT)) - 1)};
    const uint32_t idx_leaf{static_cast<uint32_t>(
        ToInt(std::span{digest}.subspan(FORS_MD_BYTES + TREE_IDX_BYTES, LEAF_IDX_BYTES)) & ((1U << TREE_HEIGHT) - 1))};

    Adrs adrs;
    adrs.SetTree(idx_tree);
    adrs.SetType(FORS_TREE);
    adrs.SetKeyPair(idx_leaf);
    const auto fors_sig{sig.subspan(N, FORS_SIG_BYTES)};
    ForsSign(st, sk_seed, adrs, md, fors_sig);
    const Node pk_fors{ForsPkFromSig(st, fors_sig, md, adrs)};
    HtSign(st, sk_seed, pk_fors, idx_tree, idx_leaf, sig.subspan(N + FORS_SIG_BYTES, HT_SIG_BYTES));

    memory_cleanse(sk_seed.data(), sk_seed.size());
    memory_cleanse(sk_prf.data(), sk_prf.size());
    return true;
}

/** slh_verify_internal (FIPS 205 algorithm 20) over M'. The signature size is checked before any message byte is hashed. */
bool VerifyFramed(const Framed& m, std::span<const unsigned char> sig, std::span<const unsigned char, PUBLIC_KEY_SIZE> pk)
{
    if (sig.size() != SIGNATURE_SIZE) return false;

    Node pk_seed{}, pk_root{};
    std::copy_n(pk.begin(), N, pk_seed.begin());
    std::copy_n(pk.begin() + N, N, pk_root.begin());
    const SeedState st{pk_seed};

    const auto r{sig.first(N)};
    const auto digest{HMsg(r, pk_seed, pk_root, m)};
    const std::span<const unsigned char> md{digest.data(), FORS_MD_BYTES};
    const uint64_t idx_tree{ToInt(std::span{digest}.subspan(FORS_MD_BYTES, TREE_IDX_BYTES)) &
                            ((uint64_t{1} << (TOTAL_HEIGHT - TREE_HEIGHT)) - 1)};
    const uint32_t idx_leaf{static_cast<uint32_t>(
        ToInt(std::span{digest}.subspan(FORS_MD_BYTES + TREE_IDX_BYTES, LEAF_IDX_BYTES)) & ((1U << TREE_HEIGHT) - 1))};

    Adrs adrs;
    adrs.SetTree(idx_tree);
    adrs.SetType(FORS_TREE);
    adrs.SetKeyPair(idx_leaf);
    const Node pk_fors{ForsPkFromSig(st, sig.subspan(N, FORS_SIG_BYTES), md, adrs)};
    return HtVerify(st, pk_fors, sig.subspan(N + FORS_SIG_BYTES, HT_SIG_BYTES), idx_tree, idx_leaf, pk_root);
}

} // namespace

void KeyGen(std::span<const unsigned char, SEED_SIZE> seed, std::span<unsigned char, SECRET_KEY_SIZE> sk,
            std::span<unsigned char, PUBLIC_KEY_SIZE> pk)
{
    Node sk_seed{}, sk_prf{}, pk_seed{};
    std::copy_n(seed.begin(), N, sk_seed.begin());
    std::copy_n(seed.begin() + N, N, sk_prf.begin());
    std::copy_n(seed.begin() + 2 * N, N, pk_seed.begin());

    const SeedState st{pk_seed};
    Adrs adrs;
    adrs.SetLayer(LAYERS - 1);
    const Node pk_root{XmssNode(st, sk_seed, 0, TREE_HEIGHT, adrs)};

    std::copy(sk_seed.begin(), sk_seed.end(), sk.begin());
    std::copy(sk_prf.begin(), sk_prf.end(), sk.begin() + N);
    std::copy(pk_seed.begin(), pk_seed.end(), sk.begin() + 2 * N);
    std::copy(pk_root.begin(), pk_root.end(), sk.begin() + 3 * N);
    std::copy(pk_seed.begin(), pk_seed.end(), pk.begin());
    std::copy(pk_root.begin(), pk_root.end(), pk.begin() + N);
    memory_cleanse(sk_seed.data(), sk_seed.size());
    memory_cleanse(sk_prf.data(), sk_prf.size());
}

bool SignInternal(std::span<const unsigned char> msg, std::span<const unsigned char, SECRET_KEY_SIZE> sk,
                  std::span<const unsigned char> addrnd, std::span<unsigned char, SIGNATURE_SIZE> sig)
{
    return SignFramed(Framed{.msg = msg}, sk, addrnd, sig);
}

bool VerifyInternal(std::span<const unsigned char> msg, std::span<const unsigned char> sig,
                    std::span<const unsigned char, PUBLIC_KEY_SIZE> pk)
{
    return VerifyFramed(Framed{.msg = msg}, sig, pk);
}

bool Sign(std::span<const unsigned char> msg, std::span<const unsigned char> ctx,
          std::span<const unsigned char, SECRET_KEY_SIZE> sk, std::span<const unsigned char> addrnd,
          std::span<unsigned char, SIGNATURE_SIZE> sig)
{
    if (ctx.size() > MAX_CONTEXT_SIZE) return false;
    const std::array<unsigned char, 2> prefix{0x00, static_cast<unsigned char>(ctx.size())};
    return SignFramed(Framed{.prefix = prefix, .ctx = ctx, .msg = msg}, sk, addrnd, sig);
}

bool Verify(std::span<const unsigned char> msg, std::span<const unsigned char> ctx,
            std::span<const unsigned char> sig, std::span<const unsigned char, PUBLIC_KEY_SIZE> pk)
{
    if (ctx.size() > MAX_CONTEXT_SIZE) return false;
    const std::array<unsigned char, 2> prefix{0x00, static_cast<unsigned char>(ctx.size())};
    return VerifyFramed(Framed{.prefix = prefix, .ctx = ctx, .msg = msg}, sig, pk);
}

} // namespace slhdsa

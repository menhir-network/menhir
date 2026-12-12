// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// MNH-61: the compressions of one SLH-DSA-SHA2-192s signature and of one key generation equal the count the FIPS 205
// structure gives. The only input of the count that depends on the message is the digit sum of each hypertree layer,
// which the counters record. Built only with -DMENHIR_SLHDSA_COUNT=ON (cmake); otherwise this file is empty.

#ifdef MENHIR_SLHDSA_COUNT

#include <crypto/sha256_multi.h>
#include <crypto/slhdsa.h>
#include <crypto/slhdsa_count.h>

#include <array>
#include <cstddef>
#include <cstdint>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(mnh_slhdsa_count_tests)

namespace {

using slhdsa_count::Family;
using slhdsa_count::Kind;
using slhdsa_count::Part;

uint64_t Executed(Family f, Part p, Kind k)
{
    return slhdsa_count::g_counters.executed[static_cast<size_t>(f)][static_cast<size_t>(p)][static_cast<size_t>(k)];
}

uint64_t Idle(Part p, Kind k)
{
    return slhdsa_count::g_counters.idle[static_cast<size_t>(p)][static_cast<size_t>(k)];
}

/** Compressions that produced a block the result uses: the executed ones less the idle lanes (SHA-256 only). */
uint64_t Useful(Family f, Part p, Kind k)
{
    return Executed(f, p, k) - (f == Family::kSha256 ? Idle(p, k) : 0);
}

uint64_t FamilyTotal(Family f)
{
    uint64_t total{0};
    for (size_t p = 0; p < slhdsa_count::NUM_PARTS; ++p) {
        for (size_t k = 0; k < slhdsa_count::NUM_KINDS; ++k) {
            total += Useful(f, static_cast<Part>(p), static_cast<Kind>(k));
        }
    }
    return total;
}

// SLH-DSA-SHA2-192s (FIPS 205 table 2): h' = 9, d = 7, a = 14, k = 17, w = 16, len = 51 WOTS+ chains of w - 1 = 15
// steps. With PK.seed precomputed, F, PRF and H take one block each; T_len takes 10 SHA-512 blocks and T_k takes 4.
constexpr uint64_t HP{9};
constexpr uint64_t D{7};
constexpr uint64_t A{14};
constexpr uint64_t K{17};
constexpr uint64_t LEN{51};
constexpr uint64_t W1{15};
constexpr uint64_t T_LEN{10};
constexpr uint64_t T_K{4};
constexpr uint64_t LEAVES{uint64_t{1} << A};
constexpr uint64_t TREE_LEAVES{uint64_t{1} << HP};

/** The useful compressions of one signature, from the structure; digit sums come from the counters. */
void CheckSignatureFormula()
{
    const auto& digit_sum = slhdsa_count::g_counters.digit_sum;
    uint64_t sign_steps{0}, verify_steps{0};
    for (uint64_t l = 0; l < D; ++l) {
        sign_steps += digit_sum[l];
        if (l < D - 1) verify_steps += LEN * W1 - digit_sum[l];
    }

    // FORS (algorithms 14 to 17): each of k trees has 2^a leaves (a PRF and an F each), a signed secret, and 2^a - 1
    // tree nodes; fors_pkFromSig takes one F and a H per tree, then one T_k.
    BOOST_CHECK_EQUAL(Useful(Family::kSha256, Part::kFors, Kind::kPrf), K * LEAVES + K);
    BOOST_CHECK_EQUAL(Useful(Family::kSha256, Part::kFors, Kind::kFLeaf), K * LEAVES);
    BOOST_CHECK_EQUAL(Useful(Family::kSha256, Part::kFors, Kind::kFVer), K);
    BOOST_CHECK_EQUAL(Useful(Family::kSha512, Part::kFors, Kind::kH), K * (LEAVES - 1) + K * A);
    BOOST_CHECK_EQUAL(Useful(Family::kSha512, Part::kFors, Kind::kT), T_K);

    // Hypertree (algorithms 9 to 12): each layer's xmss_sign computes the 2^h' - 1 leaves other than the signed one
    // (a WOTS+ public key each: len PRF and (w-1)*len F), 2^h' - 1 - h' tree nodes, and the WOTS+ signing chains;
    // xmss_pkFromSig runs in layers 0 to d-2 (algorithm 12, line 13).
    BOOST_CHECK_EQUAL(Useful(Family::kSha256, Part::kHt, Kind::kPrf), D * TREE_LEAVES * LEN);
    BOOST_CHECK_EQUAL(Useful(Family::kSha256, Part::kHt, Kind::kFGen), D * (TREE_LEAVES - 1) * LEN * W1);
    BOOST_CHECK_EQUAL(Useful(Family::kSha256, Part::kHt, Kind::kFSign), sign_steps);
    BOOST_CHECK_EQUAL(Useful(Family::kSha256, Part::kHt, Kind::kFVer), verify_steps);
    BOOST_CHECK_EQUAL(Useful(Family::kSha512, Part::kHt, Kind::kH), D * (TREE_LEAVES - 1 - HP) + (D - 1) * HP);
    BOOST_CHECK_EQUAL(Useful(Family::kSha512, Part::kHt, Kind::kT), D * (TREE_LEAVES - 1) * T_LEN + (D - 1) * T_LEN);

    // Message digest: PRF_msg is HMAC-SHA-512 (inner and outer, two blocks each); H_msg is one block for the inner hash
    // of R, PK.seed, PK.root (n bytes each) and M', then MGF1 in two blocks (R, PK.seed, the digest and the counter).
    // Then the two seed blocks of SeedState.
    BOOST_CHECK_EQUAL(Useful(Family::kSha512, Part::kMsg, Kind::kPrfMsg), uint64_t{4});
    BOOST_CHECK_EQUAL(Useful(Family::kSha512, Part::kMsg, Kind::kHMsg), uint64_t{3});
    BOOST_CHECK_EQUAL(Useful(Family::kSha256, Part::kSeed, Kind::kSeedBlock), uint64_t{1});
    BOOST_CHECK_EQUAL(Useful(Family::kSha512, Part::kSeed, Kind::kSeedBlock), uint64_t{1});

    // Idle lanes: one per WOTS+ secret set (51 secrets in 4-lane batches), and 15 per WOTS+ public key (13 rounds of
    // 15 steps carry 51 chains, so one lane of the last round is idle for all 15 steps).
    BOOST_CHECK_EQUAL(Idle(Part::kHt, Kind::kPrf), D * TREE_LEAVES);
    BOOST_CHECK_EQUAL(Idle(Part::kHt, Kind::kFGen), D * (TREE_LEAVES - 1) * 15);

    // Totals. The digit sums of layers 0 to 5 cancel between the signing and the verification chains, so the SHA-256
    // total is 3,480,870 plus the digit sum of the top layer, which has no xmss_pkFromSig.
    BOOST_CHECK_EQUAL(FamilyTotal(Family::kSha256), uint64_t{3480870} + digit_sum[D - 1]);
    BOOST_CHECK_EQUAL(FamilyTotal(Family::kSha512), uint64_t{318159});
}

/** The useful compressions of one key generation: 2^h' WOTS+ public keys and 2^h' - 1 tree nodes. */
void CheckKeyGenFormula()
{
    BOOST_CHECK_EQUAL(Useful(Family::kSha256, Part::kHt, Kind::kPrf), TREE_LEAVES * LEN);
    BOOST_CHECK_EQUAL(Useful(Family::kSha256, Part::kHt, Kind::kFGen), TREE_LEAVES * (LEN * W1));
    BOOST_CHECK_EQUAL(Useful(Family::kSha512, Part::kHt, Kind::kT), TREE_LEAVES * T_LEN);
    BOOST_CHECK_EQUAL(Useful(Family::kSha512, Part::kHt, Kind::kH), TREE_LEAVES - 1);
    BOOST_CHECK_EQUAL(Useful(Family::kSha256, Part::kSeed, Kind::kSeedBlock), uint64_t{1});
    BOOST_CHECK_EQUAL(Useful(Family::kSha512, Part::kSeed, Kind::kSeedBlock), uint64_t{1});
}

} // namespace

BOOST_AUTO_TEST_CASE(one_keygen_and_one_signature_count_equal_the_formula)
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<unsigned char>(7 * i + 3);
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk{};
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk{};
    std::array<unsigned char, 32> msg{};
    for (size_t i = 0; i < msg.size(); ++i) msg[i] = static_cast<unsigned char>(0xa5 ^ i);
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig{};

    slhdsa_count::Reset();
    slhdsa::KeyGen(seed, sk, pk);
    CheckKeyGenFormula();

    // The same signature with the dispatched lanes (SHA-NI or NEON where the host has them) and with the scalar lanes:
    // the count is the same, because a four-lane call counts its lanes on either path.
    for (const bool scalar : {false, true}) {
        if (scalar) BOOST_REQUIRE(sha256_multi::Force(sha256_multi::Impl::SCALAR));
        slhdsa_count::Reset();
        BOOST_REQUIRE(slhdsa::Sign(msg, {}, sk, {}, sig));
        CheckSignatureFormula();
        BOOST_REQUIRE(slhdsa::Verify(msg, {}, sig, pk));
    }
    sha256_multi::Autodetect();
}

BOOST_AUTO_TEST_SUITE_END()

#endif // MENHIR_SLHDSA_COUNT

// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/sha256_multi.h>
#include <crypto/slhdsa.h>
#include <random.h>
#include <test/data/slhdsa_acvp.json.h>
#include <test/util/json.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(slhdsa_tests)

namespace {

using Bytes = std::vector<unsigned char>;
using Sig = std::array<unsigned char, slhdsa::SIGNATURE_SIZE>;
using Pk = std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE>;
using Sk = std::array<unsigned char, slhdsa::SECRET_KEY_SIZE>;

Bytes Hex(const UniValue& v)
{
    return ParseHex(v.get_str());
}

Bytes ToBytes(std::span<const unsigned char> s)
{
    return Bytes(s.begin(), s.end());
}

template <size_t N>
std::array<unsigned char, N> Fixed(const Bytes& b)
{
    BOOST_REQUIRE_EQUAL(b.size(), N);
    std::array<unsigned char, N> out{};
    std::copy(b.begin(), b.end(), out.begin());
    return out;
}

void FlipRandomBit(Bytes& b, FastRandomContext& rng)
{
    const size_t bit{rng.randrange(b.size() * 8)};
    b[bit / 8] ^= static_cast<unsigned char>(1U << (bit % 8));
}

/** Key pair from a random 72-byte seed. */
void RandomKeyPair(FastRandomContext& rng, Sk& sk, Pk& pk)
{
    const Bytes seed{rng.randbytes<unsigned char>(slhdsa::SEED_SIZE)};
    slhdsa::KeyGen(Fixed<slhdsa::SEED_SIZE>(seed), sk, pk);
}

} // namespace


void RunAcvpKeyGen()
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::slhdsa_acvp));
    size_t count{0};
    for (const UniValue& t : data["keyGen"].getValues()) {
        Bytes seed{Hex(t["skSeed"])};
        const Bytes prf{Hex(t["skPrf"])};
        const Bytes pk_seed{Hex(t["pkSeed"])};
        seed.insert(seed.end(), prf.begin(), prf.end());
        seed.insert(seed.end(), pk_seed.begin(), pk_seed.end());

        Sk sk{};
        Pk pk{};
        slhdsa::KeyGen(Fixed<slhdsa::SEED_SIZE>(seed), sk, pk);
        BOOST_CHECK(ToBytes(sk) == Hex(t["sk"]));
        BOOST_CHECK(ToBytes(pk) == Hex(t["pk"]));
        ++count;
    }
    BOOST_CHECK_EQUAL(count, 10U);
}

void RunAcvpSigGen()
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::slhdsa_acvp));
    size_t internal_det{0}, internal_hedged{0}, pure_det{0}, pure_hedged{0};
    for (const UniValue& t : data["sigGen"].getValues()) {
        const bool deterministic{t["deterministic"].get_bool()};
        const Bytes addrnd{deterministic ? Bytes{} : Hex(t["additionalRandomness"])};
        const Bytes msg{Hex(t["message"])};
        const Sk sk{Fixed<slhdsa::SECRET_KEY_SIZE>(Hex(t["sk"]))};
        Sig sig{};
        if (t["signatureInterface"].get_str() == "internal") {
            BOOST_CHECK(slhdsa::SignInternal(msg, sk, addrnd, sig));
            (deterministic ? internal_det : internal_hedged)++;
        } else {
            BOOST_CHECK(slhdsa::Sign(msg, Hex(t["context"]), sk, addrnd, sig));
            (deterministic ? pure_det : pure_hedged)++;
        }
        BOOST_CHECK(ToBytes(sig) == Hex(t["signature"]));
    }
    BOOST_CHECK_EQUAL(internal_det, 7U);
    BOOST_CHECK_EQUAL(internal_hedged, 7U);
    BOOST_CHECK_EQUAL(pure_det, 7U);
    BOOST_CHECK_EQUAL(pure_hedged, 7U);
}

void RunAcvpSigVer()
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::slhdsa_acvp));
    size_t internal_cases{0}, pure_cases{0};
    for (const UniValue& t : data["sigVer"].getValues()) {
        const Bytes msg{Hex(t["message"])};
        const Bytes sig_bytes{Hex(t["signature"])};
        const Pk pk{Fixed<slhdsa::PUBLIC_KEY_SIZE>(Hex(t["pk"]))};
        const bool expected{t["testPassed"].get_bool()};
        if (t["signatureInterface"].get_str() == "internal") {
            BOOST_CHECK_EQUAL(slhdsa::VerifyInternal(msg, sig_bytes, pk), expected);
            ++internal_cases;
        } else {
            BOOST_CHECK_EQUAL(slhdsa::Verify(msg, Hex(t["context"]), sig_bytes, pk), expected);
            ++pure_cases;
        }
    }
    BOOST_CHECK_EQUAL(internal_cases, 14U);
    BOOST_CHECK_EQUAL(pure_cases, 14U);
}

BOOST_AUTO_TEST_CASE(acvp_key_gen)
{
    RunAcvpKeyGen();
}

BOOST_AUTO_TEST_CASE(acvp_sig_gen)
{
    RunAcvpSigGen();
}

BOOST_AUTO_TEST_CASE(acvp_sig_ver)
{
    RunAcvpSigVer();
}

/** The ACVP vectors under every path the build and the CPU provide; the dispatch is restored afterwards. */
BOOST_AUTO_TEST_CASE(acvp_every_path)
{
    for (const auto impl : {sha256_multi::Impl::SHANI, sha256_multi::Impl::NEON, sha256_multi::Impl::SCALAR}) {
        if (!sha256_multi::Available(impl)) continue;
        BOOST_REQUIRE(sha256_multi::Force(impl));
        RunAcvpKeyGen();
        RunAcvpSigGen();
        RunAcvpSigVer();
    }
    sha256_multi::Autodetect();
}

BOOST_AUTO_TEST_CASE(round_trip)
{
    FastRandomContext rng{/*fDeterministic=*/true};
    for (int i = 0; i < 20; ++i) {
        Sk sk{};
        Pk pk{};
        RandomKeyPair(rng, sk, pk);
        const Bytes msg{rng.randbytes<unsigned char>(static_cast<size_t>(i) * 7)};
        const Bytes ctx{rng.randbytes<unsigned char>(static_cast<size_t>(i))};

        Sig sig{};
        BOOST_REQUIRE(slhdsa::Sign(msg, ctx, sk, {}, sig));
        BOOST_CHECK(slhdsa::Verify(msg, ctx, sig, pk));

        const Bytes addrnd{rng.randbytes<unsigned char>(slhdsa::ADDRND_SIZE)};
        BOOST_REQUIRE(slhdsa::Sign(msg, ctx, sk, addrnd, sig));
        BOOST_CHECK(slhdsa::Verify(msg, ctx, sig, pk));
    }
}

BOOST_AUTO_TEST_CASE(reject_single_bit_flips)
{
    FastRandomContext rng{/*fDeterministic=*/true};
    Sk sk{};
    Pk pk{};
    RandomKeyPair(rng, sk, pk);
    const Bytes msg{rng.randbytes<unsigned char>(64)};
    const Bytes ctx{rng.randbytes<unsigned char>(32)};
    Sig sig{};
    BOOST_REQUIRE(slhdsa::Sign(msg, ctx, sk, {}, sig));
    BOOST_REQUIRE(slhdsa::Verify(msg, ctx, sig, pk));

    for (int i = 0; i < 200; ++i) {
        Bytes s{ToBytes(sig)};
        FlipRandomBit(s, rng);
        BOOST_CHECK(!slhdsa::Verify(msg, ctx, s, pk));

        Bytes m{msg};
        FlipRandomBit(m, rng);
        BOOST_CHECK(!slhdsa::Verify(m, ctx, sig, pk));

        Bytes c{ctx};
        FlipRandomBit(c, rng);
        BOOST_CHECK(!slhdsa::Verify(msg, c, sig, pk));

        Bytes p{ToBytes(pk)};
        FlipRandomBit(p, rng);
        BOOST_CHECK(!slhdsa::Verify(msg, ctx, sig, Fixed<slhdsa::PUBLIC_KEY_SIZE>(p)));
    }
}

BOOST_AUTO_TEST_CASE(sizes)
{
    FastRandomContext rng{/*fDeterministic=*/true};
    Sk sk{};
    Pk pk{};
    RandomKeyPair(rng, sk, pk);
    const Bytes msg{rng.randbytes<unsigned char>(32)};
    Sig sig{};
    BOOST_REQUIRE(slhdsa::Sign(msg, {}, sk, {}, sig));
    const Bytes valid{ToBytes(sig)};
    // The pure signature covers M' = 0x00 || 0x00 || msg, which is the message VerifyInternal takes for it.
    Bytes framed{0x00, 0x00};
    framed.insert(framed.end(), msg.begin(), msg.end());
    BOOST_CHECK(slhdsa::VerifyInternal(framed, valid, pk));
    BOOST_CHECK(slhdsa::Verify(msg, {}, valid, pk));

    // 16,223 bytes: the valid signature truncated by one byte. 16,225 bytes: the valid signature plus one byte.
    Bytes truncated{valid.begin(), valid.end() - 1};
    Bytes extended{valid};
    extended.push_back(0x00);
    // The 16,225-byte case runs first: without the length guard it fails here, before the shorter inputs read past their ends.
    for (const Bytes& bad : {extended, truncated, Bytes{}, Bytes(valid.begin(), valid.begin() + 1)}) {
        BOOST_CHECK(!slhdsa::VerifyInternal(framed, bad, pk));
        BOOST_CHECK(!slhdsa::Verify(msg, {}, bad, pk));
    }
    BOOST_CHECK_EQUAL(truncated.size(), 16223U);
    BOOST_CHECK_EQUAL(extended.size(), 16225U);

    // Context: 255 bytes is the largest accepted, 256 is rejected by Sign and Verify.
    const Bytes ctx255(255, 0x5a);
    const Bytes ctx256(256, 0x5a);
    BOOST_CHECK(slhdsa::Sign(msg, ctx255, sk, {}, sig));
    BOOST_CHECK(slhdsa::Verify(msg, ctx255, sig, pk));
    BOOST_CHECK(!slhdsa::Sign(msg, ctx256, sk, {}, sig));
    BOOST_CHECK(!slhdsa::Verify(msg, ctx256, valid, pk));

    // addrnd: empty and 24 bytes are accepted; any other size makes signing fail.
    for (const size_t n : {size_t{1}, size_t{23}, size_t{25}}) {
        const Bytes addrnd(n, 0x42);
        BOOST_CHECK(!slhdsa::SignInternal(msg, sk, addrnd, sig));
        BOOST_CHECK(!slhdsa::Sign(msg, {}, sk, addrnd, sig));
    }
}

BOOST_AUTO_TEST_CASE(determinism)
{
    FastRandomContext rng{/*fDeterministic=*/true};
    Sk sk{};
    Pk pk{};
    RandomKeyPair(rng, sk, pk);
    const Bytes msg{rng.randbytes<unsigned char>(48)};

    Sig first{};
    Sig second{};
    BOOST_REQUIRE(slhdsa::Sign(msg, {}, sk, {}, first));
    BOOST_REQUIRE(slhdsa::Sign(msg, {}, sk, {}, second));
    BOOST_CHECK(first == second);

    const std::array<unsigned char, slhdsa::ADDRND_SIZE> addrnd_a{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17};
    std::array<unsigned char, slhdsa::ADDRND_SIZE> addrnd_b{addrnd_a};
    addrnd_b[0] ^= 0x80;

    BOOST_REQUIRE(slhdsa::Sign(msg, {}, sk, addrnd_a, first));
    BOOST_REQUIRE(slhdsa::Sign(msg, {}, sk, addrnd_a, second));
    BOOST_CHECK(first == second);

    BOOST_REQUIRE(slhdsa::Sign(msg, {}, sk, addrnd_b, second));
    BOOST_CHECK(first != second);
}

BOOST_AUTO_TEST_CASE(root_and_seed_bit_flips_rejected)
{
    FastRandomContext rng{/*fDeterministic=*/true};
    Sk sk{};
    Pk pk{};
    RandomKeyPair(rng, sk, pk);
    const Bytes msg{rng.randbytes<unsigned char>(32)};
    Sig sig{};
    BOOST_REQUIRE(slhdsa::Sign(msg, {}, sk, {}, sig));
    BOOST_REQUIRE(slhdsa::Verify(msg, {}, sig, pk));

    // pk = PK.seed (bytes 0..23) || PK.root (bytes 24..47). A flip in PK.seed changes every hash, and a flip in the
    // root changes H_msg, so both are rejected before the final root comparison.
    constexpr size_t N{24};
    for (const size_t pos : {size_t{0}, size_t{23}, N + 0, N + 16, N + 20, N + 23}) {
        Pk bad{pk};
        bad[pos] ^= 0x01;
        BOOST_CHECK(!slhdsa::Verify(msg, {}, sig, bad));
    }

    // Only the final comparison of the computed root with PK.root can reject the following. The signer takes PK.root
    // from the secret key (bytes 72..95) and H_msg digests that value, so a key whose root is altered in byte k gives
    // a signature whose digest matches the altered public key. The tree itself still computes the true root, which
    // differs from the altered one in byte k alone. Verify must reject it.
    constexpr size_t SK_ROOT{3 * N};
    for (const size_t k : {size_t{0}, size_t{16}, size_t{20}, size_t{23}}) {
        Sk forged_sk{sk};
        forged_sk[SK_ROOT + k] ^= 0x01;
        Pk forged_pk{pk};
        forged_pk[N + k] ^= 0x01;
        Sig forged{};
        BOOST_REQUIRE(slhdsa::Sign(msg, {}, forged_sk, {}, forged));
        BOOST_CHECK(!slhdsa::Verify(msg, {}, forged, forged_pk));
    }
}

BOOST_AUTO_TEST_CASE(large_message_bad_size_rejected)
{
    FastRandomContext rng{/*fDeterministic=*/true};
    Sk sk{};
    Pk pk{};
    RandomKeyPair(rng, sk, pk);
    const Bytes msg{rng.randbytes<unsigned char>(32)};
    Sig sig{};
    BOOST_REQUIRE(slhdsa::Sign(msg, {}, sk, {}, sig));
    const Bytes valid{ToBytes(sig)};
    const Bytes truncated{valid.begin(), valid.end() - 1};

    // A 1 MiB message with a 16,223-byte signature, and with a 1-byte addrnd: rejected on size.
    const Bytes big(1 << 20, 0x37);
    BOOST_CHECK(!slhdsa::VerifyInternal(big, truncated, pk));
    BOOST_CHECK(!slhdsa::Verify(big, {}, truncated, pk));
    const Bytes bad_addrnd(1, 0x42);
    BOOST_CHECK(!slhdsa::SignInternal(big, sk, bad_addrnd, sig));
    BOOST_CHECK(!slhdsa::Sign(big, {}, sk, bad_addrnd, sig));
    // The right size on the same 1 MiB message is hashed and does not verify: the signature is for msg.
    BOOST_CHECK(!slhdsa::Verify(big, {}, valid, pk));
}
BOOST_AUTO_TEST_SUITE_END()

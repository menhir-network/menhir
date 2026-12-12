// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/mlkem.h>
#include <crypto/sha3.h>
#include <test/data/mlkem1024_acvp.json.h>
#include <test/data/mlkem_acvp.json.h>
#include <test/data/sha3_acvp.json.h>
#include <test/data/sha3_rate_vectors.json.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <algorithm>
#include <array>
#include <string_view>
#include <vector>
#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(mlkem_tests)
namespace
{
using Bytes = std::vector<unsigned char>;
Bytes Hex(const UniValue &value) { return ParseHex(value.get_str()); }
template <size_t N> std::array<unsigned char, N> Fixed(const Bytes &b)
{
    BOOST_REQUIRE_EQUAL(b.size(), N);
    std::array<unsigned char, N> result{};
    std::copy(b.begin(), b.end(), result.begin());
    return result;
}
template <size_t N> Bytes Vec(const std::array<unsigned char, N> &a) { return {a.begin(), a.end()}; }
} // namespace
// The ML-KEM-768 and ML-KEM-1024 vectors are the ACVP-Server (975de31) internal projections, each filtered to one
// parameter set (see the .commit records of the data files). The same checks run on both sets.
template <typename Set>
void CheckAcvp(const UniValue &data)
{
    for (const UniValue &t : data["keyGen"].getValues()) {
        std::array<unsigned char, Set::PUBLIC_KEY_SIZE> ek{};
        std::array<unsigned char, Set::SECRET_KEY_SIZE> dk{};
        Set::KeyGen(Fixed<32>(Hex(t["d"])), Fixed<32>(Hex(t["z"])), ek, dk);
        BOOST_CHECK(Vec(ek) == Hex(t["ek"]));
        BOOST_CHECK(Vec(dk) == Hex(t["dk"]));
    }
    BOOST_CHECK_EQUAL(data["keyGen"].size(), 25U);
    for (const UniValue &t : data["encapsulation"].getValues()) {
        std::array<unsigned char, Set::CIPHERTEXT_SIZE> c{};
        std::array<unsigned char, 32> k{};
        BOOST_REQUIRE(Set::Encaps(Fixed<Set::PUBLIC_KEY_SIZE>(Hex(t["ek"])), Fixed<32>(Hex(t["m"])), c, k));
        BOOST_CHECK(Vec(c) == Hex(t["c"]));
        BOOST_CHECK(Vec(k) == Hex(t["k"]));
    }
    BOOST_CHECK_EQUAL(data["encapsulation"].size(), 25U);
    for (const UniValue &t : data["decapsulation"].getValues()) {
        std::array<unsigned char, 32> k{};
        BOOST_REQUIRE(Set::Decaps(Fixed<Set::SECRET_KEY_SIZE>(Hex(t["dk"])), Fixed<Set::CIPHERTEXT_SIZE>(Hex(t["c"])), k));
        BOOST_CHECK(Vec(k) == Hex(t["k"]));
    }
    BOOST_CHECK_EQUAL(data["decapsulation"].size(), 10U);
    for (const UniValue &t : data["encapsulationKeyCheck"].getValues()) {
        BOOST_CHECK_EQUAL(Set::CheckPublicKey(Hex(t["ek"])), t["testPassed"].get_bool());
    }
    BOOST_CHECK_EQUAL(data["encapsulationKeyCheck"].size(), 10U);
    for (const UniValue &t : data["decapsulationKeyCheck"].getValues()) {
        BOOST_CHECK_EQUAL(Set::CheckSecretKey(Hex(t["dk"])), t["testPassed"].get_bool());
    }
    BOOST_CHECK_EQUAL(data["decapsulationKeyCheck"].size(), 10U);
}

template <typename Set>
void CheckMalformedAndRejection(const UniValue &data)
{
    // dk = s || ek || H(ek) || z: ek starts at 384 k, H(ek) at SECRET_KEY_SIZE - 64 and z at SECRET_KEY_SIZE - 32.
    constexpr size_t EK_OFFSET{Set::SECRET_KEY_SIZE - 64 - Set::PUBLIC_KEY_SIZE};
    constexpr size_t POLYS{(Set::PUBLIC_KEY_SIZE - 32) / 384};
    const auto &t = data["keyGen"][0];
    const auto ek = Fixed<Set::PUBLIC_KEY_SIZE>(Hex(t["ek"]));
    const auto dk = Fixed<Set::SECRET_KEY_SIZE>(Hex(t["dk"]));
    BOOST_CHECK(!Set::CheckPublicKey(std::span<const unsigned char>{}));
    BOOST_CHECK(!Set::CheckSecretKey(std::span<const unsigned char>{}));
    auto bad_dk = dk;
    bad_dk[Set::SECRET_KEY_SIZE - 64] ^= 1;
    BOOST_CHECK(!Set::CheckSecretKey(bad_dk));
    // Coefficient 0 of every polynomial of the key set to 3329 (= q) and to 4095: each must fail the FIPS 203 7.2 check.
    for (size_t poly = 0; poly < POLYS; ++poly) {
        for (unsigned value : {3329U, 4095U}) {
            auto bad = ek;
            bad[poly * 384] = value & 255;
            bad[poly * 384 + 1] = (bad[poly * 384 + 1] & 0xf0) | (value >> 8);
            BOOST_CHECK(!Set::CheckPublicKey(bad));
            std::array<unsigned char, Set::CIPHERTEXT_SIZE> ct{};
            std::array<unsigned char, 32> k{}, m{};
            BOOST_CHECK(!Set::Encaps(bad, m, ct, k));
        }
    }
    std::array<unsigned char, Set::CIPHERTEXT_SIZE> ct{};
    std::array<unsigned char, 32> k{}, expected{};
    BOOST_CHECK(Set::Decaps(dk, ct, k));
    const auto unchanged = k;
    BOOST_CHECK(!Set::Decaps(bad_dk, ct, k));
    BOOST_CHECK(k == unchanged);
    bad_dk = dk;
    bad_dk[EK_OFFSET] ^= 1;
    BOOST_CHECK(!Set::Decaps(bad_dk, ct, k));
    BOOST_CHECK(k == unchanged);
    BOOST_CHECK(!Set::Decaps(std::span<const unsigned char>{dk}.first(dk.size() - 1), ct, k));
    BOOST_CHECK(!Set::Decaps(dk, std::span<const unsigned char>{ct}.first(ct.size() - 1), k));
    BOOST_CHECK(k == unchanged);
    // Implicit rejection: the secret of an invalid ciphertext is J(z || c), with z the last 32 bytes of dk.
    SHAKE256().Write(std::span<const unsigned char>{dk}.last(32)).Write(ct).Squeeze(expected);
    BOOST_CHECK(k == expected);
}

BOOST_AUTO_TEST_CASE(sizes)
{
    BOOST_CHECK_EQUAL(mlkem::MLKEM768::PUBLIC_KEY_SIZE, 1184U);
    BOOST_CHECK_EQUAL(mlkem::MLKEM768::SECRET_KEY_SIZE, 2400U);
    BOOST_CHECK_EQUAL(mlkem::MLKEM768::CIPHERTEXT_SIZE, 1088U);
    BOOST_CHECK_EQUAL(mlkem::MLKEM1024::PUBLIC_KEY_SIZE, 1568U);
    BOOST_CHECK_EQUAL(mlkem::MLKEM1024::SECRET_KEY_SIZE, 3168U);
    BOOST_CHECK_EQUAL(mlkem::MLKEM1024::CIPHERTEXT_SIZE, 1568U);
}

BOOST_AUTO_TEST_CASE(acvp_768)
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::mlkem_acvp));
    CheckAcvp<mlkem::MLKEM768>(data);
}

BOOST_AUTO_TEST_CASE(acvp_1024)
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::mlkem1024_acvp));
    CheckAcvp<mlkem::MLKEM1024>(data);
}

BOOST_AUTO_TEST_CASE(malformed_and_rejection_768)
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::mlkem_acvp));
    CheckMalformedAndRejection<mlkem::MLKEM768>(data);
}

BOOST_AUTO_TEST_CASE(malformed_and_rejection_1024)
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::mlkem1024_acvp));
    CheckMalformedAndRejection<mlkem::MLKEM1024>(data);
}

BOOST_AUTO_TEST_CASE(sha3_acvp)
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::sha3_acvp));
    for (const auto *name : {"SHA3-512-2.0", "SHAKE-128-1.0", "SHAKE-256-1.0"}) {
        const auto &tests = data[name].getValues();
        BOOST_REQUIRE_GE(tests.size(), 10U);
        for (const UniValue &t : tests) {
            const int len = t["len"].getInt<int>();
            BOOST_REQUIRE(len % 8 == 0);
            Bytes msg = Hex(t["msg"]), md = Hex(t["md"]);
            msg.resize(len / 8);
            if (t["testType"].get_str() == "VOT") {
                BOOST_REQUIRE(md.size() == static_cast<size_t>(t["outLen"].getInt<int>()) / 8);
            }
            Bytes actual(md.size());
            if (std::string_view{name} == "SHA3-512-2.0") SHA3_512().Write(msg).Finalize(actual);
            else if (std::string_view{name} == "SHAKE-128-1.0") SHAKE128().Write(msg).Squeeze(actual);
            else SHAKE256().Write(msg).Squeeze(actual);
            BOOST_CHECK(actual == md);
        }
    }
}

// MNH-26.3: vectors at the sponge rate boundary, generated by contrib/menhir/sha3_rate_vectors.py
// (hashlib, cross-checked against OpenSSL); ACVP has no byte-aligned vector at these lengths.
BOOST_AUTO_TEST_CASE(sha3_rate)
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::sha3_rate_vectors));
    for (const auto *name : {"SHA3-512-2.0", "SHAKE-128-1.0", "SHAKE-256-1.0"}) {
        const auto &tests = data[name].getValues();
        BOOST_REQUIRE_GE(tests.size(), 3U);
        for (const UniValue &t : tests) {
            const int len = t["len"].getInt<int>();
            BOOST_REQUIRE(len % 8 == 0);
            Bytes msg = Hex(t["msg"]), md = Hex(t["md"]);
            BOOST_REQUIRE(msg.size() == static_cast<size_t>(len) / 8);
            BOOST_REQUIRE(md.size() == static_cast<size_t>(t["outLen"].getInt<int>()) / 8);
            Bytes actual(md.size());
            if (std::string_view{name} == "SHA3-512-2.0") SHA3_512().Write(msg).Finalize(actual);
            else if (std::string_view{name} == "SHAKE-128-1.0") SHAKE128().Write(msg).Squeeze(actual);
            else SHAKE256().Write(msg).Squeeze(actual);
            BOOST_CHECK(actual == md);
        }
    }
    BOOST_CHECK_EQUAL(data["SHA3-512-2.0"].size(), 3U);
    BOOST_CHECK_EQUAL(data["SHAKE-128-1.0"].size(), 6U);
    BOOST_CHECK_EQUAL(data["SHAKE-256-1.0"].size(), 6U);
}

BOOST_AUTO_TEST_CASE(sha3_examples)
{
    const Bytes empty{}, short_msg{'a', 'b', 'c'}, long_msg(200, 0xa3);
    const auto check = [](const Bytes &input, const char *a, const char *b, const char *c) {
        SHAKE128 h128;
        SHAKE256 h256;
        SHA3_512 h512;
        const size_t split{input.size() / 2};
        std::span<const unsigned char> msg{input};
        h128.Write(msg.first(split)).Write(msg.subspan(split));
        h256.Write(msg.first(split)).Write(msg.subspan(split));
        h512.Write(msg.first(split)).Write(msg.subspan(split));
        Bytes x{ParseHex(a)}, y{ParseHex(b)}, z{ParseHex(c)};
        Bytes actual_x(x.size()), actual_y(y.size()), actual_z(z.size());
        h128.Squeeze(std::span<unsigned char>{actual_x}.first(7));
        h128.Squeeze(std::span<unsigned char>{actual_x}.subspan(7));
        h256.Squeeze(std::span<unsigned char>{actual_y}.first(13));
        h256.Squeeze(std::span<unsigned char>{actual_y}.subspan(13));
        h512.Finalize(actual_z);
        BOOST_CHECK(actual_x == x);
        BOOST_CHECK(actual_y == y);
        BOOST_CHECK(actual_z == z);
        h128.Reset().Write(msg).Squeeze(actual_x);
        h256.Reset().Write(msg).Squeeze(actual_y);
        h512.Reset().Write(msg).Finalize(actual_z);
        BOOST_CHECK(actual_x == x);
        BOOST_CHECK(actual_y == y);
        BOOST_CHECK(actual_z == z);
    };
    check(empty,
          "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef263cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8"
          "a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2badfd6dfaac359a5efbb7bcc"
          "4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdefaee7"
          "eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32def58538b8d23f877",
          "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479a"
          "b48640292eacb3b7c4be141e96616fb13957692cc7edd0b45ae3dc07223c8e92937bef84bc0eab862853349ec75546f58fb7c2775c38"
          "462c5010d846c185c15111e595522a6bcd16cf86f3d122109e3b1fdd943b6aec468a2d621a7c06c6a957c62b54dafc3be87567d67723"
          "1395f6147293b68ceab7a9e0c58d864e8efde4e1b9a46cbe854713672f5caaae314ed9083dab",
          "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6"
          "d3e301758586281dcd26");
    check(short_msg,
          "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc844c50af32acd3f2cdd066568706f509bc1bdde58295d"
          "ae3f891a9a0fca5783789a41f8611214ce612394df286a62d1a2252aa94db9c538956c717dc2bed4f232a0294c857c730aa16067ac10"
          "62f1201fb0d377cfb9cde4c63599b27f3462bba4a0ed296c801f9ff7f57302bb3076ee145f97a32ae68e76ab66c48d51675bd49acc29"
          "082f5647584e6aa01b3f5af057805f973ff8ecb8b226ac32ada6f01c1fcd4818cb006aa5b4cd",
          "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a1"
          "2a4feb06bd8801e751e41385141204f329979fd3047a13c5657724ada64d2470157b3cdc288620944d78dbcddbd912993f0913f164fb"
          "2ce95131a2d09a3e6d51cbfc622720d7a75c6334e8a2d7ec71a7cc29cf0ea610eeff1a588290a53000faa79932becec0bd3cd0b33a7e"
          "5d397fed1ada9442b99903f4dcfd8559ed3950faf40fe6f3b5d710ed3b677513771af6bfe119",
          "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408"
          "d5a56592f8274eec53f0");
    check(long_msg,
          "131ab8d2b594946b9c81333f9bb6e0ce75c3b93104fa3469d3917457385da037cf232ef7164a6d1eb448c8908186ad852d3f85a5cf28"
          "da1ab6fe3438171978467f1c05d58c7ef38c284c41f6c2221a76f12ab1c04082660250802294fb87180213fdef5b0ecb7df50ca1f855"
          "5be14d32e10f6edcde892c09424b29f597afc270c904556bfcb47a7d40778d390923642b3cbd0579e60908d5a000c1d08b98ef933f80"
          "6445bf87f8b009ba9e94f7266122ed7ac24e5e266c42a82fa1bbefb7b8db0066e16a85e0493f",
          "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d2d700caae7396ece96604440577da4f3aa22aeb8857f"
          "961c4cd8e06f0ae6610b1048a7f64e1074cd629e85ad7566048efc4fb500b486a3309a8f26724c0ed628001a1099422468de726f1061"
          "d99eb9e93604d5aa7467d4b1bd6484582a384317d7f47d750b8f5499512bb85a226c4243556e696f6bd072c5aa2d9b69730244b56853"
          "d16970ad817e213e470618178001c9fb56c54fefa5fee67d2da524bb3b0b61ef0e9114a92cdb",
          "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca81b7c13c30adf52a3659584739a2df46be589c51ca1a4"
          "a8416df6545a1ce8ba00");
}
BOOST_AUTO_TEST_SUITE_END()

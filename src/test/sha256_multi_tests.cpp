// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/sha256.h>
#include <crypto/sha256_multi.h>
#include <random.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(sha256_multi_tests)

namespace {

using Block = std::array<unsigned char, 64>;
using Words = std::array<uint32_t, 8>;
using sha256_multi::Impl;
using sha256_multi::LANES;

/** SHA-256 initial hash value, FIPS 180-4 section 5.3.3. */
constexpr Words IV{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

/** The paths this build and this CPU run, the fastest first. */
std::vector<Impl> AvailablePaths()
{
    std::vector<Impl> out;
    for (const Impl impl : {Impl::SHANI, Impl::NEON, Impl::SCALAR}) {
        if (sha256_multi::Available(impl)) out.push_back(impl);
    }
    return out;
}

/** One block for a message of at most 55 bytes, padded as FIPS 180-4 section 5.1.1 says. */
Block PadBlock(std::span<const unsigned char> msg)
{
    BOOST_REQUIRE_LE(msg.size(), 55U);
    Block block{};
    std::copy(msg.begin(), msg.end(), block.begin());
    block[msg.size()] = 0x80;
    const uint64_t bits{msg.size() * 8};
    for (size_t i = 0; i < 8; ++i) block[56 + i] = static_cast<unsigned char>(bits >> (56 - 8 * i));
    return block;
}

/** The big-endian bytes of the eight words of a compression output: the digest after the last block. */
std::array<unsigned char, 32> Digest(const uint32_t* words)
{
    std::array<unsigned char, 32> out{};
    for (size_t i = 0; i < 8; ++i) {
        for (size_t j = 0; j < 4; ++j) out[4 * i + j] = static_cast<unsigned char>(words[i] >> (24 - 8 * j));
    }
    return out;
}

/** The scalar reference: one compression of block from state, through the single-block transform. */
Words Reference(const Words& state, const Block& block)
{
    Words out{state};
    SHA256Transform(out.data(), block.data(), 1);
    return out;
}

} // namespace

BOOST_AUTO_TEST_CASE(reference_matches_csha256)
{
    FastRandomContext rng{/*fDeterministic=*/true};
    for (size_t len = 0; len <= 55; ++len) {
        for (int it = 0; it < 50; ++it) {
            const std::vector<unsigned char> msg{rng.randbytes<unsigned char>(len)};
            unsigned char expected[CSHA256::OUTPUT_SIZE];
            CSHA256{}.Write(msg.data(), msg.size()).Finalize(expected);
            const Block block{PadBlock(msg)};
            const Words out{Reference(IV, block)};
            BOOST_REQUIRE(Digest(out.data()) == std::to_array(expected));
        }
    }
}

BOOST_AUTO_TEST_CASE(known_answers_every_path)
{
    const Block abc{PadBlock(std::vector<unsigned char>{'a', 'b', 'c'})};
    const Block empty{PadBlock({})};
    const unsigned char* blocks[LANES] = {abc.data(), empty.data(), abc.data(), empty.data()};
    for (const Impl impl : AvailablePaths()) {
        BOOST_REQUIRE(sha256_multi::Force(impl));
        uint32_t out[LANES][8];
        sha256_multi::Compress4(IV.data(), blocks, out);
        BOOST_CHECK_EQUAL(HexStr(Digest(out[0])), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        BOOST_CHECK_EQUAL(HexStr(Digest(out[1])), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        BOOST_CHECK_EQUAL(HexStr(Digest(out[2])), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        BOOST_CHECK_EQUAL(HexStr(Digest(out[3])), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
    sha256_multi::Autodetect();
}

/**
 * Every path against the scalar path, on 10,000 random inputs for each length the scheme hashes (46 bytes: the
 * ADRSc and the n = 24 byte value of F and PRF), and for the other single-block lengths. Each lane has its own
 * block, so a lane swapped with another lane changes the output of both and the check goes red.
 */
BOOST_AUTO_TEST_CASE(differential_every_path_random_inputs)
{
    FastRandomContext rng{/*fDeterministic=*/true};
    constexpr std::array<size_t, 4> LENGTHS{0, 13, 46, 55};
    for (const Impl impl : AvailablePaths()) {
        if (impl == Impl::SCALAR) continue;
        BOOST_REQUIRE(sha256_multi::Force(impl));
        for (const size_t len : LENGTHS) {
            for (int it = 0; it < 10000; ++it) {
                Words state{};
                for (auto& w : state) w = rng.rand32();
                std::array<Block, LANES> blocks{};
                const unsigned char* ptrs[LANES];
                for (size_t k = 0; k < LANES; ++k) {
                    const std::vector<unsigned char> msg{rng.randbytes<unsigned char>(len)};
                    blocks[k] = PadBlock(msg);
                    ptrs[k] = blocks[k].data();
                }
                uint32_t out[LANES][8];
                sha256_multi::Compress4(state.data(), ptrs, out);
                for (size_t k = 0; k < LANES; ++k) {
                    const Words expected{Reference(state, blocks[k])};
                    BOOST_REQUIRE_MESSAGE(std::equal(expected.begin(), expected.end(), out[k]),
                                          "path " << sha256_multi::Name(impl) << " lane " << k << " len " << len << " iteration " << it);
                }
            }
        }
    }
    sha256_multi::Autodetect();
}

/** Forcing a path the build or the CPU lacks is refused: the active path does not change and nothing crashes. */
BOOST_AUTO_TEST_CASE(force_refuses_unavailable_path)
{
    const Block empty{PadBlock({})};
    const unsigned char* blocks[LANES] = {empty.data(), empty.data(), empty.data(), empty.data()};
    for (const Impl impl : {Impl::SCALAR, Impl::NEON, Impl::SHANI}) {
        const Impl before{sha256_multi::Active()};
        if (sha256_multi::Available(impl)) {
            BOOST_CHECK(sha256_multi::Force(impl));
            BOOST_CHECK(sha256_multi::Active() == impl);
        } else {
            BOOST_CHECK(!sha256_multi::Force(impl));
            BOOST_CHECK(sha256_multi::Active() == before);
            uint32_t out[LANES][8];
            sha256_multi::Compress4(IV.data(), blocks, out);
            BOOST_CHECK(Digest(out[0]) == Digest(Reference(IV, empty).data()));
        }
    }
    sha256_multi::Autodetect();
}

/** The names, and a value that is no implementation: named, unavailable and refused rather than run. */
BOOST_AUTO_TEST_CASE(names_and_unknown_values_are_refused)
{
    BOOST_CHECK_EQUAL(std::string{sha256_multi::Name(Impl::SCALAR)}, "scalar");
    BOOST_CHECK_EQUAL(std::string{sha256_multi::Name(Impl::NEON)}, "neon");
    BOOST_CHECK_EQUAL(std::string{sha256_multi::Name(Impl::SHANI)}, "shani");
    const auto unknown{static_cast<Impl>(0xff)};
    BOOST_CHECK_EQUAL(std::string{sha256_multi::Name(unknown)}, "unknown");
    BOOST_CHECK(!sha256_multi::Available(unknown));
    const Impl before{sha256_multi::Active()};
    BOOST_CHECK(!sha256_multi::Force(unknown));
    BOOST_CHECK(sha256_multi::Active() == before);
}

/** The dispatch rule of ADR 0012: SHANI first, then NEON, then SCALAR. */
BOOST_AUTO_TEST_CASE(preferred_order)
{
    BOOST_CHECK(sha256_multi::Preferred(true, true) == Impl::SHANI);
    BOOST_CHECK(sha256_multi::Preferred(true, false) == Impl::SHANI);
    BOOST_CHECK(sha256_multi::Preferred(false, true) == Impl::NEON);
    BOOST_CHECK(sha256_multi::Preferred(false, false) == Impl::SCALAR);
}

BOOST_AUTO_TEST_CASE(autodetect_selects_available_path)
{
    sha256_multi::Autodetect();
    BOOST_CHECK(sha256_multi::Available(sha256_multi::Active()));
    if (sha256_multi::Available(Impl::SHANI)) BOOST_CHECK(sha256_multi::Active() == Impl::SHANI);
}

BOOST_AUTO_TEST_SUITE_END()

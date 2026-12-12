// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <crypto/slhdsa.h>
#include <random.h>

#include <array>
#include <span>
#include <stdexcept>
#include <vector>

namespace {

struct KeyPair {
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk{};
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk{};
};

KeyPair FixedKeyPair()
{
    FastRandomContext rng{/*fDeterministic=*/true};
    const std::vector<unsigned char> seed{rng.randbytes<unsigned char>(slhdsa::SEED_SIZE)};
    KeyPair kp;
    slhdsa::KeyGen(std::span<const unsigned char, slhdsa::SEED_SIZE>{seed}, kp.sk, kp.pk);
    return kp;
}

} // namespace

static void SLHDSAKeyGen(benchmark::Bench& bench)
{
    FastRandomContext rng{/*fDeterministic=*/true};
    const std::vector<unsigned char> seed{rng.randbytes<unsigned char>(slhdsa::SEED_SIZE)};
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk{};
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk{};
    bench.run([&] {
        slhdsa::KeyGen(std::span<const unsigned char, slhdsa::SEED_SIZE>{seed}, sk, pk);
        ankerl::nanobench::doNotOptimizeAway(sk);
    });
}

static void SLHDSASign(benchmark::Bench& bench)
{
    const KeyPair kp{FixedKeyPair()};
    const std::vector<unsigned char> msg(32, 0x42);
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig{};
    bench.run([&] {
        const bool ok{slhdsa::Sign(msg, {}, kp.sk, {}, sig)};
        ankerl::nanobench::doNotOptimizeAway(ok);
        ankerl::nanobench::doNotOptimizeAway(sig);
    });
}

static void SLHDSAVerify(benchmark::Bench& bench)
{
    const KeyPair kp{FixedKeyPair()};
    const std::vector<unsigned char> msg(32, 0x42);
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig{};
    if (!slhdsa::Sign(msg, {}, kp.sk, {}, sig)) throw std::runtime_error("SLHDSAVerify: Sign failed");
    bench.run([&] {
        const bool ok{slhdsa::Verify(msg, {}, sig, kp.pk)};
        ankerl::nanobench::doNotOptimizeAway(ok);
    });
}

BENCHMARK(SLHDSAKeyGen);
BENCHMARK(SLHDSASign);
BENCHMARK(SLHDSAVerify);

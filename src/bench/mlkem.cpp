// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#include <bench/bench.h>
#include <crypto/mlkem.h>
#include <array>
#include <cassert>
namespace
{
template <typename Set>
struct Fixture {
    std::array<unsigned char, 32> d{}, z{}, m{}, k{};
    std::array<unsigned char, Set::PUBLIC_KEY_SIZE> ek{};
    std::array<unsigned char, Set::SECRET_KEY_SIZE> dk{};
    std::array<unsigned char, Set::CIPHERTEXT_SIZE> c{};
    Fixture()
    {
        Set::KeyGen(d, z, ek, dk);
        const bool ok{Set::Encaps(ek, m, c, k)};
        assert(ok);
    }
};
template <typename Set>
void KeyGenBench(benchmark::Bench &bench)
{
    Fixture<Set> f;
    bench.run([&] {
        Set::KeyGen(f.d, f.z, f.ek, f.dk);
        ankerl::nanobench::doNotOptimizeAway(f.dk);
    });
}
template <typename Set>
void EncapsBench(benchmark::Bench &bench)
{
    Fixture<Set> f;
    bench.run([&] {
        const bool ok{Set::Encaps(f.ek, f.m, f.c, f.k)};
        ankerl::nanobench::doNotOptimizeAway(ok);
        ankerl::nanobench::doNotOptimizeAway(f.c);
    });
}
template <typename Set>
void DecapsBench(benchmark::Bench &bench)
{
    Fixture<Set> f;
    bench.run([&] {
        Set::Decaps(f.dk, f.c, f.k);
        ankerl::nanobench::doNotOptimizeAway(f.k);
    });
}
void MLKEMKeyGen(benchmark::Bench &bench) { KeyGenBench<mlkem::MLKEM768>(bench); }
void MLKEMEncaps(benchmark::Bench &bench) { EncapsBench<mlkem::MLKEM768>(bench); }
void MLKEMDecaps(benchmark::Bench &bench) { DecapsBench<mlkem::MLKEM768>(bench); }
void MLKEM1024KeyGen(benchmark::Bench &bench) { KeyGenBench<mlkem::MLKEM1024>(bench); }
void MLKEM1024Encaps(benchmark::Bench &bench) { EncapsBench<mlkem::MLKEM1024>(bench); }
void MLKEM1024Decaps(benchmark::Bench &bench) { DecapsBench<mlkem::MLKEM1024>(bench); }
} // namespace
BENCHMARK(MLKEMKeyGen);
BENCHMARK(MLKEMEncaps);
BENCHMARK(MLKEMDecaps);
BENCHMARK(MLKEM1024KeyGen);
BENCHMARK(MLKEM1024Encaps);
BENCHMARK(MLKEM1024Decaps);

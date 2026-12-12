// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#include <crypto/mlkem.h>
#include <test/fuzz/fuzz.h>
#include <algorithm>
#include <array>
#include <cassert>
#include <span>
#include <vector>

FUZZ_TARGET(mlkem1024)
{
    using Set = mlkem::MLKEM1024;
    std::span<const uint8_t> input{buffer};
    const auto take = [&input](auto &dst) {
        const size_t n{std::min(input.size(), dst.size())};
        std::copy_n(input.begin(), n, dst.begin());
        input = input.subspan(n);
    };
    std::array<unsigned char, 32> d{}, z{}, k{};
    std::array<unsigned char, Set::PUBLIC_KEY_SIZE> ek{}, arbitrary_ek{};
    std::array<unsigned char, Set::SECRET_KEY_SIZE> dk{};
    std::array<unsigned char, Set::CIPHERTEXT_SIZE> c{};
    take(d);
    take(z);
    take(c);
    take(arbitrary_ek);
    Set::KeyGen(d, z, ek, dk);
    // Decaps on an arbitrary 1568-byte ciphertext: implicit rejection, no failure path for a valid key.
    (void)Set::Decaps(dk, c, k);
    // Encapsulation key check on an arbitrary 1568-byte input.
    (void)Set::CheckPublicKey(arbitrary_ek);
    // Decaps with a decapsulation key taken from the input, at whatever length it has.
    const std::vector<unsigned char> raw_dk(input.begin(), input.end());
    if (raw_dk.size() != Set::SECRET_KEY_SIZE) {
        assert(!Set::Decaps(raw_dk, c, k));
    } else {
        (void)Set::Decaps(raw_dk, c, k);
    }
    // Decaps with a KeyGen decapsulation key with bytes overwritten from the input.
    std::array<unsigned char, Set::SECRET_KEY_SIZE> bad_dk{dk};
    take(bad_dk);
    (void)Set::Decaps(bad_dk, c, k);
}

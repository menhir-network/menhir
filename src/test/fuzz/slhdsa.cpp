// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/sha256_multi.h>
#include <crypto/slhdsa.h>
#include <test/fuzz/fuzz.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <span>

// Input layout, all integers big endian:
//   ctx_len (2 bytes) || pk (48 bytes) || sig_len (2 bytes) || ctx (ctx_len bytes) || sig (sig_len bytes) || msg (rest)
// A field that runs past the end of the input is truncated to what is left; pk is zero-padded.
// ctx_len takes two bytes so a context above MAX_CONTEXT_SIZE (255) is expressible and the
// context-length assertion below is reachable; see src/test/fuzz/corpus/README.md.
/**
 * MNH_SLHDSA_PATH forces the multi-buffer SHA-256 path of the run (scalar, neon or shani; MNH-27). A path that this build
 * or CPU lacks is refused, and the run keeps the detected path; the refusal is printed, the run does not stop.
 */
namespace {

void InitPath()
{
    const char* want{std::getenv("MNH_SLHDSA_PATH")};
    if (want == nullptr) return;
    sha256_multi::Impl impl{sha256_multi::Impl::SCALAR};
    if (std::strcmp(want, "neon") == 0) {
        impl = sha256_multi::Impl::NEON;
    } else if (std::strcmp(want, "shani") == 0) {
        impl = sha256_multi::Impl::SHANI;
    } else if (std::strcmp(want, "scalar") != 0) {
        std::cerr << "slhdsa fuzz: unknown path " << want << ", keeping " << sha256_multi::Name(sha256_multi::Active()) << "\n";
        return;
    }
    if (sha256_multi::Force(impl)) {
        std::cerr << "slhdsa fuzz: forced path " << want << "\n";
    } else {
        std::cerr << "slhdsa fuzz: path " << want << " refused on this build or CPU, keeping " << sha256_multi::Name(sha256_multi::Active()) << "\n";
    }
}

} // namespace

FUZZ_TARGET(slhdsa, .init = InitPath)
{
    std::span<const uint8_t> rest{buffer};
    const auto take = [&rest](size_t n) {
        n = std::min(n, rest.size());
        const auto out{rest.first(n)};
        rest = rest.subspan(n);
        return out;
    };

    const auto ctx_len_field{take(2)};
    size_t ctx_len{0};
    for (const uint8_t b : ctx_len_field) ctx_len = (ctx_len << 8) | b;

    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk{};
    const auto pk_field{take(slhdsa::PUBLIC_KEY_SIZE)};
    std::copy(pk_field.begin(), pk_field.end(), pk.begin());

    const auto sig_len_field{take(2)};
    size_t sig_len{0};
    for (const uint8_t b : sig_len_field) sig_len = (sig_len << 8) | b;

    const auto ctx{take(ctx_len)};
    const auto sig{take(sig_len)};
    const auto msg{rest};

    const bool verified{slhdsa::Verify(msg, ctx, sig, pk)};
    const bool verified_internal{slhdsa::VerifyInternal(msg, sig, pk)};
    if (sig.size() != slhdsa::SIGNATURE_SIZE) assert(!verified && !verified_internal);
    if (ctx.size() > slhdsa::MAX_CONTEXT_SIZE) assert(!verified);
}

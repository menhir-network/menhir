// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/sha256_multi.h>

#include <crypto/sha256.h>
#include <crypto/slhdsa_count.h>

#include <atomic>
#include <cstdint>
#include <cstring>

#if defined(ENABLE_ARM_SHANI) && defined(__linux__)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif
#if defined(ENABLE_ARM_SHANI) && defined(__APPLE__)
#include <sys/sysctl.h>
#endif

namespace sha256_arm_shani {
void Transform4(const uint32_t* state, const unsigned char* const blocks[4], uint32_t out[4][8]);
} // namespace sha256_arm_shani

namespace sha256_neon {
void Compress4(const uint32_t state[8], const unsigned char* const blocks[4], uint32_t out[4][8]);
} // namespace sha256_neon

namespace sha256_multi {
namespace {

/** The ARM SHA-256 instructions: FEAT_SHA256, probed as sha256.cpp probes them. */
bool HaveArmShaNI()
{
#if defined(ENABLE_ARM_SHANI) && !defined(DISABLE_OPTIMIZED_SHA256)
#if defined(__linux__)
#if defined(__aarch64__) // 64-bit: the SHA2 bit is in AT_HWCAP, as sha256.cpp probes it
    return (getauxval(AT_HWCAP) & HWCAP_SHA2) != 0;
#else // 32-bit ARM
    return (getauxval(AT_HWCAP2) & HWCAP2_SHA2) != 0;
#endif
#elif defined(__APPLE__)
    int val{0};
    size_t len{sizeof(val)};
    return sysctlbyname("hw.optional.arm.FEAT_SHA256", &val, &len, nullptr, 0) == 0 && val != 0;
#else
    return false;
#endif
#else
    return false;
#endif
}

Impl Best()
{
    return Preferred(Available(Impl::SHANI), Available(Impl::NEON));
}

std::atomic<Impl>& ActiveImpl()
{
    static std::atomic<Impl> active{Best()};
    return active;
}

} // namespace

const char* Name(Impl impl)
{
    switch (impl) {
    case Impl::SCALAR: return "scalar";
    case Impl::NEON: return "neon";
    case Impl::SHANI: return "shani";
    }
    return "unknown";
}

Impl Active()
{
    return ActiveImpl().load(std::memory_order_relaxed);
}

bool Available(Impl impl)
{
    switch (impl) {
    case Impl::SCALAR:
        return true;
    case Impl::NEON:
#if defined(__aarch64__) && defined(__ARM_NEON) && !defined(DISABLE_OPTIMIZED_SHA256)
        return true;
#else
        return false;
#endif
    case Impl::SHANI:
        return HaveArmShaNI();
    }
    return false;
}

Impl Preferred(bool have_shani, bool have_neon)
{
    if (have_shani) return Impl::SHANI;
    if (have_neon) return Impl::NEON;
    return Impl::SCALAR;
}

bool Force(Impl impl)
{
    if (!Available(impl)) return false;
    ActiveImpl().store(impl, std::memory_order_relaxed);
    return true;
}

void Autodetect()
{
    ActiveImpl().store(Best(), std::memory_order_relaxed);
}

void Compress4(const uint32_t state[8], const unsigned char* const blocks[LANES], uint32_t out[LANES][8])
{
#ifdef MENHIR_SLHDSA_COUNT
    // The scalar path counts its lanes in SHA256Transform; the other paths compute all four lanes here.
    if (Active() != Impl::SCALAR) MNH_SLHDSA_COUNT_SHA256(LANES);
#endif
    switch (Active()) {
    case Impl::SHANI:
#if defined(ENABLE_ARM_SHANI)
        sha256_arm_shani::Transform4(state, blocks, out);
        return;
#else
        break;
#endif
    case Impl::NEON:
#if defined(__aarch64__) && defined(__ARM_NEON)
        sha256_neon::Compress4(state, blocks, out);
        return;
#else
        break;
#endif
    case Impl::SCALAR:
        break;
    }
    for (size_t k = 0; k < LANES; ++k) {
        std::memcpy(out[k], state, 8 * sizeof(uint32_t));
        SHA256Transform(out[k], blocks[k], 1);
    }
}

} // namespace sha256_multi

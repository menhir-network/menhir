// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_SHA256_MULTI_H
#define BITCOIN_CRYPTO_SHA256_MULTI_H

#include <cstddef>
#include <cstdint>

/**
 * Multi-buffer SHA-256 (MNH-27, ADR 0012): LANES independent single-block compressions that start from one common
 * state, as the F and PRF calls of SLH-DSA-SHA2-192s do (every call of one key shares the PK.seed midstate).
 */
namespace sha256_multi {

/** Blocks compressed by one Compress4 call. */
inline constexpr size_t LANES{4};

/** The implementations of Compress4. */
enum class Impl : uint8_t {
    SCALAR, //!< the single-block transform of sha256.cpp, one lane after another; every CPU
    NEON,   //!< four lanes in NEON vector elements; arm64, needs no SHA-256 instructions
    SHANI,  //!< four lanes round-interleaved with the ARM SHA-256 instructions; arm64 with FEAT_SHA256
};

/** Name of an implementation, for logs and reports. */
const char* Name(Impl impl);

/** The implementation Compress4 uses now. */
Impl Active();

/** Whether this build and this CPU can run the implementation. */
bool Available(Impl impl);

/** Selects impl. Returns false and keeps the active implementation when impl is not available. */
bool Force(Impl impl);

/** The dispatch rule: SHANI when the CPU has the instructions, else NEON when available, else SCALAR. */
Impl Preferred(bool have_shani, bool have_neon);

/** Selects the fastest available implementation, by Preferred. */
void Autodetect();

/**
 * Compresses LANES blocks of 64 bytes, each from the same starting state: out[k] is the state after blocks[k], as
 * eight words. state is not modified. out must not overlap state or any blocks[k]: the scalar path writes out[k]
 * before it reads later lanes.
 */
void Compress4(const uint32_t state[8], const unsigned char* const blocks[LANES], uint32_t out[LANES][8]);

} // namespace sha256_multi

#endif // BITCOIN_CRYPTO_SHA256_MULTI_H

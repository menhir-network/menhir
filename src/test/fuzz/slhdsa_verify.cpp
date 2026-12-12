// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/slhdsa.h>
#include <test/fuzz/fuzz.h>
#include <test/util/slhdsa_tuple.h>

#include <cassert>

// Differential fuzz target of MNH-21: expands the input into a concrete verification tuple
// (src/test/util/slhdsa_tuple.h, the same decoder the slhdsa_verify_cli tool uses) and runs
// slhdsa::Verify on it. The concrete tuples of the campaign corpus are replayed against OpenSSL
// by contrib/menhir/slhdsa_differential.py.
//
// Asserts:
// - determinism: the same tuple twice gives the same verdict;
// - a derived, unmutated signature verifies;
// - a derived signature with one byte flipped is rejected;
// - the size and context bounds of the pure interface hold.
FUZZ_TARGET(slhdsa_verify)
{
    const auto expanded{slhdsa_tuple::Expand(buffer)};
    const slhdsa_tuple::Tuple& t{expanded.tuple};

    const bool verified{slhdsa::Verify(t.msg, t.ctx, t.sig, t.pk)};
    const bool verified_again{slhdsa::Verify(t.msg, t.ctx, t.sig, t.pk)};

    // Expected verdict per disposition (-1: unconstrained). The checks are combined with
    // bitwise ops, not &&/||: every condition is evaluated for every input (no short-circuit
    // skip) and the only coverage branch left is the assert itself.
    constexpr int8_t kExpected[]{
        -1, // kLiteral
        1,  // kDerivedValid: must verify
        0,  // kDerivedFlipped: must be rejected
        -1, // kDerivedOther
    };
    const int8_t expect{kExpected[static_cast<size_t>(expanded.disposition)]};
    bool violation{false};
    violation |= (expect >= 0) & (verified != (expect == 1));
    violation |= (t.sig.size() != slhdsa::SIGNATURE_SIZE) & verified;
    violation |= (t.ctx.size() > slhdsa::MAX_CONTEXT_SIZE) & verified;
    violation |= verified != verified_again;
    assert(!violation);
}

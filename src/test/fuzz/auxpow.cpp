// Copyright (c) 2026 The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <chainparams.h>
#include <hash.h>
#include <pow.h>
#include <primitives/auxpow.h>
#include <primitives/block.h>
#include <streams.h>
#include <test/fuzz/fuzz.h>
#include <util/chaintype.h>

#include <cassert>
#include <cstdint>
#include <memory>
#include <string>

namespace {

void initialize_auxpow()
{
    SelectParams(ChainType::MNHREGTEST);
}

} // namespace

/**
 * MNH-11.2: the AuxPoW proof as the wire carries it. A proof that deserializes must respect the merge-mining limits
 * (DESIGN), must round-trip, and must give a verdict, never a crash, for the predicates of Check() and for the
 * proof-of-work dispatch of a header that carries it.
 */
FUZZ_TARGET(auxpow, .init = initialize_auxpow)
{
    CAuxPow aux;
    try {
        SpanReader{buffer} >> aux;
    } catch (const std::ios_base::failure&) {
        return;
    }
    assert(GetSerializeSize(aux) <= MAX_AUXPOW_SERIALIZED_SIZE);
    assert(aux.getCoinbase() != nullptr);

    DataStream ss;
    ss << aux;
    CAuxPow again;
    ss >> again;
    assert(GetSerializeSize(again) == GetSerializeSize(aux));

    const Consensus::Params& params{Params().GetConsensus()};
    // The Menhir block hash the proof is checked against: taken from the input, so that the root and slot predicates run.
    uint256 hash{};
    if (buffer.size() >= hash.size()) {
        std::copy(buffer.begin(), buffer.begin() + hash.size(), hash.begin());
    }
    std::string error;
    (void)aux.Check(hash, params.nAuxpowChainId, params.nAuxpowVersionBit, error);

    CBlockHeader header;
    header.nVersion = (1 << params.nAuxpowVersionBit) | (int32_t{params.nAuxpowChainId} << 16);
    header.nBits = arith_uint256(~arith_uint256(0) >> 1).GetCompact();
    header.auxpow = std::make_shared<const CAuxPow>(aux);
    (void)CheckProofOfWork(header, params, error);
}

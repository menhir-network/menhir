// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <primitives/auxpow.h>

#include <hash.h>
#include <logging.h>
#include <pow.h>
#include <primitives/block.h>
#include <script/script.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iterator>
#include <limits>
#include <memory>
#include <vector>

namespace {

/** The merged-mining magic, fa be 6d 6d, which must appear exactly once in the parent coinbase (Menhir; see DESIGN). */
constexpr std::array<uint8_t, 4> MERGED_MINING_MAGIC{0xfa, 0xbe, 'm', 'm'};

/** Decodes a 32-bit little-endian integer. */
uint32_t DecodeLE32(const uint8_t* bytes)
{
    return uint32_t{bytes[0]} | (uint32_t{bytes[1]} << 8) | (uint32_t{bytes[2]} << 16) | (uint32_t{bytes[3]} << 24);
}

} // anonymous namespace

CAuxPow::CAuxPow()
    : coinbaseTx{MakeTransactionRef(CMutableTransaction{})}
{
}

uint256 CAuxPow::CheckMerkleBranch(uint256 hash, const std::vector<uint256>& vMerkleBranch, int32_t nIndex)
{
    if (nIndex == -1) return uint256();
    for (const uint256& sibling : vMerkleBranch) {
        if (nIndex & 1) {
            hash = Hash(sibling, hash);
        } else {
            hash = Hash(hash, sibling);
        }
        nIndex >>= 1;
    }
    return hash;
}

int32_t CAuxPow::getExpectedIndex(const uint32_t nNonce, const int32_t nChainId, const unsigned h)
{
    // A pseudo-random slot in the chain merkle tree, fixed for a size, nonce and chain. Namecoin's arithmetic.
    // h is at most 30 (MAX_AUXPOW_CHAIN_MERKLE_BRANCH), so the result fits 32 bits.
    const uint32_t mod = (1u << h);

    uint64_t rand = nNonce;
    rand = rand * 1103515245 + 12345;
    rand %= mod;
    rand += static_cast<uint64_t>(static_cast<int64_t>(nChainId));
    rand = rand * 1103515245 + 12345;
    rand %= mod;

    return static_cast<int32_t>(rand);
}

bool CAuxPow::Check(const uint256& hashAuxBlock, const int32_t nChainId, const int32_t aux_version_bit, std::string& error) const
{
    // Predicate names are the reject reasons of the MNH-11.2 unit tests. Each is checked in this order.
    error.clear();
    if (parentBlock.GetChainId() == nChainId) {
        error = "auxpow-parent-chain-id";
        return false;
    }
    if (aux_version_bit != 0 && (parentBlock.nVersion & (int32_t{1} << aux_version_bit))) {
        error = "auxpow-parent-has-auxpow";
        return false;
    }
    if (vChainMerkleBranch.size() > MAX_AUXPOW_CHAIN_MERKLE_BRANCH) {
        error = "auxpow-chain-branch-too-long";
        return false;
    }
    if (vMerkleBranch.size() > MAX_AUXPOW_PARENT_MERKLE_BRANCH) {
        error = "auxpow-parent-branch-too-long";
        return false;
    }

    // The parent coinbase is the parent block's first transaction: the walk starts at index 0, and nIndex is never read.
    if (CheckMerkleBranch(coinbaseTx->GetHash().ToUint256(), vMerkleBranch, 0) != parentBlock.hashMerkleRoot) {
        error = "auxpow-merkle-branch";
        return false;
    }
    if (coinbaseTx->vin.empty()) {
        error = "auxpow-coinbase-no-input";
        return false;
    }

    // The chain merkle root of hashAuxBlock, in the byte order of the coinbase.
    const uint256 chainRoot{CheckMerkleBranch(hashAuxBlock, vChainMerkleBranch, nChainIndex)};
    std::array<uint8_t, 32> root;
    std::reverse_copy(chainRoot.begin(), chainRoot.end(), root.begin());

    const CScript& script{coinbaseTx->vin[0].scriptSig};
    const auto magic_begin{MERGED_MINING_MAGIC.begin()};
    const auto magic_end{MERGED_MINING_MAGIC.end()};

    // The magic exactly once, and the root immediately after it: a single chain root per parent coinbase.
    const auto magic_it{std::search(script.begin(), script.end(), magic_begin, magic_end)};
    if (magic_it == script.end()) {
        error = "auxpow-magic-absent";
        return false;
    }
    if (std::search(magic_it + MERGED_MINING_MAGIC.size(), script.end(), magic_begin, magic_end) != script.end()) {
        error = "auxpow-magic-twice";
        return false;
    }
    const size_t root_at{static_cast<size_t>(magic_it - script.begin()) + MERGED_MINING_MAGIC.size()};
    if (script.size() < root_at + root.size() || !std::equal(root.begin(), root.end(), script.begin() + root_at)) {
        error = "auxpow-magic-not-before-root";
        return false;
    }

    // The tree size (2^h) and the nonce follow the root: at least 8 bytes.
    const size_t size_at{root_at + root.size()};
    if (script.size() - size_at < 8) {
        error = "auxpow-tree-size-missing";
        return false;
    }
    const uint32_t nSize{DecodeLE32(&script[size_at])};
    const unsigned merkleHeight{static_cast<unsigned>(vChainMerkleBranch.size())};
    if (nSize != (1u << merkleHeight)) {
        error = "auxpow-tree-size";
        return false;
    }
    const uint32_t nNonce{DecodeLE32(&script[size_at + 4])};
    if (nChainIndex != getExpectedIndex(nNonce, nChainId, merkleHeight)) {
        error = "auxpow-wrong-slot";
        return false;
    }

    return true;
}

bool AttachFillerAuxPow(CBlockHeader& block, const Consensus::Params& params, uint64_t& max_tries, const std::function<bool()>& interrupted)
{
    block.nVersion = AuxPowVersion(block.nVersion, params);

    // The parent coinbase: version 1, one input with a null outpoint, one output of value 0 with an empty script. Its
    // scriptSig is the commitment CAuxPow::Check reads: the magic, the block hash in the byte order of the coinbase, the
    // tree size 2^0 = 1, and the nonce 0, whose slot in a tree of size 1 is 0 (getExpectedIndex with h = 0). Eight bytes of
    // room follow it, zero here: CAuxPow::Check reads nothing after the nonce, and a stratum miner's two extranonces take
    // this room in the bridge's parent (MNH-101 r2, one layout for both producers).
    constexpr std::array<uint8_t, 16> TREE_SIZE_NONCE_AND_ROOM{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    for (;;) {
        const uint256 hash{block.GetHash()};
        std::vector<uint8_t> commitment(MERGED_MINING_MAGIC.begin(), MERGED_MINING_MAGIC.end());
        std::reverse_copy(hash.begin(), hash.end(), std::back_inserter(commitment));
        commitment.insert(commitment.end(), TREE_SIZE_NONCE_AND_ROOM.begin(), TREE_SIZE_NONCE_AND_ROOM.end());
        CMutableTransaction coinbase;
        coinbase.version = 1;
        coinbase.vin.emplace_back(COutPoint{}, CScript{commitment.begin(), commitment.end()});
        coinbase.vout.emplace_back(0, CScript{});
        const CTransactionRef tx{MakeTransactionRef(std::move(coinbase))};

        // The parent header: version 1 (chain ID 0, no AuxPoW bit), its merkle root the txid of its only transaction, and the
        // block's time and target. Its nonce is ground below, from 0: the functional framework's helper does the same.
        CPureBlockHeader parent;
        parent.nVersion = 1;
        parent.hashPrevBlock.SetNull();
        parent.hashMerkleRoot = tx->GetHash().ToUint256();
        parent.nTime = block.nTime;
        parent.nBits = block.nBits;
        parent.nNonce = 0;

        // Tries are counted as GenerateBlock counts its own: one per parent hash, and a failing try spends one of max_tries.
        bool found{false};
        while (max_tries > 0 && parent.nNonce < std::numeric_limits<uint32_t>::max()) {
            if ((found = CheckProofOfWork(parent.GetHash(), parent.nBits, params)) || interrupted()) break;
            ++parent.nNonce;
            --max_tries;
        }
        if (!found) return false;

        // MNH-98.5: the filler is checked with the validator's commitment check, the one CheckProofOfWork runs with these
        // arguments. An aux hash that holds the magic twice (29 / 2^32 per block) is refused there, so the miner takes the
        // next nonce, which gives the aux hash another value. The refused filler spends one of the tries.
        auto auxpow{std::make_shared<CAuxPow>(tx, parent)};
        std::string error;
        if (auxpow->Check(block.GetHash(), params.nAuxpowChainId, params.nAuxpowVersionBit, error)) {
            block.auxpow = std::move(auxpow);
            return true;
        }
        LogDebug(BCLog::MINING, "AttachFillerAuxPow: nonce %u refused by the commitment check (%s)\n", block.nNonce, error);
        --max_tries;
        if (max_tries == 0 || block.nNonce == std::numeric_limits<uint32_t>::max()) return false;
        ++block.nNonce;
    }
}

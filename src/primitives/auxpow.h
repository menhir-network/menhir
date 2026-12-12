// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_AUXPOW_H
#define BITCOIN_PRIMITIVES_AUXPOW_H

#include <primitives/pureheader.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

namespace auxpow_tests {
class CAuxPowForTest;
}

/**
 * MNH-11.2 limits, checked while a proof is deserialized, before any hashing beyond the header (DESIGN, merged mining).
 * A Bitcoin-valid parent has at most 4,000,000 / 60 = 66,666 transactions, so an index-0 path of 17 hashes covers any
 * of them; 30 keeps getExpectedIndex in 32 bits; 8,192 bytes is a Menhir decision (provisional for main), not derived.
 */
inline constexpr size_t MAX_AUXPOW_PARENT_MERKLE_BRANCH{17};
inline constexpr size_t MAX_AUXPOW_CHAIN_MERKLE_BRANCH{30};
inline constexpr size_t MAX_AUXPOW_PARENT_COINBASE_SIZE{8192};
/** The largest serialized proof: the coinbase, both branches at their limits, the four 4-byte fields, the parent header. */
inline constexpr size_t MAX_AUXPOW_SERIALIZED_SIZE{MAX_AUXPOW_PARENT_COINBASE_SIZE + 32 + 1 + 32 * MAX_AUXPOW_PARENT_MERKLE_BRANCH + 4 + 1 + 32 * MAX_AUXPOW_CHAIN_MERKLE_BRANCH + 4 + 80};

namespace auxpow_detail {

/**
 * A merkle branch on the wire: a CompactSize count, then the hashes. A const branch is being written. Reading rejects a
 * count over max before any allocation, which is what bounds a proof before it is hashed.
 */
template <typename Stream, typename Hashes>
void SerializeBranch(Stream& s, Hashes& branch, size_t max)
{
    if constexpr (std::is_const_v<Hashes>) {
        s << branch;
    } else {
        const uint64_t count{ReadCompactSize(s)};
        if (count > max) throw std::ios_base::failure("auxpow: merkle branch too long");
        branch.resize(count);
        for (uint256& hash : branch) s >> hash;
    }
}

/**
 * MNH-11.2: reads through the stream it wraps, and refuses a read that would take more than max bytes from it. A parent
 * coinbase is read through one, so an over-cap coinbase is refused before the bytes past the cap are read.
 */
template <typename Stream>
class BoundedReader
{
    Stream& m_stream;
    size_t m_left;

public:
    BoundedReader(Stream& stream, size_t max) : m_stream{stream}, m_left{max} {}

    void read(std::span<std::byte> dst)
    {
        if (dst.size() > m_left) throw std::ios_base::failure("auxpow: parent coinbase larger than 8192 bytes");
        m_left -= dst.size();
        m_stream.read(dst);
    }

    template <typename T>
    BoundedReader& operator>>(T&& obj)
    {
        ::Unserialize(*this, std::forward<T>(obj));
        return *this;
    }
};

} // namespace auxpow_detail

/**
 * The proof of work of a merge-mined (AuxPoW) header: the parent Bitcoin block's coinbase and the merkle branches that
 * tie the Menhir block hash into it, plus the parent header, whose SHA-256d is the proof of work. Field order and
 * version arithmetic follow Namecoin Core (ba124bac741f6d7434339cb62ec563ad89b51518, src/auxpow.h), except where DESIGN
 * says Menhir differs. Check() does not check the parent's proof of work against nBits; CheckProofOfWork does.
 */
class CAuxPow
{
private:
    /** The parent block's coinbase transaction. */
    CTransactionRef coinbaseTx;

    /** The merkle branch of the coinbase to the parent block's merkle root (index 0). */
    std::vector<uint256> vMerkleBranch;

    /** The merkle branch of the Menhir block hash to the chain merkle root in the parent coinbase. */
    std::vector<uint256> vChainMerkleBranch;

    /** Index of the Menhir block hash in the chain merkle tree. */
    int32_t nChainIndex{0};

    /** The parent block header; its SHA-256d is checked against nBits. */
    CPureBlockHeader parentBlock;

    /** Merkle branch walk, as in Namecoin's CheckMerkleBranch. */
    static uint256 CheckMerkleBranch(uint256 hash, const std::vector<uint256>& vMerkleBranch, int32_t nIndex);

    friend class auxpow_tests::CAuxPowForTest;

public:
    /** A default proof has an empty parent coinbase: it never validates, and it serializes without error. */
    CAuxPow();

    explicit CAuxPow(CTransactionRef txIn) : coinbaseTx(std::move(txIn)) {}

    /** The filler parent of a generated block (MNH-101): the coinbase, and the parent header it is the transaction of. */
    CAuxPow(CTransactionRef txIn, const CPureBlockHeader& parent) : coinbaseTx(std::move(txIn)), parentBlock(parent) {}

    /**
     * Check the proof for the Menhir block hash hashAuxBlock on a chain with AuxPoW chain ID nChainId and AuxPoW
     * version bit aux_version_bit (Consensus::Params). Does not check the parent's proof of work.
     * On failure error holds the name of the first predicate that failed, for example "auxpow-magic-absent".
     */
    bool Check(const uint256& hashAuxBlock, int32_t nChainId, int32_t aux_version_bit, std::string& error) const;

    /** The parent header's hash: the value its proof of work is checked on. */
    uint256 getParentBlockHash() const { return parentBlock.GetHash(); }

    /** The parent coinbase transaction. */
    const CTransactionRef& getCoinbase() const { return coinbaseTx; }

    /** The index that a chain with this ID must occupy for a given nonce and tree height (Namecoin's getExpectedIndex). */
    static int32_t getExpectedIndex(uint32_t nNonce, int32_t nChainId, unsigned h);

    /**
     * Wire format, in Namecoin's field order: the parent coinbase (with witness), hashBlock (written as zero, read and
     * ignored), the parent merkle branch, nIndex (written as zero, read and ignored), the chain branch, nChainIndex, and
     * the parent header. Reading enforces the limits above, before anything is hashed.
     */
    SERIALIZE_METHODS(CAuxPow, obj)
    {
        uint256 hashBlock;
        int32_t nIndex{0};
        if constexpr (ser_action.ForRead()) {
            // The parent coinbase is read through a bounded reader into a mutable transaction: a CTransaction is built,
            // and hashed, only once every byte of it is within the cap (MNH-11.2 r2, MEDIUM 2).
            CMutableTransaction coinbase;
            auxpow_detail::BoundedReader bounded{s, MAX_AUXPOW_PARENT_COINBASE_SIZE};
            bounded >> TX_WITH_WITNESS(coinbase);
            obj.coinbaseTx = MakeTransactionRef(std::move(coinbase));
        } else {
            READWRITE(TX_WITH_WITNESS(obj.coinbaseTx));
        }
        READWRITE(hashBlock);
        auxpow_detail::SerializeBranch(s, obj.vMerkleBranch, MAX_AUXPOW_PARENT_MERKLE_BRANCH);
        READWRITE(nIndex);
        auxpow_detail::SerializeBranch(s, obj.vChainMerkleBranch, MAX_AUXPOW_CHAIN_MERKLE_BRANCH);
        READWRITE(obj.nChainIndex, obj.parentBlock);
    }
};

#endif // BITCOIN_PRIMITIVES_AUXPOW_H

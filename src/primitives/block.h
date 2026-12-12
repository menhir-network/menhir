// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_BLOCK_H
#define BITCOIN_PRIMITIVES_BLOCK_H

#include <primitives/auxpow.h>
#include <primitives/pureheader.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <uint256.h>
#include <util/time.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

/**
 * MNH-11.2: the nVersion bit that marks an AuxPoW header on the active chain (Consensus::Params::nAuxpowVersionBit),
 * 0 where the bit is inert. SelectParams sets it. The chain decides whether a header carries its proof on the wire, on
 * disk and in the index; validation reads Consensus::Params directly.
 */
extern std::atomic<int32_t> g_auxpow_version_bit;

/** Whether a header with this nVersion carries an AuxPoW proof on the active chain. False on every chain without one. */
inline bool AuxPowVersionInForce(int32_t nVersion)
{
    const int32_t bit{g_auxpow_version_bit.load(std::memory_order_relaxed)};
    return bit != 0 && (nVersion & (int32_t{1} << bit));
}

/**
 * MNH-11.2: the AuxPoW proof of a header, after its 80 bytes. Reading creates the proof; writing a header without one
 * writes an empty proof, which never validates, rather than failing.
 */
template <typename Stream, typename Op, typename Header>
void SerializeAuxPowProof(Stream& s, Op ser_action, Header& header)
{
    if constexpr (std::remove_cvref_t<Op>::ForRead()) {
        auto proof{std::make_shared<CAuxPow>()};
        ser_action.SerReadWriteMany(s, *proof);
        header.auxpow = std::move(proof);
    } else {
        static const CAuxPow no_proof{};
        ser_action.SerReadWriteMany(s, header.auxpow ? *header.auxpow : no_proof);
    }
}

/** Nodes collect new transactions into a block, hash them into a hash tree,
 * and scan through nonce values to make the block's hash satisfy proof-of-work
 * requirements.  When they solve the proof-of-work, they broadcast the block
 * to everyone and the block is added to the block chain.  The first transaction
 * in the block is a special one that creates a new coin owned by the creator
 * of the block.
 */
class CBlockHeader : public CPureBlockHeader
{
public:
    /**
     * MNH-11.2: the merge-mining proof of a header whose nVersion carries the AuxPoW bit on a chain that has one; null
     * otherwise. It is serialized after the 80 bytes and is never part of GetHash().
     */
    std::shared_ptr<const CAuxPow> auxpow;

    CBlockHeader()
    {
        SetNull();
    }

    SERIALIZE_METHODS(CBlockHeader, obj)
    {
        READWRITE(AsBase<CPureBlockHeader>(obj));
        if (AuxPowVersionInForce(obj.nVersion)) {
            SerializeAuxPowProof(s, ser_action, obj);
        }
    }

    void SetNull()
    {
        CPureBlockHeader::SetNull();
        auxpow.reset();
    }
};


class CBlock : public CBlockHeader
{
public:
    // network and disk
    std::vector<CTransactionRef> vtx;

    // Memory-only flags for caching expensive checks
    mutable bool fChecked;                            // CheckBlock()
    mutable bool m_checked_witness_commitment{false}; // CheckWitnessCommitment()
    mutable bool m_checked_merkle_root{false};        // CheckMerkleRoot()

    CBlock()
    {
        SetNull();
    }

    CBlock(const CBlockHeader &header)
    {
        SetNull();
        *(static_cast<CBlockHeader*>(this)) = header;
    }

    SERIALIZE_METHODS(CBlock, obj)
    {
        READWRITE(AsBase<CBlockHeader>(obj), obj.vtx);
    }

    void SetNull()
    {
        CBlockHeader::SetNull();
        vtx.clear();
        fChecked = false;
        m_checked_witness_commitment = false;
        m_checked_merkle_root = false;
    }

    std::string ToString() const;
};

/** Describes a place in the block chain to another node such that if the
 * other node doesn't have the same branch, it can find a recent common trunk.
 * The further back it is, the further before the fork it may be.
 */
struct CBlockLocator
{
    /** Historically CBlockLocator's version field has been written to network
     * streams as the negotiated protocol version and to disk streams as the
     * client version, but the value has never been used.
     *
     * Hard-code to the highest protocol version ever written to a network stream.
     * SerParams can be used if the field requires any meaning in the future,
     **/
    static constexpr int DUMMY_VERSION = 70016;

    std::vector<uint256> vHave;

    CBlockLocator() = default;

    explicit CBlockLocator(std::vector<uint256>&& have) : vHave(std::move(have)) {}

    SERIALIZE_METHODS(CBlockLocator, obj)
    {
        int nVersion = DUMMY_VERSION;
        READWRITE(nVersion);
        READWRITE(obj.vHave);
    }

    void SetNull()
    {
        vHave.clear();
    }

    bool IsNull() const
    {
        return vHave.empty();
    }
};

#endif // BITCOIN_PRIMITIVES_BLOCK_H

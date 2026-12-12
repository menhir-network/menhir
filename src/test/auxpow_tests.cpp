// Copyright (c) 2014-2025 Daniel Kraft
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// MNH-11.2: the AuxPoW unit tests. The predicate cases are ported from Namecoin Core's src/test/auxpow_tests.cpp
// (ba124bac741f6d7434339cb62ec563ad89b51518), re-encoded for Menhir: the magic fa be 6d 6d is mandatory (the legacy
// "root in the first 20 bytes" branch is not implemented), the parent may not carry bit 8, and the limits of DESIGN
// apply. The miner tests of Namecoin are not ported: createauxblock is covered by the functional test.

#include <arith_uint256.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <hash.h>
#include <pow.h>
#include <primitives/auxpow.h>
#include <primitives/block.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
#include <algorithm>
#include <headerssync.h>
#include <net_processing.h>
#include <node/blockstorage.h>
#ifdef __APPLE__
#include <malloc/malloc.h>
#endif

namespace auxpow_tests {

/** Friend of CAuxPow: exposes the internals to the tests (as in Namecoin). */
class CAuxPowForTest : public CAuxPow
{
public:
    explicit CAuxPowForTest(CTransactionRef txIn) : CAuxPow(std::move(txIn)) {}

    using CAuxPow::coinbaseTx;
    using CAuxPow::vMerkleBranch;
    using CAuxPow::vChainMerkleBranch;
    using CAuxPow::nChainIndex;
    using CAuxPow::parentBlock;

    using CAuxPow::CheckMerkleBranch;
};

} // namespace auxpow_tests

using auxpow_tests::CAuxPowForTest;

namespace {

using valtype = std::vector<unsigned char>;

/** Tamper with a uint256 (modify it). */
void tamperWith(uint256& num)
{
    arith_uint256 modifiable = UintToArith256(num);
    modifiable += 1;
    num = ArithToUint256(modifiable);
}

/** nVersion of a Menhir header on chain chainId with the AuxPoW bit (8) set. */
int32_t AuxVersion(int32_t base, int32_t chainId)
{
    return (base % 256) | (1 << 8) | (chainId * 65536);
}

/** nVersion of a parent (Bitcoin-side) block on chain chainId without the AuxPoW bit. */
int32_t ParentVersion(int32_t base, int32_t chainId)
{
    return (base % 256) | (chainId * 65536);
}

/** Mines the nonce of a header until its hash meets the target of its nBits (or does not, when ok is false). */
template <typename Header>
void MineHeader(Header& block, bool ok, const Consensus::Params& params)
{
    block.nNonce = 0;
    while (true) {
        const bool nowOk{CheckProofOfWork(block.GetHash(), block.nBits, params)};
        if (nowOk == ok) break;
        ++block.nNonce;
    }
}

/** Builds the parent block of a proof: the coinbase, the merkle branches and the chain root in its scriptSig. */
class CAuxpowBuilder
{
public:
    /** The parent block (with coinbase, not just header). */
    CBlock parentBlock;

    /** The merkle branch of the Menhir block hash in the chain tree. */
    std::vector<uint256> auxpowChainMerkleBranch;
    /** The merkle tree index of the Menhir block hash. */
    int auxpowChainIndex{-1};

    explicit CAuxpowBuilder(int32_t parentVersion)
    {
        parentBlock.nVersion = parentVersion;
    }

    /** Sets the parent's coinbase scriptSig and recomputes the parent merkle root. */
    void setCoinbase(const CScript& scr)
    {
        CMutableTransaction mtx;
        mtx.vin.resize(1);
        mtx.vin[0].prevout.SetNull();
        mtx.vin[0].scriptSig = scr;

        parentBlock.vtx.clear();
        parentBlock.vtx.push_back(MakeTransactionRef(std::move(mtx)));
        parentBlock.hashMerkleRoot = BlockMerkleRoot(parentBlock);
    }

    /**
     * Builds the chain branch of height h for hashAux at index. Returns the chain root in the byte order of the
     * coinbase, which is what the scriptSig carries.
     */
    valtype buildAuxpowChain(const uint256& hashAux, unsigned h, int index)
    {
        auxpowChainIndex = index;

        // Any branch serves; the walk only has to be deterministic.
        auxpowChainMerkleBranch.clear();
        for (unsigned i = 0; i < h; ++i)
            auxpowChainMerkleBranch.push_back(ArithToUint256(arith_uint256(i)));

        const uint256 hash{CAuxPowForTest::CheckMerkleBranch(hashAux, auxpowChainMerkleBranch, index)};

        valtype res{hash.begin(), hash.end()};
        std::reverse(res.begin(), res.end());
        return res;
    }

    /** The proof over the transaction at position pos of the parent (0 is the coinbase). */
    CAuxPow getAt(size_t pos) const
    {
        assert(pos < parentBlock.vtx.size());
        CAuxPowForTest res{parentBlock.vtx[pos]};
        res.vMerkleBranch = TransactionMerklePath(parentBlock, pos);
        res.vChainMerkleBranch = auxpowChainMerkleBranch;
        res.nChainIndex = auxpowChainIndex;
        res.parentBlock = parentBlock;
        return res;
    }

    /** The proof over the parent's coinbase, the first transaction. */
    CAuxPow get() const { return getAt(0); }

    /**
     * Data for the coinbase: [magic], the chain root, the tree size 2^h, the nonce. Without the magic the data is a
     * legacy proof in Namecoin's sense; Menhir rejects it.
     */
    static valtype buildCoinbaseData(bool header, const valtype& auxRoot, unsigned h, int nonce)
    {
        valtype res;
        if (header) res.insert(res.end(), {0xfa, 0xbe, 'm', 'm'});
        res.insert(res.end(), auxRoot.begin(), auxRoot.end());

        int size = (1 << h);
        for (int i = 0; i < 4; ++i) {
            res.push_back(size & 0xFF);
            size >>= 8;
        }
        for (int i = 0; i < 4; ++i) {
            res.push_back(nonce & 0xFF);
            nonce >>= 8;
        }
        return res;
    }
};

/** A parent scriptSig: a height push, the data, then the raw bytes of extra (which change the coinbase hash). */
CScript CoinbaseScript(const valtype& data, const CScript& extra = CScript{})
{
    CScript scr{(CScript() << 2809 << 2013) << OP_2 << data};
    scr.insert(scr.end(), extra.begin(), extra.end());
    return scr;
}

/** A Menhir header with a proof: the proof commits to the header's own hash; the parent is mined to nBits when mine. */
struct AuxHeader {
    CBlockHeader header;
    CAuxpowBuilder builder;
    int32_t index;
};

/** A Menhir header on chain chain_id after prev, with a proof for its own hash: the proof is valid for that chain. */
AuxHeader MakeAuxHeaderAfter(const Consensus::Params& params, int32_t chain_id, const uint256& prev, uint32_t nBits, bool mine_parent, unsigned height, int nonce)
{
    AuxHeader aux{.header{}, .builder{CAuxpowBuilder{ParentVersion(5, 42)}}, .index{CAuxPow::getExpectedIndex(nonce, chain_id, height)}};
    aux.header.nVersion = AuxVersion(4, chain_id);
    aux.header.hashPrevBlock = prev;
    aux.header.nTime = 1700000000;
    aux.header.nBits = nBits;

    const uint256 hashAux{aux.header.GetHash()};
    const valtype auxRoot{aux.builder.buildAuxpowChain(hashAux, height, aux.index)};
    aux.builder.setCoinbase(CoinbaseScript(CAuxpowBuilder::buildCoinbaseData(true, auxRoot, height, nonce)));

    aux.builder.parentBlock.nBits = nBits;
    if (mine_parent) MineHeader(aux.builder.parentBlock, true, params);
    aux.header.auxpow = std::make_shared<const CAuxPow>(aux.builder.get());
    return aux;
}

/** A Menhir header on the chain's own ID, after hash 77: the fixture of the predicate tests. */
AuxHeader MakeAuxHeader(const Consensus::Params& params, uint32_t nBits, bool mine_parent, unsigned height = 3, int nonce = 7)
{
    return MakeAuxHeaderAfter(params, params.nAuxpowChainId, ArithToUint256(arith_uint256(77)), nBits, mine_parent, height, nonce);
}

/** The easiest target of a chain: half of the 256-bit space, so mining takes two tries on average. */
uint32_t EasyBits() { return arith_uint256(~arith_uint256(0) >> 1).GetCompact(); }

/** A target no hash meets in practice: a parent is never mined to it. */
constexpr uint32_t HardBits{0x03000001};

/** A coinbase whose serialization (with witness) is exactly size bytes: the scriptSig length is corrected by the difference. */
CTransactionRef CoinbaseOfSize(size_t size)
{
    int64_t n{0};
    for (int i = 0; i < 8; ++i) {
        CMutableTransaction mtx;
        mtx.vin.resize(1);
        mtx.vin[0].prevout.SetNull();
        const std::vector<uint8_t> raw(static_cast<size_t>(n), 0x51);
        mtx.vin[0].scriptSig = CScript(raw.begin(), raw.end());
        const size_t got{GetSerializeSize(TX_WITH_WITNESS(CTransaction{mtx}))};
        if (got == size) return MakeTransactionRef(std::move(mtx));
        n += static_cast<int64_t>(size) - static_cast<int64_t>(got);
    }
    throw std::runtime_error("no coinbase of the requested size");
}

/** A header whose proof is at the wire maximum: an 8,192-byte parent coinbase and both merkle branches at their limits (9,818 bytes). */
CBlockHeader MaxProofHeader(const Consensus::Params& params, uint32_t nonce)
{
    CBlockHeader header;
    header.nVersion = AuxVersion(4, params.nAuxpowChainId);
    header.nTime = 1700000000 + nonce;
    header.nBits = EasyBits();
    header.nNonce = nonce;
    CAuxPowForTest proof{CoinbaseOfSize(MAX_AUXPOW_PARENT_COINBASE_SIZE)};
    proof.vMerkleBranch.assign(MAX_AUXPOW_PARENT_MERKLE_BRANCH, uint256::ZERO);
    proof.vChainMerkleBranch.assign(MAX_AUXPOW_CHAIN_MERKLE_BRANCH, uint256::ZERO);
    header.auxpow = std::make_shared<const CAuxPow>(proof);
    return header;
}

/** Bytes in use by the default malloc zone (macOS); 0 where it is not measured. */
size_t HeapInUse()
{
#ifdef __APPLE__
    malloc_statistics_t stats;
    malloc_zone_statistics(malloc_default_zone(), &stats);
    return stats.size_in_use;
#else
    return 0;
#endif
}

} // namespace

BOOST_AUTO_TEST_SUITE(auxpow_tests)

/* ************************************************************************** */

BOOST_FIXTURE_TEST_CASE(check_auxpow, BasicTestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    const int32_t ourChainId{params.nAuxpowChainId};
    BOOST_CHECK_EQUAL(ourChainId, 0x4dd1);
    BOOST_CHECK_EQUAL(params.nAuxpowVersionBit, 8);

    const uint256 hashAux{ArithToUint256(arith_uint256(12345))};
    const unsigned height{30};
    const int nonce{7};
    const int index{CAuxPow::getExpectedIndex(nonce, ourChainId, height)};
    std::string error;

    // A correct proof at the maximal height is accepted.
    CAuxpowBuilder builder{ParentVersion(5, 42)};
    valtype auxRoot{builder.buildAuxpowChain(hashAux, height, index)};
    valtype data{CAuxpowBuilder::buildCoinbaseData(true, auxRoot, height, nonce)};
    builder.setCoinbase(CoinbaseScript(data));
    BOOST_CHECK(builder.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "");
    BOOST_CHECK(builder.get().getCoinbase() == builder.parentBlock.vtx[0]);
    BOOST_CHECK(builder.get().getParentBlockHash() == builder.parentBlock.GetHash());

    // No input in the parent coinbase: rejected, without undefined behaviour.
    CMutableTransaction mtx{*builder.parentBlock.vtx[0]};
    mtx.vin.clear();
    builder.parentBlock.vtx.clear();
    builder.parentBlock.vtx.push_back(MakeTransactionRef(std::move(mtx)));
    builder.parentBlock.hashMerkleRoot = BlockMerkleRoot(builder.parentBlock);
    BOOST_CHECK(!builder.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-coinbase-no-input");

    // The aux hash changed: the chain root is not in the coinbase. The chain ID changed: the slot is wrong.
    builder.setCoinbase(CoinbaseScript(data));
    uint256 modifiedAux{hashAux};
    tamperWith(modifiedAux);
    BOOST_CHECK(!builder.get().Check(modifiedAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-magic-not-before-root");
    BOOST_CHECK(!builder.get().Check(hashAux, ourChainId + 1, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-wrong-slot");

    // The coinbase is the parent's first transaction: a proof over the transaction at index 1 walks to the wrong root.
    const CTransactionRef oldCoinbase{builder.parentBlock.vtx[0]};
    builder.setCoinbase(CoinbaseScript(data, CScript() << OP_5));
    builder.parentBlock.vtx.push_back(oldCoinbase);
    builder.parentBlock.hashMerkleRoot = BlockMerkleRoot(builder.parentBlock);
    BOOST_CHECK(builder.getAt(0).Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK(!builder.getAt(1).Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-merkle-branch");

    // The parent chain may not have our chain ID; any other ID is accepted.
    CAuxpowBuilder builder2{builder};
    builder2.parentBlock.nVersion = ParentVersion(5, 100);
    BOOST_CHECK(builder2.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    builder2.parentBlock.nVersion = ParentVersion(5, ourChainId);
    BOOST_CHECK(!builder2.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-parent-chain-id");

    // The parent header may not itself carry the AuxPoW bit.
    builder2.parentBlock.nVersion = ParentVersion(5, 100) | (1 << 8);
    BOOST_CHECK(!builder2.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-parent-has-auxpow");

    // Inside Check() the limits hold for any proof, however it was built: a chain branch of 31 and a parent branch of 18
    // are refused before any other predicate (deserialization enforces them too).
    CAuxPowForTest long_chain{MakeTransactionRef(CMutableTransaction{})};
    long_chain.vChainMerkleBranch.assign(MAX_AUXPOW_CHAIN_MERKLE_BRANCH + 1, hashAux);
    BOOST_CHECK(!long_chain.Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-chain-branch-too-long");
    CAuxPowForTest long_parent{MakeTransactionRef(CMutableTransaction{})};
    long_parent.vMerkleBranch.assign(MAX_AUXPOW_PARENT_MERKLE_BRANCH + 1, hashAux);
    BOOST_CHECK(!long_parent.Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-parent-branch-too-long");

    // Where the chain's AuxPoW bit is 0 the parent-bit predicate does not apply: the bit means nothing there.
    builder2 = builder;
    builder2.parentBlock.nVersion = ParentVersion(5, 100) | (1 << 8);
    BOOST_CHECK(builder2.get().Check(hashAux, ourChainId, 0, error));

    // The parent's merkle root must be the one the coinbase walks to.
    builder2 = builder;
    builder2.parentBlock.nVersion = ParentVersion(5, 100);
    BOOST_CHECK(builder2.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    tamperWith(builder2.parentBlock.hashMerkleRoot);
    BOOST_CHECK(!builder2.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-merkle-branch");
}

BOOST_FIXTURE_TEST_CASE(auxpow_magic_rules, BasicTestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    const int32_t ourChainId{params.nAuxpowChainId};
    const uint256 hashAux{ArithToUint256(arith_uint256(4242))};
    const unsigned height{3};
    const int nonce{7};
    const int index{CAuxPow::getExpectedIndex(nonce, ourChainId, height)};
    std::string error;

    CAuxpowBuilder builder{ParentVersion(5, 42)};
    valtype auxRoot{builder.buildAuxpowChain(hashAux, height, index)};
    valtype data{CAuxpowBuilder::buildCoinbaseData(true, auxRoot, height, nonce)};

    // Namecoin's legacy proof (no magic, root in the first 20 bytes) is rejected: the magic is mandatory.
    builder.setCoinbase(CoinbaseScript(CAuxpowBuilder::buildCoinbaseData(false, auxRoot, height, nonce)));
    BOOST_CHECK(!builder.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-magic-absent");

    // The magic twice: rejected, whichever root comes first.
    valtype data2{data};
    builder.setCoinbase(CoinbaseScript(data, CScript(data2.begin(), data2.end())));
    BOOST_CHECK(!builder.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-magic-twice");

    // The magic must be right before the root: one byte between them is rejected.
    valtype gap{0xfa, 0xbe, 'm', 'm', 0x00};
    gap.insert(gap.end(), auxRoot.begin(), auxRoot.end());
    gap.insert(gap.end(), data.begin() + 4 + auxRoot.size(), data.end());
    builder.setCoinbase(CoinbaseScript(gap));
    BOOST_CHECK(!builder.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-magic-not-before-root");

    // Fewer than 8 bytes after the root: the tree size and the nonce are missing.
    builder.setCoinbase(CoinbaseScript(data));
    BOOST_CHECK(builder.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    valtype shortTail{data};
    shortTail.pop_back();
    builder.setCoinbase(CoinbaseScript(shortTail));
    BOOST_CHECK(!builder.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-tree-size-missing");

    // A tree size that is not 2^h (the branch has height h): rejected.
    builder.setCoinbase(CoinbaseScript(CAuxpowBuilder::buildCoinbaseData(true, auxRoot, height - 1, nonce)));
    BOOST_CHECK(!builder.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-tree-size");

    // A nonce that does not give this slot: rejected.
    builder.setCoinbase(CoinbaseScript(CAuxpowBuilder::buildCoinbaseData(true, auxRoot, height, nonce + 3)));
    BOOST_CHECK(!builder.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-wrong-slot");

    // The aux hash in a wrong tree position: the root in the coinbase is for index+1, the slot is index.
    valtype wrongPos{builder.buildAuxpowChain(hashAux, height, index + 1)};
    builder.setCoinbase(CoinbaseScript(CAuxpowBuilder::buildCoinbaseData(true, wrongPos, height, nonce)));
    BOOST_CHECK(!builder.get().Check(hashAux, ourChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-wrong-slot");
}

BOOST_AUTO_TEST_CASE(auxpow_expected_index)
{
    // Branch length 0: one slot, always 0.
    for (uint32_t nonce : {0u, 1u, 7u, 0xffffffffu}) {
        BOOST_CHECK_EQUAL(CAuxPow::getExpectedIndex(nonce, 0x4dd1, 0), 0);
        BOOST_CHECK_EQUAL(CAuxPow::getExpectedIndex(nonce, 0x4d5e, 0), 0);
    }
    // The index is always below 2^h, also at the maximal height.
    for (unsigned h : {1u, 5u, 17u, 30u}) {
        for (uint32_t nonce : {0u, 7u, 123456789u}) {
            const int32_t idx{CAuxPow::getExpectedIndex(nonce, 0x4dd1, h)};
            BOOST_CHECK_GE(idx, 0);
            BOOST_CHECK_LT(static_cast<uint64_t>(idx), uint64_t{1} << h);
        }
    }
}

BOOST_AUTO_TEST_CASE(auxpow_limits_at_and_over)
{
    // Each limit: at the limit the proof deserializes; one over, deserialization fails before any hashing.
    const auto roundtrip = [](const CAuxPow& aux) {
        DataStream ss;
        ss << aux;
        CAuxPowForTest out{MakeTransactionRef(CMutableTransaction{})};
        ss >> out;
        return out;
    };
    const uint256 hashAux{ArithToUint256(arith_uint256(99))};

    // Parent merkle branch: 17 accepted, 18 rejected.
    {
        CAuxPowForTest at{MakeTransactionRef(CMutableTransaction{})};
        at.vMerkleBranch.assign(MAX_AUXPOW_PARENT_MERKLE_BRANCH, hashAux);
        BOOST_CHECK_EQUAL(roundtrip(at).vMerkleBranch.size(), MAX_AUXPOW_PARENT_MERKLE_BRANCH);
        CAuxPowForTest over{MakeTransactionRef(CMutableTransaction{})};
        over.vMerkleBranch.assign(MAX_AUXPOW_PARENT_MERKLE_BRANCH + 1, hashAux);
        BOOST_CHECK_THROW(roundtrip(over), std::ios_base::failure);
    }
    // Chain merkle branch: 30 accepted, 31 rejected.
    {
        CAuxPowForTest at{MakeTransactionRef(CMutableTransaction{})};
        at.vChainMerkleBranch.assign(MAX_AUXPOW_CHAIN_MERKLE_BRANCH, hashAux);
        BOOST_CHECK_EQUAL(roundtrip(at).vChainMerkleBranch.size(), MAX_AUXPOW_CHAIN_MERKLE_BRANCH);
        CAuxPowForTest over{MakeTransactionRef(CMutableTransaction{})};
        over.vChainMerkleBranch.assign(MAX_AUXPOW_CHAIN_MERKLE_BRANCH + 1, hashAux);
        BOOST_CHECK_THROW(roundtrip(over), std::ios_base::failure);
    }
    // Parent coinbase: 8,192 bytes accepted, 8,193 rejected.
    {
        BOOST_CHECK_EQUAL(GetSerializeSize(TX_WITH_WITNESS(*CoinbaseOfSize(MAX_AUXPOW_PARENT_COINBASE_SIZE))), MAX_AUXPOW_PARENT_COINBASE_SIZE);
        CAuxPow at{CoinbaseOfSize(MAX_AUXPOW_PARENT_COINBASE_SIZE)};
        BOOST_CHECK_NO_THROW(roundtrip(at));
        CAuxPow over{CoinbaseOfSize(MAX_AUXPOW_PARENT_COINBASE_SIZE + 1)};
        BOOST_CHECK_THROW(roundtrip(over), std::ios_base::failure);
    }
}


BOOST_FIXTURE_TEST_CASE(auxpow_pow_dispatch, BasicTestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    std::string error;

    // A valid proof passes: the parent's hash meets nBits, the header commits to the proof.
    AuxHeader valid{MakeAuxHeader(params, EasyBits(), /*mine_parent=*/true)};
    BOOST_CHECK(CheckProofOfWork(valid.header, params, error));
    BOOST_CHECK(CheckProofOfWork(valid.header, params));

    // The bit set and no proof: rejected, even though the own hash may meet nBits (lane (b) only).
    CBlockHeader bare{valid.header};
    bare.auxpow.reset();
    MineHeader(bare, true, params);
    BOOST_CHECK(!CheckProofOfWork(bare, params, error));
    BOOST_CHECK_EQUAL(error, "auxpow-missing");

    // The header's chain ID is not ours: rejected before the proof is looked at.
    CBlockHeader other{valid.header};
    other.nVersion = AuxVersion(4, 0x4d5e);
    BOOST_CHECK(!CheckProofOfWork(other, params, error));
    BOOST_CHECK_EQUAL(error, "auxpow-chain-id");

    // The parent's hash is above nBits (the parent is not mined to it): rejected with its reason.
    AuxHeader hard{MakeAuxHeader(params, HardBits, /*mine_parent=*/false)};
    BOOST_CHECK(!CheckProofOfWork(hard.header, params, error));
    BOOST_CHECK_EQUAL(error, "auxpow-parent-hash-above-target");

    // The headers-message check (HasValidProofOfWork, before presync) takes the AuxPoW lane of each header.
    const std::array<CBlockHeader, 1> only_valid{valid.header};
    BOOST_CHECK(HasValidProofOfWork(only_valid, params));
    const std::array<CBlockHeader, 2> with_bare{valid.header, bare};
    BOOST_CHECK(!HasValidProofOfWork(with_bare, params));

    // A proof for another block: the header's hash changed after the proof was built, so the chain root is missing.
    CBlockHeader moved{valid.header};
    moved.nTime += 1;
    BOOST_CHECK(!CheckProofOfWork(moved, params, error));
    BOOST_CHECK_EQUAL(error, "auxpow-magic-not-before-root");
}

BOOST_FIXTURE_TEST_CASE(auxpow_header_serialization, BasicTestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};

    AuxHeader aux{MakeAuxHeader(params, EasyBits(), /*mine_parent=*/true)};
    const size_t proof_size{GetSerializeSize(*aux.header.auxpow)};
    BOOST_CHECK_EQUAL(GetSerializeSize(aux.header), 80 + proof_size);
    BOOST_CHECK(proof_size <= MAX_AUXPOW_SERIALIZED_SIZE);

    // Round trip: the same hash, the proof back, and the proof still valid.
    DataStream ss;
    ss << aux.header;
    CBlockHeader decoded;
    ss >> decoded;
    BOOST_CHECK(decoded.GetHash() == aux.header.GetHash());
    BOOST_CHECK(decoded.auxpow != nullptr);
    BOOST_CHECK(CheckProofOfWork(decoded, params));

    // Without the bit the header is the 80 bytes of every upstream header.
    CBlockHeader plain{aux.header};
    plain.nVersion = 4;
    plain.auxpow.reset();
    BOOST_CHECK_EQUAL(GetSerializeSize(plain), 80);

    // The proof is part of the block: it counts toward the block weight, at four weight units per byte (no exemption).
    CBlock with_proof{aux.header};
    CBlock without_proof{aux.header};
    without_proof.auxpow.reset();
    const int64_t delta{static_cast<int64_t>(GetBlockWeight(with_proof)) - static_cast<int64_t>(GetBlockWeight(without_proof))};
    BOOST_CHECK_EQUAL(delta, 4 * (static_cast<int64_t>(proof_size) - static_cast<int64_t>(GetSerializeSize(CAuxPow{}))));
}

BOOST_FIXTURE_TEST_CASE(auxpow_bit_is_inert_on_upstream_chain, BasicTestingSetup)
{
    // Upstream regtest has bit 0: a header with bit 8 is the 80 bytes of an upstream header, with its own hash as proof.
    SelectParams(ChainType::REGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    BOOST_CHECK_EQUAL(params.nAuxpowVersionBit, 0);

    CBlockHeader header;
    header.nVersion = 4 | (1 << 8);
    header.nBits = UintToArith256(params.powLimit).GetCompact();
    MineHeader(header, true, params);
    BOOST_CHECK_EQUAL(GetSerializeSize(header), 80);
    BOOST_CHECK(CheckProofOfWork(header, params));

    DataStream ss;
    ss << header;
    CBlockHeader decoded;
    ss >> decoded;
    BOOST_CHECK(decoded.GetHash() == header.GetHash());
    BOOST_CHECK(decoded.auxpow == nullptr);
    BOOST_CHECK(CheckProofOfWork(decoded, params));
}


BOOST_FIXTURE_TEST_CASE(auxpow_worst_allowed_proof_validates_within_budget, BasicTestingSetup)
{
    // MNH-11.2 measurement (DESIGN, merged mining): the worst allowed proof, a valid one, validates in under 50 ms.
    // Both branches at their limits (17 parent, 30 chain) and the parent coinbase at exactly 8,192 bytes, with the magic
    // and the root at its end, so that the magic search and every hash of the path run.
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    const int32_t ourChainId{params.nAuxpowChainId};
    const unsigned height{MAX_AUXPOW_CHAIN_MERKLE_BRANCH};
    const int nonce{7};

    CBlockHeader header;
    header.nVersion = AuxVersion(4, ourChainId);
    header.nBits = EasyBits();
    header.nTime = 1700000000;
    const uint256 hashAux{header.GetHash()};

    // The chain tree of height 30; its root is in the parent coinbase, in the byte order of the coinbase.
    std::vector<uint256> chain_branch;
    for (unsigned i = 0; i < height; ++i) chain_branch.push_back(ArithToUint256(arith_uint256(i + 1)));
    const int index{CAuxPow::getExpectedIndex(nonce, ourChainId, height)};
    const uint256 chain_root{CAuxPowForTest::CheckMerkleBranch(hashAux, chain_branch, index)};
    valtype root{chain_root.begin(), chain_root.end()};
    std::reverse(root.begin(), root.end());
    const valtype tail{CAuxpowBuilder::buildCoinbaseData(true, root, height, nonce)};

    // The coinbase: a scriptSig of padding and the tail, its length solved so that the serialization is 8,192 bytes.
    auto coinbase_with = [&](size_t pad_len) {
        CMutableTransaction mtx;
        mtx.vin.resize(1);
        mtx.vin[0].prevout.SetNull();
        valtype script(pad_len, 0x51);
        script.insert(script.end(), tail.begin(), tail.end());
        mtx.vin[0].scriptSig = CScript(script.begin(), script.end());
        return MakeTransactionRef(std::move(mtx));
    };
    size_t pad_len{8192 - 200};
    CTransactionRef coinbase{coinbase_with(pad_len)};
    for (int i = 0; i < 8 && GetSerializeSize(TX_WITH_WITNESS(*coinbase)) != MAX_AUXPOW_PARENT_COINBASE_SIZE; ++i) {
        const int64_t delta{static_cast<int64_t>(MAX_AUXPOW_PARENT_COINBASE_SIZE) - static_cast<int64_t>(GetSerializeSize(TX_WITH_WITNESS(*coinbase)))};
        pad_len = static_cast<size_t>(static_cast<int64_t>(pad_len) + delta);
        coinbase = coinbase_with(pad_len);
    }
    BOOST_REQUIRE_EQUAL(GetSerializeSize(TX_WITH_WITNESS(*coinbase)), MAX_AUXPOW_PARENT_COINBASE_SIZE);

    // The parent: its merkle root commits to the coinbase through a branch of 17 hashes at index 0; its header is mined
    // to nBits.
    CAuxPowForTest proof{coinbase};
    for (unsigned i = 0; i < MAX_AUXPOW_PARENT_MERKLE_BRANCH; ++i) proof.vMerkleBranch.push_back(ArithToUint256(arith_uint256(i + 99)));
    proof.parentBlock.nVersion = ParentVersion(5, 42);
    proof.parentBlock.nBits = header.nBits;
    proof.parentBlock.hashMerkleRoot = CAuxPowForTest::CheckMerkleBranch(coinbase->GetHash().ToUint256(), proof.vMerkleBranch, 0);
    MineHeader(proof.parentBlock, true, params);
    proof.vChainMerkleBranch = chain_branch;
    proof.nChainIndex = index;
    header.auxpow = std::make_shared<const CAuxPow>(proof);

    std::string error;
    BOOST_REQUIRE(CheckProofOfWork(header, params, error));
    const size_t size{GetSerializeSize(*header.auxpow)};
    BOOST_TEST_MESSAGE("worst allowed proof: " << size << " bytes (limit " << MAX_AUXPOW_SERIALIZED_SIZE << ")");
    BOOST_CHECK_LE(size, MAX_AUXPOW_SERIALIZED_SIZE);

    constexpr int rounds{50};
    const auto start{std::chrono::steady_clock::now()};
    for (int i = 0; i < rounds; ++i) {
        BOOST_REQUIRE(CheckProofOfWork(header, params));
    }
    const auto per_check_us{std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - start).count() / rounds};
    BOOST_TEST_MESSAGE("worst allowed proof: " << per_check_us << " us per CheckProofOfWork (budget 50000 us)");
    BOOST_CHECK_LT(per_check_us, 50000);
}

/** The parent coinbase is refused at the cap before any CTransaction is built or hashed (MNH-11.2 r2, MEDIUM 2). */
BOOST_AUTO_TEST_CASE(auxpow_coinbase_cap_refused_before_hashing)
{
    // A 3.9 MB parent coinbase. The bounded reader takes at most the cap from the stream: the bytes past it are never
    // read, so the coinbase is never deserialized whole, and no CTransaction (and no hash) exists for it.
    DataStream ss;
    ss << CAuxPow{CoinbaseOfSize(3'900'000)};
    const size_t total{ss.size()};
    CAuxPow out;
    BOOST_CHECK_THROW(ss >> out, std::ios_base::failure);
    BOOST_CHECK_LE(total - ss.size(), MAX_AUXPOW_PARENT_COINBASE_SIZE);
}

/** A wrong chain ID alone refuses a proof that is otherwise valid (MNH-11.2 r2, MEDIUM 6). */
BOOST_FIXTURE_TEST_CASE(auxpow_chain_id_alone_refuses, BasicTestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    std::string error;

    // The proof is valid for chain 0x4d5e: its index and its chain root commit to that ID, and the header hash includes it.
    // Only the header's chain ID is not ours, so the chain ID rule is the one that refuses it.
    const AuxHeader foreign{MakeAuxHeaderAfter(params, 0x4d5e, ArithToUint256(arith_uint256(77)), EasyBits(), /*mine_parent=*/true, /*height=*/3, /*nonce=*/7)};
    BOOST_REQUIRE(foreign.header.auxpow);
    BOOST_CHECK(foreign.header.auxpow->Check(foreign.header.GetHash(), 0x4d5e, params.nAuxpowVersionBit, error));
    BOOST_CHECK(!CheckProofOfWork(foreign.header, params, error));
    BOOST_CHECK_EQUAL(error, "auxpow-chain-id");
}

/** The headers message limit counts the CompactSize prefix and the AuxPoW proofs, on both sides (MNH-11.2 r2, item 4 and LOW 7). */
BOOST_FIXTURE_TEST_CASE(auxpow_headers_message_threshold, BasicTestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};

    // Headers with proofs at the cap: the response ends at the header whose message reaches the threshold.
    const CBlockHeader big{MaxProofHeader(params, 0)};
    const size_t entry{HeadersMessageEntrySize(big)};
    size_t count{0};
    size_t bytes{0};
    do {
        bytes += entry;
        ++count;
    } while (!HeadersMessageReachesSizeLimit(count, bytes));

    // The formula is the wire size of the message: a CompactSize count, then each header with its AuxPoW and its tx count.
    const std::vector<CBlockHeader> response(count, big);
    DataStream ss;
    ss << response; // the CompactSize count, then each header with its proof; the tx count byte of each is added below
    BOOST_CHECK_EQUAL(ss.size() + count, GetSizeOfCompactSize(count) + bytes);
    BOOST_CHECK_GE(ss.size() + count, HEADERS_MSG_SIZE_THRESHOLD);
    DataStream shorter;
    shorter << std::vector<CBlockHeader>(response.begin(), response.end() - 1);
    BOOST_CHECK_LT(shorter.size() + count - 1, HEADERS_MSG_SIZE_THRESHOLD);

    // The CompactSize count is part of the limit: the message reaches it at exactly this many entry bytes, and not one less.
    BOOST_CHECK(HeadersMessageReachesSizeLimit(count, HEADERS_MSG_SIZE_THRESHOLD - GetSizeOfCompactSize(count)));
    BOOST_CHECK(!HeadersMessageReachesSizeLimit(count, HEADERS_MSG_SIZE_THRESHOLD - GetSizeOfCompactSize(count) - 1));

    // The requester counts the same response as full, and the one header less as short.
    BOOST_CHECK(IsFullHeadersMessage(response, MAX_HEADERS_RESULTS));
    BOOST_CHECK(!IsFullHeadersMessage(std::span{response}.first(count - 1), MAX_HEADERS_RESULTS));

    // Headers without a proof: 2,000 of them are 162,000 bytes, so the count ends the response, as before.
    CBlockHeader plain;
    plain.nVersion = 4;
    BOOST_CHECK_EQUAL(HeadersMessageEntrySize(plain), 81U);
    const std::vector<CBlockHeader> regtest(MAX_HEADERS_RESULTS, plain);
    BOOST_CHECK(IsFullHeadersMessage(regtest, MAX_HEADERS_RESULTS));
    BOOST_CHECK(!IsFullHeadersMessage(std::span{regtest}.first(MAX_HEADERS_RESULTS - 1), MAX_HEADERS_RESULTS));
}

/** At most one holder of the redownload gate at a time (HeadersRedownloadGate). */
BOOST_AUTO_TEST_CASE(auxpow_redownload_gate_has_one_holder)
{
    HeadersRedownloadGate gate;
    BOOST_CHECK(gate.TryAcquire(1));
    BOOST_CHECK(gate.TryAcquire(1));
    BOOST_CHECK(!gate.TryAcquire(2));
    gate.Release(2);
    BOOST_CHECK(!gate.TryAcquire(2));
    gate.Release(1);
    BOOST_CHECK(gate.TryAcquire(2));
    BOOST_CHECK(!gate.TryAcquire(1));
    // MNH-11.2 r3: the holder is the one peer that can see it holds the gate (the timeout of its getheaders).
    BOOST_CHECK(gate.IsHolder(2));
    BOOST_CHECK(!gate.IsHolder(1));
    gate.Release(2);
    BOOST_CHECK(!gate.IsHolder(2));
}

/** MNH-98.2 (#6167, #6199): a full headers message is below the redownload delivery floor when its bytes take longer than
 *  8 bits per REDOWNLOAD_MIN_BITS_PER_SEC would. */
BOOST_AUTO_TEST_CASE(auxpow_redownload_delivery_floor_rate)
{
    // The floor is 250,000 bit/s (MNH-98.1, #6156): a changed constant is caught here.
    BOOST_CHECK_EQUAL(REDOWNLOAD_MIN_BITS_PER_SEC, 250'000U);
    // 3,750,000 bytes in 120 s are exactly the floor: kept. One byte less is below it.
    BOOST_CHECK(!HeadersMessageBelowRate(3'750'000, std::chrono::seconds{120}, REDOWNLOAD_MIN_BITS_PER_SEC));
    BOOST_CHECK(HeadersMessageBelowRate(3'749'999, std::chrono::seconds{120}, REDOWNLOAD_MIN_BITS_PER_SEC));
    // 249,999 bit/s over 120 s is 3,749,985 bytes: below. 250,001 bit/s is 3,750,015 bytes: kept.
    BOOST_CHECK(HeadersMessageBelowRate(3'749'985, std::chrono::seconds{120}, REDOWNLOAD_MIN_BITS_PER_SEC));
    BOOST_CHECK(!HeadersMessageBelowRate(3'750'015, std::chrono::seconds{120}, REDOWNLOAD_MIN_BITS_PER_SEC));
    // A full message of 3,500,000 bytes takes 112 s at the floor (kept) and is below it at 113 s.
    BOOST_CHECK(!HeadersMessageBelowRate(3'500'000, std::chrono::seconds{112}, REDOWNLOAD_MIN_BITS_PER_SEC));
    BOOST_CHECK(HeadersMessageBelowRate(3'500'000, std::chrono::seconds{113}, REDOWNLOAD_MIN_BITS_PER_SEC));
    // The rate is taken to the receipt of the message (#6199): 653,082 bytes received 20 s after their request are 261,233
    // bit/s, kept; measured to a processing 21 s after the request they would be 248,793 bit/s, below.
    BOOST_CHECK(!HeadersMessageBelowRate(653'082, std::chrono::seconds{20}, REDOWNLOAD_MIN_BITS_PER_SEC));
    BOOST_CHECK(HeadersMessageBelowRate(653'082, std::chrono::seconds{21}, REDOWNLOAD_MIN_BITS_PER_SEC));
    // No time elapsed gives no rate, so nothing is below it.
    BOOST_CHECK(!HeadersMessageBelowRate(1, std::chrono::seconds{0}, REDOWNLOAD_MIN_BITS_PER_SEC));
    BOOST_CHECK(!HeadersMessageBelowRate(1, std::chrono::seconds{-1}, REDOWNLOAD_MIN_BITS_PER_SEC));
}

/** A REDOWNLOAD buffer releases each header with its own proof, byte for byte (MNH-11.2 r2, item 1). */
BOOST_FIXTURE_TEST_CASE(auxpow_headers_sync_releases_proofs, BasicTestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};

    CBlockHeader start_header;
    start_header.nVersion = 4;
    start_header.nTime = 1700000000;
    start_header.nBits = EasyBits();
    const uint256 start_hash{start_header.GetHash()};
    CBlockIndex start{start_header};
    start.phashBlock = &start_hash;

    // Five headers, each on the one before, each with a proof for its own hash.
    std::vector<CBlockHeader> chain;
    uint256 prev{start_hash};
    arith_uint256 work{0};
    for (int i = 0; i < 5; ++i) {
        const AuxHeader aux{MakeAuxHeaderAfter(params, params.nAuxpowChainId, prev, EasyBits(), /*mine_parent=*/true, /*height=*/3, /*nonce=*/7 + i)};
        chain.push_back(aux.header);
        prev = aux.header.GetHash();
        work += GetBlockProof(aux.header);
    }

    HeadersSyncState state{/*id=*/0, params, HeadersSyncParams{.commitment_period = 2, .redownload_buffer_size = 2}, start, /*minimum_required_work=*/work};
    const auto presync{state.ProcessNextHeaders(chain, /*full_headers_message=*/true)};
    BOOST_REQUIRE(presync.success);
    BOOST_CHECK(presync.request_more);
    BOOST_REQUIRE(state.GetState() == HeadersSyncState::State::REDOWNLOAD);

    // Redownload in three messages. Two headers fill the buffer; the third makes it larger, so the first comes out.
    const std::span<const CBlockHeader> all{chain};
    const auto first{state.ProcessNextHeaders(all.first(2), /*full_headers_message=*/true)};
    BOOST_REQUIRE(first.success);
    BOOST_CHECK(first.pow_validated_headers.empty());
    const auto second{state.ProcessNextHeaders(all.subspan(2, 1), /*full_headers_message=*/true)};
    BOOST_REQUIRE(second.success);
    BOOST_REQUIRE_EQUAL(second.pow_validated_headers.size(), 1U);
    const auto third{state.ProcessNextHeaders(all.subspan(3), /*full_headers_message=*/false)};
    BOOST_REQUIRE(third.success);
    BOOST_REQUIRE_EQUAL(third.pow_validated_headers.size(), 4U);

    std::vector<CBlockHeader> released{second.pow_validated_headers};
    released.insert(released.end(), third.pow_validated_headers.begin(), third.pow_validated_headers.end());
    BOOST_REQUIRE_EQUAL(released.size(), chain.size());
    for (size_t i{0}; i < released.size(); ++i) {
        BOOST_CHECK(released[i].GetHash() == chain[i].GetHash());
        BOOST_REQUIRE(released[i].auxpow);
        DataStream want;
        want << *chain[i].auxpow;
        DataStream got;
        got << *released[i].auxpow;
        BOOST_CHECK(std::ranges::equal(want, got));
    }
}

/** A REDOWNLOAD buffer of the chain's size with worst-case proofs: the bytes it holds per peer (MNH-11.2 r2, item 1). */
BOOST_FIXTURE_TEST_CASE(auxpow_redownload_buffer_worst_case_bytes, BasicTestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    const HeadersSyncParams& sync{Params().HeadersSync()};
    const size_t buffer{sync.redownload_buffer_size};

    CBlockHeader start_header;
    start_header.nVersion = 4;
    start_header.nTime = 1700000000;
    start_header.nBits = EasyBits();
    const uint256 start_hash{start_header.GetHash()};
    CBlockIndex start{start_header};
    start.phashBlock = &start_hash;

    // buffer+1 linked headers with worst-case proofs, built afresh on each call (identical each time).
    const auto make_chain{[&]() {
        std::vector<CBlockHeader> out;
        out.reserve(buffer + 1);
        uint256 prev{start_hash};
        for (size_t i{0}; i <= buffer; ++i) {
            CBlockHeader h{MaxProofHeader(params, static_cast<uint32_t>(i))};
            h.hashPrevBlock = prev;
            prev = h.GetHash();
            out.push_back(std::move(h));
        }
        return out;
    }};

    // The minimum work is that of buffer+1 headers: presync reaches it at the last one, and the buffer then holds buffer
    // headers without releasing any.
    arith_uint256 work{0};
    {
        const auto presync_chain{make_chain()};
        for (const CBlockHeader& h : presync_chain) work += GetBlockProof(h);
    }
    HeadersSyncState state{/*id=*/0, params, sync, start, /*minimum_required_work=*/work};
    {
        const auto presync_chain{make_chain()};
        BOOST_REQUIRE(state.ProcessNextHeaders(presync_chain, /*full_headers_message=*/false).success);
    }
    BOOST_REQUIRE(state.GetState() == HeadersSyncState::State::REDOWNLOAD);

    // The redownload of the first buffer headers. The vector that carries them is freed after the call: what remains
    // allocated is what the state holds.
    const size_t before{HeapInUse()};
    {
        const auto redownload{make_chain()};
        const auto result{state.ProcessNextHeaders(std::span{redownload}.first(buffer), /*full_headers_message=*/true)};
        BOOST_REQUIRE(result.success);
        BOOST_CHECK(result.pow_validated_headers.empty());
    }
    const size_t held{HeapInUse() > before ? HeapInUse() - before : 0};

    // Serialized, the buffer holds buffer proofs of 9,818 bytes each: more than 64 MiB, so the gate is needed.
    const size_t serialized{buffer * MAX_AUXPOW_SERIALIZED_SIZE};
    BOOST_CHECK_GT(serialized, size_t{64} << 20);
    BOOST_TEST_MESSAGE(strprintf("redownload buffer: %d headers, serialized proofs %d bytes, held in memory %d bytes (0 = not measured)", buffer, serialized, held));
    if (HeapInUse() != 0) BOOST_CHECK_GE(held, serialized);
}

/** Past node::MAX_PENDING_AUXPOW_BYTES the index is written, so the pending proofs stay bounded (MNH-11.2 r2, LOW 8). */
BOOST_FIXTURE_TEST_CASE(auxpow_pending_proofs_are_bounded, TestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    LOCK(::cs_main);
    node::BlockManager& blockman{m_node.chainman->m_blockman};

    uint256 prev{ArithToUint256(arith_uint256(1))};
    CBlockIndex* best{nullptr};
    size_t added{0};
    size_t max_pending{0};
    bool flushed{false};
    while (!flushed && added < 2 * node::MAX_PENDING_AUXPOW_BYTES / MAX_AUXPOW_SERIALIZED_SIZE) {
        CBlockHeader h{MaxProofHeader(params, static_cast<uint32_t>(added))};
        h.hashPrevBlock = prev;
        prev = h.GetHash();
        blockman.AddToBlockIndex(h, best);
        ++added;
        max_pending = std::max(max_pending, blockman.PendingAuxPowBytes());
        flushed = blockman.PendingAuxPowBytes() == 0;
    }
    BOOST_CHECK(flushed);
    BOOST_CHECK_GT(added, node::MAX_PENDING_AUXPOW_BYTES / MAX_AUXPOW_SERIALIZED_SIZE);
    BOOST_CHECK_LE(max_pending, node::MAX_PENDING_AUXPOW_BYTES);
}

/** MNH-11.2 r3 (review r2 MEDIUM 3): past MAX_PENDING_AUXPOW_BYTES only the proofs are written. The index records stay dirty
 *  until FlushStateToDisk writes them, after the block and undo files (src/validation.cpp, FlushStateToDisk). */
BOOST_FIXTURE_TEST_CASE(auxpow_pending_flush_writes_proofs_only, TestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    LOCK(::cs_main);
    node::BlockManager& blockman{m_node.chainman->m_blockman};

    uint256 prev{ArithToUint256(arith_uint256(1))};
    uint256 first_hash;
    CBlockIndex* best{nullptr};
    const size_t dirty_before{blockman.DirtyBlockIndexCount()};
    size_t added{0};
    bool flushed{false};
    while (!flushed && added < 2 * node::MAX_PENDING_AUXPOW_BYTES / MAX_AUXPOW_SERIALIZED_SIZE) {
        CBlockHeader h{MaxProofHeader(params, static_cast<uint32_t>(added))};
        h.hashPrevBlock = prev;
        prev = h.GetHash();
        if (added == 0) first_hash = prev;
        blockman.AddToBlockIndex(h, best);
        ++added;
        flushed = blockman.PendingAuxPowBytes() == 0;
    }
    BOOST_REQUIRE(flushed);
    // Every index record added so far is still waiting for FlushStateToDisk: the early flush wrote proofs only.
    BOOST_CHECK_EQUAL(blockman.DirtyBlockIndexCount(), dirty_before + added);
    // The first proof was written: nothing is pending, and the DB serves it.
    BOOST_CHECK(blockman.GetAuxPow(first_hash) != nullptr);
}

/** MNH-11.2 r3 (review r2 LOW 4): LoadBlockIndexGuts refuses an index whose AuxPoW proof is missing (blockstorage.cpp 186-188)
 *  or fails the proof of work (193). A valid proof loads. */
BOOST_FIXTURE_TEST_CASE(auxpow_load_block_index_refuses_missing_or_bad_proof, TestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    LOCK(::cs_main);

    // One index record of an aux header, written with its proof into a fresh DB. With erase_proof the DB_AUXPOW key ('a')
    // of the block is erased afterwards. Returns what LoadBlockIndexGuts returns.
    auto load_with = [&](const std::string& name, const AuxHeader& aux, bool erase_proof) {
        node::BlockTreeDB db{DBParams{.path = m_path_root / fs::PathFromString(name), .cache_bytes = 1 << 20}};
        const uint256 hash{aux.header.GetHash()};
        // The parent is only named: the record stores its hash, which the proof commits to.
        const uint256 prev_hash{aux.header.hashPrevBlock};
        CBlockIndex prev_index;
        prev_index.phashBlock = &prev_hash;
        CBlockIndex index{aux.header};
        index.phashBlock = &hash;
        index.pprev = &prev_index;
        const std::vector<std::pair<uint256, const CAuxPow*>> proofs{{hash, aux.header.auxpow.get()}};
        db.WriteBatchSync({}, 0, {&index}, proofs);
        if (erase_proof) db.Erase(std::make_pair(uint8_t{'a'}, hash), /*fSync=*/true);
        std::map<uint256, std::unique_ptr<CBlockIndex>> loaded;
        auto insert{[&](const uint256& h) -> CBlockIndex* {
            auto& entry{loaded[h]};
            if (!entry) {
                entry = std::make_unique<CBlockIndex>();
                entry->phashBlock = &loaded.find(h)->first;
            }
            return entry.get();
        }};
        util::SignalInterrupt interrupt;
        return db.LoadBlockIndexGuts(params, insert, interrupt);
    };

    const AuxHeader good{MakeAuxHeader(params, EasyBits(), /*mine_parent=*/true)};
    BOOST_CHECK(load_with("index-valid", good, /*erase_proof=*/false));
    // The proof is missing: the record is refused at the missing proof, before the PoW check. LoadBlockIndexGuts logs
    // "AuxPoW proof missing" and returns false. Without that return it goes on to CheckProofOfWork, which logs
    // "CheckProofOfWork failed" for the same header; the test fails on that line.
    {
        int pow_failures{0};
        DebugLogHelper missing_logged{"AuxPoW proof missing"};
        DebugLogHelper pow_checked{"CheckProofOfWork failed", [&](const std::string* line) {
            if (line) ++pow_failures;
            return false;
        }};
        BOOST_CHECK(!load_with("index-missing-proof", good, /*erase_proof=*/true));
        BOOST_CHECK_EQUAL(pow_failures, 0);
    }
    const AuxHeader bad{MakeAuxHeader(params, HardBits, /*mine_parent=*/false)};
    BOOST_CHECK(!load_with("index-failing-proof", bad, /*erase_proof=*/false));
}


BOOST_AUTO_TEST_CASE(auxpow_limits_are_the_design_values)
{
    // DESIGN, merged mining: the proof limits. The values are held here as literals. The other tests read the constants, so a
    // changed constant would move them with it and hold nothing.
    BOOST_CHECK_EQUAL(MAX_AUXPOW_PARENT_COINBASE_SIZE, size_t{8192});
    BOOST_CHECK_EQUAL(MAX_AUXPOW_PARENT_MERKLE_BRANCH, size_t{17});
}

BOOST_FIXTURE_TEST_CASE(aux_header_is_not_valid_by_its_own_hash, BasicTestingSetup)
{
    // pow.cpp, CheckProofOfWork with the AuxPoW bit: the proof of work is the parent's. The own hash of the header meeting nBits does
    // not make the header valid (DESIGN, merged mining: with bit 8 set, the own hash meeting nBits does not make the block valid).
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    const uint32_t bits{EasyBits()};
    // A fixed walk over the previous hash: the header's own hash meets the target and the parent's hash does not.
    for (int i{0};; ++i) {
        BOOST_REQUIRE(i < 64);
        AuxHeader aux{MakeAuxHeaderAfter(params, params.nAuxpowChainId, ArithToUint256(arith_uint256(1000 + i)), bits, /*mine_parent=*/false, 3, 7)};
        const bool own_meets{CheckProofOfWork(aux.header.GetHash(), bits, params)};
        const bool parent_meets{CheckProofOfWork(aux.header.auxpow->getParentBlockHash(), bits, params)};
        if (!own_meets || parent_meets) continue;
        std::string error;
        BOOST_CHECK(!CheckProofOfWork(aux.header, params, error));
        BOOST_CHECK_EQUAL(error, "auxpow-parent-hash-above-target");
        break;
    }
}


// MNH-101 (#5995): the lane gate of the contextual header check, at start height 5 (the only way to test "accepted below"
// on a copy of the Menhir parameters), and on the upstream chain, whose bit is 0 so that every lane is open.
BOOST_FIXTURE_TEST_CASE(auxpow_lane_gate_at_start_height, BasicTestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    Consensus::Params params{Params().GetConsensus()};
    params.nAuxpowStartHeight = 5;
    const int32_t ourChainId{params.nAuxpowChainId};
    CBlockHeader native;
    native.nVersion = 4;
    CBlockHeader aux;
    aux.nVersion = AuxVersion(4, ourChainId);
    std::string error;

    // Below the start height the own-hash lane is open and the AuxPoW lane is not.
    BOOST_CHECK(CheckAuxPowLane(native, 4, params, error));
    BOOST_CHECK(error.empty());
    BOOST_CHECK(!CheckAuxPowLane(aux, 4, params, error));
    BOOST_CHECK_EQUAL(error, "auxpow-not-active");

    // From the start height on, the reverse: a header without the bit is "auxpow-required", whatever its own hash.
    for (const int height : {5, 6}) {
        BOOST_TEST_CONTEXT("height " << height) {
            BOOST_CHECK(!CheckAuxPowLane(native, height, params, error));
            BOOST_CHECK_EQUAL(error, "auxpow-required");
            BOOST_CHECK(CheckAuxPowLane(aux, height, params, error));
            BOOST_CHECK(error.empty());
        }
    }

    // The upstream chain has no AuxPoW bit: both lanes are open at any height.
    SelectParams(ChainType::REGTEST);
    const Consensus::Params& regtest{Params().GetConsensus()};
    BOOST_CHECK(CheckAuxPowLane(native, 1000, regtest, error));
    BOOST_CHECK(CheckAuxPowLane(aux, 1000, regtest, error));
}

// MNH-101 (#5995): every Menhir chain starts AuxPoW at height 1; the upstream chains that have no bit stay at never.
BOOST_FIXTURE_TEST_CASE(auxpow_start_height_of_chains, BasicTestingSetup)
{
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::MNHREGTEST}) {
        BOOST_TEST_CONTEXT(ChainTypeToString(chain)) {
            SelectParams(chain);
            BOOST_CHECK_EQUAL(Params().GetConsensus().nAuxpowStartHeight, 1);
        }
    }
    for (const ChainType chain : {ChainType::REGTEST, ChainType::TESTNET4, ChainType::SIGNET}) {
        BOOST_TEST_CONTEXT(ChainTypeToString(chain)) {
            SelectParams(chain);
            BOOST_CHECK_EQUAL(Params().GetConsensus().nAuxpowVersionBit, 0);
            BOOST_CHECK_EQUAL(Params().GetConsensus().nAuxpowStartHeight, std::numeric_limits<int>::max());
        }
    }
}

// MNH-101 (#5998): the filler parent that the generate RPCs attach proves its block: the proof checks for the block hash,
// the parent meets nBits, and a block whose hash has moved is no longer proved by the same parent.
BOOST_FIXTURE_TEST_CASE(auxpow_filler_parent_proves_its_block, BasicTestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    CBlock block;
    block.nVersion = 4;
    block.hashPrevBlock = ArithToUint256(arith_uint256(77));
    block.hashMerkleRoot = ArithToUint256(arith_uint256(99));
    block.nTime = 1700000000;
    block.nBits = 0x207fffff;
    uint64_t tries{1000000};
    BOOST_REQUIRE(AttachFillerAuxPow(block, params, tries, [] { return false; }));
    BOOST_REQUIRE(block.auxpow);
    BOOST_CHECK(IsAuxPowVersion(block.nVersion, params));
    BOOST_CHECK_EQUAL(block.GetChainId(), params.nAuxpowChainId);

    std::string error;
    BOOST_CHECK(block.auxpow->Check(block.GetHash(), params.nAuxpowChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK(error.empty());
    BOOST_CHECK(CheckProofOfWork(block, params, error));
    BOOST_CHECK(CheckProofOfWork(block.auxpow->getParentBlockHash(), block.nBits, params));

    // The coinbase commits to the hash the block had: a block with another hash is not proved by this parent.
    CBlock moved{block};
    moved.nNonce = 1;
    BOOST_CHECK(!block.auxpow->Check(moved.GetHash(), params.nAuxpowChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK_EQUAL(error, "auxpow-magic-not-before-root");
}

// MNH-101 (#5998): the parent grind spends one try per parent hash, and gives up when the tries run out or on interrupt.
BOOST_FIXTURE_TEST_CASE(auxpow_filler_parent_gives_up_within_tries, BasicTestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    CBlock block;
    block.nVersion = 4;
    block.nBits = 0; // a zero target: no parent hash meets it

    uint64_t tries{5};
    BOOST_CHECK(!AttachFillerAuxPow(block, params, tries, [] { return false; }));
    BOOST_CHECK_EQUAL(tries, 0);
    BOOST_CHECK(!block.auxpow);

    uint64_t left{5};
    BOOST_CHECK(!AttachFillerAuxPow(block, params, left, [] { return true; }));
    BOOST_CHECK_EQUAL(left, 5);
    BOOST_CHECK(!block.auxpow);
}

// MNH-98.5: the filler is checked with the validator's commitment check. The header is the MNH-98.4 probe's block at height 6
// on the probe chain (tip e1faca3d...): the aux hash of its nonce 0 holds the magic twice, so the first filler is refused,
// and the next nonce gives an aux hash that the check accepts.
static CBlock MagicTwiceFirstNonceHeader()
{
    CBlock block;
    block.nVersion = 0;
    block.hashPrevBlock = uint256{"e1faca3d3e9039b8682d4b9d7482205551dd02bf87a92a3ffdf6158cb1ceb31b"};
    block.hashMerkleRoot = uint256{"4979ebbea85d3cafd538c75ff748e1e134f10a065c0a4377fa87b1939c3a996c"};
    block.nTime = 1873914042;
    block.nBits = 0x207fffff;
    return block;
}

BOOST_FIXTURE_TEST_CASE(auxpow_filler_retries_when_the_aux_hash_holds_the_magic_twice, BasicTestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    CBlock block{MagicTwiceFirstNonceHeader()};
    {
        // The aux hash of nonce 0 once the filler sets the AuxPoW version: the magic at byte 14 of the hash.
        CBlock first{block};
        first.nVersion = AuxPowVersion(first.nVersion, params);
        BOOST_CHECK_EQUAL(first.GetHash().ToString(), "409571c408d64f51f6fb919ddac6fabe6d6da566c2b60d9df36a490f91a67249");
    }

    uint64_t tries{1000000};
    BOOST_REQUIRE(AttachFillerAuxPow(block, params, tries, [] { return false; }));
    BOOST_CHECK_EQUAL(block.nNonce, 1);
    BOOST_CHECK_LT(tries, 1000000);
    BOOST_REQUIRE(block.auxpow);
    std::string error;
    BOOST_CHECK(block.auxpow->Check(block.GetHash(), params.nAuxpowChainId, params.nAuxpowVersionBit, error));
    BOOST_CHECK(error.empty());
    BOOST_CHECK(CheckProofOfWork(block, params, error));

}

// MNH-98.5: a refused filler spends one of the tries. The parent hash of the first filler meets nBits at its third parent
// nonce (two failing parent tries), so with three tries the refusal spends the last one and no filler is attached.
BOOST_FIXTURE_TEST_CASE(auxpow_filler_refusal_spends_a_try, BasicTestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const Consensus::Params& params{Params().GetConsensus()};
    CBlock block{MagicTwiceFirstNonceHeader()};
    uint64_t tries{3};
    BOOST_CHECK(!AttachFillerAuxPow(block, params, tries, [] { return false; }));
    BOOST_CHECK_EQUAL(tries, 0);
    BOOST_CHECK(!block.auxpow);
    BOOST_CHECK_EQUAL(block.nNonce, 0);
}

BOOST_AUTO_TEST_SUITE_END()

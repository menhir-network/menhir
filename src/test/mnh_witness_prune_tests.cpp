// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// MNH-19.2 (ADR 0010, "Decision (#5178)"): the stripped form of a block, unit by unit. The annex rule is the one that
// VerifyWitnessProgram reads (src/script/interpreter.cpp, P2MR branch), and the P2MR output test is the one that branch
// takes. The vectors are built here from the shapes the contract names. No signature is checked: the transform never
// checks one, so the elements are fixed bytes of the right size.

#include <consensus/merkle.h>
#include <logging.h>
#include <node/kernel_notifications.h>
#include <node/witness_prune.h>
#include <primitives/block.h>
#include <pow.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <node/blockmanager_args.h>
#include <node/blockstorage.h>
#include <serialize.h>
#include <test/util/mining.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/signalinterrupt.h>
#include <undo.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <deque>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <vector>

using node::IsP2MRScriptPubKey;
using node::StripBlockWitnesses;
using node::StripP2MRWitnessStack;
using node::IsStrippedWitnessShape;

namespace {

using Bytes = std::vector<unsigned char>;
using Stack = std::vector<Bytes>;

/** scriptPubKey of a P2MR output: witness version 2, 32-byte program. */
CScript P2MRScript(unsigned char fill)
{
    return CScript() << OP_2 << Bytes(32, fill);
}

/** scriptPubKey of a P2WPKH-shaped output: witness version 0, 20-byte program. Not a P2MR output. */
CScript P2WPKHScript()
{
    return CScript() << OP_0 << Bytes(20, 0x22);
}

/** A control block: leaf version 0xc0 with the parity bit set (required by P2MR), and one 32-byte node. */
Bytes ControlBlock()
{
    Bytes control(1 + 32, 0x33);
    control[0] = 0xc1;
    return control;
}

COutPoint Outpoint(uint8_t n)
{
    uint256 hash;
    std::fill(hash.begin(), hash.end(), n);
    return COutPoint{Txid::FromUint256(hash), 0};
}

/** A coinbase with a witness reserved value, as every SegWit block has. */
CMutableTransaction Coinbase()
{
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint{}, CScript() << 1 << OP_0);
    mtx.vin.back().scriptWitness.stack = {Bytes(32, 0)};
    mtx.vout.emplace_back(50 * COIN, CScript() << OP_TRUE);
    return mtx;
}

/** Undo entries of one non-coinbase transaction, one spent output per input, in input order. */
CTxUndo Undo(const std::vector<CScript>& spent_scripts)
{
    CTxUndo tx_undo;
    for (const CScript& script : spent_scripts) {
        tx_undo.vprevout.emplace_back(Coin{CTxOut{COIN, script}, /*nHeightIn=*/1, /*fCoinBaseIn=*/false});
    }
    return tx_undo;
}

/** A block of the coinbase and one spending transaction; undo holds the outputs that transaction spends. */
struct TestBlock {
    CBlock block;
    CBlockUndo undo;
};

TestBlock MakeBlock(CMutableTransaction spend, const std::vector<CScript>& spent_scripts)
{
    TestBlock out;
    out.block.vtx.push_back(MakeTransactionRef(Coinbase()));
    out.block.vtx.push_back(MakeTransactionRef(std::move(spend)));
    out.undo.vtxundo.push_back(Undo(spent_scripts));
    out.block.hashMerkleRoot = BlockMerkleRoot(out.block);
    return out;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(mnh_witness_prune_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(stripped_block_file_stream_is_named)
{
    std::ostringstream os;
    os << node::BlockfileType::STRIPPED;
    BOOST_CHECK_EQUAL(os.str(), "stripped");
}

BOOST_AUTO_TEST_CASE(p2mr_output_is_witness_version_2_with_32_byte_program)
{
    BOOST_CHECK(IsP2MRScriptPubKey(P2MRScript(0x11)));
    // Other witness programs are not P2MR: version 0 (P2WPKH), version 1 with 32 bytes (taproot), and version 2
    // with 20 bytes.
    BOOST_CHECK(!IsP2MRScriptPubKey(P2WPKHScript()));
    BOOST_CHECK(!IsP2MRScriptPubKey(CScript() << OP_1 << Bytes(32, 0x11)));
    BOOST_CHECK(!IsP2MRScriptPubKey(CScript() << OP_2 << Bytes(20, 0x11)));
    // A P2SH output and an empty script are not P2MR outputs.
    BOOST_CHECK(!IsP2MRScriptPubKey(CScript() << OP_HASH160 << Bytes(20, 0x11) << OP_EQUAL));
    BOOST_CHECK(!IsP2MRScriptPubKey(CScript()));
}

BOOST_AUTO_TEST_CASE(strip_stack_without_annex_empties_only_the_stack_inputs)
{
    const Bytes sig_a(16224, 0xaa), sig_b(16224, 0xbb), leaf{0x51, 0x52, 0x53}, control{ControlBlock()};
    Stack stack{sig_a, sig_b, leaf, control};
    BOOST_REQUIRE(StripP2MRWitnessStack(stack));
    // Item count kept; the two inputs are empty elements; leaf and control block are unchanged.
    BOOST_CHECK_EQUAL(stack.size(), 4U);
    BOOST_CHECK(stack[0].empty());
    BOOST_CHECK(stack[1].empty());
    BOOST_CHECK(stack[2] == leaf);
    BOOST_CHECK(stack[3] == control);
}

BOOST_AUTO_TEST_CASE(empty_element_serializes_as_one_byte)
{
    // An emptied stack input is a zero-length element: its CompactSize 0 is the only byte it occupies. A one-byte
    // element holding 0x00 would take two.
    BOOST_CHECK_EQUAL(GetSerializeSize(Bytes{}), 1U);
    BOOST_CHECK_EQUAL(GetSerializeSize(Bytes{0x00}), 2U);
    const Bytes sig(16224, 0xaa);
    Stack stack{sig, Bytes{0x51}, ControlBlock()};
    BOOST_REQUIRE(StripP2MRWitnessStack(stack));
    BOOST_CHECK_EQUAL(GetSerializeSize(stack[0]), 1U);
    BOOST_CHECK_EQUAL(GetSerializeSize(sig), 16227U);
}

BOOST_AUTO_TEST_CASE(strip_stack_with_annex_keeps_the_annex_as_its_tag_byte)
{
    const Bytes sig(16224, 0xaa), leaf{0x51}, control{ControlBlock()};
    Bytes annex{0x50, 0x01, 0x02, 0x03};
    Stack stack{sig, leaf, control, annex};
    BOOST_REQUIRE(StripP2MRWitnessStack(stack));
    BOOST_CHECK_EQUAL(stack.size(), 4U);
    BOOST_CHECK(stack[0].empty());
    BOOST_CHECK(stack[1] == leaf);
    BOOST_CHECK(stack[2] == control);
    BOOST_CHECK(stack[3] == Bytes{0x50});
}

BOOST_AUTO_TEST_CASE(empty_last_element_is_never_an_annex)
{
    // The last element is empty, so it is not an annex. It is the control block (empty here) and the element before
    // it the leaf: the one stack input before them is emptied.
    const Bytes sig(7, 0xaa), leaf{0x51, 0x52, 0x53, 0x54};
    Stack stack{sig, leaf, Bytes{}};
    BOOST_REQUIRE(StripP2MRWitnessStack(stack));
    BOOST_CHECK_EQUAL(stack.size(), 3U);
    BOOST_CHECK(stack[0].empty());
    BOOST_CHECK(stack[1] == leaf);
    BOOST_CHECK(stack[2].empty());
}

BOOST_AUTO_TEST_CASE(two_element_stack_has_no_stack_inputs)
{
    const Bytes leaf{0x51}, control{ControlBlock()};
    Stack stack{leaf, control};
    BOOST_REQUIRE(StripP2MRWitnessStack(stack));
    BOOST_CHECK(stack == (Stack{leaf, control}));
}

BOOST_AUTO_TEST_CASE(annex_like_element_before_the_control_block_is_not_an_annex)
{
    // Only the last element can be an annex. Here the element starting with 0x50 is a stack input.
    const Bytes control{ControlBlock()}, leaf{0x51};
    Stack stack{Bytes{0x50, 0x01}, leaf, control};
    BOOST_REQUIRE(StripP2MRWitnessStack(stack));
    BOOST_CHECK_EQUAL(stack.size(), 3U);
    BOOST_CHECK(stack[0].empty());
    BOOST_CHECK(stack[1] == leaf);
    BOOST_CHECK(stack[2] == control);
}

BOOST_AUTO_TEST_CASE(annex_with_fewer_than_two_elements_before_it_is_refused)
{
    // The last element is an annex, but only the leaf would remain: not a P2MR witness, so nothing is stripped.
    const Bytes leaf{0x51};
    Stack stack{leaf, Bytes{0x50, 0x01}};
    BOOST_CHECK(!StripP2MRWitnessStack(stack));
    BOOST_CHECK(stack == (Stack{leaf, Bytes{0x50, 0x01}}));
}

BOOST_AUTO_TEST_CASE(single_element_stack_is_refused)
{
    Stack stack{Bytes{0x51}};
    BOOST_CHECK(!StripP2MRWitnessStack(stack));
    BOOST_CHECK(stack == (Stack{Bytes{0x51}}));
}

BOOST_AUTO_TEST_CASE(strip_block_keeps_txids_merkle_root_and_block_hash)
{
    const Bytes sig(16224, 0xaa), leaf{0x51, 0x52}, control{ControlBlock()}, p2wpkh_sig(71, 0xcc), pubkey(33, 0xdd);
    CMutableTransaction spend;
    spend.vin.emplace_back(Outpoint(1));
    spend.vin.back().scriptWitness.stack = {sig, leaf, control};
    spend.vin.emplace_back(Outpoint(2));
    spend.vin.back().scriptWitness.stack = {p2wpkh_sig, pubkey};
    spend.vout.emplace_back(COIN, CScript() << OP_TRUE);

    TestBlock tb{MakeBlock(spend, {P2MRScript(0x11), P2WPKHScript()})};
    const auto hash_before{tb.block.GetHash()};
    const auto txid_before{tb.block.vtx[1]->GetHash()};
    const auto merkle_before{tb.block.hashMerkleRoot};
    const auto coinbase_wtxid_before{tb.block.vtx[0]->GetWitnessHash()};
    const size_t size_before{GetSerializeSize(TX_WITH_WITNESS(tb.block))};

    BOOST_REQUIRE(StripBlockWitnesses(tb.block, tb.undo));

    BOOST_CHECK(tb.block.GetHash() == hash_before);
    BOOST_CHECK(tb.block.vtx[1]->GetHash() == txid_before);
    BOOST_CHECK(BlockMerkleRoot(tb.block) == merkle_before);
    // The coinbase witness and the witness of the non-P2MR input are unchanged.
    BOOST_CHECK(tb.block.vtx[0]->GetWitnessHash() == coinbase_wtxid_before);
    const auto& stack_p2mr = tb.block.vtx[1]->vin[0].scriptWitness.stack;
    BOOST_CHECK_EQUAL(stack_p2mr.size(), 3U);
    BOOST_CHECK(stack_p2mr[0].empty());
    BOOST_CHECK(stack_p2mr[1] == leaf);
    BOOST_CHECK(stack_p2mr[2] == control);
    BOOST_CHECK(tb.block.vtx[1]->vin[1].scriptWitness.stack == (Stack{p2wpkh_sig, pubkey}));

    // A 16,224-byte element serializes as its 3-byte CompactSize plus 16,224 bytes (16,227). The emptied element is
    // zero length, serialized as its CompactSize 0 alone (1 byte), so 16,226 bytes leave with each signature (ADR 0010,
    // item 2).
    const size_t size_after{GetSerializeSize(TX_WITH_WITNESS(tb.block))};
    BOOST_CHECK_EQUAL(size_before - size_after, 16226U);
}

BOOST_AUTO_TEST_CASE(strip_block_with_annex_and_empty_input)
{
    const Bytes leaf{0x51}, control{ControlBlock()};
    CMutableTransaction spend;
    spend.vin.emplace_back(Outpoint(3));
    spend.vin.back().scriptWitness.stack = {Bytes{}, leaf, control, Bytes{0x50, 0x09, 0x09}};
    spend.vout.emplace_back(COIN, CScript() << OP_TRUE);

    TestBlock tb{MakeBlock(spend, {P2MRScript(0x22)})};
    BOOST_REQUIRE(StripBlockWitnesses(tb.block, tb.undo));
    const auto& stack = tb.block.vtx[1]->vin[0].scriptWitness.stack;
    BOOST_CHECK_EQUAL(stack.size(), 4U);
    BOOST_CHECK(stack[0].empty());
    BOOST_CHECK(stack[1] == leaf);
    BOOST_CHECK(stack[2] == control);
    BOOST_CHECK(stack[3] == Bytes{0x50});
}

BOOST_AUTO_TEST_CASE(strip_block_refuses_undo_that_does_not_match)
{
    const Bytes leaf{0x51}, control{ControlBlock()};
    CMutableTransaction spend;
    spend.vin.emplace_back(Outpoint(4));
    spend.vin.back().scriptWitness.stack = {Bytes(8, 0xaa), leaf, control};
    spend.vout.emplace_back(COIN, CScript() << OP_TRUE);

    // Missing undo entry for the one transaction after the coinbase.
    TestBlock missing{MakeBlock(spend, {P2MRScript(0x11)})};
    missing.undo.vtxundo.clear();
    BOOST_CHECK(!StripBlockWitnesses(missing.block, missing.undo));

    // Undo entry with the wrong number of spent outputs.
    TestBlock short_undo{MakeBlock(spend, {})};
    BOOST_CHECK(!StripBlockWitnesses(short_undo.block, short_undo.undo));
}

BOOST_AUTO_TEST_CASE(strip_block_refuses_malformed_p2mr_witness_and_leaves_it_unchanged)
{
    CMutableTransaction spend;
    spend.vin.emplace_back(Outpoint(5));
    spend.vin.back().scriptWitness.stack = {Bytes{0x51}, Bytes{0x50, 0x01}};
    spend.vout.emplace_back(COIN, CScript() << OP_TRUE);

    TestBlock tb{MakeBlock(spend, {P2MRScript(0x33)})};
    const auto txid_before{tb.block.vtx[1]->GetHash()};
    BOOST_CHECK(!StripBlockWitnesses(tb.block, tb.undo));
    BOOST_CHECK(tb.block.vtx[1]->GetHash() == txid_before);
    BOOST_CHECK(tb.block.vtx[1]->vin[0].scriptWitness.stack == (Stack{Bytes{0x51}, Bytes{0x50, 0x01}}));
}

BOOST_AUTO_TEST_CASE(strip_block_without_p2mr_inputs_changes_nothing)
{
    CMutableTransaction spend;
    spend.vin.emplace_back(Outpoint(6));
    spend.vin.back().scriptWitness.stack = {Bytes(71, 0xcc), Bytes(33, 0xdd)};
    spend.vout.emplace_back(COIN, CScript() << OP_TRUE);

    TestBlock tb{MakeBlock(spend, {P2WPKHScript()})};
    const size_t size_before{GetSerializeSize(TX_WITH_WITNESS(tb.block))};
    BOOST_REQUIRE(StripBlockWitnesses(tb.block, tb.undo));
    BOOST_CHECK_EQUAL(GetSerializeSize(TX_WITH_WITNESS(tb.block)), size_before);
}

BOOST_AUTO_TEST_SUITE_END()

// The ChainstateManager of TestingSetup: its own suite, since BasicTestingSetup and TestingSetup do not nest.
BOOST_FIXTURE_TEST_SUITE(mnh_witness_prune_tests_blockstorage, TestingSetup)

BOOST_AUTO_TEST_CASE(stripped_entry_is_refused_by_read_block)
{
    // A stripped entry has data on disk but no full block: ReadBlock refuses it before any read (ADR 0010, item 5).
    const uint256 hash{uint256::ONE};
    CBlockIndex index;
    index.phashBlock = &hash;
    WITH_LOCK(::cs_main, index.nStatus = BLOCK_HAVE_DATA | BLOCK_STRIPPED);
    CBlock block;
    BOOST_CHECK(!m_node.chainman->m_blockman.ReadBlock(block, index));
    BOOST_CHECK(block.vtx.empty());
}

BOOST_AUTO_TEST_CASE(witness_derived_failure_discards_the_record_without_an_invalid_mark)
{
    // MNH-19.3 (ADR 0010, item 6): a witness-derived failure of a stripped copy discards its record. The entry keeps no data and
    // is not stripped, and it is not marked invalid: DiscardStrippedRecord never sets BLOCK_FAILED_VALID, and InvalidBlockFound
    // skips BLOCK_MUTATED, so the block stays requestable in full.
    LOCK(::cs_main);
    const uint256 hash{uint256::ONE};
    CBlockIndex index;
    index.phashBlock = &hash;
    index.nHeight = 150;
    index.nStatus = BLOCK_HAVE_DATA | BLOCK_STRIPPED;
    m_node.chainman->DiscardStrippedRecord(index);
    // The dirty block index keeps the address of this entry. The chainman is reset at teardown, and nothing there writes the
    // dirty index: the entry is not dereferenced after this test.
    BOOST_CHECK(!(index.nStatus & BLOCK_HAVE_DATA));
    BOOST_CHECK(!(index.nStatus & BLOCK_STRIPPED));
    BOOST_CHECK(!(index.nStatus & BLOCK_FAILED_VALID));
    BOOST_CHECK_EQUAL(index.nDataPos, 0U);
}

BOOST_AUTO_TEST_CASE(stripped_file_marker_is_persisted_and_absent_without_stripped_blocks)
{
    // MNH-19.2 (r3, review R2-1): a block file of the stripped stream has its marker in the block tree DB, and the next
    // open reads it back. A store that never wrote a marker reports none.
    const DBParams params{
        .path = m_args.GetDataDirNet() / "blocks" / "index",
        .cache_bytes = 0,
    };
    {
        node::BlockTreeDB db{params};
        BOOST_CHECK(db.ReadStrippedFileMarkers().empty());
        db.WriteStrippedFileMarker(3);
        db.WriteStrippedFileMarker(1);
    }
    node::BlockTreeDB db{params};
    BOOST_CHECK((db.ReadStrippedFileMarkers() == std::set<int>{1, 3}));
}

BOOST_AUTO_TEST_SUITE_END()

namespace {
// MNH-19.2.3: the marker tests reach two private members of node::BlockManager, the allocator FindNextStrippedBlockPos and
// the cursors m_blockfile_cursors. The header is not changed for the tests: naming a member in an explicit instantiation is
// not checked for access, and the friend function that the instantiation defines hands the member pointer back.
namespace marker_access {
template <typename Tag, typename Tag::type M>
struct Grant {
    friend typename Tag::type GetMember(Tag) { return M; }
};

struct FindNextStrippedBlockPosTag {
    using type = FlatFilePos (node::BlockManager::*)(unsigned int, int, uint64_t);
    friend type GetMember(FindNextStrippedBlockPosTag);
};
template struct Grant<FindNextStrippedBlockPosTag, &node::BlockManager::FindNextStrippedBlockPos>;

struct BlockfileCursorsTag {
    using type = std::array<std::optional<node::BlockfileCursor>, node::BlockfileType::NUM_TYPES> node::BlockManager::*;
    friend type GetMember(BlockfileCursorsTag);
};
template struct Grant<BlockfileCursorsTag, &node::BlockManager::m_blockfile_cursors>;

struct StripGapSeamTag {
    using type = std::function<void()> ChainstateManager::*;
    friend type GetMember(StripGapSeamTag);
};
template struct Grant<StripGapSeamTag, &ChainstateManager::m_strip_gap_seam>;
} // namespace marker_access

// A chain whose block tree DB is on disk: a marker written by one open is read back by the next one.
struct MarkerChainSetup : public ChainTestingSetup {
    MarkerChainSetup() : ChainTestingSetup{ChainType::REGTEST, {.block_tree_db_in_memory = false}} {}
};

// A chain on disk with 10 mined blocks: none of them may leave a stripped-file marker without witness pruning.
template <ChainType T>
struct MinedMarkerChainSetup : public TestingSetup {
    MinedMarkerChainSetup() : TestingSetup{T, {.block_tree_db_in_memory = false}}
    {
        for (int i{0}; i < 10; ++i) {
            BOOST_REQUIRE(!MineBlock(m_node, {.coinbase_output_script = P2MRScript(0x01)}).IsNull());
        }
    }
};

// Simulates a restart on the same datadir: flushes the chainstates, drops the ChainstateManager and opens a new one.
void RestartChainman(ChainTestingSetup& setup)
{
    {
        LOCK(::cs_main);
        for (const auto& cs : setup.m_node.chainman->m_chainstates) {
            if (cs->CanFlushToDisk()) cs->ForceFlushStateToDisk();
        }
    }
    // Callbacks that refer to the old manager are processed before it is destroyed.
    setup.m_node.validation_signals->SyncWithValidationInterfaceQueue();
    {
        LOCK(::cs_main);
        setup.m_node.chainman->ResetChainstates();
    }
    setup.m_node.chainman.reset();
    setup.m_make_chainman();
    LOCK(::cs_main);
    setup.m_node.chainman->InitializeChainstate(setup.m_node.mempool.get());
}

// Mined blocks, a restart, and the block tree DB read back: no stripped-file marker without witness pruning.
void CheckNoMarkerAfterMiningAndRestart(TestingSetup& setup)
{
    {
        LOCK(::cs_main);
        BOOST_CHECK(setup.m_node.chainman->m_blockman.m_block_tree_db->ReadStrippedFileMarkers().empty());
    }
    RestartChainman(setup);

    LOCK(::cs_main);
    BOOST_REQUIRE(setup.m_node.chainman->LoadBlockIndex());
    // The restarted index holds genesis and the 10 mined blocks, read back from the DB.
    BOOST_CHECK_EQUAL(setup.m_node.chainman->m_blockman.m_block_index.size(), 11);
    BOOST_CHECK(setup.m_node.chainman->m_blockman.m_block_tree_db->ReadStrippedFileMarkers().empty());
}

} // namespace

BOOST_AUTO_TEST_SUITE(mnh_witness_prune_tests_marker)

BOOST_FIXTURE_TEST_CASE(marker_is_in_the_db_before_the_first_record_of_the_file, MarkerChainSetup)
{
    // MNH-19.2.3 (R3-1): the allocator marks the file it claims before any record of the file can be written. The records
    // follow the call without cs_main (StripWitnessBatch), so the marker must already be in the DB when the call returns.
    LOCK(::cs_main);
    node::BlockManager& blockman{m_node.chainman->m_blockman};
    BOOST_CHECK((blockman.m_block_tree_db->ReadStrippedFileMarkers() == std::set<int>{}));

    const auto allocate{GetMember(marker_access::FindNextStrippedBlockPosTag{})};
    const FlatFilePos pos{(blockman.*allocate)(/*nAddSize=*/1000, /*nHeight=*/1, /*nTime=*/0)};
    BOOST_CHECK_EQUAL(pos.nFile, 1);
    BOOST_CHECK_EQUAL(pos.nPos, 0);
    BOOST_CHECK((blockman.m_block_tree_db->ReadStrippedFileMarkers() == std::set<int>{1}));

    // Reopened, the block tree DB reads the marker back.
    blockman.m_block_tree_db.reset();
    blockman.m_block_tree_db = std::make_unique<node::BlockTreeDB>(DBParams{
        .path = m_args.GetDataDirNet() / "blocks" / "index",
        .cache_bytes = 0,
    });
    BOOST_CHECK((blockman.m_block_tree_db->ReadStrippedFileMarkers() == std::set<int>{1}));
}

BOOST_FIXTURE_TEST_CASE(marker_beyond_the_block_file_info_loads_as_stripped, MarkerChainSetup)
{
    // MNH-19.2.3 (R3-2): a crash between a marker and the info of its file leaves a marker for a file the index has no info
    // for. The load takes the file into the stripped stream (blockstorage.cpp:617 sizes the file info to reach it).
    constexpr int file{3};
    {
        LOCK(::cs_main);
        m_node.chainman->m_blockman.m_block_tree_db->WriteStrippedFileMarker(file);
    }
    RestartChainman(*this);

    LOCK(::cs_main);
    BOOST_REQUIRE(m_node.chainman->LoadBlockIndex());
    node::BlockManager& blockman{m_node.chainman->m_blockman};
    BOOST_CHECK_NO_THROW(blockman.GetBlockFileInfo(file));
    BOOST_CHECK_THROW(blockman.GetBlockFileInfo(file + 1), std::out_of_range);

    const auto& cursors{blockman.*GetMember(marker_access::BlockfileCursorsTag{})};
    BOOST_REQUIRE(cursors[node::BlockfileType::STRIPPED].has_value());
    BOOST_CHECK_EQUAL(cursors[node::BlockfileType::STRIPPED]->file_num, file);
    // The normal cursor stops below the stripped file, and no assumed-valid cursor exists.
    BOOST_REQUIRE(cursors[node::BlockfileType::NORMAL].has_value());
    BOOST_CHECK_EQUAL(cursors[node::BlockfileType::NORMAL]->file_num, file - 1);
    BOOST_CHECK(!cursors[node::BlockfileType::ASSUMED].has_value());
}

BOOST_FIXTURE_TEST_CASE(no_marker_without_stripping_on_regtest, MinedMarkerChainSetup<ChainType::REGTEST>)
{
    CheckNoMarkerAfterMiningAndRestart(*this);
}

BOOST_FIXTURE_TEST_CASE(no_marker_without_stripping_on_mnhregtest, MinedMarkerChainSetup<ChainType::MNHREGTEST>)
{
    CheckNoMarkerAfterMiningAndRestart(*this);
}

BOOST_AUTO_TEST_SUITE_END()

// MNH-19.3 (ADR 0010, decision #5178.1 and #5367): the predicate of stripped sync, and the no-stack checks of a stripped
// P2MR spend, unit by unit. The index is a linear chain of CBlockIndex entries with the constant difficulty of mnhregtest.

namespace {

/** Owns CBlockIndex entries at stable addresses. Each entry has one unit of work per block of the difficulty below. */
class IndexChain
{
public:
    CBlockIndex* Extend(CBlockIndex* prev, int count)
    {
        for (int i{0}; i < count; ++i) {
            CBlockIndex& node{m_nodes.emplace_back()};
            node.pprev = prev;
            node.nHeight = prev ? prev->nHeight + 1 : 0;
            node.nBits = 0x207fffff;
            node.nChainWork = (prev ? prev->nChainWork : arith_uint256{}) + GetBlockProof(node);
            prev = &node;
        }
        return prev;
    }

private:
    std::deque<CBlockIndex> m_nodes;
};

/** The one-leaf P2MR tree of a leaf script: its root is the leaf hash, and its control block is the leaf version and the
 *  parity bit alone (ADR 0010, DESIGN.md P2MR). */
uint256 SingleLeafRoot(uint8_t leaf_version, const CScript& leaf)
{
    return ComputeTapleafHash(leaf_version, leaf);
}

Bytes Program(const uint256& root)
{
    return Bytes(root.begin(), root.end());
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(mnh_witness_prune_tests_sync, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(stripped_eligible_depth_boundary)
{
    // (e): strictly more than two weeks of proof-equivalent work. At 600 s a block, 2,016 blocks above the block are exactly
    // two weeks and not eligible; 2,017 blocks are eligible (DESIGN item 5, mnhregtest).
    const Consensus::Params& consensus{Params().GetConsensus()};
    IndexChain chain;
    CBlockIndex* top{chain.Extend(chain.Extend(nullptr, 1), 2400)};
    const arith_uint256 no_minimum{};
    BOOST_CHECK(!IsStrippedEligibleBlock(*top->GetAncestor(top->nHeight - 2016), top, top, no_minimum, consensus));
    BOOST_CHECK(IsStrippedEligibleBlock(*top->GetAncestor(top->nHeight - 2017), top, top, no_minimum, consensus));
    BOOST_CHECK(IsStrippedEligibleBlock(*top->GetAncestor(1), top, top, no_minimum, consensus));
}

BOOST_AUTO_TEST_CASE(stripped_eligible_each_condition_alone)
{
    const Consensus::Params& consensus{Params().GetConsensus()};
    IndexChain chain;
    CBlockIndex* genesis{chain.Extend(nullptr, 1)};
    CBlockIndex* main{chain.Extend(genesis, 2400)};          // the honest chain; its tip is the anchor
    CBlockIndex* block{main->GetAncestor(100)};               // deep enough, on the main chain
    CBlockIndex* side{chain.Extend(main->GetAncestor(50), 2500)};  // a branch forked at 50, with more work than main
    CBlockIndex* side_block{side->GetAncestor(30)};           // below the fork: shared by both chains
    const arith_uint256 no_minimum{};

    // All five hold: main is the best header, the anchor is main's tip.
    BOOST_CHECK(IsStrippedEligibleBlock(*block, main, main, no_minimum, consensus));
    // (a) the anchor is not in the index
    BOOST_CHECK(!IsStrippedEligibleBlock(*block, nullptr, main, no_minimum, consensus));
    // (b) the block is not an ancestor of the anchor: the anchor is on the side branch
    BOOST_CHECK(!IsStrippedEligibleBlock(*block, side, side, no_minimum, consensus));
    // (b) alone: the anchor is on the side branch, and the best header chain (main) holds the block
    BOOST_CHECK(!IsStrippedEligibleBlock(*block, side, main, no_minimum, consensus));
    BOOST_CHECK(IsStrippedEligibleBlock(*side_block, side, side, no_minimum, consensus));
    // (c) the block is not on the best header chain: the best header is the side branch, the anchor is main's tip
    BOOST_CHECK(!IsStrippedEligibleBlock(*block, main, side, no_minimum, consensus));
    // (d) the best header has less work than the minimum
    arith_uint256 above_best{main->nChainWork};
    above_best += 1;
    BOOST_CHECK(!IsStrippedEligibleBlock(*block, main, main, above_best, consensus));
    BOOST_CHECK(IsStrippedEligibleBlock(*block, main, main, main->nChainWork, consensus));
}

BOOST_AUTO_TEST_CASE(stripped_p2mr_no_stack_checks)
{
    const script_verify_flags flags{SCRIPT_VERIFY_P2MR};
    const CScript leaf{CScript() << OP_TRUE};
    const Bytes leaf_bytes(leaf.begin(), leaf.end());
    const Bytes program{Program(SingleLeafRoot(0xc0, leaf))};
    const Bytes control{0xc1};

    // The stripped form of a one-signature spend: the stack input is one empty element, then the leaf and the control block.
    const auto witness = [&](Stack items) {
        CScriptWitness w;
        w.stack = std::move(items);
        return w;
    };
    const auto check = [&](const CScriptWitness& w, const Bytes& prog, script_verify_flags f) {
        return CheckStrippedP2MRSpend(w, prog, f);
    };

    BOOST_CHECK_EQUAL(check(witness({Bytes{}, leaf_bytes, control}), program, flags), SCRIPT_ERR_OK);
    // A non-empty stack input is not the stripped form
    BOOST_CHECK_EQUAL(check(witness({Bytes{0x01}, leaf_bytes, control}), program, flags), SCRIPT_ERR_P2MR_STRIPPED_FORM);
    // The annex is exactly one byte 0x50 in the stripped form; any other annex is refused
    BOOST_CHECK_EQUAL(check(witness({Bytes{}, leaf_bytes, control, Bytes{0x50}}), program, flags), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(check(witness({Bytes{}, leaf_bytes, control, Bytes{0x50, 0x01}}), program, flags), SCRIPT_ERR_P2MR_STRIPPED_FORM);
    // The parity bit of the control block, its size, and the root
    BOOST_CHECK_EQUAL(check(witness({Bytes{}, leaf_bytes, Bytes{0xc0}}), program, flags), SCRIPT_ERR_P2MR_CONTROL_BIT);
    BOOST_CHECK_EQUAL(check(witness({Bytes{}, leaf_bytes, Bytes{0xc1, 0x00}}), program, flags), SCRIPT_ERR_TAPROOT_WRONG_CONTROL_SIZE);
    Bytes wrong_node{0xc1};
    wrong_node.resize(33, 0x33);
    BOOST_CHECK_EQUAL(check(witness({Bytes{}, leaf_bytes, wrong_node}), program, flags), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    BOOST_CHECK_EQUAL(check(witness({Bytes{}, Bytes{OP_FALSE}, control}), program, flags), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    BOOST_CHECK_EQUAL(check(witness({Bytes{}, leaf_bytes}), program, flags), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    BOOST_CHECK_EQUAL(check(witness({}), program, flags), SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY);

    // An OP_SUCCESSx anywhere in the leaf makes it succeed whatever the stack holds; DISCOURAGE_OP_SUCCESS refuses it
    const CScript success{CScript() << OP_RESERVED};
    const Bytes success_bytes(success.begin(), success.end());
    const Bytes success_program{Program(SingleLeafRoot(0xc0, success))};
    BOOST_CHECK_EQUAL(check(witness({Bytes{}, success_bytes, control}), success_program, flags), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(check(witness({Bytes{}, success_bytes, control}), success_program, flags | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS), SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);

    // A push over the 16,384-byte element limit fails the leaf, the limit itself does not
    const CScript big_push{CScript() << Bytes(MAX_P2MR_ELEMENT_SIZE + 1, 0x01)};
    const CScript max_push{CScript() << Bytes(MAX_P2MR_ELEMENT_SIZE, 0x01)};
    const Bytes big_bytes(big_push.begin(), big_push.end());
    const Bytes max_bytes(max_push.begin(), max_push.end());
    BOOST_CHECK_EQUAL(check(witness({Bytes{}, big_bytes, control}), Program(SingleLeafRoot(0xc0, big_push)), flags), SCRIPT_ERR_PUSH_SIZE);
    BOOST_CHECK_EQUAL(check(witness({Bytes{}, max_bytes, control}), Program(SingleLeafRoot(0xc0, max_push)), flags), SCRIPT_ERR_OK);

    // A truncated push is not a script
    const Bytes truncated{0x4c};
    BOOST_CHECK_EQUAL(check(witness({Bytes{}, truncated, control}), Program(SingleLeafRoot(0xc0, CScript(truncated.begin(), truncated.end()))), flags), SCRIPT_ERR_BAD_OPCODE);

    // The item count: at most MAX_STACK_SIZE stack inputs
    Stack many(MAX_STACK_SIZE + 1);
    many.push_back(leaf_bytes);
    many.push_back(control);
    BOOST_CHECK_EQUAL(check(witness(many), program, flags), SCRIPT_ERR_STACK_SIZE);
    Stack at_limit(MAX_STACK_SIZE);
    at_limit.push_back(leaf_bytes);
    at_limit.push_back(control);
    BOOST_CHECK_EQUAL(check(witness(at_limit), program, flags), SCRIPT_ERR_OK);

    // Another leaf version succeeds by consensus, and is refused only under DISCOURAGE_UPGRADABLE_TAPROOT_VERSION
    const Bytes other_control{0xc3};
    const Bytes other_program{Program(SingleLeafRoot(0xc2, leaf))};
    BOOST_CHECK_EQUAL(check(witness({Bytes{}, leaf_bytes, other_control}), other_program, flags), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(check(witness({Bytes{}, leaf_bytes, other_control}), other_program, flags | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);
}

BOOST_AUTO_TEST_CASE(witness_prune_anchor_parameter_is_unset_on_every_chain)
{
    // MNH-19.3 (decision #5178.1): the anchor is a chain parameter, unset on every chain. -witnesspruneanchor sets the node option
    // on mnhregtest only.
    ArgsManager args;
    args.ForceSetArg("-mnhdevnetgenesistime", "1700000000"); // mnhdevnet needs its genesis time on a first start
    for (const ChainType type : {ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST,
                                 ChainType::MNHREGTEST, ChainType::MNHDEVNET}) {
        const auto params{CreateChainParams(args, type)};
        BOOST_CHECK_MESSAGE(params->GetConsensus().witness_prune_anchor.IsNull(), "the anchor is set on " << params->GetChainTypeString());
    }
}

BOOST_AUTO_TEST_CASE(witness_prune_anchor_defaults_to_the_chain_parameter)
{
    // The node option takes the chain parameter as its default: a test chain that carries an anchor uses it without the argument.
    // -witnesspruneanchor overrides it on mnhregtest, and it is refused on every other chain.
    ArgsManager args;
    kernel::Notifications notifications;
    const uint256 carried{*uint256::FromHex(std::string(64, '1'))};
    const auto carrying{CChainParams::MnhRegTest(CChainParams::RegTestOptions{.witness_prune_anchor = carried})};
    node::BlockManager::Options opts{.chainparams = *carrying, .notifications = notifications};
    BOOST_REQUIRE(node::ApplyArgsManOptions(args, opts));
    BOOST_CHECK(opts.witness_prune_anchor == carried);

    const uint256 given{*uint256::FromHex(std::string(64, '2'))};
    args.ForceSetArg("-witnesspruneanchor", std::string(64, '2'));
    BOOST_REQUIRE(node::ApplyArgsManOptions(args, opts));
    BOOST_CHECK(opts.witness_prune_anchor == given);

    const auto regtest{CChainParams::RegTest()};
    node::BlockManager::Options refused{.chainparams = *regtest, .notifications = notifications};
    BOOST_CHECK(!node::ApplyArgsManOptions(args, refused));
    BOOST_CHECK(refused.witness_prune_anchor.IsNull());
}

BOOST_AUTO_TEST_SUITE_END()

namespace {

// MNH-19.3 review r1 item 7 and item 8: the connect path of a stripped block, through ProcessNewBlock and Chainstate::ConnectBlock.
// The chain is built here. Block 102 spends the coinbase of block 2, a P2MR output of the leaf OP_TRUE (leaf version 0xc0), which is
// mature at 102. The headers above block 102 carry no data: the anchor is the last header, 2,098 blocks above block 102, so block
// 102 is stripped-eligible (ADR 0010, item 1).
constexpr int STRIP_CONNECT_HEIGHT{102};
constexpr int STRIP_CONNECT_TIP{2200};
constexpr int STRIP_UNVALIDATED_HEIGHT{50};
constexpr int STRIP_ASSUMED_HEIGHT{100};

const CScript STRIP_LEAF{CScript() << OP_TRUE};

Bytes StripLeafBytes()
{
    return Bytes(STRIP_LEAF.begin(), STRIP_LEAF.end());
}

CScript P2MRLeafScript()
{
    const uint256 root{ComputeTapleafHash(0xc0, STRIP_LEAF)};
    return CScript() << OP_2 << Bytes(root.begin(), root.end());
}

void SolveProofOfWork(CBlockHeader& header, int height)
{
    GrindBlockProof(header, height, Params().GetConsensus());
}

/** A block at height on prev. The coinbase pays the P2MR leaf output; with transactions it carries the witness reserved value and
 *  the witness commitment. The nonce is solved. */
CBlock BuildStripBlock(int height, const uint256& prev, uint32_t time, const std::vector<CMutableTransaction>& txs)
{
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint{}, CScript() << height << OP_0);
    coinbase.vout.emplace_back(GetBlockSubsidy(height, Params().GetConsensus()), P2MRLeafScript());
    CBlock block;
    block.nVersion = 0x20000000;
    block.hashPrevBlock = prev;
    block.nTime = time;
    block.nBits = Params().GenesisBlock().nBits;
    for (const CMutableTransaction& tx : txs) block.vtx.push_back(MakeTransactionRef(tx));
    if (!txs.empty()) {
        coinbase.vin.back().scriptWitness.stack = {Bytes(32, 0)};
        block.vtx.insert(block.vtx.begin(), MakeTransactionRef(coinbase));
        const uint256 commitment{Hash(BlockWitnessMerkleRoot(block), uint256{})};
        Bytes script{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed};
        script.insert(script.end(), commitment.begin(), commitment.end());
        coinbase.vout.emplace_back(0, CScript(script.begin(), script.end()));
        block.vtx[0] = MakeTransactionRef(coinbase);
    } else {
        block.vtx.insert(block.vtx.begin(), MakeTransactionRef(coinbase));
    }
    block.hashMerkleRoot = BlockMerkleRoot(block);
    SolveProofOfWork(block, height);
    return block;
}

/** The spend of the coinbase of block 2 at block 102: the leaf and its control block (leaf version and parity, nothing else) are
 *  the witness, with no stack input. A scriptSig is a txid-bound fault: it is kept by the stripped form. */
CMutableTransaction SpendOfBlockTwo(const CBlock& block_two, bool scriptsig_fault)
{
    const CTransaction coinbase{*block_two.vtx[0]};
    CMutableTransaction spend;
    spend.vin.emplace_back(COutPoint{coinbase.GetHash(), 0}, scriptsig_fault ? CScript() << OP_1 : CScript());
    spend.vin.back().scriptWitness.stack = {StripLeafBytes(), Bytes{0xc1}};
    spend.vout.emplace_back(coinbase.vout[0].nValue, P2MRLeafScript());
    return spend;
}

struct StripChain {
    std::vector<CBlock> blocks; //!< heights 1 to STRIP_CONNECT_HEIGHT: the blocks delivered in full
    std::vector<CBlockHeader> headers; //!< heights 1 to STRIP_CONNECT_TIP
};

StripChain BuildStripChain(bool scriptsig_fault)
{
    StripChain chain;
    const CBlock& genesis{Params().GenesisBlock()};
    uint32_t time{genesis.nTime};
    uint256 prev{genesis.GetHash()};
    for (int height{1}; height < STRIP_CONNECT_HEIGHT; ++height) {
        chain.blocks.push_back(BuildStripBlock(height, prev, ++time, {}));
        prev = chain.blocks.back().GetHash();
    }
    chain.blocks.push_back(BuildStripBlock(STRIP_CONNECT_HEIGHT, prev, ++time, {SpendOfBlockTwo(chain.blocks[1], scriptsig_fault)}));
    for (const CBlock& block : chain.blocks) chain.headers.push_back(block);
    prev = chain.headers.back().GetHash();
    for (int height{STRIP_CONNECT_HEIGHT + 1}; height <= STRIP_CONNECT_TIP; ++height) {
        CBlockHeader header;
        header.nVersion = 0x20000000;
        header.hashPrevBlock = prev;
        header.nTime = ++time;
        header.nBits = genesis.nBits;
        SolveProofOfWork(header, height);
        chain.headers.push_back(header);
        prev = header.GetHash();
    }
    return chain;
}

struct StripConnectSetup : public ChainTestingSetup {
    StripConnectSetup() : ChainTestingSetup{ChainType::MNHREGTEST, {.block_tree_db_in_memory = true}} {}
};

/** Replaces the chainstate by one with witness pruning at the minimum depth and the anchor given (ADR 0010, decisions #5178.1).
 *  The notifications of the chainstate are the fixture's, unless notifications is given. */
void RestartWithWitnessPrune(ChainTestingSetup& setup, const uint256& anchor, kernel::Notifications* notifications = nullptr, util::SignalInterrupt* interrupt = nullptr, std::optional<uint256> assumed_valid = std::nullopt)
{
    setup.m_make_chainman = [&setup, anchor, notifications, interrupt, assumed_valid] {
        Assert(!setup.m_node.chainman);
        ChainstateManager::Options chainman_opts{
            .chainparams = Params(),
            .datadir = setup.m_args.GetDataDirNet(),
            .check_block_index = 1,
            .assumed_valid_block = assumed_valid,
            .notifications = notifications ? *notifications : *setup.m_node.notifications,
            .signals = setup.m_node.validation_signals.get(),
            .worker_threads_num = 0,
            .prevoutfetch_threads_num = 0,
        };
        const node::BlockManager::Options blockman_opts{
            .chainparams = chainman_opts.chainparams,
            .witness_prune_depth = node::WITNESS_PRUNE_MIN_DEPTH,
            .witness_prune_anchor = anchor,
            .blocks_dir = setup.m_args.GetBlocksDirPath(),
            .notifications = chainman_opts.notifications,
            .block_tree_db_params = DBParams{
                .path = setup.m_args.GetDataDirNet() / "blocks" / "index",
                .cache_bytes = 0,
                .memory_only = true,
            },
        };
        setup.m_node.chainman = std::make_unique<ChainstateManager>(interrupt ? *interrupt : *Assert(setup.m_node.shutdown_signal), chainman_opts, blockman_opts);
    };
    // RestartChainman's steps, then the fixture's load: LoadChainstate loads the index and the genesis block, and the activation
    // makes genesis the tip (CheckBlockIndex asserts a single entry while there is no active chain).
    {
        LOCK(::cs_main);
        for (const auto& cs : setup.m_node.chainman->m_chainstates) {
            if (cs->CanFlushToDisk()) cs->ForceFlushStateToDisk();
        }
    }
    setup.m_node.validation_signals->SyncWithValidationInterfaceQueue();
    {
        LOCK(::cs_main);
        setup.m_node.chainman->ResetChainstates();
    }
    setup.m_node.chainman.reset();
    setup.m_make_chainman();
    setup.LoadVerifyActivateChainstate();
}

/** All the headers, then the blocks 1 to height - 1 in full: the chain is connected up to block height - 1. */
void ConnectUpTo(ChainstateManager& chainman, const StripChain& chain, int height)
{
    BlockValidationState state;
    if (!chainman.ProcessNewBlockHeaders(chain.headers, /*min_pow_checked=*/true, state)) BOOST_FAIL("headers rejected: " + state.ToString());
    for (int h{1}; h < height; ++h) {
        bool fresh{false};
        BOOST_REQUIRE(chainman.ProcessNewBlock(std::make_shared<const CBlock>(chain.blocks[h - 1]), /*force_processing=*/true, /*min_pow_checked=*/true, &fresh));
    }
}

uint32_t StatusOf(ChainstateManager& chainman, const uint256& hash)
{
    return WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(hash)->nStatus);
}

} // namespace

namespace {
/** Kernel notifications with one hook, run after the block tip is notified. That notification comes at the end of an iteration of
 *  ActivateBestChain, under cs_main, before the next iteration reuses the index it chose earlier. */
class TipHookNotifications : public node::KernelNotifications
{
public:
    std::function<void(const CBlockIndex&)> after_tip;
    using node::KernelNotifications::KernelNotifications;

    kernel::InterruptResult blockTip(SynchronizationState state, const CBlockIndex& index, double verification_progress) override
    {
        const kernel::InterruptResult result{node::KernelNotifications::blockTip(state, index, verification_progress)};
        if (after_tip) std::exchange(after_tip, nullptr)(index);
        return result;
    }
};

/** Validation callbacks of stripped_connect_missing_data_at_connect_is_not_an_error. They run on the validation queue thread, which holds
 *  no cs_main. ActivateBestChain waits for that queue in LimitValidationInterfaceQueue, where cs_main is not held, while more than 10
 *  callbacks are pending (validation.cpp). The blockTip hook queues enough callbacks for that wait, and the first of them
 *  submits the fork: the queue runs its callbacks in order, so no callback behind the fork runs before it, and the wait ends after it. */
class RaceCallbacks final : public CValidationInterface
{
public:
    /** The chainman's interrupt: ActivateBestChain returns at the end of an iteration once it is set. */
    util::SignalInterrupt stop;
    /** Set under cs_main by the blockTip hook: the next UpdatedBlockTip callback submits the fork. */
    std::atomic<bool> fork_due{false};
    /** Submits the fork. ProcessNewBlockHeaders takes cs_main, so it runs here and never under the hook. */
    std::function<void()> submit_fork;
    /** ActiveTipChange is delivered once per iteration of ActivateBestChain. */
    std::atomic<int> iterations{0};
    static constexpr int MAX_ITERATIONS{16};

    void UpdatedBlockTip(const CBlockIndex*, const CBlockIndex*, bool) override
    {
        if (fork_due.exchange(false)) submit_fork();
    }

    void ActiveTipChange(const CBlockIndex&, bool) override
    {
        // Stopping after MAX_ITERATIONS turns a loop that does not end into a named failure of the test, not a hang.
        if (++iterations == MAX_ITERATIONS + 1) (void)stop();
    }
};
} // namespace

BOOST_AUTO_TEST_SUITE(mnh_witness_prune_tests_connect)

BOOST_FIXTURE_TEST_CASE(stripped_connect_witness_fault_is_discarded_and_retried_in_full, StripConnectSetup)
{
    // A witness-derived fault of a stripped copy (its control block is not the leaf's), met when the block is connected, is a fault
    // of that copy: the record is discarded, the entry keeps no data, and it is not marked invalid. The full block then connects.
    const StripChain chain{BuildStripChain(/*scriptsig_fault=*/false)};
    const uint256 hash{chain.blocks[STRIP_CONNECT_HEIGHT - 1].GetHash()};
    RestartWithWitnessPrune(*this, chain.headers.back().GetHash());
    ChainstateManager& chainman{*m_node.chainman};
    ConnectUpTo(chainman, chain, STRIP_CONNECT_HEIGHT);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.ActiveHeight()), STRIP_CONNECT_HEIGHT - 1);

    CBlock bad{chain.blocks[STRIP_CONNECT_HEIGHT - 1]};
    CMutableTransaction spend{*bad.vtx[1]};
    Bytes wrong_control(33, 0x33);
    wrong_control[0] = 0xc1;
    spend.vin[0].scriptWitness.stack[1] = wrong_control;
    bad.vtx[1] = MakeTransactionRef(spend);
    BOOST_REQUIRE(bad.GetHash() == hash);
    BOOST_REQUIRE(bad.vtx[1]->GetHash() == chain.blocks[STRIP_CONNECT_HEIGHT - 1].vtx[1]->GetHash());
    bool fresh{false};
    (void)chainman.ProcessNewBlock(std::make_shared<const CBlock>(bad), /*force_processing=*/true, /*min_pow_checked=*/true, &fresh, /*arrived_stripped=*/true);

    const uint32_t after_fault{StatusOf(chainman, hash)};
    BOOST_CHECK_MESSAGE(!(after_fault & BLOCK_FAILED_VALID), "a witness-derived fault marked the block invalid");
    BOOST_CHECK_MESSAGE(!(after_fault & BLOCK_HAVE_DATA), "the discarded stripped record kept its data");
    BOOST_CHECK_MESSAGE(!(after_fault & BLOCK_STRIPPED), "the discarded stripped record kept its stripped marker");
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.ActiveHeight()), STRIP_CONNECT_HEIGHT - 1);

    // Retried in full: the full copy is stored and connected.
    BOOST_REQUIRE(chainman.ProcessNewBlock(std::make_shared<const CBlock>(chain.blocks[STRIP_CONNECT_HEIGHT - 1]), true, true, &fresh));
    const uint32_t retried{StatusOf(chainman, hash)};
    BOOST_CHECK_MESSAGE(retried & BLOCK_HAVE_DATA, "the full copy was not stored");
    BOOST_CHECK_MESSAGE(!(retried & BLOCK_STRIPPED), "the full copy is still stripped");
    BOOST_CHECK_MESSAGE(!(retried & BLOCK_FAILED_VALID), "the full copy is marked invalid");
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.ActiveHeight()), STRIP_CONNECT_HEIGHT);
}

BOOST_FIXTURE_TEST_CASE(stripped_connect_nonwitness_fault_marks_the_block_invalid, StripConnectSetup)
{
    // A P2MR spend with a scriptSig is a txid-bound fault (validation.cpp 2421-2423): the stripped copy keeps the scriptSig, the block
    // is refused on connect as a consensus fault (bad-witness-scriptsig), and the block is marked BLOCK_FAILED_VALID.
    const StripChain chain{BuildStripChain(/*scriptsig_fault=*/true)};
    const uint256 hash{chain.blocks[STRIP_CONNECT_HEIGHT - 1].GetHash()};
    RestartWithWitnessPrune(*this, chain.headers.back().GetHash());
    ChainstateManager& chainman{*m_node.chainman};
    ConnectUpTo(chainman, chain, STRIP_CONNECT_HEIGHT);
    bool fresh{false};
    (void)chainman.ProcessNewBlock(std::make_shared<const CBlock>(chain.blocks[STRIP_CONNECT_HEIGHT - 1]), true, true, &fresh, /*arrived_stripped=*/true);
    const uint32_t status{StatusOf(chainman, hash)};
    BOOST_CHECK_MESSAGE(status & BLOCK_FAILED_VALID, "a txid-bound fault did not mark the block invalid");
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.ActiveHeight()), STRIP_CONNECT_HEIGHT - 1);
}

BOOST_FIXTURE_TEST_CASE(stripped_connect_refuses_a_non_p2mr_input_in_a_controlled_view, StripConnectSetup)
{
    // validation.cpp 2417-2419: the spent output is not a P2MR output. The view is controlled: the coin of the spent outpoint is
    // replaced by a P2WPKH-shaped output, and ConnectBlock refuses the stripped block as a consensus fault.
    const StripChain chain{BuildStripChain(/*scriptsig_fault=*/false)};
    RestartWithWitnessPrune(*this, chain.headers.back().GetHash());
    ChainstateManager& chainman{*m_node.chainman};
    ConnectUpTo(chainman, chain, STRIP_CONNECT_HEIGHT);
    const CBlock& block{chain.blocks[STRIP_CONNECT_HEIGHT - 1]};
    LOCK(::cs_main);
    BlockValidationState state;
    CBlockIndex* index{nullptr};
    bool fresh{false};
    BOOST_REQUIRE(chainman.AcceptBlock(std::make_shared<const CBlock>(block), state, &index, /*fRequested=*/true, /*dbp=*/nullptr, &fresh, /*min_pow_checked=*/true, /*arrived_stripped=*/true));
    BOOST_REQUIRE(index->nStatus & BLOCK_STRIPPED);
    Chainstate& chainstate{chainman.ActiveChainstate()};
    CCoinsViewCache view{&chainstate.CoinsTip()};
    const COutPoint prevout{block.vtx[1]->vin[0].prevout};
    const Coin spent{view.AccessCoin(prevout)};
    view.AddCoin(prevout, Coin{CTxOut{spent.out.nValue, CScript() << OP_0 << Bytes(20, 0x22)}, spent.nHeight, spent.fCoinBase}, /*possible_overwrite=*/true);
    BOOST_CHECK(!chainstate.ConnectBlock(block, state, index, view));
    BOOST_CHECK(state.GetResult() == BlockValidationResult::BLOCK_CONSENSUS);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-stripped-nonp2mr-input");
}

BOOST_FIXTURE_TEST_CASE(stripped_record_write_failure_throws_and_stores_no_record, StripConnectSetup)
{
    // validation.cpp 4708: a stripped record that cannot be written. The first stripped block file is a directory, so the record
    // cannot be opened: StoreStrippedRecord throws, AcceptBlock reports it as a system error through FatalError, and the index
    // entry gets no stripped record.
    const StripChain chain{BuildStripChain(/*scriptsig_fault=*/false)};
    const uint256 hash{chain.blocks[STRIP_CONNECT_HEIGHT - 1].GetHash()};
    RestartWithWitnessPrune(*this, chain.headers.back().GetHash());
    ChainstateManager& chainman{*m_node.chainman};
    ConnectUpTo(chainman, chain, STRIP_CONNECT_HEIGHT);
    fs::create_directories(m_args.GetBlocksDirPath() / "blk00001.dat");
    LOCK(::cs_main);
    BlockValidationState state;
    CBlockIndex* index{nullptr};
    bool fresh{false};
    BOOST_CHECK(!chainman.AcceptBlock(std::make_shared<const CBlock>(chain.blocks[STRIP_CONNECT_HEIGHT - 1]), state, &index, /*fRequested=*/true, /*dbp=*/nullptr, &fresh, /*min_pow_checked=*/true, /*arrived_stripped=*/true));
    BOOST_CHECK(state.IsError());
    BOOST_CHECK_MESSAGE(state.ToString().find("System error while saving block to disk") != std::string::npos, state.ToString());
    BOOST_CHECK(!(chainman.m_blockman.LookupBlockIndex(hash)->nStatus & BLOCK_STRIPPED));
    BOOST_CHECK(!(chainman.m_blockman.LookupBlockIndex(hash)->nStatus & BLOCK_HAVE_DATA));
}

BOOST_FIXTURE_TEST_CASE(stripped_connect_missing_data_at_connect_is_not_an_error, StripConnectSetup)
{
    // MNH-19.3 review r3, item 5. ActivateBestChain chooses index_most_work once and reuses it across the iterations of its loop, which
    // release cs_main between them. The blockTip hook runs at the end of the first iteration (block 101 connected) and queues the fork
    // below. The validation queue thread submits the fork, a header chain from height STRIP_CONNECT_HEIGHT - 2 with more work, and that
    // thread holds no cs_main (MNH-19.3.2, review r4, item 1). The second iteration then connects the stored stripped record at 102,
    // which is no longer on the best header chain: the record is missing data. The call ends without a system error, without an invalid
    // mark and without a shutdown request, and the record stays stored. The call is bounded: a loop that does not end is stopped after
    // RaceCallbacks::MAX_ITERATIONS iterations and named below (MNH-19.3.2, review r4, item 4).
    const StripChain chain{BuildStripChain(/*scriptsig_fault=*/false)};
    const uint256 hash{chain.blocks[STRIP_CONNECT_HEIGHT - 1].GetHash()};
    std::vector<CBlockHeader> fork;
    {
        uint256 prev{chain.blocks[STRIP_CONNECT_HEIGHT - 3].GetHash()};
        uint32_t time{chain.headers.back().nTime};
        for (int height{STRIP_CONNECT_HEIGHT - 1}; height <= STRIP_CONNECT_TIP + 5; ++height) {
            CBlockHeader header;
            header.nVersion = 0x20000000;
            header.hashPrevBlock = prev;
            header.nTime = ++time;
            header.nBits = Params().GenesisBlock().nBits;
            SolveProofOfWork(header, height);
            fork.push_back(header);
            prev = header.GetHash();
        }
    }
    auto race{std::make_shared<RaceCallbacks>()};
    TipHookNotifications hook{Assert(m_node.shutdown_request), m_node.exit_status, *Assert(m_node.warnings)};
    RestartWithWitnessPrune(*this, chain.headers.back().GetHash(), &hook, &race->stop);
    ChainstateManager& chainman{*m_node.chainman};
    ConnectUpTo(chainman, chain, STRIP_CONNECT_HEIGHT - 1);
    {
        LOCK(::cs_main);
        BlockValidationState state;
        CBlockIndex* index{nullptr};
        bool fresh{false};
        BOOST_REQUIRE(chainman.AcceptBlock(std::make_shared<const CBlock>(chain.blocks[STRIP_CONNECT_HEIGHT - 2]), state, &index, /*fRequested=*/true, /*dbp=*/nullptr, &fresh, /*min_pow_checked=*/true, /*arrived_stripped=*/false));
        CBlockIndex* index_record{nullptr};
        bool fresh_record{false};
        BOOST_REQUIRE(chainman.AcceptBlock(std::make_shared<const CBlock>(chain.blocks[STRIP_CONNECT_HEIGHT - 1]), state, &index_record, /*fRequested=*/true, /*dbp=*/nullptr, &fresh_record, /*min_pow_checked=*/true, /*arrived_stripped=*/true));
        BOOST_REQUIRE(index_record->nStatus & BLOCK_STRIPPED);
    }

    std::atomic<bool> fork_called{false};
    std::atomic<bool> fork_accepted{false};
    race->submit_fork = [&] {
        // Runs on the validation queue thread, which holds no cs_main: ProcessNewBlockHeaders takes it itself.
        BlockValidationState header_state;
        const CBlockIndex* fork_tip{nullptr};
        fork_called = true;
        fork_accepted = chainman.ProcessNewBlockHeaders(fork, /*min_pow_checked=*/true, header_state, &fork_tip) && fork_tip != nullptr && fork_tip->nHeight == STRIP_CONNECT_TIP + 5;
    };
    hook.after_tip = [&](const CBlockIndex& tip) {
        // Under cs_main, so nothing here takes it. The callbacks queued now keep more than 10 pending: the next LimitValidationInterfaceQueue
        // waits for the queue, which runs the first of them, the fork, before any later one.
        race->fork_due = true;
        for (int i{0}; i < 13; ++i) m_node.validation_signals->UpdatedBlockTip(&tip, nullptr, false);
    };
    m_node.validation_signals->RegisterSharedValidationInterface(race);
    std::atomic<int> invalid_logs{0};
    const auto log_conn{LogInstance().PushBackCallback([&](const std::string& line) {
        if (line.find("InvalidChainFound: invalid block") != std::string::npos) ++invalid_logs;
    })};

    BlockValidationState state;
    const bool ok{chainman.ActiveChainstate().ActivateBestChain(state)};
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    LogInstance().DeleteCallback(log_conn);
    m_node.validation_signals->UnregisterSharedValidationInterface(race);

    BOOST_CHECK_MESSAGE(fork_called, "the fork was never submitted: the blockTip hook or its queued callbacks did not run");
    BOOST_CHECK_MESSAGE(fork_accepted, "the fork below the stored record was not accepted");
    BOOST_CHECK_MESSAGE(race->iterations <= RaceCallbacks::MAX_ITERATIONS, "ActivateBestChain ran past RaceCallbacks::MAX_ITERATIONS iterations on the index it reused: the loop did not end");
    BOOST_CHECK_MESSAGE(ok, "a stored record that no longer meets the predicate was a system error: " + state.ToString());
    BOOST_CHECK_MESSAGE(!state.IsError(), "the call reported a system error: " + state.ToString());
    BOOST_CHECK_MESSAGE(!state.IsInvalid(), "the call reported an invalid block: " + state.ToString());
    BOOST_CHECK_MESSAGE(invalid_logs == 0, "the missing-data record was reported as an invalid chain: InvalidChainFound ran");
    BOOST_CHECK_MESSAGE(!*m_node.shutdown_signal, "a shutdown was requested");
    BOOST_CHECK_EQUAL(m_node.exit_status.load(), EXIT_SUCCESS);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.ActiveHeight()), STRIP_CONNECT_HEIGHT - 1);
    const uint32_t status{StatusOf(chainman, hash)};
    BOOST_CHECK_MESSAGE(!(status & BLOCK_FAILED_VALID), "the stored record was marked invalid");
    BOOST_CHECK_MESSAGE(status & BLOCK_STRIPPED, "the stored record lost its stripped marker");
    CBlock stored;
    BOOST_CHECK_MESSAGE(WITH_LOCK(::cs_main, return chainman.m_blockman.ReadBlockAllowStripped(stored, *chainman.m_blockman.LookupBlockIndex(hash))), "the stored record cannot be read");

    // The hook outlives no chainstate: the chainman goes before the hook, as RestartWithWitnessPrune does.
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    {
        LOCK(::cs_main);
        chainman.ResetChainstates();
    }
    m_node.chainman.reset();
}

/** A chain of full blocks, with no transactions, from height 1 to tip: each block is a P2MR coinbase, so each one has undo data. */
std::vector<CBlock> BuildFullChain(int tip)
{
    std::vector<CBlock> blocks;
    const CBlock& genesis{Params().GenesisBlock()};
    uint32_t time{genesis.nTime};
    uint256 prev{genesis.GetHash()};
    for (int height{1}; height <= tip; ++height) {
        blocks.push_back(BuildStripBlock(height, prev, ++time, {}));
        prev = blocks.back().GetHash();
    }
    return blocks;
}

BOOST_FIXTURE_TEST_CASE(stripped_record_on_disk_is_not_read_as_the_block, StripConnectSetup)
{
    // ADR 0010, item 5: ReadBlock refuses a stripped entry even when its stripped record is on disk. That record holds the header and
    // the txids of the block, so a read without the guard returns it as the full block.
    const StripChain chain{BuildStripChain(/*scriptsig_fault=*/false)};
    RestartWithWitnessPrune(*this, chain.headers.back().GetHash());
    ChainstateManager& chainman{*m_node.chainman};
    ConnectUpTo(chainman, chain, STRIP_CONNECT_HEIGHT - 1);
    LOCK(::cs_main);
    BlockValidationState state;
    CBlockIndex* index{nullptr};
    bool fresh{false};
    BOOST_REQUIRE(chainman.AcceptBlock(std::make_shared<const CBlock>(chain.blocks[STRIP_CONNECT_HEIGHT - 1]), state, &index, /*fRequested=*/true, /*dbp=*/nullptr, &fresh, /*min_pow_checked=*/true, /*arrived_stripped=*/true));
    BOOST_REQUIRE(index->nStatus & BLOCK_STRIPPED);
    BOOST_REQUIRE(index->nStatus & BLOCK_HAVE_DATA);
    CBlock block;
    BOOST_CHECK(!chainman.m_blockman.ReadBlock(block, *index));
    BOOST_CHECK(block.vtx.empty());
}

BOOST_FIXTURE_TEST_CASE(strip_batch_keeps_a_block_whose_scripts_were_not_validated, StripConnectSetup)
{
    // ADR 0010, item 1 (validation.cpp, StripWitnessBatch): a block is a candidate only with BLOCK_VALID_SCRIPTS from this node's own
    // connection. Block 50 is connected like the others, then marked as not script-validated: the batch strips its neighbours below
    // the depth and leaves block 50 in full.
    const std::vector<CBlock> blocks{BuildFullChain(STRIP_CONNECT_TIP)};
    RestartWithWitnessPrune(*this, blocks.back().GetHash());
    ChainstateManager& chainman{*m_node.chainman};
    for (const CBlock& block : blocks) {
        bool fresh{false};
        BOOST_REQUIRE(chainman.ProcessNewBlock(std::make_shared<const CBlock>(block), /*force_processing=*/true, /*min_pow_checked=*/true, &fresh));
    }
    const uint256 unvalidated{blocks[STRIP_UNVALIDATED_HEIGHT - 1].GetHash()};
    {
        LOCK(::cs_main);
        CBlockIndex* pindex{chainman.ActiveChain()[STRIP_UNVALIDATED_HEIGHT]};
        BOOST_REQUIRE(pindex && pindex->GetBlockHash() == unvalidated);
        BOOST_REQUIRE(pindex->IsValid(BLOCK_VALID_SCRIPTS));
        pindex->nStatus = (pindex->nStatus & ~BLOCK_VALID_MASK) | BLOCK_VALID_TRANSACTIONS;
    }
    BOOST_REQUIRE(chainman.StripWitnessBatch() > 0);
    BOOST_CHECK_MESSAGE(StatusOf(chainman, blocks[0].GetHash()) & BLOCK_STRIPPED, "block 1 was not stripped");
    BOOST_CHECK_MESSAGE(StatusOf(chainman, blocks[STRIP_UNVALIDATED_HEIGHT - 2].GetHash()) & BLOCK_STRIPPED, "the block below the unvalidated one was not stripped");
    BOOST_CHECK_MESSAGE(!(StatusOf(chainman, unvalidated) & BLOCK_STRIPPED), "a block whose scripts were not validated was stripped");
}

BOOST_FIXTURE_TEST_CASE(strip_batch_keeps_the_blocks_at_or_below_the_assumed_valid_block, StripConnectSetup)
{
    // validation.cpp, StripWitnessBatch: the blocks at or below the assumevalid block had their scripts skipped, so this node never
    // checked their witnesses and none of them is stripped. Blocks above it and below the depth are stripped.
    const std::vector<CBlock> blocks{BuildFullChain(STRIP_CONNECT_TIP)};
    const uint256 assumed{blocks[STRIP_ASSUMED_HEIGHT - 1].GetHash()};
    RestartWithWitnessPrune(*this, blocks.back().GetHash(), nullptr, nullptr, assumed);
    ChainstateManager& chainman{*m_node.chainman};
    for (const CBlock& block : blocks) {
        bool fresh{false};
        BOOST_REQUIRE(chainman.ProcessNewBlock(std::make_shared<const CBlock>(block), /*force_processing=*/true, /*min_pow_checked=*/true, &fresh));
    }
    BOOST_REQUIRE(chainman.StripWitnessBatch() > 0);
    BOOST_CHECK_MESSAGE(!(StatusOf(chainman, blocks[0].GetHash()) & BLOCK_STRIPPED), "block 1, below the assumed valid block, was stripped");
    BOOST_CHECK_MESSAGE(!(StatusOf(chainman, assumed) & BLOCK_STRIPPED), "the assumed valid block was stripped");
    BOOST_CHECK_MESSAGE(StatusOf(chainman, blocks[STRIP_ASSUMED_HEIGHT].GetHash()) & BLOCK_STRIPPED, "the block above the assumed valid block was not stripped");
}

/** A chain of full blocks from genesis to height tip, with the times of BuildFullChain one second later at every height: a fork of
 *  the same work per block, with other hashes. */
std::vector<CBlock> BuildOffsetChain(int tip)
{
    std::vector<CBlock> blocks;
    const CBlock& genesis{Params().GenesisBlock()};
    uint32_t time{genesis.nTime + 1};
    uint256 prev{genesis.GetHash()};
    for (int height{1}; height <= tip; ++height) {
        blocks.push_back(BuildStripBlock(height, prev, ++time, {}));
        prev = blocks.back().GetHash();
    }
    return blocks;
}

/** Writes blocks as one external block file of the block store: each block with its magic and size, in the format of the block files.
 *  The file is opened through OpenBlockFile, so it is obfuscated as the block files are, and reads back the way -reindex reads them. */
static void WriteExternalBlockFile(ChainstateManager& chainman, int file_num, const std::vector<CBlock>& blocks)
{
    AutoFile file{chainman.m_blockman.OpenBlockFile(FlatFilePos{file_num, 0}, /*fReadOnly=*/false)};
    BOOST_REQUIRE(!file.IsNull());
    for (const CBlock& block : blocks) {
        file << chainman.GetParams().MessageStart() << static_cast<uint32_t>(GetSerializeSize(TX_WITH_WITNESS(block))) << TX_WITH_WITNESS(block);
    }
    BOOST_REQUIRE_EQUAL(file.fclose(), 0);
}

BOOST_FIXTURE_TEST_CASE(external_file_does_not_replace_a_stripped_record, StripConnectSetup)
{
    // MNH-19.3 (item 5, AcceptBlock): a block read from an external file never replaces a stripped record. The child (block 102)
    // comes first in its file, while its parent (block 101) is unknown, so LoadExternalBlockFile holds the child in
    // blocks_with_unknown_parent. The child is then stored in stripped form. The parent's file accepts the parent and releases the
    // child from the map: AcceptBlock then sees the stripped entry with dbp set, and must keep it.
    const StripChain chain{BuildStripChain(/*scriptsig_fault=*/false)};
    RestartWithWitnessPrune(*this, chain.headers.back().GetHash());
    ChainstateManager& chainman{*m_node.chainman};
    // Blocks 1 to 100 in full: the parent of the child is the only block missing below it.
    for (int h{1}; h < STRIP_CONNECT_HEIGHT - 1; ++h) {
        bool fresh{false};
        BOOST_REQUIRE(chainman.ProcessNewBlock(std::make_shared<const CBlock>(chain.blocks[h - 1]), /*force_processing=*/true, /*min_pow_checked=*/true, &fresh));
    }
    const CBlock& child{chain.blocks[STRIP_CONNECT_HEIGHT - 1]};
    const CBlock& parent{chain.blocks[STRIP_CONNECT_HEIGHT - 2]};
    const uint256 child_hash{child.GetHash()};

    // The child first, in file 90: its parent is not in the block index, so it waits in the map. The external files are numbered far
    // above the stripped records, which the batch allocates from the same block file numbers.
    WriteExternalBlockFile(chainman, /*file_num=*/90, {child});
    std::multimap<uint256, FlatFilePos> unknown_parent;
    FlatFilePos child_pos{/*nFile=*/90, /*nPos=*/0};
    {
        AutoFile file{chainman.m_blockman.OpenBlockFile(FlatFilePos{90, 0}, /*fReadOnly=*/true)};
        chainman.LoadExternalBlockFile(file, &child_pos, &unknown_parent);
    }
    BOOST_REQUIRE_EQUAL(unknown_parent.count(parent.GetHash()), 1U);

    // All the headers, the parent's included: the best header chain then holds the child with more than two weeks above it, so the
    // child is stripped-eligible (ADR 0010, item 1). The child is then stored in stripped form at its indexed position.
    BlockValidationState state;
    BOOST_REQUIRE(chainman.ProcessNewBlockHeaders(chain.headers, /*min_pow_checked=*/true, state));
    {
        LOCK(::cs_main);
        CBlockIndex* index{nullptr};
        bool fresh{false};
        BOOST_REQUIRE(chainman.AcceptBlock(std::make_shared<const CBlock>(child), state, &index, /*fRequested=*/true, /*dbp=*/nullptr, &fresh, /*min_pow_checked=*/true, /*arrived_stripped=*/true));
        BOOST_REQUIRE(index->nStatus & BLOCK_STRIPPED);
        BOOST_REQUIRE(index->nStatus & BLOCK_HAVE_DATA);
        CBlock stripped;
        BOOST_CHECK(chainman.m_blockman.ReadBlockAllowStripped(stripped, *index));
        // The external record of the child is readable at the position the parent's file will hand back to AcceptBlock.
        CBlock external;
        BOOST_REQUIRE(chainman.m_blockman.ReadBlock(external, FlatFilePos{/*nFile=*/90, /*nPos=*/8}, std::nullopt));
        BOOST_CHECK(external.GetHash() == child_hash);
        CBlock full;
        BOOST_CHECK(!chainman.m_blockman.ReadBlock(full, *index));
        BOOST_CHECK(full.vtx.empty());
    }

    // The parent's file: the parent is stored, and the child waiting for it is read from file 90 and offered to AcceptBlock with dbp.
    WriteExternalBlockFile(chainman, /*file_num=*/91, {parent});
    FlatFilePos parent_pos{/*nFile=*/91, /*nPos=*/0};
    {
        AutoFile file{chainman.m_blockman.OpenBlockFile(FlatFilePos{91, 0}, /*fReadOnly=*/true)};
        chainman.LoadExternalBlockFile(file, &parent_pos, &unknown_parent);
    }
    BOOST_CHECK_MESSAGE(unknown_parent.empty(), "the child waiting for its parent was not offered to AcceptBlock");
    BOOST_CHECK_MESSAGE(StatusOf(chainman, parent.GetHash()) & BLOCK_HAVE_DATA, "the parent was not stored");
    BOOST_CHECK_MESSAGE(StatusOf(chainman, child_hash) & BLOCK_STRIPPED, "a block read from an external file replaced the stripped record");
    {
        LOCK(::cs_main);
        CBlock block;
        BOOST_CHECK(!chainman.m_blockman.ReadBlock(block, *chainman.m_blockman.LookupBlockIndex(child_hash)));
        BOOST_CHECK(block.vtx.empty());
    }
}

BOOST_FIXTURE_TEST_CASE(strip_batch_keeps_a_candidate_that_the_depth_no_longer_reaches, StripConnectSetup)
{
    // validation.cpp, StripWitnessBatch, the locked recheck: a candidate is stripped only while it is more than D below the tip. The
    // candidates are chosen with the tip at 2,200, so the heights up to 183 are candidates. The seam runs in the gap after the record
    // writes and before the recheck: it invalidates block 2,018, so the tip is 2,017 at the recheck. Every candidate is still on the
    // active chain, and every one is now within the depth: none is stripped.
    constexpr int INVALIDATED_HEIGHT{2018};
    const std::vector<CBlock> blocks{BuildFullChain(STRIP_CONNECT_TIP)};
    RestartWithWitnessPrune(*this, blocks.back().GetHash());
    ChainstateManager& chainman{*m_node.chainman};
    for (const CBlock& block : blocks) {
        bool fresh{false};
        BOOST_REQUIRE(chainman.ProcessNewBlock(std::make_shared<const CBlock>(block), /*force_processing=*/true, /*min_pow_checked=*/true, &fresh));
    }
    chainman.SetStripGapSeamForTest([&chainman] {
        CBlockIndex* invalidated{WITH_LOCK(::cs_main, return chainman.ActiveChain()[INVALIDATED_HEIGHT])};
        BOOST_REQUIRE(invalidated != nullptr);
        BlockValidationState state;
        BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(state, invalidated));
    });
    BOOST_CHECK_EQUAL(chainman.StripWitnessBatch(), 0);
    chainman.SetStripGapSeamForTest(nullptr);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.ActiveHeight()), INVALIDATED_HEIGHT - 1);
    BOOST_CHECK_MESSAGE(!(StatusOf(chainman, blocks[0].GetHash()) & BLOCK_STRIPPED), "block 1, within the depth at the recheck, was stripped");
    BOOST_CHECK_MESSAGE(!(StatusOf(chainman, blocks[182].GetHash()) & BLOCK_STRIPPED), "block 183, within the depth at the recheck, was stripped");
}

BOOST_FIXTURE_TEST_CASE(strip_batch_keeps_a_candidate_that_a_reorg_took_off_the_chain, StripConnectSetup)
{
    // validation.cpp, StripWitnessBatch, the locked recheck: a candidate is stripped only while it is on the active chain. The candidates
    // are chosen on the chain of BuildFullChain (tip 2,200). The seam, in the gap after the record writes, connects a fork from genesis
    // with one block more: the reorg takes the candidates off the chain, and the tip stays 2,201 blocks above them, beyond D.
    const std::vector<CBlock> blocks{BuildFullChain(STRIP_CONNECT_TIP)};
    const std::vector<CBlock> fork{BuildOffsetChain(STRIP_CONNECT_TIP + 1)};
    RestartWithWitnessPrune(*this, blocks.back().GetHash());
    ChainstateManager& chainman{*m_node.chainman};
    for (const CBlock& block : blocks) {
        bool fresh{false};
        BOOST_REQUIRE(chainman.ProcessNewBlock(std::make_shared<const CBlock>(block), /*force_processing=*/true, /*min_pow_checked=*/true, &fresh));
    }
    chainman.SetStripGapSeamForTest([&chainman, &fork] {
        for (const CBlock& block : fork) {
            bool fresh{false};
            BOOST_REQUIRE(chainman.ProcessNewBlock(std::make_shared<const CBlock>(block), /*force_processing=*/true, /*min_pow_checked=*/true, &fresh));
        }
    });
    BOOST_CHECK_EQUAL(chainman.StripWitnessBatch(), 0);
    chainman.SetStripGapSeamForTest(nullptr);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.ActiveHeight()), STRIP_CONNECT_TIP + 1);
    BOOST_CHECK_MESSAGE(WITH_LOCK(::cs_main, return chainman.ActiveChain()[1]->GetBlockHash()) != blocks[0].GetHash(), "the reorg did not take block 1 off the chain");
    BOOST_CHECK_MESSAGE(!(StatusOf(chainman, blocks[0].GetHash()) & BLOCK_STRIPPED), "block 1, off the active chain at the recheck, was stripped");
    BOOST_CHECK_MESSAGE(!(StatusOf(chainman, blocks[182].GetHash()) & BLOCK_STRIPPED), "block 183, off the active chain at the recheck, was stripped");
}

BOOST_FIXTURE_TEST_CASE(strip_gap_seam_is_empty_on_every_node, StripConnectSetup)
{
    // The seam of the batch is set by tests only: a chainman that no test has given a seam runs no test code in StripWitnessBatch.
    BOOST_CHECK(!((*m_node.chainman).*GetMember(marker_access::StripGapSeamTag{})));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(mnh_witness_prune_tests_shape)

namespace {
/** A block whose spend has one input per witness stack given. */
CBlock ShapeBlock(const std::vector<Stack>& stacks)
{
    CMutableTransaction spend;
    for (const Stack& stack : stacks) {
        spend.vin.emplace_back(Outpoint(1), CScript());
        spend.vin.back().scriptWitness.stack = stack;
    }
    spend.vout.emplace_back(COIN, P2MRScript(0x11));
    return MakeBlock(spend, std::vector<CScript>(stacks.size(), P2MRScript(0x11))).block;
}
} // namespace

BOOST_AUTO_TEST_CASE(stripped_p2mr_spends_have_the_stripped_shape)
{
    const Bytes leaf{0x51};
    BOOST_CHECK(IsStrippedWitnessShape(ShapeBlock({{Bytes{}, leaf, ControlBlock()}})));
    // The control block of a leaf-only tree is the leaf version and the parity bit alone
    BOOST_CHECK(IsStrippedWitnessShape(ShapeBlock({{Bytes{}, leaf, Bytes{0xc1}}})));
    // The annex is the byte 0x50 alone
    BOOST_CHECK(IsStrippedWitnessShape(ShapeBlock({{Bytes{}, leaf, ControlBlock(), Bytes{0x50}}})));
    BOOST_CHECK(IsStrippedWitnessShape(ShapeBlock({{Bytes{}, leaf, ControlBlock()}, {Bytes{}, leaf, ControlBlock()}})));
}

BOOST_AUTO_TEST_CASE(full_p2mr_spends_are_not_stripped)
{
    const Bytes leaf{0x51};
    const Bytes signature(16224, 0xaa);
    // A stack input kept, in a full spend (the signature), or behind an empty one
    BOOST_CHECK(!IsStrippedWitnessShape(ShapeBlock({{signature, leaf, ControlBlock()}})));
    BOOST_CHECK(!IsStrippedWitnessShape(ShapeBlock({{Bytes{}, signature, leaf, ControlBlock()}})));
    // An annex that is more than the byte 0x50
    BOOST_CHECK(!IsStrippedWitnessShape(ShapeBlock({{Bytes{}, leaf, ControlBlock(), Bytes{0x50, 0x01}}})));
    // One stripped and one full spend: the body is not a stripped form
    BOOST_CHECK(!IsStrippedWitnessShape(ShapeBlock({{Bytes{}, leaf, ControlBlock()}, {signature, leaf, ControlBlock()}})));
}

BOOST_AUTO_TEST_CASE(body_without_stripped_p2mr_spends_is_not_a_stripped_form)
{
    const Bytes pubkey(33, 0x02);
    // A P2WPKH spend (signature, public key): not a P2MR input, so nothing in the body is stripped
    BOOST_CHECK(!IsStrippedWitnessShape(ShapeBlock({{Bytes(71, 0x30), pubkey}})));
    // A taproot key-path spend has one element
    BOOST_CHECK(!IsStrippedWitnessShape(ShapeBlock({{Bytes{0x01}}})));
    // No witness at all
    BOOST_CHECK(!IsStrippedWitnessShape(ShapeBlock({Stack{}})));
    // A stripped P2MR spend beside a P2WPKH spend: the body is a stripped form
    BOOST_CHECK(IsStrippedWitnessShape(ShapeBlock({{Bytes(71, 0x30), pubkey}, {Bytes{}, Bytes{0x51}, ControlBlock()}})));
}

BOOST_AUTO_TEST_SUITE_END()


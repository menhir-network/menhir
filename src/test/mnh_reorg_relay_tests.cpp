// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <net.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <test/util/txmempool.h>
#include <txmempool.h>
#include <uint256.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <span>
#include <string>
#include <vector>

BOOST_AUTO_TEST_SUITE(mnh_reorg_relay_tests)

namespace {

/** Clock step of each send: past the inbound inventory interval, so every SendMessages sends what is due. */
constexpr int64_t STEP{60};
constexpr int64_t START{1'800'000'000};

/** A transaction without witness data, so its wtxid is its txid and an INV carries the same hash for either peer type.
 *  Transactions with different n spend different outpoints, so they have different txids. */
CTransactionRef MakeTx(uint32_t n = 0)
{
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{7}), n});
    mtx.vout.emplace_back(COIN, CScript() << OP_TRUE);
    return MakeTransactionRef(mtx);
}

CService Ip(uint32_t i)
{
    in_addr s{};
    s.s_addr = i;
    return CService(CNetAddr(s), Params().GetDefaultPort());
}

/** Empties what node has queued to send, so that a reply left by earlier processing cannot block the next message. */
void TakeSent(CNode& node)
{
    LOCK(node.cs_vSend);
    node.vSendMsg.clear();
    node.m_send_memusage = 0;
    while (true) {
        const auto& [to_send, _more, _msg_type] = node.m_transport->GetBytesToSend(false);
        if (to_send.empty()) break;
        node.m_transport->MarkBytesSent(to_send.size());
    }
}

/** Delivers msg from the peer behind node and processes it, as the message thread does. */
void Deliver(ConnmanTestMsg& connman, CNode& node, CSerializedNetMsg msg)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    TakeSent(node);
    BOOST_REQUIRE(connman.ReceiveMsgFrom(node, std::move(msg)));
    node.fPauseSend = false;
    connman.ProcessMessagesOnce(node);
}

/** Adds an inbound relaying peer through its handshake, then makes the first send of its inventory timers. */
CNode& AddInboundPeer(ConnmanTestMsg& connman, PeerManager& peerman, std::vector<CNode*>& nodes)
{
    const auto id{static_cast<NodeId>(nodes.size())};
    // The connman owns the node once AddTestNode has it: ClearTestNodes deletes it.
    CNode& node{*new CNode(id, /*sock=*/nullptr, CAddress(Ip(0xa0b0c001 + static_cast<uint32_t>(id)), NODE_NONE),
                           /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0, CAddress(), /*addrNameIn=*/"",
                           ConnectionType::INBOUND, /*inbound_onion=*/false, /*network_key=*/0)};
    nodes.push_back(&node);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        connman.Handshake(node, /*successfully_connected=*/false, ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                          ServiceFlags(NODE_NETWORK | NODE_WITNESS), PROTOCOL_VERSION, /*relay_txs=*/true);
    }
    connman.AddTestNode(node);
    Deliver(connman, node, NetMsg::Make(NetMsgType::VERACK));
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        // Sets TxRelay::m_next_inv_send_time, which the inventory relay requires before it sends to this peer.
        (void)peerman.SendMessages(node);
    }
    return node;
}

/** The inventory relay of a test node with one inbound relaying peer. Queue() is the ordinary relay of a transaction,
 *  Step() is one send of the peer on the next clock step and returns the wtxids of the INVs it sent. */
class InvRelay
{
    node::NodeContext& m_node;
    std::unique_ptr<ConnmanTestMsg> m_connman;
    std::unique_ptr<PeerManager> m_peerman;
    std::vector<CNode*> m_nodes;
    CNode* m_peer{nullptr};
    std::vector<uint256> m_announced;
    int64_t m_clock{START};
    decltype(CaptureMessage) m_capture_orig;

public:
    explicit InvRelay(node::NodeContext& node) : m_node{node}
    {
        SetMockTime(std::chrono::seconds{START});
        m_connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
        m_peerman = PeerManager::make(*m_connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, PeerManager::Options{});
        m_connman->SetMsgProc(m_peerman.get());
        m_node.validation_signals->RegisterValidationInterface(m_peerman.get());
        m_capture_orig = CaptureMessage;
        CaptureMessage = [this](const CAddress&, const std::string& msg_type, std::span<const unsigned char> data, bool is_incoming) {
            if (is_incoming || msg_type != NetMsgType::INV) return;
            std::vector<CInv> invs;
            SpanReader{data} >> invs;
            for (const CInv& inv : invs) m_announced.push_back(inv.hash);
        };
        m_connman->SetCaptureMessages(true);
        m_peer = &AddInboundPeer(*m_connman, *m_peerman, m_nodes);
    }

    ~InvRelay()
    {
        CaptureMessage = m_capture_orig;
        m_connman->SetCaptureMessages(false);
        m_node.validation_signals->UnregisterValidationInterface(m_peerman.get());
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        for (CNode* node : m_nodes) m_peerman->FinalizeNode(*node);
        m_connman->ClearTestNodes();
    }

    /** The peer announces a transaction (MSG_TX, by txid: MakeTx has no witness) to the node: the peer knows it now. */
    void PeerAnnounces(const uint256& wtxid)
    {
        const std::vector<CInv> invs{CInv{MSG_TX, wtxid}};
        Deliver(*m_connman, *m_peer, NetMsg::Make(NetMsgType::INV, invs));
    }
    void Queue(const CTransactionRef& tx)
    {
        m_peerman->InitiateTxBroadcastToAll(tx->GetWitnessHash());
    }

    std::vector<uint256> Step()
    {
        m_clock += STEP;
        SetMockTime(std::chrono::seconds{m_clock});
        {
            LOCK(NetEventsInterface::g_msgproc_mutex);
            (void)m_peerman->SendMessages(*m_peer);
        }
        std::vector<uint256> sent;
        sent.swap(m_announced);
        return sent;
    }
};

} // namespace

// A reorg restores a transaction to the mempool, and its restore is queued only later. Until then the inventory relay
// must not send the transaction: the first INV would be the ordinary relay, and the restore would announce it again.
// Here the ordinary relay runs first, and the periodic send after it, both while the transaction is pending; then the
// restore queues it, and it is announced exactly once.
BOOST_FIXTURE_TEST_CASE(restored_transaction_waits_for_its_restore, TestingSetup)
{
    SetMockTime(std::chrono::seconds{START});
    auto connman{std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params())};
    auto peerman{PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, PeerManager::Options{})};
    connman->SetMsgProc(peerman.get());
    m_node.validation_signals->RegisterValidationInterface(peerman.get());

    const CTransactionRef tx{MakeTx()};
    const uint256 hash{tx->GetWitnessHash().ToUint256()};
    TryAddToMempool(*m_node.mempool, TestMemPoolEntryHelper().Fee(COIN).FromTx(tx));

    std::vector<uint256> announced;
    const auto capture_orig{CaptureMessage};
    CaptureMessage = [&announced](const CAddress&, const std::string& msg_type, std::span<const unsigned char> data, bool is_incoming) {
        if (is_incoming || msg_type != NetMsgType::INV) return;
        std::vector<CInv> invs;
        SpanReader{data} >> invs;
        for (const CInv& inv : invs) announced.push_back(inv.hash);
    };
    connman->SetCaptureMessages(true);

    std::vector<CNode*> nodes;
    CNode& peer{AddInboundPeer(*connman, *peerman, nodes)};

    int64_t clock{START};
    size_t total{0};
    // One step: the clock moves on, the peer's send loop runs, and the returned count is the INVs of tx sent in it.
    const auto step = [&]() -> size_t {
        clock += STEP;
        SetMockTime(std::chrono::seconds{clock});
        {
            LOCK(NetEventsInterface::g_msgproc_mutex);
            (void)peerman->SendMessages(peer);
        }
        const auto n{static_cast<size_t>(std::count(announced.begin(), announced.end(), hash))};
        announced.clear();
        total += n;
        return n;
    };

    // The reorg re-adds tx to the mempool and marks it: its restore is not queued yet.
    {
        LOCK(m_node.mempool->cs);
        m_node.mempool->AddReorgRestorePending(tx->GetWitnessHash());
    }
    // Ordinary relay of tx, before its restore: the take must keep tx in the backlog.
    peerman->InitiateTxBroadcastToAll(tx->GetWitnessHash());
    BOOST_CHECK_EQUAL(step(), 0U);
    // A periodic take while tx is still pending: still held back.
    BOOST_CHECK_EQUAL(step(), 0U);

    // The restore is queued: tx is announced by the restore, once.
    m_node.validation_signals->MempoolTransactionsRestoredForReorg({tx});
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_CHECK_EQUAL(step(), 1U);
    BOOST_CHECK_EQUAL(total, 1U);

    CaptureMessage = capture_orig;
    connman->SetCaptureMessages(false);
    m_node.validation_signals->UnregisterValidationInterface(peerman.get());
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}


// Pending restores take no slot of a take (MNH-10.3 r3): the take ranks only the entries that are not pending, so a
// transaction ranked below n_to_take pending ones is still sent, and the pending ones keep their place in the backlog.
BOOST_FIXTURE_TEST_CASE(pending_restores_take_no_slot, TestingSetup)
{
    // More pending transactions than the first take of an inbound peer (-txsendrate 14: 14 * (30 + 5) = 490 entries),
    // all ranked above one ordinary transaction.
    constexpr uint32_t PENDING{600};
    std::vector<CTransactionRef> pending;
    std::set<uint256> pending_hashes;
    for (uint32_t i = 0; i < PENDING; ++i) {
        pending.push_back(MakeTx(i));
        pending_hashes.insert(pending.back()->GetWitnessHash().ToUint256());
        TryAddToMempool(*m_node.mempool, TestMemPoolEntryHelper().Fee(2 * COIN).FromTx(pending.back()));
    }
    const CTransactionRef ordinary{MakeTx(PENDING)};
    TryAddToMempool(*m_node.mempool, TestMemPoolEntryHelper().Fee(COIN).FromTx(ordinary));
    {
        LOCK(m_node.mempool->cs);
        for (const auto& tx : pending) m_node.mempool->AddReorgRestorePending(tx->GetWitnessHash());
    }

    InvRelay relay{m_node};
    // The pending transactions wait in the backlog (each take holds them), then the ordinary one joins them.
    for (const auto& tx : pending) relay.Queue(tx);
    relay.Queue(ordinary);

    // The first take with tokens: the ordinary transaction is announced, no pending one is.
    const auto first{relay.Step()};
    BOOST_CHECK_EQUAL(std::count(first.begin(), first.end(), ordinary->GetWitnessHash().ToUint256()), 1);
    BOOST_CHECK_EQUAL(std::count_if(first.begin(), first.end(), [&](const uint256& h) { return pending_hashes.contains(h); }), 0);

    // The restores are queued: every pending transaction is announced, once, by the steps that follow.
    m_node.validation_signals->MempoolTransactionsRestoredForReorg(pending);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    std::vector<uint256> restored;
    for (int step = 0; step < 4; ++step) {
        const auto sent{relay.Step()};
        restored.insert(restored.end(), sent.begin(), sent.end());
    }
    BOOST_CHECK_EQUAL(restored.size(), PENDING);
    BOOST_CHECK_EQUAL(std::set<uint256>(restored.begin(), restored.end()).size(), PENDING);
    LOCK(m_node.mempool->cs);
    for (const auto& tx : pending) BOOST_CHECK(!m_node.mempool->IsReorgRestorePending(tx->GetWitnessHash()));
}

// Overlapping reorgs (MNH-10.3 r3): a later reorg marks its own transactions while the restore of an earlier reorg is
// still queued. The later reorg does not clear the earlier mark: tx is held until the restore of its own reorg.
BOOST_FIXTURE_TEST_CASE(overlapping_reorg_replaces_pending, TestingSetup)
{
    const CTransactionRef tx{MakeTx()};
    TryAddToMempool(*m_node.mempool, TestMemPoolEntryHelper().Fee(COIN).FromTx(tx));
    const Wtxid later{Wtxid::FromUint256(uint256{8})};
    {
        LOCK(m_node.mempool->cs);
        // Reorg A re-adds tx and marks it; a later reorg B marks another transaction before A's restore is queued.
        m_node.mempool->AddReorgRestorePending(tx->GetWitnessHash());
        m_node.mempool->AddReorgRestorePending(later);
    }

    InvRelay relay{m_node};
    relay.Queue(tx);
    size_t total{0};
    // Ordinary relay of tx before A's restore: held back.
    total += relay.Step().size();
    BOOST_CHECK_EQUAL(total, 0U);
    // A's restore is queued: tx is announced once.
    m_node.validation_signals->MempoolTransactionsRestoredForReorg({tx});
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    total += relay.Step().size();
    BOOST_CHECK_EQUAL(total, 1U);

    LOCK(m_node.mempool->cs);
    BOOST_CHECK(!m_node.mempool->IsReorgRestorePending(tx->GetWitnessHash()));
    BOOST_CHECK(m_node.mempool->IsReorgRestorePending(later));
    m_node.mempool->RemoveReorgRestorePending(later);
    BOOST_CHECK(!m_node.mempool->IsReorgRestorePending(later));
}

// Mirror case (MNH-10.3 r3): reorgs A and B both restore tx, B marks it after A. The restore of A runs while B's mark
// holds tx: tx stays pending until the restore of B, and is announced once.
BOOST_FIXTURE_TEST_CASE(earlier_restore_keeps_later_mark, TestingSetup)
{
    const CTransactionRef tx{MakeTx()};
    TryAddToMempool(*m_node.mempool, TestMemPoolEntryHelper().Fee(COIN).FromTx(tx));
    {
        LOCK(m_node.mempool->cs);
        m_node.mempool->AddReorgRestorePending(tx->GetWitnessHash()); // reorg A
        m_node.mempool->AddReorgRestorePending(tx->GetWitnessHash()); // reorg B, on the same transaction
    }

    InvRelay relay{m_node};
    relay.Queue(tx);
    BOOST_CHECK_EQUAL(relay.Step().size(), 0U);

    // A's restore runs: B's mark still holds tx.
    m_node.validation_signals->MempoolTransactionsRestoredForReorg({tx});
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_CHECK_EQUAL(relay.Step().size(), 0U);
    BOOST_CHECK(WITH_LOCK(m_node.mempool->cs, return m_node.mempool->IsReorgRestorePending(tx->GetWitnessHash())));

    // B's restore runs: tx is announced once, and no mark is left.
    m_node.validation_signals->MempoolTransactionsRestoredForReorg({tx});
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_CHECK_EQUAL(relay.Step().size(), 1U);
    BOOST_CHECK(!WITH_LOCK(m_node.mempool->cs, return m_node.mempool->IsReorgRestorePending(tx->GetWitnessHash())));
}

// Upstream regtest keeps upstream behaviour (MNH-10.3 r3, change 4): its chain parameters do not take the reorg restore,
// so a reorg that re-adds a transaction marks nothing, and the inventory relay never holds that transaction back.
BOOST_FIXTURE_TEST_CASE(upstream_reorg_marks_nothing, TestChain100Setup)
{
    BOOST_CHECK(!Params().MnhReorgRestore());
    // tx spends the coinbase of block 1 to a standard output (a non-standard one would not be re-added to the mempool),
    // and is mined into block 101, the tip; invalidating the tip disconnects tx.
    const CMutableTransaction mtx{CreateValidMempoolTransaction(m_coinbase_txns[0], /*input_vout=*/0, /*input_height=*/1,
                                                                coinbaseKey, GetScriptForRawPubKey(coinbaseKey.GetPubKey()), COIN, /*submit=*/false)};
    const CTransactionRef tx{MakeTransactionRef(mtx)};
    const CBlock block{CreateAndProcessBlock({mtx}, CScript() << OP_TRUE)};
    CBlockIndex* tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_TEST_MESSAGE("DIAG block txs " << block.vtx.size() << " tip height " << tip->nHeight << " is block " << (tip->GetBlockHash() == block.GetHash()) << " mempool " << m_node.mempool->size());
    BlockValidationState state;
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, tip));
    LOCK(m_node.mempool->cs);
    BOOST_TEST_MESSAGE("DIAG after invalidate: mempool " << m_node.mempool->size() << " exists " << m_node.mempool->exists(tx->GetHash()) << " height " << WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height()));
    // The reorg re-added tx to the mempool, and marked nothing.
    BOOST_CHECK(m_node.mempool->exists(tx->GetHash()));
    BOOST_CHECK(!m_node.mempool->IsReorgRestorePending(tx->GetWitnessHash()));
}

// MNH-75 (AUD-20261202-9, P05): a restored transaction that the mempool holds no more when the take runs is dropped from the
// backlog without being taken, and the empty backlog forgets its reorg mark. Once the transaction is back in the mempool and
// the peer knows it, a later ordinary relay of it is not sent again; a mark that outlived the backlog would send it.
// A fresh transaction, queued in the same step, is sent (control).
BOOST_FIXTURE_TEST_CASE(dropped_restore_forgets_its_mark, TestingSetup)
{
    SetMockTime(std::chrono::seconds{START});
    InvRelay relay{m_node};
    const CTransactionRef dropped{MakeTx(1)};
    const CTransactionRef fresh{MakeTx(2)};
    // The reorg queues the restore while the mempool does not hold the transaction: the take drops it from the backlog.
    m_node.validation_signals->MempoolTransactionsRestoredForReorg({dropped});
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    const std::vector<uint256> first{relay.Step()};
    BOOST_CHECK(std::ranges::find(first, dropped->GetWitnessHash().ToUint256()) == first.end());

    // The transaction is back in the mempool, and the peer announces it: the peer knows it now.
    TryAddToMempool(*m_node.mempool, TestMemPoolEntryHelper().Fee(COIN).FromTx(dropped));
    TryAddToMempool(*m_node.mempool, TestMemPoolEntryHelper().Fee(COIN).FromTx(fresh));
    relay.PeerAnnounces(dropped->GetHash().ToUint256());

    relay.Queue(fresh);
    relay.Queue(dropped);
    const std::vector<uint256> sent{relay.Step()};
    BOOST_CHECK(std::ranges::find(sent, fresh->GetWitnessHash().ToUint256()) != sent.end());
    BOOST_CHECK(std::ranges::find(sent, dropped->GetWitnessHash().ToUint256()) == sent.end());
}

BOOST_AUTO_TEST_SUITE_END()

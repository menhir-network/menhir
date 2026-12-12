// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <net.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <streams.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

BOOST_AUTO_TEST_SUITE(mnh_stripped_cmpct_tests)

namespace {

/** What one peer was sent for a new tip: compact blocks, HEADERS messages, and block INVs of the tip. headers_tip is
 *  set when the header of the last HEADERS message is the tip and it is the only one. */
struct Announced {
    size_t cmpctblocks{0};
    size_t headers{0};
    bool headers_tip{false};
    size_t invs{0};
};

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

/** Adds an inbound peer that has completed its handshake, and makes the first send of it. */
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
        (void)peerman.SendMessages(node);
    }
    return node;
}

/** The chain of TestChain100Setup, and the announcement of a new tip to one inbound peer. */
struct StrippedTipSetup : TestChain100Setup {
    /** Mines a new tip, and sends the peer its announcement. The peer sent sendcmpct (high-bandwidth, version 2) and
     *  knows the parent of the tip; it sent sendheaders when prefers_headers is set.
     *
     *  cached: the peerman hears the tip, so its cache of the most recent block holds it and SendMessages takes the
     *  cached compact block. Otherwise the cache stays empty and SendMessages reads the tip from disk.
     *
     *  stripped: TEST ONLY, the tip index gets BLOCK_STRIPPED under cs_main after its block is connected. Its record
     *  stays on disk, and ReadBlock refuses it (ADR 0010). No other state of the tip is changed. */
    Announced AnnounceNewTip(bool stripped, bool cached, bool prefers_headers);
};

Announced StrippedTipSetup::AnnounceNewTip(bool stripped, bool cached, bool prefers_headers)
{
    auto connman{std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params())};
    auto peerman{PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, PeerManager::Options{})};
    connman->SetMsgProc(peerman.get());

    // The peer exists before the tip is mined: the relay queue of the peer takes the tip.
    std::vector<CNode*> nodes;
    CNode& peer{AddInboundPeer(*connman, *peerman, nodes)};
    if (cached) m_node.validation_signals->RegisterValidationInterface(peerman.get());
    CreateAndProcessBlock({}, CScript() << OP_TRUE);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    CBlockIndex* tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    const CBlockIndex* parent{tip->pprev};
    if (!cached) {
        // Registered only now: the peerman takes the tip from the signal, and its cache of the most recent block stays empty.
        m_node.validation_signals->RegisterValidationInterface(peerman.get());
        m_node.validation_signals->UpdatedBlockTip(tip, parent, /*fInitialDownload=*/false);
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
    }
    if (stripped) {
        WITH_LOCK(::cs_main, tip->nStatus |= BLOCK_STRIPPED);
    }

    Deliver(*connman, peer, NetMsg::Make(NetMsgType::SENDCMPCT, /*high_bandwidth=*/uint8_t{1}, /*version=*/CMPCTBLOCKS_VERSION));
    Deliver(*connman, peer, NetMsg::Make(NetMsgType::INV, std::vector<CInv>{CInv{MSG_BLOCK, parent->GetBlockHash()}}));
    if (prefers_headers) Deliver(*connman, peer, NetMsg::Make(NetMsgType::SENDHEADERS));

    Announced sent;
    const uint256 tip_hash{tip->GetBlockHash()};
    const auto capture_orig{CaptureMessage};
    CaptureMessage = [&sent, tip_hash](const CAddress&, const std::string& msg_type, std::span<const unsigned char> data, bool is_incoming) {
        if (is_incoming) return;
        if (msg_type == NetMsgType::CMPCTBLOCK) {
            ++sent.cmpctblocks;
        } else if (msg_type == NetMsgType::HEADERS) {
            std::vector<CBlock> headers;
            SpanReader{data} >> TX_WITH_WITNESS(headers);
            ++sent.headers;
            sent.headers_tip = headers.size() == 1 && headers.front().GetHash() == tip_hash;
        } else if (msg_type == NetMsgType::INV) {
            std::vector<CInv> invs;
            SpanReader{data} >> invs;
            for (const CInv& inv : invs) {
                if (inv.IsMsgBlk() && inv.hash == tip_hash) ++sent.invs;
            }
        }
    };
    connman->SetCaptureMessages(true);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        (void)peerman->SendMessages(peer);
    }
    connman->SetCaptureMessages(false);
    CaptureMessage = capture_orig;

    m_node.validation_signals->UnregisterValidationInterface(peerman.get());
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
    return sent;
}

} // namespace

// ADR 0010: the tip is stripped, so no compact block may be built from its record. The announcement is a header: HEADERS
// to a peer that prefers headers, otherwise the inventory of the tip. The peer is sent no compact block, and nothing aborts.
BOOST_FIXTURE_TEST_CASE(stripped_cached_tip_is_announced_by_headers, StrippedTipSetup)
{
    const Announced sent{AnnounceNewTip(/*stripped=*/true, /*cached=*/true, /*prefers_headers=*/true)};
    BOOST_CHECK_EQUAL(sent.cmpctblocks, 0U);
    BOOST_CHECK_EQUAL(sent.headers, 1U);
    BOOST_CHECK(sent.headers_tip);
    BOOST_CHECK_EQUAL(sent.invs, 0U);
}

BOOST_FIXTURE_TEST_CASE(stripped_disk_tip_is_announced_by_headers, StrippedTipSetup)
{
    const Announced sent{AnnounceNewTip(/*stripped=*/true, /*cached=*/false, /*prefers_headers=*/true)};
    BOOST_CHECK_EQUAL(sent.cmpctblocks, 0U);
    BOOST_CHECK_EQUAL(sent.headers, 1U);
    BOOST_CHECK(sent.headers_tip);
    BOOST_CHECK_EQUAL(sent.invs, 0U);
}

BOOST_FIXTURE_TEST_CASE(stripped_cached_tip_is_announced_by_inv, StrippedTipSetup)
{
    const Announced sent{AnnounceNewTip(/*stripped=*/true, /*cached=*/true, /*prefers_headers=*/false)};
    BOOST_CHECK_EQUAL(sent.cmpctblocks, 0U);
    BOOST_CHECK_EQUAL(sent.headers, 0U);
    BOOST_CHECK_EQUAL(sent.invs, 1U);
}

BOOST_FIXTURE_TEST_CASE(stripped_disk_tip_is_announced_by_inv, StrippedTipSetup)
{
    const Announced sent{AnnounceNewTip(/*stripped=*/true, /*cached=*/false, /*prefers_headers=*/false)};
    BOOST_CHECK_EQUAL(sent.cmpctblocks, 0U);
    BOOST_CHECK_EQUAL(sent.headers, 0U);
    BOOST_CHECK_EQUAL(sent.invs, 1U);
}

// Control (the other side of the invariant): the same peer, the tip not stripped, is sent the compact block.
BOOST_FIXTURE_TEST_CASE(unstripped_cached_tip_is_announced_by_compact_block, StrippedTipSetup)
{
    const Announced sent{AnnounceNewTip(/*stripped=*/false, /*cached=*/true, /*prefers_headers=*/true)};
    BOOST_CHECK_EQUAL(sent.cmpctblocks, 1U);
    BOOST_CHECK_EQUAL(sent.headers, 0U);
    BOOST_CHECK_EQUAL(sent.invs, 0U);
}

BOOST_FIXTURE_TEST_CASE(unstripped_disk_tip_is_announced_by_compact_block, StrippedTipSetup)
{
    const Announced sent{AnnounceNewTip(/*stripped=*/false, /*cached=*/false, /*prefers_headers=*/true)};
    BOOST_CHECK_EQUAL(sent.cmpctblocks, 1U);
    BOOST_CHECK_EQUAL(sent.headers, 0U);
    BOOST_CHECK_EQUAL(sent.invs, 0U);
}

BOOST_AUTO_TEST_SUITE_END()

// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// MNH-10.1: the punishment of consensus-invalid transactions on the message path. A peer sends a transaction through
// ConnmanTestMsg, the message thread processes it, and SendMessages applies MaybeDiscourageAndDisconnect. Every case uses
// a fresh peer manager, distinct non-local addresses, and a P2MR output confirmed on the test chain.

#include <banman.h>
#include <consensus/amount.h>
#include <crypto/slhdsa.h>
#include <hash.h>
#include <net.h>
#include <net_processing.h>
#include <netbase.h>
#include <netmessagemaker.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <sync.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>
#include <uint256.h>
#include <util/time.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;
constexpr CAmount FUND{10 * COIN};
constexpr CAmount FEE{100'000};
constexpr unsigned char CONTROL_P2MR{0xC1}; // leaf version 0xc0 | 1, one leaf
constexpr unsigned char CONTROL_OTHER_VERSION{0xC3}; // leaf version 0xc2 | 1

struct Key {
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk{};
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk{};
};

Key MakeKey(unsigned char byte)
{
    Key key;
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    seed.fill(byte);
    slhdsa::KeyGen(seed, key.sk, key.pk);
    return key;
}

//! Algorithm id 0x01 (SLH-DSA-SHA2-192s) followed by the key: the pushed P2MR key of a single-key leaf.
Bytes SlhPubkey(const Key& key)
{
    Bytes pubkey{0x01};
    pubkey.insert(pubkey.end(), key.pk.begin(), key.pk.end());
    return pubkey;
}

CScript SingleKeyLeaf(const Key& key)
{
    return CScript() << SlhPubkey(key) << OP_CHECKSIG;
}

uint256 LeafHash(const CScript& leaf, unsigned char leaf_version = 0xC0)
{
    return ComputeTapleafHash(leaf_version, leaf);
}

//! scriptPubKey of a P2MR output whose tree is the single leaf with hash root.
CScript P2MROutput(const uint256& root)
{
    return CScript() << OP_2 << Bytes(root.begin(), root.end());
}

//! The witness item that signs input nIn of tx (all prevouts spent) through the leaf with hash leaf_hash, under key.
Bytes SlhSignature(const CMutableTransaction& tx, const std::vector<CTxOut>& spent, unsigned int nIn, const uint256& leaf_hash, const Key& key)
{
    const CTransaction txc{tx};
    PrecomputedTransactionData txdata;
    txdata.Init(txc, std::vector<CTxOut>(spent), /*force=*/true);
    ScriptExecutionData execdata;
    execdata.m_tapleaf_hash = leaf_hash;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    execdata.m_codeseparator_pos_init = true;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    uint256 msg;
    BOOST_REQUIRE(SignatureHashSchnorr(msg, execdata, txc, nIn, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL));
    const Bytes message(msg.begin(), msg.end());
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig;
    BOOST_REQUIRE(slhdsa::Sign(message, {}, key.sk, {}, sig));
    return Bytes(sig.begin(), sig.end());
}

//! One signed-looking item of the signature size, used where the signature is never checked (a leaf that fails first).
Bytes Garbage()
{
    return Bytes(slhdsa::SIGNATURE_SIZE, 0x5A);
}

Bytes Flipped(Bytes sig)
{
    sig[1000] ^= 0x01;
    return sig;
}

//! A version 2 transaction spending outpoints (witness set by the caller) into one P2MR output of value minus the fee.
CMutableTransaction MakeTx(const std::vector<COutPoint>& outpoints, CAmount value)
{
    CMutableTransaction tx;
    tx.version = 2;
    for (const COutPoint& outpoint : outpoints) tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(value - FEE, P2MROutput(LeafHash(SingleKeyLeaf(MakeKey(9)))));
    return tx;
}

CScriptWitness Witness(std::vector<Bytes> stack)
{
    CScriptWitness witness;
    witness.stack = std::move(stack);
    return witness;
}

//! The result of one peer sending one transaction, as the node records it.
struct Outcome {
    bool disconnected;
    bool discouraged;
    bool banned_list_empty;
};

//! The connection manager, the peer manager and the ban list of one case.
struct NetFixture {
    std::unique_ptr<BanMan> banman;
    std::unique_ptr<ConnmanTestMsg> connman;
    std::unique_ptr<PeerManager> peerman;
    std::vector<CNode*> nodes;
    NodeId next_id{0};
};

void Deliver(ConnmanTestMsg& connman, CNode& node, CSerializedNetMsg msg)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    // A reply queued by earlier processing (VERACK answers with sendcmpct) would block SetMessageToSend: empty the transport first.
    connman.FlushSendBuffer(node);
    BOOST_REQUIRE(connman.ReceiveMsgFrom(node, std::move(msg)));
    node.fPauseSend = false;
    connman.ProcessMessagesOnce(node);
}

CService Ip(uint32_t i)
{
    struct in_addr s;
    s.s_addr = i;
    return CService(CNetAddr(s), Params().GetDefaultPort());
}

//! Adds a peer of the given connection type and permissions at addr, through VERSION and VERACK.
CNode& AddPeer(NetFixture& net, ConnectionType type, NetPermissionFlags perms, const CService& addr)
{
    CNodeOptions opts;
    opts.permission_flags = perms;
    CNode& node{*new CNode(net.next_id++, /*sock=*/nullptr, CAddress(addr, NODE_NONE), /*nKeyedNetGroupIn=*/0,
                           /*nLocalHostNonceIn=*/0, CAddress(), /*addrNameIn=*/"", type, /*inbound_onion=*/false, /*network_key=*/0,
                           std::move(opts))};
    net.nodes.push_back(&node);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        net.connman->Handshake(node, /*successfully_connected=*/false, ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                               ServiceFlags(NODE_NETWORK | NODE_WITNESS), PROTOCOL_VERSION, /*relay_txs=*/true);
    }
    net.connman->AddTestNode(node);
    Deliver(*net.connman, node, NetMsg::Make(NetMsgType::VERACK));
    return node;
}

NetFixture MakeNet(TestingSetup& setup)
{
    NetFixture net;
    net.banman = std::make_unique<BanMan>(setup.m_args.GetDataDirBase() / "banlist", nullptr, DEFAULT_MISBEHAVING_BANTIME);
    net.connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *setup.m_node.addrman, *setup.m_node.netgroupman, Params());
    net.peerman = PeerManager::make(*net.connman, *setup.m_node.addrman, net.banman.get(), *setup.m_node.chainman,
                                    *setup.m_node.mempool, *setup.m_node.warnings, {});
    net.connman->SetMsgProc(net.peerman.get());
    return net;
}

//! The peer sends msg; the message thread processes it; the send path applies the punishment.
Outcome SendMsgFrom(NetFixture& net, CNode& node, CSerializedNetMsg msg, const CService& addr)
{
    Deliver(*net.connman, node, std::move(msg));
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        (void)net.peerman->SendMessages(node);
    }
    banmap_t banned;
    net.banman->GetBanned(banned);
    return Outcome{node.fDisconnect, net.banman->IsDiscouraged(CNetAddr(addr)), banned.empty()};
}

//! The peer sends tx with its witness.
Outcome SendFrom(NetFixture& net, CNode& node, const CTransactionRef& tx, const CService& addr)
{
    return SendMsgFrom(net, node, NetMsg::Make(NetMsgType::TX, TX_WITH_WITNESS(*tx)), addr);
}

void Teardown(NetFixture& net)
{
    for (CNode* node : net.nodes) net.peerman->FinalizeNode(*node);
    net.connman->ClearTestNodes();
}

//! The Menhir regtest chain. Each P2MR output is a real coin of the chain view (as the emission tests add theirs), spent by
//! the signed transactions of the cases; no block is needed for a spend to validate.
struct PunishSetup : public TestingSetup {
    PunishSetup() : TestingSetup{ChainType::MNHREGTEST}
    {
        // A peer's transaction is ignored during initial block download (net_processing), and this chain has no blocks: leave it.
        static_cast<TestChainstateManager&>(*m_node.chainman).JumpOutOfIbd();
    }

    uint32_t m_next_index{0};

    COutPoint Fund(const CScript& spk, CAmount value)
    {
        const COutPoint outpoint{Txid::FromUint256(uint256::ONE), m_next_index++};
        LOCK(cs_main);
        m_node.chainman->ActiveChainstate().CoinsTip().AddCoin(outpoint, Coin{CTxOut{value, spk}, 1, false}, /*possible_overwrite=*/false);
        return outpoint;
    }
};

//! A single-leaf P2MR spend of one output of value, with the witness from stack_for(sig_message_index) built by the caller.
struct Spend {
    COutPoint outpoint;
    CTxOut prevout;
    CScript leaf;
};

Spend Single(PunishSetup& setup, const Key& key, CAmount value, const CScript& leaf)
{
    const CScript spk{P2MROutput(LeafHash(leaf))};
    return Spend{setup.Fund(spk, value), CTxOut{value, spk}, leaf};
}

//! Signed single-input spend of s through its leaf, optionally with one signature byte flipped.
CTransactionRef SignedSingle(const Key& key, const Spend& s, bool flip)
{
    CMutableTransaction tx{MakeTx({s.outpoint}, s.prevout.nValue)};
    const Bytes sig{SlhSignature(tx, {s.prevout}, 0, LeafHash(s.leaf), key)};
    tx.vin[0].scriptWitness = Witness({flip ? Flipped(sig) : sig, Bytes(s.leaf.begin(), s.leaf.end()), {CONTROL_P2MR}});
    return MakeTransactionRef(tx);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(menhir_punish_tests, PunishSetup)

BOOST_AUTO_TEST_CASE(bad_signature_disconnects_and_discourages)
{
    const Key key{MakeKey(1)};
    const Spend s{Single(*this, key, FUND, SingleKeyLeaf(key))};
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, Ip(0xa0b0c001))};
    const auto o{SendFrom(net, peer, SignedSingle(key, s, /*flip=*/true), Ip(0xa0b0c001))};
    BOOST_CHECK(o.disconnected);
    BOOST_CHECK(o.discouraged);
    BOOST_CHECK(o.banned_list_empty);
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(valid_signature_then_failing_leaf_disconnects)
{
    const Key key{MakeKey(2)};
    const CScript leaf{SingleKeyLeaf(key) << OP_0 << OP_VERIFY};
    const Spend s{Single(*this, key, FUND, leaf)};
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, Ip(0xa0b0c002))};
    const auto o{SendFrom(net, peer, SignedSingle(key, s, /*flip=*/false), Ip(0xa0b0c002))};
    BOOST_CHECK(o.disconnected);
    BOOST_CHECK(o.discouraged);
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(valid_input0_and_bad_input1_disconnects)
{
    const Key key_a{MakeKey(3)}, key_b{MakeKey(4)};
    const CScript leaf_a{SingleKeyLeaf(key_a)}, leaf_b{SingleKeyLeaf(key_b)};
    const Spend a{Single(*this, key_a, FUND, leaf_a)}, b{Single(*this, key_b, FUND, leaf_b)};
    CMutableTransaction tx{MakeTx({a.outpoint, b.outpoint}, 2 * FUND)};
    const std::vector<CTxOut> spent{a.prevout, b.prevout};
    const Bytes sig_a{SlhSignature(tx, spent, 0, LeafHash(leaf_a), key_a)};
    const Bytes sig_b{SlhSignature(tx, spent, 1, LeafHash(leaf_b), key_b)};
    tx.vin[0].scriptWitness = Witness({sig_a, Bytes(leaf_a.begin(), leaf_a.end()), {CONTROL_P2MR}});
    tx.vin[1].scriptWitness = Witness({Flipped(sig_b), Bytes(leaf_b.begin(), leaf_b.end()), {CONTROL_P2MR}});
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, Ip(0xa0b0c003))};
    const auto o{SendFrom(net, peer, MakeTransactionRef(tx), Ip(0xa0b0c003))};
    BOOST_CHECK(o.disconnected);
    BOOST_CHECK(o.discouraged);
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(hash_input_over_520_bytes_disconnects)
{
    // OP_SHA256 of a 600-byte element: SCRIPT_ERR_P2MR_HASH_INPUT_SIZE before any signature is looked at.
    const CScript leaf{CScript() << Bytes(600, 0x01) << OP_SHA256 << OP_DROP << OP_TRUE};
    const CScript spk{P2MROutput(LeafHash(leaf))};
    const COutPoint op{Fund(spk, FUND)};
    CMutableTransaction tx{MakeTx({op}, FUND)};
    tx.vin[0].scriptWitness = Witness({Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, Ip(0xa0b0c004))};
    const auto o{SendFrom(net, peer, MakeTransactionRef(tx), Ip(0xa0b0c004))};
    BOOST_CHECK(o.disconnected);
    BOOST_CHECK(o.discouraged);
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(cleanstack_disconnects)
{
    // Two items left on the stack after success: SCRIPT_ERR_CLEANSTACK under the standard and the consensus flags.
    const CScript leaf{CScript() << OP_1 << OP_1};
    const CScript spk{P2MROutput(LeafHash(leaf))};
    const COutPoint op{Fund(spk, FUND)};
    CMutableTransaction tx{MakeTx({op}, FUND)};
    tx.vin[0].scriptWitness = Witness({Bytes(leaf.begin(), leaf.end()), {CONTROL_P2MR}});
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, Ip(0xa0b0c005))};
    const auto o{SendFrom(net, peer, MakeTransactionRef(tx), Ip(0xa0b0c005))};
    BOOST_CHECK(o.disconnected);
    BOOST_CHECK(o.discouraged);
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(upgradable_surfaces_are_not_punished)
{
    // One transaction per surface, each relayed by a peer: non-standard, the peer stays connected, no discouragement.
    const Key key{MakeKey(5)};
    const CScript unknown_alg{CScript() << Bytes{0x02, 0x00} << OP_CHECKSIG};
    const CScript unknown_leaf{CScript() << OP_TRUE};
    const CScript reserved{CScript() << OP_RESERVED};
    // The witness of each: its items before the leaf (the signature of the unknown algorithm), then the leaf, the control
    // block and the items after it (the annex).
    struct Surface { const char* name; CScript leaf; unsigned char leaf_version; std::vector<Bytes> before; std::vector<Bytes> after; };
    const std::vector<Surface> surfaces{
        {"unknown algorithm id", unknown_alg, 0xC0, {Garbage()}, {{CONTROL_P2MR}}},
        {"unknown leaf version", unknown_leaf, 0xC2, {}, {{CONTROL_OTHER_VERSION}}},
        {"reserved opcode (OP_SUCCESSx)", reserved, 0xC0, {}, {{CONTROL_P2MR}}},
        {"annex", reserved, 0xC0, {}, {{CONTROL_P2MR}, {0x50, 0x01}}},
    };
    uint32_t n{0};
    for (const Surface& surface : surfaces) {
        BOOST_TEST_CONTEXT(surface.name) {
            const CScript spk{P2MROutput(LeafHash(surface.leaf, surface.leaf_version))};
            const COutPoint op{Fund(spk, FUND)};
            CMutableTransaction tx{MakeTx({op}, FUND)};
            std::vector<Bytes> stack{surface.before};
            stack.emplace_back(surface.leaf.begin(), surface.leaf.end());
            for (const Bytes& item : surface.after) stack.push_back(item);
            tx.vin[0].scriptWitness = Witness(stack);
            const CTransactionRef ref{MakeTransactionRef(tx)};
            const CService addr{Ip(0xa0b0c100 + n)};
            auto net{MakeNet(*this)};
            CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, addr)};
            const auto o{SendFrom(net, peer, ref, addr)};
            BOOST_CHECK(!o.disconnected);
            BOOST_CHECK(!o.discouraged);
            // The reason is policy, not consensus (a consensus refusal would have been punished).
            const auto res{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(ref))};
            BOOST_CHECK(res.m_state.GetResult() == TxValidationResult::TX_NOT_STANDARD || res.m_state.GetResult() == TxValidationResult::TX_WITNESS_MUTATED);
            Teardown(net);
        }
        ++n;
    }
    (void)key;
}

BOOST_AUTO_TEST_CASE(noban_manual_and_local_peers)
{
    const Key key{MakeKey(6)};
    const Spend s{Single(*this, key, FUND, SingleKeyLeaf(key))};
    auto net{MakeNet(*this)};
    {
        // NoBan: the invalid signature is not punished.
        CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::NoBan, Ip(0xa0b0c201))};
        const auto o{SendFrom(net, peer, SignedSingle(key, s, true), Ip(0xa0b0c201))};
        BOOST_CHECK(!o.disconnected);
        BOOST_CHECK(!o.discouraged);
    }
    {
        // Manual: the same, for a connection made by the operator.
        const Spend s2{Single(*this, key, FUND, SingleKeyLeaf(key))};
        CNode& peer{AddPeer(net, ConnectionType::MANUAL, NetPermissionFlags::None, Ip(0xa0b0c202))};
        const auto o{SendFrom(net, peer, SignedSingle(key, s2, true), Ip(0xa0b0c202))};
        BOOST_CHECK(!o.disconnected);
        BOOST_CHECK(!o.discouraged);
    }
    {
        // Local (loopback): disconnected alone, never discouraged (the local branch of MaybeDiscourageAndDisconnect).
        const Spend s3{Single(*this, key, FUND, SingleKeyLeaf(key))};
        const CService loopback{LookupNumeric("127.0.0.1", Params().GetDefaultPort())};
        CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, loopback)};
        const auto o{SendFrom(net, peer, SignedSingle(key, s3, true), loopback)};
        BOOST_CHECK(o.disconnected);
        BOOST_CHECK(!o.discouraged);
    }
    {
        // Relay permission is not an exemption: without NoBan the peer is punished.
        const Spend s4{Single(*this, key, FUND, SingleKeyLeaf(key))};
        CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::Relay, Ip(0xa0b0c203))};
        const auto o{SendFrom(net, peer, SignedSingle(key, s4, true), Ip(0xa0b0c203))};
        BOOST_CHECK(o.disconnected);
        BOOST_CHECK(o.discouraged);
    }
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(algorithm_id_refused_before_any_signature)
{
    // Input 0 is an SLH-DSA spend whose signature is wrong: under the consensus flags it fails with SCRIPT_ERR_SLHDSA_SIG,
    // and a verified input 0 punishes the peer. Input 1 has an unknown algorithm id. The policy refusal of input 1 comes over
    // all inputs before any signature check (PreflightP2MRInputs), so nothing is verified and the peer is not punished.
    const Key key{MakeKey(6)};
    const CScript leaf0{SingleKeyLeaf(key)};
    const CScript unknown_alg{CScript() << Bytes{0x02, 0x00} << OP_CHECKSIG};
    const Spend s0{Single(*this, key, FUND, leaf0)};
    const Spend s1{Single(*this, key, FUND, unknown_alg)};
    CMutableTransaction tx{MakeTx({s0.outpoint, s1.outpoint}, 2 * FUND)};
    const Bytes sig{SlhSignature(tx, {s0.prevout, s1.prevout}, 0, LeafHash(leaf0), key)};
    tx.vin[0].scriptWitness = Witness({Flipped(sig), Bytes(leaf0.begin(), leaf0.end()), {CONTROL_P2MR}});
    tx.vin[1].scriptWitness = Witness({Garbage(), Bytes(unknown_alg.begin(), unknown_alg.end()), {CONTROL_P2MR}});
    const CTransactionRef ref{MakeTransactionRef(tx)};
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, Ip(0xa0b0c301))};
    const auto o{SendFrom(net, peer, ref, Ip(0xa0b0c301))};
    BOOST_CHECK(!o.disconnected);
    BOOST_CHECK(!o.discouraged);
    BOOST_CHECK(o.banned_list_empty);
    const auto res{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(ref))};
    BOOST_CHECK(res.m_state.GetResult() == TxValidationResult::TX_NOT_STANDARD);
    BOOST_CHECK(res.m_state.GetDebugMessage().find("input 1") != std::string::npos);
    BOOST_CHECK(!res.m_state.m_consensus_script_error);
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(valid_input0_and_unknown_algorithm_input1_is_not_punished)
{
    // The same transaction with a valid input 0: the refusal of input 1 is a policy refusal, the peer is not punished.
    // Whether input 0 was verified is not visible from here (the mempool builds its checker internally): see
    // p2mr_preflight_verifies_no_signature_before_a_refusal in script_p2mr_tests, which counts the SLH-DSA checks.
    const Key key{MakeKey(16)};
    const CScript leaf0{SingleKeyLeaf(key)};
    const CScript unknown_alg{CScript() << Bytes{0x02, 0x00} << OP_CHECKSIG};
    const Spend s0{Single(*this, key, FUND, leaf0)};
    const Spend s1{Single(*this, key, FUND, unknown_alg)};
    CMutableTransaction tx{MakeTx({s0.outpoint, s1.outpoint}, 2 * FUND)};
    const Bytes sig{SlhSignature(tx, {s0.prevout, s1.prevout}, 0, LeafHash(leaf0), key)};
    tx.vin[0].scriptWitness = Witness({sig, Bytes(leaf0.begin(), leaf0.end()), {CONTROL_P2MR}});
    tx.vin[1].scriptWitness = Witness({Garbage(), Bytes(unknown_alg.begin(), unknown_alg.end()), {CONTROL_P2MR}});
    const CTransactionRef ref{MakeTransactionRef(tx)};
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, Ip(0xa0b0c302))};
    const auto o{SendFrom(net, peer, ref, Ip(0xa0b0c302))};
    BOOST_CHECK(!o.disconnected);
    BOOST_CHECK(!o.discouraged);
    BOOST_CHECK(o.banned_list_empty);
    const auto res{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(ref))};
    BOOST_CHECK(res.m_state.GetResult() == TxValidationResult::TX_NOT_STANDARD);
    BOOST_CHECK(res.m_state.GetDebugMessage().find("input 1") != std::string::npos);
    BOOST_CHECK(!res.m_state.m_consensus_script_error);
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(algorithm_id_through_nop_refused_before_any_signature)
{
    // The unknown algorithm id stays behind one NOP: the key of the check is still the value on top of the
    // stack, so the policy refusal of input 1 comes before any signature check (MNH-10.1 r4, review r2).
    const Key key{MakeKey(17)};
    const CScript leaf0{SingleKeyLeaf(key)};
    const CScript unknown_alg{CScript() << Bytes{0x02, 0x00} << OP_NOP << OP_CHECKSIG};
    const Spend s0{Single(*this, key, FUND, leaf0)};
    const Spend s1{Single(*this, key, FUND, unknown_alg)};
    CMutableTransaction tx{MakeTx({s0.outpoint, s1.outpoint}, 2 * FUND)};
    const Bytes sig{SlhSignature(tx, {s0.prevout, s1.prevout}, 0, LeafHash(leaf0), key)};
    tx.vin[0].scriptWitness = Witness({Flipped(sig), Bytes(leaf0.begin(), leaf0.end()), {CONTROL_P2MR}});
    tx.vin[1].scriptWitness = Witness({Garbage(), Bytes(unknown_alg.begin(), unknown_alg.end()), {CONTROL_P2MR}});
    const CTransactionRef ref{MakeTransactionRef(tx)};
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, Ip(0xa0b0c303))};
    const auto o{SendFrom(net, peer, ref, Ip(0xa0b0c303))};
    BOOST_CHECK(!o.disconnected);
    BOOST_CHECK(!o.discouraged);
    BOOST_CHECK(o.banned_list_empty);
    const auto res{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(ref))};
    BOOST_CHECK(res.m_state.GetResult() == TxValidationResult::TX_NOT_STANDARD);
    BOOST_CHECK(res.m_state.GetDebugMessage().find("input 1") != std::string::npos);
    BOOST_CHECK(!res.m_state.m_consensus_script_error);
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(algorithm_id_through_two_nops_refused_before_any_signature)
{
    // The unknown algorithm id stays behind two NOPs: the key of the check is still the value on top of the
    // stack, so the policy refusal of input 1 comes before any signature check (MNH-10.1 r4, review r2).
    const Key key{MakeKey(18)};
    const CScript leaf0{SingleKeyLeaf(key)};
    const CScript unknown_alg{CScript() << Bytes{0x02, 0x00} << OP_NOP << OP_NOP << OP_CHECKSIG};
    const Spend s0{Single(*this, key, FUND, leaf0)};
    const Spend s1{Single(*this, key, FUND, unknown_alg)};
    CMutableTransaction tx{MakeTx({s0.outpoint, s1.outpoint}, 2 * FUND)};
    const Bytes sig{SlhSignature(tx, {s0.prevout, s1.prevout}, 0, LeafHash(leaf0), key)};
    tx.vin[0].scriptWitness = Witness({Flipped(sig), Bytes(leaf0.begin(), leaf0.end()), {CONTROL_P2MR}});
    tx.vin[1].scriptWitness = Witness({Garbage(), Bytes(unknown_alg.begin(), unknown_alg.end()), {CONTROL_P2MR}});
    const CTransactionRef ref{MakeTransactionRef(tx)};
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, Ip(0xa0b0c304))};
    const auto o{SendFrom(net, peer, ref, Ip(0xa0b0c304))};
    BOOST_CHECK(!o.disconnected);
    BOOST_CHECK(!o.discouraged);
    BOOST_CHECK(o.banned_list_empty);
    const auto res{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(ref))};
    BOOST_CHECK(res.m_state.GetResult() == TxValidationResult::TX_NOT_STANDARD);
    BOOST_CHECK(res.m_state.GetDebugMessage().find("input 1") != std::string::npos);
    BOOST_CHECK(!res.m_state.m_consensus_script_error);
    Teardown(net);
}

// Non-punishment matrix (review r1): each of these is refused without a consensus script failure, so the peer stays connected,
// is not discouraged, and no ban is listed.

BOOST_AUTO_TEST_CASE(unresolved_orphan_is_not_punished)
{
    // The input spends no coin of this chain: the transaction waits as an orphan, and its signature is never checked.
    const Key key{MakeKey(7)};
    const Spend s{Single(*this, key, FUND, SingleKeyLeaf(key))};
    const COutPoint missing{Txid::FromUint256(uint256::ONE), 999};
    CMutableTransaction tx{MakeTx({missing}, s.prevout.nValue)};
    const Bytes sig{SlhSignature(tx, {s.prevout}, 0, LeafHash(s.leaf), key)};
    tx.vin[0].scriptWitness = Witness({Flipped(sig), Bytes(s.leaf.begin(), s.leaf.end()), {CONTROL_P2MR}});
    const CTransactionRef ref{MakeTransactionRef(tx)};
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, Ip(0xa0b0c303))};
    const auto o{SendFrom(net, peer, ref, Ip(0xa0b0c303))};
    BOOST_CHECK(!o.disconnected);
    BOOST_CHECK(!o.discouraged);
    BOOST_CHECK(o.banned_list_empty);
    const auto res{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(ref))};
    BOOST_CHECK(res.m_state.GetResult() == TxValidationResult::TX_MISSING_INPUTS);
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(mempool_conflict_is_not_punished)
{
    // A valid spend of the coin is in the mempool. A second spend of the same coin, with a valid signature, is a double
    // spend that cannot replace the first (less fee, full RBF): it is refused as an insufficient-fee replacement, and the peer is not punished.
    // (A double spend with a wrong signature is a consensus script failure and is punished like any other.)
    const Key key{MakeKey(8)};
    const Spend s{Single(*this, key, FUND, SingleKeyLeaf(key))};
    const auto first{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(SignedSingle(key, s, /*flip=*/false)))};
    BOOST_REQUIRE(first.m_result_type == MempoolAcceptResult::ResultType::VALID);
    CMutableTransaction conflict{MakeTx({s.outpoint}, s.prevout.nValue)};
    conflict.vout[0].nValue += 1000; // another txid, and less fee than the first: it cannot replace it (full RBF)
    const Bytes sig{SlhSignature(conflict, {s.prevout}, 0, LeafHash(s.leaf), key)};
    conflict.vin[0].scriptWitness = Witness({sig, Bytes(s.leaf.begin(), s.leaf.end()), {CONTROL_P2MR}});
    const CTransactionRef ref{MakeTransactionRef(conflict)};
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, Ip(0xa0b0c304))};
    const auto o{SendFrom(net, peer, ref, Ip(0xa0b0c304))};
    BOOST_CHECK(!o.disconnected);
    BOOST_CHECK(!o.discouraged);
    BOOST_CHECK(o.banned_list_empty);
    const auto res{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(ref))};
    BOOST_CHECK(res.m_state.GetResult() == TxValidationResult::TX_RECONSIDERABLE); // "insufficient fee, rejecting replacement"
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(witness_stripped_is_not_punished)
{
    // A relayed copy without the witness of a transaction whose signature is wrong: refused as witness-stripped, before the
    // classification, so no consensus failure is recorded.
    const Key key{MakeKey(11)};
    const Spend s{Single(*this, key, FUND, SingleKeyLeaf(key))};
    const CTransactionRef ref{SignedSingle(key, s, /*flip=*/true)};
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, Ip(0xa0b0c305))};
    const auto o{SendMsgFrom(net, peer, NetMsg::Make(NetMsgType::TX, TX_NO_WITNESS(*ref)), Ip(0xa0b0c305))};
    BOOST_CHECK(!o.disconnected);
    BOOST_CHECK(!o.discouraged);
    BOOST_CHECK(o.banned_list_empty);
    CMutableTransaction stripped{*ref};
    stripped.vin[0].scriptWitness.SetNull();
    const auto res{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(MakeTransactionRef(stripped)))};
    BOOST_CHECK(res.m_state.GetResult() == TxValidationResult::TX_WITNESS_STRIPPED);
    BOOST_CHECK(!res.m_state.m_consensus_script_error);
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(non_script_consensus_failure_is_not_punished)
{
    // A valid signature, and outputs above the input: a consensus failure that is not a script error.
    const Key key{MakeKey(12)};
    const Spend s{Single(*this, key, FUND, SingleKeyLeaf(key))};
    CMutableTransaction tx{MakeTx({s.outpoint}, s.prevout.nValue)};
    tx.vout[0].nValue = s.prevout.nValue + 1;
    const Bytes sig{SlhSignature(tx, {s.prevout}, 0, LeafHash(s.leaf), key)};
    tx.vin[0].scriptWitness = Witness({sig, Bytes(s.leaf.begin(), s.leaf.end()), {CONTROL_P2MR}});
    const CTransactionRef ref{MakeTransactionRef(tx)};
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, Ip(0xa0b0c306))};
    const auto o{SendFrom(net, peer, ref, Ip(0xa0b0c306))};
    BOOST_CHECK(!o.disconnected);
    BOOST_CHECK(!o.discouraged);
    BOOST_CHECK(o.banned_list_empty);
    const auto res{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(ref))};
    BOOST_CHECK(res.m_state.GetResult() == TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK(!res.m_state.m_consensus_script_error);
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(outbound_peer_is_punished)
{
    // An ordinary outbound peer relaying a consensus-invalid signature is disconnected and discouraged like an inbound one.
    const Key key{MakeKey(13)};
    const Spend s{Single(*this, key, FUND, SingleKeyLeaf(key))};
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::OUTBOUND_FULL_RELAY, NetPermissionFlags::None, Ip(0xa0b0c307))};
    const auto o{SendFrom(net, peer, SignedSingle(key, s, /*flip=*/true), Ip(0xa0b0c307))};
    BOOST_CHECK(o.disconnected);
    BOOST_CHECK(o.discouraged);
    BOOST_CHECK(o.banned_list_empty);
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(loopback_attacker_is_disconnected_and_can_reconnect)
{
    // A local peer is disconnected but not discouraged: the loopback address stays open, so an attacker from it that
    // reconnects is served, and is punished again.
    const Key key{MakeKey(14)};
    const Spend s1{Single(*this, key, FUND, SingleKeyLeaf(key))};
    const Spend s2{Single(*this, key, FUND, SingleKeyLeaf(key))};
    const CService loopback{LookupNumeric("127.0.0.1", Params().GetDefaultPort())};
    auto net{MakeNet(*this)};
    CNode& first{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, loopback)};
    const auto o1{SendFrom(net, first, SignedSingle(key, s1, /*flip=*/true), loopback)};
    BOOST_CHECK(o1.disconnected);
    BOOST_CHECK(!o1.discouraged);
    BOOST_CHECK(o1.banned_list_empty);
    CNode& again{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, loopback)};
    const auto o2{SendFrom(net, again, SignedSingle(key, s2, /*flip=*/true), loopback)};
    BOOST_CHECK(o2.disconnected);
    BOOST_CHECK(!o2.discouraged);
    BOOST_CHECK(o2.banned_list_empty);
    Teardown(net);
}

BOOST_AUTO_TEST_CASE(non_local_attacker_is_discouraged_and_disconnected)
{
    // A non-local peer is disconnected and its address discouraged; the ban list stays empty.
    const Key key{MakeKey(15)};
    const Spend s{Single(*this, key, FUND, SingleKeyLeaf(key))};
    const CService addr{Ip(0xa0b0c308)};
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, addr)};
    const auto o{SendFrom(net, peer, SignedSingle(key, s, /*flip=*/true), addr)};
    BOOST_CHECK(o.disconnected);
    BOOST_CHECK(o.discouraged);
    BOOST_CHECK(o.banned_list_empty);
    Teardown(net);
}

BOOST_AUTO_TEST_SUITE_END()

struct RegtestSetup : public TestChain100Setup {
    RegtestSetup() : TestChain100Setup(ChainType::REGTEST) {}
};

BOOST_FIXTURE_TEST_SUITE(menhir_punish_tests_upstream, RegtestSetup)

BOOST_AUTO_TEST_CASE(upstream_regtest_does_not_punish)
{
    // Upstream regtest: the same kind of transaction, an invalid ECDSA signature, is not punished (the chain parameter is off).
    CMutableTransaction tx{CreateValidMempoolTransaction({m_coinbase_txns[0]}, {COutPoint{m_coinbase_txns[0]->GetHash(), 0}}, 1,
                                                         {coinbaseKey}, {CTxOut{CAmount{10 * COIN}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())}}, /*submit=*/false)};
    BOOST_REQUIRE(!tx.vin[0].scriptSig.empty());
    tx.vin[0].scriptSig[10] ^= 0x01;
    // Direct path first: the transaction is invalid, and no consensus failure is recorded on this chain (the gate is off).
    const auto direct{WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(MakeTransactionRef(tx)))};
    BOOST_CHECK(direct.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK(!direct.m_state.m_consensus_script_error);
    auto net{MakeNet(*this)};
    CNode& peer{AddPeer(net, ConnectionType::INBOUND, NetPermissionFlags::None, Ip(0xa0b0c301))};
    const auto o{SendFrom(net, peer, MakeTransactionRef(tx), Ip(0xa0b0c301))};
    BOOST_CHECK(!o.disconnected);
    BOOST_CHECK(!o.discouraged);
    Teardown(net);
}

BOOST_AUTO_TEST_SUITE_END()

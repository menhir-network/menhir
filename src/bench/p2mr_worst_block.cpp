// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Worst-case blocks for the P2MR validation-weight charge (MNH-9.1, DESIGN item 6; see REPORT-MNH-9.1.md). A case is
// one block, verified the way ConnectBlock checks its scripts with one script thread (-par=1): per-transaction
// precomputation, then the CScriptCheck jobs on the calling thread. No signature cache is used: an SLH-DSA check is never
// cached. Each case runs in a fresh bench_bitcoin process (one -filter per process), five cold epochs of one block.
//
// Every workload is searched and filled to the block weight limit. The padding of an input is the smallest one that
// meets the budget rule (50 + serialized witness >= the charges of its checks, DESIGN item 6); the node confirms the
// padding and the boundary, one byte less must fail, in VerifyScript for each shape that is run:
//  - id 0x01 workload: the checks per input K are swept over 1..MAX_SLH_SWEEP; the K with the most checks per block is run;
//  - unknown-key workload: one input with the largest check count T whose transaction fits the block (T + 1 does not);
//  - mixed workload: a fraction f of the block weight in id 0x01 inputs (their best K for that room), and the rest in one
//    unknown-key input with the largest check count that fits.
// Every case prints its groups: the leaf (full hex when short, else its SHA-256 and the generator parameters), the
// witness layout, the weights and a SHA-256d over the serialized block, so that a rerun can be compared byte for byte.

#include <bench/bench.h>
#include <checkqueue.h>
#include <coins.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <crypto/slhdsa.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <script/verify_flags.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <validation.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

constexpr CAmount INPUT_AMOUNT{100'000'000};
constexpr unsigned char LEAF_VERSION_P2MR{0xc0};
constexpr unsigned char CONTROL_P2MR{0xc1};
//! Weight kept for the header and the coinbase when the block is filled.
constexpr size_t BLOCK_RESERVE_WEIGHT{4 * 80 + 4'000};
//! Weight left for the inputs of a block.
constexpr size_t BLOCK_ROOM{MAX_BLOCK_WEIGHT - BLOCK_RESERVE_WEIGHT};
constexpr script_verify_flags BLOCK_FLAGS{MANDATORY_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR};
//! Largest witness stack element under P2MR: the padding elements are this big at most.
constexpr size_t PAD_ELEMENT{MAX_P2MR_ELEMENT_SIZE};
//! Id 0x01 checks per input are swept over 1..MAX_SLH_SWEEP. A block holds at most BLOCK_ROOM / 16,224 = 246 of them.
constexpr size_t MAX_SLH_SWEEP{250};
//! Signature size of an unknown-key input in the A1 witness shape.
constexpr size_t A1_SIG_SIZE{slhdsa::SIGNATURE_SIZE};

//! One deterministic SLH-DSA-SHA2-192s key (seed 0x33 repeated), and its P2MR public key (algorithm id 0x01 || PK).
struct Signer {
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
    Bytes pubkey;
};

Signer MakeSigner()
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    seed.fill(0x33);
    Signer signer;
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    slhdsa::KeyGen(seed, signer.sk, pk);
    signer.pubkey = Bytes{0x01};
    signer.pubkey.insert(signer.pubkey.end(), pk.begin(), pk.end());
    return signer;
}

//! Shape of one input. slh_checks checks with the id 0x01 key (each charged VALIDATION_WEIGHT_PER_SLHDSA_PASSED);
//! unknown_checks checks with an unknown key (charged VALIDATION_WEIGHT_PER_SIGOP_PASSED), all on one non-empty
//! signature of unknown_sig_size bytes; pad_elements padding elements, which the leaf drops first.
struct Layout {
    size_t slh_checks{0};
    size_t unknown_checks{0};
    size_t unknown_sig_size{0};
    size_t pad_elements{0};
};

//! The charges of the checks of a layout: the budget a witness must buy.
size_t ChargeOf(const Layout& layout)
{
    return static_cast<size_t>(VALIDATION_WEIGHT_PER_SLHDSA_PASSED) * layout.slh_checks +
           static_cast<size_t>(VALIDATION_WEIGHT_PER_SIGOP_PASSED) * layout.unknown_checks;
}

//! Leaf: drops the padding; then the unknown-key checks on the unknown signature (copies with OP_DUP, the last one is
//! OP_CHECKSIG); or the id 0x01 checks on the SLH-DSA signature (copies with OP_DUP, the last one is OP_CHECKSIG). A layout
//! has one kind of check: every workload here puts its checks of one kind in each input. The unknown key is OP_2, one byte.
CScript MakeLeaf(const Signer& signer, const Layout& layout)
{
    Assert(static_cast<size_t>(layout.slh_checks > 0) + static_cast<size_t>(layout.unknown_checks > 0) <= 1);
    CScript leaf;
    for (size_t i = 0; i < layout.pad_elements; ++i) leaf << OP_DROP;
    if (layout.unknown_checks > 0) {
        for (size_t i = 1; i < layout.unknown_checks; ++i) leaf << OP_DUP << OP_2 << OP_CHECKSIGVERIFY;
        leaf << OP_2 << OP_CHECKSIG;
    }
    if (layout.slh_checks > 0) {
        for (size_t i = 1; i < layout.slh_checks; ++i) leaf << OP_DUP << signer.pubkey << OP_CHECKSIGVERIFY;
        leaf << signer.pubkey << OP_CHECKSIG;
    }
    return leaf;
}

//! Witness stack below the leaf: [SLH-DSA signature?] [unknown signature?] [padding of pad_total zero bytes in the
//! layout's pad_elements elements, each at most PAD_ELEMENT].
std::vector<Bytes> MakeStack(const Layout& layout, const Bytes& slh_sig, size_t pad_total)
{
    std::vector<Bytes> stack;
    if (layout.slh_checks > 0) stack.push_back(slh_sig);
    if (layout.unknown_checks > 0) stack.emplace_back(layout.unknown_sig_size, 0x01);
    size_t remaining{pad_total};
    for (size_t i = 0; i < layout.pad_elements; ++i) {
        const size_t take{std::min(remaining, PAD_ELEMENT)};
        stack.emplace_back(take, 0x00);
        remaining -= take;
    }
    Assert(remaining == 0);
    return stack;
}

//! Transaction spending input i of a P2MR output: one input, two outputs (the A1 payment shape).
CMutableTransaction MakeTx(uint64_t i, const CScript& spk)
{
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(COutPoint(Txid::FromUint256((HashWriter{} << i).GetSHA256()), 0));
    tx.vout.emplace_back(INPUT_AMOUNT / 2 - 1'000, spk);
    tx.vout.emplace_back(INPUT_AMOUNT / 2 - 1'000, spk);
    return tx;
}

//! BIP-341/342 message of input 0 (no annex, SIGHASH_DEFAULT), signed by the SLH-DSA key, deterministic.
Bytes SignInput(const Signer& signer, const CMutableTransaction& tx, const CTxOut& spent, const uint256& leaf_hash)
{
    PrecomputedTransactionData txdata;
    txdata.Init(CTransaction{tx}, {spent}, /*force=*/true);
    ScriptExecutionData execdata;
    execdata.m_tapleaf_hash = leaf_hash;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    execdata.m_codeseparator_pos_init = true;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    uint256 msg;
    Assert(SignatureHashSchnorr(msg, execdata, CTransaction{tx}, 0, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata,
                                MissingDataBehavior::FAIL));
    const Bytes message(msg.begin(), msg.end());
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig;
    Assert(slhdsa::Sign(message, {}, signer.sk, {}, sig));
    return Bytes(sig.begin(), sig.end());
}

//! Input 0 of tx against spent with the block flags, the same call as the block path, without a cache.
ScriptError Check(const CMutableTransaction& tx, const CTxOut& spent)
{
    const CTransaction txc{tx};
    PrecomputedTransactionData txdata;
    txdata.Init(txc, {spent});
    const GenericTransactionSignatureChecker<CTransaction> checker{&txc, 0, spent.nValue, txdata, MissingDataBehavior::FAIL};
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    VerifyScript(CScript{}, spent.scriptPubKey, &txc.vin[0].scriptWitness, BLOCK_FLAGS, checker, &err);
    return err;
}

bool Verifies(const CMutableTransaction& tx, const CTxOut& spent)
{
    return Check(tx, spent) == SCRIPT_ERR_OK;
}

//! Asserts that the witness verifies; the script error is printed first.
void Require(const CMutableTransaction& tx, const CTxOut& spent, const char* what)
{
    const ScriptError err{Check(tx, spent)};
    tfm::format(std::cout,"%s: %s\n", what, ScriptErrorString(err));
    Assert(err == SCRIPT_ERR_OK);
}

//! The transaction tx with the witness of one input of the layout: [SLH-DSA signature?] [unknown signature?] [padding]
//! [leaf] [control].
CMutableTransaction WithWitness(CMutableTransaction tx, const Layout& layout, const Bytes& slh_sig, size_t pad, const CScript& leaf)
{
    tx.vin[0].scriptWitness.stack = MakeStack(layout, slh_sig, pad);
    tx.vin[0].scriptWitness.stack.emplace_back(leaf.begin(), leaf.end());
    tx.vin[0].scriptWitness.stack.push_back(Bytes{CONTROL_P2MR});
    return tx;
}

//! CompactSize prefix length of a value, as the serializer writes it. Sizes here are far below 2^32.
size_t CompactLen(size_t n)
{
    return n < 253 ? 1 : n <= 0xffff ? 3 : 5;
}

//! The serialized size of the witness stack of an input: the sizes of its elements, the leaf and the control block.
//! This is the size GetSerializeSize gives for the stack that WithWitness builds, so the budget is computed from it.
size_t WitnessSize(const Layout& layout, size_t pad, size_t leaf_size)
{
    std::vector<size_t> elements;
    if (layout.slh_checks > 0) elements.push_back(slhdsa::SIGNATURE_SIZE);
    if (layout.unknown_checks > 0) elements.push_back(layout.unknown_sig_size);
    size_t remaining{pad};
    for (size_t i = 0; i < layout.pad_elements; ++i) {
        const size_t take{std::min(remaining, PAD_ELEMENT)};
        elements.push_back(take);
        remaining -= take;
    }
    elements.push_back(leaf_size);
    elements.push_back(1);
    size_t total{CompactLen(elements.size())};
    for (const size_t e : elements) total += CompactLen(e) + e;
    return total;
}

//! The shape of one input: its layout (with its padding elements), its padding, its leaf and the weight of its
//! transaction. The weight comes from the serialized shape, with dummy signature bytes of the right size: it is the
//! weight of the real transaction, which MakeTemplate checks.
struct Shape {
    Layout layout;
    size_t pad{0};
    size_t leaf_size{0};
    size_t tx_weight{0};
};

//! The smallest padding whose budget covers the charges of the layout: 50 + WitnessSize(pad) >= charge, by bisection on
//! the padding size (WitnessSize is monotone in it). The node confirms the padding in MakeTemplate.
Shape PlanShape(const Signer& signer, Layout layout)
{
    Shape shape;
    const size_t charge{ChargeOf(layout)};
    Layout probe{layout};
    probe.pad_elements = 0;
    CScript leaf{MakeLeaf(signer, probe)};
    if (VALIDATION_WEIGHT_OFFSET + WitnessSize(probe, 0, leaf.size()) >= charge) {
        shape.layout = probe;
        shape.pad = 0;
        shape.leaf_size = leaf.size();
    } else {
        // One element of slack over the charge bound, as a whole number of pad elements.
        const size_t bound{charge + PAD_ELEMENT};
        layout.pad_elements = (bound + PAD_ELEMENT - 1) / PAD_ELEMENT;
        leaf = MakeLeaf(signer, layout);
        size_t lo{0}, hi{bound};
        while (lo < hi) {
            const size_t mid{lo + (hi - lo) / 2};
            if (VALIDATION_WEIGHT_OFFSET + WitnessSize(layout, mid, leaf.size()) >= charge) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        shape.layout = layout;
        shape.pad = lo;
        shape.leaf_size = leaf.size();
    }
    const CScript spk{CScript() << OP_2 << Bytes(32, 0x00)};
    CMutableTransaction tx{MakeTx(0, spk)};
    tx.vin[0].scriptWitness.stack = MakeStack(shape.layout, Bytes(slhdsa::SIGNATURE_SIZE, 0x01), shape.pad);
    tx.vin[0].scriptWitness.stack.emplace_back(leaf.begin(), leaf.end());
    tx.vin[0].scriptWitness.stack.push_back(Bytes{CONTROL_P2MR});
    shape.tx_weight = static_cast<size_t>(GetTransactionWeight(CTransaction{tx}));
    return shape;
}

//! A verified input template: the shape, the leaf, the output that pays to it, and the signature-bearing witness.
struct Template {
    Shape shape;
    CScript leaf;
    uint256 leaf_hash;
    CScript spk;
    CTxOut spent;
};

//! The template of a shape, with the node's verdict on it: the padding verifies, one byte less does not (unless there is
//! none), and the weight is the weight of the transaction that VerifyScript ran.
Template MakeTemplate(const Signer& signer, const Shape& shape)
{
    Template t;
    t.shape = shape;
    t.leaf = MakeLeaf(signer, shape.layout);
    Assert(t.leaf.size() == shape.leaf_size);
    t.leaf_hash = ComputeTapleafHash(LEAF_VERSION_P2MR, t.leaf);
    t.spk = CScript() << OP_2 << Bytes(t.leaf_hash.begin(), t.leaf_hash.end());
    t.spent = CTxOut{INPUT_AMOUNT, t.spk};
    CMutableTransaction tx{MakeTx(0, t.spk)};
    Bytes slh_sig;
    if (shape.layout.slh_checks > 0) slh_sig = SignInput(signer, tx, t.spent, t.leaf_hash);
    tx = WithWitness(tx, shape.layout, slh_sig, shape.pad, t.leaf);
    Require(tx, t.spent, "padding");
    if (shape.pad > 0) Assert(!Verifies(WithWitness(tx, shape.layout, slh_sig, shape.pad - 1, t.leaf), t.spent));
    Assert(static_cast<size_t>(GetTransactionWeight(CTransaction{tx})) == shape.tx_weight);
    return t;
}

//! Id 0x01 workload for a room: the K with the most checks in that room. Ascending K, the first of the largest count
//! wins. The top rows are printed.
size_t BestSlhChecksPerInput(const Signer& signer, size_t room)
{
    std::vector<std::pair<size_t, size_t>> rows; // checks, K
    for (size_t k = 1; k <= MAX_SLH_SWEEP; ++k) {
        const Shape shape{PlanShape(signer, Layout{.slh_checks = k})};
        const size_t inputs{room / shape.tx_weight};
        rows.emplace_back(inputs * k, k);
    }
    size_t best{1};
    for (size_t k = 2; k <= MAX_SLH_SWEEP; ++k) {
        if (rows[k - 1].first > rows[best - 1].first) best = k;
    }
    std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) { return a.first != b.first ? a.first > b.first : a.second < b.second; });
    tfm::format(std::cout,"  id 0x01 sweep over K=1..%d for room %d: best K=%d (%d checks); top rows (checks, K): ", MAX_SLH_SWEEP, room, best,
                rows.front().first);
    for (size_t i = 0; i < 5; ++i) tfm::format(std::cout,"(%d, %d) ", rows[i].first, rows[i].second);
    tfm::format(std::cout,"\n");
    return best;
}

//! Unknown-key workload for a room: one input with the largest check count T whose transaction fits the room. The weight
//! is monotone in T, so T is found by bisection on the planned weight; T and T + 1 are both checked against the room.
size_t MaxUnknownChecks(const Signer& signer, size_t sig_size, size_t room)
{
    size_t lo{1}, hi{room / 50 + 16};
    while (lo < hi) {
        const size_t mid{lo + (hi - lo + 1) / 2};
        if (PlanShape(signer, Layout{.unknown_checks = mid, .unknown_sig_size = sig_size}).tx_weight <= room) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Assert(PlanShape(signer, Layout{.unknown_checks = lo, .unknown_sig_size = sig_size}).tx_weight <= room);
    Assert(PlanShape(signer, Layout{.unknown_checks = lo + 1, .unknown_sig_size = sig_size}).tx_weight > room);
    return lo;
}

//! A block under construction: groups of inputs of one template each, their transactions and spent outputs, the weight
//! (with the reserve) and the executed checks.
struct Group {
    Template t;
    size_t inputs;
};

struct Block {
    std::vector<Group> groups;
    std::vector<CTransaction> txs;
    std::vector<CTxOut> spent;
    size_t weight{BLOCK_RESERVE_WEIGHT};
    size_t checks{0};
};

//! Appends inputs of the template. Each input has its own outpoint, so its own BIP-341 message and, for id 0x01, its own
//! signature. Returns the weight added.
size_t Add(Block& block, const Signer& signer, const Template& t, size_t inputs, uint64_t& next_index)
{
    for (size_t k = 0; k < inputs; ++k) {
        CMutableTransaction tx{MakeTx(next_index++, t.spk)};
        const Bytes sig{t.shape.layout.slh_checks > 0 ? SignInput(signer, tx, t.spent, t.leaf_hash) : Bytes{}};
        tx = WithWitness(tx, t.shape.layout, sig, t.shape.pad, t.leaf);
        block.txs.emplace_back(tx);
        block.spent.push_back(t.spent);
        block.checks += t.shape.layout.slh_checks + t.shape.layout.unknown_checks;
    }
    block.groups.push_back(Group{t, inputs});
    block.weight += inputs * t.shape.tx_weight;
    return inputs * t.shape.tx_weight;
}

//! The block as the report needs it: each group's leaf, witness and weights, then the totals and the digest. The digest
//! covers every transaction of the block with its witness.
std::string Describe(const std::string& name, const Block& block)
{
    HashWriter hw;
    for (const CTransaction& tx : block.txs) hw << TX_WITH_WITNESS(tx);
    std::string out{tfm::format("%s\n", name)};
    for (const Group& g : block.groups) {
        const Layout& l{g.t.shape.layout};
        const size_t witness{WitnessSize(l, g.t.shape.pad, g.t.leaf.size())};
        std::string leaf;
        if (g.t.leaf.size() <= 1024) {
            leaf = tfm::format("full hex (%d bytes): %s", g.t.leaf.size(), HexStr(g.t.leaf));
        } else {
            std::array<unsigned char, 32> digest;
            CSHA256().Write(g.t.leaf.data(), g.t.leaf.size()).Finalize(digest.data());
            leaf = tfm::format("%d bytes, sha256 %s; generator MakeLeaf(seed 0x33, slh_checks=%d, unknown_checks=%d, pad_elements=%d)",
                               g.t.leaf.size(), HexStr(digest), l.slh_checks, l.unknown_checks, l.pad_elements);
        }
        out += tfm::format("  group: %d inputs of slh_checks=%d unknown_checks=%d (unknown sig %d bytes)\n", g.inputs,
                           l.slh_checks, l.unknown_checks, l.unknown_sig_size);
        out += tfm::format("    leaf: %s\n", leaf);
        out += tfm::format("    witness: [slh_sig %d] [unknown_sig %d] [padding %d bytes in %d elements] [leaf %d] [control 1]\n",
                           l.slh_checks > 0 ? slhdsa::SIGNATURE_SIZE : 0, l.unknown_checks > 0 ? l.unknown_sig_size : 0,
                           g.t.shape.pad, l.pad_elements, g.t.leaf.size());
        out += tfm::format("    serialized witness %d bytes; budget %d; charges %d; tx_weight %d\n", witness,
                           VALIDATION_WEIGHT_OFFSET + witness, ChargeOf(l), g.t.shape.tx_weight);
    }
    out += tfm::format("  inputs=%d executed checks=%d tx_weight(s) as above; block_weight=%d of %d\n", block.txs.size(),
                       block.checks, block.weight, MAX_BLOCK_WEIGHT);
    out += tfm::format("  block sha256d (serialized with witness): %s\n", hw.GetHash().GetHex());
    return out;
}

void RunBlock(benchmark::Bench& bench, const std::string& name, const Block& block)
{
    Assert(block.weight <= MAX_BLOCK_WEIGHT);
    tfm::format(std::cout,"%s", Describe(name, block));

    SignatureCache sigcache{/*max_size_bytes=*/1 << 20};
    // Five cold timed passes of one block; no worker thread: CCheckQueue with zero threads.
    bench.name(name).batch(1).epochs(5).epochIterations(1).warmup(0).run([&] {
        std::vector<PrecomputedTransactionData> txdata(block.txs.size());
        std::vector<CScriptCheck> checks;
        checks.reserve(block.txs.size());
        for (size_t i = 0; i < block.txs.size(); ++i) {
            txdata[i].Init(block.txs[i], {block.spent[i]});
            checks.emplace_back(block.spent[i], block.txs[i], sigcache, /*nInIn=*/0, BLOCK_FLAGS, /*cacheIn=*/false, &txdata[i]);
        }
        CCheckQueue<CScriptCheck> queue{/*batch_size=*/128, /*nThreads=*/0};
        CCheckQueueControl<CScriptCheck> control{queue};
        control.Add(std::move(checks));
        Assert(!control.Complete());
    });
}

} // namespace

// The honest block of A1: 237 one-input two-output payments, witness [SLH-DSA signature, single-key leaf, control].
static void P2MRWorstBlockHonest(benchmark::Bench& bench)
{
    const Signer signer{MakeSigner()};
    const Template t{MakeTemplate(signer, PlanShape(signer, Layout{.slh_checks = 1}))};
    Block block;
    uint64_t index{0};
    Add(block, signer, t, BLOCK_ROOM / t.shape.tx_weight, index);
    RunBlock(bench, "P2MRWorstBlock/honest", block);
}

// (a) The maximum id 0x01 verification workload: the K per input with the most checks per block, filled to the limit.
static void P2MRWorstBlockSlhMax(benchmark::Bench& bench)
{
    const Signer signer{MakeSigner()};
    const size_t k{BestSlhChecksPerInput(signer, BLOCK_ROOM)};
    const Template t{MakeTemplate(signer, PlanShape(signer, Layout{.slh_checks = k}))};
    Block block;
    uint64_t index{0};
    Add(block, signer, t, BLOCK_ROOM / t.shape.tx_weight, index);
    RunBlock(bench, "P2MRWorstBlock/slh_max", block);
}

// (b) The maximum unknown-key workload, A1 witness shape: one input whose check count is the largest that fits.
static void UnknownMax(benchmark::Bench& bench, size_t sig_size, const std::string& name)
{
    const Signer signer{MakeSigner()};
    const size_t checks{MaxUnknownChecks(signer, sig_size, BLOCK_ROOM)};
    const Template t{MakeTemplate(signer, PlanShape(signer, Layout{.unknown_checks = checks, .unknown_sig_size = sig_size}))};
    tfm::format(std::cout,"  boundary: T=%d tx_weight=%d fits the room %d; T+1 does not\n", checks, t.shape.tx_weight, BLOCK_ROOM);
    Block block;
    uint64_t index{0};
    Add(block, signer, t, BLOCK_ROOM / t.shape.tx_weight, index);
    Assert(block.txs.size() == 1);
    RunBlock(bench, name, block);
}
static void P2MRWorstBlockUnknownMax(benchmark::Bench& bench) { UnknownMax(bench, A1_SIG_SIZE, "P2MRWorstBlock/unknown_max_sig16224"); }
static void P2MRWorstBlockUnknownMax1(benchmark::Bench& bench) { UnknownMax(bench, 1, "P2MRWorstBlock/unknown_max_sig1"); }

// (c) The mixed workload: a fraction f of the block weight in id 0x01 inputs (their best K for that room), the rest in one
// unknown-key input with the largest check count that fits the rest.
static void MixedCase(benchmark::Bench& bench, size_t permille, const std::string& name)
{
    const Signer signer{MakeSigner()};
    const size_t slh_room{BLOCK_ROOM * permille / 1000};
    const size_t k{BestSlhChecksPerInput(signer, slh_room)};
    const Template slh{MakeTemplate(signer, PlanShape(signer, Layout{.slh_checks = k}))};
    Block block;
    uint64_t index{0};
    const size_t slh_inputs{slh_room / slh.shape.tx_weight};
    const size_t used{Add(block, signer, slh, slh_inputs, index)};
    const size_t rest{BLOCK_ROOM - used};
    const size_t checks{MaxUnknownChecks(signer, A1_SIG_SIZE, rest)};
    const Template unknown{MakeTemplate(signer, PlanShape(signer, Layout{.unknown_checks = checks, .unknown_sig_size = A1_SIG_SIZE}))};
    tfm::format(std::cout,"  mixed f=%d/1000: id 0x01 room %d, unknown room %d, unknown T=%d (tx_weight %d)\n", permille, slh_room, rest,
                checks, unknown.shape.tx_weight);
    Add(block, signer, unknown, 1, index);
    RunBlock(bench, name, block);
}
static void P2MRWorstBlockMixed25(benchmark::Bench& bench) { MixedCase(bench, 250, "P2MRWorstBlock/mixed_f25"); }
static void P2MRWorstBlockMixed50(benchmark::Bench& bench) { MixedCase(bench, 500, "P2MRWorstBlock/mixed_f50"); }
static void P2MRWorstBlockMixed75(benchmark::Bench& bench) { MixedCase(bench, 750, "P2MRWorstBlock/mixed_f75"); }
static void P2MRWorstBlockMixed10(benchmark::Bench& bench) { MixedCase(bench, 100, "P2MRWorstBlock/mixed_f10"); }
static void P2MRWorstBlockMixed90(benchmark::Bench& bench) { MixedCase(bench, 900, "P2MRWorstBlock/mixed_f90"); }
static void P2MRWorstBlockMixed97(benchmark::Bench& bench) { MixedCase(bench, 970, "P2MRWorstBlock/mixed_f97"); }

BENCHMARK(P2MRWorstBlockHonest);
BENCHMARK(P2MRWorstBlockSlhMax);
BENCHMARK(P2MRWorstBlockUnknownMax);
BENCHMARK(P2MRWorstBlockUnknownMax1);
BENCHMARK(P2MRWorstBlockMixed10);
BENCHMARK(P2MRWorstBlockMixed97);
BENCHMARK(P2MRWorstBlockMixed25);
BENCHMARK(P2MRWorstBlockMixed50);
BENCHMARK(P2MRWorstBlockMixed75);
BENCHMARK(P2MRWorstBlockMixed90);

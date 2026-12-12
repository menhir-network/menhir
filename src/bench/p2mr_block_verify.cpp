// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Script checks of one block filled to MAX_BLOCK_WEIGHT with single-key P2MR spends (MNH-3). Each spend has one input,
// witness [SLH-DSA-SHA2-192s signature, single-key leaf, control block], and is verified the way ConnectBlock does it:
// per-transaction BIP-341 precomputation with the spent outputs, then CScriptCheck jobs on a CCheckQueue with the worker
// count of the default -par setting (GetNumCores() - 1, clamped as in ChainstateManager).

#include <bench/bench.h>
#include <checkqueue.h>
#include <coins.h>
#include <common/system.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <crypto/slhdsa.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sigcache.h>
#include <script/verify_flags.h>
#include <uint256.h>
#include <util/check.h>
#include <validation.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

constexpr CAmount SPEND_AMOUNT{100'000};
constexpr unsigned char LEAF_VERSION_P2MR{0xc0};
constexpr unsigned char CONTROL_P2MR{0xc1};
//! Weight kept free for the coinbase transaction when the block is filled.
constexpr size_t COINBASE_WEIGHT_RESERVE{4'000};
constexpr script_verify_flags BLOCK_FLAGS{MANDATORY_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR};

struct Fixture {
    std::vector<CTransaction> txs; //!< one spend each, witness set
    std::vector<CTxOut> spent;     //!< spent[i]: the P2MR output that txs[i] spends
};

//! The single-key leaf of one deterministic key, and the P2MR output that pays to it.
struct SingleKey {
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
    CScript leaf;
    uint256 leaf_hash;
    CScript spk;
};

SingleKey MakeSingleKey()
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    seed.fill(0x11);
    SingleKey key;
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    slhdsa::KeyGen(seed, key.sk, pk);
    Bytes pubkey{0x01};
    pubkey.insert(pubkey.end(), pk.begin(), pk.end());
    key.leaf = CScript() << pubkey << OP_CHECKSIG;
    key.leaf_hash = ComputeTapleafHash(LEAF_VERSION_P2MR, key.leaf);
    key.spk = CScript() << OP_2 << Bytes(key.leaf_hash.begin(), key.leaf_hash.end());
    return key;
}

//! Spend i: one input of a P2MR output, one output. Signed with SIGHASH_DEFAULT over the BIP-341 message of input 0.
CMutableTransaction MakeSpend(const SingleKey& key, uint64_t i, CTxOut& spent)
{
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(COutPoint(Txid::FromUint256((HashWriter{} << i).GetSHA256()), 0));
    tx.vout.emplace_back(SPEND_AMOUNT - 1'000, CScript() << OP_TRUE);
    spent = CTxOut{SPEND_AMOUNT, key.spk};
    return tx;
}

Fixture BuildFixture(const SingleKey& key, size_t count)
{
    Fixture fixture;
    for (uint64_t i = 0; i < count; ++i) {
        CTxOut spent;
        CMutableTransaction tx{MakeSpend(key, i, spent)};

        // Message of input 0: the precomputation is forced because the witness is not set yet.
        PrecomputedTransactionData txdata;
        txdata.Init(CTransaction{tx}, {spent}, /*force=*/true);
        ScriptExecutionData execdata;
        execdata.m_tapleaf_hash = key.leaf_hash;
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
        Assert(slhdsa::Sign(message, {}, key.sk, {}, sig));
        tx.vin[0].scriptWitness.stack = {Bytes(sig.begin(), sig.end()), Bytes(key.leaf.begin(), key.leaf.end()), Bytes{CONTROL_P2MR}};

        fixture.txs.emplace_back(tx);
        fixture.spent.push_back(spent);
    }
    return fixture;
}

} // namespace

static void P2MRBlockVerify(benchmark::Bench& bench)
{
    const SingleKey key{MakeSingleKey()};

    // Weight of one spend, measured on a real one, then as many spends as fit next to the header and the coinbase.
    const Fixture probe{BuildFixture(key, 1)};
    const auto spend_weight{static_cast<size_t>(GetTransactionWeight(probe.txs[0]))};
    const size_t count{(MAX_BLOCK_WEIGHT - 4 * 80 - COINBASE_WEIGHT_RESERVE) / spend_weight};
    const Fixture fixture{BuildFixture(key, count)};
    size_t block_weight{4 * 80 + COINBASE_WEIGHT_RESERVE};
    for (const CTransaction& tx : fixture.txs) block_weight += static_cast<size_t>(GetTransactionWeight(tx));
    Assert(block_weight <= MAX_BLOCK_WEIGHT);

    const int threads{std::clamp(GetNumCores() - 1, 0, MAX_SCRIPTCHECK_THREADS)};
    CCheckQueue<CScriptCheck> queue{/*batch_size=*/128, threads};
    SignatureCache sigcache{/*max_size_bytes=*/1 << 20};

    // One iteration is one block: ns/op is the time per input (batch = inputs in the block).
    bench.name("P2MRBlockVerify inputs=" + std::to_string(count) + " threads=" + std::to_string(threads))
        .batch(count)
        .minEpochIterations(1195)
        .run([&] {
        // Per-transaction precomputation, as ConnectBlock does it: the witness and the prevout make it BIP-341 ready.
        std::vector<PrecomputedTransactionData> txdata(fixture.txs.size());
        std::vector<CScriptCheck> checks;
        checks.reserve(fixture.txs.size());
        for (size_t i = 0; i < fixture.txs.size(); ++i) {
            txdata[i].Init(fixture.txs[i], {fixture.spent[i]});
            checks.emplace_back(fixture.spent[i], fixture.txs[i], sigcache, /*nInIn=*/0, BLOCK_FLAGS, /*cacheIn=*/false, &txdata[i]);
        }
        CCheckQueueControl<CScriptCheck> control{queue};
        control.Add(std::move(checks));
        Assert(!control.Complete());
    });
}

BENCHMARK(P2MRBlockVerify);

// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Generates the seed corpora of the MNH-21 fuzz targets, in each target's documented input
// layout (see the header comments of src/test/fuzz/p2mr_script.cpp, p2mr_sighash.cpp,
// slhdsa_verify.cpp and p2mr_pqonly_outputs.cpp; the transaction and block seeds are raw
// serialized transactions and blocks with P2MR spends). Every signature is produced by the
// in-tree primitive with deterministic keys and the deterministic signing mode, so the output
// files are reproducible byte for byte.
//
// Usage: gen_mnh_fuzz_seeds <corpus-root>   (writes <corpus-root>/<target>/<seed>.bin)

#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <crypto/slhdsa.h>
#include <hash.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/slhdsa_tuple.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/chaintype.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <span>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;
namespace fs = std::filesystem;

constexpr CAmount SPEND_AMOUNT{1000};
constexpr unsigned char ALG_SLHDSA{0x01};
constexpr unsigned char LEAF_VERSION_P2MR{0xc0};
constexpr unsigned char CONTROL_P2MR{0xc1}; // leaf version | 1, single-leaf tree

fs::path g_root;

void WriteFile(const std::string& target, const std::string& name, const Bytes& data)
{
    const fs::path dir{g_root / target};
    fs::create_directories(dir);
    const fs::path path{dir / name};
    std::ofstream f{path, std::ios::binary | std::ios::trunc};
    if (!f) {
        std::cerr << "cannot write " << path << '\n';
        std::exit(1);
    }
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!f) {
        std::cerr << "short write on " << path << '\n';
        std::exit(1);
    }
    std::cout << target << '/' << name << ' ' << data.size() << " bytes\n";
}

struct TestKey {
    std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> pk;
};

TestKey MakeKey(uint8_t tag)
{
    std::array<uint8_t, slhdsa::SEED_SIZE> seed{};
    seed.fill(tag);
    TestKey key;
    slhdsa::KeyGen(seed, key.sk, key.pk);
    return key;
}

Bytes SlhPubkey(const TestKey& key)
{
    Bytes pubkey{ALG_SLHDSA};
    pubkey.insert(pubkey.end(), key.pk.begin(), key.pk.end());
    return pubkey;
}

CScript SingleKeyLeaf(const TestKey& key)
{
    return CScript() << SlhPubkey(key) << OP_CHECKSIG;
}

uint256 LeafHash(const CScript& leaf, unsigned char leaf_version = LEAF_VERSION_P2MR)
{
    return ComputeTapleafHash(leaf_version, leaf);
}

uint256 TagHash(uint8_t tag)
{
    uint256 hash;
    std::fill(hash.begin(), hash.end(), tag);
    return hash;
}

CMutableTransaction SpendTx(uint8_t tag)
{
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(COutPoint(Txid::FromUint256(TagHash(tag)), 0));
    tx.vout.emplace_back(SPEND_AMOUNT - 100, CScript() << OP_TRUE);
    return tx;
}

uint256 SpendMessage(const CTransaction& tx, const CScript& spk, const uint256& leaf_hash, uint8_t hash_type)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {CTxOut(SPEND_AMOUNT, spk)}, /*force=*/true);
    ScriptExecutionData execdata;
    execdata.m_tapleaf_hash = leaf_hash;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    execdata.m_codeseparator_pos_init = true;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    uint256 msg;
    if (!SignatureHashSchnorr(msg, execdata, tx, 0, hash_type, SigVersion::TAPSCRIPT, txdata,
                              MissingDataBehavior::FAIL)) {
        std::cerr << "SignatureHashSchnorr failed\n";
        std::exit(1);
    }
    return msg;
}

Bytes SlhSign(const TestKey& key, const uint256& msg, uint8_t hash_type)
{
    const Bytes message(msg.begin(), msg.end());
    std::array<uint8_t, slhdsa::SIGNATURE_SIZE> sig;
    const std::span<const uint8_t> no_addrnd{};
    if (!slhdsa::Sign(message, {}, key.sk, no_addrnd, sig)) {
        std::cerr << "slhdsa::Sign failed\n";
        std::exit(1);
    }
    Bytes out(sig.begin(), sig.end());
    if (hash_type != SIGHASH_DEFAULT) out.push_back(hash_type);
    return out;
}

// ---------------------------------------------------------------- p2mr_script

//! Header of the p2mr_script layout: mode, leaf version, node count, key seed (72 bytes).
Bytes P2mrScriptHeader(uint8_t mode, uint8_t leaf_version, uint8_t node_count, uint8_t key_tag)
{
    Bytes out{mode, leaf_version, node_count};
    out.insert(out.end(), 72, key_tag);
    return out;
}

void GenP2mrScript(const TestKey& key)
{
    // Valid single-key spend, SIGHASH_DEFAULT, single-leaf tree (m = 0). All fields after the
    // header take their defaults: no annex, template leaf, no extra items, derived signature.
    WriteFile("p2mr_script", "valid-single-key.bin", P2mrScriptHeader(0x00, LEAF_VERSION_P2MR, 0, 0x11));

    // Valid spend with an explicit SIGHASH_ALL byte: no extra items, mutation 1, hash type 0x01.
    Bytes hash_type_all{P2mrScriptHeader(0x00, LEAF_VERSION_P2MR, 0, 0x11)};
    hash_type_all.insert(hash_type_all.end(), {0x00, 0x01, 0x01});
    WriteFile("p2mr_script", "valid-hash-type-all.bin", hash_type_all);

    // Valid spends with each other allowed hash type appended (mutation 1): the derived signature is over
    // that hash type, so the 16,225-byte known-key check passes and the appended-byte assertion of
    // p2mr_script sees 0x02, 0x03, 0x81, 0x82 and 0x83 as successful spends (MNH-21 r2, F1).
    for (const uint8_t hash_type : {uint8_t{0x02}, uint8_t{0x03}, uint8_t{0x81}, uint8_t{0x82}, uint8_t{0x83}}) {
        Bytes spend{P2mrScriptHeader(0x00, LEAF_VERSION_P2MR, 0, 0x11)};
        spend.insert(spend.end(), {0x00, 0x01, hash_type});
        WriteFile("p2mr_script", strprintf("valid-hash-type-%02x.bin", static_cast<unsigned>(hash_type)), spend);
    }

    // The explicit 0x00 hash type byte must fail for a known SLH-DSA key (mutation row 2).
    Bytes hash_type_00{P2mrScriptHeader(0x00, LEAF_VERSION_P2MR, 0, 0x11)};
    hash_type_00.insert(hash_type_00.end(), {0x00, 0x01, 0x00});
    WriteFile("p2mr_script", "hash-type-00.bin", hash_type_00);

    // A derived signature with one byte flipped at position 100: rejected.
    Bytes flipped{P2mrScriptHeader(0x00, LEAF_VERSION_P2MR, 0, 0x11)};
    flipped.insert(flipped.end(), {0x00, 0x02, 0x00, 0x64});
    WriteFile("p2mr_script", "invalid-flipped-sig.bin", flipped);

    // Control blocks at the bound and past it. The node bytes are omitted (zero-padded by the
    // target) and every later field takes its default: template leaf, derived valid signature.
    WriteFile("p2mr_script", "control-128-nodes.bin", P2mrScriptHeader(0x00, LEAF_VERSION_P2MR, 128, 0x11));
    WriteFile("p2mr_script", "control-129-nodes.bin", P2mrScriptHeader(0x00, LEAF_VERSION_P2MR, 129, 0x11));

    // Annex present and dropped: valid spend.
    Bytes annex{P2mrScriptHeader(0x04, LEAF_VERSION_P2MR, 0, 0x11)};
    annex.insert(annex.end(), {0x03, 0x50, 0x01, 0x02, 0x00});
    WriteFile("p2mr_script", "annex-present.bin", annex);

    // Annex whose first byte is not the annex tag: it stays and is taken as the control block
    // (34 bytes: a malformed control block size).
    Bytes not_annex{P2mrScriptHeader(0x04, LEAF_VERSION_P2MR, 0, 0x11)};
    not_annex.push_back(34);
    not_annex.insert(not_annex.end(), 34, 0x51);
    WriteFile("p2mr_script", "annex-not-annex-wrong-control.bin", not_annex);

    // Unknown leaf version 0xc2: success by consensus, the script is not run.
    WriteFile("p2mr_script", "unknown-leaf-version.bin", P2mrScriptHeader(0x00, 0xc2, 0, 0x11));

    // Unknown key type (id 0x02): non-empty signature succeeds by consensus (upgradable).
    Bytes unknown_key{P2mrScriptHeader(0x01 | 0x02, LEAF_VERSION_P2MR, 0, 0x11)};
    Bytes leaf;
    Bytes unknown_pubkey(33, 0x22);
    unknown_pubkey[0] = 0x02;
    const CScript unknown_leaf{CScript() << unknown_pubkey << OP_CHECKSIG};
    leaf.assign(unknown_leaf.begin(), unknown_leaf.end());
    unknown_key.insert(unknown_key.end(), {0x00, static_cast<uint8_t>(leaf.size())});
    unknown_key.insert(unknown_key.end(), leaf.begin(), leaf.end());
    unknown_key.push_back(0x00); // no extra stack items
    unknown_key.insert(unknown_key.end(), {static_cast<uint8_t>(slhdsa::SIGNATURE_SIZE >> 8),
                                           static_cast<uint8_t>(slhdsa::SIGNATURE_SIZE & 0xff)});
    unknown_key.insert(unknown_key.end(), slhdsa::SIGNATURE_SIZE, 0x11);
    WriteFile("p2mr_script", "unknown-key-type.bin", unknown_key);

    // Leaf with no signature check (OP_TRUE): success by consensus.
    Bytes no_check{P2mrScriptHeader(0x01 | 0x02, LEAF_VERSION_P2MR, 0, 0x11)};
    no_check.insert(no_check.end(), {0x00, 0x01, 0x51, 0x00, 0x00, 0x00});
    WriteFile("p2mr_script", "no-sig-check-leaf.bin", no_check);

    // Control bit 0 clear: SCRIPT_ERR_P2MR_CONTROL_BIT.
    WriteFile("p2mr_script", "control-bit-clear.bin", P2mrScriptHeader(0x10, LEAF_VERSION_P2MR, 0, 0x11));

    // Raw root that does not match the computed one: SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH.
    Bytes raw_root{P2mrScriptHeader(0x08, LEAF_VERSION_P2MR, 0, 0x11)};
    raw_root.push_back(0x00); // no extra stack items
    raw_root.insert(raw_root.end(), 32, 0x00);
    raw_root.push_back(0x00); // derived signature, mutation 0
    WriteFile("p2mr_script", "raw-root-mismatch.bin", raw_root);

    // Out-of-set hash type 0x04 (mutation 1): the target signs the DEFAULT message and appends
    // the byte, so the interpreter sees exactly one difference and must reject the hash type.
    Bytes hash_type_04{P2mrScriptHeader(0x00, LEAF_VERSION_P2MR, 0, 0x11)};
    hash_type_04.insert(hash_type_04.end(), {0x00, 0x01, 0x04});
    WriteFile("p2mr_script", "hash-type-04.bin", hash_type_04);

    // Two extra witness items under the signature: the parsing path of the extra stack items
    // (the spend itself fails the stack size check of the template leaf).
    Bytes extra_items{P2mrScriptHeader(0x00, LEAF_VERSION_P2MR, 0, 0x11)};
    extra_items.insert(extra_items.end(), {0x02, 0x00, 0x02, 0xaa, 0xbb, 0x00, 0x01, 0xcc});
    extra_items.push_back(0x00); // derived signature, mutation 0
    WriteFile("p2mr_script", "extra-witness-items.bin", extra_items);

    // Derived signature truncated to 4096 bytes (mutation 3): SCRIPT_ERR_SLHDSA_SIG_SIZE.
    Bytes sig_trunc{P2mrScriptHeader(0x00, LEAF_VERSION_P2MR, 0, 0x11)};
    sig_trunc.insert(sig_trunc.end(), {0x00, 0x03, 0x10, 0x00});
    WriteFile("p2mr_script", "sig-truncated.bin", sig_trunc);

    // Empty signature (mutation 4): fails like any missing signature.
    Bytes sig_empty{P2mrScriptHeader(0x00, LEAF_VERSION_P2MR, 0, 0x11)};
    sig_empty.insert(sig_empty.end(), {0x00, 0x04});
    WriteFile("p2mr_script", "sig-empty.bin", sig_empty);

    // Mutation 1 with the input ending right after the mutation byte: the hash type field is
    // empty and the ternary falls back to SIGHASH_ALL.
    Bytes hash_type_missing{P2mrScriptHeader(0x00, LEAF_VERSION_P2MR, 0, 0x11)};
    hash_type_missing.insert(hash_type_missing.end(), {0x00, 0x01});
    WriteFile("p2mr_script", "hash-type-field-empty.bin", hash_type_missing);

    // Truncated inputs: the take() defaults of every field past the cut.
    // The header plus mutation byte 0 (76 bytes): the 76-byte cut stays inside the input. The header
    // alone is 75 bytes, and the cut read one byte past the end of it under ASan.
    Bytes full{P2mrScriptHeader(0x00, LEAF_VERSION_P2MR, 0, 0x11)};
    full.push_back(0x00);
    for (const size_t len : {size_t{1}, size_t{40}, size_t{76}}) {
        WriteFile("p2mr_script", strprintf("truncated-%u.bin", len), Bytes(full.begin(), full.begin() + len));
    }

    // A two-leaf tree through the raw-leaf path is covered by the campaign; the two_of_two
    // template needs two signatures and is left to derived mutation by the fuzzer.
    (void)key;
}

// ---------------------------------------------------------------- p2mr_sighash

//! p2mr_sighash layout with one input and a configurable output count and spent script.
Bytes SighashInput(uint8_t hash_type, uint8_t num_out_selector, uint8_t spent_selector,
                   bool annex, uint32_t codeseparator)
{
    Bytes out{hash_type, 0x00};                 // hash type, input selector
    out.insert(out.end(), {0x02, 0x00, 0x00, 0x00}); // version 2 (little endian)
    out.insert(out.end(), {0x01, 0x00, 0x00, 0x00}); // locktime 1
    out.push_back(0x00);                        // input count: 1 + 0 % 4 = 1
    out.insert(out.end(), 32, 0x61);            // txid
    out.insert(out.end(), {0x00, 0x00, 0x00, 0x00}); // vout 0
    out.insert(out.end(), {0xff, 0xff, 0xff, 0xff}); // sequence
    out.push_back(num_out_selector);
    for (unsigned i = 0; i < num_out_selector % 4; ++i) {
        out.insert(out.end(), {0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); // value 1000
        out.push_back(0x01);                    // script length 1
        out.push_back(0x51);                    // OP_TRUE
    }
    out.insert(out.end(), {0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); // spent value 1000
    out.push_back(spent_selector);
    if (spent_selector <= 1) {
        out.insert(out.end(), 32, 0x62); // 32-byte program
    } else {
        out.push_back(0x00); // raw, empty script
    }
    out.push_back(LEAF_VERSION_P2MR);
    out.push_back(0x02); // leaf length 2
    out.push_back(0x51); // OP_TRUE
    out.push_back(0xac); // OP_CHECKSIG (never executed; only hashed)
    if (annex) {
        out.insert(out.end(), {0x01, 0x03, 0x50, 0x01, 0x02});
    } else {
        out.push_back(0x00);
    }
    out.insert(out.end(), {static_cast<uint8_t>(codeseparator & 0xff),
                           static_cast<uint8_t>((codeseparator >> 8) & 0xff),
                           static_cast<uint8_t>((codeseparator >> 16) & 0xff),
                           static_cast<uint8_t>((codeseparator >> 24) & 0xff)});
    return out;
}

void GenP2mrSighash()
{
    WriteFile("p2mr_sighash", "valid-default.bin", SighashInput(0x00, 0x01, 0x00, false, 0xffffffff));
    WriteFile("p2mr_sighash", "valid-all-anyonecanpay.bin", SighashInput(0x81, 0x01, 0x01, false, 0xffffffff));
    WriteFile("p2mr_sighash", "valid-single.bin", SighashInput(0x03, 0x01, 0x00, false, 0xffffffff));
    WriteFile("p2mr_sighash", "annex-codeseparator.bin", SighashInput(0x01, 0x01, 0x00, true, 0x00000000));
    // Invalid hash types: rejected through the public error path (mutation row 3).
    WriteFile("p2mr_sighash", "invalid-hash-type-04.bin", SighashInput(0x04, 0x01, 0x00, false, 0xffffffff));
    WriteFile("p2mr_sighash", "invalid-hash-type-ff.bin", SighashInput(0xff, 0x01, 0x00, false, 0xffffffff));
    // SIGHASH_SINGLE with no output at the input's index: rejected.
    WriteFile("p2mr_sighash", "single-no-output.bin", SighashInput(0x03, 0x00, 0x00, false, 0xffffffff));
    // Spent output with a raw (non-P2MR-template) script: the raw branch of the spent selector.
    WriteFile("p2mr_sighash", "raw-spent-script.bin", SighashInput(0x00, 0x01, 0x02, false, 0xffffffff));
    // Empty input: re-runs the fixed known-answer vector (the framework resets the profile
    // counters after .init, so the .init run is invisible to coverage).
    WriteFile("p2mr_sighash", "empty.bin", {});
    // Truncated inputs: the take() defaults of every field past the cut.
    const Bytes full{SighashInput(0x00, 0x01, 0x00, false, 0xffffffff)};
    for (const size_t len : {size_t{1}, size_t{20}, size_t{45}, size_t{60}}) {
        WriteFile("p2mr_sighash", strprintf("truncated-%u.bin", len), Bytes(full.begin(), full.begin() + len));
    }
}

// ---------------------------------------------------------------- slhdsa_verify

Bytes TupleFuzzInput(uint8_t mode, uint8_t key_tag, std::span<const uint8_t> ctx,
                     std::span<const uint8_t> msg, uint8_t mutation, std::span<const uint8_t> args)
{
    Bytes out{mode};
    out.insert(out.end(), 72, key_tag);
    out.push_back(static_cast<uint8_t>(ctx.size()));
    out.insert(out.end(), ctx.begin(), ctx.end());
    out.push_back(static_cast<uint8_t>(msg.size() >> 8));
    out.push_back(static_cast<uint8_t>(msg.size() & 0xff));
    out.insert(out.end(), msg.begin(), msg.end());
    out.push_back(mutation);
    out.insert(out.end(), args.begin(), args.end());
    return out;
}

void GenSlhdsaVerify()
{
    const std::string msg_text{"slhdsa_verify seed"};
    const Bytes msg{msg_text.begin(), msg_text.end()};
    const std::string ctx_text{"menhir"};
    const Bytes ctx{ctx_text.begin(), ctx_text.end()};

    WriteFile("slhdsa_verify", "derived-valid.bin", TupleFuzzInput(1, 0x11, ctx, msg, 0, {}));
    WriteFile("slhdsa_verify", "derived-flipped.bin", TupleFuzzInput(1, 0x11, ctx, msg, 1, Bytes{0x20, 0x00}));
    WriteFile("slhdsa_verify", "derived-truncated.bin", TupleFuzzInput(1, 0x11, ctx, msg, 2, Bytes{0x01, 0x00}));
    WriteFile("slhdsa_verify", "derived-hash-type.bin", TupleFuzzInput(1, 0x11, ctx, msg, 3, Bytes{0x01}));
    WriteFile("slhdsa_verify", "derived-pk-flipped.bin", TupleFuzzInput(1, 0x11, ctx, msg, 4, Bytes{0x00, 0x05}));

    Bytes ctx_255(255);
    for (size_t i = 0; i < ctx_255.size(); ++i) ctx_255[i] = static_cast<uint8_t>(i * 7 + 3);
    WriteFile("slhdsa_verify", "context-255.bin", TupleFuzzInput(1, 0x11, ctx_255, msg, 0, {}));

    // Literal tuples: the concrete encoding of a valid and of a rejected verification, behind a
    // literal-mode byte (mode % 6 == 0).
    const auto valid{slhdsa_tuple::Expand(TupleFuzzInput(1, 0x11, ctx, msg, 0, {}))};
    Bytes literal_valid{0x00};
    const Bytes encoded{slhdsa_tuple::Encode(valid.tuple)};
    literal_valid.insert(literal_valid.end(), encoded.begin(), encoded.end());
    WriteFile("slhdsa_verify", "literal-valid.bin", literal_valid);

    auto flipped_tuple{valid.tuple};
    flipped_tuple.sig[flipped_tuple.sig.size() / 2] ^= 0xff;
    Bytes literal_reject{0x00};
    const Bytes encoded_reject{slhdsa_tuple::Encode(flipped_tuple)};
    literal_reject.insert(literal_reject.end(), encoded_reject.begin(), encoded_reject.end());
    WriteFile("slhdsa_verify", "literal-reject.bin", literal_reject);
}

// ---------------------------------------------------------------- p2mr_pqonly_outputs

Bytes PqOnlyInput(uint8_t coinbase, uint8_t chain_param, const std::vector<Bytes>& scripts)
{
    Bytes out{coinbase, chain_param, static_cast<uint8_t>(scripts.size())};
    for (const Bytes& script : scripts) {
        out.insert(out.end(), {0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); // value 1000
        out.push_back(static_cast<uint8_t>(script.size() >> 8));
        out.push_back(static_cast<uint8_t>(script.size() & 0xff));
        out.insert(out.end(), script.begin(), script.end());
    }
    return out;
}

void GenPqOnlyOutputs(const TestKey& key)
{
    Bytes p2mr_script{0x52, 0x20};
    p2mr_script.insert(p2mr_script.end(), key.pk.begin(), key.pk.begin() + 32);
    const Bytes op_return{0x6a, 0x04, 0x4d, 0x4e, 0x48, 0x32};
    Bytes p2wpkh{0x00, 0x14};
    p2wpkh.insert(p2wpkh.end(), 20, 0x33);
    Bytes witness_v3{0x53, 0x20};
    witness_v3.insert(witness_v3.end(), 32, 0x44);

    WriteFile("p2mr_pqonly_outputs", "valid-p2mr-only.bin", PqOnlyInput(0, 1, {p2mr_script}));
    WriteFile("p2mr_pqonly_outputs", "valid-p2mr-op-return.bin", PqOnlyInput(0, 1, {p2mr_script, op_return}));
    WriteFile("p2mr_pqonly_outputs", "coinbase-p2mr.bin", PqOnlyInput(1, 1, {p2mr_script}));
    WriteFile("p2mr_pqonly_outputs", "invalid-p2wpkh.bin", PqOnlyInput(0, 1, {p2wpkh}));
    // A witness v3 program: the predicate must not accept it (mutation row 6).
    WriteFile("p2mr_pqonly_outputs", "invalid-witness-v3.bin", PqOnlyInput(0, 1, {witness_v3}));
    WriteFile("p2mr_pqonly_outputs", "invalid-empty-script.bin", PqOnlyInput(0, 1, {{}}));
    // Without the chain parameter the rule is a no-op.
    WriteFile("p2mr_pqonly_outputs", "no-param-p2wpkh.bin", PqOnlyInput(0, 0, {p2wpkh}));
    // A 34-byte script with OP_2 but a push byte other than 0x20: not a P2MR output; the
    // documented-pattern matcher takes its script[1] == 0x20 false side on it.
    Bytes wrong_push{0x52, 0x21};
    wrong_push.insert(wrong_push.end(), 32, 0x55);
    WriteFile("p2mr_pqonly_outputs", "invalid-p2mr-wrong-push.bin", PqOnlyInput(0, 1, {wrong_push}));
}

// ---------------------------------------------------------------- transaction and block

//! A P2MR spend with a real signature and a control block of 1 + 32*m bytes (zero path nodes).
CMutableTransaction P2mrSpend(const TestKey& key, size_t path_nodes, uint8_t hash_type, uint8_t tx_tag)
{
    const CScript leaf{SingleKeyLeaf(key)};
    Bytes control{CONTROL_P2MR};
    control.insert(control.end(), 32 * path_nodes, 0x00);
    uint256 root{LeafHash(leaf)};
    for (size_t i = 0; i < path_nodes; ++i) {
        root = ComputeTapbranchHash(root, std::span<const uint8_t>{control}.subspan(1 + 32 * i, 32));
    }
    const CScript spk{CScript() << OP_2 << Bytes(root.begin(), root.end())};

    CMutableTransaction tx{SpendTx(tx_tag)};
    const uint256 msg{SpendMessage(CTransaction{tx}, spk, LeafHash(leaf), hash_type)};
    std::vector<Bytes> stack{SlhSign(key, msg, hash_type), Bytes(leaf.begin(), leaf.end()), control};
    CScriptWitness witness;
    witness.stack = std::move(stack);
    tx.vin[0].scriptWitness = witness;
    return tx;
}

Bytes SerializeTx(const CMutableTransaction& tx)
{
    DataStream ss{};
    ss << TX_WITH_WITNESS(CTransaction{tx});
    Bytes out(ss.size());
    std::memcpy(out.data(), ss.data(), ss.size());
    return out;
}

CBlock MakeBlock(const CMutableTransaction& spend, const TestKey& key)
{
    CBlock block;
    block.nVersion = 1;
    block.nTime = 1764000000;
    block.nBits = 0x207fffff; // regtest proof-of-work limit

    CMutableTransaction coinbase;
    coinbase.version = 2;
    coinbase.vin.emplace_back();
    coinbase.vin[0].scriptSig = CScript() << OP_1 << OP_1; // coinbase scriptSig: 2 to 100 bytes
    Bytes p2mr_out{0x52, 0x20};
    p2mr_out.insert(p2mr_out.end(), key.pk.begin(), key.pk.begin() + 32);
    coinbase.vout.emplace_back(50 * COIN, CScript(p2mr_out.begin(), p2mr_out.end()));

    block.vtx.push_back(std::make_shared<CTransaction>(coinbase));
    block.vtx.push_back(std::make_shared<CTransaction>(spend));
    block.hashMerkleRoot = BlockMerkleRoot(block);

    SelectParams(ChainType::REGTEST); // the chain the block fuzz target selects
    while (!CheckProofOfWork(block.GetHash(), block.nBits, Params().GetConsensus())) ++block.nNonce;
    return block;
}

Bytes SerializeBlock(const CBlock& block)
{
    DataStream ss{};
    ss << TX_WITH_WITNESS(block);
    Bytes out(ss.size());
    std::memcpy(out.data(), ss.data(), ss.size());
    return out;
}

void GenTransactionAndBlock(const TestKey& key)
{
    // Full 16,224-byte signature, control block of 1 node (33 bytes).
    const CMutableTransaction spend_1{P2mrSpend(key, 1, SIGHASH_DEFAULT, 0x71)};
    WriteFile("transaction", "p2mr-spend-1-node.bin", SerializeTx(spend_1));
    // Full signature with a hash type byte (16,225), control block of 128 nodes (4,097 bytes).
    const CMutableTransaction spend_128{P2mrSpend(key, 128, SIGHASH_ALL, 0x72)};
    WriteFile("transaction", "p2mr-spend-128-nodes.bin", SerializeTx(spend_128));

    WriteFile("block", "p2mr-block-1-node.bin", SerializeBlock(MakeBlock(spend_1, key)));
    WriteFile("block", "p2mr-block-128-nodes.bin", SerializeBlock(MakeBlock(spend_128, key)));
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2) {
        std::cerr << "usage: " << argv[0] << " <corpus-root>\n";
        return 2;
    }
    g_root = argv[1];

    const TestKey key{MakeKey(0x11)};
    GenP2mrScript(key);
    GenP2mrSighash();
    GenSlhdsaVerify();
    GenPqOnlyOutputs(key);
    GenTransactionAndBlock(key);
    return 0;
}

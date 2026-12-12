// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// MNH-8.2 (ADR 0015): the hardened-only derivation and the BIP-39 encoding of the entropy. The vectors come from
// contrib/menhir/hd_derive.py, which shares no code with the node; every case is checked node by node.

#include <addresstype.h>
#include <base58.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <crypto/sha256.h>
#include <crypto/slhdsa.h>
#include <hash.h>
#include <key_io.h>
#include <pubkey.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/mnh_hd.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <support/allocators/secure.h>
#include <test/data/mnh_hd_vectors.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <wallet/bip39.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

std::string Hex(std::span<const unsigned char> bytes) { return HexStr(bytes); }

/** The path text "1024h/0h/0h/0h/0h" as logical indices (the hardened bit is added by Child). */
std::vector<uint32_t> PathIndices(const std::string& text)
{
    std::vector<uint32_t> out;
    size_t start{0};
    while (start <= text.size()) {
        size_t end{text.find('/', start)};
        if (end == std::string::npos) end = text.size();
        const std::string step{text.substr(start, end - start)};
        BOOST_REQUIRE(!step.empty() && step.back() == 'h');
        const std::string digits{step.substr(0, step.size() - 1)};
        uint32_t index{0};
        const auto [ptr, ec]{std::from_chars(digits.data(), digits.data() + digits.size(), index)};
        BOOST_REQUIRE(ec == std::errc{} && ptr == digits.data() + digits.size());
        out.push_back(index);
        start = end + 1;
    }
    return out;
}

std::array<unsigned char, 32> Bytes32(const std::string& hex)
{
    const auto v{ParseHex(hex)};
    BOOST_REQUIRE_EQUAL(v.size(), 32U);
    std::array<unsigned char, 32> out;
    std::copy(v.begin(), v.end(), out.begin());
    return out;
}

UniValue ReadVectors()
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::mnh_hd_vectors));
    return data;
}

std::string Str(const SecureString& text) { return {text.begin(), text.end()}; }

/** A ranged key expression on mnhregtest (coin 1h), the one-key mr() of the receive vectors. */
std::string RangedText(const std::string& key) { return "mr(slh(" + key + "/1024h/1h/0h/0h/*h))"; }

/** The one descriptor that text parses to, or nullptr. */
std::unique_ptr<Descriptor> ParseOne(const std::string& text, FlatSigningProvider& out, std::string& error)
{
    auto descs{Parse(text, out, error)};
    if (descs.size() != 1) return nullptr;
    return std::move(descs[0]);
}

} // namespace

BOOST_AUTO_TEST_SUITE(menhir_hd_tests)

BOOST_AUTO_TEST_CASE(bip39_wordlist_is_the_pinned_list)
{
    // SHA-256 of src/wallet/bip39_english.txt (bitcoin/bips bip-0039/english.txt), ADR 0015 step 1.
    const std::string_view text{bip39::WordlistText()};
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(reinterpret_cast<const unsigned char*>(text.data()), text.size()).Finalize(digest);
    BOOST_CHECK_EQUAL(Hex(digest), "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
    const auto words{bip39::Wordlist()};
    BOOST_REQUIRE_EQUAL(words.size(), 2048U);
    BOOST_CHECK_EQUAL(words.front(), "abandon");
    BOOST_CHECK_EQUAL(words.back(), "zoo");
}

BOOST_AUTO_TEST_CASE(bip39_encodes_and_decodes_the_vectors)
{
    const UniValue data{ReadVectors()};
    for (const UniValue& c : data["cases"].getValues()) {
        const auto entropy{Bytes32(c["entropy"].get_str())};
        const std::string& phrase{c["mnemonic"].get_str()};
        const SecureString encoded{bip39::Encode(entropy)};
        BOOST_CHECK_EQUAL(std::string(encoded.begin(), encoded.end()), phrase);
        std::string error;
        const auto decoded{bip39::Decode(phrase, error)};
        BOOST_REQUIRE(decoded);
        BOOST_CHECK(std::equal(decoded->begin(), decoded->end(), entropy.begin(), entropy.end()));
    }
}

BOOST_AUTO_TEST_CASE(bip39_refuses_each_defined_bad_input)
{
    const UniValue data{ReadVectors()};
    const std::string good{data["cases"][0]["mnemonic"].get_str()};
    std::string error;

    // A wrong checksum, from the vector file (the last word is replaced by its neighbour in the list).
    BOOST_CHECK(!bip39::Decode(data["negatives"]["wrong_checksum_phrase"].get_str(), error));
    BOOST_CHECK_EQUAL(error, "words: wrong checksum");

    // A character above 'z' that is not a letter: the word check tests both ends of the lowercase range.
    std::string brace{good};
    brace.insert(brace.find(' '), "{");
    BOOST_CHECK(!bip39::Decode(brace, error));
    BOOST_CHECK_EQUAL(error, "words: word 1 has a character that is not a letter");

    // 23 words.
    BOOST_CHECK(!bip39::Decode(data["negatives"]["twenty_three_words"].get_str(), error));
    BOOST_CHECK_EQUAL(error, "words: expected 24 words, got 23");

    // A word that is not in the list: the error names its position, never the word.
    std::string unknown{good};
    unknown.replace(0, 7, "notaword");
    BOOST_CHECK(!bip39::Decode(unknown, error));
    BOOST_CHECK_EQUAL(error, "words: word 1 is not in the English list");

    // Mixed case: the list is lowercase only.
    std::string upper{good};
    upper[0] = 'A';
    BOOST_CHECK(!bip39::Decode(upper, error));
    BOOST_CHECK_EQUAL(error, "words: word 1 is not in the English list (lowercase only)");

    // A character that is not a letter (a tab inside the first word).
    std::string tab{good};
    tab.replace(0, 7, "aband\ton");
    BOOST_CHECK(!bip39::Decode(tab, error));
    BOOST_CHECK_EQUAL(error, "words: word 1 has a character that is not a letter");

    // Extra spaces are accepted: runs collapse, leading and trailing spaces are ignored.
    std::string spaced{"   "};
    for (size_t i{0}; i < good.size(); ++i) {
        spaced += good[i];
        if (good[i] == ' ') spaced += "  ";
    }
    spaced += "   ";
    const auto from_spaces{bip39::Decode(spaced, error)};
    BOOST_REQUIRE(from_spaces);
    const auto from_good{bip39::Decode(good, error)};
    BOOST_REQUIRE(from_good);
    BOOST_CHECK(*from_spaces == *from_good);

    // No error carries a word of the phrase.
    BOOST_CHECK(error.find("abandon") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(master_matches_the_vectors)
{
    const UniValue data{ReadVectors()};
    for (const std::string name : {"zero", "ff", "random"}) {
        const UniValue& expect{data["masters"][name]};
        const auto entropy{Bytes32(data["cases"][name == "zero" ? 0 : name == "ff" ? 4 : 8]["entropy"].get_str())};
        const mnh_hd::Node master{mnh_hd::Node::Master(entropy)};
        BOOST_CHECK_EQUAL(Hex(master.Key()), expect["k"].get_str());
        BOOST_CHECK_EQUAL(Hex(master.ChainCode()), expect["c"].get_str());
        const SecureString main{mnh_hd::EncodeMaster(mnh_hd::VERSION_MAIN, master)};
        const SecureString test{mnh_hd::EncodeMaster(mnh_hd::VERSION_TEST, master)};
        BOOST_CHECK_EQUAL(std::string(main.begin(), main.end()), expect["master_main"].get_str());
        BOOST_CHECK_EQUAL(std::string(test.begin(), test.end()), expect["master_test"].get_str());
    }
}

BOOST_AUTO_TEST_CASE(every_node_and_leaf_matches_the_vectors)
{
    const UniValue data{ReadVectors()};
    for (const UniValue& c : data["cases"].getValues()) {
        BOOST_TEST_INFO_SCOPE("case " << c["id"].get_str());
        const auto entropy{Bytes32(c["entropy"].get_str())};
        const mnh_hd::Node master{mnh_hd::Node::Master(entropy)};
        const auto indices{PathIndices(c["path"].get_str())};
        BOOST_REQUIRE_EQUAL(indices.size(), c["nodes"].size());

        // Every node of the path, from its parent: the hardened child of each step.
        std::optional<mnh_hd::Node> node{master.Child(indices[0])};
        BOOST_REQUIRE(node);
        for (size_t d{0}; d < indices.size(); ++d) {
            if (d > 0) {
                node = node->Child(indices[d]);
                BOOST_REQUIRE(node);
            }
            const UniValue& expect{c["nodes"][d]};
            BOOST_CHECK_EQUAL(Hex(node->Key()), expect["k"].get_str());
            BOOST_CHECK_EQUAL(Hex(node->ChainCode()), expect["c"].get_str());
        }
        // The same path in one call.
        const auto leaf{mnh_hd::DerivePath(master, indices)};
        BOOST_REQUIRE(leaf);
        BOOST_CHECK_EQUAL(Hex(leaf->Key()), c["nodes"][indices.size() - 1]["k"].get_str());

        // The 72-byte seed, then the key pair and the single-key P2MR leaf.
        const mnh_hd::SecureBytes seed{mnh_hd::LeafSeed(*leaf)};
        BOOST_CHECK_EQUAL(Hex(seed), c["seed72"].get_str());
        std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk{};
        const auto sk{mnh_hd::LeafKey(*leaf, pk)};
        BOOST_REQUIRE(sk);
        BOOST_CHECK_EQUAL(Hex(pk), c["pubkey"].get_str());

        std::vector<unsigned char> key_push{0x01};
        key_push.insert(key_push.end(), pk.begin(), pk.end());
        const CScript script{CScript() << key_push << OP_CHECKSIG};
        BOOST_CHECK_EQUAL(Hex(script), c["p2mr_leaf_script"].get_str());
        const uint256 root{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, script)};
        BOOST_CHECK_EQUAL(Hex(std::span<const unsigned char>(root.begin(), root.end())), c["root"].get_str());
    }
}

BOOST_AUTO_TEST_CASE(unhardened_and_out_of_range_steps_are_refused)
{
    const UniValue data{ReadVectors()};
    const auto master{mnh_hd::Node::Master(Bytes32(data["cases"][0]["entropy"].get_str()))};
    // 2^31 is not an index: the hardened bit is added to an index below it, never to one that has it.
    BOOST_CHECK(!master.Child(mnh_hd::HARDENED));
    BOOST_CHECK(!master.Child(0xFFFFFFFFU));
    // The last valid index is 2^31 - 1.
    BOOST_CHECK(master.Child(mnh_hd::HARDENED - 1));
    // An empty path is refused, and so is a path with one bad step.
    BOOST_CHECK(!mnh_hd::DerivePath(master, std::vector<uint32_t>{}));
    const std::vector<uint32_t> bad{1024, mnh_hd::HARDENED};
    BOOST_CHECK(!mnh_hd::DerivePath(master, bad));
    // An empty node is refused.
    const mnh_hd::Node empty;
    BOOST_CHECK(!empty.IsValid());
    BOOST_CHECK(!empty.Child(0));
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk{};
    BOOST_CHECK(!mnh_hd::LeafKey(empty, pk));
}

BOOST_AUTO_TEST_CASE(master_text_is_checked_on_import)
{
    const UniValue data{ReadVectors()};
    const std::string good{data["masters"]["random"]["master_main"].get_str()};
    std::string error;

    const auto decoded{mnh_hd::DecodeMaster(good, error)};
    BOOST_REQUIRE(decoded);
    BOOST_CHECK_EQUAL(decoded->version, mnh_hd::VERSION_MAIN);
    BOOST_CHECK_EQUAL(Hex(decoded->node.Key()), data["masters"]["random"]["k"].get_str());
    BOOST_CHECK_EQUAL(Hex(decoded->node.ChainCode()), data["masters"]["random"]["c"].get_str());

    const auto test_decoded{mnh_hd::DecodeMaster(data["masters"]["random"]["master_test"].get_str(), error)};
    BOOST_REQUIRE(test_decoded);
    BOOST_CHECK_EQUAL(test_decoded->version, mnh_hd::VERSION_TEST);

    // A character that is not Base58 is refused without a copy of the text in the message.
    std::string not_b58{good};
    not_b58[5] = '0';
    BOOST_CHECK(!mnh_hd::DecodeMaster(not_b58, error));
    BOOST_CHECK_EQUAL(error, "MASTER: not Base58");

    // A changed character breaks the checksum.
    std::string flipped{good};
    flipped.back() = flipped.back() == 'z' ? 'y' : 'z';
    BOOST_CHECK(!mnh_hd::DecodeMaster(flipped, error));
    BOOST_CHECK_EQUAL(error, "MASTER: checksum mismatch");

    // A well-formed text of an unknown version is refused.
    const auto master{mnh_hd::Node::Master(Bytes32(data["cases"][8]["entropy"].get_str()))};
    const SecureString unknown{mnh_hd::EncodeMaster(0x4d4e4803, master)};
    BOOST_CHECK(!mnh_hd::DecodeMaster(std::string(unknown.begin(), unknown.end()), error));
    BOOST_CHECK_EQUAL(error, "MASTER: unknown version");
}

// The Base58Check edges and the refusals of DecodeKey: zero bytes and zero digits, a text shorter than a checksum, a
// payload of neither size, an identity where a MASTER is wanted, an unknown version, and round trips of 4096 identities.
BOOST_AUTO_TEST_CASE(base58check_edges_and_key_refusals)
{
    const UniValue data{ReadVectors()};
    const std::string good{data["masters"]["random"]["master_main"].get_str()};
    const auto master{mnh_hd::Node::Master(Bytes32(data["cases"][8]["entropy"].get_str()))};
    const mnh_hd::Identity id{mnh_hd::IdentityOf(master)};
    std::string error;

    // Version 0 puts four zero bytes in front of the payload: the text starts with four '1' digits, the decoder reads them
    // back as zero bytes, and the version is then refused as unknown.
    const SecureString zero_version{mnh_hd::EncodeIdentity(0, id)};
    const std::string zero_text(zero_version.begin(), zero_version.end());
    BOOST_CHECK_EQUAL(zero_text.substr(0, 4), "1111");
    BOOST_CHECK(!mnh_hd::DecodeKey(zero_text, error));
    BOOST_CHECK_EQUAL(error, "key: unknown version");

    // A '1' in front of a valid MASTER is one more zero byte, and the checksum then fails.
    BOOST_CHECK(!mnh_hd::DecodeKey("1" + good, error));
    BOOST_CHECK_EQUAL(error, "MASTER: checksum mismatch");

    // Four '1' digits and nothing else: the digits are four zero bytes and the payload is empty, so the checksum fails.
    BOOST_CHECK(!mnh_hd::DecodeKey("1111", error));
    BOOST_CHECK_EQUAL(error, "MASTER: checksum mismatch");

    // One digit of value 1 decodes to one byte, which is shorter than a checksum.
    BOOST_CHECK(!mnh_hd::DecodeKey("2", error));
    BOOST_CHECK_EQUAL(error, "MASTER: checksum mismatch");

    // An identity is not a MASTER, and a payload of neither size is refused by DecodeKey.
    const SecureString identity_text{mnh_hd::EncodeIdentity(mnh_hd::VERSION_MAIN, id)};
    const std::string identity_str(identity_text.begin(), identity_text.end());
    BOOST_CHECK(!mnh_hd::DecodeMaster(identity_str, error));
    BOOST_CHECK_EQUAL(error, "MASTER: payload is not 68 bytes");
    const std::vector<unsigned char> neither(50, 0x4d);
    BOOST_CHECK(!mnh_hd::DecodeKey(EncodeBase58Check(neither), error));
    BOOST_CHECK_EQUAL(error, "key: payload is neither a MASTER nor an identity");

    // An unknown version of a MASTER-sized payload is refused by DecodeKey as it is by DecodeMaster.
    const SecureString unknown{mnh_hd::EncodeMaster(0x4d4e4803, master)};
    BOOST_CHECK(!mnh_hd::DecodeKey(std::string(unknown.begin(), unknown.end()), error));
    BOOST_CHECK_EQUAL(error, "key: unknown version");

    // DerivePath refuses an empty path and a node that holds no key.
    const std::vector<uint32_t> empty_path;
    BOOST_CHECK(!mnh_hd::DerivePath(master, empty_path));
    BOOST_CHECK(!mnh_hd::DerivePath(mnh_hd::Node{}, std::vector<uint32_t>{mnh_hd::HARDENED | 1024}));

    // Round trips of 4096 identities, through the big-number conversions of both directions.
    for (uint32_t i{0}; i < 4096; ++i) {
        const std::array<unsigned char, 4> le{static_cast<unsigned char>(i), static_cast<unsigned char>(i >> 8),
                                              static_cast<unsigned char>(i >> 16), static_cast<unsigned char>(i >> 24)};
        mnh_hd::Identity sample{};
        CSHA256 sha;
        sha.Write(le.data(), le.size());
        sha.Finalize(sample.data());
        const SecureString text{mnh_hd::EncodeIdentity(mnh_hd::VERSION_MAIN, sample)};
        const std::string str(text.begin(), text.end());
        const auto back{mnh_hd::DecodeKey(str, error)};
        BOOST_REQUIRE(back);
        BOOST_CHECK(back->identity == sample);
        BOOST_CHECK(!back->master);
    }
}

BOOST_AUTO_TEST_CASE(pbkdf2_reading_of_the_entropy_fails_the_vectors)
{
    // ADR 0015 step 1: the vectors must not match a master taken from the BIP-39 PBKDF2 seed.
    const UniValue data{ReadVectors()};
    const UniValue& neg{data["negatives"]};
    BOOST_CHECK(neg["pbkdf2_alternative_master_main"].get_str() != data["masters"]["random"]["master_main"].get_str());
    const auto entropy{Bytes32(data["cases"][8]["entropy"].get_str())};
    const mnh_hd::Node master{mnh_hd::Node::Master(entropy)};
    const SecureString main{mnh_hd::EncodeMaster(mnh_hd::VERSION_MAIN, master)};
    BOOST_CHECK(std::string(main.begin(), main.end()) != neg["pbkdf2_alternative_master_main"].get_str());
}

BOOST_AUTO_TEST_CASE(master_and_identity_texts_match_the_vectors)
{
    const UniValue data{ReadVectors()};
    for (const std::string name : {"zero", "ff", "random"}) {
        const UniValue& m{data["masters"][name]};
        const auto kc{ParseHex(m["k"].get_str() + m["c"].get_str())};
        BOOST_REQUIRE_EQUAL(kc.size(), 64U);
        std::array<unsigned char, 64> bytes;
        std::copy(kc.begin(), kc.end(), bytes.begin());
        const mnh_hd::Node node{mnh_hd::Node::FromBytes(bytes)};

        // The texts are written from the node, and the node is read back from the texts.
        BOOST_CHECK_EQUAL(Str(mnh_hd::EncodeMaster(mnh_hd::VERSION_MAIN, node)), m["master_main"].get_str());
        BOOST_CHECK_EQUAL(Str(mnh_hd::EncodeMaster(mnh_hd::VERSION_TEST, node)), m["master_test"].get_str());
        BOOST_CHECK_EQUAL(Str(mnh_hd::EncodeIdentity(mnh_hd::VERSION_MAIN, mnh_hd::IdentityOf(node))), m["identity_main"].get_str());
        BOOST_CHECK_EQUAL(Str(mnh_hd::EncodeIdentity(mnh_hd::VERSION_TEST, mnh_hd::IdentityOf(node))), m["identity_test"].get_str());

        std::string error;
        const auto master{mnh_hd::DecodeKey(m["master_test"].get_str(), error)};
        BOOST_REQUIRE(master);
        BOOST_CHECK_EQUAL(master->version, mnh_hd::VERSION_TEST);
        BOOST_REQUIRE(master->master);
        BOOST_CHECK(master->identity == mnh_hd::IdentityOf(node));
        BOOST_CHECK_EQUAL(Str(mnh_hd::EncodeMaster(master->version, *master->master)), m["master_test"].get_str());

        // An identity decodes to its version and identity, and carries no master.
        const auto identity{mnh_hd::DecodeKey(m["identity_test"].get_str(), error)};
        BOOST_REQUIRE(identity);
        BOOST_CHECK_EQUAL(identity->version, mnh_hd::VERSION_TEST);
        BOOST_CHECK(identity->identity == mnh_hd::IdentityOf(node));
        BOOST_CHECK(!identity->master);
    }
}

BOOST_AUTO_TEST_CASE(ranged_descriptor_expands_to_the_mnhregtest_receive_vectors)
{
    SelectParams(ChainType::MNHREGTEST);
    const UniValue data{ReadVectors()};
    const UniValue& receive{data["receive_mnhregtest"]};
    // The receive vector is the random entropy, on coin 1h of mnhregtest.
    BOOST_REQUIRE_EQUAL(receive["entropy"].get_str(), "ac79d1594bb735273ba4d0ab328c41196f3921a3f1bd56ac32433bdb086f0818");
    BOOST_REQUIRE_EQUAL(receive["path"].get_str(), "1024h/1h/0h/0h/*h");

    FlatSigningProvider parsed;
    std::string error;
    const auto desc{ParseOne(RangedText(data["masters"]["random"]["master_test"].get_str()), parsed, error)};
    BOOST_REQUIRE(desc);
    BOOST_CHECK(IsRangedSLH(*desc));
    BOOST_CHECK(desc->IsRange());
    BOOST_CHECK(desc->CanSelfExpand());

    // Each index is one P2MR leaf: its output is OP_2 and the root of the one-leaf tree, which encodes as a bech32m address.
    const FlatSigningProvider no_keys;
    const auto& addresses{receive["first20"].getValues()};
    for (size_t i{0}; i < addresses.size(); ++i) {
        std::vector<CScript> scripts;
        FlatSigningProvider leaf;
        BOOST_REQUIRE(desc->Expand(static_cast<int>(i), no_keys, scripts, leaf, nullptr));
        BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
        CTxDestination dest;
        BOOST_REQUIRE(ExtractDestination(scripts[0], dest));
        BOOST_CHECK_EQUAL(EncodeDestination(dest), addresses[i].get_str());
    }
}

BOOST_AUTO_TEST_CASE(ranged_public_form_expands_only_from_the_cache)
{
    SelectParams(ChainType::MNHREGTEST);
    const UniValue data{ReadVectors()};
    const UniValue& m{data["masters"]["random"]};
    FlatSigningProvider parsed;
    std::string error;
    const auto priv{ParseOne(RangedText(m["master_test"].get_str()), parsed, error)};
    BOOST_REQUIRE(priv);
    const FlatSigningProvider no_keys;
    BOOST_CHECK(priv->HavePrivateKeys(no_keys));
    std::string text;
    BOOST_REQUIRE(priv->ToPrivateString(no_keys, text));
    BOOST_CHECK(text.find(m["master_test"].get_str()) != std::string::npos);

    // The public form names the identity and never the master.
    const auto pub{WithoutRangedMaster(*priv)};
    BOOST_REQUIRE(pub);
    const std::string body{"mr(slh(" + m["identity_test"].get_str() + "/1024h/1h/0h/0h/*h))"};
    BOOST_CHECK_EQUAL(pub->ToString(), body + "#" + GetDescriptorChecksum(body));
    BOOST_CHECK(!pub->HavePrivateKeys(no_keys));
    BOOST_CHECK(!pub->ToPrivateString(no_keys, text));
    BOOST_CHECK(!pub->CanSelfExpand());

    // Expanding the private form fills the cache; the public form expands index 0 from it and nothing else.
    DescriptorCache cache;
    std::vector<CScript> from_master;
    FlatSigningProvider master_leaf;
    BOOST_REQUIRE(priv->Expand(0, no_keys, from_master, master_leaf, &cache));
    std::vector<CScript> from_cache;
    FlatSigningProvider cache_leaf;
    BOOST_CHECK(!pub->Expand(0, no_keys, from_cache, cache_leaf, nullptr));
    BOOST_REQUIRE(pub->ExpandFromCache(0, cache, from_cache, cache_leaf));
    BOOST_CHECK(from_cache == from_master);
    std::vector<CScript> unexpanded;
    FlatSigningProvider unexpanded_leaf;
    BOOST_CHECK(!pub->ExpandFromCache(1, cache, unexpanded, unexpanded_leaf));

    // The secret of a leaf exists only where the master is.
    FlatSigningProvider priv_secrets;
    FlatSigningProvider pub_secrets;
    priv->ExpandPrivate(0, no_keys, priv_secrets);
    pub->ExpandPrivate(0, no_keys, pub_secrets);
    BOOST_CHECK_EQUAL(priv_secrets.p2mr_secret_keys.size(), 1U);
    BOOST_CHECK_EQUAL(pub_secrets.p2mr_secret_keys.size(), 0U);
}

BOOST_AUTO_TEST_CASE(ranged_master_attaches_only_to_its_own_identity)
{
    SelectParams(ChainType::MNHREGTEST);
    const UniValue data{ReadVectors()};
    FlatSigningProvider parsed;
    std::string error;
    const auto pub{ParseOne(RangedText(data["masters"]["random"]["identity_test"].get_str()), parsed, error)};
    BOOST_REQUIRE(pub);
    const FlatSigningProvider no_keys;
    BOOST_CHECK(!pub->HavePrivateKeys(no_keys));

    // The master of another entropy has another identity: it is refused, and the caller keeps its node.
    auto other{mnh_hd::DecodeKey(data["masters"]["zero"]["master_test"].get_str(), error)};
    BOOST_REQUIRE(other && other->master);
    BOOST_CHECK(!AttachRangedMaster(*pub, std::move(*other->master)));

    auto own{mnh_hd::DecodeKey(data["masters"]["random"]["master_test"].get_str(), error)};
    BOOST_REQUIRE(own && own->master);
    const auto priv{AttachRangedMaster(*pub, std::move(*own->master))};
    BOOST_REQUIRE(priv);
    BOOST_CHECK(priv->HavePrivateKeys(no_keys));

    // A private descriptor takes no second master.
    auto again{mnh_hd::DecodeKey(data["masters"]["random"]["master_test"].get_str(), error)};
    BOOST_REQUIRE(again && again->master);
    BOOST_CHECK(!AttachRangedMaster(*priv, std::move(*again->master)));

    // A descriptor that is not ranged is not one, and has no public or private ranged form.
    const auto raw{ParseOne("raw(6a)", parsed, error)};
    BOOST_REQUIRE(raw);
    BOOST_CHECK(!IsRangedSLH(*raw));
    BOOST_CHECK(!WithoutRangedMaster(*raw));
}

BOOST_AUTO_TEST_CASE(parsed_ranged_master_is_private_on_import)
{
    SelectParams(ChainType::MNHREGTEST);
    const UniValue data{ReadVectors()};
    FlatSigningProvider keys;
    std::string error;
    // The check of ProcessDescriptorImport: a ranged slh() whose text holds a MASTER is private, with no provider.
    const auto priv{ParseOne(RangedText(data["masters"]["random"]["master_test"].get_str()), keys, error)};
    BOOST_REQUIRE(priv);
    BOOST_CHECK(IsRangedSLH(*priv));
    BOOST_CHECK(priv->HavePrivateKeys(keys));
    const auto pub{ParseOne(RangedText(data["masters"]["random"]["identity_test"].get_str()), keys, error)};
    BOOST_REQUIRE(pub);
    BOOST_CHECK(!pub->HavePrivateKeys(keys));

    // The RPC parses with a checksum required, as importdescriptors does.
    const std::string text{RangedText(data["masters"]["random"]["master_test"].get_str())};
    const std::string checked_text{text + "#" + GetDescriptorChecksum(text)};
    const auto checked{Parse(checked_text, keys, error, /*require_checksum=*/true)};
    BOOST_REQUIRE_EQUAL(checked.size(), 1);
    BOOST_CHECK(IsRangedSLH(*checked[0]));
    BOOST_CHECK(checked[0]->HavePrivateKeys(keys));
}

BOOST_AUTO_TEST_CASE(ranged_leaf_secret_is_wiped_when_its_provider_leaves_scope)
{
    SelectParams(ChainType::MNHREGTEST);
    const UniValue data{ReadVectors()};
    FlatSigningProvider parsed;
    std::string error;
    const auto priv{ParseOne(RangedText(data["masters"]["random"]["master_test"].get_str()), parsed, error)};
    BOOST_REQUIRE(priv);
    const FlatSigningProvider no_keys;
    FlatSigningProvider leaves;
    {
        // The wipe runs on every exit of the scope, as in ProcessDescriptorImport (MNH-8.6).
        const P2MRSecretsWipeOnExit wipe{leaves};
        std::vector<CScript> scripts;
        FlatSigningProvider leaf;
        BOOST_REQUIRE(priv->Expand(0, no_keys, scripts, leaf, nullptr));
        priv->ExpandPrivate(0, no_keys, leaf);
        BOOST_REQUIRE(!leaf.p2mr_secret_keys.empty());
        leaves.p2mr_secret_keys.merge(leaf.p2mr_secret_keys);
        BOOST_REQUIRE(!leaves.p2mr_secret_keys.empty());
    }
    BOOST_CHECK(leaves.p2mr_secret_keys.empty());
}

BOOST_AUTO_TEST_CASE(ranged_descriptor_refuses_each_malformed_form)
{
    SelectParams(ChainType::MNHREGTEST);
    const UniValue data{ReadVectors()};
    const std::string key{data["masters"]["random"]["master_test"].get_str()};
    const std::string id{data["masters"]["random"]["identity_test"].get_str()};
    const std::string ranged_leaf{"slh(" + id + "/1024h/1h/0h/0h/*h)"};
    // Each form and the rule it breaks; the error must name that rule.
    const std::vector<std::pair<std::string, std::string>> refused{
        {"mr(slh(" + key + "/1024/1h/0h/0h/*h))", "every step before *h is hardened"},
        {"mr(slh(" + key + "/1024h/1h/0h/0h/*))", "unhardened ranged step, write *h"},
        {"mr(slh(" + key + "/1024h/1h/0h/*h))", "the path is 1024h/COIN h/ACCOUNT h/CHANGE h/*h"},
        {"mr(slh(" + key + "/1024h/1h/0h/0h/0h/*h))", "the path is 1024h/COIN h/ACCOUNT h/CHANGE h/*h"},
        {"mr(slh(" + key + "/1023h/1h/0h/0h/*h))", "purpose must be 1024h"},
        {"mr(slh(" + key + "/1024h/2h/0h/0h/*h))", "coin must be 0h"},
        {"mr([d34db33f]slh(" + key + "/1024h/1h/0h/0h/*h))", "a ranged key takes no origin fingerprint"},
        {"mr({pk(" + ranged_leaf + "),pk(" + ranged_leaf + ")})", "not a leaf of a branch"},
        // A plain key with steps after it, a bare '*', a last step that is not *h, a step index at the hardened bit,
        // and a key text that is not a MASTER or an identity.
        {"mr(slh(00/1024h/1h/0h/0h/*h))", "derivation is not allowed"},
        {"mr(slh(*))", "derivation is not allowed"},
        {"mr(slh(" + key + "/1024h/1h/0h/0h))", "the last step is the ranged step *h"},
        {"mr(slh(" + key + "/2147483648h/1h/0h/0h/*h))", "step index out of range"},
        {"mr(slh(xyzzy/1024h/1h/0h/0h/*h))", "slh(): "},
    };
    for (const auto& [text, rule] : refused) {
        FlatSigningProvider out;
        std::string error;
        BOOST_CHECK_MESSAGE(Parse(text, out, error).empty(), text);
        BOOST_CHECK_MESSAGE(error.find(rule) != std::string::npos, error);
    }

    // The accepted forms: the master and the identity. A ranged descriptor is solvable, has one key, a 34-byte script
    // (OP_2 and a 32-byte push, the P2MR output) and the p2mr output type: every script it makes is a P2MR script
    // (MNH-8.3), so the wallet can activate it as its p2mr descriptor.
    for (const std::string& accepted : {RangedText(key), RangedText(id)}) {
        FlatSigningProvider out;
        std::string error;
        const auto desc{ParseOne(accepted, out, error)};
        BOOST_REQUIRE_MESSAGE(desc != nullptr, error);
        BOOST_CHECK(desc->IsRange());
        BOOST_CHECK(desc->IsSolvable());
        BOOST_CHECK(desc->GetOutputType() == OutputType::P2MR);
        BOOST_CHECK_EQUAL(desc->ScriptSize().value_or(-1), 34);
        BOOST_CHECK(!desc->MaxSatisfactionWeight(false));
        BOOST_CHECK(!desc->MaxSatisfactionElems());
        BOOST_CHECK(desc->HasScripts());
        BOOST_CHECK(desc->Warnings().empty());
        BOOST_CHECK_EQUAL(desc->GetMaxKeyExpr(), 0U);
        BOOST_CHECK_EQUAL(desc->GetKeyCount(), 1U);
        std::set<CPubKey> pubkeys;
        std::set<CExtPubKey> xpubs;
        desc->GetPubKeys(pubkeys, xpubs);
        BOOST_CHECK(pubkeys.empty());
        BOOST_CHECK(xpubs.empty());
    }
}

BOOST_AUTO_TEST_CASE(derived_slh_cache_refuses_a_second_key_at_the_same_index)
{
    // MergeAndDiff takes the same key twice, and refuses a different one at an index already cached.
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> first;
    first.fill(0x11);
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> second;
    second.fill(0x22);
    DescriptorCache held;
    held.CacheDerivedSLHPubKey(0, first);
    DescriptorCache same;
    same.CacheDerivedSLHPubKey(0, first);
    BOOST_CHECK(held.MergeAndDiff(same).GetCachedDerivedSLHPubKeys().empty());
    DescriptorCache other;
    other.CacheDerivedSLHPubKey(0, second);
    BOOST_CHECK_EXCEPTION(held.MergeAndDiff(other), std::runtime_error, [](const std::runtime_error& e) {
        return std::string(e.what()).find("does not match already cached one") != std::string::npos;
    });
}

BOOST_AUTO_TEST_SUITE_END()

// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// SLHSecretKey (MNH-52): every key lives in the locked pool, which LockedPoolManager::stats().used measures. The tests
// check that copies and moves keep that accounting right, that Generate matches the ACVP key generation vectors, and
// that CleanseOnExit wipes its container on the success and the error path.

#include <script/descriptor.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/slhsecretkey.h>

#include <crypto/slhdsa.h>
#include <hash.h>
#include <support/allocators/secure.h>
#include <support/cleanse.h>
#include <support/lockedpool.h>
#include <test/data/slhdsa_acvp.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <wallet/crypter.h>
#include <wallet/export.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/test/util.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <stdexcept>
#include <utility>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(menhir_slh_secret_tests, BasicTestingSetup)

namespace {

using Bytes = std::vector<unsigned char>;

size_t Used() { return LockedPoolManager::Instance().stats().used; }

Bytes Filled(unsigned char fill) { return Bytes(slhdsa::SECRET_KEY_SIZE, fill); }

bool HoldsFill(const SLHSecretKey& key, unsigned char fill)
{
    return std::ranges::equal(key.Span(), Filled(fill));
}

SLHSecretKey KeyFilledWith(unsigned char fill)
{
    auto key{SLHSecretKey::FromBytes(Filled(fill))};
    BOOST_REQUIRE(key.has_value());
    return *key;
}

//! The counters of support/cleanse.h and support/allocators/secure.h at one moment; a call's effect is their difference.
struct Counters {
    size_t cleanse;
    size_t secure;
};

Counters Snapshot() { return {g_cleanse_on_exit_runs, g_secure_allocations}; }

Counters Since(const Counters& before)
{
    const Counters now{Snapshot()};
    return {now.cleanse - before.cleanse, now.secure - before.secure};
}

//! The SLH-DSA secret key of a fixed seed, as the hex text that the descriptor and RPC inputs take.
std::string SecretHex(unsigned char fill)
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    seed.fill(fill);
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    slhdsa::KeyGen(seed, sk, pk);
    return HexStr(sk);
}

struct KeysOfSeed {
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
};

KeysOfSeed KeysOf(unsigned char fill)
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    seed.fill(fill);
    KeysOfSeed keys;
    slhdsa::KeyGen(seed, keys.sk, keys.pk);
    return keys;
}

//! The record that the wallet writes for one encrypted SLH-DSA secret: wallet::EncryptSecret under the master key, IV = Hash(pk).
Bytes EncryptedRecord(const wallet::CKeyingMaterial& master, const wallet::CKeyingMaterial& plain, const Bytes& pk)
{
    Bytes crypted;
    BOOST_REQUIRE(wallet::EncryptSecret(master, plain, Hash(pk), crypted));
    return crypted;
}

//! A descriptor whose SLH-DSA key is stored as the given encrypted record, as LoadFromStorage takes it on load.
std::unique_ptr<wallet::DescriptorScriptPubKeyMan> LoadCrypted(wallet::CWallet& w, const std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE>& pk, const Bytes& crypted)
{
    FlatSigningProvider unused;
    std::string error;
    auto descs{Parse("mr(slh(" + HexStr(pk) + "))", unused, error, /*require_checksum=*/false)};
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
    wallet::WalletDescriptor desc(std::move(descs.at(0)), 0, 0, 0, 0);
    P2MRKey leaf{0x01};
    std::copy(pk.begin(), pk.end(), leaf.begin() + 1);
    const wallet::CryptedP2MRSecretKeyMap ckeys{{leaf, crypted}};
    return wallet::DescriptorScriptPubKeyMan::LoadFromStorage(w, uint256::ONE, desc, /*keypool_size=*/0, {}, {}, {}, ckeys);
}

} // namespace

BOOST_AUTO_TEST_CASE(from_bytes_length_and_accounting)
{
    const size_t base{Used()};
    {
        const SLHSecretKey empty{};
        BOOST_CHECK(!empty.IsValid());
        BOOST_CHECK_EQUAL(Used(), base);

        const Bytes raw{Filled(0x5a)};
        const auto key{SLHSecretKey::FromBytes(raw)};
        BOOST_REQUIRE(key.has_value());
        BOOST_CHECK(key->IsValid());
        BOOST_CHECK(std::ranges::equal(key->Span(), raw));
        BOOST_CHECK_GE(Used(), base + slhdsa::SECRET_KEY_SIZE);
    }
    BOOST_CHECK_EQUAL(Used(), base);

    for (const size_t len : {size_t{0}, slhdsa::SECRET_KEY_SIZE - 1, slhdsa::SECRET_KEY_SIZE + 1}) {
        BOOST_CHECK(!SLHSecretKey::FromBytes(Bytes(len, 0x5a)).has_value());
        BOOST_CHECK_EQUAL(Used(), base);
    }
}

BOOST_AUTO_TEST_CASE(copy_construction_and_assignment)
{
    const size_t base{Used()};
    SLHSecretKey a{KeyFilledWith(0x11)};
    const size_t one{Used() - base};
    BOOST_CHECK_GE(one, slhdsa::SECRET_KEY_SIZE);

    {
        const SLHSecretKey copy{a};
        BOOST_CHECK(copy == a);
        BOOST_CHECK(HoldsFill(copy, 0x11));
        BOOST_CHECK_EQUAL(Used() - base, 2 * one);
    }
    BOOST_CHECK_EQUAL(Used() - base, one);

    SLHSecretKey b{KeyFilledWith(0x22)};
    BOOST_CHECK_EQUAL(Used() - base, 2 * one);
    const size_t before_assign{Used()};
    b = a;
    BOOST_CHECK(b == a);
    BOOST_CHECK(HoldsFill(b, 0x11));
    BOOST_CHECK_EQUAL(Used(), before_assign); // the old block of b was freed

    const SLHSecretKey empty{};
    SLHSecretKey from_empty{empty};
    BOOST_CHECK(!from_empty.IsValid());
    b = empty;
    BOOST_CHECK(!b.IsValid());
    BOOST_CHECK_EQUAL(Used() - base, one);

    const SLHSecretKey& alias{a};
    a = alias;
    BOOST_REQUIRE(a.IsValid()); // a self-assignment that frees the block must fail here, not abort in HoldsFill
    BOOST_CHECK(HoldsFill(a, 0x11));
    BOOST_CHECK_EQUAL(Used() - base, one);
}

BOOST_AUTO_TEST_CASE(move_construction_and_assignment)
{
    const size_t base{Used()};
    SLHSecretKey a{KeyFilledWith(0x33)};
    const size_t one{Used() - base};

    SLHSecretKey moved{std::move(a)};
    BOOST_CHECK(!a.IsValid());
    BOOST_CHECK(moved.IsValid());
    BOOST_CHECK(HoldsFill(moved, 0x33));
    BOOST_CHECK_EQUAL(Used() - base, one);

    SLHSecretKey b{KeyFilledWith(0x44)};
    BOOST_CHECK_EQUAL(Used() - base, 2 * one);
    b = std::move(moved);
    BOOST_CHECK(!moved.IsValid());
    BOOST_CHECK(HoldsFill(b, 0x33));
    BOOST_CHECK_EQUAL(Used() - base, one); // the old block of b was freed, not copied

    // A non-const alias: std::move of a const reference would select the copy assignment, not the move one.
    SLHSecretKey& alias{b};
    b = std::move(alias);
    BOOST_CHECK(b.IsValid());
    BOOST_CHECK(HoldsFill(b, 0x33));
    BOOST_CHECK_EQUAL(Used() - base, one);
}

BOOST_AUTO_TEST_CASE(equality_with_empty_key)
{
    const SLHSecretKey empty{};
    const SLHSecretKey valid{KeyFilledWith(0x55)};
    BOOST_CHECK(empty == SLHSecretKey{});
    BOOST_CHECK(!(valid == empty));
    BOOST_CHECK(!(empty == valid));
    BOOST_CHECK(valid == KeyFilledWith(0x55));
    BOOST_CHECK(!(valid == KeyFilledWith(0x56)));
}

BOOST_AUTO_TEST_CASE(generate_matches_acvp_key_gen)
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::slhdsa_acvp));
    const auto& vectors{data["keyGen"].getValues()};
    BOOST_REQUIRE(!vectors.empty());

    bool signed_once{false};
    for (const UniValue& t : vectors) {
        Bytes seed{ParseHex(t["skSeed"].get_str())};
        const Bytes prf{ParseHex(t["skPrf"].get_str())};
        const Bytes pk_seed{ParseHex(t["pkSeed"].get_str())};
        seed.insert(seed.end(), prf.begin(), prf.end());
        seed.insert(seed.end(), pk_seed.begin(), pk_seed.end());

        const size_t base{Used()};
        std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk{};
        const SLHSecretKey key{SLHSecretKey::Generate(std::span<const unsigned char, slhdsa::SEED_SIZE>{seed.data(), slhdsa::SEED_SIZE}, pk)};
        BOOST_CHECK_GE(Used() - base, slhdsa::SECRET_KEY_SIZE);
        BOOST_CHECK(std::ranges::equal(key.Span(), ParseHex(t["sk"].get_str())));
        BOOST_CHECK(std::ranges::equal(pk, ParseHex(t["pk"].get_str())));

        if (!signed_once) {
            signed_once = true;
            // A copy and then a move of the key must still sign, and the signature must verify with the public key.
            SLHSecretKey copied{key};
            SLHSecretKey moved{std::move(copied)};
            const Bytes msg{0x4d, 0x4e, 0x48, 0x2d, 0x35, 0x32};
            std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig{};
            BOOST_REQUIRE(slhdsa::Sign(msg, {}, moved.Span(), {}, sig));
            BOOST_CHECK(slhdsa::Verify(msg, {}, sig, pk));
        }
    }
}

// CleanseOnExit (support/cleanse.h) is the guard behind the plain temporaries, such as the output of ParseHex. The
// container outlives the guard, so the test reads it after the guard's destructor ran and checks the bytes are zero.
BOOST_AUTO_TEST_CASE(cleanse_on_exit_success_path)
{
    Bytes buf{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    {
        CleanseOnExit guard{buf};
        BOOST_CHECK_EQUAL(buf.size(), 6U);
        BOOST_CHECK_EQUAL(buf[0], 0xaa);
    }
    BOOST_CHECK(std::ranges::all_of(buf, [](unsigned char b) { return b == 0; }));
    BOOST_CHECK_EQUAL(buf.size(), 6U);
}

BOOST_AUTO_TEST_CASE(cleanse_on_exit_error_path)
{
    Bytes buf(slhdsa::SECRET_KEY_SIZE, 0x7e);
    bool threw{false};
    try {
        CleanseOnExit guard{buf};
        throw std::runtime_error("malformed input");
    } catch (const std::runtime_error&) {
        threw = true;
    }
    BOOST_CHECK(threw);
    BOOST_CHECK(std::ranges::all_of(buf, [](unsigned char b) { return b == 0; }));
}

// A FlatSigningProvider holds its SLH-DSA secrets as SLHSecretKey, so the locked pool carries them while it lives.
BOOST_AUTO_TEST_CASE(flat_signing_provider_holds_secret)
{
    const size_t base{Used()};
    {
        const SLHSecretKey key{KeyFilledWith(0x66)};
        const size_t one{Used() - base};
        FlatSigningProvider provider;
        AddP2MRSingleKey(provider, key);
        BOOST_CHECK_EQUAL(provider.p2mr_secret_keys.size(), 1U);
        BOOST_CHECK_EQUAL(Used() - base, 2 * one);

        provider.p2mr_secret_keys.clear();
        BOOST_CHECK_EQUAL(Used() - base, one);

        AddP2MRSingleKey(provider, key);
        BOOST_CHECK_EQUAL(Used() - base, 2 * one);
    }
    BOOST_CHECK_EQUAL(Used(), base);
}

// The wallet's descriptor keeps the plaintext secret until it is encrypted, holds it again while unlocked and lets it go
// on Lock; a signing provider taken from the unlocked wallet holds its own copy until it is destroyed.
BOOST_AUTO_TEST_CASE(wallet_holds_secret_only_while_unlocked)
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    seed.fill(0x91);
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    slhdsa::KeyGen(seed, sk, pk);
    const std::string text{"mr(slh(" + HexStr(sk) + "))"};

    // The import's own secret holders are released before the wallet is measured: only what the wallet keeps may count.
    CScript spk;
    {
        FlatSigningProvider parsed;
        std::string error;
        const auto descs{Parse(text, parsed, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
        std::vector<CScript> scripts;
        FlatSigningProvider expanded;
        BOOST_REQUIRE(descs[0]->Expand(0, parsed, scripts, expanded));
        spk = scripts.at(0);
    }

    wallet::CWallet w(m_node.chain.get(), "", wallet::CreateMockableWalletDatabase());
    const size_t before{Used()};
    wallet::DescriptorScriptPubKeyMan* spkm{wallet::CreateDescriptor(w, text, /*success=*/true)};
    BOOST_REQUIRE(spkm);
    BOOST_CHECK_GE(Used() - before, slhdsa::SECRET_KEY_SIZE);

    BOOST_REQUIRE(w.EncryptWallet("pass"));
    BOOST_CHECK(spkm->HaveCryptedKeys());
    const size_t encrypted{Used()};

    BOOST_REQUIRE(w.Unlock("pass"));
    const size_t unlocked{Used()};
    // Unlock keeps no plaintext: CheckDecryptionKey decrypts into a temporary that is gone when it returns.
    BOOST_CHECK_EQUAL(unlocked, encrypted);
    {
        // The wallet's lock order is cs_wallet, then cs_desc_man (DEBUG_LOCKORDER builds check it).
        LOCK(w.cs_wallet);
        auto provider{spkm->GetSolvingProvider(spk)};
        BOOST_REQUIRE(provider);
        P2MRKey leaf{};
        leaf[0] = 0x01;
        std::copy(pk.begin(), pk.end(), leaf.begin() + 1);
        const auto secret{provider->GetP2MRSecretKey(leaf)};
        BOOST_REQUIRE(secret.has_value());
        BOOST_CHECK_GE(Used(), unlocked + slhdsa::SECRET_KEY_SIZE);

        std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig{};
        BOOST_CHECK(SignP2MRMessage(uint256::ONE, *secret, sig));
        provider.reset();
    }
    BOOST_CHECK_EQUAL(Used(), unlocked);

    BOOST_REQUIRE(w.Lock());
    BOOST_CHECK_EQUAL(Used(), encrypted);
    // After Lock the wallet keeps no secret block: what stays above the pre-import state is a fixed overhead, measured at
    // 32 bytes on the good path, far below one block. A copy the wallet kept after Lock would add a whole block.
    BOOST_CHECK_LT(Used() - before, slhdsa::SECRET_KEY_SIZE);
}

BOOST_AUTO_TEST_CASE(cleanse_on_exit_string_error_path)
{
    std::string secret(64, 'f');
    bool threw{false};
    try {
        CleanseOnExit guard{secret};
        throw std::runtime_error("wrong length");
    } catch (const std::runtime_error&) {
        threw = true;
    }
    BOOST_CHECK(threw);
    BOOST_CHECK(std::ranges::all_of(secret, [](char c) { return c == '\0'; }));
}

// HIGH-2: each guard and secure buffer is driven through its entry point. The counters are read around one call; a
// mutation of a site changes the count of its call, and the assertion on that count fails.

// descriptor.cpp: the key text is a SecureString and the decoded bytes are wiped on every exit (the success path).
BOOST_AUTO_TEST_CASE(descriptor_parse_slh_key_wipes_its_bytes_and_keeps_secure_text)
{
    const std::string text{"mr(slh(" + SecretHex(0x31) + "))"};
    FlatSigningProvider keys;
    std::string error;
    const Counters before{Snapshot()};
    const auto descs{Parse(text, keys, error, /*require_checksum=*/false)};
    const Counters delta{Since(before)};
    BOOST_TEST_MESSAGE("descriptor parse slh: cleanse=" << delta.cleanse << " secure=" << delta.secure);
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
    BOOST_CHECK_EQUAL(keys.p2mr_secret_keys.size(), 1U);
    BOOST_CHECK_EQUAL(delta.cleanse, 1U); // bytes_guard
    BOOST_CHECK_EQUAL(delta.secure, 3U);  // the key text, the secret key kept in keys, and the decoded key temporary
}

// descriptor.cpp: the same guard on the error path, where the secret's public key does not match.
BOOST_AUTO_TEST_CASE(descriptor_parse_slh_mismatch_wipes_its_bytes)
{
    std::string bad{SecretHex(0x31)};
    bad.back() = bad.back() == '0' ? '1' : '0';
    FlatSigningProvider keys;
    std::string error;
    const Counters before{Snapshot()};
    const auto descs{Parse("mr(slh(" + bad + "))", keys, error, /*require_checksum=*/false)};
    const Counters delta{Since(before)};
    BOOST_TEST_MESSAGE("descriptor parse slh mismatch: cleanse=" << delta.cleanse << " secure=" << delta.secure);
    BOOST_CHECK(descs.empty());
    BOOST_CHECK_EQUAL(delta.cleanse, 1U); // bytes_guard, on the error return
}

// descriptor.cpp: a 192-hex secret where a public key is expected is decoded into a guarded vector (ParseKeyString).
BOOST_AUTO_TEST_CASE(descriptor_parse_wrong_place_secret_wipes_its_bytes)
{
    FlatSigningProvider keys;
    std::string error;
    const Counters before{Snapshot()};
    const auto descs{Parse("pk(" + SecretHex(0x31) + ")", keys, error, /*require_checksum=*/false)};
    const Counters delta{Since(before)};
    BOOST_TEST_MESSAGE("descriptor parse wrong place: cleanse=" << delta.cleanse << " secure=" << delta.secure);
    BOOST_CHECK(descs.empty());
    BOOST_CHECK_EQUAL(delta.cleanse, 1U); // data_guard
}

// wallet/export.cpp: WalletDescInfo keeps the descriptor in a SecureString; the plain copy is wiped (descriptor_guard).
BOOST_AUTO_TEST_CASE(export_descriptors_keeps_secure_text_and_wipes_plain_copy)
{
    const std::string secret{SecretHex(0x31)};
    wallet::CWallet w{m_node.chain.get(), "", wallet::CreateMockableWalletDatabase()};
    BOOST_REQUIRE(wallet::CreateDescriptor(w, "mr(slh(" + secret + "))", /*success=*/true));
    LOCK(w.cs_wallet);
    const Counters before{Snapshot()};
    const auto exported{wallet::ExportDescriptors(w, /*export_private=*/true)};
    const Counters delta{Since(before)};
    BOOST_REQUIRE(exported);
    BOOST_REQUIRE_EQUAL(exported->size(), 1U);
    const std::string text{exported->front().descriptor.begin(), exported->front().descriptor.end()};
    BOOST_CHECK(text.find(secret) != std::string::npos);
    BOOST_TEST_MESSAGE("export descriptors: cleanse=" << delta.cleanse << " secure=" << delta.secure);
    BOOST_CHECK_EQUAL(delta.cleanse, 1U); // descriptor_guard
    // a lower bound: libstdc++ (Linux) allocates short strings that libc++ (macOS) keeps inline, so the exact count differs
    BOOST_CHECK_GE(delta.secure, 8U);  // the SecureStrings of the export, WalletDescInfo included
}

// walletdb.cpp: the SLH-DSA secret of a descriptor record is read into a secure buffer (LoadDescriptorWalletRecords).
BOOST_AUTO_TEST_CASE(wallet_load_slh_record_reads_secret_into_secure_buffer)
{
    FlatSigningProvider parsed;
    std::string error;
    auto descs{Parse("mr(slh(" + SecretHex(0x31) + "))", parsed, error, /*require_checksum=*/false)};
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
    BOOST_REQUIRE_EQUAL(parsed.p2mr_secret_keys.size(), 1U);
    const auto& [leaf, secret] = *parsed.p2mr_secret_keys.begin();
    const std::vector<unsigned char> pubkey(leaf.begin() + 1, leaf.end());
    const std::vector<unsigned char, secure_allocator<unsigned char>> sk_bytes(secret.Span().begin(), secret.Span().end());

    const uint256 id{uint256::ONE};
    auto database{wallet::CreateMockableWalletDatabase()};
    {
        wallet::WalletBatch batch(*database);
        wallet::WalletDescriptor desc(std::move(descs.at(0)), 0, 0, 0, 0);
        BOOST_REQUIRE(batch.WriteDescriptor(id, desc));
        BOOST_REQUIRE(batch.WriteDescriptorSLHKey(id, pubkey, sk_bytes));
    }

    auto w{std::make_shared<wallet::CWallet>(m_node.chain.get(), "", std::move(database))};
    bilingual_str load_error;
    std::vector<bilingual_str> warnings;
    const Counters before{Snapshot()};
    const wallet::DBErrors result{w->PopulateWalletFromDB(load_error, warnings)};
    const Counters delta{Since(before)};
    BOOST_CHECK(result == wallet::DBErrors::LOAD_OK);
    BOOST_TEST_MESSAGE("wallet load slh record: secure=" << delta.secure);
    BOOST_CHECK_EQUAL(delta.secure, 5U); // the secure buffer read from the record, and the keys the wallet holds
}

// walletdb.cpp:786: a stored SLH-DSA record whose public key is not the one its secret derives is refused as corrupt.
BOOST_AUTO_TEST_CASE(wallet_load_slh_record_refuses_other_public_key)
{
    FlatSigningProvider parsed;
    FlatSigningProvider other;
    std::string error;
    auto descs{Parse("mr(slh(" + SecretHex(0x31) + "))", parsed, error, /*require_checksum=*/false)};
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
    BOOST_REQUIRE(!Parse("mr(slh(" + SecretHex(0x32) + "))", other, error, /*require_checksum=*/false).empty());
    const auto other_leaf{other.p2mr_secret_keys.begin()->first};
    const std::vector<unsigned char> other_pubkey(other_leaf.begin() + 1, other_leaf.end());
    const auto& secret{parsed.p2mr_secret_keys.begin()->second};
    const std::vector<unsigned char, secure_allocator<unsigned char>> sk_bytes(secret.Span().begin(), secret.Span().end());

    const uint256 id{uint256::ONE};
    auto database{wallet::CreateMockableWalletDatabase()};
    {
        wallet::WalletBatch batch(*database);
        wallet::WalletDescriptor desc(std::move(descs.at(0)), 0, 0, 0, 0);
        BOOST_REQUIRE(batch.WriteDescriptor(id, desc));
        BOOST_REQUIRE(batch.WriteDescriptorSLHKey(id, other_pubkey, sk_bytes));
    }
    auto w{std::make_shared<wallet::CWallet>(m_node.chain.get(), "", std::move(database))};
    bilingual_str load_error;
    std::vector<bilingual_str> warnings;
    BOOST_CHECK(w->PopulateWalletFromDB(load_error, warnings) == wallet::DBErrors::CORRUPT);
}

// walletdb.cpp:786: the public key matches the leaf, but the public key embedded in the secret does not.
BOOST_AUTO_TEST_CASE(wallet_load_slh_record_refuses_corrupt_embedded_public_key)
{
    FlatSigningProvider parsed;
    std::string error;
    auto descs{Parse("mr(slh(" + SecretHex(0x31) + "))", parsed, error, /*require_checksum=*/false)};
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
    const auto leaf{parsed.p2mr_secret_keys.begin()->first};
    const std::vector<unsigned char> pubkey(leaf.begin() + 1, leaf.end());
    const auto& secret{parsed.p2mr_secret_keys.begin()->second};
    std::vector<unsigned char, secure_allocator<unsigned char>> sk_bytes(secret.Span().begin(), secret.Span().end());
    sk_bytes.back() ^= 0x01;

    const uint256 id{uint256::ONE};
    auto database{wallet::CreateMockableWalletDatabase()};
    {
        wallet::WalletBatch batch(*database);
        wallet::WalletDescriptor desc(std::move(descs.at(0)), 0, 0, 0, 0);
        BOOST_REQUIRE(batch.WriteDescriptor(id, desc));
        BOOST_REQUIRE(batch.WriteDescriptorSLHKey(id, pubkey, sk_bytes));
    }
    auto w{std::make_shared<wallet::CWallet>(m_node.chain.get(), "", std::move(database))};
    bilingual_str load_error;
    std::vector<bilingual_str> warnings;
    BOOST_CHECK(w->PopulateWalletFromDB(load_error, warnings) == wallet::DBErrors::CORRUPT);
}

// scriptpubkeyman.cpp:1067: EncryptWallet encrypts each plaintext SLH-DSA secret through a secure buffer.
BOOST_AUTO_TEST_CASE(encrypt_wallet_encrypts_slh_secret_through_secure_buffer)
{
    wallet::CWallet w{m_node.chain.get(), "", wallet::CreateMockableWalletDatabase()};
    wallet::DescriptorScriptPubKeyMan* spkm{wallet::CreateDescriptor(w, "mr(slh(" + SecretHex(0x31) + "))", /*success=*/true)};
    BOOST_REQUIRE(spkm);
    const Counters before{Snapshot()};
    BOOST_REQUIRE(w.EncryptWallet("pass"));
    const Counters delta{Since(before)};
    BOOST_CHECK(spkm->HaveCryptedKeys());
    BOOST_TEST_MESSAGE("encrypt wallet slh: secure=" << delta.secure);
    // The plain master key, the encryption of the slh secret through its secure buffer, and the rest of EncryptWallet.
    // MNH-8.3: on a chain where every output must be P2MR, SetupWalletGeneration no longer creates the default ECDSA
    // descriptors of a wallet that already holds one, so the BIP32 derivations they made (one secure buffer each) are
    // not counted here anymore.
    BOOST_CHECK_EQUAL(delta.secure, 22U);
}

// scriptpubkeyman.cpp:1317: a key added to an unlocked, encrypted wallet is encrypted through a secure buffer.
BOOST_AUTO_TEST_CASE(add_slh_key_to_unlocked_wallet_encrypts_through_secure_buffer)
{
    wallet::CWallet w{m_node.chain.get(), "", wallet::CreateMockableWalletDatabase()};
    w.SetWalletFlag(wallet::WALLET_FLAG_DESCRIPTORS);
    BOOST_REQUIRE(w.EncryptWallet("pass"));
    BOOST_REQUIRE(w.Unlock("pass"));
    const Counters before{Snapshot()};
    wallet::DescriptorScriptPubKeyMan* spkm{wallet::CreateDescriptor(w, "mr(slh(" + SecretHex(0x31) + "))", /*success=*/true)};
    const Counters delta{Since(before)};
    BOOST_REQUIRE(spkm);
    BOOST_CHECK(spkm->HaveCryptedKeys());
    BOOST_TEST_MESSAGE("add slh key to unlocked wallet: secure=" << delta.secure);
    BOOST_CHECK_GE(delta.secure, 24U); // plain; a lower bound for the same reason as the export test above
}

// MEDIUM-2: the three ways an encrypted SLH-DSA record fails to unlock, and the good record. Each record is written by
// wallet::EncryptSecret under the master key, as the wallet writes it, and read by CheckDecryptionKey.
BOOST_AUTO_TEST_CASE(crafted_crypted_slh_records_are_checked_on_unlock)
{
    const KeysOfSeed a{KeysOf(0x91)};
    const KeysOfSeed b{KeysOf(0x92)};
    const wallet::CKeyingMaterial master(wallet::WALLET_CRYPTO_KEY_SIZE, 0x42);
    const wallet::CKeyingMaterial wrong_master(wallet::WALLET_CRYPTO_KEY_SIZE, 0x43);
    const wallet::CKeyingMaterial plain_a{a.sk.begin(), a.sk.end()};
    const wallet::CKeyingMaterial plain_b{b.sk.begin(), b.sk.end()};
    const wallet::CKeyingMaterial short_a{a.sk.begin(), a.sk.end() - 1};
    const Bytes pk_a{a.pk.begin(), a.pk.end()};

    wallet::CWallet w{m_node.chain.get(), "", wallet::CreateMockableWalletDatabase()};
    {
        // A well-formed record decrypts: the plaintext has the right length and its public key matches the leaf.
        auto spkm{LoadCrypted(w, a.pk, EncryptedRecord(master, plain_a, pk_a))};
        const Counters before{Snapshot()};
        BOOST_CHECK(spkm->CheckDecryptionKey(master));
        const Counters delta{Since(before)};
        BOOST_TEST_MESSAGE("crypted slh good: secure=" << delta.secure);
        BOOST_CHECK_EQUAL(delta.secure, 6U); // plain, the CKeyingMaterial of DecryptP2MRSecret, and the key it builds
    }
    {
        // 992:76: the decrypted plaintext has the wrong length.
        auto spkm{LoadCrypted(w, a.pk, EncryptedRecord(master, short_a, pk_a))};
        BOOST_CHECK(!spkm->CheckDecryptionKey(master));
    }
    {
        // 995:20: the decrypted secret belongs to another key.
        auto spkm{LoadCrypted(w, a.pk, EncryptedRecord(master, plain_b, pk_a))};
        BOOST_CHECK(!spkm->CheckDecryptionKey(master));
    }
    {
        // 1022:13: the record does not decrypt under the master key.
        auto spkm{LoadCrypted(w, a.pk, EncryptedRecord(master, plain_a, pk_a))};
        BOOST_CHECK(!spkm->CheckDecryptionKey(wrong_master));
    }
}

// scriptpubkeyman.cpp:1126: on an unlocked wallet, a stored SLH-DSA record that does not decrypt under the wallet's master
// key contributes no secret: the private descriptor string does not contain it.
BOOST_AUTO_TEST_CASE(unlocked_wallet_skips_crypted_slh_record_that_does_not_decrypt)
{
    const KeysOfSeed a{KeysOf(0x93)};
    const wallet::CKeyingMaterial wrong_master(wallet::WALLET_CRYPTO_KEY_SIZE, 0x43);
    const wallet::CKeyingMaterial plain_a{a.sk.begin(), a.sk.end()};
    const Bytes pk_a{a.pk.begin(), a.pk.end()};

    wallet::CWallet w{m_node.chain.get(), "", wallet::CreateMockableWalletDatabase()};
    wallet::DescriptorScriptPubKeyMan* seed_spkm{wallet::CreateDescriptor(w, "mr(slh(" + SecretHex(0x31) + "))", /*success=*/true)};
    BOOST_REQUIRE(seed_spkm);
    BOOST_REQUIRE(w.EncryptWallet("pass"));
    BOOST_REQUIRE(w.Unlock("pass"));
    // Encrypted under a key the wallet does not hold: the decrypt inside GetP2MRSecretKeys returns no secret.
    auto spkm{LoadCrypted(w, a.pk, EncryptedRecord(wrong_master, plain_a, pk_a))};
    std::string out;
    BOOST_CHECK(spkm->GetDescriptorString(out, /*priv=*/true));
    BOOST_CHECK(out.find(HexStr(a.sk)) == std::string::npos);
}

// MNH-8.10 (F4): the block of an SLHSecretKey is cleansed when the key is destroyed. The block comes from the locked pool through
// secure_allocator, and the deleter of secure_unique_ptr frees it through secure_allocator::deallocate, which cleanses it before the
// pool takes it back. The pool keeps the block mapped after the free, so the bytes are read through the pool's pointer, volatile so
// that the read is not elided. Red under a deleter without memory_cleanse.
BOOST_AUTO_TEST_CASE(secure_allocator_cleanses_the_block_it_frees)
{
    constexpr size_t n{slhdsa::SECRET_KEY_SIZE};
    secure_allocator<unsigned char> alloc;
    unsigned char* block{alloc.allocate(n)};
    std::fill_n(block, n, 0xA5);
    alloc.deallocate(block, n);
    size_t nonzero{0};
    for (size_t i{0}; i < n; ++i) nonzero += static_cast<const volatile unsigned char*>(block)[i] != 0;
    BOOST_CHECK_EQUAL(nonzero, 0U);
}

BOOST_AUTO_TEST_CASE(slh_secret_storage_is_cleansed_when_the_key_is_destroyed)
{
    const unsigned char* storage{nullptr};
    {
        const SLHSecretKey key{KeyFilledWith(0x5C)};
        BOOST_REQUIRE(HoldsFill(key, 0x5C));
        storage = key.Span().data();
    }
    size_t nonzero{0};
    for (size_t i{0}; i < slhdsa::SECRET_KEY_SIZE; ++i) nonzero += static_cast<const volatile unsigned char*>(storage)[i] != 0;
    BOOST_CHECK_EQUAL(nonzero, 0U);
}

BOOST_AUTO_TEST_SUITE_END()

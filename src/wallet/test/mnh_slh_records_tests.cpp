// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// MNH-8.2 (ADR 0015): the records of a ranged SLH-DSA descriptor as the wallet loads them, and the refusal to encrypt the
// seed under a key of the wrong size. The vectors are the ones of src/test/data/mnh_hd_vectors.json.

#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <core_io.h>
#include <crypto/slhdsa.h>
#include <key_io.h>
#include <node/context.h>
#include <primitives/transaction.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/mnh_hd.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <set>
#include <sqlite3.h>
#include <streams.h>
#include <sync.h>
#include <test/data/mnh_hd_vectors.json.h>
#include <test/util/json.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <validation.h>
#include <wallet/db.h>
#include <wallet/rpc/backup.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/sqlite.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <functional>
#include <limits>
#include <memory>
#include <string>
#include <vector>

namespace wallet {
namespace {

UniValue ReadVectors()
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::mnh_hd_vectors));
    return data;
}

/** A ranged key expression on mnhregtest (coin 1h), as the vectors write it. */
std::string RangedText(const std::string& key) { return "mr(slh(" + key + "/1024h/1h/0h/0h/*h))"; }

/** A single-key P2MR descriptor `mr(slh(...))` of a fixed secret, checksummed as the descriptor RPCs take it. */
std::string SingleSecretDescriptor(uint8_t fill)
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    seed.fill(fill);
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    slhdsa::KeyGen(seed, sk, pk);
    const std::string text{"mr(slh(" + HexStr(sk) + "))"};
    return text + "#" + GetDescriptorChecksum(text);
}

/** Runs one RPC of the table, the way a JSON-RPC caller passes its parameters; an error comes back as its JSON text. The
 * wallet RPCs take their wallet context from the table's wrapper (interfaces.cpp), so the node context is all they need. */
UniValue CallRPC(node::NodeContext& node, const std::string& method, const UniValue& params)
{
    JSONRPCRequest request;
    request.context = &node;
    request.strMethod = method;
    request.params = params;
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    try {
        return tableRPC.execute(request);
    } catch (const UniValue& objError) {
        throw std::runtime_error(objError.write());
    }
}

/** The options of a send RPC that hand one descriptor over as solving data. */
UniValue SolvingDataOptions(const std::string& descriptor)
{
    UniValue descriptors{UniValue::VARR};
    descriptors.push_back(descriptor);
    UniValue solving_data{UniValue::VOBJ};
    solving_data.pushKV("descriptors", descriptors);
    UniValue options{UniValue::VOBJ};
    options.pushKV("solving_data", solving_data);
    return options;
}


/** A wallet loaded from a mock database that holds the ranged descriptor of the receive vector, and what `write` adds. */
struct LoadedWallet {
    std::shared_ptr<CWallet> wallet;
    DBErrors result;
};

LoadedWallet LoadRangedWallet(interfaces::Chain& chain, const std::function<void(WalletBatch&)>& write)
{
    SelectParams(ChainType::MNHREGTEST);
    const UniValue data{ReadVectors()};
    FlatSigningProvider keys;
    std::string error;
    auto parsed{Parse(RangedText(data["masters"]["random"]["master_test"].get_str()), keys, error)};
    BOOST_REQUIRE_EQUAL(parsed.size(), 1U);

    std::unique_ptr<WalletDatabase> database{CreateMockableWalletDatabase()};
    {
        WalletBatch batch(*database);
        BOOST_REQUIRE(batch.WriteDescriptor(uint256::ONE, WalletDescriptor(std::move(parsed[0]), 0, 0, 0, 0)));
        write(batch);
    }
    bilingual_str load_error;
    std::vector<bilingual_str> warnings;
    auto wallet{std::make_shared<CWallet>(&chain, "", std::move(database))};
    const DBErrors result{wallet->PopulateWalletFromDB(load_error, warnings)};
    return {wallet, result};
}

/** The records of a wallet database that a ranged descriptor writes: its descriptor, cache and seed records. */
size_t CountDescriptorRecords(WalletDatabase& database)
{
    size_t count{0};
    for (const std::string name : {"walletdescriptor", "walletdescriptorcache", "walletdescriptorslhentropy", "walletdescriptorslhcache"}) {
        DataStream prefix;
        prefix << name;
        auto batch{database.MakeBatch()};
        if (auto cursor{batch->GetNewPrefixCursor(prefix)}) {
            DataStream key, value;
            while (cursor->Next(key, value) == DatabaseCursor::Status::MORE) ++count;
        }
    }
    return count;
}

/** Refuses the COMMIT of every transaction its batch runs while *refuse is set: the database keeps nothing of it. */
class RefusedCommitExec : public SQliteExecHandler
{
    SQliteExecHandler m_base_exec;
    std::shared_ptr<const std::atomic<bool>> m_refuse;

public:
    explicit RefusedCommitExec(std::shared_ptr<const std::atomic<bool>> refuse) : m_refuse{std::move(refuse)} {}
    int Exec(SQLiteDatabase& database, const std::string& statement) override
    {
        if (statement == "COMMIT TRANSACTION" && m_refuse->load()) return SQLITE_BUSY;
        return m_base_exec.Exec(database, statement);
    }
};

/** An in-memory SQLite wallet database whose batches refuse their COMMIT while *refuse is set. */
class CommitRefusingDatabase : public InMemoryWalletDatabase
{
    std::shared_ptr<const std::atomic<bool>> m_refuse;

public:
    explicit CommitRefusingDatabase(std::shared_ptr<const std::atomic<bool>> refuse) : m_refuse{std::move(refuse)} {}
    std::unique_ptr<DatabaseBatch> MakeBatch() override
    {
        std::unique_ptr<DatabaseBatch> batch{SQLiteDatabase::MakeBatch()};
        static_cast<SQLiteBatch&>(*batch).SetExecHandler(std::make_unique<RefusedCommitExec>(m_refuse));
        return batch;
    }
};
/** Each send-style RPC of the table parses the solving descriptors it is given, then fails on funding: no coin is in the wallet. */
void ExpectRPCFailure(node::NodeContext& node, const std::string& method, const UniValue& params, const std::vector<std::string>& codes, size_t wiped)
{
    const size_t before{g_p2mr_secret_wipes};
    try {
        CallRPC(node, method, params);
        BOOST_ERROR(method + " unexpectedly succeeded");
    } catch (const std::runtime_error& e) {
        BOOST_TEST_MESSAGE(method << ": " << e.what());
        const std::string message{e.what()};
        BOOST_CHECK(std::any_of(codes.begin(), codes.end(), [&](const std::string& code) { return message.find("\"code\":" + code) != std::string::npos; }));
    }
    BOOST_CHECK_EQUAL(g_p2mr_secret_wipes - before, wiped);
}

/** The options of a send RPC that hand several descriptors over as solving data. */
UniValue SolvingDataOptions(const std::vector<std::string>& descriptors)
{
    UniValue list{UniValue::VARR};
    for (const std::string& descriptor : descriptors) list.push_back(descriptor);
    UniValue solving_data{UniValue::VOBJ};
    solving_data.pushKV("descriptors", list);
    UniValue options{UniValue::VOBJ};
    options.pushKV("solving_data", solving_data);
    return options;
}

/** The table's wallet of the send and funding RPCs: created and loaded in the wallet context of the test, synced with the tip,
 * and holding no coins, so each call fails on funding after it has parsed the solving data it is given. m_address is what
 * m_desc (SingleSecretDescriptor(0x41), as the send test uses it) derives. */
struct FundingRPCSetup : public WalletTestingSetup {
    std::string m_desc{SingleSecretDescriptor(0x41)};
    std::string m_address;
    std::shared_ptr<CWallet> m_funding_wallet;

    FundingRPCSetup() : WalletTestingSetup{ChainType::MNHREGTEST}
    {
        SelectParams(ChainType::MNHREGTEST);
        WalletContext& ctx{*Assert(m_wallet_loader->context())};
        m_funding_wallet = TestCreateWallet(ctx);
        BOOST_REQUIRE(m_funding_wallet);
        if (GetWallets(ctx).empty()) AddWallet(ctx, m_funding_wallet); // the table's wrapper serves the wallets of the context
        BOOST_REQUIRE_EQUAL(GetWallets(ctx).size(), 1U);
        // Synced with the tip: the RPCs wait for the wallet to catch up, and no block notifications reach this wallet.
        int tip_height{0};
        uint256 tip_hash;
        {
            LOCK(::cs_main);
            const CBlockIndex& tip{*Assert(m_node.chainman)->ActiveChain().Tip()};
            tip_height = tip.nHeight;
            tip_hash = tip.GetBlockHash();
        }
        WITH_LOCK(m_funding_wallet->cs_wallet, m_funding_wallet->SetLastBlockProcessed(tip_height, tip_hash));
        UniValue derive_params{UniValue::VARR};
        derive_params.push_back(m_desc);
        m_address = CallRPC(m_node, "deriveaddresses", derive_params)[0].get_str();
    }

    ~FundingRPCSetup()
    {
        WalletContext& ctx{*Assert(m_wallet_loader->context())};
        RemoveWallet(ctx, m_funding_wallet, /*load_on_start=*/std::nullopt);
        TestUnloadWallet(std::move(m_funding_wallet));
    }
};

} // namespace

BOOST_AUTO_TEST_SUITE(mnh_slh_records_tests)

BOOST_FIXTURE_TEST_CASE(ranged_descriptors_are_stored_only_with_their_transaction, TestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const UniValue data{ReadVectors()};
    const auto entropy{ParseHex(data["receive_mnhregtest"]["entropy"].get_str())};
    const CKeyingMaterial seed(entropy.begin(), entropy.end());
    const std::string master{data["masters"]["random"]["master_test"].get_str()};
    // The receive (0h) and the change (1h) descriptor of the seed on mnhregtest, as sethdwords adds them
    auto parse{[&](const std::string& change) {
        FlatSigningProvider keys;
        std::string error;
        auto parsed{Parse("mr(slh(" + master + "/1024h/1h/0h/" + change + "h/*h))", keys, error)};
        BOOST_REQUIRE_EQUAL(parsed.size(), 1U);
        return std::make_pair(WalletDescriptor(std::move(parsed[0]), 0, 0, MNH_SEED_KEYPOOL_SIZE, 0), keys);
    }};

    auto wallet{std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase())};
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);

    // Rolled back: once the caller removes what it added, neither memory nor disk keeps any of it.
    {
        WalletBatch batch(wallet->GetDatabase());
        BOOST_REQUIRE(batch.TxnBegin());
        std::vector<uint256> ids;
        for (const char* change : {"0", "1"}) {
            auto [w_desc, keys] = parse(change);
            auto spkm{wallet->AddWalletDescriptor(batch, w_desc, keys)};
            BOOST_REQUIRE(spkm);
            BOOST_REQUIRE(spkm.value().get().SetRangedEntropy(batch, seed));
            ids.push_back(spkm.value().get().GetID());
        }
        BOOST_REQUIRE(batch.TxnAbort());
        for (const uint256& id : ids) wallet->RemoveScriptPubKeyMan(id);
        BOOST_CHECK(wallet->GetAllScriptPubKeyMans().empty());
        BOOST_CHECK_EQUAL(CountDescriptorRecords(wallet->GetDatabase()), 0U);
    }

    // Committed: both descriptors stay in memory, with their entropy and their cache, on disk.
    {
        WalletBatch batch(wallet->GetDatabase());
        BOOST_REQUIRE(batch.TxnBegin());
        for (const char* change : {"0", "1"}) {
            auto [w_desc, keys] = parse(change);
            auto spkm{wallet->AddWalletDescriptor(batch, w_desc, keys)};
            BOOST_REQUIRE(spkm);
            BOOST_REQUIRE(spkm.value().get().SetRangedEntropy(batch, seed));
        }
        BOOST_REQUIRE(batch.TxnCommit());
        BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), 2U);
        BOOST_CHECK(CountDescriptorRecords(wallet->GetDatabase()) > 0U);
    }
}

BOOST_FIXTURE_TEST_CASE(slh_records_are_checked_by_size_when_the_wallet_loads, TestingSetup)
{
    const uint256 id{uint256::ONE};
    const UniValue data{ReadVectors()};
    const auto entropy{ParseHex(data["receive_mnhregtest"]["entropy"].get_str())};

    // A cache record of the wrong size, an entropy record of the wrong size and an empty encrypted entropy record: each is CORRUPT.
    BOOST_CHECK(LoadRangedWallet(*m_node.chain, [&](WalletBatch& batch) {
        BOOST_CHECK(batch.WriteDescriptorSLHCache(id, 0, std::vector<unsigned char>(10, 0x01)));
    }).result == DBErrors::CORRUPT);
    BOOST_CHECK(LoadRangedWallet(*m_node.chain, [&](WalletBatch& batch) {
        BOOST_CHECK(batch.WriteDescriptorSLHEntropy(id, CKeyingMaterial(10, 0x01)));
    }).result == DBErrors::CORRUPT);
    BOOST_CHECK(LoadRangedWallet(*m_node.chain, [&](WalletBatch& batch) {
        BOOST_CHECK(batch.WriteCryptedDescriptorSLHEntropy(id, std::vector<unsigned char>{}));
    }).result == DBErrors::CORRUPT);

    // The same descriptor with the entropy of the vector, plaintext, loads.
    BOOST_CHECK(LoadRangedWallet(*m_node.chain, [&](WalletBatch& batch) {
        BOOST_CHECK(batch.WriteDescriptorSLHEntropy(id, CKeyingMaterial(entropy.begin(), entropy.end())));
    }).result == DBErrors::LOAD_OK);
}

BOOST_FIXTURE_TEST_CASE(seed_is_not_encrypted_under_a_key_of_the_wrong_size, TestingSetup)
{
    const UniValue data{ReadVectors()};
    const auto entropy{ParseHex(data["receive_mnhregtest"]["entropy"].get_str())};
    const auto loaded{LoadRangedWallet(*m_node.chain, [&](WalletBatch& batch) {
        BOOST_CHECK(batch.WriteDescriptorSLHEntropy(uint256::ONE, CKeyingMaterial(entropy.begin(), entropy.end())));
    })};
    BOOST_REQUIRE(loaded.result == DBErrors::LOAD_OK);

    LOCK(loaded.wallet->cs_wallet);
    DescriptorScriptPubKeyMan* spkm{nullptr};
    for (ScriptPubKeyMan* man : loaded.wallet->GetAllScriptPubKeyMans()) {
        spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(man);
    }
    BOOST_REQUIRE(spkm);
    WalletBatch batch(loaded.wallet->GetDatabase());
    // AES-256 takes a 32-byte key: a 16-byte one makes EncryptSecret fail, and Encrypt reports it.
    BOOST_CHECK(!spkm->Encrypt(CKeyingMaterial(16, 0x01), &batch));
}

BOOST_FIXTURE_TEST_CASE(removal_forgets_the_scripts_cached_for_the_manager, TestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const UniValue data{ReadVectors()};
    // The zero seed, whose master the vectors give: the wallet stores the identity of the master, and the seed gives it back
    const CKeyingMaterial seed(32, 0x00);
    FlatSigningProvider keys;
    std::string error;
    auto parsed{Parse(RangedText(data["masters"]["zero"]["identity_test"].get_str()), keys, error)};
    BOOST_REQUIRE_EQUAL(parsed.size(), 1U);
    WalletDescriptor w_desc(std::move(parsed[0]), 0, 0, MNH_SEED_KEYPOOL_SIZE, 0);

    auto wallet{std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase())};
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    WalletBatch batch(wallet->GetDatabase());
    BOOST_REQUIRE(batch.TxnBegin());
    auto spkm{wallet->AddWalletDescriptor(batch, w_desc, keys)};
    BOOST_REQUIRE(spkm);
    DescriptorScriptPubKeyMan& man{spkm.value().get()};
    BOOST_REQUIRE(man.SetRangedEntropy(batch, seed));
    // The top-up hands its scripts to the wallet, which caches them so that IsMine finds the manager of each one.
    BOOST_REQUIRE(man.TopUpWithDB(batch, 2));
    const auto scripts{man.GetScriptPubKeys()};
    BOOST_REQUIRE(!scripts.empty());
    const CScript script{*scripts.begin()};
    BOOST_CHECK(wallet->IsMine(script));

    const uint256 id{man.GetID()};
    wallet->RemoveScriptPubKeyMan(id);
    // Once the manager is removed, none of its scripts is the wallet's any more, and the wallet keeps no manager.
    BOOST_CHECK(!wallet->IsMine(script));
    BOOST_CHECK(wallet->GetAllScriptPubKeyMans().empty());
    BOOST_REQUIRE(batch.TxnAbort());
}

BOOST_FIXTURE_TEST_CASE(refused_commit_of_the_seed_stores_nothing, TestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const UniValue data{ReadVectors()};
    const auto entropy{ParseHex(data["receive_mnhregtest"]["entropy"].get_str())};
    const CKeyingMaterial seed(entropy.begin(), entropy.end());
    auto refuse{std::make_shared<std::atomic<bool>>(true)};

    auto wallet{std::make_shared<CWallet>(m_node.chain.get(), "", std::make_unique<CommitRefusingDatabase>(refuse))};
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);

    // The database refuses the COMMIT: sethdwords fails with its error, and the wallet keeps neither descriptor nor record.
    BOOST_CHECK_EXCEPTION(SetMenhirSeed(*wallet, seed), UniValue, [](const UniValue& err) {
        return err.find_value("message").get_str().find("could not be written") != std::string::npos;
    });
    BOOST_CHECK(wallet->GetAllScriptPubKeyMans().empty());
    BOOST_CHECK_EQUAL(CountDescriptorRecords(wallet->GetDatabase()), 0U);

    // Once the database accepts the COMMIT, the same seed is stored: both ranged descriptors of account 0'.
    refuse->store(false);
    BOOST_CHECK_NO_THROW(SetMenhirSeed(*wallet, seed));
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), 2U);
}

BOOST_FIXTURE_TEST_CASE(refused_seed_setup_throws_and_stores_nothing, TestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    auto refuse{std::make_shared<std::atomic<bool>>(true)};

    // A fresh wallet that is not blank: SetupWalletGeneration draws a seed for it, and the refused COMMIT fails it.
    auto wallet{std::make_shared<CWallet>(m_node.chain.get(), "", std::make_unique<CommitRefusingDatabase>(refuse))};
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);

    // The catch of SetupWalletGeneration rethrows the message of SetMenhirSeed as a runtime_error. That message carries
    // its "Error: " prefix once, at its source, and createwallet returns e.what() as it is (the RPC dispatcher turns the
    // runtime_error into RPC_MISC_ERROR with that text).
    std::string error_text;
    BOOST_CHECK_EXCEPTION(wallet->SetupWalletGeneration(), std::runtime_error, [&](const std::runtime_error& e) {
        error_text = e.what();
        return true;
    });
    BOOST_CHECK_EQUAL(error_text, "Error: The seed could not be written to the wallet database. Nothing was stored, so sethdwords can be run again");
    // Nothing of the seed is kept: no manager, no record, and no active P2MR manager on either branch.
    BOOST_CHECK(wallet->GetAllScriptPubKeyMans().empty());
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::P2MR, /*internal=*/false) == nullptr);
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::P2MR, /*internal=*/true) == nullptr);
    BOOST_CHECK_EQUAL(CountDescriptorRecords(wallet->GetDatabase()), 0U);
}

BOOST_FIXTURE_TEST_CASE(imported_master_derives_the_leaves_of_its_seed, TestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const UniValue data{ReadVectors()};
    const CKeyingMaterial seed(32, 0x00); // the zero seed of the vectors
    const std::string master{data["masters"]["zero"]["master_test"].get_str()};
    const std::string identity{data["masters"]["zero"]["identity_test"].get_str()};
    FlatSigningProvider keys;
    std::string error;

    // The private ranged descriptor of the MASTER carries this chain's version; the wallet keeps its public form only.
    auto priv{Parse(RangedText(master), keys, error)};
    BOOST_REQUIRE_EQUAL(priv.size(), 1U);
    const auto imported{GetRangedMaster(*priv[0])};
    BOOST_REQUIRE(imported);
    BOOST_CHECK_EQUAL(imported->version, mnh_hd::VERSION_TEST);
    BOOST_CHECK_EQUAL(imported->kc.size(), 64U);
    auto pub{WithoutRangedMaster(*priv[0])};
    BOOST_REQUIRE(pub);
    BOOST_CHECK(!pub->HavePrivateKeys(keys));
    BOOST_CHECK(!GetRangedMaster(*pub));

    // The leaves derived from the imported MASTER are the leaves of the seed that the MASTER comes from.
    auto leaves{[&](std::unique_ptr<Descriptor> desc, const CKeyingMaterial& secret) {
        auto wallet{std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase())};
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        WalletBatch batch(wallet->GetDatabase());
        BOOST_REQUIRE(batch.TxnBegin());
        WalletDescriptor w_desc(std::move(desc), 0, 0, MNH_SEED_KEYPOOL_SIZE, 0);
        auto spkm{wallet->AddWalletDescriptor(batch, w_desc, keys)};
        BOOST_REQUIRE(spkm);
        BOOST_REQUIRE(spkm.value().get().SetRangedEntropy(batch, secret));
        BOOST_REQUIRE(spkm.value().get().TopUpWithDB(batch, 2));
        BOOST_REQUIRE(batch.TxnCommit());
        return spkm.value().get().GetScriptPubKeys();
    }};
    const auto from_master{leaves(std::move(pub), imported->kc)};
    FlatSigningProvider words_keys;
    auto words{Parse(RangedText(identity), words_keys, error)};
    BOOST_REQUIRE_EQUAL(words.size(), 1U);
    const auto from_words{leaves(std::move(words[0]), seed)};
    BOOST_REQUIRE(!from_words.empty());
    // == on two unordered sets looks up each element of one in the other with that set's own hash, and each set has its
    // own random salt, so the result depends on the standard library (it held on libc++, not on libstdc++): compare the
    // scripts as ordered sets.
    BOOST_CHECK((std::set<CScript>(from_master.begin(), from_master.end()) == std::set<CScript>(from_words.begin(), from_words.end())));
}

BOOST_FIXTURE_TEST_CASE(locked_seed_draws_its_pool_refuses_when_empty_and_refills_on_unlock, TestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    const UniValue data{ReadVectors()};
    const CKeyingMaterial seed(32, 0x00);
    FlatSigningProvider keys;
    std::string error;
    auto parsed{Parse(RangedText(data["masters"]["zero"]["identity_test"].get_str()), keys, error)};
    BOOST_REQUIRE_EQUAL(parsed.size(), 1U);

    auto wallet{std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase())};
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    DescriptorScriptPubKeyMan* man{nullptr};
    {
        WalletBatch batch(wallet->GetDatabase());
        BOOST_REQUIRE(batch.TxnBegin());
        WalletDescriptor w_desc(std::move(parsed[0]), 0, 0, MNH_SEED_KEYPOOL_SIZE, 0);
        auto spkm{wallet->AddWalletDescriptor(batch, w_desc, keys)};
        BOOST_REQUIRE(spkm);
        man = &spkm.value().get();
        BOOST_REQUIRE(man->SetRangedEntropy(batch, seed));
        BOOST_REQUIRE(man->TopUpWithDB(batch));
        BOOST_REQUIRE(batch.TxnCommit());
    }
    BOOST_CHECK_EQUAL(man->GetKeyPoolSize(), MNH_SEED_KEYPOOL_SIZE);

    // Locked: the pool hands out its 100 keys, from memory. A ranged SLH descriptor is a P2MR descriptor (MNH-8.3):
    // the p2mr type matches its own, any other type is refused as inconsistent.
    const SecureString pass{"seed pass"};
    BOOST_REQUIRE(wallet->EncryptWallet(pass));
    BOOST_REQUIRE(wallet->Lock());
    BOOST_CHECK_THROW(man->GetNewDestination(OutputType::BECH32), std::runtime_error);
    for (unsigned int i{0}; i < MNH_SEED_KEYPOOL_SIZE; ++i) {
        BOOST_REQUIRE(man->GetNewDestination(OutputType::P2MR));
    }

    // Locked and empty: a clear error that says why, not the generic keypool message.
    const auto empty{man->GetNewDestination(OutputType::P2MR)};
    BOOST_REQUIRE(!empty);
    BOOST_CHECK_EQUAL(util::ErrorString(empty).original, "Error: The keypool of this seed is empty and the wallet is locked: unlock the wallet to derive more addresses");

    // Unlocked: the pool is refilled to 100 unused keys, with the progress in the log.
    {
        ASSERT_DEBUG_LOG("Menhir seed keypool: refilled 100 keys");
        BOOST_REQUIRE(wallet->Unlock(pass));
    }
    BOOST_CHECK_EQUAL(man->GetKeyPoolSize(), MNH_SEED_KEYPOOL_SIZE);
}

BOOST_FIXTURE_TEST_CASE(signature_counter_wraps_at_2_64_and_keeps_counting, TestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    // The 48-byte public key whose count is checked: the records are keyed by it, and the leaf of the witness names it.
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pubkey{};
    for (unsigned int i{0}; i < pubkey.size(); ++i) pubkey[i] = static_cast<unsigned char>(i);
    P2MRKey key{0x01};
    std::copy(pubkey.begin(), pubkey.end(), key.begin() + 1);

    // The witness of a signed P2MR input: [signature, leaf script, control block] (MNH-3).
    CScriptWitness witness;
    witness.stack.emplace_back(slhdsa::SIGNATURE_SIZE, 0x00);
    const CScript leaf{P2MRSingleKeyLeaf(pubkey)};
    witness.stack.emplace_back(leaf.begin(), leaf.end());
    witness.stack.emplace_back(std::vector<unsigned char>{TAPROOT_LEAF_TAPSCRIPT | 0x01});

    // The database holds the count at its maximum, written by an earlier run of the wallet.
    const auto loaded{LoadRangedWallet(*m_node.chain, [&](WalletBatch& batch) {
        BOOST_REQUIRE(batch.WriteP2MRSigCount(uint256::ONE, std::vector<unsigned char>{pubkey.begin(), pubkey.end()}, std::numeric_limits<uint64_t>::max()));
    })};
    BOOST_REQUIRE(loaded.result == DBErrors::LOAD_OK);
    LOCK(loaded.wallet->cs_wallet);
    auto* spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(loaded.wallet->GetScriptPubKeyMan(uint256::ONE))};
    BOOST_REQUIRE(spkm);
    BOOST_CHECK_EQUAL(spkm->GetP2MRSignatureCount(key), std::numeric_limits<uint64_t>::max());

    // One more signature wraps 2^64 to 0 instead of refusing it, and the count keeps moving.
    spkm->CountP2MRSignature(witness);
    BOOST_CHECK_EQUAL(spkm->GetP2MRSignatureCount(key), 0U);
    spkm->CountP2MRSignature(witness);
    BOOST_CHECK_EQUAL(spkm->GetP2MRSignatureCount(key), 1U);

    // A witness that is not a signed P2MR witness counts no signature.
    CScriptWitness not_p2mr{witness};
    not_p2mr.stack.pop_back();
    spkm->CountP2MRSignature(not_p2mr);
    BOOST_CHECK_EQUAL(spkm->GetP2MRSignatureCount(key), 1U);

    // A witness with a fourth element is not the witness of a signed P2MR input either: no signature is counted (MNH-8.3).
    CScriptWitness four{witness};
    four.stack.emplace_back(std::vector<unsigned char>{0x00});
    spkm->CountP2MRSignature(four);
    BOOST_CHECK_EQUAL(spkm->GetP2MRSignatureCount(key), 1U);
}

namespace {
//! A wallet whose seed (32 bytes of seed_byte, the identity_test master of the vectors) is drawn into its keypool: its keys.
struct SigningWallet {
    std::shared_ptr<CWallet> wallet;
    DescriptorScriptPubKeyMan* spkm;
};

SigningWallet MakeSigningWallet(interfaces::Chain& chain, const char* master, unsigned char seed_byte)
{
    SelectParams(ChainType::MNHREGTEST);
    const UniValue data{ReadVectors()};
    const CKeyingMaterial seed(32, seed_byte);
    FlatSigningProvider keys;
    std::string error;
    auto parsed{Parse(RangedText(data["masters"][master]["identity_test"].get_str()), keys, error)};
    BOOST_REQUIRE_EQUAL(parsed.size(), 1U);

    auto wallet{std::make_shared<CWallet>(&chain, "", CreateMockableWalletDatabase())};
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    DescriptorScriptPubKeyMan* spkm{nullptr};
    {
        WalletBatch batch(wallet->GetDatabase());
        BOOST_REQUIRE(batch.TxnBegin());
        WalletDescriptor w_desc(std::move(parsed[0]), 0, 0, MNH_SEED_KEYPOOL_SIZE, 0);
        auto added{wallet->AddWalletDescriptor(batch, w_desc, keys)};
        BOOST_REQUIRE(added);
        spkm = &added.value().get();
        BOOST_REQUIRE(spkm->SetRangedEntropy(batch, seed));
        BOOST_REQUIRE(spkm->TopUpWithDB(batch));
        BOOST_REQUIRE(batch.TxnCommit());
    }
    return {wallet, spkm};
}

//! The P2MR script of the first drawn key of a signing wallet.
CScript FirstP2MRScript(DescriptorScriptPubKeyMan& spkm)
{
    const auto dest{spkm.GetNewDestination(OutputType::P2MR)};
    BOOST_REQUIRE_MESSAGE(dest, util::ErrorString(dest).original);
    return GetScriptForDestination(*dest);
}

//! The key id of the leaf of a witness [signature, leaf, control, ...] that the manager wrote.
P2MRKey WitnessLeafKey(const CScriptWitness& witness)
{
    BOOST_REQUIRE_GE(witness.stack.size(), 3U);
    const CScript leaf{witness.stack[1].begin(), witness.stack[1].end()};
    const auto key{P2MRLeafKey(leaf)};
    BOOST_REQUIRE(key);
    return *key;
}
} // namespace

BOOST_FIXTURE_TEST_CASE(input_refused_by_signing_is_not_counted, TestingSetup)
{
    // MNH-8.3, AUD-20261204-9: an input that SignTransaction refuses is not counted, though its witness was written. The coin has no
    // amount (MAX_MONEY): the signature is written, and the input is then refused with "Missing amount".
    auto sw{MakeSigningWallet(*m_node.chain, "zero", 0x00)};
    LOCK(sw.wallet->cs_wallet);
    const COutPoint outpoint{Txid::FromUint256(uint256::ONE), 0};
    const std::map<COutPoint, Coin> coins{{outpoint, Coin{CTxOut{MAX_MONEY, FirstP2MRScript(*sw.spkm)}, 1, false}}};
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(CAmount{1000}, CScript{} << OP_TRUE);
    std::map<int, bilingual_str> input_errors;
    BOOST_CHECK(!sw.spkm->SignTransaction(tx, coins, SIGHASH_DEFAULT, input_errors));
    BOOST_REQUIRE_EQUAL(input_errors.count(0), 1U);
    BOOST_CHECK_EQUAL(input_errors.at(0).original, "Missing amount");
    BOOST_CHECK_EQUAL(sw.spkm->GetP2MRSignatureCount(WitnessLeafKey(tx.vin[0].scriptWitness)), 0U);
}

BOOST_FIXTURE_TEST_CASE(unchanged_witness_is_not_counted, TestingSetup)
{
    // MNH-8.3, AUD-20261204-9: a witness this manager does not change is an old signature. The input holds a signature of another key:
    // this manager cannot sign it, verifies it and leaves it as it is, and the signature is not counted for this manager.
    auto other{MakeSigningWallet(*m_node.chain, "ff", 0xff)};
    auto sw{MakeSigningWallet(*m_node.chain, "zero", 0x00)};
    LOCK(other.wallet->cs_wallet);
    const CScript other_spk{FirstP2MRScript(*other.spkm)};
    const COutPoint outpoint{Txid::FromUint256(uint256::ONE), 0};
    const std::map<COutPoint, Coin> coins{{outpoint, Coin{CTxOut{CAmount{1000}, other_spk}, 1, false}}};
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(CAmount{900}, CScript{} << OP_TRUE);
    std::map<int, bilingual_str> input_errors;
    BOOST_REQUIRE(other.spkm->SignTransaction(tx, coins, SIGHASH_DEFAULT, input_errors));
    const P2MRKey foreign{WitnessLeafKey(tx.vin[0].scriptWitness)};
    BOOST_REQUIRE_EQUAL(other.spkm->GetP2MRSignatureCount(foreign), 1U);
    const auto signed_by_other{tx.vin[0].scriptWitness.stack};

    LOCK(sw.wallet->cs_wallet);
    input_errors.clear();
    sw.spkm->SignTransaction(tx, coins, SIGHASH_DEFAULT, input_errors);
    BOOST_CHECK(tx.vin[0].scriptWitness.stack == signed_by_other);
    BOOST_CHECK_EQUAL(sw.spkm->GetP2MRSignatureCount(foreign), 0U);
}

BOOST_FIXTURE_TEST_CASE(signature_counts_are_checked_by_the_size_of_their_key, TestingSetup)
{
    // A count of a key that is not an SLH-DSA public key is CORRUPT; the same count of a key of the right size loads.
    const auto corrupt{LoadRangedWallet(*m_node.chain, [&](WalletBatch& batch) {
        BOOST_REQUIRE(batch.WriteP2MRSigCount(uint256::ONE, std::vector<unsigned char>(10, 0x01), 1));
    })};
    BOOST_CHECK(corrupt.result == DBErrors::CORRUPT);

    const auto loaded{LoadRangedWallet(*m_node.chain, [&](WalletBatch& batch) {
        BOOST_REQUIRE(batch.WriteP2MRSigCount(uint256::ONE, std::vector<unsigned char>(slhdsa::PUBLIC_KEY_SIZE, 0x01), 1));
    })};
    BOOST_CHECK(loaded.result == DBErrors::LOAD_OK);
}

// MNH-8.7: the send RPCs parse solving_data.descriptors into the external provider of their CCoinControl, which their guard
// wipes when the RPC exits. The wallet holds no coins, so each call fails while it funds; the guard runs on that exit too.
// The error is checked to be the funding error, so a call that failed before its guard cannot pass for one that ran it.
BOOST_FIXTURE_TEST_CASE(send_rpcs_wipe_the_solving_descriptors_they_parse, WalletTestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    WalletContext& ctx{*Assert(m_wallet_loader->context())};
    auto wallet{TestCreateWallet(ctx)};
    BOOST_REQUIRE(wallet);
    if (GetWallets(ctx).empty()) AddWallet(ctx, wallet); // the table's wrapper serves the wallets of the context
    BOOST_REQUIRE_EQUAL(GetWallets(ctx).size(), 1U);
    // Synced with the tip: the RPCs wait for the wallet to catch up, and no block notifications reach this wallet.
    const CBlockIndex& tip{*Assert(m_node.chainman)->ActiveChain().Tip()};
    WITH_LOCK(wallet->cs_wallet, wallet->SetLastBlockProcessed(tip.nHeight, tip.GetBlockHash()));
    const std::string desc{SingleSecretDescriptor(0x41)};
    UniValue derive_params{UniValue::VARR};
    derive_params.push_back(desc);
    const std::string address{CallRPC(m_node, "deriveaddresses", derive_params)[0].get_str()};
    const UniValue no_value{};
    // Each call must reach the funding error (RPC_WALLET_INSUFFICIENT_FUNDS), so that a call that failed before its guard
    // cannot pass for one that ran it. The guard runs when the RPC exits, the funding error included.
    const auto expect_funding_failure{[&](const std::string& method, const UniValue& params, size_t wiped) {
        const size_t before{g_p2mr_secret_wipes};
        try {
            CallRPC(m_node, method, params);
            BOOST_ERROR(method + " unexpectedly succeeded");
        } catch (const std::runtime_error& e) {
            BOOST_TEST_MESSAGE(method << ": " << e.what());
            const std::string message{e.what()};
            BOOST_CHECK(message.find("\"code\":-6") != std::string::npos || message.find("\"code\":-4") != std::string::npos);
        }
        BOOST_CHECK_EQUAL(g_p2mr_secret_wipes - before, wiped); // coin_control.m_external_provider, wiped at the RPC's exit
    }};

    UniValue outputs{UniValue::VOBJ};
    outputs.pushKV(address, UniValue{0.001});
    UniValue send_params{UniValue::VARR};
    send_params.push_back(outputs);
    send_params.push_back(no_value);
    send_params.push_back(no_value);
    send_params.push_back(no_value);
    send_params.push_back(SolvingDataOptions(desc));
    expect_funding_failure("send", send_params, 1U);

    UniValue recipients{UniValue::VARR};
    recipients.push_back(address);
    UniValue sendall_params{UniValue::VARR};
    sendall_params.push_back(recipients);
    sendall_params.push_back(no_value);
    sendall_params.push_back(no_value);
    sendall_params.push_back(no_value);
    sendall_params.push_back(SolvingDataOptions(desc));
    // sendall takes no solving data (it never calls FundTransaction): nothing is parsed, so its provider holds no secret.
    expect_funding_failure("sendall", sendall_params, 0U);

    UniValue output{UniValue::VOBJ};
    output.pushKV(address, UniValue{0.001});
    UniValue outputs_list{UniValue::VARR};
    outputs_list.push_back(output);
    UniValue wcf_params{UniValue::VARR};
    wcf_params.push_back(UniValue{UniValue::VARR});
    wcf_params.push_back(outputs_list);
    wcf_params.push_back(no_value);
    wcf_params.push_back(SolvingDataOptions(desc));
    expect_funding_failure("walletcreatefundedpsbt", wcf_params, 1U);

    RemoveWallet(ctx, wallet, /*load_on_start=*/std::nullopt);
    TestUnloadWallet(std::move(wallet));
}

// MNH-8.7: the SLH-DSA secrets that one descriptor's records hold are gathered in a local map, which its guard wipes when the
// load of that descriptor ends. The secret and its public key are the ones of SingleSecretDescriptor.
BOOST_FIXTURE_TEST_CASE(loaded_slh_secrets_are_wiped_when_the_descriptor_load_ends, TestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    seed.fill(0x42);
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    slhdsa::KeyGen(seed, sk, pk);
    const std::string text{"mr(slh(" + HexStr(sk) + "))"};
    FlatSigningProvider keys;
    std::string error;
    auto parsed{Parse(text, keys, error)};
    BOOST_REQUIRE_EQUAL(parsed.size(), 1U);

    std::unique_ptr<WalletDatabase> database{CreateMockableWalletDatabase()};
    {
        WalletBatch batch(*database);
        BOOST_REQUIRE(batch.WriteDescriptor(uint256::ONE, WalletDescriptor(std::move(parsed[0]), 0, 0, 0, 0)));
        const std::vector<unsigned char> pubkey(pk.begin(), pk.end());
        const std::vector<unsigned char, secure_allocator<unsigned char>> secret(sk.begin(), sk.end());
        BOOST_REQUIRE(batch.WriteDescriptorSLHKey(uint256::ONE, pubkey, secret));
    }
    bilingual_str load_error;
    std::vector<bilingual_str> warnings;
    auto wallet{std::make_shared<CWallet>(m_node.chain.get(), "", std::move(database))};
    const size_t before{g_p2mr_secret_wipes};
    const DBErrors result{wallet->PopulateWalletFromDB(load_error, warnings)};
    BOOST_CHECK(result == DBErrors::LOAD_OK);
    BOOST_CHECK_EQUAL(g_p2mr_secret_wipes - before, 1U); // slh_keys of the one descriptor
}

// MNH-8.10 (F2): fundrawtransaction parses solving_data.descriptors into the external provider of its CCoinControl, which the
// guard wipes when the RPC exits. The wallet holds no coins, so the call fails on funding after the parse.
BOOST_FIXTURE_TEST_CASE(fundrawtransaction_wipes_the_solving_descriptors_it_parses, FundingRPCSetup)
{
    CMutableTransaction mtx;
    mtx.vout.emplace_back(1000, GetScriptForDestination(DecodeDestination(m_address)));
    UniValue params{UniValue::VARR};
    params.push_back(EncodeHexTx(CTransaction{mtx}));
    UniValue options{SolvingDataOptions({m_desc})};
    options.pushKV("fee_rate", 10); // no fee estimate exists on this chain: the call would fail before it parses
    params.push_back(options);
    ExpectRPCFailure(m_node, "fundrawtransaction", params, {"-4", "-6"}, 1U);
}

// MNH-8.10 (F2): FundTransaction parses each solving descriptor into its own provider and merges it into the CCoinControl. A merge
// keeps in its source the entries that the destination already holds, so the second copy of one descriptor stays in its provider:
// that provider's guard wipes it, and the guard of the RPC wipes the merged copy. Two copies are wiped in all.
BOOST_FIXTURE_TEST_CASE(solving_descriptors_are_wiped_after_they_merge, FundingRPCSetup)
{
    UniValue outputs{UniValue::VOBJ};
    outputs.pushKV(m_address, UniValue{0.001});
    UniValue params{UniValue::VARR};
    params.push_back(outputs);
    params.push_back(UniValue{});
    params.push_back(UniValue{});
    params.push_back(UniValue{});
    UniValue options{SolvingDataOptions({m_desc, m_desc})};
    options.pushKV("fee_rate", 10);
    params.push_back(options);
    ExpectRPCFailure(m_node, "send", params, {"-4", "-6"}, 2U);
}

// MNH-8.10 (F3): a solving descriptor that does not parse, after one that did: the first one's secret is wiped on the error path.
BOOST_FIXTURE_TEST_CASE(solving_descriptors_are_wiped_when_a_later_one_fails_to_parse, FundingRPCSetup)
{
    UniValue options{SolvingDataOptions({m_desc, "not-a-descriptor"})};
    options.pushKV("fee_rate", 10);
    const UniValue no_value{};
    UniValue outputs{UniValue::VOBJ};
    outputs.pushKV(m_address, UniValue{0.001});
    UniValue outputs_list{UniValue::VARR};
    outputs_list.push_back(outputs);

    UniValue send_params{UniValue::VARR};
    send_params.push_back(outputs);
    send_params.push_back(no_value);
    send_params.push_back(no_value);
    send_params.push_back(no_value);
    send_params.push_back(options);
    ExpectRPCFailure(m_node, "send", send_params, {"-8"}, 1U);

    UniValue wcf_params{UniValue::VARR};
    wcf_params.push_back(UniValue{UniValue::VARR});
    wcf_params.push_back(outputs_list);
    wcf_params.push_back(no_value);
    wcf_params.push_back(options);
    ExpectRPCFailure(m_node, "walletcreatefundedpsbt", wcf_params, {"-8"}, 1U);

    CMutableTransaction mtx;
    mtx.vout.emplace_back(1000, GetScriptForDestination(DecodeDestination(m_address)));
    UniValue fund_params{UniValue::VARR};
    fund_params.push_back(EncodeHexTx(CTransaction{mtx}));
    fund_params.push_back(options);
    ExpectRPCFailure(m_node, "fundrawtransaction", fund_params, {"-8"}, 1U);
}

// MNH-8.6 site, F3: importdescriptors parses a request's descriptor into keys; the range check of that request then fails. The
// RPC reports the failure in its result, and the request's guard has run by then.
BOOST_FIXTURE_TEST_CASE(importdescriptors_wipes_a_request_that_fails_after_its_parse, FundingRPCSetup)
{
    UniValue request{UniValue::VOBJ};
    request.pushKV("desc", m_desc);
    request.pushKV("timestamp", "now");
    request.pushKV("range", 1); // the descriptor is not ranged
    UniValue requests{UniValue::VARR};
    requests.push_back(request);
    UniValue params{UniValue::VARR};
    params.push_back(requests);
    const size_t before{g_p2mr_secret_wipes};
    const UniValue result{CallRPC(m_node, "importdescriptors", params)};
    BOOST_CHECK(!result[0]["success"].get_bool());
    BOOST_CHECK_EQUAL(g_p2mr_secret_wipes - before, 1U); // keys: the parsed secret
}

// MNH-8.10 (F3): the load of one descriptor fails on a record after the one that holds a secret, and the secret is wiped on that
// error path too. The records of a descriptor are read in the order of their public keys: the valid one (first byte below 0xff)
// comes first, and the record with the 0xff key fails the check that its secret derives its public key.
BOOST_FIXTURE_TEST_CASE(loaded_slh_secrets_are_wiped_when_a_later_record_is_corrupt, TestingSetup)
{
    SelectParams(ChainType::MNHREGTEST);
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    seed.fill(0x42);
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    slhdsa::KeyGen(seed, sk, pk);
    BOOST_REQUIRE(pk[0] < 0xff);
    const std::string text{"mr(slh(" + HexStr(sk) + "))"};
    FlatSigningProvider keys;
    std::string error;
    auto parsed{Parse(text, keys, error)};
    BOOST_REQUIRE_EQUAL(parsed.size(), 1U);

    std::unique_ptr<WalletDatabase> database{CreateMockableWalletDatabase()};
    {
        WalletBatch batch(*database);
        BOOST_REQUIRE(batch.WriteDescriptor(uint256::ONE, WalletDescriptor(std::move(parsed[0]), 0, 0, 0, 0)));
        const std::vector<unsigned char> pubkey(pk.begin(), pk.end());
        const std::vector<unsigned char, secure_allocator<unsigned char>> secret(sk.begin(), sk.end());
        BOOST_REQUIRE(batch.WriteDescriptorSLHKey(uint256::ONE, pubkey, secret));
        const std::vector<unsigned char> other_pubkey(slhdsa::PUBLIC_KEY_SIZE, 0xff);
        BOOST_REQUIRE(batch.WriteDescriptorSLHKey(uint256::ONE, other_pubkey, secret));
    }
    bilingual_str load_error;
    std::vector<bilingual_str> warnings;
    auto wallet{std::make_shared<CWallet>(m_node.chain.get(), "", std::move(database))};
    const size_t before{g_p2mr_secret_wipes};
    const DBErrors result{wallet->PopulateWalletFromDB(load_error, warnings)};
    BOOST_CHECK(result == DBErrors::CORRUPT);
    BOOST_CHECK_EQUAL(g_p2mr_secret_wipes - before, 1U); // slh_keys: the valid record, read before the corrupt one
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet

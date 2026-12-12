// Copyright (c) 2021-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <crypto/slhdsa.h>
#include <kernel/chainparams.h>
#include <key.h>
#include <key_io.h>
#include <primitives/transaction.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <util/strencodings.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>

#include <boost/test/unit_test.hpp>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(spend_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(max_signed_input_size_uses_external_outpoint)
{
    const CKey key{GenerateRandomKey()};
    FillableSigningProvider provider;
    BOOST_REQUIRE(provider.AddKey(key));

    const CTxOut txout{COIN, GetScriptForDestination(PKHash{key.GetPubKey()})};
    const COutPoint outpoint{Txid{}, 0};
    CCoinControl coin_control;
    coin_control.Select(outpoint).SetTxOut(txout);

    const int low_r{CalculateMaximumSignedInputSize(txout, COutPoint{}, &provider, /*can_grind_r=*/true, &coin_control)};
    const int high_r{CalculateMaximumSignedInputSize(txout, outpoint, &provider, /*can_grind_r=*/true, &coin_control)};
    BOOST_CHECK_EQUAL(high_r, low_r + 1);
}

BOOST_FIXTURE_TEST_CASE(SubtractFee, TestChain100Setup)
{
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);

    // Check that a subtract-from-recipient transaction slightly less than the
    // coinbase input amount does not create a change output (because it would
    // be uneconomical to add and spend the output), and make sure it pays the
    // leftover input amount which would have been change to the recipient
    // instead of the miner.
    auto check_tx = [&wallet](CAmount leftover_input_amount) {
        CRecipient recipient{PubKeyDestination({}), 50 * COIN - leftover_input_amount, /*subtract_fee=*/true};
        CCoinControl coin_control;
        coin_control.m_feerate.emplace(10000);
        coin_control.fOverrideFeeRate = true;
        // We need to use a change type with high cost of change so that the leftover amount will be dropped to fee instead of added as a change output
        coin_control.m_change_type = OutputType::LEGACY;
        auto res = CreateTransaction(*wallet, {recipient}, /*change_pos=*/std::nullopt, coin_control);
        BOOST_CHECK(res);
        const auto& txr = *res;
        BOOST_CHECK_EQUAL(txr.tx->vout.size(), 1);
        BOOST_CHECK_EQUAL(txr.tx->vout[0].nValue, recipient.nAmount + leftover_input_amount - txr.fee);
        BOOST_CHECK_GT(txr.fee, 0);
        return txr.fee;
    };

    // Send full input amount to recipient, check that only nonzero fee is
    // subtracted (to_reduce == fee).
    const CAmount fee{check_tx(0)};

    // Send slightly less than full input amount to recipient, check leftover
    // input amount is paid to recipient not the miner (to_reduce == fee - 123)
    BOOST_CHECK_EQUAL(fee, check_tx(123));

    // Send full input minus fee amount to recipient, check leftover input
    // amount is paid to recipient not the miner (to_reduce == 0)
    BOOST_CHECK_EQUAL(fee, check_tx(fee));

    // Send full input minus more than the fee amount to recipient, check
    // leftover input amount is paid to recipient not the miner (to_reduce ==
    // -123). This overpays the recipient instead of overpaying the miner more
    // than double the necessary fee.
    BOOST_CHECK_EQUAL(fee, check_tx(fee + 123));
}

BOOST_FIXTURE_TEST_CASE(wallet_duplicated_preset_inputs_test, TestChain100Setup)
{
    // Verify that the wallet's Coin Selection process does not include pre-selected inputs twice in a transaction.

    // Add 4 spendable UTXO, 50 BTC each, to the wallet (total balance 200 BTC)
    for (int i = 0; i < 4; i++) CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);

    LOCK(wallet->cs_wallet);
    auto available_coins = AvailableCoins(*wallet);
    std::vector<COutput> coins = available_coins.All();
    // Preselect the first 3 UTXO (150 BTC total)
    std::set<COutPoint> preset_inputs = {coins[0].outpoint, coins[1].outpoint, coins[2].outpoint};

    // Try to create a tx that spends more than what preset inputs + wallet selected inputs are covering for.
    // The wallet can cover up to 200 BTC, and the tx target is 299 BTC.
    std::vector<CRecipient> recipients{{*Assert(wallet->GetNewDestination(OutputType::BECH32, "dummy")),
                                           /*nAmount=*/299 * COIN, /*fSubtractFeeFromAmount=*/true}};
    CCoinControl coin_control;
    coin_control.m_allow_other_inputs = true;
    for (const auto& outpoint : preset_inputs) {
        coin_control.Select(outpoint);
    }

    // Attempt to send 299 BTC from a wallet that only has 200 BTC. The wallet should exclude
    // the preset inputs from the pool of available coins, realize that there is not enough
    // money to fund the 299 BTC payment, and fail with "Insufficient funds".
    //
    // Even with SFFO, the wallet can only afford to send 200 BTC.
    // If the wallet does not properly exclude preset inputs from the pool of available coins
    // prior to coin selection, it may create a transaction that does not fund the full payment
    // amount or, through SFFO, incorrectly reduce the recipient's amount by the difference
    // between the original target and the wrongly counted inputs (in this case 99 BTC)
    // so that the recipient's amount is no longer equal to the user's selected target of 299 BTC.

    // First case, use 'subtract_fee_from_outputs=true'
    BOOST_CHECK(!CreateTransaction(*wallet, recipients, /*change_pos=*/std::nullopt, coin_control));

    // Second case, don't use 'subtract_fee_from_outputs'.
    recipients[0].fSubtractFeeFromAmount = false;
    BOOST_CHECK(!CreateTransaction(*wallet, recipients, /*change_pos=*/std::nullopt, coin_control));
}

//! The descriptor key slh(HEX) for a deterministic SLH-DSA key: the 192-hex secret form, or the 96-hex public form.
static std::string SLHKeyText(unsigned char tag, bool secret)
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    seed.fill(tag);
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    slhdsa::KeyGen(seed, sk, pk);
    return secret ? "slh(" + HexStr(sk) + ")" : "slh(" + HexStr(pk) + ")";
}

// P2MR signing needs consensus.p2mr, so the P2MR cases run on mnhregtest; -regtest refuses them (MNH-47).
struct MnhRegtestBasicSetup : public BasicTestingSetup {
    MnhRegtestBasicSetup() : BasicTestingSetup{ChainType::MNHREGTEST} {}
};
// No block is mined: on mnhregtest every output must be P2MR (pq_only_outputs), so TestChain100Setup's coinbase cannot be used.
struct MnhRegtestChainSetup : public TestingSetup {
    MnhRegtestChainSetup() : TestingSetup{ChainType::MNHREGTEST} {}
};

BOOST_FIXTURE_TEST_CASE(p2mr_input_estimate_is_the_real_weight, MnhRegtestBasicSetup)
{
    // Single leaf; two owned leaves (the shorter control block wins); only a depth-2 leaf is owned.
    const std::vector<std::string> descriptors{
        "mr(" + SLHKeyText(0x81, true) + ")",
        "mr({{pk(" + SLHKeyText(0x82, true) + "),pk(" + SLHKeyText(0x83, true) + ")},pk(" + SLHKeyText(0x84, true) + ")})",
        "mr({{pk(" + SLHKeyText(0x85, true) + "),pk(" + SLHKeyText(0x86, false) + ")},pk(" + SLHKeyText(0x87, false) + ")})",
    };
    for (const std::string& text : descriptors) {
        FlatSigningProvider parsed;
        std::string error;
        const auto descs = Parse(text, parsed, error, /*require_checksum=*/false);
        BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
        std::vector<CScript> scripts;
        FlatSigningProvider provider;
        BOOST_REQUIRE(descs[0]->Expand(0, parsed, scripts, provider));
        descs[0]->ExpandPrivate(0, parsed, provider);
        const CScript spk{scripts.at(0)};
        const CAmount amount{COIN};
        const CTxOut txout{amount, spk};

        // The estimate: a dummy spend whose placeholder has the size of a real SLH-DSA signature.
        const int estimate{CalculateMaximumSignedInputSize(txout, COutPoint{}, &provider, /*can_grind_r=*/false, nullptr)};
        SignatureData dummy;
        BOOST_REQUIRE(ProduceSignature(provider, DUMMY_MAXIMUM_SIGNATURE_CREATOR, spk, dummy, /*p2mr=*/true));
        BOOST_REQUIRE_EQUAL(dummy.scriptWitness.stack[0].size(), slhdsa::SIGNATURE_SIZE);

        // The same input signed for real, with the wallet's own signer.
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint{Txid{}, 0});
        tx.vout.emplace_back(amount - 1000, CScript() << OP_TRUE);
        PrecomputedTransactionData txdata;
        txdata.Init(CTransaction{tx}, {txout}, /*force=*/true);
        const MutableTransactionSignatureCreator creator{tx, /*input_idx=*/0, amount, &txdata, SignOptions{}};
        SignatureData real;
        BOOST_REQUIRE(ProduceSignature(provider, creator, spk, real, /*p2mr=*/true));

        const int64_t real_witness{static_cast<int64_t>(GetSerializeSize(real.scriptWitness.stack))};
        BOOST_CHECK_EQUAL(static_cast<int64_t>(GetSerializeSize(dummy.scriptWitness.stack)), real_witness);
        const int64_t real_weight{(32 + 4 + 4 + 1) * WITNESS_SCALE_FACTOR + real_witness};
        BOOST_CHECK_EQUAL(estimate, GetVirtualTransactionSize(real_weight, 0, 0));
    }
}

BOOST_FIXTURE_TEST_CASE(p2mr_wallet_sizes_the_leaves_it_knows, MnhRegtestChainSetup)
{
    // An mr() whose secret keys the wallet holds is sized like a provider's, with or without coin control. One the wallet
    // can only watch is sized too, with the placeholder of a real signature: the wallet knows the leaf (MNH-8.4). A leaf the
    // wallet has never seen is not sized.
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), GenerateRandomKey());
    LOCK(wallet->cs_wallet);
    const auto import = [&](const std::string& text) {
        LOCK(wallet->cs_wallet); // lambdas do not inherit the lock taken above
        FlatSigningProvider keys;
        std::string error;
        auto descs = Parse(text, keys, error, /*require_checksum=*/false);
        BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
        WalletDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 1);
        Assert(wallet->AddWalletDescriptor(w_desc, keys, "", /*internal=*/false));
    };
    const auto script_of = [](const std::string& text) {
        FlatSigningProvider keys;
        std::string error;
        auto descs = Parse(text, keys, error, /*require_checksum=*/false);
        BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
        std::vector<CScript> scripts;
        FlatSigningProvider expanded;
        BOOST_REQUIRE(descs[0]->Expand(0, keys, scripts, expanded));
        return scripts.at(0);
    };
    const std::string secret_text{"mr(" + SLHKeyText(0x91, true) + ")"};
    const std::string watch_text{"mr(" + SLHKeyText(0x92, false) + ")"};
    import(secret_text);
    import(watch_text);

    // The reference: the secret descriptor expanded outside any wallet.
    FlatSigningProvider parsed;
    std::string error;
    auto ref = Parse(secret_text, parsed, error, /*require_checksum=*/false);
    BOOST_REQUIRE_MESSAGE(ref.size() == 1, error);
    std::vector<CScript> scripts;
    FlatSigningProvider expanded;
    BOOST_REQUIRE(ref[0]->Expand(0, parsed, scripts, expanded));
    ref[0]->ExpandPrivate(0, parsed, expanded);
    const CTxOut owned{COIN, scripts.at(0)};
    const int reference{CalculateMaximumSignedInputSize(owned, COutPoint{}, &expanded, /*can_grind_r=*/false, nullptr)};
    BOOST_REQUIRE(reference > 0);
    BOOST_CHECK_EQUAL(CalculateMaximumSignedInputSize(owned, wallet.get(), nullptr), reference);

    // Transaction-level estimate, without coin control (the nullptr branch) and with one.
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid{}, 0});
    tx.vout.emplace_back(COIN - 1000, CScript() << OP_TRUE);
    CCoinControl coin_control;
    BOOST_CHECK_GT(CalculateMaximumSignedTxSize(CTransaction{tx}, wallet.get(), {owned}, nullptr).vsize, 0);
    BOOST_CHECK_GT(CalculateMaximumSignedTxSize(CTransaction{tx}, wallet.get(), {owned}, &coin_control).vsize, 0);

    // The watch-only descriptor (MNH-8.4): the wallet knows the leaf, so it sizes the input as the wallet that holds the secret does.
    const CTxOut watched{COIN, script_of(watch_text)};
    BOOST_CHECK_EQUAL(CalculateMaximumSignedInputSize(watched, wallet.get(), nullptr), reference);
    BOOST_CHECK_GT(CalculateMaximumSignedTxSize(CTransaction{tx}, wallet.get(), {watched}, nullptr).vsize, 0);

    // A leaf the wallet has never seen, neither its tree nor its key, is not sized.
    const CTxOut unknown{COIN, script_of("mr(" + SLHKeyText(0x93, false) + ")")};
    BOOST_CHECK_EQUAL(CalculateMaximumSignedInputSize(unknown, wallet.get(), nullptr), -1);
    BOOST_CHECK_EQUAL(CalculateMaximumSignedTxSize(CTransaction{tx}, wallet.get(), {unknown}, nullptr).vsize, -1);
}

BOOST_AUTO_TEST_CASE(fewest_inputs_gate)
{
    // The Menhir chains (consensus.p2mr) select the fewest inputs; the upstream chains keep upstream's waste order.
    BOOST_CHECK(FewestInputsSelection(CChainParams::MnhRegTest()->GetConsensus()));
    BOOST_CHECK(FewestInputsSelection(CChainParams::Main()->GetConsensus()));
    BOOST_CHECK(FewestInputsSelection(CChainParams::TestNet()->GetConsensus()));
    BOOST_CHECK(!FewestInputsSelection(CChainParams::RegTest()->GetConsensus()));
    BOOST_CHECK(!FewestInputsSelection(CChainParams::TestNet4()->GetConsensus()));
    BOOST_CHECK(!FewestInputsSelection(CChainParams::SigNet()->GetConsensus()));
}

//! MNH-8.8: switches the chain parameters for the rest of a test, and back to regtest when it ends.
class ScopedChainType
{
public:
    explicit ScopedChainType(ChainType chain) { SelectParams(chain); }
    ~ScopedChainType() { SelectParams(ChainType::REGTEST); }
};

//! MNH-8.8: mines one block that holds a transaction spending a mature coinbase into outputs of the given values, all
//! paid to coinbaseKey as P2WPKH (68 vB inputs, as the wallet's own bech32 coins). The block's own coinbase pays a script that no wallet holds, so after the block the wallet's
//! only coins at depth 1 are these outputs. Returns their outpoints in order.
static std::vector<COutPoint> MineWiringCoins(TestChain100Setup& setup, const std::vector<CAmount>& values)
{
    std::vector<CTxOut> outputs;
    for (const CAmount value : values) {
        outputs.emplace_back(value, GetScriptForDestination(WitnessV0KeyHash{setup.coinbaseKey.GetPubKey()}));
    }
    const CTransactionRef& coinbase{setup.m_coinbase_txns[0]};
    const CMutableTransaction spend{setup.CreateValidTransaction({coinbase}, {COutPoint{coinbase->GetHash(), 0}}, /*input_height=*/1,
                                                                 {setup.coinbaseKey}, outputs, /*feerate=*/std::nullopt, /*fee_output=*/std::nullopt).first};
    setup.CreateAndProcessBlock({spend}, CScript() << OP_TRUE);
    std::vector<COutPoint> coins;
    for (uint32_t i = 0; i < values.size(); ++i) coins.emplace_back(spend.GetHash(), i);
    return coins;
}

//! MNH-8.8: the coin control of the wiring tests. 10 sat/vB, equal to the long-term feerate of a fresh wallet, so an
//! input carries no waste; the change goes to `change`; only the outputs of the block above are candidates.
static CCoinControl WiringCoinControl(const CTxDestination& change)
{
    CCoinControl coin_control;
    coin_control.m_feerate.emplace(10000);
    coin_control.fOverrideFeeRate = true;
    coin_control.destChange = change;
    coin_control.m_max_depth = 1;
    return coin_control;
}

//! MNH-8.8: the values of the inputs that CreateTransaction picks for a payment of 900,000 sat to `payment`, sorted.
static std::vector<CAmount> PickedValues(CWallet& wallet, const std::vector<COutPoint>& coins, const std::vector<CAmount>& values,
                                         const CTxDestination& payment, const CCoinControl& coin_control)
{
    std::map<COutPoint, CAmount> value_of;
    for (size_t i = 0; i < coins.size(); ++i) value_of[coins[i]] = values[i];
    const auto res{CreateTransaction(wallet, {CRecipient{payment, /*nAmount=*/900'000, /*fSubtractFeeFromAmount=*/false}}, /*change_pos=*/std::nullopt, coin_control)};
    BOOST_REQUIRE_MESSAGE(res, util::ErrorString(res).original);
    std::vector<CAmount> picked;
    for (const CTxIn& in : res->tx->vin) picked.push_back(value_of.at(in.prevout));
    std::sort(picked.begin(), picked.end());
    return picked;
}

//! MNH-8.8 wiring, through CreateTransaction. Coins of 451,000 sat twice and of 3,000,000 sat, a payment of 900,000 sat
//! at 10 sat/vB, equal to the long-term feerate, so an input carries no waste. The target adds the recipient output
//! (31 vB on regtest, 43 vB P2MR) and the transaction overhead, so the pair covers it with an excess of 220 sat on
//! regtest and 100 sat on mnhregtest. BnB takes the pair changeless (waste = excess). Knapsack returns the large coin, with change (waste 990, the cost of change). SRD never gives a
//! changeless result. Upstream keeps the pair, the least waste. The fewest-inputs rule takes the large coin alone. No
//! candidate draws from the RNG to decide this, so the result does not depend on RANDOM_CTX_SEED.
BOOST_FIXTURE_TEST_CASE(fewest_inputs_wiring_mnhregtest, TestChain100Setup)
{
    const std::vector<CAmount> values{451'000, 451'000, 3'000'000};
    const auto coins{MineWiringCoins(*this, values)};
    auto wallet{CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey)};
    const ScopedChainType mnh{ChainType::MNHREGTEST};
    const CTxDestination payment{WitnessUnknown{/*version=*/2, std::vector<unsigned char>(32, 0x31)}};
    const CTxDestination change{WitnessUnknown{/*version=*/2, std::vector<unsigned char>(32, 0x32)}};
    BOOST_CHECK((PickedValues(*wallet, coins, values, payment, WiringCoinControl(change)) == std::vector<CAmount>{3'000'000}));
}

BOOST_FIXTURE_TEST_CASE(fewest_inputs_wiring_regtest, TestChain100Setup)
{
    // Regtest keeps upstream's order: the changeless pair.
    const std::vector<CAmount> values{451'000, 451'000, 3'000'000};
    const auto coins{MineWiringCoins(*this, values)};
    auto wallet{CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey)};
    const CTxDestination payment{*Assert(wallet->GetNewDestination(OutputType::BECH32, "payment"))};
    const CTxDestination change{*Assert(wallet->GetNewDestination(OutputType::BECH32, "change"))};
    BOOST_CHECK((PickedValues(*wallet, coins, values, payment, WiringCoinControl(change)) == std::vector<CAmount>{451'000, 451'000}));
}

BOOST_FIXTURE_TEST_CASE(fewest_inputs_coin_control_mnhregtest, TestChain100Setup)
{
    // MNH-8.8: with add_inputs=false the caller's inputs are the inputs, with the fewest-inputs rule on.
    const std::vector<CAmount> values{451'000, 451'000, 3'000'000};
    const auto coins{MineWiringCoins(*this, values)};
    auto wallet{CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey)};
    const ScopedChainType mnh{ChainType::MNHREGTEST};
    const CTxDestination payment{WitnessUnknown{/*version=*/2, std::vector<unsigned char>(32, 0x31)}};
    const CTxDestination change{WitnessUnknown{/*version=*/2, std::vector<unsigned char>(32, 0x32)}};
    const auto manual{[&](const std::vector<COutPoint>& selected) {
        CCoinControl coin_control{WiringCoinControl(change)};
        coin_control.m_allow_other_inputs = false; // add_inputs=false
        for (const COutPoint& outpoint : selected) coin_control.Select(outpoint);
        return coin_control;
    }};
    // The large coin alone covers the payment: exactly that input.
    BOOST_CHECK((PickedValues(*wallet, coins, values, payment, manual({coins[2]})) == std::vector<CAmount>{3'000'000}));
    // The pair covers it too: exactly the pair, though the rule would pick the large coin.
    BOOST_CHECK((PickedValues(*wallet, coins, values, payment, manual({coins[0], coins[1]})) == std::vector<CAmount>{451'000, 451'000}));
    // One small coin does not cover it: no other input may be added.
    const auto res{CreateTransaction(*wallet, {CRecipient{payment, /*nAmount=*/900'000, /*fSubtractFeeFromAmount=*/false}}, /*change_pos=*/std::nullopt, manual({coins[0]}))};
    BOOST_CHECK(!res);
    BOOST_CHECK(!res && util::ErrorString(res).original.find("does not cover the transaction target") != std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(change_reservation_failure_is_not_checked_as_an_unpayable_output, MnhRegtestChainSetup)
{
    // MNH-8.3 (spend.cpp, CreateTransaction): an empty change script means that the change reservation failed, and the give-up check then
    // returns the reservation error. The payability check of the change output must not run on that empty script: on mnhregtest, where every
    // output must be P2MR, an empty script is unpayable, and the check would throw "Output is not payable" instead. The wallet has an external
    // P2MR descriptor only, so it has no internal (change) script manager to reserve from. No block is mined on mnhregtest: the coin is an
    // external input.
    auto wallet{std::make_unique<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase())};
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        FlatSigningProvider provider;
        std::string error;
        auto descs{Parse("mr(" + SLHKeyText(0x91, /*secret=*/true) + ")", provider, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_EQUAL(descs.size(), 1U);
        WalletDescriptor w_desc(std::move(descs.at(0)), /*creation_time=*/0, /*range_start=*/0, /*range_end=*/1, /*next_index=*/1);
        BOOST_REQUIRE(wallet->AddWalletDescriptor(w_desc, provider, "", /*internal=*/false));
    }

    {
        CChain& chain{WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain())};
        LOCK2(wallet->cs_wallet, ::cs_main);
        wallet->SetLastBlockProcessed(chain.Height(), chain.Tip()->GetBlockHash());
    }

    // A 50 BTC coin paid to the P2MR script of the descriptor, so that the wallet can solve it; spent for 10 BTC, the change is needed,
    // and it has no script to pay to.
    FlatSigningProvider spk_provider;
    std::string spk_error;
    auto spk_descs{Parse("mr(" + SLHKeyText(0x91, /*secret=*/true) + ")", spk_provider, spk_error, /*require_checksum=*/false)};
    BOOST_REQUIRE_EQUAL(spk_descs.size(), 1U);
    std::vector<CScript> spk_scripts;
    FlatSigningProvider expanded;
    BOOST_REQUIRE(spk_descs.at(0)->Expand(0, spk_provider, spk_scripts, expanded));
    spk_descs.at(0)->ExpandPrivate(0, spk_provider, expanded);
    const CTxOut coin{50 * COIN, spk_scripts.at(0)};
    const COutPoint outpoint{Txid::FromUint256(uint256::ONE), 0};
    CCoinControl coin_control;
    coin_control.Select(outpoint).SetTxOut(coin);
    coin_control.m_external_provider = expanded;
    const CRecipient recipient{PKHash(GenerateRandomKey().GetPubKey()), 10 * COIN, /*fSubtractFeeFromAmount=*/false};
    std::optional<util::Result<CreatedTransactionResult>> res;
    try {
        res.emplace(CreateTransaction(*wallet, {recipient}, /*change_pos=*/std::nullopt, coin_control));
    } catch (...) {
        // A payability check that runs on the empty script throws from the give-up path, where the reservation error must be returned.
        BOOST_FAIL("CreateTransaction threw instead of returning the change reservation error");
    }
    BOOST_REQUIRE(!*res);
    const std::string error{util::ErrorString(*res).original};
    BOOST_CHECK_MESSAGE(error.find("needs a change address") != std::string::npos, "the change reservation failure was not returned: " + error);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet

// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <consensus/amount.h>
#include <crypto/slhdsa.h>
#include <hash.h>
#include <net.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <node/swapoffer.h>
#include <protocol.h>
#include <script/script.h>
#include <script/sign.h>
#include <streams.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <util/time.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <numeric>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

BOOST_AUTO_TEST_SUITE(mnh_swapoffer_tests)

namespace {

/** The clock of every check in these tests: fixed, so no test depends on the wall clock. */
constexpr int64_t NOW{1'800'000'000};
/** Half of all ids pass: mining a nonce costs about two hashes. */
const arith_uint256 EASY_TARGET{~arith_uint256{} >> 1};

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

/** Signs the offer's signed message with key. */
void Sign(swapoffer::Offer& offer, const Key& key)
{
    const auto sk{SLHSecretKey::FromBytes(key.sk)};
    BOOST_REQUIRE(sk && SignP2MRMessage(offer.SignedMessage(), *sk, offer.signature));
}

/** The digest of the offer's fields before the nonce under another tag: a signature over it must not verify. */
uint256 WrongTagMessage(const swapoffer::Offer& offer)
{
    HashWriter hw{TaggedHash("MNH/swapoffer/v0")};
    offer.SerializeBeforeNonce(hw);
    return hw.GetSHA256();
}

void SignDigest(swapoffer::Offer& offer, const Key& key, const uint256& digest)
{
    BOOST_REQUIRE(slhdsa::Sign(std::span<const unsigned char>(digest.begin(), digest.end()), {}, key.sk, {}, offer.signature));
}

/** An unsigned, valid side 0 offer for funds. */
swapoffer::Offer Unsigned(const Key& key, const COutPoint& funds, uint64_t mnh, uint64_t btc, int64_t created, int64_t expiry)
{
    swapoffer::Offer offer;
    offer.side = swapoffer::SIDE_SELL_MNH;
    offer.mnh_amount = mnh;
    offer.btc_amount = btc;
    offer.created = created;
    offer.expiry = expiry;
    offer.funds = funds;
    offer.endpoint = "127.0.0.1:9999";
    offer.pubkey = key.pk;
    return offer;
}

/** A side 0 offer on funds, signed by key. The nonce is 0 until MineNonce. */
swapoffer::Offer SellOffer(const Key& key, const COutPoint& funds, uint64_t mnh, uint64_t btc, int64_t created, int64_t expiry)
{
    swapoffer::Offer offer{Unsigned(key, funds, mnh, btc, created, expiry)};
    Sign(offer, key);
    return offer;
}

/** Sets the first nonce whose id is at most target (or, with above, above it). The signature does not cover the nonce. */
void MineNonce(swapoffer::Offer& offer, const arith_uint256& target, bool above = false)
{
    for (offer.nonce = 0;; ++offer.nonce) {
        if ((UintToArith256(offer.Id()) > target) == above) return;
    }
}

} // namespace

struct SwapOfferSetup : public TestChain100Setup {
    SwapOfferSetup() : TestChain100Setup(ChainType::MNHREGTEST) {}

    size_t m_next_coinbase{0};

    /** Pays value into a single-key P2MR output of key, from the next mature coinbase. Unconfirmed unless confirm. */
    COutPoint Fund(const Key& key, CAmount value, bool confirm = true)
    {
        BOOST_REQUIRE(m_next_coinbase < m_coinbase_txns.size());
        const size_t idx{m_next_coinbase};
        // An unconfirmed tx never enters the chain, so it must not use up a coinbase that a later confirmed one needs:
        // each confirmed Fund adds a block, and a coinbase is spendable only 100 blocks deep.
        if (confirm) ++m_next_coinbase;
        const CMutableTransaction tx{CreateValidMempoolTransaction(
            {m_coinbase_txns[idx]}, {COutPoint{m_coinbase_txns[idx]->GetHash(), 0}}, static_cast<int>(idx) + 1, {coinbaseKey},
            {CTxOut{value, swapoffer::SingleKeyP2MRScript(key.pk)}}, /*submit=*/false)};
        if (confirm) CreateAndProcessBlock({tx}, CScript() << OP_TRUE);
        return COutPoint{CTransaction{tx}.GetHash(), 0};
    }
};

BOOST_AUTO_TEST_CASE(serialization_round_trip)
{
    const Key key{MakeKey(1)};
    swapoffer::Offer offer{SellOffer(key, COutPoint{Txid::FromUint256(uint256{7}), 3}, 10 * COIN, COIN, NOW - 60, NOW + 600)};

    DataStream ss;
    ss << offer;
    // version 1, side 1, mnh 8, btc 8, created 8, expiry 8, funds 36, endpoint 1+14, pubkey 48, nonce 8, signature 16224
    BOOST_CHECK_EQUAL(ss.size(), 16365U);

    swapoffer::Offer back;
    ss >> back;
    BOOST_CHECK(ss.empty());
    BOOST_CHECK(back.Id() == offer.Id());
    BOOST_CHECK(back.SignedMessage() == offer.SignedMessage());
    BOOST_CHECK(back.funds == offer.funds);
    BOOST_CHECK_EQUAL(back.endpoint, offer.endpoint);
    BOOST_CHECK(back.pubkey == offer.pubkey);
    BOOST_CHECK(back.signature == offer.signature);
}

BOOST_AUTO_TEST_CASE(id_covers_nonce_not_signature)
{
    const Key key{MakeKey(2)};
    swapoffer::Offer offer{SellOffer(key, COutPoint{Txid::FromUint256(uint256{8}), 0}, 10 * COIN, COIN, NOW - 60, NOW + 600)};
    const uint256 id{offer.Id()};

    offer.signature[0] ^= 0x01;
    BOOST_CHECK(offer.Id() == id);

    offer.nonce += 1;
    BOOST_CHECK(offer.Id() != id);
}

BOOST_AUTO_TEST_CASE(re_mined_nonce_keeps_signature_valid)
{
    const Key key{MakeKey(3)};
    swapoffer::Offer offer{SellOffer(key, COutPoint{Txid::FromUint256(uint256{9}), 0}, 10 * COIN, COIN, NOW - 60, NOW + 600)};
    const uint256 msg{offer.SignedMessage()};
    const uint256 id{offer.Id()};

    MineNonce(offer, EASY_TARGET);
    BOOST_CHECK(offer.Id() != id || offer.nonce == 0);
    BOOST_CHECK(offer.SignedMessage() == msg);
    BOOST_CHECK(slhdsa::Verify(std::span<const unsigned char>(msg.begin(), msg.end()), {}, offer.signature, offer.pubkey));
}

BOOST_AUTO_TEST_CASE(signed_message_is_tagged)
{
    const Key key{MakeKey(4)};
    swapoffer::Offer offer{Unsigned(key, COutPoint{Txid::FromUint256(uint256{10}), 0}, COIN, COIN, NOW - 60, NOW + 600)};
    Sign(offer, key);
    const uint256 msg{offer.SignedMessage()};
    BOOST_CHECK(slhdsa::Verify(std::span<const unsigned char>(msg.begin(), msg.end()), {}, offer.signature, offer.pubkey));
    const uint256 wrong{WrongTagMessage(offer)};
    BOOST_CHECK(!slhdsa::Verify(std::span<const unsigned char>(wrong.begin(), wrong.end()), {}, offer.signature, offer.pubkey));
}

BOOST_AUTO_TEST_CASE(format_check_accepts_and_rejects_one_field)
{
    const Key key{MakeKey(5)};
    const swapoffer::Offer base{Unsigned(key, COutPoint{Txid::FromUint256(uint256{11}), 0}, 10 * COIN, COIN, NOW - 60, NOW + 600)};
    BOOST_CHECK(!swapoffer::CheckFormat(base));

    const auto check = [&base](auto mutate) {
        swapoffer::Offer o{base};
        mutate(o);
        return swapoffer::CheckFormat(o);
    };
    BOOST_CHECK(check([](auto& o) { o.version = 2; }));
    BOOST_CHECK(check([](auto& o) { o.side = 2; }));
    BOOST_CHECK(check([](auto& o) { o.funds = COutPoint{Txid{}, 0}; }));                      // side 0 names no outpoint
    BOOST_CHECK(!check([](auto& o) { o.side = 1; o.funds = COutPoint{Txid{}, 0}; }));         // side 1 with zero funds
    BOOST_CHECK(check([](auto& o) { o.side = 1; }));                                 // side 1 with an outpoint
    BOOST_CHECK(check([](auto& o) { o.mnh_amount = 0; }));
    BOOST_CHECK(!check([](auto& o) { o.mnh_amount = MAX_MONEY; }));
    BOOST_CHECK(check([](auto& o) { o.mnh_amount = MAX_MONEY + 1; }));
    BOOST_CHECK(check([](auto& o) { o.btc_amount = 0; }));
    BOOST_CHECK(!check([](auto& o) { o.btc_amount = swapoffer::MAX_BTC_AMOUNT; }));
    BOOST_CHECK(check([](auto& o) { o.btc_amount = swapoffer::MAX_BTC_AMOUNT + 1; }));
    BOOST_CHECK(check([](auto& o) { o.expiry = o.created; }));
    BOOST_CHECK(check([](auto& o) { o.created = -1; }));
    BOOST_CHECK(!check([](auto& o) { o.expiry = o.created + swapoffer::MAX_TTL; }));
    BOOST_CHECK(check([](auto& o) { o.expiry = o.created + swapoffer::MAX_TTL + 1; }));
    BOOST_CHECK(check([](auto& o) { o.endpoint.clear(); }));
    BOOST_CHECK(!check([](auto& o) { o.endpoint.assign(128, 'a'); }));
    BOOST_CHECK(check([](auto& o) { o.endpoint.assign(129, 'a'); }));
    BOOST_CHECK(check([](auto& o) { o.endpoint = std::string{"a\x1f"}; }));
    BOOST_CHECK(check([](auto& o) { o.endpoint = std::string{"a\x7f"}; }));
}

BOOST_AUTO_TEST_CASE(time_check_bounds)
{
    const Key key{MakeKey(6)};
    const COutPoint funds{Txid::FromUint256(uint256{12}), 0};
    BOOST_CHECK(!swapoffer::CheckTime(Unsigned(key, funds, COIN, COIN, NOW, NOW + 600), NOW));
    BOOST_CHECK(!swapoffer::CheckTime(Unsigned(key, funds, COIN, COIN, NOW + swapoffer::MAX_FUTURE_SKEW, NOW + 600), NOW));
    BOOST_CHECK(swapoffer::CheckTime(Unsigned(key, funds, COIN, COIN, NOW + swapoffer::MAX_FUTURE_SKEW + 1, NOW + 600), NOW));
    BOOST_CHECK(swapoffer::CheckTime(Unsigned(key, funds, COIN, COIN, NOW - 60, NOW), NOW));
    BOOST_CHECK(!swapoffer::CheckTime(Unsigned(key, funds, COIN, COIN, NOW - 60, NOW + 1), NOW));
}

BOOST_AUTO_TEST_CASE(pow_check_compares_id_to_target)
{
    uint256 zero;
    uint256 max;
    std::fill(max.begin(), max.end(), 0xff);
    BOOST_CHECK(swapoffer::CheckPoW(zero, EASY_TARGET));
    BOOST_CHECK(!swapoffer::CheckPoW(max, EASY_TARGET));
    BOOST_CHECK(swapoffer::CheckPoW(zero, swapoffer::PowTarget()));
    BOOST_CHECK(!swapoffer::CheckPoW(max, swapoffer::PowTarget()));
}

BOOST_AUTO_TEST_CASE(pow_check_accepts_an_id_equal_to_the_target)
{
    // Check 4 is inclusive: an id equal to the target passes, one above it fails (node/swapoffer.cpp:83).
    BOOST_CHECK(swapoffer::CheckPoW(ArithToUint256(EASY_TARGET), EASY_TARGET));
    BOOST_CHECK(!swapoffer::CheckPoW(ArithToUint256(EASY_TARGET + arith_uint256{1}), EASY_TARGET));
}

BOOST_FIXTURE_TEST_CASE(submit_accepts_a_valid_offer, SwapOfferSetup)
{
    const Key key{MakeKey(7)};
    const COutPoint funds{Fund(key, 10 * COIN)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    swapoffer::Offer offer{SellOffer(key, funds, 10 * COIN, COIN, NOW - 60, NOW + 600)};
    MineNonce(offer, EASY_TARGET);

    const auto res{pool.Submit(offer, NOW)};
    BOOST_CHECK(res.status == swapoffer::Status::ACCEPTED);
    BOOST_CHECK(!res.replaced && !res.evicted);
    BOOST_CHECK_EQUAL(pool.SignatureChecks(), 1U);
    BOOST_CHECK_EQUAL(pool.Size(), 1U);
    BOOST_CHECK(pool.Find(offer.Id(), NOW).has_value());
}

BOOST_FIXTURE_TEST_CASE(submit_rejects_each_check_with_its_status, SwapOfferSetup)
{
    const Key key{MakeKey(8)};
    const Key other{MakeKey(9)};
    const COutPoint funds{Fund(key, 10 * COIN)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    swapoffer::Offer good{SellOffer(key, funds, 10 * COIN, COIN, NOW - 60, NOW + 600)};
    MineNonce(good, EASY_TARGET);
    BOOST_REQUIRE(pool.Submit(good, NOW).status == swapoffer::Status::ACCEPTED);

    const auto status_of{[&](const swapoffer::Offer& o) { return pool.Submit(o, NOW).status; }};
    using S = swapoffer::Status;

    // Check 2: duplicate, not punished.
    BOOST_CHECK(status_of(good) == S::DUPLICATE);

    // Check 1: malformed, punished.
    { swapoffer::Offer o{good}; o.version = 2; BOOST_CHECK(status_of(o) == S::MALFORMED); }
    { swapoffer::Offer o{good}; o.mnh_amount = 0; BOOST_CHECK(status_of(o) == S::MALFORMED); }
    { swapoffer::Offer o{good}; o.btc_amount = 0; BOOST_CHECK(status_of(o) == S::MALFORMED); }
    { swapoffer::Offer o{good}; o.expiry = o.created + swapoffer::MAX_TTL + 1; BOOST_CHECK(status_of(o) == S::MALFORMED); }
    { swapoffer::Offer o{good}; o.endpoint.assign(129, 'a'); BOOST_CHECK(status_of(o) == S::MALFORMED); }

    // Check 3: time, not punished.
    { swapoffer::Offer o{SellOffer(key, funds, 10 * COIN, COIN, NOW + swapoffer::MAX_FUTURE_SKEW + 1, NOW + swapoffer::MAX_FUTURE_SKEW + 601)}; MineNonce(o, EASY_TARGET); BOOST_CHECK(status_of(o) == S::TIME); }
    { swapoffer::Offer o{SellOffer(key, funds, 10 * COIN, COIN + 1, NOW - 60, NOW)}; MineNonce(o, EASY_TARGET); BOOST_CHECK(status_of(o) == S::TIME); }

    // Check 4: proof of work, punished.
    { swapoffer::Offer o{good}; MineNonce(o, EASY_TARGET, /*above=*/true); BOOST_CHECK(status_of(o) == S::BAD_POW); }

    // Check 5: eligibility, not punished.
    { swapoffer::Offer o{SellOffer(key, Fund(key, 10 * COIN - 1), 10 * COIN, COIN, NOW - 60, NOW + 600)}; MineNonce(o, EASY_TARGET); BOOST_CHECK(status_of(o) == S::INELIGIBLE); }
    { swapoffer::Offer o{SellOffer(key, Fund(other, 10 * COIN), 10 * COIN, COIN, NOW - 60, NOW + 600)}; MineNonce(o, EASY_TARGET); BOOST_CHECK(status_of(o) == S::INELIGIBLE); }
    { swapoffer::Offer o{SellOffer(key, Fund(key, 10 * COIN, /*confirm=*/false), 10 * COIN, COIN, NOW - 60, NOW + 600)}; MineNonce(o, EASY_TARGET); BOOST_CHECK(status_of(o) == S::INELIGIBLE); }
    { swapoffer::Offer o{SellOffer(key, COutPoint{Txid::FromUint256(uint256{99}), 0}, 10 * COIN, COIN, NOW - 60, NOW + 600)}; MineNonce(o, EASY_TARGET); BOOST_CHECK(status_of(o) == S::INELIGIBLE); }

    // Check 6: signature, punished.
    // A new outpoint gives a new id: the same id would be DUPLICATE at check 2, before the signature.
    { const COutPoint f{Fund(key, 10 * COIN)}; swapoffer::Offer o{SellOffer(key, f, 10 * COIN, COIN, NOW - 60, NOW + 600)};
      o.signature[0] ^= 0x01; MineNonce(o, EASY_TARGET); BOOST_CHECK(status_of(o) == S::BAD_SIG); }
    { const COutPoint f{Fund(key, 10 * COIN)}; swapoffer::Offer o{SellOffer(key, f, 10 * COIN, COIN, NOW - 60, NOW + 600)};
      SignDigest(o, key, WrongTagMessage(o)); MineNonce(o, EASY_TARGET); BOOST_CHECK(status_of(o) == S::BAD_SIG); }
    { swapoffer::Offer o{SellOffer(other, funds, 10 * COIN, COIN, NOW - 60, NOW + 600)}; MineNonce(o, EASY_TARGET); BOOST_CHECK(status_of(o) == S::INELIGIBLE); }

    BOOST_CHECK(!swapoffer::IsPunished(S::DUPLICATE));
    BOOST_CHECK(!swapoffer::IsPunished(S::TIME));
    BOOST_CHECK(!swapoffer::IsPunished(S::INELIGIBLE));
    BOOST_CHECK(swapoffer::IsPunished(S::MALFORMED));
    BOOST_CHECK(swapoffer::IsPunished(S::BAD_POW));
    BOOST_CHECK(swapoffer::IsPunished(S::BAD_SIG));
}

BOOST_FIXTURE_TEST_CASE(signature_is_checked_only_after_cheaper_checks, SwapOfferSetup)
{
    const Key key{MakeKey(10)};
    const COutPoint funds{Fund(key, 10 * COIN)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};

    // Steps 1-5 fail: the signature is never verified.
    swapoffer::Offer bad_format{SellOffer(key, funds, 10 * COIN, COIN, NOW - 60, NOW + 600)};
    bad_format.mnh_amount = 0;
    BOOST_CHECK(pool.Submit(bad_format, NOW).status == swapoffer::Status::MALFORMED);
    swapoffer::Offer bad_pow{SellOffer(key, funds, 10 * COIN, COIN, NOW - 60, NOW + 600)};
    MineNonce(bad_pow, EASY_TARGET, /*above=*/true);
    BOOST_CHECK(pool.Submit(bad_pow, NOW).status == swapoffer::Status::BAD_POW);
    swapoffer::Offer late{SellOffer(key, funds, 10 * COIN, COIN, NOW + swapoffer::MAX_FUTURE_SKEW + 1, NOW + 2000)};
    MineNonce(late, EASY_TARGET);
    BOOST_CHECK(pool.Submit(late, NOW).status == swapoffer::Status::TIME);
    BOOST_CHECK_EQUAL(pool.SignatureChecks(), 0U);

    // Step 6 runs once for a valid offer.
    swapoffer::Offer good{SellOffer(key, funds, 10 * COIN, COIN, NOW - 60, NOW + 600)};
    MineNonce(good, EASY_TARGET);
    BOOST_CHECK(pool.Submit(good, NOW).status == swapoffer::Status::ACCEPTED);
    BOOST_CHECK_EQUAL(pool.SignatureChecks(), 1U);
}

BOOST_FIXTURE_TEST_CASE(replacement_needs_a_newer_created_and_a_valid_signature, SwapOfferSetup)
{
    const Key key{MakeKey(11)};
    const COutPoint funds{Fund(key, 10 * COIN)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    using S = swapoffer::Status;

    swapoffer::Offer first{SellOffer(key, funds, 10 * COIN, COIN, NOW - 100, NOW + 600)};
    MineNonce(first, EASY_TARGET);
    BOOST_REQUIRE(pool.Submit(first, NOW).status == S::ACCEPTED);

    // Equal created on the same outpoint is a duplicate; an older one is ineligible. Neither replaces.
    swapoffer::Offer equal{SellOffer(key, funds, 10 * COIN, 2 * COIN, NOW - 100, NOW + 900)};
    MineNonce(equal, EASY_TARGET);
    BOOST_CHECK(pool.Submit(equal, NOW).status == S::DUPLICATE);
    swapoffer::Offer older{SellOffer(key, funds, 10 * COIN, 2 * COIN, NOW - 200, NOW + 600)};
    MineNonce(older, EASY_TARGET);
    BOOST_CHECK(pool.Submit(older, NOW).status == S::INELIGIBLE);

    // A newer offer with a forged signature does not replace the old one, and the old one stays listed.
    swapoffer::Offer forged{SellOffer(key, funds, 10 * COIN, 3 * COIN, NOW - 50, NOW + 600)};
    forged.signature[5] ^= 0x01;
    MineNonce(forged, EASY_TARGET);
    BOOST_CHECK(pool.Submit(forged, NOW).status == S::BAD_SIG);
    BOOST_CHECK(pool.Find(first.Id(), NOW).has_value());
    BOOST_CHECK(!pool.Find(forged.Id(), NOW).has_value());

    // A newer valid offer replaces the old one.
    swapoffer::Offer newer{SellOffer(key, funds, 10 * COIN, 4 * COIN, NOW - 50, NOW + 600)};
    MineNonce(newer, EASY_TARGET);
    const auto res{pool.Submit(newer, NOW)};
    BOOST_CHECK(res.status == S::ACCEPTED);
    BOOST_REQUIRE(res.replaced.has_value());
    BOOST_CHECK(*res.replaced == first.Id());
    BOOST_CHECK(!pool.Find(first.Id(), NOW).has_value());
    BOOST_CHECK_EQUAL(pool.Size(), 1U);
}

BOOST_FIXTURE_TEST_CASE(eviction_takes_the_earliest_expiry, SwapOfferSetup)
{
    const Key key{MakeKey(12)};
    swapoffer::Pool pool{*m_node.chainman, /*cap=*/2, EASY_TARGET};
    using S = swapoffer::Status;

    swapoffer::Offer a{SellOffer(key, Fund(key, 10 * COIN), 10 * COIN, COIN, NOW - 60, NOW + 1000)};
    swapoffer::Offer b{SellOffer(key, Fund(key, 10 * COIN), 10 * COIN, COIN, NOW - 60, NOW + 2000)};
    MineNonce(a, EASY_TARGET);
    MineNonce(b, EASY_TARGET);
    BOOST_REQUIRE(pool.Submit(a, NOW).status == S::ACCEPTED);
    BOOST_REQUIRE(pool.Submit(b, NOW).status == S::ACCEPTED);

    // The pool is full: a later expiry evicts the earliest one.
    swapoffer::Offer c{SellOffer(key, Fund(key, 10 * COIN), 10 * COIN, COIN, NOW - 60, NOW + 3000)};
    MineNonce(c, EASY_TARGET);
    const auto res{pool.Submit(c, NOW)};
    BOOST_CHECK(res.status == S::ACCEPTED);
    BOOST_REQUIRE(res.evicted.has_value());
    BOOST_CHECK(*res.evicted == a.Id());
    BOOST_CHECK_EQUAL(pool.Size(), 2U);

    // An offer whose expiry is earlier than everything in the pool is refused.
    swapoffer::Offer d{SellOffer(key, Fund(key, 10 * COIN), 10 * COIN, COIN, NOW - 60, NOW + 500)};
    MineNonce(d, EASY_TARGET);
    BOOST_CHECK(pool.Submit(d, NOW).status == S::POOL_FULL);
    BOOST_CHECK_EQUAL(pool.Size(), 2U);
}

BOOST_FIXTURE_TEST_CASE(eviction_tie_takes_the_smaller_id, SwapOfferSetup)
{
    const Key key{MakeKey(13)};
    swapoffer::Pool pool{*m_node.chainman, /*cap=*/2, EASY_TARGET};

    swapoffer::Offer a{SellOffer(key, Fund(key, 10 * COIN), 10 * COIN, COIN, NOW - 60, NOW + 1000)};
    swapoffer::Offer b{SellOffer(key, Fund(key, 10 * COIN), 10 * COIN, COIN, NOW - 60, NOW + 1000)};
    MineNonce(a, EASY_TARGET);
    MineNonce(b, EASY_TARGET);
    BOOST_REQUIRE(pool.Submit(a, NOW).status == swapoffer::Status::ACCEPTED);
    BOOST_REQUIRE(pool.Submit(b, NOW).status == swapoffer::Status::ACCEPTED);

    swapoffer::Offer c{SellOffer(key, Fund(key, 10 * COIN), 10 * COIN, COIN, NOW - 60, NOW + 3000)};
    MineNonce(c, EASY_TARGET);
    const auto res{pool.Submit(c, NOW)};
    BOOST_REQUIRE(res.evicted.has_value());
    BOOST_CHECK(*res.evicted == std::min(a.Id(), b.Id()));
}

BOOST_FIXTURE_TEST_CASE(expired_offers_leave_the_pool, SwapOfferSetup)
{
    const Key key{MakeKey(14)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    swapoffer::Offer a{SellOffer(key, Fund(key, 10 * COIN), 10 * COIN, COIN, NOW - 60, NOW + 600)};
    MineNonce(a, EASY_TARGET);
    BOOST_REQUIRE(pool.Submit(a, NOW).status == swapoffer::Status::ACCEPTED);
    BOOST_CHECK(pool.Find(a.Id(), NOW + 599).has_value());
    BOOST_CHECK(!pool.Find(a.Id(), NOW + 600).has_value());
    BOOST_CHECK_EQUAL(pool.Size(), 0U);
}

// Submit reads the funds twice: under the locks before the signature check (Check 5), and again at the commit, after
// the signature check, with no lock held in between. The commit seam runs in that gap, on the submitting thread and with
// no lock held, so the spend lands there on every run and the commit must refuse the offer.
BOOST_FIXTURE_TEST_CASE(commit_refuses_funds_spent_during_the_signature_check, SwapOfferSetup)
{
    const Key key{MakeKey(10)};
    const COutPoint funds{Fund(key, 10 * COIN)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    swapoffer::Offer offer{SellOffer(key, funds, 10 * COIN, COIN, NOW - 60, NOW + 600)};
    MineNonce(offer, EASY_TARGET);

    int seam_runs{0};
    pool.SetCommitSeamForTest([&] {
        ++seam_runs;
        LOCK(::cs_main);
        m_node.chainman->ActiveChainstate().CoinsTip().SpendCoin(funds);
    });
    const auto res{pool.Submit(offer, NOW)};

    BOOST_CHECK_EQUAL(seam_runs, 1);
    BOOST_CHECK_EQUAL(pool.SignatureChecks(), 1U);
    BOOST_CHECK(res.status == swapoffer::Status::INELIGIBLE);
    BOOST_CHECK_EQUAL(pool.Size(), 0U);
}

BOOST_AUTO_TEST_CASE(price_formats_half_up_with_eight_places)
{
    BOOST_CHECK_EQUAL(swapoffer::FormatPrice(1, 1), "100000000.00000000");
    BOOST_CHECK_EQUAL(swapoffer::FormatPrice(1, 3), "33333333.33333333");
    BOOST_CHECK_EQUAL(swapoffer::FormatPrice(2, 3), "66666666.66666667");
    BOOST_CHECK_EQUAL(swapoffer::FormatPrice(5, 100000000), "5.00000000");
    BOOST_CHECK_EQUAL(swapoffer::FormatPrice(0, 1), "0.00000000");
    // Half-unit tie at the eighth place rounds up; just below the tie rounds down.
    BOOST_CHECK_EQUAL(swapoffer::FormatPrice(1, 20000000000000000ULL), "0.00000001");
    BOOST_CHECK_EQUAL(swapoffer::FormatPrice(1, 20000000000000001ULL), "0.00000000");
    // A carry out of the eighth place reaches the integer part.
    BOOST_CHECK_EQUAL(swapoffer::FormatPrice(999999995ULL, 100000000000000000ULL), "1.00000000");
    // Maximum amounts, no overflow.
    BOOST_CHECK_EQUAL(swapoffer::FormatPrice(MAX_MONEY, MAX_MONEY), "100000000.00000000");
    BOOST_CHECK_EQUAL(swapoffer::FormatPrice(static_cast<uint64_t>(swapoffer::MAX_BTC_AMOUNT), 1), "21" + std::string(22, '0') + ".00000000");
}

BOOST_AUTO_TEST_CASE(price_order_is_cross_multiplication_then_id)
{
    const auto make{[](uint64_t btc, uint64_t mnh) {
        swapoffer::Offer o;
        o.btc_amount = btc;
        o.mnh_amount = mnh;
        return o;
    }};
    const swapoffer::Offer half{make(1, 2)};
    const swapoffer::Offer third{make(1, 3)};
    const swapoffer::Offer half_again{make(2, 4)};
    const uint256 id_a{uint256{1}};
    const uint256 id_b{uint256{2}};
    const uint256 id_c{uint256{3}};

    BOOST_CHECK(swapoffer::PriceLess(third, id_a, half, id_a));
    BOOST_CHECK(!swapoffer::PriceLess(half, id_a, third, id_a));
    // Equal ratio: the smaller id first, whatever the amounts.
    BOOST_CHECK(swapoffer::PriceLess(half, id_a, half_again, id_c));
    BOOST_CHECK(!swapoffer::PriceLess(half_again, id_c, half, id_a));
    BOOST_CHECK(swapoffer::PriceLess(half, id_a, half, id_b));
    // Maximum amounts: the products stay exact.
    BOOST_CHECK(swapoffer::PriceLess(make(1, MAX_MONEY), id_a, make(swapoffer::MAX_BTC_AMOUNT, 1), id_a));
}

BOOST_AUTO_TEST_CASE(rate_limiter_window_boundaries)
{
    swapoffer::RateLimiter limiter{10, std::chrono::seconds{60}};
    const MockableSteadyClock::time_point t0{std::chrono::seconds{1000}};
    for (int i = 0; i < 10; ++i) BOOST_CHECK(limiter.Allow(t0));
    BOOST_CHECK(!limiter.Allow(t0));
    BOOST_CHECK(!limiter.Allow(t0 + std::chrono::seconds{59}));
    // The refused events were not recorded: the whole budget returns at the window edge.
    for (int i = 0; i < 10; ++i) BOOST_CHECK(limiter.Allow(t0 + std::chrono::seconds{60}));
    BOOST_CHECK(!limiter.Allow(t0 + std::chrono::seconds{60}));
}

BOOST_AUTO_TEST_CASE(bounded_set_forgets_the_oldest)
{
    swapoffer::BoundedSet set{3};
    BOOST_CHECK(set.Insert(uint256{1}));
    BOOST_CHECK(set.Insert(uint256{2}));
    BOOST_CHECK(set.Insert(uint256{3}));
    BOOST_CHECK(!set.Insert(uint256{1}));
    BOOST_CHECK(set.Insert(uint256{4}));
    BOOST_CHECK(!set.Contains(uint256{1}));
    BOOST_CHECK(set.Contains(uint256{4}));
    BOOST_CHECK_EQUAL(set.Size(), 3U);
}

BOOST_AUTO_TEST_CASE(reply_budget_is_one_reply_within_its_window)
{
    // A reply admits at most max offers, and only within window of the request. A new request opens a fresh reply.
    const MockableSteadyClock::time_point t0{std::chrono::seconds{1000}};
    swapoffer::ReplyBudget budget{3, std::chrono::seconds{60}};
    BOOST_CHECK(!budget.Take(t0)); // closed until a request is sent
    budget.Open(t0);
    BOOST_CHECK(budget.Take(t0));
    BOOST_CHECK(budget.Take(t0 + std::chrono::seconds{59}));
    BOOST_CHECK(budget.Take(t0 + std::chrono::seconds{59}));
    BOOST_CHECK(!budget.Take(t0 + std::chrono::seconds{59})); // the budget of 3 is spent
    budget.Open(t0 + std::chrono::seconds{59});
    BOOST_CHECK(budget.Take(t0 + std::chrono::seconds{118}));
    BOOST_CHECK(!budget.Take(t0 + std::chrono::seconds{119})); // the window ends 60 s after the request

    swapoffer::ReplyBudget late{3, std::chrono::seconds{60}};
    late.Open(t0);
    BOOST_CHECK(!late.Take(t0 + std::chrono::seconds{60}));
}

BOOST_AUTO_TEST_CASE(message_names)
{
    BOOST_CHECK(std::strlen(NetMsgType::SENDMNHOFFER) <= CMessageHeader::MESSAGE_TYPE_SIZE);
    BOOST_CHECK(std::strlen(NetMsgType::MNHOFFER) <= CMessageHeader::MESSAGE_TYPE_SIZE);
    BOOST_CHECK(std::strlen(NetMsgType::GETMNHOFFERS) <= CMessageHeader::MESSAGE_TYPE_SIZE);
    BOOST_CHECK_EQUAL(std::string{NetMsgType::SENDMNHOFFER}, "sendmnhoffer");
    BOOST_CHECK_EQUAL(std::string{NetMsgType::MNHOFFER}, "mnhoffer");
    BOOST_CHECK_EQUAL(std::string{NetMsgType::GETMNHOFFERS}, "getmnhoffers");
}

BOOST_AUTO_TEST_CASE(easy_pow_target_is_refused_outside_regtest)
{
    // -test=swapofferpoweasy: the easy target on regtest and mnhregtest only. The Menhir main and test chains and the
    // other upstream chains refuse the option.
    BOOST_CHECK(swapoffer::EasyPowTarget(ChainType::REGTEST) == EASY_TARGET);
    BOOST_CHECK(swapoffer::EasyPowTarget(ChainType::MNHREGTEST) == EASY_TARGET);
    BOOST_CHECK(!swapoffer::EasyPowTarget(ChainType::MAIN));
    BOOST_CHECK(!swapoffer::EasyPowTarget(ChainType::TESTNET));
    BOOST_CHECK(!swapoffer::EasyPowTarget(ChainType::TESTNET4));
    BOOST_CHECK(!swapoffer::EasyPowTarget(ChainType::SIGNET));
}

BOOST_FIXTURE_TEST_CASE(easy_target_offer_is_low_pow_without_the_option, SwapOfferSetup)
{
    // A node without -test=swapofferpoweasy keeps the measured target: an offer mined to the easy target is refused as
    // low proof of work (check 4) before the signature check, and never enters its pool. The nonce is chosen so that
    // the id lies above the measured target: the outcome does not depend on luck.
    const Key key{MakeKey(10)};
    const COutPoint funds{Fund(key, 10 * COIN)};
    swapoffer::Pool measured{*m_node.chainman};
    swapoffer::Pool easy{*m_node.chainman, swapoffer::POOL_CAP, *swapoffer::EasyPowTarget(ChainType::MNHREGTEST)};
    swapoffer::Offer offer{SellOffer(key, funds, 10 * COIN, COIN, NOW - 60, NOW + 600)};
    for (;; ++offer.nonce) {
        const uint256 id{offer.Id()};
        if (swapoffer::CheckPoW(id, EASY_TARGET) && !swapoffer::CheckPoW(id, swapoffer::PowTarget())) break;
    }
    BOOST_CHECK(measured.Submit(offer, NOW).status == swapoffer::Status::BAD_POW);
    BOOST_CHECK_EQUAL(measured.SignatureChecks(), 0U);
    BOOST_CHECK_EQUAL(measured.Size(), 0U);
    BOOST_CHECK(easy.Submit(offer, NOW).status == swapoffer::Status::ACCEPTED);
}

namespace {
/** The address of IPv4 i with the default port, built as denialofservice_tests builds its peers. */
CService ip(uint32_t i)
{
    struct in_addr s;
    s.s_addr = i;
    return CService(CNetAddr(s), Params().GetDefaultPort());
}

/** Takes what node has sent since the last call: the messages still queued and the bytes already in the transport. */
std::vector<std::string> TakeSent(CNode& node)
{
    std::vector<std::string> types;
    LOCK(node.cs_vSend);
    for (const auto& msg : node.vSendMsg) types.push_back(msg.m_type);
    node.vSendMsg.clear();
    node.m_send_memusage = 0;
    while (true) {
        const auto& [to_send, _more, msg_type] = node.m_transport->GetBytesToSend(false);
        if (to_send.empty()) break;
        types.emplace_back(msg_type);
        node.m_transport->MarkBytesSent(to_send.size());
    }
    return types;
}

/** True if node sent a message of type since its last TakeSent. */
bool SentType(CNode& node, std::string_view type)
{
    const auto sent{TakeSent(node)};
    return std::ranges::any_of(sent, [&](const std::string& t) { return t == type; });
}

/** Delivers msg from the peer behind node and processes it, as the message thread does. The transport is emptied
 * first: a reply queued by earlier processing (VERACK answers with sendcmpct) would otherwise block this message. */
void Deliver(ConnmanTestMsg& connman, CNode& node, CSerializedNetMsg msg)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    (void)TakeSent(node);
    BOOST_REQUIRE(connman.ReceiveMsgFrom(node, std::move(msg)));
    node.fPauseSend = false;
    connman.ProcessMessagesOnce(node);
}

/** Adds a peer through its handshake: VERSION, then sendmnhoffer when negotiate, then VERACK when connected. */
CNode& AddBoardPeer(ConnmanTestMsg& connman, std::vector<CNode*>& nodes, bool negotiate, bool connected)
{
    const auto id{static_cast<NodeId>(nodes.size())};
    // The connman owns the node once AddTestNode has it: ClearTestNodes deletes it.
    CNode& node{*new CNode(id, /*sock=*/nullptr, CAddress(ip(0xa0b0c001 + static_cast<uint32_t>(id)), NODE_NONE),
                           /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0, CAddress(), /*addrNameIn=*/"",
                           ConnectionType::INBOUND, /*inbound_onion=*/false, /*network_key=*/0)};
    nodes.push_back(&node);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        connman.Handshake(node, /*successfully_connected=*/false, ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                          ServiceFlags(NODE_NETWORK | NODE_WITNESS), PROTOCOL_VERSION, /*relay_txs=*/true);
    }
    connman.AddTestNode(node);
    if (negotiate) Deliver(connman, node, NetMsg::Make(NetMsgType::SENDMNHOFFER));
    if (connected) Deliver(connman, node, NetMsg::Make(NetMsgType::VERACK));
    return node;
}
} // namespace

// The GETMNHOFFERS rate limit (net_processing.cpp, the GETOFFERS_INTERVAL check): one answer per interval.
BOOST_FIXTURE_TEST_CASE(getmnhoffers_is_answered_once_per_interval, SwapOfferSetup)
{
    SetMockTime(std::chrono::seconds{NOW});
    const Key key{MakeKey(20)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    swapoffer::Offer first{SellOffer(key, Fund(key, 10 * COIN), 10 * COIN, COIN, NOW - 60, NOW + 600)};
    MineNonce(first, EASY_TARGET);
    BOOST_REQUIRE(pool.Submit(first, NOW).status == swapoffer::Status::ACCEPTED);

    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    CNode& peer{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};

    // The rate limit reads the steady clock, mocked here; the offer pool reads GetTime, mocked above.
    const std::chrono::seconds t0{1000};
    MockableSteadyClock::SetMockTime(t0);
    Deliver(*connman, peer, NetMsg::Make(NetMsgType::GETMNHOFFERS));
    BOOST_CHECK(SentType(peer, NetMsgType::MNHOFFER)); // first request: answered with the first offer

    swapoffer::Offer second{SellOffer(key, Fund(key, 10 * COIN), 10 * COIN, 2 * COIN, NOW - 60, NOW + 600)};
    MineNonce(second, EASY_TARGET);
    BOOST_REQUIRE(pool.Submit(second, NOW).status == swapoffer::Status::ACCEPTED);

    MockableSteadyClock::SetMockTime(t0 + std::chrono::seconds{60});
    Deliver(*connman, peer, NetMsg::Make(NetMsgType::GETMNHOFFERS));
    BOOST_CHECK(!SentType(peer, NetMsgType::MNHOFFER)); // within GETOFFERS_INTERVAL: no answer, the new offer is not sent

    MockableSteadyClock::SetMockTime(t0 + swapoffer::GETOFFERS_INTERVAL);
    Deliver(*connman, peer, NetMsg::Make(NetMsgType::GETMNHOFFERS));
    BOOST_CHECK(SentType(peer, NetMsgType::MNHOFFER)); // interval passed: answered, the new offer is sent

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}

// Relay reaches only connected peers that negotiated offers. ForEachNode already drops peers that are not fully
// connected or are marked fDisconnect, so the guard at net_processing.cpp:2397 decides only if another thread sets
// fDisconnect between the two reads; a test cannot force that window (#4502).
BOOST_FIXTURE_TEST_CASE(offer_relay_reaches_only_connected_negotiated_peers, SwapOfferSetup)
{
    const Key key{MakeKey(21)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    CNode& relayed{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    CNode& plain{AddBoardPeer(*connman, nodes, /*negotiate=*/false, /*connected=*/true)};
    CNode& pending{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/false)};
    CNode& closing{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    closing.fDisconnect = true;
    // Each case claims its state: relayed, plain and closing are connected; pending has not received verack yet.
    BOOST_REQUIRE(relayed.fSuccessfullyConnected && plain.fSuccessfullyConnected && closing.fSuccessfullyConnected);
    BOOST_REQUIRE(!pending.fSuccessfullyConnected);

    const swapoffer::Offer offer{SellOffer(key, COutPoint{Txid::FromUint256(uint256{42}), 0}, 10 * COIN, COIN, NOW - 60, NOW + 600)};
    peerman->RelaySwapOffer(offer, offer.Id());
    BOOST_CHECK(SentType(relayed, NetMsgType::MNHOFFER));  // connected and negotiated: relayed
    BOOST_CHECK(!SentType(plain, NetMsgType::MNHOFFER));   // connected, never negotiated: skipped (:2399)
    BOOST_CHECK(!SentType(pending, NetMsgType::MNHOFFER)); // verack not yet received: not visited (ForEachNode, net.h:1293)
    BOOST_CHECK(!SentType(closing, NetMsgType::MNHOFFER)); // marked fDisconnect: not visited (ForEachNode, net.h:1293)

    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}

// The peer-record guard of RelaySwapOffer (net_processing.cpp:2399, !peer). Production initializes every node, so the
// guard is reached only by a fully connected node that PeerManager never initialized: it has no record and gets nothing.
BOOST_FIXTURE_TEST_CASE(offer_relay_skips_a_node_without_a_peer, SwapOfferSetup)
{
    const Key key{MakeKey(22)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    // Built without Handshake, so InitializeNode never ran for it; the connman owns it from AddTestNode on.
    CNode& orphan{*new CNode(NodeId{0}, /*sock=*/nullptr, CAddress(ip(0xa0b0c001), NODE_NONE), /*nKeyedNetGroupIn=*/0,
                             /*nLocalHostNonceIn=*/0, CAddress(), /*addrNameIn=*/"", ConnectionType::INBOUND,
                             /*inbound_onion=*/false, /*network_key=*/0)};
    orphan.fSuccessfullyConnected = true;
    connman->AddTestNode(orphan);

    const swapoffer::Offer offer{SellOffer(key, COutPoint{Txid::FromUint256(uint256{43}), 0}, 10 * COIN, COIN, NOW - 60, NOW + 600)};
    peerman->RelaySwapOffer(offer, offer.Id());
    BOOST_CHECK(!SentType(orphan, NetMsgType::MNHOFFER)); // fully connected, no peer record: skipped, no message
    connman->ClearTestNodes();
}

// SENDMNHOFFER after VERACK on a node whose board is off is a no-op: no disconnect, no penalty
// (net_processing.cpp:4266).
BOOST_FIXTURE_TEST_CASE(sendmnhoffer_after_verack_is_ignored_without_a_board, SwapOfferSetup)
{
    PeerManager::Options opts; // opts.swapoffers stays null: the board is off
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    CNode& peer{AddBoardPeer(*connman, nodes, /*negotiate=*/false, /*connected=*/true)};
    BOOST_REQUIRE(peer.fSuccessfullyConnected);

    Deliver(*connman, peer, NetMsg::Make(NetMsgType::SENDMNHOFFER));
    BOOST_CHECK(!peer.fDisconnect);

    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}


namespace {
/** A side 1 offer (no funds, so no chain state is read): the fields are set by mutate before it is signed and mined. */
template <typename Mutate>
swapoffer::Offer BuyOffer(const Key& key, Mutate mutate)
{
    swapoffer::Offer offer{Unsigned(key, COutPoint{Txid{}, 0}, 1000, 5000, NOW - 60, NOW + 600)};
    offer.side = swapoffer::SIDE_BUY_MNH;
    mutate(offer);
    Sign(offer, key);
    MineNonce(offer, EASY_TARGET);
    return offer;
}

/** A side 1 offer of mnh and btc amounts: each pair gives a different id. */
swapoffer::Offer BuyOffer(const Key& key, uint64_t mnh, uint64_t btc)
{
    return BuyOffer(key, [&](swapoffer::Offer& o) { o.mnh_amount = mnh; o.btc_amount = btc; });
}

/** Payload bytes as they are on the wire: the form of a malformed message. */
struct RawBytes {
    std::vector<std::byte> bytes;
    template <typename Stream>
    void Serialize(Stream& s) const { s.write(MakeByteSpan(bytes)); }
};
} // namespace

// AUD-1 (T2): the reply to our getmnhoffers is not rate-limited, up to the board maximum (ADR 0005 section 11).
BOOST_FIXTURE_TEST_CASE(getmnhoffers_reply_is_not_rate_limited, SwapOfferSetup)
{
    // A late joiner whose peer answers with the whole board: 15 offers, all admitted. Under the 10 per minute limit
    // only 10 were kept (the audit's reproducer, aud_offers_sync.py).
    SetMockTime(std::chrono::seconds{NOW});
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1000});
    const Key key{MakeKey(30)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    // The VERACK sends our getmnhoffers at t = 1000 s: the replies that follow are solicited.
    CNode& peer{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    for (uint64_t i{0}; i < 15; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, 1000 + i, 5000 + i)));
    }
    BOOST_CHECK_EQUAL(pool.Size(), 15U);

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}

// AUD-1 (T2): the reply is bounded by the board maximum; the offers past it are counted as unsolicited.
BOOST_FIXTURE_TEST_CASE(reply_over_the_board_maximum_is_rate_limited, SwapOfferSetup)
{
    // POOL_CAP messages make the whole reply (the first offer included). Of the 11 new offers that follow, the
    // unsolicited budget admits 10.
    SetMockTime(std::chrono::seconds{NOW});
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1000});
    const Key key{MakeKey(31)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    CNode& peer{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    const swapoffer::Offer known{BuyOffer(key, 1000, 5000)};
    for (size_t i{0}; i < swapoffer::POOL_CAP; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, known));
    }
    for (uint64_t i{0}; i < 11; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, 2000 + i, 6000 + i)));
    }
    BOOST_CHECK_EQUAL(pool.Size(), 11U); // the known offer, then 10 of the 11 new ones

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}

// AUD-1 (T2): outside the reply window every offer is unsolicited and rate-limited.
BOOST_FIXTURE_TEST_CASE(offers_after_the_reply_window_are_rate_limited, SwapOfferSetup)
{
    SetMockTime(std::chrono::seconds{NOW});
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1000});
    const Key key{MakeKey(32)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    CNode& peer{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    // 61 s after our getmnhoffers, past the 60 s reply window: nothing was asked for any more.
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1061});
    for (uint64_t i{0}; i < 11; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, 1000 + i, 5000 + i)));
    }
    BOOST_CHECK_EQUAL(pool.Size(), 10U);

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}

// AUD-1 (T2): an offer dropped by the limiter is not marked known from its peer, so a later announce delivers it.
BOOST_FIXTURE_TEST_CASE(offer_dropped_by_the_limiter_is_not_known_from_its_peer, SwapOfferSetup)
{
    SetMockTime(std::chrono::seconds{NOW});
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1000});
    const Key key{MakeKey(33)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    CNode& a{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    CNode& b{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1061});
    for (uint64_t i{0}; i < 10; ++i) {
        Deliver(*connman, a, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, 1000 + i, 5000 + i)));
    }
    const swapoffer::Offer dropped{BuyOffer(key, 1010, 5010)};
    Deliver(*connman, a, NetMsg::Make(NetMsgType::MNHOFFER, dropped)); // the 11th: over the limit, dropped
    BOOST_CHECK_EQUAL(pool.Size(), 10U);
    (void)TakeSent(a);

    Deliver(*connman, b, NetMsg::Make(NetMsgType::MNHOFFER, dropped)); // announced by b: accepted and relayed
    BOOST_CHECK_EQUAL(pool.Size(), 11U);
    BOOST_CHECK(SentType(a, NetMsgType::MNHOFFER)); // a was never marked as knowing it, so it gets it

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}

// AUD-3 (T3): the endpoint is read with its maximum; a longer declared length is refused before anything is allocated.
BOOST_AUTO_TEST_CASE(endpoint_is_read_with_its_maximum)
{
    const Key key{MakeKey(41)};
    swapoffer::Offer offer{Unsigned(key, COutPoint{Txid{}, 0}, 1000, 5000, NOW - 60, NOW + 600)};
    offer.side = swapoffer::SIDE_BUY_MNH;
    offer.endpoint.assign(128, 'a');
    DataStream at_max;
    at_max << offer;
    swapoffer::Offer parsed;
    BOOST_CHECK_NO_THROW(at_max >> parsed);
    BOOST_CHECK_EQUAL(parsed.endpoint.size(), 128U);

    offer.endpoint.assign(129, 'a');
    DataStream over;
    over << offer;
    BOOST_CHECK_THROW(over >> parsed, std::ios_base::failure);

    // The 75-byte message of the audit: every field before the endpoint, then a declared 32 MiB endpoint and no bytes.
    DataStream declared;
    declared << offer.version << offer.side << offer.mnh_amount << offer.btc_amount << offer.created << offer.expiry << offer.funds;
    WriteCompactSize(declared, 0x02000000);
    BOOST_CHECK_THROW(declared >> parsed, std::ios_base::failure);
}

// AUD-3 (T3): a message that declares an over-long endpoint is malformed: refused, and its peer is punished.
BOOST_FIXTURE_TEST_CASE(overlong_endpoint_declaration_is_punished, SwapOfferSetup)
{
    SetMockTime(std::chrono::seconds{NOW});
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1000});
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    CNode& peer{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};

    swapoffer::Offer proto;
    proto.side = swapoffer::SIDE_BUY_MNH;
    DataStream declared;
    declared << proto.version << proto.side << proto.mnh_amount << proto.btc_amount << proto.created << proto.expiry << proto.funds;
    WriteCompactSize(declared, 0x02000000);
    std::vector<std::byte> raw(declared.begin(), declared.end());
    Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, RawBytes{raw}));
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        (void)peerman->SendMessages(peer);
    }
    BOOST_CHECK_EQUAL(pool.Size(), 0U);
    BOOST_CHECK(peer.fDisconnect);

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}

// AUD-3 (T3): each field at its maximum is accepted, one past it is refused and the peer is punished. One peer per case.
BOOST_FIXTURE_TEST_CASE(each_offer_field_is_bounded_at_its_maximum, SwapOfferSetup)
{
    SetMockTime(std::chrono::seconds{NOW});
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1000});
    const Key key{MakeKey(42)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    const auto expect = [&](auto mutate, bool accepted) {
        const size_t before{pool.Size()};
        CNode& from{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
        Deliver(*connman, from, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, mutate)));
        {
            LOCK(NetEventsInterface::g_msgproc_mutex);
            (void)peerman->SendMessages(from);
        }
        BOOST_CHECK_EQUAL(pool.Size(), before + (accepted ? 1U : 0U));
        BOOST_CHECK_EQUAL(from.fDisconnect, !accepted);
    };
    expect([](swapoffer::Offer&) {}, true);                                                    // side 1, version 1
    expect([](swapoffer::Offer& o) { o.side = 2; }, false);                                    // side: 0 or 1
    expect([](swapoffer::Offer& o) { o.version = 2; }, false);                                 // version: 1
    expect([](swapoffer::Offer& o) { o.mnh_amount = MAX_MONEY; }, true);                       // mnh_amount: MAX_MONEY
    expect([](swapoffer::Offer& o) { o.mnh_amount = MAX_MONEY + 1; }, false);
    expect([](swapoffer::Offer& o) { o.btc_amount = swapoffer::MAX_BTC_AMOUNT; }, true);       // btc_amount: 21M BTC
    expect([](swapoffer::Offer& o) { o.btc_amount = swapoffer::MAX_BTC_AMOUNT + 1; }, false);
    expect([](swapoffer::Offer& o) { o.expiry = o.created + swapoffer::MAX_TTL; }, true);      // expiry: created + 6 h
    expect([](swapoffer::Offer& o) { o.expiry = o.created + swapoffer::MAX_TTL + 1; }, false);
    expect([](swapoffer::Offer& o) { o.funds = COutPoint{Txid::FromUint256(uint256{5}), 0}; }, false); // side 1: zero funds
    expect([](swapoffer::Offer& o) { o.endpoint.assign(128, 'a'); }, true);                    // endpoint: 128 bytes
    expect([](swapoffer::Offer& o) { o.endpoint.assign(129, 'a'); }, false);                   // endpoint: 129 bytes
    BOOST_CHECK_EQUAL(pool.Size(), 5U);

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}


// ADR 0005 section 11 (decision #4621): duplicates count inside the reply budget and do not close it.
BOOST_FIXTURE_TEST_CASE(reply_with_duplicates_is_admitted_unpunished, SwapOfferSetup)
{
    SetMockTime(std::chrono::seconds{NOW});
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1000});
    const Key key{MakeKey(34)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    CNode& peer{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    const swapoffer::Offer first{BuyOffer(key, 1000, 5000)};
    Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, first));
    for (int i{0}; i < 15; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, first)); // duplicates, inside the reply
    }
    for (uint64_t i{1}; i < 15; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, 1000 + i, 5000 + i)));
    }
    // The duplicates did not close the reply: all 14 new offers after them came through the reply budget.
    BOOST_CHECK_EQUAL(pool.Size(), 15U);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        (void)peerman->SendMessages(peer);
    }
    BOOST_CHECK(!peer.fDisconnect);

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}

// ADR 0005 section 11 (decision #4621): the first offer of a reply that fails check 1, 4 or 6, or does not parse, closes
// the reply and is charged to the unsolicited limit. Here it is the third of 15: the rest goes through the limit.
BOOST_FIXTURE_TEST_CASE(malformed_offer_closes_the_reply_and_the_rest_is_limited, SwapOfferSetup)
{
    SetMockTime(std::chrono::seconds{NOW});
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1000});
    const Key key{MakeKey(35)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    CNode& peer{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    for (uint64_t i{0}; i < 2; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, 1000 + i, 5000 + i))); // the reply
    }
    // A side 1 offer that names funds: check 1 fails. Punished, and it closes the reply.
    const swapoffer::Offer malformed{BuyOffer(key, [](swapoffer::Offer& o) { o.funds = COutPoint{Txid::FromUint256(uint256{5}), 0}; })};
    Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, malformed));
    for (uint64_t i{3}; i < 15; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, 1000 + i, 5000 + i))); // the limit
    }
    // 2 from the reply; the malformed offer took one unit of the limit, so 9 of the 12 after it came through.
    BOOST_CHECK_EQUAL(pool.Size(), 11U);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        (void)peerman->SendMessages(peer);
    }
    BOOST_CHECK(peer.fDisconnect); // punished, as before

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}

// ADR 0005 section 11 (decision #4621): an offer of a reply that does not parse closes the reply like one that fails
// check 1: it is punished and charged to the unsolicited limit, and the rest of the reply goes through the limit.
BOOST_FIXTURE_TEST_CASE(unparseable_offer_closes_the_reply_and_the_rest_is_limited, SwapOfferSetup)
{
    SetMockTime(std::chrono::seconds{NOW});
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1000});
    const Key key{MakeKey(43)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    CNode& peer{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    for (uint64_t i{0}; i < 2; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, 1000 + i, 5000 + i))); // the reply
    }
    // The third message of the reply does not parse: every field before the endpoint, then a declared 32 MiB endpoint
    // and no bytes. A deserialisation error of the offer itself, not a validation failure.
    swapoffer::Offer proto;
    proto.side = swapoffer::SIDE_BUY_MNH;
    DataStream declared;
    declared << proto.version << proto.side << proto.mnh_amount << proto.btc_amount << proto.created << proto.expiry << proto.funds;
    WriteCompactSize(declared, 0x02000000);
    std::vector<std::byte> raw(declared.begin(), declared.end());
    Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, RawBytes{raw}));
    for (uint64_t i{3}; i < 15; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, 1000 + i, 5000 + i))); // the limit
    }
    // 2 from the reply; the unparseable offer took one unit of the limit, so 9 of the 12 after it came through.
    BOOST_CHECK_EQUAL(pool.Size(), 11U);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        (void)peerman->SendMessages(peer);
    }
    BOOST_CHECK(peer.fDisconnect); // punished, as a failed check 1 is

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}

// ADR 0005 section 11 (decision #4621): a failure an honest peer can produce, an offer that expired in transit or an
// outpoint outside our UTXO set, does not close the reply: the offer is dropped, counted against the budget, and the
// reply goes on.
BOOST_FIXTURE_TEST_CASE(time_and_chain_failures_do_not_close_the_reply, SwapOfferSetup)
{
    // The receiver's clock reads NOW + 20 when the reply arrives.
    SetMockTime(std::chrono::seconds{NOW + 20});
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1000});
    const Key key{MakeKey(36)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    CNode& peer{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    // Expired in transit: it expired at NOW + 10, so check 3 fails.
    const swapoffer::Offer expired{BuyOffer(key, [](swapoffer::Offer& o) { o.expiry = NOW + 10; })};
    // Outpoint outside the UTXO set at our tip: funded but never confirmed, so check 5 fails. The proof of work is mined.
    const COutPoint funds{Fund(key, 10 * COIN, /*confirm=*/false)};
    swapoffer::Offer spent{SellOffer(key, funds, 1000, 5000, NOW - 60, NOW + 600)};
    MineNonce(spent, EASY_TARGET);

    for (uint64_t i{1}; i <= 2; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, 1000 + i, 5000 + i))); // the reply
    }
    Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, expired)); // dropped, counted, the reply goes on
    Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, spent));   // dropped, counted, the reply goes on
    for (uint64_t i{3}; i <= 12; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, 1000 + i, 5000 + i)));
    }
    // The joiner ends with all twelve live offers; the expired one and the spent one are not in the pool.
    BOOST_CHECK_EQUAL(pool.Size(), 12U);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        (void)peerman->SendMessages(peer);
    }
    BOOST_CHECK(!peer.fDisconnect);

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}

// ADR 0005 section 11: a second reply to the same request is unsolicited from its first offer.
BOOST_FIXTURE_TEST_CASE(second_reply_without_a_request_is_unsolicited, SwapOfferSetup)
{
    SetMockTime(std::chrono::seconds{NOW});
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1000});
    const Key key{MakeKey(37)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    CNode& peer{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)}; // our one request, at 1000 s
    for (uint64_t i{0}; i < 3; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, 1000 + i, 5000 + i))); // the first reply
    }
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1061}); // the window of that request is over
    for (uint64_t i{3}; i < 14; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, 1000 + i, 5000 + i))); // a second reply
    }
    BOOST_CHECK_EQUAL(pool.Size(), 13U); // 3 from the first reply, 10 of the second through the limit

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}

// ADR 0005 section 11 (decision #4621): 2,000 duplicates spend the reply budget, and a real offer sent after them still
// goes through the unsolicited limit.
BOOST_FIXTURE_TEST_CASE(duplicates_cannot_starve_a_real_offer, SwapOfferSetup)
{
    SetMockTime(std::chrono::seconds{NOW});
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1000});
    const Key key{MakeKey(38)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    CNode& peer{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    const swapoffer::Offer known{BuyOffer(key, 1000, 5000)};
    for (size_t i{0}; i < swapoffer::POOL_CAP; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, known)); // the whole budget: one offer and its duplicates
    }
    for (uint64_t i{1}; i <= 11; ++i) {
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, BuyOffer(key, 1000 + i, 5000 + i))); // real offers
    }
    BOOST_CHECK_EQUAL(pool.Size(), 11U); // the known offer and 10 real ones through the limit

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}
// ADR 0005 section 11 (decision #4621, refined): checks 1, 4 and 6 close a reply, and so does a creation time beyond
// MAX_FUTURE_SKEW + FUTURE_CLOSE_MARGIN. The band between MAX_FUTURE_SKEW and that bound is dropped and counted; an offer
// that expired in transit is dropped and counted.
BOOST_AUTO_TEST_CASE(reply_closing_is_the_checks_an_honest_peer_never_fails)
{
    const Key key{MakeKey(39)};
    const int64_t now{NOW};
    const swapoffer::Offer any{BuyOffer(key, 1000, 5000)};
    BOOST_CHECK(swapoffer::ClosesReply(any, swapoffer::Status::MALFORMED, now));
    BOOST_CHECK(swapoffer::ClosesReply(any, swapoffer::Status::BAD_POW, now));
    BOOST_CHECK(swapoffer::ClosesReply(any, swapoffer::Status::BAD_SIG, now));
    BOOST_CHECK(!swapoffer::ClosesReply(any, swapoffer::Status::INELIGIBLE, now));
    BOOST_CHECK(!swapoffer::ClosesReply(any, swapoffer::Status::DUPLICATE, now));
    BOOST_CHECK(!swapoffer::ClosesReply(any, swapoffer::Status::POOL_FULL, now));
    BOOST_CHECK(!swapoffer::ClosesReply(any, swapoffer::Status::ACCEPTED, now));
    // Check 3, creation branch: at MAX_FUTURE_SKEW + FUTURE_CLOSE_MARGIN ahead the reply goes on; one second more closes it.
    swapoffer::Offer ahead{any};
    ahead.created = now + swapoffer::MAX_FUTURE_SKEW;
    BOOST_CHECK(!swapoffer::CheckTime(ahead, now));
    ahead.created = now + swapoffer::MAX_FUTURE_SKEW + swapoffer::FUTURE_CLOSE_MARGIN;
    BOOST_CHECK(swapoffer::CheckTime(ahead, now));
    BOOST_CHECK(!swapoffer::ClosesReply(ahead, swapoffer::Status::TIME, now));
    ahead.created = now + swapoffer::MAX_FUTURE_SKEW + swapoffer::FUTURE_CLOSE_MARGIN + 1;
    BOOST_CHECK(swapoffer::CheckTime(ahead, now));
    BOOST_CHECK(swapoffer::ClosesReply(ahead, swapoffer::Status::TIME, now));
    // Check 3, expiry branch: an offer that expired in transit does not close.
    swapoffer::Offer expired{any};
    expired.created = now - 60;
    expired.expiry = now;
    BOOST_CHECK(swapoffer::CheckTime(expired, now));
    BOOST_CHECK(!swapoffer::ClosesReply(expired, swapoffer::Status::TIME, now));
}

BOOST_AUTO_TEST_CASE(reply_budget_close_ends_the_reply)
{
    const MockableSteadyClock::time_point t0{std::chrono::seconds{1000}};
    swapoffer::ReplyBudget budget{3, std::chrono::seconds{60}};
    budget.Open(t0);
    BOOST_CHECK(budget.Take(t0));
    budget.Close();
    BOOST_CHECK(!budget.Take(t0)); // ended: the rest of the reply takes the limit
    budget.Open(t0 + std::chrono::seconds{1}); // a new request opens a new reply
    BOOST_CHECK(budget.Take(t0 + std::chrono::seconds{1}));
}

// ADR 0005 section 11 (decision #4621, refined): the boundary MAX_FUTURE_SKEW + FUTURE_CLOSE_MARGIN does not close, one
// second past it does; the band before it is dropped and counted against the budget.
BOOST_FIXTURE_TEST_CASE(future_skew_boundary_closes_only_past_the_band, SwapOfferSetup)
{
    SetMockTime(std::chrono::seconds{NOW});
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1000});
    const Key key{MakeKey(40)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    // An offer of mnh amount created at created, expiring 600 s later, so the lifetime is valid.
    const auto offer = [&](uint64_t mnh, int64_t created) {
        return BuyOffer(key, [&](swapoffer::Offer& o) {
            o.mnh_amount = mnh;
            o.btc_amount = 5 * mnh;
            o.created = created;
            o.expiry = created + 600;
        });
    };
    constexpr int64_t BAND_END{NOW + swapoffer::MAX_FUTURE_SKEW + swapoffer::FUTURE_CLOSE_MARGIN};
    // Peer A: two offers, one at the end of the band (dropped, counted, the reply goes on), then ten: 12 admitted.
    CNode& a{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    for (uint64_t mnh{1000}; mnh < 1002; ++mnh) Deliver(*connman, a, NetMsg::Make(NetMsgType::MNHOFFER, offer(mnh, NOW - 60)));
    Deliver(*connman, a, NetMsg::Make(NetMsgType::MNHOFFER, offer(1002, BAND_END)));
    for (uint64_t mnh{1003}; mnh < 1013; ++mnh) Deliver(*connman, a, NetMsg::Make(NetMsgType::MNHOFFER, offer(mnh, NOW - 60)));
    BOOST_CHECK_EQUAL(pool.Size(), 12U);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        (void)peerman->SendMessages(a);
    }
    BOOST_CHECK(!a.fDisconnect);

    // Peer B: two offers, one a second past the band (closes, charged), then ten: 9 through the limit: 11 in all.
    CNode& b{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    for (uint64_t mnh{2000}; mnh < 2002; ++mnh) Deliver(*connman, b, NetMsg::Make(NetMsgType::MNHOFFER, offer(mnh, NOW - 60)));
    Deliver(*connman, b, NetMsg::Make(NetMsgType::MNHOFFER, offer(2002, BAND_END + 1)));
    for (uint64_t mnh{2003}; mnh < 2013; ++mnh) Deliver(*connman, b, NetMsg::Make(NetMsgType::MNHOFFER, offer(mnh, NOW - 60)));
    BOOST_CHECK_EQUAL(pool.Size(), 23U);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        (void)peerman->SendMessages(b);
    }
    BOOST_CHECK(!b.fDisconnect); // a clock difference is not a punishment

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}

// ADR 0005 section 11 (decision #4621, refined): an honest peer whose clock runs 300 s ahead of ours sends a reply of 15,
// one of them at the edge of MAX_FUTURE_SKEW; the joiner ends with all 15.
BOOST_FIXTURE_TEST_CASE(honest_clock_drift_keeps_the_reply_complete, SwapOfferSetup)
{
    SetMockTime(std::chrono::seconds{NOW});
    MockableSteadyClock::SetMockTime(std::chrono::seconds{1000});
    const Key key{MakeKey(41)};
    swapoffer::Pool pool{*m_node.chainman, swapoffer::POOL_CAP, EASY_TARGET};
    PeerManager::Options opts;
    opts.swapoffers = &pool;
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params());
    auto peerman = PeerManager::make(*connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, opts);
    connman->SetMsgProc(peerman.get());
    std::vector<CNode*> nodes;
    CNode& peer{AddBoardPeer(*connman, nodes, /*negotiate=*/true, /*connected=*/true)};
    for (uint64_t i{0}; i < 15; ++i) {
        const int64_t created{i == 14 ? NOW + swapoffer::MAX_FUTURE_SKEW : NOW + 300};
        const swapoffer::Offer reply{BuyOffer(key, [&](swapoffer::Offer& o) {
            o.mnh_amount = 3000 + i;
            o.btc_amount = 5 * (3000 + i);
            o.created = created;
            o.expiry = created + 600;
        })};
        Deliver(*connman, peer, NetMsg::Make(NetMsgType::MNHOFFER, reply));
    }
    BOOST_CHECK_EQUAL(pool.Size(), 15U);
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        (void)peerman->SendMessages(peer);
    }
    BOOST_CHECK(!peer.fDisconnect);

    MockableSteadyClock::ClearMockTime();
    for (CNode* node : nodes) peerman->FinalizeNode(*node);
    connman->ClearTestNodes();
}

namespace {

/** The 32 bytes first, first + 1, ... as a uint256, in the order written. */
uint256 ChallengeBytes32(unsigned char first)
{
    std::array<unsigned char, 32> raw{};
    std::iota(raw.begin(), raw.end(), first);
    return uint256{std::span<const unsigned char>{raw}};
}

/** An offer for key's pubkey with fixed fields; its signature is set by Sign. */
swapoffer::Offer ChallengeOffer(const Key& key)
{
    swapoffer::Offer offer;
    offer.side = swapoffer::SIDE_BUY_MNH;
    offer.mnh_amount = 1000;
    offer.btc_amount = 5000;
    offer.created = NOW;
    offer.expiry = NOW + 3600;
    offer.endpoint = "203.0.113.7:8333";
    offer.pubkey = key.pk;
    return offer;
}

/** The SLH-DSA signature of digest under key, made as signswapchallenge makes it: the bytes of digest, an empty context. */
std::array<unsigned char, slhdsa::SIGNATURE_SIZE> ChallengeSign(const Key& key, const uint256& digest)
{
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig{};
    BOOST_REQUIRE(slhdsa::Sign(std::span<const unsigned char>(digest.begin(), digest.end()), {}, key.sk, {}, sig));
    return sig;
}

bool ChallengeVerify(const Key& key, const uint256& digest, std::span<const unsigned char> sig)
{
    return slhdsa::Verify(std::span<const unsigned char>(digest.begin(), digest.end()), {}, sig,
                          std::span<const unsigned char, slhdsa::PUBLIC_KEY_SIZE>{key.pk});
}

} // namespace

BOOST_AUTO_TEST_CASE(challenge_message_is_the_tagged_hash_of_the_96_bytes)
{
    // Offer id 00..1f, challenge 20..3f, binding 40..5f. The expected digest is SHA-256(t || t || message) with
    // t = SHA-256("MNH/swapoffer/challenge/v1"), computed with Python's hashlib, not with the code under test.
    const uint256 msg{swapoffer::ChallengeMessage(ChallengeBytes32(0x00), ChallengeBytes32(0x20), ChallengeBytes32(0x40))};
    const std::vector<unsigned char> want{ParseHex("bf0b2edf36134c9c0d94cc848da1d7ab26f5d0792b7eb284d268b78c5ef7e797")};
    BOOST_CHECK(msg == uint256{std::span<const unsigned char>{want}});
}

BOOST_AUTO_TEST_CASE(challenge_message_differs_from_the_signed_message_of_an_offer)
{
    const swapoffer::Offer offer{ChallengeOffer(MakeKey(0x41))};
    const uint256 msg{swapoffer::ChallengeMessage(offer.Id(), ChallengeBytes32(0x20), ChallengeBytes32(0x40))};
    BOOST_CHECK(msg != offer.SignedMessage());
}

BOOST_AUTO_TEST_CASE(challenge_and_offer_signatures_do_not_verify_as_each_other)
{
    const Key key{MakeKey(0x42)};
    swapoffer::Offer offer{ChallengeOffer(key)};
    Sign(offer, key);
    const uint256 challenge_msg{swapoffer::ChallengeMessage(offer.Id(), ChallengeBytes32(0x20), ChallengeBytes32(0x40))};
    const auto challenge_sig{ChallengeSign(key, challenge_msg)};
    // Control: each signature verifies over its own message.
    BOOST_CHECK(ChallengeVerify(key, challenge_msg, challenge_sig));
    BOOST_CHECK(ChallengeVerify(key, offer.SignedMessage(), offer.signature));
    // Neither verifies over the other message.
    BOOST_CHECK(!ChallengeVerify(key, offer.SignedMessage(), challenge_sig));
    BOOST_CHECK(!ChallengeVerify(key, challenge_msg, offer.signature));
}

BOOST_AUTO_TEST_CASE(challenge_signature_covers_the_offer_id_the_challenge_and_the_binding)
{
    const Key key{MakeKey(0x43)};
    const uint256 id{ChallengeBytes32(0x00)};
    const uint256 challenge{ChallengeBytes32(0x20)};
    const uint256 binding{ChallengeBytes32(0x40)};
    const uint256 msg{swapoffer::ChallengeMessage(id, challenge, binding)};
    const auto sig{ChallengeSign(key, msg)};
    BOOST_CHECK(ChallengeVerify(key, msg, sig));
    BOOST_CHECK(!ChallengeVerify(key, swapoffer::ChallengeMessage(ChallengeBytes32(0x01), challenge, binding), sig));
    BOOST_CHECK(!ChallengeVerify(key, swapoffer::ChallengeMessage(id, ChallengeBytes32(0x21), binding), sig));
    BOOST_CHECK(!ChallengeVerify(key, swapoffer::ChallengeMessage(id, challenge, ChallengeBytes32(0x41)), sig));
}

BOOST_AUTO_TEST_SUITE_END()

// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <node/swapoffer.h>
#include <script/script.h>
#include <span.h>
#include <streams.h>
#include <test/fuzz/fuzz.h>
#include <uint256.h>

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <ios>
#include <optional>
#include <span>
#include <string>

// Input: one or two offers back to back, in wire format (ADR 0005 section 3). Each offer must re-serialize to exactly
// the bytes it was parsed from; the validation functions and the price order must hold their invariants. The clock is
// fixed so that check 3 is deterministic.
namespace {

constexpr int64_t FUZZ_NOW{1'800'000'000};

std::optional<swapoffer::Offer> ParseOffer(DataStream& ds)
{
    swapoffer::Offer offer;
    try {
        ds >> offer;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
    return offer;
}

void CheckRoundTrip(const swapoffer::Offer& offer, std::span<const uint8_t> wire)
{
    DataStream out;
    out << offer;
    const auto encoded{MakeUCharSpan(out)};
    assert(encoded.size() == wire.size());
    assert(std::equal(encoded.begin(), encoded.end(), wire.begin()));
}

void CheckValidation(const swapoffer::Offer& offer)
{
    if (!swapoffer::CheckFormat(offer)) {
        assert(offer.version == swapoffer::OFFER_VERSION);
        assert(offer.side == swapoffer::SIDE_SELL_MNH || offer.side == swapoffer::SIDE_BUY_MNH);
        assert(offer.mnh_amount > 0 && offer.mnh_amount <= static_cast<uint64_t>(MAX_MONEY));
        assert(offer.btc_amount > 0 && offer.btc_amount <= static_cast<uint64_t>(swapoffer::MAX_BTC_AMOUNT));
        assert(offer.created >= 0 && offer.created < offer.expiry);
        assert(offer.expiry - offer.created <= swapoffer::MAX_TTL);
        assert(!offer.endpoint.empty() && offer.endpoint.size() <= swapoffer::MAX_ENDPOINT_SIZE);
        const bool funds_null{offer.funds.hash.IsNull() && offer.funds.n == 0};
        assert(funds_null == (offer.side == swapoffer::SIDE_BUY_MNH));
    }
    if (!swapoffer::CheckTime(offer, FUZZ_NOW)) {
        assert(offer.created <= FUZZ_NOW + swapoffer::MAX_FUTURE_SKEW);
        assert(offer.expiry > FUZZ_NOW);
    }
    const auto script{swapoffer::SingleKeyP2MRScript(offer.pubkey)};
    assert(script.size() == 34 && script[0] == OP_2 && script[1] == 0x20);
}

/** Independent oracle in 128 bits: round_half_up(btc * 10^16 / mnh), its decimal digits with the point 8 from the end. */
void CheckFormatPrice(uint64_t btc, uint64_t mnh)
{
    const unsigned __int128 num{static_cast<unsigned __int128>(btc) * 20000000000000000ULL + mnh};
    const unsigned __int128 q{num / (static_cast<unsigned __int128>(mnh) * 2)};
    std::string digits;
    for (unsigned __int128 v{q}; v != 0; v /= 10) {
        digits.insert(digits.begin(), static_cast<char>('0' + static_cast<int>(v % 10)));
    }
    while (digits.size() < 9) digits.insert(digits.begin(), '0');
    digits.insert(digits.size() - 8, ".");
    assert(swapoffer::FormatPrice(btc, mnh) == digits);
}

void CheckPriceOrder(const swapoffer::Offer& a, const swapoffer::Offer& b)
{
    const uint256 id_a{a.Id()};
    const uint256 id_b{b.Id()};
    assert(!swapoffer::PriceLess(a, id_a, a, id_a));
    assert(!(swapoffer::PriceLess(a, id_a, b, id_b) && swapoffer::PriceLess(b, id_b, a, id_a)));
}

} // namespace

FUZZ_TARGET(mnh_offer)
{
    DataStream ds{buffer};
    const std::optional<swapoffer::Offer> first{ParseOffer(ds)};
    if (!first) return;
    const size_t first_size{buffer.size() - ds.size()};
    CheckRoundTrip(*first, buffer.first(first_size));
    CheckValidation(*first);
    if (first->mnh_amount > 0) CheckFormatPrice(first->btc_amount, first->mnh_amount);

    const std::optional<swapoffer::Offer> second{ParseOffer(ds)};
    if (!second) return;
    const size_t second_size{buffer.size() - ds.size() - first_size};
    CheckRoundTrip(*second, buffer.subspan(first_size, second_size));
    CheckValidation(*second);
    if (second->mnh_amount > 0) CheckFormatPrice(second->btc_amount, second->mnh_amount);
    CheckPriceOrder(*first, *second);
}

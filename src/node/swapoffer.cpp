// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/swapoffer.h>

#include <arith_uint256.h>
#include <coins.h>
#include <consensus/amount.h>
#include <crypto/slhdsa.h>
#include <hash.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <util/time.h>

#include <algorithm>
#include <string>

namespace swapoffer {

namespace {

/** Target of check 4 (ADR section 3, measured in doc/menhir/swap-offer-pow.md): one offer costs about 10 s of one core. */
const char* const POW_TARGET_HEX{"000002b602d54039e59c00c7e478e3ebacfe1ac992f241c59567803f26eefea9"};

} // namespace

arith_uint256 PowTarget()
{
    return UintToArith256(uint256::FromHex(POW_TARGET_HEX).value());
}

std::optional<arith_uint256> EasyPowTarget(ChainType chain)
{
    if (chain != ChainType::REGTEST && chain != ChainType::MNHREGTEST) return std::nullopt;
    return ~arith_uint256{} >> 1;
}

uint256 Offer::Id() const
{
    HashWriter hw;
    SerializeBeforeNonce(hw);
    hw << nonce;
    return hw.GetHash();
}

uint256 Offer::SignedMessage() const
{
    HashWriter hw{TaggedHash(std::string{SIGNED_TAG})};
    SerializeBeforeNonce(hw);
    return hw.GetSHA256();
}

uint256 ChallengeMessage(const uint256& offer_id, const uint256& challenge, const uint256& binding)
{
    HashWriter hw{TaggedHash(std::string{CHALLENGE_TAG})};
    hw << offer_id << challenge << binding;
    return hw.GetSHA256();
}

std::optional<std::string> CheckFormat(const Offer& offer)
{
    if (offer.version != OFFER_VERSION) return "version";
    if (offer.side != SIDE_SELL_MNH && offer.side != SIDE_BUY_MNH) return "side";
    if (offer.mnh_amount == 0 || offer.mnh_amount > static_cast<uint64_t>(MAX_MONEY)) return "mnh_amount";
    if (offer.btc_amount == 0 || offer.btc_amount > static_cast<uint64_t>(MAX_BTC_AMOUNT)) return "btc_amount";
    // created < expiry <= created + MAX_TTL, checked without overflow: created >= 0 bounds the subtraction.
    if (offer.created < 0 || offer.created >= offer.expiry) return "created/expiry";
    if (offer.expiry - offer.created > MAX_TTL) return "expiry beyond created + MAX_TTL";
    if (offer.endpoint.empty() || offer.endpoint.size() > MAX_ENDPOINT_SIZE) return "endpoint size";
    for (const unsigned char c : offer.endpoint) {
        if (c < 0x20 || c > 0x7e) return "endpoint is not printable ASCII";
    }
    const bool all_zero{offer.funds.hash.IsNull() && offer.funds.n == 0};
    if (offer.side == SIDE_BUY_MNH && !all_zero) return "funds of a side 1 offer must be zero";
    if (offer.side == SIDE_SELL_MNH && all_zero) return "funds of a side 0 offer must name an outpoint";
    return std::nullopt;
}

std::optional<std::string> CheckTime(const Offer& offer, int64_t now)
{
    if (offer.created > now + MAX_FUTURE_SKEW) return "created in the future";
    if (offer.expiry <= now) return "expired";
    return std::nullopt;
}

bool CheckPoW(const uint256& id, const arith_uint256& target)
{
    return UintToArith256(id) <= target;
}

CScript SingleKeyP2MRScript(std::span<const unsigned char, slhdsa::PUBLIC_KEY_SIZE> pubkey)
{
    const CScript leaf{P2MRSingleKeyLeaf(pubkey)};
    const uint256 root{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf)};
    return CScript() << OP_2 << std::vector<unsigned char>(root.begin(), root.end());
}

std::string FormatPrice(uint64_t btc_amount, uint64_t mnh_amount)
{
    // q = round_half_up(btc * 10^16 / mnh) is the price btc * 10^8 / mnh in units of 10^-8: the decimal point sits 8 digits
    // from the end. Computed as floor((2 * btc * 10^16 + mnh) / (2 * mnh)), exact in 256-bit arithmetic.
    arith_uint256 num{btc_amount};
    num *= arith_uint256{10000000000000000ULL}; // 10^16
    num *= 2;
    num += arith_uint256{mnh_amount};
    arith_uint256 den{mnh_amount};
    den *= 2;
    num /= den;

    std::string digits;
    const arith_uint256 ten{10};
    while (num != 0) {
        arith_uint256 quotient{num};
        quotient /= ten;
        arith_uint256 back{quotient};
        back *= 10;
        arith_uint256 remainder{num};
        remainder -= back;
        digits.push_back(static_cast<char>('0' + remainder.GetLow64()));
        num = quotient;
    }
    std::reverse(digits.begin(), digits.end());
    while (digits.size() < 9) digits.insert(digits.begin(), '0');
    digits.insert(digits.size() - 8, ".");
    return digits;
}

bool PriceLess(const Offer& a, const uint256& id_a, const Offer& b, const uint256& id_b)
{
    // btc_a / mnh_a < btc_b / mnh_b  <=>  btc_a * mnh_b < btc_b * mnh_a. Both products are below 2^102, so 256-bit
    // arithmetic is exact.
    arith_uint256 lhs{a.btc_amount};
    lhs *= arith_uint256{b.mnh_amount};
    arith_uint256 rhs{b.btc_amount};
    rhs *= arith_uint256{a.mnh_amount};
    if (lhs != rhs) return lhs < rhs;
    return id_a < id_b;
}

bool RateLimiter::Allow(MockableSteadyClock::time_point now)
{
    while (!m_events.empty() && now - m_events.front() >= m_window) m_events.pop_front();
    if (m_events.size() >= m_max) return false;
    m_events.push_back(now);
    return true;
}

void ReplyBudget::Open(MockableSteadyClock::time_point now)
{
    m_left = m_max;
    m_until = now + m_window;
}

void ReplyBudget::Close()
{
    m_until.reset();
    m_left = 0;
}

bool ReplyBudget::Take(MockableSteadyClock::time_point now)
{
    if (!m_until || now >= *m_until || m_left == 0) return false;
    --m_left;
    return true;
}

bool BoundedSet::Insert(const uint256& id)
{
    if (!m_set.insert(id).second) return false;
    m_order.push_back(id);
    while (m_set.size() > m_cap) {
        m_set.erase(m_order.front());
        m_order.pop_front();
    }
    return true;
}

bool IsPunished(Status status)
{
    return status == Status::MALFORMED || status == Status::BAD_POW || status == Status::BAD_SIG;
}

bool ClosesReply(const Offer& offer, Status status, int64_t now)
{
    if (status == Status::TIME) return offer.created > now + MAX_FUTURE_SKEW + FUTURE_CLOSE_MARGIN;
    return IsPunished(status);
}

std::optional<Status> Pool::EligibleLocked(const Offer& offer, const uint256& id, std::optional<uint256>& replaced) const
{
    if (m_by_id.contains(id)) return Status::DUPLICATE;
    if (offer.side != SIDE_SELL_MNH) return std::nullopt;
    const auto it{m_by_outpoint.find(offer.funds)};
    if (it == m_by_outpoint.end()) return std::nullopt;
    const Offer& old{m_by_id.at(it->second)};
    if (offer.created > old.created) {
        replaced = it->second;
        return std::nullopt;
    }
    // Equal created is a duplicate; an older one is not eligible to displace the newer offer.
    return offer.created == old.created ? Status::DUPLICATE : Status::INELIGIBLE;
}

void Pool::EraseLocked(const uint256& id)
{
    const auto it{m_by_id.find(id)};
    if (it == m_by_id.end()) return;
    const Offer& offer{it->second};
    if (offer.side == SIDE_SELL_MNH) {
        const auto out{m_by_outpoint.find(offer.funds)};
        if (out != m_by_outpoint.end() && out->second == id) m_by_outpoint.erase(out);
    }
    m_by_expiry.erase(std::make_pair(offer.expiry, id));
    m_by_id.erase(it);
}

void Pool::InsertLocked(const uint256& id, const Offer& offer)
{
    m_by_id.emplace(id, offer);
    if (offer.side == SIDE_SELL_MNH) m_by_outpoint.emplace(offer.funds, id);
    m_by_expiry.emplace(offer.expiry, id);
}

std::optional<std::string> Pool::CheckFunds(const Offer& offer) const
{
    AssertLockHeld(::cs_main);
    if (offer.side != SIDE_SELL_MNH) return std::nullopt;
    const std::optional<Coin> coin{m_chainman.ActiveChainstate().CoinsTip().GetCoin(offer.funds)};
    if (!coin) return "funds outpoint is not in the UTXO set (spent, unconfirmed or unknown)";
    if (coin->out.nValue < 0 || static_cast<uint64_t>(coin->out.nValue) < offer.mnh_amount) return "funds value below mnh_amount";
    if (coin->out.scriptPubKey != SingleKeyP2MRScript(offer.pubkey)) return "funds is not a single-key P2MR output of pubkey";
    return std::nullopt;
}

SubmitResult Pool::Submit(const Offer& offer, int64_t now)
{
    SubmitResult result;
    const auto fail{[&result](Status status, std::string reason) {
        result.status = status;
        result.reason = std::move(reason);
        return result;
    }};

    // Check 1: size and field ranges. Nothing else is read before it.
    if (const auto err{CheckFormat(offer)}) return fail(Status::MALFORMED, *err);
    const uint256 id{offer.Id()};

    // Check 2: already in the pool.
    {
        LOCK(m_mutex);
        if (m_by_id.contains(id)) return fail(Status::DUPLICATE, "already in the pool");
    }

    // Check 3: time window, no penalty.
    if (const auto err{CheckTime(offer, now)}) return fail(Status::TIME, *err);

    // Check 4: proof of work.
    if (!CheckPoW(id, m_pow_target)) return fail(Status::BAD_POW, "id above the target");

    // Check 5: eligibility only. It reads the UTXO set and the pool and commits nothing.
    {
        LOCK(::cs_main);
        LOCK(m_mutex);
        if (const auto err{CheckFunds(offer)}) return fail(Status::INELIGIBLE, *err);
        std::optional<uint256> displaced;
        if (const auto st{EligibleLocked(offer, id, displaced)}) {
            return fail(*st, *st == Status::DUPLICATE ? "duplicate or equal created on the same outpoint" : "older offer on the same outpoint");
        }
    }

    // Check 6: SLH-DSA signature, last because it is the expensive check.
    m_signature_checks.fetch_add(1, std::memory_order_relaxed);
    const uint256 msg{offer.SignedMessage()};
    if (!slhdsa::Verify(std::span<const unsigned char>(msg.begin(), msg.end()), {}, std::span{offer.signature},
                        std::span<const unsigned char, slhdsa::PUBLIC_KEY_SIZE>{offer.pubkey})) {
        return fail(Status::BAD_SIG, "signature does not verify");
    }

    // Test seam, empty on every node: runs with no lock held, after the signature check and before the commit.
    if (m_commit_seam) m_commit_seam();

    // Commit: the replacement, the eviction and the insert happen only now, with every check rechecked under the locks
    // that guard the UTXO set and the pool, so a spend or reorg during verification is seen here.
    LOCK(::cs_main);
    LOCK(m_mutex);
    if (m_by_id.contains(id)) return fail(Status::DUPLICATE, "inserted concurrently");
    if (const auto err{CheckFunds(offer)}) return fail(Status::INELIGIBLE, *err);
    std::optional<uint256> displaced;
    if (const auto st{EligibleLocked(offer, id, displaced)}) {
        return fail(*st, *st == Status::DUPLICATE ? "duplicate or equal created on the same outpoint" : "older offer on the same outpoint");
    }
    if (displaced) {
        EraseLocked(*displaced);
        result.replaced = displaced;
    } else if (m_by_id.size() >= m_cap) {
        // Earliest expiry goes first, ties by the smaller id; the new offer competes with the pool.
        const auto worst{m_by_expiry.begin()};
        if (std::make_pair(offer.expiry, id) < *worst) return fail(Status::POOL_FULL, "pool full, offer has the earliest expiry");
        result.evicted = worst->second;
        EraseLocked(worst->second);
    }
    InsertLocked(id, offer);
    result.status = Status::ACCEPTED;
    return result;
}

void Pool::Purge(int64_t now)
{
    LOCK(::cs_main);
    LOCK(m_mutex);
    std::vector<uint256> gone;
    for (const auto& [id, offer] : m_by_id) {
        if (offer.expiry <= now || CheckFunds(offer)) gone.push_back(id);
    }
    for (const auto& id : gone) EraseLocked(id);
}

std::vector<std::pair<uint256, Offer>> Pool::List(int64_t now)
{
    Purge(now);
    std::vector<std::pair<uint256, Offer>> out;
    {
        LOCK(m_mutex);
        out.reserve(m_by_id.size());
        for (const auto& [id, offer] : m_by_id) out.emplace_back(id, offer);
    }
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return PriceLess(a.second, a.first, b.second, b.first); });
    return out;
}

std::optional<Offer> Pool::Find(const uint256& id, int64_t now)
{
    Purge(now);
    LOCK(m_mutex);
    const auto it{m_by_id.find(id)};
    if (it == m_by_id.end()) return std::nullopt;
    return it->second;
}

size_t Pool::Size() const
{
    LOCK(m_mutex);
    return m_by_id.size();
}

} // namespace swapoffer

// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_SWAPOFFER_H
#define BITCOIN_NODE_SWAPOFFER_H

#include <arith_uint256.h>
#include <consensus/amount.h>
#include <crypto/slhdsa.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/time.h>
#include <validation.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

/**
 * Swap offer board, node side (MNH-42, ADR 0005). An offer states two amounts and a key; this module validates,
 * stores and rates offers. It never moves money and it changes no consensus rule.
 */
namespace swapoffer {

/** Version of the offer format. */
inline constexpr uint8_t OFFER_VERSION{1};
/** Side 0: the maker sells MNH for BTC (its key owns the funds outpoint). */
inline constexpr uint8_t SIDE_SELL_MNH{0};
/** Side 1: the maker buys MNH with BTC (no funds outpoint, the BTC side is unproven). */
inline constexpr uint8_t SIDE_BUY_MNH{1};
/** Longest endpoint (host:port) an offer may carry. */
inline constexpr size_t MAX_ENDPOINT_SIZE{128};
/** Longest lifetime of an offer: expiry <= created + MAX_TTL. */
inline constexpr int64_t MAX_TTL{6 * 60 * 60};
/** An offer may claim a creation time at most this far in the future. */
inline constexpr int64_t MAX_FUTURE_SKEW{10 * 60};
/** A creation time beyond MAX_FUTURE_SKEW + FUTURE_CLOSE_MARGIN closes a reply; the band between them is dropped and counted (ADR 0005 section 11). */
inline constexpr int64_t FUTURE_CLOSE_MARGIN{10 * 60};
/** Largest BTC amount, in satoshi, that an offer may state. */
inline constexpr int64_t MAX_BTC_AMOUNT{21'000'000 * COIN};
/** Default of -swapoffers: the board is on where the chain has it. */
inline constexpr bool DEFAULT_SWAPOFFERS{true};

/** Default of -ecswapguard: the wallet may sell MNH against a secp256k1 BTC leg (MNH-34.2). */
inline constexpr bool DEFAULT_ECSWAPGUARD{false};
/** Pool capacity; past it the offer with the earliest expiry is evicted. */
inline constexpr size_t POOL_CAP{2000};
/** Offers a peer may send us per RATE_WINDOW; the rest are dropped without penalty. */
inline constexpr size_t PEER_RATE_LIMIT{10};
/** Window of the per-peer offer budget, on the monotonic clock. */
inline constexpr std::chrono::seconds RATE_WINDOW{60};
/** A reply to our getmnhoffers is admitted without the rate limit for this long after the request (ADR 0005 section 11). */
inline constexpr std::chrono::seconds REPLY_WINDOW{60};
/** A peer may ask for our pool at most once per this interval. */
inline constexpr std::chrono::seconds GETOFFERS_INTERVAL{10 * 60};
/** Bound of the per-peer known-offer set (ids the peer sent us or we sent it). */
inline constexpr size_t KNOWN_SET_CAP{2 * POOL_CAP};
/** Tag of the signed message: SHA-256 tagged hash over every field before the nonce. */
inline constexpr std::string_view SIGNED_TAG{"MNH/swapoffer/v1"};
/** Tag of the challenge message of signswapchallenge: SHA-256 tagged hash over offer id, challenge and binding (ADR 0005 section 5). */
inline constexpr std::string_view CHALLENGE_TAG{"MNH/swapoffer/challenge/v1"};

/** Maximum proof-of-work target of an offer id (the measured value, doc/menhir/swap-offer-pow.md). */
arith_uint256 PowTarget();

/** Test only, -test=swapofferpoweasy: a target that half of all ids pass, so an offer costs about two hashes. Only on
 *  regtest and mnhregtest: nullopt on every other chain. */
std::optional<arith_uint256> EasyPowTarget(ChainType chain);

/** An offer, fields in the order of ADR 0005 section 3. */
struct Offer {
    uint8_t version{OFFER_VERSION};
    uint8_t side{SIDE_SELL_MNH};
    uint64_t mnh_amount{0};
    uint64_t btc_amount{0};
    int64_t created{0};
    int64_t expiry{0};
    /** Side 0: the funds outpoint. Side 1: all zero. */
    COutPoint funds{Txid{}, 0};
    std::string endpoint;
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pubkey{};
    uint64_t nonce{0};
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> signature{};

    /** Every field before the nonce: the input of the signed message. */
    template <typename Stream>
    void SerializeBeforeNonce(Stream& s) const
    {
        s << version << side << mnh_amount << btc_amount << created << expiry << funds << LIMITED_STRING(endpoint, MAX_ENDPOINT_SIZE);
        s.write(MakeByteSpan(pubkey));
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        SerializeBeforeNonce(s);
        s << nonce;
        s.write(MakeByteSpan(signature));
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> version >> side >> mnh_amount >> btc_amount >> created >> expiry >> funds >> LIMITED_STRING(endpoint, MAX_ENDPOINT_SIZE);
        s.read(MakeWritableByteSpan(pubkey));
        s >> nonce;
        s.read(MakeWritableByteSpan(signature));
    }

    /** Offer id: SHA-256d of every field before the signature (nonce included). */
    uint256 Id() const;
    /** Signed message: SHA-256 tagged hash over every field before the nonce. */
    uint256 SignedMessage() const;
};

/** Message of a swap challenge (ADR 0005 section 5, MNH-43.1): SHA-256 tagged hash over offer_id || challenge || binding,
 *  32 + 32 + 32 bytes, no length prefixes. No offer and no sighash has this tag, so the signature never verifies as either. */
uint256 ChallengeMessage(const uint256& offer_id, const uint256& challenge, const uint256& binding);

/** Check 1 of ADR section 4: size and field ranges of section 3. Returns the reason, or nullopt if valid. */
std::optional<std::string> CheckFormat(const Offer& offer);

/** Check 3: created not more than MAX_FUTURE_SKEW ahead, expiry still in the future. */
std::optional<std::string> CheckTime(const Offer& offer, int64_t now);

/** Check 4: the offer id, as a 256-bit number, is at most the target. */
bool CheckPoW(const uint256& id, const arith_uint256& target);

/** The P2MR output (OP_2 and the 32-byte tree root) of the single-key template of a public key (MNH-3). */
CScript SingleKeyP2MRScript(std::span<const unsigned char, slhdsa::PUBLIC_KEY_SIZE> pubkey);

/** Price for display: btc_amount * 10^8 / mnh_amount, rounded half up to 8 decimals, always 8 decimals. */
std::string FormatPrice(uint64_t btc_amount, uint64_t mnh_amount);

/** Price order: btc_a * mnh_b < btc_b * mnh_a, exact (products below 2^102), ties by the smaller id. */
bool PriceLess(const Offer& a, const uint256& id_a, const Offer& b, const uint256& id_b);

/** Token bucket over a rolling window on the monotonic clock: at most `max` admitted events per `window`. */
class RateLimiter
{
public:
    RateLimiter(size_t max, std::chrono::seconds window) : m_max{max}, m_window{window} {}

    /** Admits an event at `now` if the window has room; a refused event is not recorded. */
    bool Allow(MockableSteadyClock::time_point now);

private:
    size_t m_max;
    std::chrono::seconds m_window;
    std::deque<MockableSteadyClock::time_point> m_events;
};

/**
 * The reply to one getmnhoffers we sent (ADR 0005 section 11): up to `max` offers, all within `window` of the request.
 * An offer admitted here is not counted against the rate limit of unsolicited offers; the first one past the budget is.
 */
class ReplyBudget
{
public:
    ReplyBudget(size_t max, std::chrono::seconds window) : m_max{max}, m_window{window} {}

    /** The request was sent at now: opens a reply of max offers that lasts window. */
    void Open(MockableSteadyClock::time_point now);

    /** Admits an offer of the reply at now if the reply is open and has room. A refused offer is not counted. */
    bool Take(MockableSteadyClock::time_point now);

    /** Ends the reply: later offers take the unsolicited limit until the next request. */
    void Close();

private:
    size_t m_max;
    std::chrono::seconds m_window;
    size_t m_left{0};
    std::optional<MockableSteadyClock::time_point> m_until;
};

/** Insertion-ordered set of at most `cap` ids; the oldest id is forgotten first. */
class BoundedSet
{
public:
    explicit BoundedSet(size_t cap) : m_cap{cap} {}

    /** Returns true if the id was not present. */
    bool Insert(const uint256& id);
    bool Contains(const uint256& id) const { return m_set.contains(id); }
    size_t Size() const { return m_set.size(); }

private:
    size_t m_cap;
    std::set<uint256> m_set;
    std::deque<uint256> m_order;
};

/** Outcome of Pool::Submit: the first check that failed, or what the pool did with a valid offer. */
enum class Status {
    ACCEPTED,    //!< Inserted; `replaced` names the older offer on the same outpoint it displaced, if any.
    DUPLICATE,   //!< Check 2, or the same outpoint with an equal `created` (no penalty).
    TIME,        //!< Check 3 (no penalty).
    MALFORMED,   //!< Check 1 (penalty).
    BAD_POW,     //!< Check 4 (penalty).
    INELIGIBLE,  //!< Check 5: UTXO, P2MR template, value, or an older `created` on the same outpoint (no penalty).
    BAD_SIG,     //!< Check 6 (penalty).
    POOL_FULL,   //!< Valid, but the pool is at capacity and this offer has the earliest expiry (no penalty).
};

/** Whether a failing check is punished with Misbehaving() (ADR section 4: checks 1, 4 and 6 only). */
bool IsPunished(Status status);

/** Whether the first offer of a reply that fails with this status closes the reply (ADR 0005 section 11, decision #4621,
 *  refined): checks 1, 4 and 6, and check 3 for a creation time more than MAX_FUTURE_SKEW + FUTURE_CLOSE_MARGIN ahead of now. An offer that expired
 *  in transit (check 3) and check 5 do not close it. */
bool ClosesReply(const Offer& offer, Status status, int64_t now);

struct SubmitResult {
    Status status{Status::INELIGIBLE};
    /** The offer this one displaced on the same outpoint. */
    std::optional<uint256> replaced;
    /** The offer evicted to make room at capacity. */
    std::optional<uint256> evicted;
    /** Reason for a failed check, for the log. */
    std::string reason;
};

/**
 * The offer pool: memory only, capped, indexed by id, outpoint and expiry. It never relays by itself; the caller
 * relays what Submit accepted. Lock order: cs_main, then m_mutex.
 */
class Pool
{
public:
    /** pow_target defaults to the measured target; the unit tests pass an easier one to keep mining cheap. */
    explicit Pool(ChainstateManager& chainman, size_t cap = POOL_CAP, const arith_uint256& pow_target = PowTarget())
        : m_chainman{chainman}, m_cap{cap}, m_pow_target{pow_target} {}
    /** The proof-of-work target this pool enforces (check 4). */
    arith_uint256 Target() const { return m_pow_target; }

    /**
     * Runs checks 1 to 6 in order (ADR section 4). Check 5 only decides eligibility; the replacement is committed
     * after check 6, with the UTXO and pool state rechecked under the locks that guard them.
     */
    SubmitResult Submit(const Offer& offer, int64_t now) LOCKS_EXCLUDED(::cs_main) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Removes expired offers, and side 0 offers whose outpoint is no longer in the UTXO set (spent or unconfirmed). */
    void Purge(int64_t now) LOCKS_EXCLUDED(::cs_main) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Live offers after a purge, in price order (PriceLess). */
    std::vector<std::pair<uint256, Offer>> List(int64_t now) LOCKS_EXCLUDED(::cs_main) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** One live offer after a purge. */
    std::optional<Offer> Find(const uint256& id, int64_t now) LOCKS_EXCLUDED(::cs_main) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    size_t Size() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Number of SLH-DSA verifications run by check 6 since construction. */
    uint64_t SignatureChecks() const { return m_signature_checks; }

    /** Test only: the seam that Submit runs once per call, after check 6 and before the commit, with no lock held.
     *  Nothing on a node sets it, so Submit does nothing extra there. */
    void SetCommitSeamForTest(std::function<void()> seam) { m_commit_seam = std::move(seam); }

    /** Whether the offer is a single-key P2MR output for its key and the chain has it unspent, with enough value. */
    std::optional<std::string> CheckFunds(const Offer& offer) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);

private:
    /** Eligibility of an offer on its outpoint under m_mutex: the offer it displaces, or a status to return. */
    std::optional<Status> EligibleLocked(const Offer& offer, const uint256& id, std::optional<uint256>& replaced) const
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void EraseLocked(const uint256& id) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void InsertLocked(const uint256& id, const Offer& offer) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);

    ChainstateManager& m_chainman;
    const size_t m_cap;
    const arith_uint256 m_pow_target;
    mutable Mutex m_mutex;
    std::map<uint256, Offer> m_by_id GUARDED_BY(m_mutex);
    std::map<COutPoint, uint256> m_by_outpoint GUARDED_BY(m_mutex);
    std::set<std::pair<int64_t, uint256>> m_by_expiry GUARDED_BY(m_mutex);
    std::atomic<uint64_t> m_signature_checks{0};
    /** The seam of SetCommitSeamForTest: written before any Submit, read by Submit; empty on every node. */
    std::function<void()> m_commit_seam;
};

} // namespace swapoffer

#endif // BITCOIN_NODE_SWAPOFFER_H

// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rpc/swapoffer.h>

#include <chainparams.h>
#include <node/context.h>
#include <node/swapoffer.h>
#include <rpc/protocol.h>
#include <rpc/register.h> // IWYU pragma: associated
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <span.h>
#include <streams.h>
#include <util/strencodings.h>
#include <util/time.h>

#include <univalue.h>

swapoffer::Pool& EnsureSwapOffers(node::NodeContext& node)
{
    if (!Params().SwapOffers()) throw JSONRPCError(RPC_MISC_ERROR, "swap offers are not available on this chain");
    if (!node.swapoffers) throw JSONRPCError(RPC_MISC_ERROR, "swap offers are disabled (-swapoffers=0)");
    return *node.swapoffers;
}

namespace {

/** The 32 bytes of a hex argument, in the order written, or nullopt if it is not exactly 32 bytes of hex. */
std::optional<uint256> ParseBytes32(std::string_view hex)
{
    const std::vector<unsigned char> raw{ParseHex(hex)};
    if (raw.size() != 32) return std::nullopt;
    return uint256{std::span<const unsigned char>{raw}};
}

UniValue OfferToJSON(const uint256& id, const swapoffer::Offer& offer)
{
    UniValue o{UniValue::VOBJ};
    o.pushKV("id", id.GetHex());
    o.pushKV("side", int{offer.side});
    o.pushKV("mnh_amount", offer.mnh_amount);
    o.pushKV("btc_amount", offer.btc_amount);
    o.pushKV("price", swapoffer::FormatPrice(offer.btc_amount, offer.mnh_amount));
    o.pushKV("expiry", offer.expiry);
    o.pushKV("endpoint", offer.endpoint);
    o.pushKV("pubkey", HexStr(offer.pubkey));
    o.pushKV("funds_proven", offer.side == swapoffer::SIDE_SELL_MNH);
    // Full txid:vout: COutPoint::ToString() abbreviates the txid.
    if (offer.side == swapoffer::SIDE_SELL_MNH) o.pushKV("outpoint", strprintf("%s:%u", offer.funds.hash.GetHex(), offer.funds.n));
    return o;
}

std::vector<RPCResult> OfferFields()
{
    return {
        {RPCResult::Type::STR_HEX, "id", "The offer id"},
        {RPCResult::Type::NUM, "side", "0: the maker sells MNH for BTC; 1: the maker buys MNH with BTC"},
        {RPCResult::Type::NUM, "mnh_amount", "The MNH amount, in stone"},
        {RPCResult::Type::NUM, "btc_amount", "The BTC amount, in satoshi"},
        {RPCResult::Type::STR, "price", "BTC per MNH (btc_amount / mnh_amount), always 8 decimals"},
        {RPCResult::Type::NUM, "expiry", "Unix time after which the offer is dropped"},
        {RPCResult::Type::STR, "endpoint", "The host:port where the maker accepts the swap"},
        {RPCResult::Type::STR_HEX, "pubkey", "The 48-byte SLH-DSA public key of the maker"},
        {RPCResult::Type::BOOL, "funds_proven", "True only for side 0: the funds outpoint is an unspent wallet output"},
        {RPCResult::Type::STR, "outpoint", /*optional=*/true, "The funds outpoint as txid:vout, side 0 only"},
    };
}

} // namespace

static RPCMethod listswapoffers()
{
    return RPCMethod{
        "listswapoffers",
        "Lists the live swap offers of the pool, cheapest first by price (ADR 0005).\n",
        {},
        RPCResult{
            RPCResult::Type::ARR, "", "",
            {
                {RPCResult::Type::OBJ, "", "", OfferFields()},
            }},
        RPCExamples{
            HelpExampleCli("listswapoffers", "")
    + HelpExampleRpc("listswapoffers", "")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    node::NodeContext& node = EnsureAnyNodeContext(request.context);
    swapoffer::Pool& pool{EnsureSwapOffers(node)};
    UniValue offers{UniValue::VARR};
    for (const auto& [id, offer] : pool.List(GetTime<std::chrono::seconds>().count())) {
        offers.push_back(OfferToJSON(id, offer));
    }
    return offers;
},
    };
}

static RPCMethod getswapoffer()
{
    std::vector<RPCResult> fields{OfferFields()};
    fields.push_back(RPCResult{RPCResult::Type::STR_HEX, "raw", "The serialized offer, signature included"});
    return RPCMethod{
        "getswapoffer",
        "Returns one live swap offer of the pool, with its raw serialization (ADR 0005).\n",
        {
            {"id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The offer id"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            fields,
        },
        RPCExamples{
            HelpExampleCli("getswapoffer", "\"<id>\"")
    + HelpExampleRpc("getswapoffer", "\"<id>\"")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    node::NodeContext& node = EnsureAnyNodeContext(request.context);
    swapoffer::Pool& pool{EnsureSwapOffers(node)};
    const std::optional<uint256> id{uint256::FromHex(request.params[0].get_str())};
    if (!id) throw JSONRPCError(RPC_INVALID_PARAMETER, "id must be 64 hex characters");
    const std::optional<swapoffer::Offer> offer{pool.Find(*id, GetTime<std::chrono::seconds>().count())};
    if (!offer) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "offer not found in the pool");
    UniValue o{OfferToJSON(*id, *offer)};
    DataStream ss{};
    ss << *offer;
    o.pushKV("raw", HexStr(MakeUCharSpan(ss)));
    return o;
},
    };
}

static RPCMethod verifyswapchallenge()
{
    return RPCMethod{
        "verifyswapchallenge",
        "Verifies a signature of signswapchallenge: true if it is the signature of the offer's key over the challenge and the"
        " binding for this offer id (ADR 0005 section 5). The binding is the 32-byte agreement id of section 5 of ADR 0005 (version 4). An offer that is not in the pool is an error, never false.\n",
        {
            {"offer_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The id of an offer in the pool of this node."},
            {"challenge_hex", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The challenge, 32 bytes in hex."},
            {"binding_hex", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The binding: the 32-byte agreement id of section 5 of ADR 0005 (version 4), in hex."},
            {"signature_hex", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The signature of signswapchallenge, in hex."},
        },
        RPCResult{
            RPCResult::Type::BOOL, "", "True if the signature is the signature of the offer's key over the challenge and binding"
        },
        RPCExamples{
            HelpExampleCli("verifyswapchallenge", "\"<offer_id>\" \"<challenge_hex>\" \"<binding_hex>\" \"<signature_hex>\"")
    + HelpExampleRpc("verifyswapchallenge", "\"<offer_id>\", \"<challenge_hex>\", \"<binding_hex>\", \"<signature_hex>\"")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    node::NodeContext& node = EnsureAnyNodeContext(request.context);
    swapoffer::Pool& pool{EnsureSwapOffers(node)};
    const std::optional<uint256> offer_id{uint256::FromHex(request.params[0].get_str())};
    if (!offer_id) throw JSONRPCError(RPC_INVALID_PARAMETER, "offer_id must be 64 hex characters");
    const std::optional<uint256> challenge{ParseBytes32(request.params[1].get_str())};
    if (!challenge) throw JSONRPCError(RPC_INVALID_PARAMETER, "challenge_hex must be 32 bytes");
    const std::optional<uint256> binding{ParseBytes32(request.params[2].get_str())};
    if (!binding) throw JSONRPCError(RPC_INVALID_PARAMETER, "binding_hex must be 32 bytes");
    const std::vector<unsigned char> sig{ParseHex(request.params[3].get_str())};
    if (sig.size() != slhdsa::SIGNATURE_SIZE) throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("signature_hex must be %d bytes", slhdsa::SIGNATURE_SIZE));
    // An offer that is not in the pool is an error, never false: a client tells a wrong signature from a missing offer.
    const std::optional<swapoffer::Offer> offer{pool.Find(*offer_id, GetTime<std::chrono::seconds>().count())};
    if (!offer) throw JSONRPCError(RPC_INVALID_PARAMETER, "offer not in pool");
    const uint256 message{swapoffer::ChallengeMessage(*offer_id, *challenge, *binding)};
    return UniValue{slhdsa::Verify(std::span<const unsigned char>(message.begin(), message.end()), {}, sig,
                                   std::span<const unsigned char, slhdsa::PUBLIC_KEY_SIZE>{offer->pubkey})};
},
    };
}

void RegisterSwapOfferRPCCommands(CRPCTable& t)
{
    static const CRPCCommand commands[]{
        {"network", &listswapoffers},
        {"network", &getswapoffer},
        {"network", &verifyswapchallenge},
    };
    for (const auto& c : commands) {
        t.appendCommand(c.name, &c);
    }
}

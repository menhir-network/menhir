// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/args.h>
#include <interfaces/chain.h>
#include <node/swapoffer.h>
#include <rpc/protocol.h>
#include <rpc/util.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <wallet/context.h>
#include <wallet/rpc/util.h>
#include <wallet/transaction.h>
#include <wallet/wallet.h>

#include <univalue.h>

namespace wallet {
namespace {

/** The 32 bytes of a hex argument, in the order written, or nullopt if it is not exactly 32 bytes of hex. */
std::optional<uint256> ParseBytes32(std::string_view hex)
{
    const std::vector<unsigned char> raw{ParseHex(hex)};
    if (raw.size() != 32) return std::nullopt;
    return uint256{std::span<const unsigned char>{raw}};
}

/** The outpoint of a "txid:vout" argument, or nullopt if it is not one. */
std::optional<COutPoint> ParseOutpoint(std::string_view str)
{
    const size_t colon{str.rfind(':')};
    if (colon == std::string_view::npos) return std::nullopt;
    const std::optional<Txid> txid{Txid::FromHex(str.substr(0, colon))};
    const std::optional<uint32_t> vout{ToIntegral<uint32_t>(str.substr(colon + 1))};
    if (!txid || !vout) return std::nullopt;
    return COutPoint{*txid, *vout};
}

} // namespace

RPCMethod publishswapoffer()
{
    return RPCMethod{
        "publishswapoffer",
        "Builds a swap offer from a key of this wallet, signs it, mines its proof of work, adds it to the node's pool and"
        " relays it to the peers that support the board (ADR 0005).\n" +
          HELP_REQUIRING_PASSPHRASE,
        {
            {"side", RPCArg::Type::NUM, RPCArg::Optional::NO, "0 to sell MNH for BTC (requires outpoint), 1 to buy MNH with BTC (requires signer)."},
            {"mnh_amount", RPCArg::Type::NUM, RPCArg::Optional::NO, "The MNH amount, in stone."},
            {"btc_amount", RPCArg::Type::NUM, RPCArg::Optional::NO, "The BTC amount, in satoshi."},
            {"ttl_seconds", RPCArg::Type::NUM, RPCArg::Optional::NO, "Lifetime of the offer from now, at most 21600 seconds."},
            {"endpoint", RPCArg::Type::STR, RPCArg::Optional::NO, "The host:port where the maker accepts the swap."},
            {"outpoint", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Side 0 only, required there: the funds outpoint as txid:vout, an unspent output of this wallet."},
            {"signer", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Side 1 only, required there: the 48-byte SLH-DSA public key in hex, from an imported non-ranged mr(slh()) descriptor of this wallet."},
        },
        RPCResult{
            RPCResult::Type::STR_HEX, "", "The id of the offer."
        },
        RPCExamples{
            HelpExampleCli("publishswapoffer", "0 1000 50000 3600 \"203.0.113.7:8333\" \"<txid>:<vout>\"")
    + HelpExampleRpc("publishswapoffer", "0, 1000, 50000, 3600, \"203.0.113.7:8333\", \"<txid>:<vout>\"")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    interfaces::Chain& chain{*Assert(EnsureWalletContext(request.context).chain)};
    if (const auto unavailable{chain.swapOffersUnavailable()}) throw JSONRPCError(RPC_MISC_ERROR, *unavailable);
    const std::shared_ptr<CWallet> pwallet{GetWalletForJSONRPCRequest(request)};

    const int side{request.params[0].getInt<int>()};
    if (side != swapoffer::SIDE_SELL_MNH && side != swapoffer::SIDE_BUY_MNH) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "side must be 0 (sell MNH for BTC) or 1 (buy MNH with BTC)");
    }
    if (side == swapoffer::SIDE_SELL_MNH && gArgs.GetBoolArg("-ecswapguard", swapoffer::DEFAULT_ECSWAPGUARD)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "selling MNH against a secp256k1 BTC leg is disabled (-ecswapguard)");
    }
    const int64_t mnh_amount{request.params[1].getInt<int64_t>()};
    const int64_t btc_amount{request.params[2].getInt<int64_t>()};
    if (mnh_amount <= 0 || btc_amount <= 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "mnh_amount and btc_amount must be positive");
    const int64_t ttl{request.params[3].getInt<int64_t>()};
    if (ttl < 1 || ttl > swapoffer::MAX_TTL) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("ttl_seconds must be between 1 and %d", swapoffer::MAX_TTL));
    }

    const bool has_outpoint{!request.params[5].isNull()};
    const bool has_signer{!request.params[6].isNull()};
    if (side == swapoffer::SIDE_SELL_MNH && has_signer) throw JSONRPCError(RPC_INVALID_PARAMETER, "signer is only for side 1");
    if (side == swapoffer::SIDE_SELL_MNH && !has_outpoint) throw JSONRPCError(RPC_INVALID_PARAMETER, "outpoint is required for side 0");
    if (side == swapoffer::SIDE_BUY_MNH && has_outpoint) throw JSONRPCError(RPC_INVALID_PARAMETER, "outpoint is only for side 0");
    if (side == swapoffer::SIDE_BUY_MNH && !has_signer) throw JSONRPCError(RPC_INVALID_PARAMETER, "signer is required for side 1");

    swapoffer::Offer offer;
    offer.side = static_cast<uint8_t>(side);
    offer.mnh_amount = static_cast<uint64_t>(mnh_amount);
    offer.btc_amount = static_cast<uint64_t>(btc_amount);
    offer.endpoint = request.params[4].get_str();
    const int64_t now{GetTime<std::chrono::seconds>().count()};
    offer.created = now;
    offer.expiry = now + ttl;

    // The secret key stays in this scope: it is used to sign and never leaves it.
    SLHSecretKey secret;
    {
        LOCK(pwallet->cs_wallet);
        EnsureWalletIsUnlocked(*pwallet);

        if (side == swapoffer::SIDE_SELL_MNH) {
            const std::optional<COutPoint> outpoint{ParseOutpoint(request.params[5].get_str())};
            if (!outpoint) throw JSONRPCError(RPC_INVALID_PARAMETER, "outpoint must be txid:vout");
            const std::optional<WalletTXO> txo{pwallet->GetTXO(*outpoint)};
            if (!txo) throw JSONRPCError(RPC_INVALID_PARAMETER, "outpoint is not an output of this wallet");
            const CScript& script{txo->GetTxOut().scriptPubKey};
            // A single-key P2MR output is OP_2 followed by its 32-byte tree root (MNH-3).
            if (script.size() != 34 || script[0] != OP_2 || script[1] != 0x20) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "outpoint is not a single-key P2MR output");
            }
            const std::unique_ptr<SigningProvider> provider{pwallet->GetSolvingProvider(script)};
            const std::optional<std::vector<P2MRLeaf>> tree{provider ? provider->GetP2MRTree(uint256{std::span<const unsigned char>{script}.subspan(2, 32)}) : std::nullopt};
            if (!tree || tree->size() != 1) throw JSONRPCError(RPC_INVALID_PARAMETER, "outpoint is not a single-key P2MR output");
            const std::optional<P2MRKey> key{P2MRLeafKey((*tree)[0].script)};
            if (!key) throw JSONRPCError(RPC_INVALID_PARAMETER, "outpoint is not a single-key P2MR output");
            std::copy(key->begin() + 1, key->end(), offer.pubkey.begin());
            const std::optional<SLHSecretKey> sk{provider->GetP2MRSecretKey(*key)};
            if (!sk) throw JSONRPCError(RPC_WALLET_ERROR, "the key of this outpoint is watch-only");
            secret = *sk;
            offer.funds = *outpoint;
        } else {
            const std::vector<unsigned char> raw{ParseHex(request.params[6].get_str())};
            if (raw.size() != slhdsa::PUBLIC_KEY_SIZE) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "signer must be a 48-byte SLH-DSA public key in hex");
            }
            std::copy(raw.begin(), raw.end(), offer.pubkey.begin());
            const CScript script{swapoffer::SingleKeyP2MRScript(offer.pubkey)};
            if (!pwallet->IsMine(script)) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "signer key is not in this wallet");
            const std::unique_ptr<SigningProvider> provider{pwallet->GetSolvingProvider(script)};
            P2MRKey key{};
            key[0] = 0x01;
            std::copy(offer.pubkey.begin(), offer.pubkey.end(), key.begin() + 1);
            const std::optional<SLHSecretKey> sk{provider ? provider->GetP2MRSecretKey(key) : std::nullopt};
            if (!sk) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "signer key is watch-only in this wallet");
            secret = *sk;
            offer.funds = COutPoint{Txid{}, 0}; // side 1 carries no funds outpoint: 36 zero bytes on the wire
        }
    }

    if (const auto err{swapoffer::CheckFormat(offer)}) throw JSONRPCError(RPC_INVALID_PARAMETER, *err);
    if (const auto err{chain.checkSwapOfferFunds(offer)}) throw JSONRPCError(RPC_INVALID_PARAMETER, *err);
    if (!SignP2MRMessage(offer.SignedMessage(), secret, offer.signature)) {
        throw JSONRPCError(RPC_MISC_ERROR, "signing failed");
    }

    // Mine the nonce: the id must not exceed the target of the node's pool (ADR 0005 section 3): the measured target, or
    // the test-only one of -test=swapofferpoweasy.
    const arith_uint256 target{chain.swapOfferPowTarget()};
    while (!swapoffer::CheckPoW(offer.Id(), target)) ++offer.nonce;

    const uint256 id{offer.Id()};
    if (const auto err{chain.submitSwapOffer(offer, now)}) {
        throw JSONRPCError(RPC_MISC_ERROR, "offer not accepted by the pool: " + *err);
    }
    return id.GetHex();
},
    };
}

RPCMethod signswapchallenge()
{
    return RPCMethod{
        "signswapchallenge",
        "Signs a challenge for an offer of this node's pool with the key of the offer, which this wallet must hold with its"
        " secret (ADR 0005 section 5). The signed message is the tagged hash of the offer id, the challenge and the"
        " binding, which is the 32-byte agreement id of section 5 of ADR 0005 (version 4), so the signature is never an offer or spend signature. No secret key is a parameter.\n" +
          HELP_REQUIRING_PASSPHRASE,
        {
            {"offer_id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The id of an offer in the pool of this node."},
            {"challenge_hex", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The challenge, 32 bytes in hex."},
            {"binding_hex", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The binding: the 32-byte agreement id of section 5 of ADR 0005 (version 4), in hex."},
        },
        RPCResult{
            RPCResult::Type::STR_HEX, "", "The SLH-DSA signature of the challenge, in hex."
        },
        RPCExamples{
            HelpExampleCli("signswapchallenge", "\"<offer_id>\" \"<challenge_hex>\" \"<binding_hex>\"")
    + HelpExampleRpc("signswapchallenge", "\"<offer_id>\", \"<challenge_hex>\", \"<binding_hex>\"")
        },
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue
{
    interfaces::Chain& chain{*Assert(EnsureWalletContext(request.context).chain)};
    if (const auto unavailable{chain.swapOffersUnavailable()}) throw JSONRPCError(RPC_MISC_ERROR, *unavailable);
    const std::shared_ptr<CWallet> pwallet{GetWalletForJSONRPCRequest(request)};

    const std::optional<uint256> offer_id{uint256::FromHex(request.params[0].get_str())};
    if (!offer_id) throw JSONRPCError(RPC_INVALID_PARAMETER, "offer_id must be 64 hex characters");
    const std::optional<uint256> challenge{ParseBytes32(request.params[1].get_str())};
    if (!challenge) throw JSONRPCError(RPC_INVALID_PARAMETER, "challenge_hex must be 32 bytes");
    const std::optional<uint256> binding{ParseBytes32(request.params[2].get_str())};
    if (!binding) throw JSONRPCError(RPC_INVALID_PARAMETER, "binding_hex must be 32 bytes");
    const std::optional<swapoffer::Offer> offer{chain.findSwapOffer(*offer_id, GetTime<std::chrono::seconds>().count())};
    if (!offer) throw JSONRPCError(RPC_INVALID_PARAMETER, "offer not in pool");
    const bool sells_mnh{offer->side == swapoffer::SIDE_SELL_MNH};

    // The secret key stays in this scope: it is used to sign and never leaves it.
    SLHSecretKey secret;
    {
        LOCK(pwallet->cs_wallet);
        EnsureWalletIsUnlocked(*pwallet);

        // The key of the offer is the single-key P2MR key of its pubkey. Its refusals name the side as publishswapoffer does:
        // the outpoint of a side 0 offer, the signer of a side 1 offer.
        const CScript script{swapoffer::SingleKeyP2MRScript(offer->pubkey)};
        if (!pwallet->IsMine(script)) {
            if (sells_mnh) throw JSONRPCError(RPC_INVALID_PARAMETER, "outpoint is not an output of this wallet");
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "signer key is not in this wallet");
        }
        const std::unique_ptr<SigningProvider> provider{pwallet->GetSolvingProvider(script)};
        P2MRKey key{};
        key[0] = 0x01;
        std::copy(offer->pubkey.begin(), offer->pubkey.end(), key.begin() + 1);
        const std::optional<SLHSecretKey> sk{provider ? provider->GetP2MRSecretKey(key) : std::nullopt};
        if (!sk) {
            if (sells_mnh) throw JSONRPCError(RPC_WALLET_ERROR, "the key of this outpoint is watch-only");
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "signer key is watch-only in this wallet");
        }
        secret = *sk;
    }

    const uint256 message{swapoffer::ChallengeMessage(*offer_id, *challenge, *binding)};
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig{};
    if (!SignP2MRMessage(message, secret, sig)) throw JSONRPCError(RPC_MISC_ERROR, "signing failed");
    return HexStr(sig);
},
    };
}

} // namespace wallet

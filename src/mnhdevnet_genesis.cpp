// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <mnhdevnet_genesis.h>

#include <arith_uint256.h>
#include <hash.h>
#include <kernel/chainparams.h>
#include <tinyformat.h>
#include <univalue.h>
#include <util/fs.h>

#include <cstdint>
#include <exception>
#include <fstream>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>

namespace mnhdevnet {
namespace {

/** Defaults of the options: the spacing and half-life of testnet, and its powLimit. */
constexpr int64_t DEFAULT_SPACING{600};
constexpr int64_t DEFAULT_HALF_LIFE{21600}; // 6 h, the half-life of the Menhir chains (#5019, #5030)
const uint256 DEFAULT_POW_LIMIT{"000001ffff000000000000000000000000000000000000000000000000000000"};
/** Bounds of the two intervals, in seconds: ASERT needs both positive. */
constexpr int64_t MAX_SPACING{86400};
constexpr int64_t MAX_HALF_LIFE{31536000};

/** Reads an integer member of the stored object: false, with the reason in error, when it is not one in range. */
bool ReadInt(const UniValue& doc, const char* key, int64_t min, int64_t max, int64_t& out, std::string& error)
{
    const UniValue& value{doc[key]};
    if (!value.isNum()) {
        error = strprintf("%s is not a number", key);
        return false;
    }
    out = value.getInt<int64_t>();
    if (out < min || out > max) {
        error = strprintf("%s is out of range", key);
        return false;
    }
    return true;
}

/** Reads a 256-bit member written in hex: false, with the reason in error, when it is not 64 hex digits. */
bool ReadHash(const UniValue& doc, const char* key, uint256& out, std::string& error)
{
    const UniValue& value{doc[key]};
    if (!value.isStr()) {
        error = strprintf("%s is not a string", key);
        return false;
    }
    const auto parsed{uint256::FromHex(value.get_str())};
    if (!parsed) {
        error = strprintf("%s is not 64 hex digits", key);
        return false;
    }
    out = *parsed;
    return true;
}

} // namespace

std::string Checksum(const MnhDevnetGenesis& g)
{
    const std::string canonical{strprintf(
        "mnhdevnet-genesis-v1 time=%u nonce=%u bits=%u spacing=%d half_life=%d pow_limit=%s hash=%s",
        g.time, g.nonce, g.bits, g.spacing, g.half_life, g.pow_limit.GetHex(), g.hash.GetHex())};
    return Hash(canonical).GetHex();
}

std::string Serialize(const MnhDevnetGenesis& g)
{
    UniValue doc{UniValue::VOBJ};
    doc.pushKV("time", int64_t{g.time});
    doc.pushKV("nonce", int64_t{g.nonce});
    doc.pushKV("bits", int64_t{g.bits});
    doc.pushKV("spacing", g.spacing);
    doc.pushKV("half_life", g.half_life);
    doc.pushKV("pow_limit", UniValue{g.pow_limit.GetHex()});
    doc.pushKV("hash", UniValue{g.hash.GetHex()});
    doc.pushKV("checksum", UniValue{Checksum(g)});
    return doc.write(2) + "\n";
}

std::optional<Stored> Parse(std::string_view text, std::string& error)
{
    try {
        UniValue doc;
        if (!doc.read(text) || !doc.isObject()) {
            error = "not a JSON object";
            return std::nullopt;
        }
        Stored stored;
        int64_t time{0}, nonce{0}, bits{0};
        if (!ReadInt(doc, "time", 0, std::numeric_limits<uint32_t>::max(), time, error) ||
            !ReadInt(doc, "nonce", 0, std::numeric_limits<uint32_t>::max(), nonce, error) ||
            !ReadInt(doc, "bits", 0, std::numeric_limits<uint32_t>::max(), bits, error) ||
            !ReadInt(doc, "spacing", 1, MAX_SPACING, stored.genesis.spacing, error) ||
            !ReadInt(doc, "half_life", 1, MAX_HALF_LIFE, stored.genesis.half_life, error) ||
            !ReadHash(doc, "pow_limit", stored.genesis.pow_limit, error) ||
            !ReadHash(doc, "hash", stored.genesis.hash, error)) {
            return std::nullopt;
        }
        if (!doc["checksum"].isStr()) {
            error = "checksum is not a string";
            return std::nullopt;
        }
        stored.genesis.time = static_cast<uint32_t>(time);
        stored.genesis.nonce = static_cast<uint32_t>(nonce);
        stored.genesis.bits = static_cast<uint32_t>(bits);
        stored.checksum = doc["checksum"].get_str();
        return stored;
    } catch (const std::exception& e) {
        error = e.what();
        return std::nullopt;
    }
}

MnhDevnetGenesis Resolve(const fs::path& chain_dir, const Options& options)
{
    const fs::path file{chain_dir / GENESIS_FILE};
    const std::string path{fs::PathToString(file)};

    if (fs::exists(file)) {
        std::ifstream in{file.std_path(), std::ios::binary};
        if (!fs::is_regular_file(file) || !in) {
            throw std::runtime_error(strprintf("mnhdevnet: the genesis file %s cannot be read", path));
        }
        const std::string text{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
        std::string error;
        const auto stored{Parse(text, error)};
        if (!stored) {
            throw std::runtime_error(strprintf("mnhdevnet: %s is not a valid genesis file (%s)", path, error));
        }
        const MnhDevnetGenesis& g{stored->genesis};
        if (MnhDevnetGenesisBlock(g.time, g.nonce, g.bits).GetHash() != g.hash) {
            throw std::runtime_error(strprintf("mnhdevnet: the stored genesis hash does not match its genesis fields in %s (edited file?)", path));
        }
        if (Checksum(g) != stored->checksum) {
            throw std::runtime_error(strprintf("mnhdevnet: %s: checksum does not match the fields (edited spacing, half-life or powLimit?)", path));
        }
        if (options.genesis_time && *options.genesis_time != g.time) {
            throw std::runtime_error(strprintf("-mnhdevnetgenesistime=%u disagrees with the stored genesis time %u in %s", *options.genesis_time, g.time, path));
        }
        if (options.spacing && *options.spacing != g.spacing) {
            throw std::runtime_error(strprintf("-mnhdevnetspacing=%d disagrees with the stored spacing %d in %s", *options.spacing, g.spacing, path));
        }
        if (options.half_life && *options.half_life != g.half_life) {
            throw std::runtime_error(strprintf("-mnhdevnethalflife=%d disagrees with the stored half-life %d in %s", *options.half_life, g.half_life, path));
        }
        if (options.pow_limit && *options.pow_limit != g.pow_limit) {
            throw std::runtime_error(strprintf("-mnhdevnetpowlimit=%s disagrees with the stored powLimit %s in %s", options.pow_limit->GetHex(), g.pow_limit.GetHex(), path));
        }
        return g;
    }

    if (!options.genesis_time) {
        throw std::runtime_error("mnhdevnet: -mnhdevnetgenesistime=<unix> is required on the first start of an empty mnhdevnet datadir");
    }
    MnhDevnetGenesis g;
    g.time = *options.genesis_time;
    g.spacing = options.spacing.value_or(DEFAULT_SPACING);
    g.half_life = options.half_life.value_or(DEFAULT_HALF_LIFE);
    g.pow_limit = options.pow_limit.value_or(DEFAULT_POW_LIMIT);
    g.bits = UintToArith256(g.pow_limit).GetCompact();
    g.nonce = MnhDevnetSearchNonce(g.time, g.bits, g.pow_limit);
    g.hash = MnhDevnetGenesisBlock(g.time, g.nonce, g.bits).GetHash();

    fs::create_directories(chain_dir);
    std::ofstream out{file.std_path(), std::ios::binary | std::ios::trunc};
    out << Serialize(g);
    out.close();
    if (!out) {
        throw std::runtime_error(strprintf("mnhdevnet: the genesis file %s cannot be written", path));
    }
    return g;
}

} // namespace mnhdevnet

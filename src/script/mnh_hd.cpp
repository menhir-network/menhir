// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/mnh_hd.h>

#include <crypto/hmac_sha256.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>
#include <utility>

namespace mnh_hd {
namespace {

/** HMAC key of the master (ADR 0015 step 2). */
constexpr std::string_view MASTER_LABEL{"Menhir seed"};
/** Label of each leaf block (ADR 0015 step 4). */
constexpr std::string_view LEAF_LABEL{"Menhir SLH-DSA-SHA2-192s"};
/** Bytes of each leaf block: the first 24 bytes of its HMAC output. */
constexpr size_t LEAF_BLOCK_SIZE{24};
static_assert(3 * LEAF_BLOCK_SIZE == slhdsa::SEED_SIZE, "a leaf seed is three blocks");

/** Base58 alphabet of Bitcoin, the one MASTER is written in. */
constexpr std::string_view BASE58{"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"};

using Block = secure_unique_ptr<std::array<unsigned char, 64>>;

void WriteBE32(uint32_t v, unsigned char* out)
{
    out[0] = (v >> 24) & 0xff;
    out[1] = (v >> 16) & 0xff;
    out[2] = (v >> 8) & 0xff;
    out[3] = v & 0xff;
}

/** out = HMAC-SHA-256(key, data). The key may be secret; the caller wipes out. */
void Hmac(std::span<const unsigned char> key, std::span<const unsigned char> data, unsigned char* out)
{
    CHMAC_SHA256 hmac(key.data(), key.size());
    hmac.Write(data.data(), data.size());
    hmac.Finalize(out);
}

std::span<const unsigned char> AsBytes(std::string_view s)
{
    return {reinterpret_cast<const unsigned char*>(s.data()), s.size()};
}

/** Base58Check of payload, in secure memory: every working buffer is a secure vector, and the text is a SecureString. */
SecureString Base58CheckEncode(std::span<const unsigned char> payload)
{
    SecureBytes data(payload.begin(), payload.end());
    CleanseOnExit data_guard{data};
    std::array<unsigned char, CHash256::OUTPUT_SIZE> checksum;
    CleanseOnExit checksum_guard{checksum};
    CHash256 hash;
    hash.Write(payload);
    hash.Finalize(checksum);
    data.insert(data.end(), checksum.begin(), checksum.begin() + 4);

    size_t zeroes{0};
    while (zeroes < data.size() && data[zeroes] == 0) ++zeroes;
    // Base58 digits, most significant last; the same big-number conversion as EncodeBase58, in secure memory.
    SecureBytes b58((data.size() - zeroes) * 138 / 100 + 1, 0);
    CleanseOnExit b58_guard{b58};
    size_t length{0};
    for (size_t p = zeroes; p < data.size(); ++p) {
        unsigned carry{data[p]};
        size_t i{0};
        for (auto it = b58.rbegin(); (carry != 0 || i < length) && it != b58.rend(); ++it, ++i) {
            carry += 256 * (*it);
            *it = carry % 58;
            carry /= 58;
        }
        assert(carry == 0);
        length = i;
    }
    // The digits from the first written one: a number in base 58 has no leading zero digit, so the first one is nonzero.
    auto it{b58.begin() + (b58.size() - length)};
    SecureString text(zeroes, '1');
    for (; it != b58.end(); ++it) text += BASE58[*it];
    return text;
}

/** The payload of a Base58Check text, or nullopt with a message that names no part of the text. */
std::optional<SecureBytes> Base58CheckDecode(std::string_view text, std::string& error)
{
    size_t zeroes{0};
    while (zeroes < text.size() && text[zeroes] == '1') ++zeroes;
    SecureBytes b256((text.size() - zeroes) * 733 / 1000 + 1, 0);
    CleanseOnExit b256_guard{b256};
    size_t length{0};
    for (size_t p = zeroes; p < text.size(); ++p) {
        const size_t digit{BASE58.find(text[p])};
        if (digit == std::string_view::npos) {
            error = "MASTER: not Base58";
            return std::nullopt;
        }
        unsigned carry{static_cast<unsigned>(digit)};
        size_t i{0};
        for (auto it = b256.rbegin(); (carry != 0 || i < length) && it != b256.rend(); ++it, ++i) {
            carry += 58 * (*it);
            *it = carry % 256;
            carry /= 256;
        }
        assert(carry == 0);
        length = i;
    }
    // The bytes from the first written one: a number in base 256 has no leading zero byte, so the first one is nonzero.
    auto it{b256.begin() + (b256.size() - length)};
    SecureBytes decoded(zeroes, 0);
    decoded.insert(decoded.end(), it, b256.end());
    CleanseOnExit decoded_guard{decoded};
    if (decoded.size() < 4) {
        error = "MASTER: checksum mismatch";
        return std::nullopt;
    }
    std::array<unsigned char, CHash256::OUTPUT_SIZE> checksum;
    CleanseOnExit checksum_guard{checksum};
    CHash256 hash;
    hash.Write(std::span<const unsigned char>{decoded.data(), decoded.size() - 4});
    hash.Finalize(checksum);
    if (!std::equal(checksum.begin(), checksum.begin() + 4, decoded.end() - 4)) {
        error = "MASTER: checksum mismatch";
        return std::nullopt;
    }
    return SecureBytes(decoded.begin(), decoded.end() - 4);
}

} // namespace

Node Node::Master(std::span<const unsigned char, ENTROPY_SIZE> entropy)
{
    Block data{make_secure_unique<std::array<unsigned char, 64>>()};
    // msg is 0x00 || entropy, then 0x01 || entropy: the entropy is secret, so the message is wiped.
    std::array<unsigned char, 1 + ENTROPY_SIZE> msg;
    CleanseOnExit msg_guard{msg};
    std::copy(entropy.begin(), entropy.end(), msg.begin() + 1);
    msg[0] = 0x00;
    Hmac(AsBytes(MASTER_LABEL), msg, data->data());
    msg[0] = 0x01;
    Hmac(AsBytes(MASTER_LABEL), msg, data->data() + 32);
    return Node(std::move(data));
}

Node Node::FromBytes(std::span<const unsigned char, 64> kc)
{
    Block data{make_secure_unique<std::array<unsigned char, 64>>()};
    std::copy(kc.begin(), kc.end(), data->begin());
    return Node(std::move(data));
}

std::optional<Node> Node::Child(uint32_t index) const
{
    if (!IsValid() || index >= HARDENED) return std::nullopt;
    // i' = i + 2^31: the index is below the hardened bit, so the OR adds exactly that offset.
    unsigned char ser[4];
    WriteBE32(index | HARDENED, ser);
    Block data{make_secure_unique<std::array<unsigned char, 64>>()};
    // msg is b || k || ser32(i') with b the byte 0x00 for k_i and 0x01 for c_i; the key of both is c.
    std::array<unsigned char, 1 + 32 + 4> msg;
    CleanseOnExit msg_guard{msg};
    std::copy(Key().begin(), Key().end(), msg.begin() + 1);
    std::copy(std::begin(ser), std::end(ser), msg.begin() + 33);
    msg[0] = 0x00;
    Hmac(ChainCode(), msg, data->data());
    msg[0] = 0x01;
    Hmac(ChainCode(), msg, data->data() + 32);
    return Node(std::move(data));
}

std::span<const unsigned char, 32> Node::Key() const
{
    assert(IsValid());
    return std::span<const unsigned char, 32>{m_data->data(), 32};
}

std::span<const unsigned char, 32> Node::ChainCode() const
{
    assert(IsValid());
    return std::span<const unsigned char, 32>{m_data->data() + 32, 32};
}

SecureBytes Node::Bytes() const
{
    assert(IsValid());
    return SecureBytes(m_data->begin(), m_data->end());
}

SecureBytes LeafSeed(const Node& leaf)
{
    assert(leaf.IsValid());
    // The 72-byte FIPS 205 seed SK.seed || SK.prf || PK.seed: block j is the first 24 bytes of HMAC(k, label || j).
    SecureBytes seed(slhdsa::SEED_SIZE, 0);
    std::array<unsigned char, 32> block;
    CleanseOnExit block_guard{block};
    std::array<unsigned char, LEAF_LABEL.size() + 1> msg;
    std::copy(LEAF_LABEL.begin(), LEAF_LABEL.end(), msg.begin());
    for (unsigned char j{1}; j <= 3; ++j) {
        msg.back() = j;
        Hmac(leaf.Key(), msg, block.data());
        std::copy(block.begin(), block.begin() + LEAF_BLOCK_SIZE, seed.begin() + (j - 1) * LEAF_BLOCK_SIZE);
    }
    return seed;
}

std::optional<SLHSecretKey> LeafKey(const Node& leaf, std::span<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pub)
{
    if (!leaf.IsValid()) return std::nullopt;
    SecureBytes seed{LeafSeed(leaf)};
    CleanseOnExit seed_guard{seed};
    std::array<unsigned char, slhdsa::SEED_SIZE> seed_array;
    CleanseOnExit seed_array_guard{seed_array};
    std::copy(seed.begin(), seed.end(), seed_array.begin());
    return SLHSecretKey::Generate(std::span<const unsigned char, slhdsa::SEED_SIZE>{seed_array}, pub);
}

std::optional<Node> DerivePath(const Node& master, std::span<const uint32_t> path)
{
    // An empty path is refused: the master is never handed out as a leaf, and Node is not copyable.
    if (!master.IsValid() || path.empty()) return std::nullopt;
    std::optional<Node> node{master.Child(path[0])};
    for (size_t i{1}; node && i < path.size(); ++i) {
        node = node->Child(path[i]);
    }
    return node;
}

SecureString EncodeMaster(uint32_t version, const Node& master)
{
    assert(master.IsValid());
    SecureBytes payload;
    CleanseOnExit payload_guard{payload};
    std::array<unsigned char, 4> ver;
    WriteBE32(version, ver.data());
    payload.insert(payload.end(), ver.begin(), ver.end());
    SecureBytes kc{master.Bytes()};
    CleanseOnExit kc_guard{kc};
    payload.insert(payload.end(), kc.begin(), kc.end());
    return Base58CheckEncode(payload);
}

std::optional<DecodedMaster> DecodeMaster(std::string_view text, std::string& error)
{
    auto payload{Base58CheckDecode(text, error)};
    if (!payload) return std::nullopt;
    CleanseOnExit payload_guard{*payload};
    if (payload->size() != MASTER_PAYLOAD_SIZE) {
        error = "MASTER: payload is not 68 bytes";
        return std::nullopt;
    }
    const uint32_t version{(static_cast<uint32_t>((*payload)[0]) << 24) | (static_cast<uint32_t>((*payload)[1]) << 16) |
                           (static_cast<uint32_t>((*payload)[2]) << 8) | static_cast<uint32_t>((*payload)[3])};
    if (version != VERSION_MAIN && version != VERSION_TEST) {
        error = "MASTER: unknown version";
        return std::nullopt;
    }
    std::array<unsigned char, 64> kc;
    CleanseOnExit kc_guard{kc};
    std::copy(payload->begin() + 4, payload->end(), kc.begin());
    return DecodedMaster{version, Node::FromBytes(kc)};
}

Identity IdentityOf(const Node& master)
{
    assert(master.IsValid());
    Identity id;
    CSHA256 sha;
    sha.Write(master.Key().data(), master.Key().size());
    sha.Write(master.ChainCode().data(), master.ChainCode().size());
    sha.Finalize(id.data());
    return id;
}

SecureString EncodeIdentity(uint32_t version, const Identity& identity)
{
    std::array<unsigned char, IDENTITY_PAYLOAD_SIZE> payload;
    WriteBE32(version, payload.data());
    std::copy(identity.begin(), identity.end(), payload.begin() + 4);
    return Base58CheckEncode(payload);
}

std::optional<DecodedKey> DecodeKey(std::string_view text, std::string& error)
{
    auto payload{Base58CheckDecode(text, error)};
    if (!payload) return std::nullopt;
    CleanseOnExit payload_guard{*payload};
    if (payload->size() != MASTER_PAYLOAD_SIZE && payload->size() != IDENTITY_PAYLOAD_SIZE) {
        error = "key: payload is neither a MASTER nor an identity";
        return std::nullopt;
    }
    const uint32_t version{(static_cast<uint32_t>((*payload)[0]) << 24) | (static_cast<uint32_t>((*payload)[1]) << 16) |
                           (static_cast<uint32_t>((*payload)[2]) << 8) | static_cast<uint32_t>((*payload)[3])};
    if (version != VERSION_MAIN && version != VERSION_TEST) {
        error = "key: unknown version";
        return std::nullopt;
    }
    DecodedKey out{version, {}, std::nullopt};
    if (payload->size() == MASTER_PAYLOAD_SIZE) {
        std::array<unsigned char, 64> kc;
        CleanseOnExit kc_guard{kc};
        std::copy(payload->begin() + 4, payload->end(), kc.begin());
        Node node{Node::FromBytes(kc)};
        out.identity = IdentityOf(node);
        out.master = std::move(node);
    } else {
        std::copy(payload->begin() + 4, payload->end(), out.identity.begin());
    }
    return out;
}

} // namespace mnh_hd

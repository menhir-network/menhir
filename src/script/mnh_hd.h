// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_MNH_HD_H
#define BITCOIN_SCRIPT_MNH_HD_H

#include <script/slhsecretkey.h>
#include <support/allocators/secure.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

/**
 * Hardened-only deterministic derivation of SLH-DSA keys from one seed (MNH-8.2, ADR 0015).
 *
 * Every step is HMAC-SHA-256. A node is a pair (k, c); the master comes from 32 entropy bytes, a child from its parent
 * and a hardened index, and a leaf from its k alone, to the 72-byte FIPS 205 key-generation seed. Nodes and seeds live in
 * secure memory and are cleansed when they go out of scope. There is no public derivation: SLH-DSA has no map from a
 * parent public key to its children.
 */
namespace mnh_hd {

/** Index offset of a hardened child: i' = i + 2^31. */
inline constexpr uint32_t HARDENED{0x80000000};
/** purpose' of the SLH-DSA-SHA2-192s family: 1023 + algorithm id 0x01 (ADR 0015 step 5). */
inline constexpr uint32_t PURPOSE_SLHDSA_192S{1024};
/** Entropy bytes of the master (ADR 0015 step 1). */
inline constexpr size_t ENTROPY_SIZE{32};
/** Size of the k || c of a node: the MASTER of an imported descriptor is kept in this size (MNH-8.2). */
inline constexpr size_t NODE_SIZE{64};
/** Size of a MASTER payload: 4-byte version || k || c (ADR 0015 step 6). */
inline constexpr size_t MASTER_PAYLOAD_SIZE{68};
/** MASTER version of Menhir main (ADR 0015 step 6). */
inline constexpr uint32_t VERSION_MAIN{0x4d4e4801};
/** MASTER version of Menhir test, mnhregtest and mnhdevnet (ADR 0015 step 6). */
inline constexpr uint32_t VERSION_TEST{0x4d4e4802};

/** Bytes held in secure memory: entropy, words, MASTER text, seeds. */
using SecureBytes = std::vector<unsigned char, secure_allocator<unsigned char>>;

/** A node (k, c) of the tree. Both halves are secret; the block is locked and wiped when the node is destroyed. */
class Node
{
    secure_unique_ptr<std::array<unsigned char, 64>> m_data; //!< k || c
    explicit Node(secure_unique_ptr<std::array<unsigned char, 64>> data) : m_data{std::move(data)} {}

public:
    Node() = default;
    Node(Node&&) noexcept = default;
    Node& operator=(Node&&) noexcept = default;
    Node(const Node&) = delete;
    Node& operator=(const Node&) = delete;
    ~Node() = default;

    /** The master node of 32 entropy bytes (ADR 0015 step 2). */
    static Node Master(std::span<const unsigned char, ENTROPY_SIZE> entropy);
    /** A node from its 64 bytes k || c, e.g. the MASTER of a descriptor. */
    static Node FromBytes(std::span<const unsigned char, 64> kc);
    /**
     * The hardened child at index i, with 0 <= i < 2^31 (ADR 0015 step 3). Returns nullopt when i is out of range: an
     * index with the hardened bit already set is not an index.
     */
    std::optional<Node> Child(uint32_t index) const;

    bool IsValid() const { return m_data != nullptr; }
    std::span<const unsigned char, 32> Key() const;
    std::span<const unsigned char, 32> ChainCode() const;
    /** k || c, in secure memory: a copy for the MASTER encoding (the caller must not keep it). */
    SecureBytes Bytes() const;
};

/**
 * The 72-byte SLH-DSA key-generation seed of a leaf (ADR 0015 step 4): T_1 || T_2 || T_3, each 24 bytes of an
 * HMAC-SHA-256 keyed with k. It is in secure memory; the caller wipes it on every path.
 */
SecureBytes LeafSeed(const Node& leaf);

/**
 * The SLH-DSA key of a leaf node: slhdsa::KeyGen of LeafSeed. The public key is written to pub; the secret is returned in
 * secure memory. Returns nullopt for an empty node. The seed is wiped before this returns.
 */
std::optional<SLHSecretKey> LeafKey(const Node& leaf, std::span<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pub);

/**
 * The node at a path of hardened indices, applied in order from the master (ADR 0015 step 5). An index that is out of
 * range (>= 2^31) yields nullopt, and so does an empty path: the master is never a leaf.
 */
std::optional<Node> DerivePath(const Node& master, std::span<const uint32_t> path);

/** Base58Check of MASTER_PAYLOAD_SIZE bytes, version || k || c, in secure memory (ADR 0015 step 6). */
SecureString EncodeMaster(uint32_t version, const Node& master);

/** A decoded MASTER: its version and node. */
struct DecodedMaster
{
    uint32_t version;
    Node node;
};

/**
 * Decodes the Base58Check MASTER text. Refuses, with a message that names no part of the text, a text that is not Base58,
 * a checksum that does not match, a payload that is not 68 bytes, and a version other than VERSION_MAIN or VERSION_TEST.
 */
std::optional<DecodedMaster> DecodeMaster(std::string_view text, std::string& error);

/** Bytes of an IDENTITY payload: 4-byte version || SHA-256(k || c) (MNH-8.2). */
inline constexpr size_t IDENTITY_PAYLOAD_SIZE{36};
/** The public name of a master: SHA-256(k || c). It names the master without revealing k or c. */
using Identity = std::array<unsigned char, 32>;

/** The identity of a master. */
Identity IdentityOf(const Node& master);
/** Base58Check of IDENTITY_PAYLOAD_SIZE bytes, version || identity: the public form of a ranged key. */
SecureString EncodeIdentity(uint32_t version, const Identity& identity);

/** A decoded key of a ranged mr() expression: a MASTER, which carries its node, or an IDENTITY, which does not. */
struct DecodedKey
{
    uint32_t version;
    Identity identity;
    std::optional<Node> master; //!< set for a MASTER, empty for an IDENTITY
};

/**
 * Decodes a MASTER (68-byte payload) or an IDENTITY (36-byte payload). Refuses with the messages of DecodeMaster, and
 * with a message for a payload of any other size; the version must be VERSION_MAIN or VERSION_TEST.
 */
std::optional<DecodedKey> DecodeKey(std::string_view text, std::string& error);

} // namespace mnh_hd

#endif // BITCOIN_SCRIPT_MNH_HD_H

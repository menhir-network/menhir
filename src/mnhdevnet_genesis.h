// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_MNHDEVNET_GENESIS_H
#define BITCOIN_MNHDEVNET_GENESIS_H

#include <kernel/chainparams.h>
#include <uint256.h>
#include <util/fs.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

/**
 * The stored genesis of mnhdevnet (MNH-58): one JSON file in the chain datadir, written on the first start and read
 * on every later one. It keeps the genesis time, nonce, nBits, spacing, half-life, powLimit and hash, plus a checksum
 * of those fields, so that an edited file refuses to start the chain.
 */
namespace mnhdevnet {

/** File name of the stored genesis, in the chain datadir (datadir/mnhdevnet). */
inline constexpr const char* GENESIS_FILE{"mnhdevnet-genesis.json"};

/** The -mnhdevnet* options as given on the command line; unset when absent. */
struct Options {
    std::optional<uint32_t> genesis_time;
    std::optional<int64_t> spacing;
    std::optional<int64_t> half_life;
    std::optional<uint256> pow_limit;
};

/** A parsed stored genesis, with the checksum its file carries. */
struct Stored {
    MnhDevnetGenesis genesis;
    std::string checksum;
};

/** The checksum of the stored fields: SHA-256d of their canonical text, hex. */
std::string Checksum(const MnhDevnetGenesis& genesis);

/** The text of the file that stores the genesis, checksum included. */
std::string Serialize(const MnhDevnetGenesis& genesis);

/** Parses a stored file. nullopt, with the reason in error, when it is not one. The checksum is not checked here. */
std::optional<Stored> Parse(std::string_view text, std::string& error);

/**
 * The genesis of the chain whose datadir is chain_dir. With a stored file, the options that are set must agree with
 * it. Without one, the genesis is made from the options (-mnhdevnetgenesistime is then required) and stored in
 * chain_dir. Throws std::runtime_error when the chain must not start.
 */
MnhDevnetGenesis Resolve(const fs::path& chain_dir, const Options& options);

} // namespace mnhdevnet

#endif // BITCOIN_MNHDEVNET_GENESIS_H

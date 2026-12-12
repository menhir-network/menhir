// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_BIP39_H
#define BITCOIN_WALLET_BIP39_H

#include <script/mnh_hd.h>
#include <support/allocators/secure.h>

#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>

/**
 * The BIP-39 encoding of the entropy of a Menhir wallet (MNH-8.2, ADR 0015 step 1): 32 entropy bytes and their 8-bit
 * checksum, as 24 words of the English list. No passphrase and no PBKDF2 seed: the words only encode the entropy.
 */
namespace bip39 {

/** Entropy bytes of a wallet. */
inline constexpr size_t ENTROPY_SIZE{32};
/** Words of a backup: 256 bits of entropy and 8 checksum bits, 11 bits each. */
inline constexpr size_t WORD_COUNT{24};

/** The English list as committed in src/wallet/bip39_english.txt, byte for byte (SHA-256 pinned in ADR 0015). */
std::string_view WordlistText();

/** The 2048 words of the English list, in list order. */
std::span<const std::string_view> Wordlist();

/** The 24 words of the entropy, single spaces between them, in secure memory. */
SecureString Encode(std::span<const unsigned char, ENTROPY_SIZE> entropy);

/**
 * The entropy of 24 words, with the checksum verified. Defined input (the words are lowercase, from the list):
 * - runs of spaces between the words are accepted; leading and trailing spaces are ignored;
 * - any other character that is not a-z (tabs, newlines, digits, punctuation) is refused;
 * - an uppercase letter makes the word not in the list, since the list is lowercase;
 * - a count of words other than 24 is refused, and so is a word that is not in the list, or a wrong checksum.
 * The error names the position of the word, never the word, so no error carries the words.
 */
std::optional<mnh_hd::SecureBytes> Decode(std::string_view words, std::string& error);

} // namespace bip39

#endif // BITCOIN_WALLET_BIP39_H

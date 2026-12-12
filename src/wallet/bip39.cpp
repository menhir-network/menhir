// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/bip39.h>

#include <crypto/sha256.h>
#include <support/cleanse.h>
#include <tinyformat.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <vector>

namespace bip39 {
namespace {

/** Words of the English list. */
constexpr size_t LIST_SIZE{2048};
/** Bits a word carries: 2^11 = 2048. */
constexpr size_t BITS_PER_WORD{11};
/** The checksum: the first ENTROPY_SIZE * 8 / 32 bits of SHA-256(entropy), so 8 bits for 32 bytes. */
constexpr size_t CHECKSUM_BITS{ENTROPY_SIZE * 8 / 32};
static_assert(ENTROPY_SIZE * 8 + CHECKSUM_BITS == WORD_COUNT * BITS_PER_WORD, "24 words carry 256 bits and 8 of checksum");

/** Splits the committed list text on newlines. The text is the file byte for byte, so it has LIST_SIZE lines. */
std::array<std::string_view, LIST_SIZE> ParseList()
{
    std::array<std::string_view, LIST_SIZE> words;
    const std::string_view text{WordlistText()};
    size_t count{0};
    size_t start{0};
    for (size_t p{0}; p < text.size(); ++p) {
        if (text[p] != '\n') continue;
        assert(count < LIST_SIZE);
        words[count++] = text.substr(start, p - start);
        start = p + 1;
    }
    assert(count == LIST_SIZE && start == text.size());
    return words;
}

} // namespace

std::span<const std::string_view> Wordlist()
{
    static const std::array<std::string_view, LIST_SIZE> words{ParseList()};
    return words;
}

SecureString Encode(std::span<const unsigned char, ENTROPY_SIZE> entropy)
{
    // The 264 bits of entropy || checksum, most significant bit first.
    std::array<unsigned char, ENTROPY_SIZE + 1> bits;
    CleanseOnExit bits_guard{bits};
    std::copy(entropy.begin(), entropy.end(), bits.begin());
    std::array<unsigned char, CSHA256::OUTPUT_SIZE> digest;
    CleanseOnExit digest_guard{digest};
    CSHA256 sha;
    sha.Write(entropy.data(), entropy.size());
    sha.Finalize(digest.data());
    bits[ENTROPY_SIZE] = digest[0];

    const auto words{Wordlist()};
    SecureString out;
    for (size_t w{0}; w < WORD_COUNT; ++w) {
        size_t index{0};
        for (size_t b{0}; b < BITS_PER_WORD; ++b) {
            const size_t pos{w * BITS_PER_WORD + b};
            index = (index << 1) | ((bits[pos / 8] >> (7 - pos % 8)) & 1);
        }
        if (w != 0) out += ' ';
        const std::string_view word{words[index]};
        out.append(word.data(), word.size());
    }
    return out;
}

std::optional<mnh_hd::SecureBytes> Decode(std::string_view words, std::string& error)
{
    // Tokens are the runs of non-space characters: extra spaces between the words are accepted.
    std::vector<std::string_view> tokens;
    size_t p{0};
    while (p < words.size()) {
        while (p < words.size() && words[p] == ' ') ++p;
        if (p == words.size()) break;
        const size_t start{p};
        while (p < words.size() && words[p] != ' ') ++p;
        tokens.push_back(words.substr(start, p - start));
    }
    if (tokens.size() != WORD_COUNT) {
        error = strprintf("words: expected %u words, got %u", WORD_COUNT, tokens.size());
        return std::nullopt;
    }

    const auto list{Wordlist()};
    // Each index is 11 bits of the entropy and checksum, so the indices are secret: they are wiped on every exit.
    std::array<unsigned, WORD_COUNT> indices{};
    CleanseOnExit indices_guard{indices};
    for (size_t w{0}; w < WORD_COUNT; ++w) {
        const std::string_view word{tokens[w]};
        const bool lower_only{std::all_of(word.begin(), word.end(), [](char c) { return c >= 'a' && c <= 'z'; })};
        if (!lower_only) {
            const bool has_upper{std::any_of(word.begin(), word.end(), [](char c) { return c >= 'A' && c <= 'Z'; })};
            error = has_upper ? strprintf("words: word %u is not in the English list (lowercase only)", w + 1)
                              : strprintf("words: word %u has a character that is not a letter", w + 1);
            return std::nullopt;
        }
        const auto it{std::find(list.begin(), list.end(), word)};
        if (it == list.end()) {
            error = strprintf("words: word %u is not in the English list", w + 1);
            return std::nullopt;
        }
        indices[w] = static_cast<unsigned>(it - list.begin());
    }

    std::array<unsigned char, ENTROPY_SIZE + 1> bits{};
    CleanseOnExit bits_guard{bits};
    for (size_t w{0}; w < WORD_COUNT; ++w) {
        for (size_t b{0}; b < BITS_PER_WORD; ++b) {
            const size_t pos{w * BITS_PER_WORD + b};
            const unsigned bit{(indices[w] >> (BITS_PER_WORD - 1 - b)) & 1};
            bits[pos / 8] |= static_cast<unsigned char>(bit << (7 - pos % 8));
        }
    }
    std::array<unsigned char, CSHA256::OUTPUT_SIZE> digest;
    CleanseOnExit digest_guard{digest};
    CSHA256 sha;
    sha.Write(bits.data(), ENTROPY_SIZE);
    sha.Finalize(digest.data());
    const unsigned char checksum_mask{static_cast<unsigned char>(0xff << (8 - CHECKSUM_BITS))};
    if ((digest[0] & checksum_mask) != (bits[ENTROPY_SIZE] & checksum_mask)) {
        error = "words: wrong checksum";
        return std::nullopt;
    }
    return mnh_hd::SecureBytes(bits.begin(), bits.begin() + ENTROPY_SIZE);
}

} // namespace bip39

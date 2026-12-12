// Copyright (c) 2026 The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_UTIL_MNH_PARSE_H
#define BITCOIN_TEST_UTIL_MNH_PARSE_H

#include <locale>
#include <sstream>
#include <string>
#include <string_view>

/**
 * Parses a double in the classic locale, so reading a table does not depend on the process locale (MNH-6.3.1: no std::stod).
 * `complete`, when given, is false when text is not exactly one double: a value that starts no number reads as 0.0 and a
 * value with junk after the number reads as that leading number, so a caller that must reject bad input (a cell key, an
 * environment variable) reads the flag and fails instead of accepting 0. Without the flag the result is the plain parse.
 */
inline double ParseClassicDouble(std::string_view text, bool* complete = nullptr)
{
    std::istringstream in{std::string{text}};
    in.imbue(std::locale::classic());
    double value{0.0};
    in >> value;
    if (complete) *complete = !in.fail() && in.peek() == std::char_traits<char>::eof();
    return value;
}

#endif // BITCOIN_TEST_UTIL_MNH_PARSE_H

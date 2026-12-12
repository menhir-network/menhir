// Copyright 2014 BitPay Inc.
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/licenses/mit-license.php.

#include <univalue.h>
#include <univalue_escapes.h>

#include <cstddef>
#include <string>
#include <string_view>

namespace {
/** Counts the bytes a write produces, so that the output is reserved once and never grows: a growing string leaves the
 * freed copies of its text in the heap (AUD-20261204-4). */
struct CountSink {
    size_t size{0};

    CountSink& operator+=(std::string_view text)
    {
        size += text.size();
        return *this;
    }

    CountSink& operator+=(char)
    {
        ++size;
        return *this;
    }

    void append(size_t n, char)
    {
        size += n;
    }
};

/** Appends the JSON escape of text to s, without an intermediate string (AUD-20261204-4). */
template <typename Sink>
void json_escape_to(Sink& s, std::string_view text)
{
    for (const unsigned char ch : text) {
        const char* escStr{escapes[ch]};
        if (escStr) {
            s += escStr;
        } else {
            s += static_cast<char>(ch);
        }
    }
}

template <typename Sink>
void indentStr(unsigned int prettyIndent, unsigned int indentLevel, Sink& s)
{
    s.append(prettyIndent * indentLevel, ' ');
}
} // namespace

// NOLINTNEXTLINE(misc-no-recursion)
template <typename Sink>
void UniValue::writeValue(unsigned int prettyIndent, unsigned int indentLevel, Sink& s) const
{
    switch (typ) {
    case VNULL:
        s += "null";
        break;
    case VOBJ:
        writeObject(prettyIndent, indentLevel, s);
        break;
    case VARR:
        writeArray(prettyIndent, indentLevel, s);
        break;
    case VSTR:
        s += '"';
        json_escape_to(s, val);
        s += '"';
        break;
    case VNUM:
        s += val;
        break;
    case VBOOL:
        s += (val == "1" ? std::string_view{"true"} : std::string_view{"false"});
        break;
    }
}

std::string UniValue::write(unsigned int prettyIndent,
                            unsigned int indentLevel) const
{
    const unsigned int modIndent{indentLevel == 0 ? 1U : indentLevel};
    // The output is counted first and then written into a string of exactly its size (AUD-20261204-4).
    CountSink count;
    writeValue(prettyIndent, modIndent, count);
    std::string s;
    // One spare byte: a caller that appends a line feed (JSON-RPC over HTTP) does not reallocate, so no copy is left (AUD-20261204-4).
    s.reserve(count.size + 1);
    writeValue(prettyIndent, modIndent, s);
    return s;
}

// NOLINTNEXTLINE(misc-no-recursion)
template <typename Sink>
void UniValue::writeArray(unsigned int prettyIndent, unsigned int indentLevel, Sink& s) const
{
    s += '[';
    if (prettyIndent)
        s += '\n';

    for (unsigned int i = 0; i < values.size(); i++) {
        if (prettyIndent)
            indentStr(prettyIndent, indentLevel, s);
        values[i].writeValue(prettyIndent, indentLevel + 1, s);
        if (i != (values.size() - 1)) {
            s += ',';
        }
        if (prettyIndent)
            s += '\n';
    }

    if (prettyIndent)
        indentStr(prettyIndent, indentLevel - 1, s);
    s += ']';
}

// NOLINTNEXTLINE(misc-no-recursion)
template <typename Sink>
void UniValue::writeObject(unsigned int prettyIndent, unsigned int indentLevel, Sink& s) const
{
    s += '{';
    if (prettyIndent)
        s += '\n';

    for (unsigned int i = 0; i < keys.size(); i++) {
        if (prettyIndent)
            indentStr(prettyIndent, indentLevel, s);
        s += '"';
        json_escape_to(s, keys[i]);
        s += "\":";
        if (prettyIndent)
            s += ' ';
        values.at(i).writeValue(prettyIndent, indentLevel + 1, s);
        if (i != (values.size() - 1))
            s += ',';
        if (prettyIndent)
            s += '\n';
    }

    if (prettyIndent)
        indentStr(prettyIndent, indentLevel - 1, s);
    s += '}';
}

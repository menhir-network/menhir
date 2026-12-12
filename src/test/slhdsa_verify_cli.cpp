// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// slhdsa_verify_cli (MNH-21): the command line half of the SLH-DSA differential replay.
// Built only with -DBUILD_MNH_TOOLS=ON.
//
//   slhdsa_verify_cli --expand <in> <out>   expands one fuzz corpus file into its concrete
//                                           verification tuple (src/test/util/slhdsa_tuple.h)
//                                           and writes it to <out>
//   slhdsa_verify_cli --verify <tuple>      verifies the concrete tuple with slhdsa::Verify and
//                                           prints ACCEPT or REJECT (exit 0), or ERROR: ...
//                                           (exit 2) on a malformed tuple

#include <crypto/slhdsa.h>
#include <test/util/slhdsa_tuple.h>

#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> ReadFile(const std::string& path, bool& ok)
{
    std::ifstream f{path, std::ios::binary};
    if (!f) {
        ok = false;
        return {};
    }
    ok = true;
    return {std::istreambuf_iterator<char>{f}, std::istreambuf_iterator<char>{}};
}

int Expand(const std::string& in_path, const std::string& out_path)
{
    bool ok{false};
    const std::vector<uint8_t> in{ReadFile(in_path, ok)};
    if (!ok) {
        std::cerr << "ERROR: cannot read " << in_path << '\n';
        return 2;
    }
    const auto expanded{slhdsa_tuple::Expand(in)};
    const std::vector<uint8_t> out{slhdsa_tuple::Encode(expanded.tuple)};
    std::ofstream f{out_path, std::ios::binary | std::ios::trunc};
    if (!f) {
        std::cerr << "ERROR: cannot write " << out_path << '\n';
        return 2;
    }
    f.write(reinterpret_cast<const char*>(out.data()), static_cast<std::streamsize>(out.size()));
    if (!f) {
        std::cerr << "ERROR: short write on " << out_path << '\n';
        return 2;
    }
    return 0;
}

int Verify(const std::string& path)
{
    bool ok{false};
    const std::vector<uint8_t> in{ReadFile(path, ok)};
    if (!ok) {
        std::cerr << "ERROR: cannot read " << path << '\n';
        return 2;
    }
    const auto tuple{slhdsa_tuple::Decode(in)};
    if (!tuple) {
        std::cerr << "ERROR: malformed tuple " << path << '\n';
        return 2;
    }
    const bool verified{slhdsa::Verify(tuple->msg, tuple->ctx, tuple->sig, tuple->pk)};
    std::cout << (verified ? "ACCEPT" : "REJECT") << '\n';
    return 0;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc == 4 && std::string{argv[1]} == "--expand") return Expand(argv[2], argv[3]);
    if (argc == 3 && std::string{argv[1]} == "--verify") return Verify(argv[2]);
    std::cerr << "usage: " << argv[0] << " --expand <in> <out> | --verify <tuple>\n";
    return 2;
}

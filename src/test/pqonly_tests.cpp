// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <chainparamsbase.h>
#include <script/pqonly.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(pqonly_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(is_pq_only_output)
{
    const std::vector<unsigned char> root(32, 0x11);

    // A P2MR output is exactly 34 bytes: OP_2 followed by the push of a 32-byte program.
    BOOST_CHECK(IsPqOnlyOutput(CScript() << OP_2 << root));
    // OP_RETURN, with and without data.
    BOOST_CHECK(IsPqOnlyOutput(CScript() << OP_RETURN));
    BOOST_CHECK(IsPqOnlyOutput(CScript() << OP_RETURN << std::vector<unsigned char>{0x6d, 0x65, 0x6e}));

    // The 35-byte P2MR-like script of AUD-20261125-10/S01: witness version 2 with a 33-byte program.
    BOOST_CHECK(!IsPqOnlyOutput(CScript() << OP_2 << std::vector<unsigned char>(33, 0x11)));
    // A 31-byte program after OP_2 is not P2MR either.
    BOOST_CHECK(!IsPqOnlyOutput(CScript() << OP_2 << std::vector<unsigned char>(31, 0x11)));

    // The empty script.
    BOOST_CHECK(!IsPqOnlyOutput(CScript()));

    // P2WPKH and P2TR.
    BOOST_CHECK(!IsPqOnlyOutput(CScript() << OP_0 << std::vector<unsigned char>(20, 0x22)));
    BOOST_CHECK(!IsPqOnlyOutput(CScript() << OP_1 << root));
}

namespace {

//! The help text of one option: its argument line plus its description line.
std::string HelpItem(const std::string& help, const std::string& name)
{
    const std::string head{"\n  -" + name};
    const size_t begin{help.find(head)};
    if (begin == std::string::npos) return {};
    const size_t next{help.find("\n  -", begin + head.size())};
    return help.substr(begin, next == std::string::npos ? std::string::npos : next - begin);
}

//! The port listed for one chain in a help text, or nullopt when the chain is not listed. The help text wraps only at
//! spaces, and it lists "name: port" after a space, or after the "(" of its first entry: "(" is read as a space, so
//! "regtest:" never matches inside "mnhregtest:", and the port may sit on the line after its colon.
std::optional<unsigned> ListedPort(const std::string& item, const std::string& chain)
{
    std::string text{item};
    std::replace(text.begin(), text.end(), '(', ' ');
    const size_t at{text.find(" " + chain + ":")};
    if (at == std::string::npos) return std::nullopt;
    // The digits after the colon: a wrapped line break is skipped, and the number ends at the first non-digit.
    const size_t begin{text.find_first_of("0123456789", at + chain.size() + 2)};
    const size_t end{text.find_first_not_of("0123456789", begin)};
    return ToIntegral<unsigned>(std::string_view{text}.substr(begin, end - begin));
}

struct ListedChain {
    const char* label;
    ChainType type;
};

} // namespace

BOOST_AUTO_TEST_CASE(help_lists_every_chain_default_port)
{
    const std::string help{m_node.args->GetHelpMessage()};
    const std::string port{HelpItem(help, "port=<port>")};
    const std::string rpcport{HelpItem(help, "rpcport=<port>")};
    BOOST_REQUIRE(!port.empty());
    BOOST_REQUIRE(!rpcport.empty());

    const std::vector<ListedChain> chains{
        {"default", ChainType::MAIN},
        {"testnet3", ChainType::TESTNET},
        {"testnet4", ChainType::TESTNET4},
        {"signet", ChainType::SIGNET},
        {"regtest", ChainType::REGTEST},
        {"mnhregtest", ChainType::MNHREGTEST},
    };
    for (const ListedChain& chain : chains) {
        BOOST_CHECK_EQUAL(ListedPort(port, chain.label).value(), CreateChainParams(*m_node.args, chain.type)->GetDefaultPort());
        BOOST_CHECK_EQUAL(ListedPort(rpcport, chain.label).value(), CreateBaseChainParams(chain.type)->RPCPort());
    }

    // The Menhir values themselves, so the help cannot agree with a wrong source.
    BOOST_CHECK_EQUAL(ListedPort(port, "mnhregtest").value(), 29444u);
    BOOST_CHECK_EQUAL(ListedPort(rpcport, "mnhregtest").value(), 29443u);

    // The lookups that find nothing: an option that is not in the help, a chain that is not listed, and a chain
    // whose key has no separator in front of it.
    BOOST_CHECK(HelpItem(help, "no-such-option=<x>").empty());
    BOOST_CHECK(!ListedPort(port, "no-such-chain"));
    BOOST_CHECK(!ListedPort("regtest: 5", "regtest"));

    // The last item of the help has nothing after it; a key inside another name is skipped, and a wrapped value is read.
    const size_t last{help.rfind("\n  -")};
    const std::string last_item{help.substr(last + 4, help.find('\n', last + 4) - (last + 4))};
    BOOST_CHECK(!HelpItem(help, last_item).empty());
    BOOST_CHECK_EQUAL(ListedPort("x (regtest: 5", "regtest").value(), 5u);
    BOOST_CHECK_EQUAL(ListedPort("xregtest: 1, regtest: 2", "regtest").value(), 2u);
    BOOST_CHECK_EQUAL(ListedPort("_regtest: 7,\n       regtest:\n       8", "regtest").value(), 8u);
}

BOOST_AUTO_TEST_SUITE_END()

// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A JSON-RPC reply that holds a secret is wiped once it is sent (MNH-81, AUD-20261204-4). UniValue::Cleanse overwrites
// every string of a value in place: these tests read the buffers after the wipe, through pointers taken before it.

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <string>
#include <utility>

BOOST_AUTO_TEST_SUITE(menhir_cleanse_tests)

BOOST_AUTO_TEST_CASE(cleanse_wipes_every_string_in_place)
{
    // Longer than the small-string buffer, so each text lives on the heap and the wipe must reach it.
    const std::string secret(96, 'k');
    const std::string key(96, 'K');

    UniValue items{UniValue::VARR};
    items.push_back(UniValue{secret});

    UniValue root{UniValue::VOBJ};
    root.pushKV(key, UniValue{secret});
    root.pushKV("items", std::move(items));

    const char* value_bytes{root[key].getValStr().data()};
    const char* key_bytes{root.getKeys().at(0).data()};
    const char* nested_bytes{root["items"][0].getValStr().data()};

    root.Cleanse();

    BOOST_CHECK(std::all_of(value_bytes, value_bytes + secret.size(), [](char c) { return c == 0; }));
    BOOST_CHECK(std::all_of(key_bytes, key_bytes + key.size(), [](char c) { return c == 0; }));
    BOOST_CHECK(std::all_of(nested_bytes, nested_bytes + secret.size(), [](char c) { return c == 0; }));
    BOOST_CHECK(root.getKeys().at(0).empty());
    BOOST_CHECK(root["items"][0].getValStr().empty());
}

BOOST_AUTO_TEST_SUITE_END()

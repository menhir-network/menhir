// Copyright (c) 2013-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>

#include <clientversion.h>
#include <key.h>
#include <key_io.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/bip32.h>
#include <util/strencodings.h>

#include <string>
#include <vector>

namespace {

struct TestDerivation {
    std::string pub;
    std::string prv;
    unsigned int nChild;
};

struct TestVector {
    std::string strHexMaster;
    std::vector<TestDerivation> vDerive;

    explicit TestVector(std::string strHexMasterIn) : strHexMaster(strHexMasterIn) {}

    TestVector& operator()(std::string pub, std::string prv, unsigned int nChild) {
        vDerive.emplace_back();
        TestDerivation &der = vDerive.back();
        der.pub = pub;
        der.prv = prv;
        der.nChild = nChild;
        return *this;
    }
};

TestVector test1 =
  TestVector("000102030405060708090a0b0c0d0e0f")
    ("uyEQmQt9FffXg3fmAbdWdsAppuoMYcLGy95MPkgg8EaJawLDDC6FASYw97zwFeGuDBwEirMxbkmHpPuEQz8BGDephZ7NPpeh4unYAQ6GNnr29vw",
     "uyERCKzCUPBac43tBYVUzjZawiwVbbNcEkUX1ziDadUNAk8T6Fs7R14x3Cu6E9XGLsNXUSvQqhZPy637utKRfapc4XFYizqqpDtYLiuj3V7b9QH",
     BIP32_HARDENED_FLAG)
    ("uyEQmT9ZFNxzmJnkKCmDqd3ThwuTsRtdMDZN5N7a6KxRZ8XVaUPRag62GGMM2uqbxVqmj4eXTzJiZ2yKPP6KDFPCmSa6bTSwzDgkgLDpgQoPVcN",
     "uyERCNFcU6V3hKAsL9dCCVSDpm3bvQvxcpxXhc97YirV8wKjTYAHqEc3AMFW1QsbkakVBVp7CztGMSszdeM9KB6nrbL4nsWz4BbS3jYaUeHJCiE",
     1)
    ("uyEQmVKgTAWtA1fp9eofZswLJgo7vosjMFHf1gnQgbjEVmKhp1tZJUWLDqFaSzJBNSZ7gnGaFQkpfdTnygq8gaZ6T6Q2tfHoTrh2K4kbyKyNPDC",
     "uyERCQRjft2w623wAbfdvkL6RVwFynv4crgpdvox8zdJ5a7wh5fRZ32M7v9jRU4fMWXXdaZo1pUhS9qQmasNSWtmdkpWJeUi7wNHiXrx1VCXqsK",
     BIP32_HARDENED_FLAG | 2)
    ("uyEQmXvxVhLjrtXE1pbkpULhfgqG9xkFcnseME25vw2Pfdh9Ds5g7ELm8GoW11V1pJzS3JNJrnjS3a2mS1yRPg6dWYYsUZFwYoki2kfk4d2AkKp",
     "uyERCT31iQrnntuM2mTjBLjTnVyQCwnatQGoyU3dPKvTFSVP6vrYMnrn2MheyWHHKk3293bBcHRcrZfJznc82XoxkrGAfG3GGscEKocAeA6Ld2j",
     2)
    ("uyEQmaAML8Th3NCD6J5UWjYnZBzaEn2zFPBqnhuPBtYrz5Fkaxi3B138KrGRgLUQE79AWcVUzoDP6JvszSKRUyXqE928PLp8NzeY3SabDEZgywc",
     "uyERCVGQYqyjyNaL7EwSsbwYg18iHm5KWzb1QwvveHSvZt3zU2UuRZZ9DwAaepgjnQSTCqitECfBmP7UTyWaDxMJxErD4W8MpxRwUn5L9b9My8s",
     1000000000)
    ("uyEQmbt7op4wAVaQcdrvdH7Wrtza31cJ4szsaxHwSAw1C9eFJ67RhRHnaxRVKAPM5NDszJn2W99BdWdUariSaq2g5QBFFtEDBUEArQCWTRjT764",
     "uyERCWzB2Xaz6VxXdaitz9WGyi8i5zedLVQ3DCKUtZq4mxSVB9tHwyooV3KeHgTwhKZXpF891Ze8cRebU9Wwm2N35CVkPztawsBem7dgtneEm2n",
     0);

TestVector test2 =
  TestVector("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542")
    ("uyEQmQt9FffXg3fmAD8qk2F7H7X7noUhemLB5LUQRBK8ZKT5WB7SLbKsa2AXbkMsvSJCdQbkWRRTDUQV8mrQPQZyqU7KFkr9uQHCUmmNehmxGzM",
     "uyERCKzCUPBac43tB9zp6tdsPvfFqnX2vNjLhaVwsaDC98FKPEtJb9qtU74gaDJKXNvciVfqaz1rFC5K1R3Xi1DJftaKBQv5xZoGuyXxQNw3Sda",
     0)
    ("uyEQmU9tXPMVA4VqgUj8soczLuve9mDxMjpTdWDmazLadjK3C9ZQurfwirjnBDKmiXJdqj5vNeRCcZFTHwH6GZGQB4mbXoapokRacFt35v5SR5E",
     "uyERCPFwk6sY64sxhRb7Eg1kTj4nCkGHdMDdFkFK3PEeDY7H5DLHARBxcwdw9ia8ASmT89ufUzRagMVSMvgMGHiMc7jiBbL9M3y23PSWmggTcts",
     0xFFFFFFFF)
    ("uyEQmVJwmzP1XxfwrLwKJFcdpFcCYWSruDz9ifJJWPFMHU5ReSnsXk6FvvXNnbZtUFujdF1U2VGoumg3xc9S3TkWuDEE4tCtAUgbUe9dvk7Y2w1",
     "uyERCQQzzhu4Ty44sHoHf81Pw4kLbVVCAqPKLuKqxn9QsGsfXWZjnJcGq1RXm546thVw2PEZG1dDjMzYoAR7zfKVBRBGcKZV7ZhGqAn3Y5epswF",
     1)
    ("uyEQmY7vC1Mwhby8wxcTMumCnCYRt3KN1QuR36oAMSugbMRsKGf2qFcxppukdPm2G8c2DRU1s8N3Ytyt3QQSxNBUAYh8fAQjP27oQQpbBAa8shb",
     "uyERCTDyQiszdcMFxuURin9xu1gZw2MhH2JafLphoqokBAE7CLRu5p8yiuoubsFivQhdLLbG1Jhc8ufm7sCH3YqsBtzZk66HxfffJyCn1n1MdS9",
     0xFFFFFFFE)
    ("uyEQmZHx6yJJJzvrEur46Pak9iEcnmnj4PXv4oX3tAc6S7h7mcyxvvYyMMGrG3tXTW8UAs7efdRkbWJjh3ZqeFHysuPaw4jDwKDDGduAi4z5des",
     "uyERCUQ1KgpMF1JyFri2TFyWGXNkqkq4Kzw5h3YbLZWA1vVMegkqBV4zFSB1EZz7Yq5ususxK8UbXHFLvzHeZVkMsjfja2dc6shHeZDJ5XqNF3A",
     2)
    ("uyEQmaez4QWoqBF5zB2wpTiS8TcbBqKqJiSziy8wHwxb4uYhqpKY6ZUjXvDrLSxob5VAgvKswYwAVDKjBUdLULytCAFAaEZJsgVwww6MNh8KLGJ",
     "uyERCVm3H82rmBdD17tvBL7CFGkjEpNAaKrAMDAUkLreeiLwit6QM7zkS181Jyf7hrAyvDjgbt7QyP62yYBAHp7aviQTNt97AHq1LvYrABvJhcH",
     0);

TestVector test3 =
  TestVector("4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be")
    ("uyEQmQt9FffXg3fm9Gb1GQjuV6n9fSooQdVSngExpULgq1XsURLhzjZqXHQ45jtrk2sqoVMcLRJTc9ELa5VKE7cRFomTNzkNdxj3GVH5BAJ4F4M",
     "uyERCKzCUPBac43tADSydH8fbuvHiRr8gEtcQvGWGsEkQpL7MV7aFJ5rRNJD4D2VUQ9woCLb9uhx9cp2N4eqwSMjTN5ZhhUjA19FChCK4P11haY",
      BIP32_HARDENED_FLAG)
    ("uyEQmTFLzdVfMR37LogQVZ5QYMXpMoRBZUuMCAUudi2XmKTEjSUAaELhbkBmPTjNUPUazrrT7P4CT6RqCYRfAMYbq43Q46hGBpDqkfdyqdG85iM",
     "uyERCNMQDM1iHRREMkYNrRUAfAfxQnTWq6JWpQWT66vbM8FUcWF2pnriVq5vMyNqpMUsFLz1ArVpoMSV1cHzWewVD8HC8qPmuAR4Ki9y1jP5gb6",
      0);

TestVector test4 =
  TestVector("3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678")
    ("uyEQmQt9FffXg3fmBL6a796iHrF3HgPyKsuC2owNCD2GhYNZKKA3CeAbjVx9ms9XmUTuP2VAV6XeYv15NxGSeKdLLfdN9R3TCGgrB5xJFw7GtHN",
     "uyERCKzCUPBac43tCGxYU1VUQfPBLfSJbVJMf3xuebvLHMAoCNvuTCgcdarJkNJcV8Z8NfJDG6b65x1o15H8bXceYBjxCwLmCt2uUq4TpUS1GSJ",
     BIP32_HARDENED_FLAG)
    ("uyEQmU3Fe3nC3onCpD7hjU2VJFLojcHF3BRjn7Z2YBCFLzSXorD9kybKsYdVwTRHo6q2o8FXS8vG9qwKusxWM75jRygQBjUR55nEDtWM4QWjkgx",
     "uyERCP9JrmJEypAKq9yg6LRFR4UwnbKaJnpuQMaZza6JvoEmguz21Y7LmdXeuvDrXwjVLeKenfmKQQ7swjUECuHHYpct4KeSQoUuU66GZLhqAah",
     BIP32_HARDENED_FLAG | 1)
    ("uyEQmWAwJ3BCZXpoVMyLsjwPQ7veuYTKY78YS3brJviT1BXyawXfdU536fbNqQBpeHTiNurtKurNcJHJtNHQohtt9GcmXXKU2pGB6JsF7v1QvKh",
     "uyERCRGzWkhFVYCvWJqKEcL9Ww4nxXVeoiXi4HdPmKcWazLDU1JXt2b3zkVXotBwbLmKRQikyGbHB3DkehHwbqEQqD67JfMTWqjEKmdxexJb3Jf",
     0);

const std::vector<std::string> TEST5 = {
    "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm",
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH",
    "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn",
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ",
    "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4",
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J",
    "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv",
    "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ",
    "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN",
    "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8",
    "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4",
    "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9",
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx",
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G",
    "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY",
    "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL"
};

void RunTest(const TestVector& test)
{
    std::vector<std::byte> seed{ParseHex<std::byte>(test.strHexMaster)};
    CExtKey key;
    CExtPubKey pubkey;
    key.SetSeed(seed);
    pubkey = key.Neuter();
    for (const TestDerivation &derive : test.vDerive) {
        unsigned char data[74];
        key.Encode(data);
        pubkey.Encode(data);

        // Test private key
        BOOST_CHECK(EncodeExtKey(key) == derive.prv);
        BOOST_CHECK(DecodeExtKey(derive.prv) == key); //ensure a base58 decoded key also matches

        // Test public key
        BOOST_CHECK(EncodeExtPubKey(pubkey) == derive.pub);
        BOOST_CHECK(DecodeExtPubKey(derive.pub) == pubkey); //ensure a base58 decoded pubkey also matches

        // Derive new keys
        CExtKey keyNew;
        BOOST_CHECK(key.Derive(keyNew, derive.nChild));
        CExtPubKey pubkeyNew = keyNew.Neuter();
        if (!(derive.nChild & BIP32_HARDENED_FLAG)) {
            // Compare with public derivation
            CExtPubKey pubkeyNew2;
            BOOST_CHECK(pubkey.Derive(pubkeyNew2, derive.nChild));
            BOOST_CHECK(pubkeyNew == pubkeyNew2);
        }
        key = keyNew;
        pubkey = pubkeyNew;
    }
}

}  // namespace

BOOST_FIXTURE_TEST_SUITE(bip32_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(bip32_test1) {
    RunTest(test1);
}

BOOST_AUTO_TEST_CASE(bip32_test2) {
    RunTest(test2);
}

BOOST_AUTO_TEST_CASE(bip32_test3) {
    RunTest(test3);
}

BOOST_AUTO_TEST_CASE(bip32_test4) {
    RunTest(test4);
}

BOOST_AUTO_TEST_CASE(bip32_test5) {
    for (const auto& str : TEST5) {
        auto dec_extkey = DecodeExtKey(str);
        auto dec_extpubkey = DecodeExtPubKey(str);
        BOOST_CHECK_MESSAGE(!dec_extkey.key.IsValid(), "Decoding '" + str + "' as xprv should fail");
        BOOST_CHECK_MESSAGE(!dec_extpubkey.pubkey.IsValid(), "Decoding '" + str + "' as xpub should fail");
    }
}

BOOST_AUTO_TEST_CASE(bip32_derive_ext_key)
{
    const CExtKey master{DecodeExtKey(test1.vDerive[0].prv)};
    const std::vector<uint32_t> path{test1.vDerive[0].nChild, test1.vDerive[1].nChild};
    const auto derived{DeriveExtKey(master, path)};
    BOOST_REQUIRE(derived);
    BOOST_CHECK(EncodeExtKey(derived->first) == test1.vDerive[2].prv);

    KeyOriginInfo expected_origin;
    expected_origin.fingerprint = master.id_key_fingerprint();
    expected_origin.path = path;
    BOOST_CHECK(derived->second == expected_origin);

    const auto root{DeriveExtKey(master, {})};
    BOOST_REQUIRE(root);
    BOOST_CHECK(root->first == master);
    expected_origin.path.clear();
    BOOST_CHECK(root->second == expected_origin);

    CExtKey max_depth{master};
    for (auto i{0}; i++ < 255;) {
        CExtKey next_key;
        BOOST_REQUIRE(max_depth.Derive(next_key, 0));
        max_depth = next_key;
    }
    BOOST_CHECK(!DeriveExtKey(max_depth, {0}));
}

BOOST_AUTO_TEST_CASE(bip32_has_hardened_derivation)
{
    const std::vector<uint32_t> empty;
    const std::vector<uint32_t> unhardened{0, 1, 2};
    const std::vector<uint32_t> hardened{BIP32_HARDENED_FLAG};
    const std::vector<uint32_t> mixed{0, BIP32_HARDENED_FLAG | 1, 2};
    BOOST_CHECK(!HasHardenedDerivation(empty));
    BOOST_CHECK(!HasHardenedDerivation(unhardened));
    BOOST_CHECK(HasHardenedDerivation(hardened));
    BOOST_CHECK(HasHardenedDerivation(mixed));
}

BOOST_AUTO_TEST_CASE(bip32_max_depth) {
    CExtKey key_parent{DecodeExtKey(test1.vDerive[0].prv)}, key_child;
    CExtPubKey pubkey_parent{DecodeExtPubKey(test1.vDerive[0].pub)}, pubkey_child;

    // We can derive up to the 255th depth..
    for (auto i = 0; i++ < 255;) {
        BOOST_CHECK(key_parent.Derive(key_child, 0));
        std::swap(key_parent, key_child);
        BOOST_CHECK(pubkey_parent.Derive(pubkey_child, 0));
        std::swap(pubkey_parent, pubkey_child);
    }

    // But trying to derive a non-existent 256th depth will fail!
    BOOST_CHECK(key_parent.nDepth == 255);
    BOOST_CHECK(pubkey_parent.nDepth == 255);
    BOOST_CHECK(!key_parent.Derive(key_child, 0));
    BOOST_CHECK(!pubkey_parent.Derive(pubkey_child, 0));
}

BOOST_AUTO_TEST_CASE(parse_hd_keypath)
{
    std::vector<uint32_t> keypath;

    BOOST_CHECK(ParseHDKeypath("1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1", keypath));
    BOOST_CHECK(!ParseHDKeypath("///////////////////////////", keypath));

    BOOST_CHECK(ParseHDKeypath("1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1'/1", keypath));
    BOOST_CHECK(!ParseHDKeypath("//////////////////////////'/", keypath));

    BOOST_CHECK(ParseHDKeypath("1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/", keypath));
    BOOST_CHECK(!ParseHDKeypath("1///////////////////////////", keypath));

    BOOST_CHECK(ParseHDKeypath("1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1'/", keypath));
    BOOST_CHECK(!ParseHDKeypath("1/'//////////////////////////", keypath));

    BOOST_CHECK(ParseHDKeypath("", keypath));
    BOOST_CHECK(!ParseHDKeypath(" ", keypath));

    BOOST_CHECK(ParseHDKeypath("0", keypath));
    BOOST_CHECK(!ParseHDKeypath("O", keypath));

    BOOST_CHECK(ParseHDKeypath("0000'/0000'/0000'", keypath));
    BOOST_CHECK(!ParseHDKeypath("0000,/0000,/0000,", keypath));

    BOOST_CHECK(ParseHDKeypath("01234", keypath));
    BOOST_CHECK(!ParseHDKeypath("0x1234", keypath));

    BOOST_CHECK(ParseHDKeypath("1", keypath));
    BOOST_CHECK(!ParseHDKeypath(" 1", keypath));

    BOOST_CHECK(ParseHDKeypath("42", keypath));
    BOOST_CHECK(!ParseHDKeypath("m42", keypath));

    // A path element's numeric part is capped at 2^31-1; the top bit is
    // reserved for the hardened marker (h or ').
    BOOST_CHECK(ParseHDKeypath("2147483647", keypath));  // 0x7fffffff, largest normal index
    BOOST_CHECK(!ParseHDKeypath("2147483648", keypath)); // 0x80000000, would set the hardened bit
    BOOST_CHECK(!ParseHDKeypath("4294967295", keypath)); // 0xffffffff
    BOOST_CHECK(!ParseHDKeypath("4294967296", keypath)); // uint32_t max + 1

    BOOST_CHECK(ParseHDKeypath("m", keypath));
    BOOST_CHECK(!ParseHDKeypath("n", keypath));

    BOOST_CHECK(ParseHDKeypath("m/", keypath));
    BOOST_CHECK(!ParseHDKeypath("n/", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0", keypath));
    BOOST_CHECK(!ParseHDKeypath("n/0", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0'", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/0''", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0h", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/0hh", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/0x", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/0a", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/0G", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/h0", keypath));

    keypath.clear();
    BOOST_REQUIRE(ParseHDKeypath("m/0h/1h/2h", keypath));
    BOOST_REQUIRE_EQUAL(keypath.size(), 3);
    BOOST_CHECK_EQUAL(keypath[0], BIP32_HARDENED_FLAG);
    BOOST_CHECK_EQUAL(keypath[1], BIP32_HARDENED_FLAG | 1);
    BOOST_CHECK_EQUAL(keypath[2], BIP32_HARDENED_FLAG | 2);

    BOOST_CHECK(ParseHDKeypath("m/0'/0'", keypath));
    BOOST_CHECK(ParseHDKeypath("m/0h/0h", keypath));
    BOOST_CHECK(ParseHDKeypath("m/0'/0h", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/'0/0'", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/h0/0'", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0/0", keypath));
    BOOST_CHECK(!ParseHDKeypath("n/0/0", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0/0/00", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/0/0/f00", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0/0/000000000000000000000000000000000000000000000000000000000000000000000000000000000000", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/1/1/111111111111111111111111111111111111111111111111111111111111111111111111111111111111", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0/00/0", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/0'/00/'0", keypath));

    BOOST_CHECK(ParseHDKeypath("m/1/", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/1//", keypath));

    // The cap applies to every element, wherever it sits in the path.
    BOOST_CHECK(ParseHDKeypath("m/2147483647", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/2147483648", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/4294967295", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/4294967296", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0/2147483647", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/0/2147483648", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/0/4294967295", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/0/4294967296", keypath));
}

BOOST_AUTO_TEST_SUITE_END()

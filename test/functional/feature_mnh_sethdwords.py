#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Menhir seed words on mnhregtest.

sethdwords creates the seed of a blank wallet from 24 BIP-39 words and gethdwords returns them. The vector words of
src/test/data/mnh_hd_vectors.json restore the vector addresses: a coinbase paid to vector address 0 is seen by the
restored wallet and by no other wallet. Every refusal is checked with its code and its message. The words and the
MASTER of the vector never reach the debug log or any file of the datadir but the wallet databases, and an encrypted
wallet database holds no word in clear.
"""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from test_framework.descriptors import descsum_create
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    get_datadir_path,
)

RPC_MISC_ERROR = -1
RPC_WALLET_ERROR = -4
RPC_INVALID_ADDRESS_OR_KEY = -5
RPC_INVALID_PARAMETER = -8
RPC_WALLET_UNLOCK_NEEDED = -13
VECTORS = "src/test/data/mnh_hd_vectors.json"
WALLET_DB_PREFIXES = ("wallet.dat", "wallet.sqlite")
# The serialized keys of the seed records: a compact-size length byte, the record name and the descriptor id (32 bytes).
ENTROPY_CKEY_PREFIX = b"walletdescriptorslhentropyckey"
ENTROPY_CKEY_KEY_LEN = 1 + len(ENTROPY_CKEY_PREFIX) + 32
ENTROPY_PREFIX = b"walletdescriptorslhentropy"
ENTROPY_KEY_LEN = 1 + len(ENTROPY_PREFIX) + 32
DESCRIPTOR_PREFIX = b"walletdescriptor"
DESCRIPTOR_KEY_LEN = 1 + len(DESCRIPTOR_PREFIX) + 32
SLH_CACHE_PREFIX = b"walletdescriptorslhcache"
SLH_CACHE_KEY_LEN = 1 + len(SLH_CACHE_PREFIX) + 32 + 4
NOT_EXPANDABLE = "Cannot expand descriptor. Probably because of hardened derivations without private keys provided"


def seed_runs(words):
    """Every run of four consecutive words. A single word of the English list occurs in ordinary log text and in binary
    pages; a run of four in order does not occur by chance, and a leak of the seed shows one of them."""
    return [" ".join(words[i : i + 4]) for i in range(len(words) - 3)]


class MnhSethdwordsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-fallbackfee=0.0001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def scan_datadir(self, needles):
        """Returns the (file, needle) pairs found outside the wallet databases, and the needles found inside each
        wallet database, keyed by the wallet directory name."""
        outside, inside = [], {}
        datadir = Path(get_datadir_path(self.options.tmpdir, 0))
        for path in datadir.rglob("*"):
            if not path.is_file():
                continue
            data = path.read_bytes()
            found = [n for n in needles if n.encode() in data]
            if path.name.startswith(WALLET_DB_PREFIXES) and "wallets" in path.parts:
                inside.setdefault(
                    path.parts[path.parts.index("wallets") + 1], []
                ).extend(found)
            else:
                outside.extend((path.name, n) for n in found)
        return outside, inside

    def run_test(self):
        node = self.nodes[0]
        vectors = json.loads(
            (Path(self.config["environment"]["SRCDIR"]) / VECTORS).read_text()
        )
        vector = vectors["receive_mnhregtest"]
        words = vector["mnemonic"]
        word_list = words.split(" ")
        assert_equal(len(word_list), 24)
        zero = vectors["masters"]["zero"]
        zero_case = next(c for c in vectors["cases"] if c["entropy"] == "00" * 32)

        self.log.info("Refusals of the words: count, list, case, checksum")
        w_blank = node.get_wallet_rpc(
            node.createwallet(wallet_name="blank", blank=True)["name"]
        )
        assert_raises_rpc_error(
            RPC_WALLET_ERROR, "This wallet has no seed words", w_blank.gethdwords
        )
        assert_raises_rpc_error(
            RPC_INVALID_PARAMETER,
            "words: expected 24 words, got 23",
            w_blank.sethdwords,
            " ".join(word_list[:23]),
        )
        assert_raises_rpc_error(
            RPC_INVALID_PARAMETER,
            "word 1 is not in the English list",
            w_blank.sethdwords,
            "zzzz " + " ".join(word_list[1:]),
        )
        assert_raises_rpc_error(
            RPC_INVALID_PARAMETER,
            "lowercase only",
            w_blank.sethdwords,
            " ".join(word_list[:23] + [word_list[23].upper()]),
        )
        assert_raises_rpc_error(
            RPC_INVALID_PARAMETER,
            "word 24 has a character that is not a letter",
            w_blank.sethdwords,
            words + "\tx",
        )
        assert_raises_rpc_error(
            RPC_INVALID_PARAMETER,
            "wrong checksum",
            w_blank.sethdwords,
            " ".join(["abandon"] * 24),
        )
        assert_equal(w_blank.listdescriptors()["descriptors"], [])
        self.log.info("Extra spaces between the words are accepted")
        w_blank.sethdwords("  " + "  ".join(word_list) + "  ")
        assert_equal(w_blank.gethdwords(), words)

        self.log.info("A seed is never replaced, and sethdwords needs a wallet without keys")
        assert_raises_rpc_error(
            RPC_WALLET_ERROR, "already has seed words", w_blank.sethdwords, words
        )
        assert_raises_rpc_error(
            RPC_WALLET_ERROR, "already has seed words", w_blank.sethdwords
        )
        # MNH-8.3: a wallet created on this chain draws its own seed, so sethdwords finds a seed instead of a blank wallet.
        keyed = node.get_wallet_rpc(node.createwallet(wallet_name="keyed")["name"])
        assert_equal(len(keyed.gethdwords().split(" ")), 24)
        assert_raises_rpc_error(
            RPC_WALLET_ERROR, "already has seed words", keyed.sethdwords, words
        )
        # Keys without a seed: a blank wallet that imported a P2MR key of its own is not blank anymore.
        keyed_blank = node.get_wallet_rpc(
            node.createwallet(wallet_name="keyedblank", blank=True)["name"]
        )
        imported_key = node.createslhdsakey()["seckey"]
        imported_desc = descsum_create(f"mr(slh({imported_key}))")
        assert_equal(
            keyed_blank.importdescriptors(
                [{"desc": imported_desc, "timestamp": "now"}]
            )[0]["success"],
            True,
        )
        # MNH-75: a wallet without a seed still exports its own keys (review r2 of MNH-8.3, finding 2).
        assert imported_desc in [d["desc"] for d in keyed_blank.listdescriptors(True)["descriptors"]]
        assert_raises_rpc_error(
            RPC_WALLET_ERROR, "needs a blank wallet", keyed_blank.sethdwords, words
        )
        watch = node.get_wallet_rpc(
            node.createwallet(
                wallet_name="watch", disable_private_keys=True, blank=True
            )["name"]
        )
        assert_raises_rpc_error(
            RPC_WALLET_ERROR, "Private keys are disabled", watch.sethdwords, words
        )

        self.log.info(
            "Keypool of 100 keys per chain: the receive (0') and change (1') ranged descriptors"
        )
        descs = w_blank.listdescriptors()["descriptors"]
        assert_equal(len(descs), 2)
        for d in descs:
            assert d["desc"].startswith("mr(slh("), d["desc"]
            assert "*h))#" in d["desc"], d["desc"]
            assert_equal(d["range"], [0, 99])
        assert_equal(sorted(d["desc"].split("/")[-2] for d in descs), ["0h", "1h"])
        receive = next(d["desc"] for d in descs if d["desc"].split("/")[-2] == "0h")

        self.log.info(
            "Restore: the same words on another blank wallet give the same descriptors"
        )
        w_restored = node.get_wallet_rpc(
            node.createwallet(wallet_name="restored", blank=True)["name"]
        )
        w_restored.sethdwords(words)
        assert_equal(
            sorted(d["desc"] for d in w_restored.listdescriptors()["descriptors"]),
            sorted(d["desc"] for d in descs),
        )

        self.log.info(
            "listdescriptors true exports the seed as its private form: the MASTER, not the identity (AUD-20261202-6, ADR 0015 step 6)"
        )
        private = {
            d["desc"].split("/")[-2]: d["desc"]
            for d in w_blank.listdescriptors(True)["descriptors"]
        }
        public = {d["desc"].split("/")[-2]: d["desc"] for d in descs}
        assert_equal(sorted(private), ["0h", "1h"])
        for chain in ("0h", "1h"):
            body = private[chain].partition("#")[0]
            assert_equal(descsum_create(body), private[chain])
            assert body.startswith("mr(slh(") and body.endswith("/*h))"), body
            public_body = public[chain].partition("#")[0]
            # The same key tree: the same path after the key expression, and the master where the identity stands.
            assert_equal(body.split("/1024h/")[1], public_body.split("/1024h/")[1])
            assert body[len("mr(slh("):].split("/1024h/")[0] != public_body[len("mr(slh("):].split("/1024h/")[0]
        # The export derives the vector's first receive addresses, the ones the restored wallet owns.
        assert_equal(node.deriveaddresses(private["0h"], [0, 19]), vector["first20"])
        # The same seed exports the same descriptors on the restored wallet.
        assert_equal(
            private,
            {d["desc"].split("/")[-2]: d["desc"] for d in w_restored.listdescriptors(True)["descriptors"]},
        )

        self.log.info(
            "Watch-only refuses the private export; a plain wallet on this chain is seeded and exports its MASTER"
        )
        assert_raises_rpc_error(RPC_WALLET_ERROR, "watch-only", watch.listdescriptors, True)
        plain = node.get_wallet_rpc(node.createwallet(wallet_name="plain")["name"])
        plain_private = [d["desc"] for d in plain.listdescriptors(True)["descriptors"]]
        plain_public = [d["desc"] for d in plain.listdescriptors()["descriptors"]]
        assert plain_private and all(desc.startswith("mr(slh(") for desc in plain_private), plain_private
        assert set(plain_private).isdisjoint(plain_public), plain_private

        self.log.info(
            "An imported MASTER exports its private form too: the vector MASTER in place of the identity, on both chains (AUD-20261202-6, r2)"
        )
        imported = vectors["masters"]["random"]
        master, identity = imported["master_test"], imported["identity_test"]
        # The receive (0h) and change (1h) descriptors of the vector MASTER: the shape sethdwords gives a seed wallet.
        requests = [
            {
                "desc": descsum_create(f"mr(slh({master}/1024h/1h/0h/{chain}/*h))"),
                "timestamp": "now",
                "range": [0, 99],
            }
            for chain in ("0h", "1h")
        ]
        imp_master = node.get_wallet_rpc(
            node.createwallet(wallet_name="master_imp", blank=True)["name"]
        )
        assert_equal(
            [r["success"] for r in imp_master.importdescriptors(requests)], [True, True]
        )
        exported = {
            d["desc"].split("/")[-2]: d["desc"]
            for d in imp_master.listdescriptors(True)["descriptors"]
        }
        assert_equal(sorted(exported), ["0h", "1h"])
        for chain in ("0h", "1h"):
            body = exported[chain].partition("#")[0]
            assert_equal(descsum_create(body), exported[chain])
            assert_equal(body, f"mr(slh({master}/1024h/1h/0h/{chain}/*h))")
        public = {
            d["desc"].split("/")[-2]: d["desc"]
            for d in imp_master.listdescriptors()["descriptors"]
        }
        for chain in ("0h", "1h"):
            assert_equal(
                public[chain].partition("#")[0],
                f"mr(slh({identity}/1024h/1h/0h/{chain}/*h))",
            )
        assert_equal(node.deriveaddresses(exported["0h"], [0, 19]), vector["first20"])

        self.log.info(
            "A second blank wallet imports the exported strings: it owns the vector's first 20 receive addresses"
        )
        restored_imp = node.get_wallet_rpc(
            node.createwallet(wallet_name="master_restored", blank=True)["name"]
        )
        assert_equal(
            [
                r["success"]
                for r in restored_imp.importdescriptors(
                    [
                        {"desc": exported[c], "timestamp": "now", "range": [0, 99]}
                        for c in ("0h", "1h")
                    ]
                )
            ],
            [True, True],
        )
        for address in vector["first20"]:
            assert restored_imp.getaddressinfo(address)["ismine"], address
        assert_equal(
            {d["desc"] for d in restored_imp.listdescriptors(True)["descriptors"]},
            set(exported.values()),
        )

        self.log.info(
            "Encrypted wallet with the imported MASTER: the private export is refused with -13 while locked, and returns once unlocked"
        )
        enc_imp = node.get_wallet_rpc(
            node.createwallet(
                wallet_name="master_enc", blank=True, passphrase="correct horse battery"
            )["name"]
        )
        enc_imp.walletpassphrase("correct horse battery", 600)
        assert_equal(
            [r["success"] for r in enc_imp.importdescriptors(requests)], [True, True]
        )
        enc_imp.walletlock()
        assert_raises_rpc_error(
            RPC_WALLET_UNLOCK_NEEDED, "walletpassphrase", enc_imp.listdescriptors, True
        )
        enc_imp.walletpassphrase("correct horse battery", 600)
        assert_equal(
            {d["desc"] for d in enc_imp.listdescriptors(True)["descriptors"]},
            set(exported.values()),
        )
        enc_imp.walletlock()

        self.log.info(
            "Another seed (the all-zero entropy of the vectors) gives other descriptors; address 0 is the restored wallet's only"
        )
        w_other = node.get_wallet_rpc(
            node.createwallet(wallet_name="other", blank=True)["name"]
        )
        w_other.sethdwords(zero_case["mnemonic"])
        assert_equal(w_other.gethdwords(), zero_case["mnemonic"])
        assert set(
            d["desc"] for d in w_other.listdescriptors()["descriptors"]
        ).isdisjoint(d["desc"] for d in descs)
        address0 = vector["first20"][0]
        self.generatetoaddress(node, 101, address0)
        assert address0 in [u["address"] for u in w_restored.listunspent()]
        assert_equal(w_other.listunspent(), [])
        assert w_restored.getbalance() > 0
        assert_equal(w_other.getbalance(), 0)

        self.log.info(
            "Spend: index 5 of the vector is the restored wallet's and pays out; the other wallet owns none of it and cannot sign it"
        )
        # Index 57 is not in the vector file, and deriveaddresses refuses a public ranged slh() (no cache): index 5 is.
        address5 = vector["first20"][5]
        assert w_restored.getaddressinfo(address5)["ismine"]
        assert not w_other.getaddressinfo(address5)["ismine"]
        w_restored.send(
            outputs=[{address5: 5}], options={"change_address": address0, "fee_rate": 5}
        )
        self.generatetoaddress(node, 1, address0)
        utxo5 = next(u for u in w_restored.listunspent() if u["address"] == address5)
        prevtx = {
            "txid": utxo5["txid"],
            "vout": utxo5["vout"],
            "scriptPubKey": utxo5["scriptPubKey"],
            "amount": utxo5["amount"],
        }
        raw = node.createrawtransaction(
            [{"txid": utxo5["txid"], "vout": utxo5["vout"]}], [{address0: 4}]
        )
        foreign = w_other.signrawtransactionwithwallet(raw, [prevtx])
        assert not foreign["complete"]
        assert not node.testmempoolaccept([foreign["hex"]])[0]["allowed"]
        w_restored.send(
            outputs=[{address0: 4}],
            options={
                "inputs": [{"txid": utxo5["txid"], "vout": utxo5["vout"]}],
                "add_inputs": False,
                "change_address": address0,
                "fee_rate": 5,
            },
        )
        self.generatetoaddress(node, 1, address0)
        assert all(u["address"] != address5 for u in w_restored.listunspent())

        self.log.info(
            "Imports: a blank wallet refuses a ranged slh() without its master: the public form, and an unhardened step"
        )
        imp = node.get_wallet_rpc(
            node.createwallet(wallet_name="imp", blank=True)["name"]
        )
        self.log.info(
            "Imports: an unhardened step is refused; the public form is refused too (no extended public key exists)"
        )
        identity = receive.split("/")[0][len("mr(slh(") :]
        result = imp.importdescriptors(
            [
                {
                    "desc": descsum_create(f"mr(slh({identity}/1024h/1h/0h/0/*))"),
                    "timestamp": "now",
                }
            ]
        )
        assert_equal(result[0]["success"], False)
        assert "unhardened" in result[0]["error"]["message"], result[0]["error"][
            "message"
        ]
        result = imp.importdescriptors(
            [{"desc": receive, "timestamp": "now", "range": [0, 99]}]
        )
        assert_equal(result[0]["success"], False)
        assert_equal(result[0]["error"]["message"], NOT_EXPANDABLE)
        assert_equal(imp.listdescriptors()["descriptors"], [])

        self.log.info(
            "Address issuance: the seed wallet issues P2MR addresses, the blank one has no keys"
        )
        pending = node.get_wallet_rpc(
            node.createwallet(wallet_name="pending", blank=True)["name"]
        )
        pending.sethdwords(words)
        keys_before = pending.getwalletinfo()["keypoolsize"]
        for call in (pending.getnewaddress, pending.getrawchangeaddress):
            issued = call()
            info = pending.getaddressinfo(issued)
            assert info["ismine"], issued
            assert_equal(info["witness_version"], 2)
        # getnewaddress drew a key of the pool of the seed; getrawchangeaddress draws from its change pool.
        assert pending.getwalletinfo()["keypoolsize"] < keys_before
        blank_rpc = node.get_wallet_rpc(
            node.createwallet(wallet_name="nokeys", blank=True)["name"]
        )
        assert_raises_rpc_error(
            RPC_WALLET_ERROR, "This wallet has no available keys", blank_rpc.getnewaddress
        )
        # getrawchangeaddress takes the same refusal: the blank wallet has no change keys either (addresses.cpp:113).
        assert_raises_rpc_error(
            RPC_WALLET_ERROR, "This wallet has no available keys", blank_rpc.getrawchangeaddress
        )

        self.log.info(
            "Encrypted wallet: refused while locked, words stored encrypted, gethdwords needs the unlock"
        )
        w_enc = node.get_wallet_rpc(
            node.createwallet(
                wallet_name="enc", blank=True, passphrase="correct horse battery"
            )["name"]
        )
        assert_raises_rpc_error(
            RPC_WALLET_UNLOCK_NEEDED, "walletpassphrase", w_enc.sethdwords, words
        )
        w_enc.walletpassphrase("correct horse battery", 600)
        w_enc.sethdwords(words)
        assert_equal(w_enc.gethdwords(), words)
        w_enc.walletlock()
        assert_raises_rpc_error(
            RPC_WALLET_UNLOCK_NEEDED, "walletpassphrase", w_enc.gethdwords
        )

        self.log.info(
            "Restart with -debug=rpc and -debug=walletdb: create, restore and export write no word and no MASTER to the log"
        )
        self.restart_node(
            0, extra_args=["-fallbackfee=0.0001", "-debug=rpc", "-debug=walletdb"]
        )
        w_enc = node.get_wallet_rpc(node.loadwallet("enc")["name"])
        dbg = node.get_wallet_rpc(
            node.createwallet(wallet_name="dbg", blank=True)["name"]
        )
        dbg.sethdwords(words)
        assert_equal(dbg.gethdwords(), words)
        dbg_restored = node.get_wallet_rpc(
            node.createwallet(wallet_name="dbg_restored", blank=True)["name"]
        )
        dbg_restored.sethdwords(words)
        assert_equal(
            sorted(d["desc"] for d in dbg_restored.listdescriptors()["descriptors"]),
            sorted(d["desc"] for d in descs),
        )

        self.log.info(
            "Datadir: no run of four words and no MASTER outside the wallet databases; none in clear in the encrypted one"
        )
        masters = [zero["master_main"], zero["master_test"]]
        needles = (
            seed_runs(word_list)
            + seed_runs(zero_case["mnemonic"].split(" "))
            + [words, zero_case["mnemonic"]]
            + masters
        )
        outside, inside = self.scan_datadir(needles)
        assert {"enc", "other"} <= set(inside), (
            "the scan did not reach the wallet databases"
        )
        assert_equal(outside, [])
        assert_equal(inside["enc"], [])
        assert not set(inside["other"]) & set(masters), (
            "a MASTER is stored in clear in the wallet database"
        )

        self.log.info("Unlocked after the encryption: the words come back")
        w_enc.walletpassphrase("correct horse battery", 600)
        assert_equal(w_enc.gethdwords(), words)
        w_enc.walletlock()

        self.log.info(
            "Random seed: sethdwords with no words makes 24 new words, and gethdwords returns them"
        )
        w_rand = node.get_wallet_rpc(
            node.createwallet(wallet_name="rand", blank=True)["name"]
        )
        w_rand.sethdwords()
        rand_words = w_rand.gethdwords()
        assert_equal(len(rand_words.split(" ")), 24)
        assert rand_words != words

        self.log.info(
            "Plaintext seed read back after a restart with no unlock; encryptwallet then locks it"
        )
        w_pt = node.get_wallet_rpc(
            node.createwallet(wallet_name="pt", blank=True)["name"]
        )
        w_pt.sethdwords(zero_case["mnemonic"])
        self.restart_node(0, extra_args=["-fallbackfee=0.0001"])
        w_pt = node.get_wallet_rpc(node.loadwallet("pt")["name"])
        assert_equal(w_pt.gethdwords(), zero_case["mnemonic"])
        w_pt.encryptwallet("correct horse battery")
        assert_raises_rpc_error(
            RPC_WALLET_UNLOCK_NEEDED, "walletpassphrase", w_pt.gethdwords
        )
        w_pt.walletpassphrase("correct horse battery", 600)
        assert_equal(w_pt.gethdwords(), zero_case["mnemonic"])
        w_pt.walletlock()

        self.log.info(
            "Damaged wallet database: an encrypted seed that does not decrypt makes gethdwords fail"
        )
        dmg = node.get_wallet_rpc(
            node.createwallet(
                wallet_name="dmg", blank=True, passphrase="correct horse battery"
            )["name"]
        )
        dmg.walletpassphrase("correct horse battery", 600)
        dmg.sethdwords(words)
        dmg.walletlock()
        self.stop_node(0)
        with closing(sqlite3.connect(node.wallets_path / "dmg" / "wallet.dat")) as db:
            # One encrypted seed record per ranged descriptor (receive and change): both are damaged.
            keys = find_keys(db, ENTROPY_CKEY_PREFIX, ENTROPY_CKEY_KEY_LEN)
            assert_equal(len(keys), 2)
            for key in keys:
                db.execute(
                    "UPDATE main SET value = ? WHERE key = ?", (b"\x01" * 5, key)
                )
            db.commit()
        self.start_node(0, extra_args=["-fallbackfee=0.0001"])
        dmg = node.get_wallet_rpc(node.loadwallet("dmg")["name"])
        dmg.walletpassphrase("correct horse battery", 600)
        assert_raises_rpc_error(
            RPC_WALLET_ERROR,
            "could not be read from the wallet database",
            dmg.gethdwords,
        )
        # The seed records do not decrypt, yet the wallet holds a seed: sethdwords refuses with the seed message, not with
        # the blank-wallet message (MNH-8.2).
        assert_raises_rpc_error(
            RPC_WALLET_ERROR,
            "This wallet already has seed words; sethdwords never replaces a seed",
            dmg.sethdwords,
            words,
        )
        dmg.walletlock()

        self.log.info(
            "Failed database writes: a refused seed write is an error, and no seed is stored"
        )
        node.createwallet(
            wallet_name="trg", blank=True, passphrase="correct horse battery"
        )
        self.refuse_write(
            "trg",
            ENTROPY_CKEY_PREFIX,
            ENTROPY_CKEY_KEY_LEN,
            words,
            "correct horse battery",
            RPC_WALLET_ERROR,
            "could not be written",
        )
        node.createwallet(wallet_name="tp", blank=True)
        self.refuse_write(
            "tp",
            ENTROPY_PREFIX,
            ENTROPY_KEY_LEN,
            words,
            None,
            RPC_WALLET_ERROR,
            "could not be written",
        )
        node.createwallet(wallet_name="dsc", blank=True)
        self.refuse_write(
            "dsc",
            DESCRIPTOR_PREFIX,
            DESCRIPTOR_KEY_LEN,
            words,
            None,
            RPC_WALLET_ERROR,
            "could not be written",
        )
        # The keypool's SLH cache is written by TopUpWithDB, which throws: the exception leaves sethdwords unchanged.
        node.createwallet(wallet_name="slh", blank=True)
        self.refuse_write(
            "slh",
            SLH_CACHE_PREFIX,
            SLH_CACHE_KEY_LEN,
            words,
            None,
            RPC_MISC_ERROR,
            "writing cache items failed",
        )

    def refuse_write(self, name, prefix, key_len, words, passphrase, code, message):
        """Inserts of one record type are refused while sethdwords runs: the call fails with its error and leaves nothing
        behind. The wallet stores no seed and no descriptor in memory or on disk, reloads clean, and stores the seed when
        sethdwords runs again."""
        node = self.nodes[0]
        db_path = node.wallets_path / name / "wallet.dat"
        self.stop_node(0)
        with closing(sqlite3.connect(db_path)) as db:
            db.execute(
                "CREATE TRIGGER refuse_write BEFORE INSERT ON main "
                f"WHEN length(NEW.key) = {key_len} "
                f"AND CAST(substr(NEW.key, 2, {len(prefix)}) AS TEXT) = '{prefix.decode()}' "
                "BEGIN SELECT RAISE(ABORT, 'write refused'); END"
            )
            db.commit()
        self.start_node(0, extra_args=["-fallbackfee=0.0001"])
        wallet = node.get_wallet_rpc(node.loadwallet(name)["name"])
        if passphrase:
            wallet.walletpassphrase(passphrase, 600)
        assert_raises_rpc_error(code, message, wallet.sethdwords, words)
        self.check_nothing_stored(wallet)
        self.stop_node(0)
        with closing(sqlite3.connect(db_path)) as db:
            db.execute("DROP TRIGGER refuse_write")
            assert_equal(find_prefix(db, DESCRIPTOR_PREFIX), [])
            db.commit()
        self.check_reload_and_retry(name, passphrase, words)

    def check_nothing_stored(self, wallet):
        """After a refused sethdwords: no seed and no descriptor is held by the wallet."""
        assert_raises_rpc_error(
            RPC_WALLET_ERROR, "has no seed words", wallet.gethdwords
        )
        assert_equal(wallet.listdescriptors()["descriptors"], [])

    def check_reload_and_retry(self, name, passphrase, words):
        """The wallet loads clean after the refusal, and the same words store the seed when sethdwords runs again."""
        self.start_node(0, extra_args=["-fallbackfee=0.0001"])
        wallet = self.nodes[0].get_wallet_rpc(self.nodes[0].loadwallet(name)["name"])
        if passphrase:
            wallet.walletpassphrase(passphrase, 600)
        self.check_nothing_stored(wallet)
        wallet.sethdwords(words)
        assert_equal(wallet.gethdwords(), " ".join(words.split()))
        self.stop_node(0)
        self.start_node(0, extra_args=["-fallbackfee=0.0001"])


def find_keys(db, prefix, length):
    """The keys of one record type of a wallet database: a serialized string prefix and a 32-byte id, both matched."""
    return [
        key
        for (key,) in db.execute("SELECT key FROM main")
        if len(key) == length and key[1 : 1 + len(prefix)] == prefix
    ]


def find_prefix(db, prefix):
    """The keys of every record whose serialized name starts with prefix, whatever its length."""
    return [
        key
        for (key,) in db.execute("SELECT key FROM main")
        if key[1 : 1 + len(prefix)] == prefix
    ]


if __name__ == "__main__":
    MnhSethdwordsTest(__file__).main()

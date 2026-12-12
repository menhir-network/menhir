#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Private ranged slh import on mnhregtest (ADR 0015 item 6, spec item 4).

importdescriptors takes the MASTER of a ranged private descriptor and derives the vector addresses 0-99 from it. A
payment to address 57 is seen and spent by the importing wallet, a second node that imports the same descriptor sees the
same balance, a wallet restored from other words owns none of that output and cannot sign its spend, and a restart keeps
the addresses and the balance. A refused import says why: a public key, an unhardened step, a truncated or malformed
MASTER, a MASTER of another chain, a locked wallet. The MASTER is stored encrypted in an encrypted wallet. A refused
write of the import, of its descriptor record or of its seed record, stores none of it.
"""

import hashlib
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

RPC_WALLET_ERROR = -4
RPC_WALLET_UNLOCK_NEEDED = -13
VECTORS = "src/test/data/mnh_hd_vectors.json"
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
WALLET_DB_PREFIXES = ("wallet.dat", "wallet.sqlite")
NO_WORDS = "Error: This wallet has no HD words: its seed was imported as a descriptor"
OTHER_CHAIN = "Cannot import a ranged slh() whose MASTER is for another chain: its version is not this chain's"
NOT_EXPANDABLE = "Cannot expand descriptor. Probably because of hardened derivations without private keys provided"
WATCH_ONLY_MASTER = "private keys are disabled"
SEED_NOT_WRITTEN = (
    "Error: The seed of this descriptor could not be written to the wallet database"
)
DESCRIPTOR_NOT_WRITTEN = (
    "The seed descriptor could not be written to the wallet database"
)


def b58encode(data):
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = BASE58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + out


def b58decode(text):
    n = 0
    for ch in text:
        n = n * 58 + BASE58.index(ch)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(text) - len(text.lstrip("1"))) + body


def refuse_inserts(db_path, trigger, record, tail=32):
    """Refuses every insert of one wallet record whose key ends in `tail` bytes, as a failing disk write does."""
    with closing(sqlite3.connect(db_path)) as db:
        db.execute(
            f"CREATE TRIGGER {trigger} BEFORE INSERT ON main "
            f"WHEN length(NEW.key) = {1 + len(record) + tail} "
            f"AND CAST(substr(NEW.key, 2, {len(record)}) AS TEXT) = '{record}' "
            "BEGIN SELECT RAISE(ABORT, 'write refused'); END"
        )
        db.commit()


def allow_inserts(db_path, trigger):
    with closing(sqlite3.connect(db_path)) as db:
        db.execute(f"DROP TRIGGER {trigger}")
        db.commit()


def checksum(payload):
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]


def base58check(payload):
    return b58encode(payload + checksum(payload))


def unbase58check(text):
    raw = b58decode(text)
    assert_equal(raw[-4:], checksum(raw[:-4]))
    return raw[:-4]


class MnhRangedImportTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-fallbackfee=0.0001"], ["-fallbackfee=0.0001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def scan_wallet_files(self, needle, wallet_dir):
        """The files of the datadir that hold needle, and whether any of them is a wallet database of wallet_dir."""
        hits = []
        for path in Path(get_datadir_path(self.options.tmpdir, 0)).rglob("*"):
            if path.is_file() and needle in path.read_bytes():
                hits.append(path)
        return [
            p
            for p in hits
            if p.parent.name == wallet_dir and p.name.startswith(WALLET_DB_PREFIXES)
        ]

    def run_test(self):
        node, other = self.nodes
        vectors = json.loads(
            (Path(self.config["environment"]["SRCDIR"]) / VECTORS).read_text()
        )
        vector = vectors["receive_mnhregtest"]
        first20 = vector["first20"]
        master = vectors["masters"]["random"]["master_test"]
        identity = vectors["masters"]["random"]["identity_test"]
        master_main = vectors["masters"]["zero"]["master_main"]
        zero_words = next(c for c in vectors["cases"] if c["entropy"] == "00" * 32)[
            "mnemonic"
        ]
        desc = descsum_create(f"mr(slh({master}/1024h/1h/0h/0h/*h))")
        request = {"desc": desc, "timestamp": "now", "range": [0, 99]}

        self.log.info(
            "Import: the MASTER gives the vector addresses 0-99, and the wallet owns them"
        )
        imp = node.get_wallet_rpc(
            node.createwallet(wallet_name="imp", blank=True)["name"]
        )
        result = imp.importdescriptors([request])
        assert_equal(result[0]["success"], True)
        addresses = node.deriveaddresses(desc, [0, 99])
        assert_equal(len(addresses), 100)
        assert_equal(addresses[:20], first20)
        for address in addresses:
            assert imp.getaddressinfo(address)["ismine"], address
        address57 = addresses[57]
        assert_equal(imp.listdescriptors()["descriptors"][0]["range"], [0, 99])
        assert_raises_rpc_error(RPC_WALLET_ERROR, NO_WORDS, imp.gethdwords)

        self.log.info("Funds: a payment to address 57 is seen and spent by the wallet")
        self.generatetoaddress(node, 101, first20[0])
        imp.send(
            outputs=[{address57: 5}],
            options={"change_address": first20[0], "fee_rate": 5},
        )
        self.generatetoaddress(node, 1, first20[0])
        utxo57 = next(u for u in imp.listunspent() if u["address"] == address57)
        assert_equal(utxo57["amount"], 5)
        balance = imp.getbalance()
        assert balance > 0

        self.log.info(
            "Ownership: a wallet restored from other words owns none of it and cannot sign its spend"
        )
        w_other = node.get_wallet_rpc(
            node.createwallet(wallet_name="other", blank=True)["name"]
        )
        w_other.sethdwords(zero_words)
        assert not w_other.getaddressinfo(address57)["ismine"]
        raw = node.createrawtransaction(
            [{"txid": utxo57["txid"], "vout": utxo57["vout"]}], [{first20[0]: 4}]
        )
        prevtx = {
            "txid": utxo57["txid"],
            "vout": utxo57["vout"],
            "scriptPubKey": utxo57["scriptPubKey"],
            "amount": utxo57["amount"],
        }
        foreign = w_other.signrawtransactionwithwallet(raw, [prevtx])
        assert not foreign["complete"]
        assert not node.testmempoolaccept([foreign["hex"]])[0]["allowed"]

        self.log.info("Spend: the wallet spends the output of address 57")
        imp.send(
            outputs=[{first20[0]: 4}],
            options={
                "inputs": [{"txid": utxo57["txid"], "vout": utxo57["vout"]}],
                "add_inputs": False,
                "change_address": first20[0],
                "fee_rate": 5,
            },
        )
        self.generatetoaddress(node, 1, first20[0])
        assert all(u["address"] != address57 for u in imp.listunspent())
        balance = imp.getbalance()

        self.log.info("Second node: the same descriptor gives the same balance")
        self.connect_nodes(0, 1)
        self.sync_all()
        oth = other.get_wallet_rpc(
            other.createwallet(wallet_name="imp2", blank=True)["name"]
        )
        result = oth.importdescriptors(
            [{"desc": desc, "timestamp": 0, "range": [0, 99]}]
        )
        assert_equal(result[0]["success"], True)
        assert_equal(oth.getbalance(), balance)
        assert_equal(oth.getbalance(), imp.getbalance())

        self.log.info("Refusals: each says why, and none leaves a descriptor behind")
        ref = node.get_wallet_rpc(
            node.createwallet(wallet_name="ref", blank=True)["name"]
        )

        def refused(text, message, ranged=True):
            req = {"desc": descsum_create(text), "timestamp": "now"}
            if ranged:
                req["range"] = [0, 99]
            result = ref.importdescriptors([req])
            assert_equal(result[0]["success"], False)
            assert message in result[0]["error"]["message"], result[0]["error"][
                "message"
            ]

        refused(f"mr(slh({identity}/1024h/1h/0h/0h/*h))", NOT_EXPANDABLE)
        refused(f"mr(slh({master}/1024h/1h/0h/0/*h))", "unhardened")
        refused(f"mr(slh({master}/1024h/1h/0h/0/*))", "unhardened")
        refused(f"mr(slh({'0' + master[1:]}/1024h/1h/0h/0h/*h))", "Base58")
        refused(
            f"mr(slh({master[:-1] + ('2' if master[-1] != '2' else '3')}/1024h/1h/0h/0h/*h))",
            "checksum",
        )
        short = base58check(unbase58check(master)[:-1])
        refused(f"mr(slh({short}/1024h/1h/0h/0h/*h))", "payload")
        refused(f"mr(slh({master_main}/1024h/1h/0h/0h/*h))", OTHER_CHAIN)
        assert_equal(ref.listdescriptors()["descriptors"], [])

        self.log.info(
            "Locked: the import waits for the unlock, and an encrypted wallet keeps the MASTER encrypted"
        )
        enc = node.get_wallet_rpc(
            node.createwallet(
                wallet_name="enc", blank=True, passphrase="correct horse battery"
            )["name"]
        )
        assert_raises_rpc_error(
            RPC_WALLET_UNLOCK_NEEDED,
            "walletpassphrase",
            enc.importdescriptors,
            [request],
        )
        enc.walletpassphrase("correct horse battery", 600)
        assert_equal(enc.importdescriptors([request])[0]["success"], True)
        assert_equal(enc.getaddressinfo(address57)["ismine"], True)
        enc.walletlock()
        assert_raises_rpc_error(
            RPC_WALLET_UNLOCK_NEEDED, "walletpassphrase", enc.gethdwords
        )
        master_kc = unbase58check(master)[4:]
        assert self.scan_wallet_files(master_kc, "enc") == [], (
            "the MASTER is stored in the clear in an encrypted wallet"
        )
        # Positive control: the unencrypted wallet holds the same bytes, so the scan above can find them.
        assert self.scan_wallet_files(master_kc, "imp") != []

        self.log.info(
            "Restart: the imported wallet lists the same addresses 0-99 and the same balance"
        )
        self.restart_node(0, extra_args=["-fallbackfee=0.0001"])
        imp = node.get_wallet_rpc(node.loadwallet("imp")["name"])
        assert_equal(imp.getbalance(), balance)
        for address in node.deriveaddresses(desc, [0, 99]):
            assert imp.getaddressinfo(address)["ismine"], address
        assert_raises_rpc_error(RPC_WALLET_ERROR, NO_WORDS, imp.gethdwords)
        # A wallet that holds only an imported MASTER has no words: sethdwords says it is not blank (MNH-73).
        assert_raises_rpc_error(
            RPC_WALLET_ERROR, "needs a blank wallet", imp.sethdwords, zero_words
        )

        self.check_atomic_import(node, desc, request, first20)
        self.check_keypool_import(node, desc, request, first20)
        self.check_watch_only(node, identity, request)

    def check_atomic_import(self, node, desc, request, first20):
        """The descriptor, its seed and its keypool are one transaction: a refused write stores none of the import."""
        args = ["-fallbackfee=0.0001"]

        self.log.info(
            "Atomic: a refused seed record fails the import and leaves no descriptor behind"
        )
        node.createwallet(wallet_name="atom", blank=True)
        seed_db = node.wallets_path / "atom" / "wallet.dat"
        self.stop_node(0)
        refuse_inserts(seed_db, "refuse_seed", "walletdescriptorslhentropy")
        self.start_node(0, extra_args=args)
        atom = node.get_wallet_rpc(node.loadwallet("atom")["name"])
        result = atom.importdescriptors([request])
        assert_equal(result[0]["success"], False)
        assert_equal(result[0]["error"]["message"], SEED_NOT_WRITTEN)
        assert_equal(atom.listdescriptors()["descriptors"], [])

        self.log.info(
            "Atomic: after a restart the wallet loads, and the same import derives the vector addresses"
        )
        self.stop_node(0)
        allow_inserts(seed_db, "refuse_seed")
        self.start_node(0, extra_args=args)
        atom = node.get_wallet_rpc(node.loadwallet("atom")["name"])
        assert_equal(atom.importdescriptors([request])[0]["success"], True)
        addresses = node.deriveaddresses(desc, [0, 99])
        assert_equal(addresses[:20], first20)
        for address in addresses:
            assert atom.getaddressinfo(address)["ismine"], address
        assert_equal(len(atom.listdescriptors()["descriptors"]), 1)

        self.log.info(
            "Atomic: a refused descriptor record leaves nothing behind either"
        )
        node.createwallet(wallet_name="atom2", blank=True)
        record_db = node.wallets_path / "atom2" / "wallet.dat"
        self.stop_node(0)
        refuse_inserts(record_db, "refuse_record", "walletdescriptor")
        self.start_node(0, extra_args=args)
        atom2 = node.get_wallet_rpc(node.loadwallet("atom2")["name"])
        result = atom2.importdescriptors([request])
        assert_equal(result[0]["success"], False)
        message = result[0]["error"]["message"]
        assert DESCRIPTOR_NOT_WRITTEN in message, message
        assert_equal(atom2.listdescriptors()["descriptors"], [])
        self.stop_node(0)
        allow_inserts(record_db, "refuse_record")
        self.start_node(0, extra_args=args)

    def check_keypool_import(self, node, desc, request, first20):
        """A refused write of the keypool cache throws instead of returning false: the entry still ends with the structured error."""
        args = ["-fallbackfee=0.0001"]

        self.log.info(
            "Keypool: a refused keypool cache write fails the entry with the structured error, and leaves no descriptor behind"
        )
        node.createwallet(wallet_name="keypool", blank=True)
        cache_db = node.wallets_path / "keypool" / "wallet.dat"
        self.stop_node(0)
        refuse_inserts(cache_db, "refuse_cache", "walletdescriptorslhcache", tail=36)
        self.start_node(0, extra_args=args)
        kp = node.get_wallet_rpc(node.loadwallet("keypool")["name"])
        result = kp.importdescriptors([request])
        assert_equal(result[0]["success"], False)
        assert_equal(result[0]["error"]["message"], SEED_NOT_WRITTEN)
        assert_equal(kp.listdescriptors()["descriptors"], [])

        self.log.info(
            "Keypool: after a restart the wallet loads, and the same import derives the vector addresses"
        )
        self.stop_node(0)
        self.start_node(0, extra_args=args)
        kp = node.get_wallet_rpc(node.loadwallet("keypool")["name"])
        assert_equal(kp.listdescriptors()["descriptors"], [])
        self.stop_node(0)
        allow_inserts(cache_db, "refuse_cache")
        self.start_node(0, extra_args=args)
        kp = node.get_wallet_rpc(node.loadwallet("keypool")["name"])
        assert_equal(kp.importdescriptors([request])[0]["success"], True)
        addresses = node.deriveaddresses(desc, [0, 99])
        assert_equal(addresses[:20], first20)
        for address in addresses:
            assert kp.getaddressinfo(address)["ismine"], address
        assert_equal(len(kp.listdescriptors()["descriptors"]), 1)

    def check_watch_only(self, node, identity, request):
        """A MASTER is refused in a wallet with private keys disabled, before any write; the node stays up (-r4)."""
        self.log.info(
            "Watch-only: a public ranged slh() is refused as before, a MASTER is refused and the node stays up"
        )
        watch = node.get_wallet_rpc(
            node.createwallet(
                wallet_name="watch", disable_private_keys=True, blank=True
            )["name"]
        )
        public = descsum_create(f"mr(slh({identity}/1024h/1h/0h/0h/*h))")
        result = watch.importdescriptors(
            [{"desc": public, "timestamp": "now", "range": [0, 99]}]
        )
        assert_equal(result[0]["success"], False)
        assert NOT_EXPANDABLE in result[0]["error"]["message"], result[0]["error"][
            "message"
        ]
        result = watch.importdescriptors([request])
        assert_equal(result[0]["success"], False)
        assert WATCH_ONLY_MASTER in result[0]["error"]["message"], result[0]["error"][
            "message"
        ]
        node.getblockcount()  # the node answers: it did not abort
        assert_equal(watch.listdescriptors()["descriptors"], [])


if __name__ == "__main__":
    MnhRangedImportTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""PQ-only RPC refusal on mnhregtest, unchanged behaviour on upstream regtest.

Every refusal carries the exact code and the exact message of the contract; every
accepted call has its transaction outputs decoded and asserted to be P2MR or
OP_RETURN. The same calls on a second, upstream regtest node behave as v32.1.
"""

import hashlib
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.key import ECKey
from test_framework.messages import COIN, CTransaction, CTxOut
from test_framework.script import CScript
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import TestNode
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    get_datadir_path,
    initialize_datadir,
)

RPC_INVALID_ADDRESS_OR_KEY = -5
REFUSE = "Output is not payable on this chain (PQ-only outputs)"

P2WPKH_SCRIPT = bytes([0x00, 0x14]) + hashlib.sha256(b"MNH-49 p2wpkh").digest()[:20]
P2TR_SCRIPT = bytes([0x51, 0x20]) + hashlib.sha256(b"MNH-49 p2tr").digest()
# Legacy base58 addresses, valid on mnhregtest with its own versions (P2PKH 80, P2SH 83; MNH-15.1). They were the testnet
# addresses mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn and 2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc, which mnhregtest no longer decodes.
BASE58 = [
    "ZFLufE1k95zYrFoKZip1oxCJHvvLwDthSP",
    "aXDnBB6d47vq2C66h5m67tMdmacHUUS48n",
]
# The xpub of a fixed seed in mnhregtest's extended-key version 04 52 4e 50 (MNH-15.1). Regtest's version, 04 35 87 CF,
# gave tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B,
# which mnhregtest does not decode.
TPUB = "vDBQGc41Gg4BrJHfoARFdzmbfJPFDVKVcx3W8gRDXK4foaaJSN5m8azKg5ZGoiZUt5CpzYefZapHwK6tPDdGKKptPhxzCG9ufJntFDGZbD9x6GP"
# The same key material in regtest's versions (111, 196, 04 35 87 CF), for the upstream -regtest node only (MNH-15.1).
BASE58_REGTEST = [
    "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
    "2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc",
]
TPUB_REGTEST = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B"


def shake(label):
    return hashlib.shake_256(b"MNH-49 " + label.encode()).digest(72).hex()


def ec_pubkey(label):
    key = ECKey()
    key.set(hashlib.sha256(b"MNH-49 ec " + label.encode()).digest(), True)
    return key.get_pubkey().get_bytes().hex()


def is_pq(script_hex):
    """The two shapes IsPqOnlyOutput accepts, as bytes."""
    raw = bytes.fromhex(script_hex)
    return (len(raw) == 34 and raw[0] == 0x52 and raw[1] == 0x20) or (len(raw) > 0 and raw[0] == 0x6A)


class MnhPqOnlyRpcsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-fallbackfee=0.0001"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    # ------------------------------------------------------------------ helpers
    def refuse(self, label, fun, *args, **kwargs):
        """The call must fail with the exact code and the exact message."""
        try:
            fun(*args, **kwargs)
        except JSONRPCException as err:
            assert_equal(err.error["code"], RPC_INVALID_ADDRESS_OR_KEY), label
            assert_equal(err.error["message"], REFUSE), label
            return
        raise AssertionError("%s: expected a refusal, the call succeeded" % label)

    def assert_pq_vout(self, label, vout):
        """Every output of the decoded transaction is P2MR or OP_RETURN."""
        assert vout, "%s: no outputs" % label
        for n, out in enumerate(vout):
            script = out["scriptPubKey"]["hex"]
            assert is_pq(script), "%s: output %d is %s" % (label, n, script)

    def assert_pq_hex(self, label, hex_tx):
        self.assert_pq_vout(label, self.nodes[0].decoderawtransaction(hex_tx)["vout"])

    def psbt_vout(self, psbt_b64):
        """The outputs of a PSBT as decodepsbt reports them for a transaction: the unsigned
        tx with PSBTv0, the per-output maps with PSBTv2 (the default, where decodepsbt has
        no tx to show)."""
        dec = self.nodes[0].decodepsbt(psbt_b64)
        if "tx" in dec:
            return dec["tx"]["vout"]
        vout = []
        for i, psbt_out in enumerate(dec.get("outputs", [])):
            script = psbt_out.get("script")
            assert script, (i, psbt_out)
            vout.append({"scriptPubKey": {"hex": script["hex"]}})
        return vout

    def assert_pq_wallet_tx(self, label, wallet, txid):
        self.assert_pq_hex(label, wallet.gettransaction(txid)["hex"])

    def key(self, label):
        return self.nodes[0].createslhdsakey(shake(label))

    def desc_with_secret(self, key):
        return "mr(slh(%s))" % key["seckey"]

    def import_desc(self, wallet, desc):
        info = self.nodes[0].getdescriptorinfo(desc)
        res = wallet.importdescriptors([{"desc": desc + "#" + info["checksum"], "timestamp": 0}])
        assert res[0]["success"], res

    def balance(self, wallet):
        return sum((Decimal(str(u["amount"])) for u in wallet.listunspent()), Decimal(0))

    def settle(self, node, p2mr_address):
        """Confirm everything pending, so the wallet's coins and listunspent agree."""
        self.sync_mempools()
        node.generatetoaddress(1, p2mr_address, called_by_framework=True)

    def ensure_funds(self, wallet, desc):
        if self.balance(wallet) == 0:
            self.nodes[0].generatetodescriptor(101, desc, called_by_framework=True)
        assert self.balance(wallet) > 0, self.balance(wallet)

    def raw_tx(self, script_hex, value=1 * COIN):
        """A one-output transaction built here, so no RPC refusal stands in the way.
        The script is a hex string (an address script from the node) or bytes (a
        module constant such as P2WPKH_SCRIPT)."""
        script = CScript(script_hex if isinstance(script_hex, (bytes, bytearray)) else bytes.fromhex(script_hex))
        tx = CTransaction()
        tx.vout = [CTxOut(value, script)]
        return tx.serialize().hex()

    def start_regtest_node(self):
        index = 1
        initialize_datadir(self.options.tmpdir, index, "regtest", self.disable_autoconnect)
        node = TestNode(
            index,
            get_datadir_path(self.options.tmpdir, index),
            chain="regtest",
            rpchost=None,
            timewait=self.rpc_timeout,
            timeout_factor=self.options.timeout_factor,
            binaries=self.get_binaries(),
            coverage_dir=self.options.coveragedir,
            cwd=self.options.tmpdir,
            extra_args=["-fallbackfee=0.0001"],
            uses_wallet=True,
        )
        node.start()
        node.wait_for_rpc_connection()
        node.createwallet("upstream")  # no default wallet is created automatically
        self.nodes.append(node)  # stopped by the framework at teardown
        return node

    # ------------------------------------------------------------------ tests
    def run_test(self):
        node = self.nodes[0]
        assert_equal(node.getblockchaininfo()["chain"], "mnhregtest")

        hrp = self.key("hrp")["address"].rsplit("1", 1)[0]
        p2mr = self.key("p2mr")
        p2mr_address = p2mr["address"]
        p2wpkh_address = encode_segwit_address(hrp, 0, hashlib.sha256(b"MNH-49 p2wpkh").digest()[:20])
        p2tr_address = encode_segwit_address(hrp, 1, hashlib.sha256(b"MNH-49 p2tr").digest())
        ec_pub = ec_pubkey("main")
        wpkh_ranged = node.getdescriptorinfo("wpkh(%s/0/*)" % TPUB)["descriptor"]
        tr_ranged = node.getdescriptorinfo("tr(%s/0/*)" % TPUB)["descriptor"]
        pkh_desc = node.getdescriptorinfo("pkh(%s)" % ec_pub)["descriptor"]
        wpkh_desc = node.getdescriptorinfo("wpkh(%s)" % ec_pub)["descriptor"]
        tr_desc = node.getdescriptorinfo("tr(%s)" % ec_pub)["descriptor"]
        mr_pub_desc = node.getdescriptorinfo(self.desc_with_secret(p2mr))["descriptor"]

        # The wallet fixture: an mr(slh()) descriptor imported with its secret, funded by
        # generatetodescriptor and matured (MNH-8.1).
        mine_desc = self.desc_with_secret(p2mr)
        fixture = node.createwallet("fixture")["name"]
        fw = node.get_wallet_rpc(fixture)
        self.import_desc(fw, mine_desc)
        other_key = self.key("other")
        other_desc = self.desc_with_secret(other_key)
        other_wallet = node.createwallet("other")["name"]
        ow = node.get_wallet_rpc(other_wallet)
        self.import_desc(ow, other_desc)
        node.generatetodescriptor(101, mine_desc, called_by_framework=True)
        assert_equal(len(fw.listunspent()), 1), fw.listunspent()

        self.log.info("change: an automatic change this chain cannot pay is refused, and nothing is sent")
        # The P2MR coins come from the external branch only; the internal branch is a ranged wpkh branch, the type the wallet
        # picks for change when no internal P2MR branch exists (TransactionChangeType). That change is not payable.
        chg = node.get_wallet_rpc(node.createwallet("chg", blank=True)["name"])
        self.import_desc(chg, mine_desc)
        chg_xprv = ExtendedPrivateKey.from_seed(hashlib.sha256(b"MNH-83 change").digest()).to_string(chain="mnhregtest")
        chg_internal = "wpkh(%s/1/*)" % chg_xprv
        chg_internal += "#" + node.getdescriptorinfo(chg_internal)["checksum"]
        res = chg.importdescriptors([{"desc": chg_internal, "active": True, "internal": True, "range": 100, "timestamp": 0}])
        assert res[0]["success"], res
        assert_raises_rpc_error(-5, "Output is not payable on this chain", chg.sendtoaddress,
                                self.key("chg payee")["address"], 1)

        self.log.info("change: a wallet with no change branch cannot make its change: -4, not -5")
        nochg = node.get_wallet_rpc(node.createwallet("nochg", blank=True)["name"])
        self.import_desc(nochg, mine_desc)
        nochg_raw = nochg.createrawtransaction([], {self.key("nochg payee")["address"]: 1})
        assert_raises_rpc_error(-4, "Transaction needs a change address, but we can't generate it.", nochg.fundrawtransaction, nochg_raw)

        self.log.info("validateaddress: EC addresses are not payable, a P2MR address is")
        for address in [p2wpkh_address, p2tr_address] + BASE58:
            info = node.validateaddress(address)
            assert_equal(info["isvalid"], False)
            assert_equal(info["error"], REFUSE)
        accepted = node.validateaddress(p2mr_address)
        assert_equal(accepted["isvalid"], True)
        assert_equal(accepted["address"], p2mr_address)

        self.log.info("createmultisig: refused for every address_type")
        for address_type in ("legacy", "p2sh-segwit", "bech32"):
            self.refuse("createmultisig %s" % address_type, node.createmultisig, 1, [ec_pub], address_type)
        # MNH-8.3: a P2MR multisig is refused with its own message, before any address is made.
        assert_raises_rpc_error(-5, "createmultisig cannot create p2mr multisig addresses",
                                node.createmultisig, 1, [ec_pub], "p2mr")

        self.log.info("deriveaddresses: wpkh/tr/pkh refused, mr(slh()) accepted")
        self.refuse("deriveaddresses wpkh", node.deriveaddresses, wpkh_ranged, [0, 2])
        self.refuse("deriveaddresses tr", node.deriveaddresses, tr_ranged, [0, 1])
        self.refuse("deriveaddresses pkh", node.deriveaddresses, pkh_desc)
        assert_equal(node.deriveaddresses(mr_pub_desc), [p2mr_address])

        self.log.info("getdescriptorinfo stays informational for both descriptor families")
        assert_equal(node.getdescriptorinfo(wpkh_ranged)["isrange"], True)
        assert_equal(node.getdescriptorinfo(self.desc_with_secret(p2mr))["hasprivatekeys"], True)

        self.log.info("getnewaddress and getrawchangeaddress: every wallet output type refused")
        for address_type in ("legacy", "p2sh-segwit", "bech32", "bech32m"):
            self.refuse("getnewaddress %s" % address_type, fw.getnewaddress, "", address_type)
            self.refuse("getrawchangeaddress %s" % address_type, fw.getrawchangeaddress, address_type)

        self.log.info("createrawtransaction and createpsbt: EC output refused, P2MR and data accepted")
        for address in [p2wpkh_address, p2tr_address] + BASE58:
            self.refuse("createrawtransaction %s" % address[:8], node.createrawtransaction, [], [{address: 1}])
            self.refuse("createpsbt %s" % address[:8], node.createpsbt, [], [{address: 1}])
        for outputs in ([{p2mr_address: 1}], [{"data": "6d656e686972"}], [{p2mr_address: 1}, {"data": "6d656e"}]):
            self.assert_pq_hex("createrawtransaction", node.createrawtransaction([], outputs))
            self.assert_pq_vout("createpsbt", self.psbt_vout(node.createpsbt([], outputs)))

        self.log.info("send, sendmany, walletcreatefundedpsbt, sendall: an EC recipient is refused")
        self.refuse("send", fw.send, outputs=[{p2wpkh_address: 1}])
        self.refuse("send mixed", fw.send, outputs=[{p2mr_address: 1}, {p2wpkh_address: 1}])
        self.refuse("sendtoaddress", fw.sendtoaddress, p2wpkh_address, 1)
        self.refuse("sendmany", fw.sendmany, "", {p2wpkh_address: 1})
        self.refuse("sendmany mixed", fw.sendmany, "", {p2mr_address: 1, p2wpkh_address: 1})
        self.refuse("walletcreatefundedpsbt", fw.walletcreatefundedpsbt, [], [{p2wpkh_address: 1}])
        self.refuse("sendall", fw.sendall, [p2wpkh_address])
        self.refuse("sendall mixed", fw.sendall, [p2mr_address, p2wpkh_address])
        # A spend of the whole balance creates no change, so the recipient check is the only
        # guard that can refuse these two: the automatic-change guard never runs for them.
        whole = str(self.balance(fw))
        self.refuse("sendtoaddress EC recipient, no change", fw.sendtoaddress, p2wpkh_address,
                    whole, subtractfeefromamount=True)
        self.refuse("sendmany EC recipient, no change", fw.sendmany, "",
                    {p2wpkh_address: whole}, subtractfeefrom=[p2wpkh_address])
        # A refused wallet call broadcasts nothing.
        assert_equal(node.getrawmempool(), [])

        self.log.info("wallet change: an explicit EC change_address is refused")
        self.refuse("send explicit EC change", fw.send, outputs=[{p2mr_address: 1}],
                    options={"change_address": p2wpkh_address})
        self.refuse("walletcreatefundedpsbt explicit EC change", fw.walletcreatefundedpsbt,
                    [], [{p2mr_address: 1}], None, {"change_address": p2wpkh_address})
        self.refuse("fundrawtransaction explicit EC change", fw.fundrawtransaction,
                    self.raw_tx(p2mr["scriptPubKey"]), {"change_address": p2wpkh_address})
        self.refuse("fundrawtransaction EC output", fw.fundrawtransaction, self.raw_tx(P2WPKH_SCRIPT))
        self.refuse("fundrawtransaction P2TR output", fw.fundrawtransaction, self.raw_tx(P2TR_SCRIPT))
        assert_equal(node.getrawmempool(), [])

        self.log.info("generation RPCs: refused before any mining work, the height does not move")
        height = node.getblockcount()
        for label, address in (("legacy", p2wpkh_address), ("bech32m", p2tr_address),
                               ("base58 P2PKH", BASE58[0]), ("base58 P2SH", BASE58[1])):
            self.refuse("generatetoaddress %s" % label, node.generatetoaddress, 1, address,
                        called_by_framework=True)
        self.refuse("generatetodescriptor wpkh", node.generatetodescriptor, 1, wpkh_desc,
                    called_by_framework=True)
        self.refuse("generatetodescriptor tr", node.generatetodescriptor, 1, tr_desc,
                    called_by_framework=True)
        self.refuse("generateblock EC", node.generateblock, p2wpkh_address, [],
                    called_by_framework=True)
        assert_equal(node.getblockcount(), height)
        assert_equal(node.getrawmempool(), [])

        self.log.info("accepted calls: generation to P2MR, every coinbase output payable")
        assert_equal(len(node.generatetoaddress(1, p2mr_address, called_by_framework=True)), 1)
        assert_equal(len(node.generatetodescriptor(1, mr_pub_desc, called_by_framework=True)), 1)
        block = node.generateblock(p2mr_address, [], called_by_framework=True)
        coinbase = node.getblock(block["hash"], 2)["tx"][0]["vout"]
        self.assert_pq_vout("generateblock coinbase", coinbase)
        assert_equal(node.getblockcount(), height + 3)

        self.log.info("accepted: a send with an explicit P2MR change_address")
        sent = fw.send(outputs=[{other_key["address"]: 1}], options={"change_address": p2mr_address, "fee_rate": 5})
        assert sent["complete"], sent
        self.assert_pq_wallet_tx("send", fw, sent["txid"])

        self.log.info("bumpfee and psbtbumpfee build outputs too, so they are guarded")
        self.refuse("bumpfee EC outputs", fw.bumpfee, sent["txid"], {"outputs": [{p2wpkh_address: 1}]})
        self.refuse("psbtbumpfee EC outputs", fw.psbtbumpfee, sent["txid"], {"outputs": [{p2wpkh_address: 1}]})
        # The new-output check of the RPC runs before the bump is built, so an EC output is
        # refused there (MNH-49). A P2MR output or no new output at all reaches the bump, and its
        # automatic change decides: before MNH-8.3 the wallet's change defaulted to bech32m and
        # every bump died with REFUSE (measured: refused script 0x51 0x20 …), which is what this
        # block asserted then. MNH-8.3's own item 1 makes LoadWalletArgs default the type to P2MR
        # and TransactionChangeType pick the P2MR branch, so the change is payable and these
        # calls are accepted; what stays under the pqonly rule is that every output they build
        # (added output, change) is P2MR or OP_RETURN.
        self.refuse("bumpfee to an EC output", fw.bumpfee, sent["txid"], {"outputs": [{p2wpkh_address: 1}]})
        self.refuse("psbtbumpfee to an EC output", fw.psbtbumpfee, sent["txid"], {"outputs": [{p2wpkh_address: 1}]})
        bumped = fw.bumpfee(sent["txid"], {"outputs": [{p2mr_address: 1}]})
        self.assert_pq_wallet_tx("bumpfee to a P2MR output", fw, bumped["txid"])
        psbtbumped = fw.psbtbumpfee(bumped["txid"], {"outputs": [{p2mr_address: 1}]})
        self.assert_pq_vout("psbtbumpfee to a P2MR output", self.psbt_vout(psbtbumped["psbt"]))
        bumped2 = fw.bumpfee(bumped["txid"])
        self.assert_pq_wallet_tx("bumpfee without new outputs", fw, bumped2["txid"])
        psbtbumped2 = fw.psbtbumpfee(bumped2["txid"])
        self.assert_pq_vout("psbtbumpfee without new outputs", self.psbt_vout(psbtbumped2["psbt"]))
        self.settle(node, p2mr_address)

        self.log.info("accepted: wallet funding with an explicit P2MR change_address")
        psbt = fw.walletcreatefundedpsbt([], [{other_key["address"]: 1}], None,
                                         {"change_address": p2mr_address, "fee_rate": 5})
        self.assert_pq_vout("walletcreatefundedpsbt", self.psbt_vout(psbt["psbt"]))
        raw = self.raw_tx(p2mr["scriptPubKey"], 5000000)
        funded = fw.fundrawtransaction(raw, {"change_address": p2mr_address, "fee_rate": 5})
        self.assert_pq_hex("fundrawtransaction", funded["hex"])

        self.log.info("wallet change: an automatic change output is P2MR now, so it is accepted")
        # Up to MNH-8.2 the wallet's automatic change fell through to bech32m, an EC type this
        # chain does not pay, so all five calls below were refused with REFUSE and a wallet on
        # mnhregtest could only ever send with an explicit change_address — this block asserted
        # that refusal. MNH-8.3 (its item 1: LoadWalletArgs defaults the type to P2MR,
        # TransactionChangeType picks the P2MR branch) removes the reason: the automatic change
        # is payable now, so the calls are accepted and the pqonly rule is asserted on what they
        # build — every output of each transaction is P2MR (the recipient addresses here are
        # P2MR keys too).
        out = fw.send(outputs=[{other_key["address"]: 1}])
        assert out["complete"], out
        self.assert_pq_wallet_tx("send automatic change", fw, out["txid"])
        txid = fw.sendtoaddress(other_key["address"], 1)
        self.assert_pq_wallet_tx("sendtoaddress automatic change", fw, txid)
        txid = fw.sendmany("", {other_key["address"]: 1})
        self.assert_pq_wallet_tx("sendmany automatic change", fw, txid)
        psbt = fw.walletcreatefundedpsbt([], [{other_key["address"]: 1}])
        self.assert_pq_vout("walletcreatefundedpsbt automatic change", self.psbt_vout(psbt["psbt"]))
        funded = fw.fundrawtransaction(self.raw_tx(p2mr["scriptPubKey"]))
        self.assert_pq_hex("fundrawtransaction automatic change", funded["hex"])
        # The three sends above broadcast; mine them so the ownership matrix starts from a
        # settled chain (the original block asserted an empty mempool because nothing could send).
        self.settle(node, p2mr_address)

        self.log.info("ownership matrix: the rule is about the output type, not ownership")
        for label, destination in (("own", p2mr_address), ("other", other_key["address"])):
            out = fw.send(outputs=[{destination: 0.5}],
                          options={"change_address": p2mr_address, "fee_rate": 5})
            assert out["complete"], (label, out)
            self.assert_pq_wallet_tx("send to %s" % label, fw, out["txid"])

        self.log.info("ownership matrix: sendtoaddress to the wallet's own and to another wallet's address")
        for label, destination in (("own", p2mr_address), ("other", other_key["address"])):
            self.settle(node, p2mr_address)
            self.ensure_funds(fw, mine_desc)
            total = self.balance(fw)
            txid = fw.sendtoaddress(destination, str(total), subtractfeefromamount=True)
            self.assert_pq_wallet_tx("sendtoaddress to %s" % label, fw, txid)

        self.log.info("sendmany and send to a P2MR recipient: a spend with no change")
        self.settle(node, p2mr_address)
        self.ensure_funds(fw, mine_desc)
        destination = other_key["address"]
        txid = fw.sendmany("", {destination: str(self.balance(fw))}, subtractfeefrom=[destination])
        self.assert_pq_wallet_tx("sendmany", fw, txid)
        self.settle(node, p2mr_address)
        self.ensure_funds(fw, mine_desc)
        total = self.balance(fw)
        out = fw.send(outputs=[{destination: str(total)}],
                      options={"subtract_fee_from_outputs": [0], "fee_rate": 5})
        assert out["complete"], out
        self.assert_pq_wallet_tx("send with no change", fw, out["txid"])

        self.log.info("sendall to a P2MR recipient: no change output at all")
        self.settle(node, p2mr_address)
        self.ensure_funds(fw, mine_desc)
        out = fw.sendall([p2mr_address], fee_rate=5)
        assert out["complete"], out
        self.assert_pq_wallet_tx("sendall", fw, out["txid"])
        self.settle(node, p2mr_address)

        self.log.info("upstream regtest keeps v32.1 behaviour for the same calls")
        self.upstream_regtest(wpkh_desc, tr_desc, pkh_desc, ec_pub)

    def upstream_regtest(self, wpkh_desc, tr_desc, pkh_desc, ec_pub):
        node = self.start_regtest_node()
        p2wpkh_address = encode_segwit_address("bcrt", 0, hashlib.sha256(b"MNH-49 p2wpkh").digest()[:20])
        p2tr_address = encode_segwit_address("bcrt", 1, hashlib.sha256(b"MNH-49 p2tr").digest())
        ec_addresses = [p2wpkh_address, p2tr_address] + BASE58_REGTEST

        for address in ec_addresses:
            assert node.validateaddress(address)["isvalid"], address
        assert_equal(node.createmultisig(1, [ec_pub], "bech32")["address"][:4], "bcrt")
        for address_type in ("legacy", "p2sh-segwit", "bech32"):
            assert node.createmultisig(1, [ec_pub], address_type)["address"], address_type
        assert_equal(len(node.deriveaddresses(wpkh_desc)), 1)
        assert_equal(len(node.deriveaddresses(tr_desc)), 1)
        assert_equal(len(node.deriveaddresses(pkh_desc)), 1)
        assert node.getdescriptorinfo("wpkh(%s/0/*)" % TPUB_REGTEST)["isrange"]
        for address_type in ("legacy", "p2sh-segwit", "bech32", "bech32m"):
            assert node.getnewaddress("", address_type), address_type
        assert node.getrawchangeaddress("bech32")
        assert node.createrawtransaction([], [{p2wpkh_address: 1}])
        assert node.createpsbt([], [{p2wpkh_address: 1}])
        # MNH-47: upstream -regtest refuses the P2MR key RPC before any key is made, so there is no P2MR output to pay here.
        assert_raises_rpc_error(-32600, "P2MR is not active on this chain", node.createslhdsakey, shake("reg"))
        assert node.createpsbt([], [{"data": "6d656e"}])

        for address in ec_addresses:
            assert_equal(len(node.generatetoaddress(1, address, called_by_framework=True)), 1)
        assert_equal(len(node.generatetodescriptor(1, wpkh_desc, called_by_framework=True)), 1)
        assert node.generateblock(p2wpkh_address, [], called_by_framework=True)["hash"]

        change = node.getnewaddress()
        # Several mature coinbases, not just one: some of the calls below send their change
        # to an address outside the wallet, and one 50 BTC coin is drained by them.
        node.generatetoaddress(110, change, called_by_framework=True)
        assert node.listunspent()
        for address in ec_addresses:
            assert node.sendtoaddress(address, "1", fee_rate=5)
        assert node.sendmany("", {p2wpkh_address: "1"}, fee_rate=5)
        sent = node.send(outputs=[{p2wpkh_address: 1}], options={"fee_rate": 5})
        assert sent["complete"], sent
        assert node.send(outputs=[{p2wpkh_address: 1}], options={"change_address": p2tr_address, "fee_rate": 5})["complete"]
        psbt = node.walletcreatefundedpsbt([], [{p2wpkh_address: 1}], None, {"change_address": p2tr_address, "fee_rate": 5})
        assert psbt["psbt"]
        assert node.fundrawtransaction(self.raw_tx(P2WPKH_SCRIPT, 1000000), {"change_address": p2tr_address, "fee_rate": 5})["changepos"] >= -1
        assert node.fundrawtransaction(self.raw_tx(P2WPKH_SCRIPT, 1000000), {"fee_rate": 5})["changepos"] >= -1

        # The MNH-49 guards are no-ops on a chain without pq_only_outputs.
        bumped = node.bumpfee(sent["txid"], {"outputs": [{p2wpkh_address: 0.5}]})
        assert bumped["txid"], bumped
        assert node.gettransaction(bumped["txid"])["hex"]
        psbtbumped = node.psbtbumpfee(bumped["txid"], {"outputs": [{p2wpkh_address: 0.5}]})
        assert psbtbumped["psbt"]

        sent_all = node.sendall([p2wpkh_address], fee_rate=5)
        assert sent_all["complete"], sent_all


if __name__ == "__main__":
    MnhPqOnlyRpcsTest(__file__).main()

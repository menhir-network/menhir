#!/usr/bin/env python3
"""Atomic swap of MNH for BTC between two chains that never see each other's blocks.

Node 0 is upstream regtest ("Bitcoin"), node 1 is mnhregtest ("Menhir"); they are not connected.

Each swap has two HTLCs with the same hashlock and different timeouts. The holder locks first on the chain with the
later timeout; the other party locks on the other chain with the earlier one. The holder claims the early chain, which
reveals the preimage in its witness; the other party reads it there and claims the late chain.

Roles are fixed: Alice funds and refunds MNH (claim key Bob), Bob funds and refunds BTC (claim key Alice).

Menhir HTLC: two-leaf P2MR tree. Its leaves are signed by signp2mrleaf.
Bitcoin HTLC: P2WSH of andor(pk(C), sha256(H), and_v(v:pk(R), after(T))), signed with ECDSA in Python.

Every rejection is asserted with the literal of its error.
"""

import hashlib

from test_framework.key import ECKey
from test_framework.messages import (
    SEQUENCE_FINAL,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    tx_from_hex,
)
from test_framework.script import (
    SIGHASH_ALL,
    CScript,
    OP_0,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_CODESEPARATOR,
    OP_DROP,
    OP_DUP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_HASH160,
    OP_NOTIF,
    OP_SHA256,
    OP_SIZE,
    SegwitV0SignatureHash,
    hash160,
)
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import TestNode
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    get_datadir_path,
    initialize_datadir,
)

BITCOIN, MENHIR = 0, 1
CHAINS = {BITCOIN: "regtest", MENHIR: "mnhregtest"}
ALICE, BOB = "alice", "bob"
SLH = "slh:"
SATS = 100_000_000
FEE = 100_000  # satoshis paid by every spend below
MATURE_BLOCKS = 150  # coinbases of heights 1..50 are spendable after this
COINBASE_MATURITY = 100
LONG, SHORT = 60, 30  # blocks from the tip to the later and to the earlier timeout
NON_FINAL = 0xFFFFFFFE  # nSequence that enables nLockTime
LEAF_VER = 0xC0
CONTROL_BASE = bytes([LEAF_VER | 1])  # control block of a leaf; the sibling hash follows in a two-leaf tree
SIG_DEFAULT = 16224
SIG_EXPLICIT = 16225
NONFINAL = "non-final"
EQUALVERIFY = "Script failed an OP_EQUALVERIFY operation"
FALSE_TOP = "Script evaluated without error but finished with a false/empty top stack element"
SLHDSA_SIG = "SLH-DSA signature verification failed"
KEY_NOT_IN_LEAF = "key not in leaf"
ANNEX_REFUSED = "input witness carries an annex; signp2mrleaf signs only annex-free spends"

SEED = {name: hashlib.shake_256(b"MNH-34 functional key " + name.encode()).digest(72) for name in (ALICE, BOB)}
PREIMAGE_A = hashlib.sha256(b"MNH-34 swap a: Alice holds the secret").digest()
PREIMAGE_B = hashlib.sha256(b"MNH-34 swap b: Bob holds the secret").digest()
PREIMAGE_C = hashlib.sha256(b"MNH-34 timeouts").digest()
PREIMAGE_D = hashlib.sha256(b"MNH-34 wrong preimages").digest()


def sha256(data):
    return hashlib.sha256(data).digest()


def btc_key(name):
    key = ECKey()
    key.set(sha256(b"MNH-34 functional btc key " + name.encode()), True)
    return key


def coin(sats):
    return sats / SATS


def to_hex(obj):
    return obj.serialize().hex()


def tagged_hash(tag, data):
    tag_hash = sha256(tag.encode())
    return sha256(tag_hash + tag_hash + data)


def leaf_hash(leaf):
    """BIP 341 TapLeaf hash, leaf version 0xc0; leaves here are shorter than 253 bytes."""
    return tagged_hash("TapLeaf", bytes([LEAF_VER, len(leaf)]) + leaf)


def branch_hash(a, b):
    lo, hi = sorted([a, b])
    return tagged_hash("TapBranch", lo + hi)


def p2mr_script(root):
    return bytes([0x52, 0x20]) + root  # OP_2 <32-byte root>


def pk49(pubkey):
    """Leaf key push: algorithm id 0x01 followed by the 48-byte SLH-DSA public key."""
    return bytes([0x01]) + pubkey


def single_key_leaf(pubkey):
    return bytes(CScript([pk49(pubkey), OP_CHECKSIG]))


def set_witness(tx, stacks):
    """Sets one witness stack per input of tx."""
    tx.wit.vtxinwit = []
    for stack in stacks:
        witness = CTxInWitness()
        witness.scriptWitness.stack = list(stack)
        tx.wit.vtxinwit.append(witness)
    return tx


def raw_tx(node, prevouts, outputs, *, sequence=SEQUENCE_FINAL, locktime=0):
    inputs = [{"txid": p["txid"], "vout": p["vout"], "sequence": sequence} for p in prevouts]
    return node.createrawtransaction(inputs, outputs, locktime)


def duplicate_input_hex(prevout, value, script_pubkey):
    """Transaction spending the same outpoint twice. createrawtransaction does not build it."""
    tx = CTransaction()
    outpoint = COutPoint(int(prevout["txid"], 16), prevout["vout"])
    tx.vin = [CTxIn(outpoint), CTxIn(outpoint)]
    tx.vout = [CTxOut(value, script_pubkey)]
    return to_hex(tx)


def segwit_sig(key, tx, script_code, sats):
    """ECDSA signature with SIGHASH_ALL over input 0 of tx, BIP 143 sighash, hash type byte appended."""
    sighash = SegwitV0SignatureHash(script_code, tx, 0, SIGHASH_ALL, sats)
    return key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])


def p2wpkh_code(key):
    return CScript([OP_DUP, OP_HASH160, hash160(key.get_pubkey().get_bytes()), OP_EQUALVERIFY, OP_CHECKSIG])


def p2wpkh_address(key):
    return encode_segwit_address("bcrt", 0, hash160(key.get_pubkey().get_bytes()))


def p2wpkh_spk(key):
    return bytes(CScript([OP_0, hash160(key.get_pubkey().get_bytes())]))


class Tree:
    """Two-leaf P2MR tree. leaves[0] is the claim leaf, leaves[1] the refund leaf."""

    def __init__(self, claim_leaf, refund_leaf):
        self.leaves = (claim_leaf, refund_leaf)
        self.hashes = (leaf_hash(claim_leaf), leaf_hash(refund_leaf))
        self.root = branch_hash(*self.hashes)
        self.spk = p2mr_script(self.root)
        self.address = encode_segwit_address("mnhrt", 2, self.root)

    def control(self, index):
        """Control block of leaf index: CONTROL_BASE, then the hash of the sibling leaf."""
        return CONTROL_BASE + self.hashes[1 - index]


def menhir_htlc(claim_pubkey, refund_pubkey, hashlock, timeout):
    claim = CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, hashlock, OP_EQUALVERIFY,
                     pk49(claim_pubkey), OP_CHECKSIG])
    refund = CScript([timeout, OP_CHECKLOCKTIMEVERIFY, OP_DROP, pk49(refund_pubkey), OP_CHECKSIG])
    return Tree(bytes(claim), bytes(refund))


def bitcoin_htlc(claim_key, refund_key, hashlock, timeout):
    """Returns (witness script, scriptPubKey, address) of the P2WSH HTLC."""
    script = CScript([
        claim_key.get_pubkey().get_bytes(), OP_CHECKSIG, OP_NOTIF,
        refund_key.get_pubkey().get_bytes(), OP_CHECKSIGVERIFY, timeout, OP_CHECKLOCKTIMEVERIFY,
        OP_ELSE, OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, hashlock, OP_EQUAL, OP_ENDIF,
    ])
    program = sha256(script)
    return bytes(script), bytes([OP_0, 0x20]) + program, encode_segwit_address("bcrt", 0, program)


class Lock:
    """An HTLC output: its prevout for spending, its value in satoshis, and its script or tree."""

    def __init__(self, chain, prevout, sats, *, tree=None, script=None):
        self.chain = chain
        self.prevout = prevout
        self.sats = sats
        self.tree = tree
        self.script = script


class MnhAtomicSwapTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"  # not used: setup_chain and setup_nodes give each node its own chain
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_chain(self):
        self.log.info("Initializing datadirs: node 0 on regtest, node 1 on mnhregtest")
        for index, chain in CHAINS.items():
            initialize_datadir(self.options.tmpdir, index, chain, self.disable_autoconnect)

    def setup_network(self):
        # The chains are never connected: no block or transaction moves between them.
        self.setup_nodes()

    def setup_nodes(self):
        for index, chain in CHAINS.items():
            self.nodes.append(TestNode(
                index,
                get_datadir_path(self.options.tmpdir, index),
                chain=chain,
                rpchost=None,
                timewait=self.rpc_timeout,
                timeout_factor=self.options.timeout_factor,
                binaries=self.get_binaries(),
                coverage_dir=self.options.coveragedir,
                cwd=self.options.tmpdir,
                extra_args=[],
                uses_wallet=False,
            ))
        self.start_nodes()

    # ---- chain helpers ----

    def mine(self, chain, count):
        """Mines count blocks on chain to its funder (Bob on regtest, Alice on mnhregtest). Returns the last hash."""
        address = p2wpkh_address(self.btc[BOB]) if chain == BITCOIN else self.mnh[ALICE]["address"]
        # sync_fun: the chains are not connected, so the default sync of all nodes would never finish.
        return self.generatetoaddress(self.nodes[chain], count, address, sync_fun=self.no_op)[-1]

    def mine_to(self, chain, height):
        count = height - self.nodes[chain].getblockcount()
        assert count > 0, (chain, height)
        self.mine(chain, count)
        assert_equal(self.nodes[chain].getblockcount(), height)

    def next_coinbase(self, chain):
        """Next mature coinbase of the funder of chain, as (prevout, satoshis)."""
        node = self.nodes[chain]
        height = self.next_height[chain]
        while height > node.getblockcount() - COINBASE_MATURITY:
            self.mine(chain, 1)
        self.next_height[chain] += 1
        tx = node.getblock(node.getblockhash(height), 2)["tx"][0]
        out = tx["vout"][0]
        sats = round(out["value"] * SATS)
        # coin(): a JSON number. The framework parses floats as Decimal and would send a string.
        prevout = {"txid": tx["txid"], "vout": 0, "scriptPubKey": out["scriptPubKey"]["hex"], "amount": coin(sats)}
        return prevout, sats

    def accept_and_mine(self, chain, tx_hex):
        node = self.nodes[chain]
        result = node.testmempoolaccept([tx_hex])[0]
        assert result["allowed"], result
        txid = node.sendrawtransaction(tx_hex)
        blockhash = self.mine(chain, 1)
        assert node.gettxout(txid, 0) is not None, txid  # mined, and its output is unspent
        return txid, blockhash

    def assert_rejected(self, chain, tx_hex, reason):
        result = self.nodes[chain].testmempoolaccept([tx_hex])[0]
        assert not result["allowed"], result
        assert reason in result["reject-reason"], result["reject-reason"]
        self.log.info("  rejected: %s", result["reject-reason"])

    def assert_paid(self, chain, txid, sats):
        utxo = self.nodes[chain].gettxout(txid, 0)
        assert utxo is not None, txid
        assert_equal(round(utxo["value"] * SATS), sats)

    def assert_spent(self, lock):
        assert self.nodes[lock.chain].gettxout(lock.prevout["txid"], 0) is None, lock.prevout

    # ---- locks ----

    def lock_menhir(self, hashlock, timeout):
        """Alice locks MNH: claim by Bob with the preimage, refund by Alice after timeout."""
        node = self.nodes[MENHIR]
        prevout, sats = self.next_coinbase(MENHIR)
        tree = menhir_htlc(self.pubkey(BOB), self.pubkey(ALICE), hashlock, timeout)
        value = sats - FEE
        raw = raw_tx(node, [prevout], {tree.address: coin(value)})
        signed = node.signrawtransactionwithkey(raw, [SLH + self.mnh[ALICE]["seckey"]], [prevout])
        assert_equal(signed["complete"], True)
        txid = node.sendrawtransaction(signed["hex"])
        spent = {"txid": txid, "vout": 0, "scriptPubKey": tree.spk.hex(), "amount": coin(value)}
        return Lock(MENHIR, spent, value, tree=tree)

    def lock_bitcoin(self, hashlock, timeout):
        """Bob locks BTC: claim by Alice with the preimage, refund by Bob after timeout."""
        node = self.nodes[BITCOIN]
        prevout, sats = self.next_coinbase(BITCOIN)
        script, spk, address = bitcoin_htlc(self.btc[ALICE], self.btc[BOB], hashlock, timeout)
        value = sats - FEE
        tx = tx_from_hex(raw_tx(node, [prevout], {address: coin(value)}))
        sig = segwit_sig(self.btc[BOB], tx, p2wpkh_code(self.btc[BOB]), sats)
        set_witness(tx, [[sig, self.btc[BOB].get_pubkey().get_bytes()]])
        txid = node.sendrawtransaction(to_hex(tx))
        spent = {"txid": txid, "vout": 0, "scriptPubKey": spk.hex(), "amount": coin(value)}
        return Lock(BITCOIN, spent, value, script=script)

    def lock_on(self, chain, hashlock, timeout):
        if chain == MENHIR:
            return self.lock_menhir(hashlock, timeout)
        return self.lock_bitcoin(hashlock, timeout)

    def lock_both(self, hashlock, holder):
        """The holder locks on its own chain with the later timeout, then the other party locks on the other chain."""
        late = MENHIR if holder == ALICE else BITCOIN
        early = 1 - late
        t_late = self.nodes[late].getblockcount() + LONG
        t_early = self.nodes[early].getblockcount() + SHORT
        lock_late = self.lock_on(late, hashlock, t_late)
        lock_early = self.lock_on(early, hashlock, t_early)
        self.mine(late, 1)
        self.mine(early, 1)
        return lock_late, lock_early

    # ---- spends ----

    def mnh_sig(self, lock, index, signer, raw, sighash="DEFAULT"):
        """Signature of leaf index of lock by signer over raw, from signp2mrleaf."""
        out = self.nodes[MENHIR].signp2mrleaf(raw, 0, SLH + self.mnh[signer]["seckey"], [lock.prevout],
                                              lock.tree.leaves[index].hex(), sighash)
        return bytes.fromhex(out["signature"])

    def mnh_claim_hex(self, lock, preimage, *, sig_fee=FEE, sighash="DEFAULT"):
        """Bob claims the MNH lock. The signature is made over the transaction paying sig_fee."""
        raw = raw_tx(self.nodes[MENHIR], [lock.prevout], {self.mnh[BOB]["address"]: coin(lock.sats - FEE)})
        signed_raw = raw_tx(self.nodes[MENHIR], [lock.prevout], {self.mnh[BOB]["address"]: coin(lock.sats - sig_fee)})
        sig = self.mnh_sig(lock, 0, BOB, signed_raw, sighash)
        stack = [sig, preimage, lock.tree.leaves[0], lock.tree.control(0)]
        return to_hex(set_witness(tx_from_hex(raw), [stack]))

    def mnh_refund_hex(self, lock, locktime, *, sig_fee=FEE):
        """Alice refunds the MNH lock. The signature is made over the transaction paying sig_fee."""
        node = self.nodes[MENHIR]
        raw = raw_tx(node, [lock.prevout], {self.mnh[ALICE]["address"]: coin(lock.sats - FEE)},
                     sequence=NON_FINAL, locktime=locktime)
        signed_raw = raw_tx(node, [lock.prevout], {self.mnh[ALICE]["address"]: coin(lock.sats - sig_fee)},
                            sequence=NON_FINAL, locktime=locktime)
        sig = self.mnh_sig(lock, 1, ALICE, signed_raw)
        stack = [sig, lock.tree.leaves[1], lock.tree.control(1)]
        return to_hex(set_witness(tx_from_hex(raw), [stack]))

    def btc_claim_hex(self, lock, preimage):
        """Alice claims the BTC lock with the preimage."""
        tx = tx_from_hex(raw_tx(self.nodes[BITCOIN], [lock.prevout], {p2wpkh_address(self.btc[ALICE]): coin(lock.sats - FEE)}))
        sig = segwit_sig(self.btc[ALICE], tx, lock.script, lock.sats)
        return to_hex(set_witness(tx, [[preimage, sig, lock.script]]))

    def btc_refund_hex(self, lock, locktime):
        """Bob refunds the BTC lock."""
        tx = tx_from_hex(raw_tx(self.nodes[BITCOIN], [lock.prevout], {p2wpkh_address(self.btc[BOB]): coin(lock.sats - FEE)},
                                sequence=NON_FINAL, locktime=locktime))
        sig = segwit_sig(self.btc[BOB], tx, lock.script, lock.sats)
        return to_hex(set_witness(tx, [[sig, b"", lock.script]]))

    def claim_hex(self, lock, preimage):
        if lock.chain == MENHIR:
            return self.mnh_claim_hex(lock, preimage)
        return self.btc_claim_hex(lock, preimage)

    def revealed_preimage(self, lock, txid, blockhash):
        """The preimage as the claim of lock put it in its witness, read back from the chain."""
        witness = self.nodes[lock.chain].getrawtransaction(txid, True, blockhash)["vin"][0]["txinwitness"]
        return bytes.fromhex(witness[1] if lock.chain == MENHIR else witness[0])

    def pubkey(self, name):
        return bytes.fromhex(self.mnh[name]["pubkey"])

    # ---- scenarios ----

    def swap(self, holder, preimage):
        """The holder locks on its chain with the later timeout, the other party locks on the other chain."""
        late_lock, early_lock = self.lock_both(sha256(preimage), holder)
        self.complete_swap(preimage, late_lock, early_lock)
        self.log.info("  swap complete: holder %s, early chain %d, late chain %d", holder, early_lock.chain,
                      late_lock.chain)

    def complete_swap(self, preimage, lock_late, lock_early):
        """Holder claims the early chain, revealing the preimage; the other party claims the late chain with it."""
        early_txid, early_block = self.accept_and_mine(lock_early.chain, self.claim_hex(lock_early, preimage))
        self.assert_paid(lock_early.chain, early_txid, lock_early.sats - FEE)
        self.assert_spent(lock_early)
        revealed = self.revealed_preimage(lock_early, early_txid, early_block)
        assert_equal(revealed, preimage)
        late_txid, _ = self.accept_and_mine(lock_late.chain, self.claim_hex(lock_late, revealed))
        self.assert_paid(lock_late.chain, late_txid, lock_late.sats - FEE)
        self.assert_spent(lock_late)

    def timeouts(self):
        """Refunds are final only from their timeout: one block before, refused as non-final; at it, accepted."""
        mnh, btc = self.nodes[MENHIR], self.nodes[BITCOIN]
        self.log.info("(c1) Bob never locks: Alice refunds her MNH lock")
        timeout = mnh.getblockcount() + 3
        lock = self.lock_menhir(sha256(PREIMAGE_C), timeout)
        self.mine_to(MENHIR, timeout - 1)
        self.assert_rejected(MENHIR, self.mnh_refund_hex(lock, timeout), NONFINAL)
        self.mine_to(MENHIR, timeout)
        self.assert_rejected(MENHIR, self.mnh_refund_hex(lock, timeout, sig_fee=2 * FEE), SLHDSA_SIG)
        txid, _ = self.accept_and_mine(MENHIR, self.mnh_refund_hex(lock, timeout))
        self.assert_paid(MENHIR, txid, lock.sats - FEE)

        self.log.info("(c2) Bob locks and Alice never claims: both refund at their timeouts")
        hashlock = sha256(b"MNH-34 timeouts, both locked")
        t_mnh = mnh.getblockcount() + 3
        t_btc = btc.getblockcount() + 3
        lock_m = self.lock_menhir(hashlock, t_mnh)
        lock_b = self.lock_bitcoin(hashlock, t_btc)
        self.mine_to(BITCOIN, t_btc - 1)
        self.assert_rejected(BITCOIN, self.btc_refund_hex(lock_b, t_btc), NONFINAL)
        self.mine_to(MENHIR, t_mnh - 1)
        self.assert_rejected(MENHIR, self.mnh_refund_hex(lock_m, t_mnh), NONFINAL)
        self.mine_to(BITCOIN, t_btc)
        txid, _ = self.accept_and_mine(BITCOIN, self.btc_refund_hex(lock_b, t_btc))
        self.assert_paid(BITCOIN, txid, lock_b.sats - FEE)
        self.mine_to(MENHIR, t_mnh)
        txid, _ = self.accept_and_mine(MENHIR, self.mnh_refund_hex(lock_m, t_mnh))
        self.assert_paid(MENHIR, txid, lock_m.sats - FEE)

    def wrong_preimages(self, lock_late, lock_early):
        """Claims with a wrong preimage fail on both chains; a 33-byte value fails the size check."""
        wrong32 = sha256(b"MNH-34 not the preimage")
        wrong33 = PREIMAGE_D + b"\x00"
        self.assert_rejected(MENHIR, self.mnh_claim_hex(lock_late, wrong32), EQUALVERIFY)
        self.assert_rejected(MENHIR, self.mnh_claim_hex(lock_late, wrong33), EQUALVERIFY)
        self.assert_rejected(BITCOIN, self.btc_claim_hex(lock_early, wrong32), FALSE_TOP)
        self.assert_rejected(BITCOIN, self.btc_claim_hex(lock_early, wrong33), EQUALVERIFY)

    def ownership(self, lock):
        """Who may sign which leaf of the MNH lock: the key must be in the leaf, and the signature must be valid."""
        mnh = self.nodes[MENHIR]
        raw = raw_tx(mnh, [lock.prevout], {self.mnh[BOB]["address"]: coin(lock.sats - FEE)})
        claim_leaf, refund_leaf = lock.tree.leaves[0].hex(), lock.tree.leaves[1].hex()
        assert_raises_rpc_error(-8, KEY_NOT_IN_LEAF, mnh.signp2mrleaf, raw, 0, SLH + self.mnh[ALICE]["seckey"],
                                [lock.prevout], claim_leaf)
        assert_raises_rpc_error(-8, KEY_NOT_IN_LEAF, mnh.signp2mrleaf, raw, 0, SLH + self.mnh[BOB]["seckey"],
                                [lock.prevout], refund_leaf)
        # The key bytes inside a larger push are not an exact data push of the leaf: refused as "key not in leaf".
        nested = bytes([0x32, 0x00]) + pk49(self.pubkey(ALICE)) + bytes([0x75, OP_CHECKSIG])  # 0x75 = OP_DROP
        assert_raises_rpc_error(-8, KEY_NOT_IN_LEAF, mnh.signp2mrleaf, raw, 0, SLH + self.mnh[ALICE]["seckey"],
                                [lock.prevout], nested.hex())
        self.log.info("  RPC refuses the refund key on the claim leaf and the claim key on the refund leaf")
        # The correct preimage is needed so that the signature is the one checked: the preimage check runs first.
        # A valid signature over another transaction does not verify for this one.
        self.assert_rejected(MENHIR, self.mnh_claim_hex(lock, PREIMAGE_D, sig_fee=2 * FEE), SLHDSA_SIG)
        # An empty signature is false, so the claim leaf finishes false.
        empty = to_hex(set_witness(tx_from_hex(raw), [[b"", PREIMAGE_D, lock.tree.leaves[0], lock.tree.control(0)]]))
        self.assert_rejected(MENHIR, empty, FALSE_TOP)

    def p2mr_prevouts(self):
        """Two real P2MR outputs of one transaction of Alice, with different amounts and scriptPubKeys. The input-lookup
        checks spend them: with prevouts equal in amount and script, a positional lookup gives the same sighash."""
        node = self.nodes[MENHIR]
        prevout, sats = self.next_coinbase(MENHIR)
        tree_a = Tree(single_key_leaf(self.pubkey(ALICE)), single_key_leaf(self.pubkey(BOB)))
        # Not a reordering of tree_a: P2MR roots do not depend on leaf order, so that would be the same script.
        tree_b = menhir_htlc(self.pubkey(BOB), self.pubkey(ALICE), sha256(PREIMAGE_C), LONG)
        value_a = 10_000_000
        value_b = sats - FEE - value_a
        raw = raw_tx(node, [prevout], {tree_a.address: coin(value_a), tree_b.address: coin(value_b)})
        signed = node.signrawtransactionwithkey(raw, [SLH + self.mnh[ALICE]["seckey"]], [prevout])
        assert_equal(signed["complete"], True)
        txid, _ = self.accept_and_mine(MENHIR, signed["hex"])
        prev_a = {"txid": txid, "vout": 0, "scriptPubKey": tree_a.spk.hex(), "amount": coin(value_a)}
        prev_b = {"txid": txid, "vout": 1, "scriptPubKey": tree_b.spk.hex(), "amount": coin(value_b)}
        return prev_a, value_a, tree_a, prev_b

    def annex_witness(self, prev_a, sats_a, tree_a):
        """An input witness that carries an annex is refused: the RPC would sign a message without it. The same spend
        without the annex signs and is accepted; one element starting with 0x50 is not an annex."""
        self.log.info("(h) annex in the input witness")
        mnh = self.nodes[MENHIR]
        alice_key = SLH + self.mnh[ALICE]["seckey"]
        leaf = tree_a.leaves[0]
        leaf_hex = leaf.hex()
        raw = raw_tx(mnh, [prev_a], {self.mnh[ALICE]["address"]: coin(sats_a - FEE)})
        annex = bytes([0x50]) + b"annex-probe"
        with_annex = to_hex(set_witness(tx_from_hex(raw), [[b"\x00", leaf, tree_a.control(0), annex]]))
        assert_raises_rpc_error(-8, ANNEX_REFUSED, mnh.signp2mrleaf, with_annex, 0, alice_key, [prev_a], leaf_hex)
        one_element = to_hex(set_witness(tx_from_hex(raw), [[annex]]))
        assert "signature" in mnh.signp2mrleaf(one_element, 0, alice_key, [prev_a], leaf_hex)
        out = mnh.signp2mrleaf(raw, 0, alice_key, [prev_a], leaf_hex)
        spend = to_hex(set_witness(tx_from_hex(raw), [[bytes.fromhex(out["signature"]), leaf, tree_a.control(0)]]))
        result = mnh.testmempoolaccept([spend])[0]
        assert result["allowed"], result

    def rpc_errors(self, prev_a, sats_a, prev_b):
        """One assertion per error of signp2mrleaf, plus the cases that must succeed."""
        mnh, btc = self.nodes[MENHIR], self.nodes[BITCOIN]
        alice_key = SLH + self.mnh[ALICE]["seckey"]
        leaf = single_key_leaf(self.pubkey(ALICE)).hex()
        raw1 = raw_tx(mnh, [prev_a], {self.mnh[ALICE]["address"]: coin(sats_a - FEE)})
        raw2 = raw_tx(mnh, [prev_a, prev_b], {self.mnh[ALICE]["address"]: coin(sats_a - FEE)})
        self.log.info("(f) RPC errors of signp2mrleaf")
        assert_raises_rpc_error(-22, "TX decode failed", mnh.signp2mrleaf, "zz", 0, alice_key, [prev_a], leaf)
        assert_raises_rpc_error(-8, "input_index out of range", mnh.signp2mrleaf, raw1, 1, alice_key, [prev_a], leaf)
        assert_raises_rpc_error(-8, "input_index out of range", mnh.signp2mrleaf, raw1, -1, alice_key, [prev_a], leaf)
        dup = duplicate_input_hex(prev_a, sats_a - FEE, bytes([OP_0]))
        assert_raises_rpc_error(-8, "duplicate input", mnh.signp2mrleaf, dup, 0, alice_key, [prev_a], leaf)
        assert_raises_rpc_error(-5, "Invalid SLH-DSA private key", mnh.signp2mrleaf, raw1, 0, "slh:00", [prev_a], leaf)
        assert_raises_rpc_error(-5, "Invalid SLH-DSA private key", mnh.signp2mrleaf, raw1, 0,
                                self.mnh[ALICE]["seckey"], [prev_a], leaf)
        assert_raises_rpc_error(-5, "Invalid SLH-DSA private key", mnh.signp2mrleaf, raw1, 0,
                                SLH + "zz" * 96, [prev_a], leaf)
        stranger = dict(prev_a, txid="11" * 32)
        assert_raises_rpc_error(-8, f"prevtx not spent by the transaction: {'11' * 32}:0", mnh.signp2mrleaf,
                                raw1, 0, alice_key, [stranger], leaf)
        assert_raises_rpc_error(-22, "expected object with", mnh.signp2mrleaf, raw1, 0, alice_key, ["not an object"], leaf)
        assert_raises_rpc_error(-22, "vout cannot be negative", mnh.signp2mrleaf, raw1, 0, alice_key,
                                [dict(prev_a, vout=-1)], leaf)
        assert_raises_rpc_error(-8, "missing prevtx for input 1", mnh.signp2mrleaf, raw2, 0, alice_key,
                                [prev_a], leaf)
        assert_raises_rpc_error(-8, f"duplicate prevtx: {prev_a['txid']}:0", mnh.signp2mrleaf, raw2, 0,
                                alice_key, [prev_a, prev_a], leaf)
        p2wpkh = dict(prev_a, scriptPubKey=p2wpkh_spk(self.btc[BOB]).hex())
        assert_raises_rpc_error(-8, "input is not P2MR", mnh.signp2mrleaf, raw1, 0, alice_key, [p2wpkh], leaf)
        p2mr_20 = dict(prev_a, scriptPubKey=bytes([0x52, 0x14]).hex() + "00" * 20)  # OP_2 <20 bytes>: not P2MR
        assert_raises_rpc_error(-8, "input is not P2MR", mnh.signp2mrleaf, raw1, 0, alice_key, [p2mr_20], leaf)
        p2pkh = dict(prev_a, scriptPubKey=bytes([0x76, 0xA9, 0x14]).hex() + "00" * 20 + bytes([0x88, 0xAC]).hex())
        assert_raises_rpc_error(-8, "input is not P2MR", mnh.signp2mrleaf, raw1, 0, alice_key, [p2pkh], leaf)
        assert_raises_rpc_error(-8, "malformed leaf script", mnh.signp2mrleaf, raw1, 0, alice_key, [prev_a], "4c")
        assert_raises_rpc_error(-8, "malformed leaf script", mnh.signp2mrleaf, raw1, 0, alice_key, [prev_a], "zz")
        codesep = CScript([OP_CODESEPARATOR, pk49(self.pubkey(ALICE)), OP_CHECKSIG]).hex()
        assert_raises_rpc_error(-8, "leaf contains OP_CODESEPARATOR", mnh.signp2mrleaf, raw1, 0, alice_key,
                                [prev_a], codesep)
        nested = CScript([bytes([0x00]) + pk49(self.pubkey(ALICE)), OP_CHECKSIG]).hex()
        assert_raises_rpc_error(-8, KEY_NOT_IN_LEAF, mnh.signp2mrleaf, raw1, 0, alice_key, [prev_a], nested)
        assert_raises_rpc_error(-8, "invalid sighash type", mnh.signp2mrleaf, raw1, 0, alice_key, [prev_a], leaf,
                                "BOGUS")
        assert_raises_rpc_error(-8, "SIGHASH_SINGLE without matching output", mnh.signp2mrleaf, raw2, 1,
                                alice_key, [prev_a, prev_b], leaf, "SINGLE")
        assert_raises_rpc_error(-32600, "P2MR is not active on this chain", btc.signp2mrleaf, raw1, 0, alice_key,
                                [prev_a], leaf)
        self.log.info("(f) reversed prevtxs sign the same sighash")
        in_order = mnh.signp2mrleaf(raw2, 0, alice_key, [prev_a, prev_b], leaf)
        reversed_order = mnh.signp2mrleaf(raw2, 0, alice_key, [prev_b, prev_a], leaf)
        assert_equal(in_order["sighash"], reversed_order["sighash"])
        self.log.info("(f) DEFAULT is 16224 bytes, ALL is 16225, and both verify on chain")
        for sighash, size in (("DEFAULT", SIG_DEFAULT), ("ALL", SIG_EXPLICIT)):
            prev_c, sats_c = self.next_coinbase(MENHIR)
            raw = raw_tx(mnh, [prev_c], {self.mnh[ALICE]["address"]: coin(sats_c - FEE)})
            out = mnh.signp2mrleaf(raw, 0, alice_key, [prev_c], leaf, sighash)
            sig = bytes.fromhex(out["signature"])
            assert_equal(len(sig), size)
            tx = set_witness(tx_from_hex(raw), [[sig, bytes.fromhex(leaf), CONTROL_BASE]])
            self.accept_and_mine(MENHIR, to_hex(tx))
            self.log.info("  %s: %d bytes, mined", sighash, size)

    def run_test(self):
        mnh = self.nodes[MENHIR]
        self.mnh = {name: mnh.createslhdsakey(SEED[name].hex()) for name in (ALICE, BOB)}
        self.btc = {name: btc_key(name) for name in (ALICE, BOB)}
        self.next_height = {BITCOIN: 1, MENHIR: 1}
        self.mine(BITCOIN, MATURE_BLOCKS)
        self.mine(MENHIR, MATURE_BLOCKS)

        self.log.info("(a) MNH for BTC: Alice holds the secret and locks MNH with the later timeout")
        self.swap(ALICE, PREIMAGE_A)
        self.log.info("(b) BTC for MNH: Bob holds the secret and locks BTC with the later timeout")
        self.swap(BOB, PREIMAGE_B)
        self.log.info("(c) Timeouts on both chains")
        self.timeouts()
        self.log.info("(d) Preimages: wrong values fail on both chains")
        lock_late, lock_early = self.lock_both(sha256(PREIMAGE_D), ALICE)
        self.wrong_preimages(lock_late, lock_early)
        self.log.info("(e) Ownership of the Menhir leaves")
        self.ownership(lock_late)
        self.complete_swap(PREIMAGE_D, lock_late, lock_early)
        prev_a, sats_a, tree_a, prev_b = self.p2mr_prevouts()
        self.annex_witness(prev_a, sats_a, tree_a)
        self.rpc_errors(prev_a, sats_a, prev_b)
        self.log.info("Done: a, b, c, d, e, f, g, h")


if __name__ == "__main__":
    MnhAtomicSwapTest(__file__).main()

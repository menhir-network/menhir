#!/usr/bin/env python3
# Copyright (c) 2018-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test createwallet arguments.
"""
import os
import stat

from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    is_dir_writable,
    wallet_importprivkey,
)
from test_framework.wallet_util import generate_keypair, WalletUnlock


EMPTY_PASSPHRASE_MSG = "Empty string given as passphrase, wallet will not be encrypted."


class CreateWalletTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def test_bad_dir_permissions(self, node):
        self.log.info("Test wallet creation failure due to non-writable directory")
        wallet_name = "bad_permissions"
        dir_path = node.wallets_path / wallet_name
        dir_path.mkdir(parents=True)
        original_dir_perms = dir_path.stat().st_mode
        os.chmod(dir_path, original_dir_perms & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
        if is_dir_writable(dir_path):
            self.log.warning("Skipping non-writable directory test: unable to enforce read-only permissions")
        else:
            # Run actual test
            assert_raises_rpc_error(-4, f"SQLiteDatabase: Failed to open database in directory '{str(dir_path)}': directory is not writable", node.createwallet, wallet_name=wallet_name)
        # Reset directory permissions for cleanup
        dir_path.chmod(original_dir_perms)


    def run_test(self):
        node = self.nodes[0]

        self.test_bad_dir_permissions(node)

        self.log.info("Run createwallet with invalid parameters.")
        # Run createwallet with invalid parameters. This must not prevent a new wallet with the same name from being created with the correct parameters.
        assert_raises_rpc_error(-4, "Passphrase provided but private keys are disabled. A passphrase is only used to encrypt private keys, so cannot be used for wallets with private keys disabled.",
            self.nodes[0].createwallet, wallet_name='w0', disable_private_keys=True, passphrase="passphrase")
        assert_raises_rpc_error(-8, "Wallet name cannot be empty", self.nodes[0].createwallet, "")

        self.nodes[0].createwallet(wallet_name='w0')
        w0 = node.get_wallet_rpc('w0')
        address1 = w0.getnewaddress()

        self.log.info("Test disableprivatekeys creation.")
        self.nodes[0].createwallet(wallet_name='w1', disable_private_keys=True)
        w1 = node.get_wallet_rpc('w1')
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w1.getnewaddress)
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w1.getrawchangeaddress)
        import_res = w1.importdescriptors([{"desc": w0.getaddressinfo(address1)['desc'], "timestamp": "now"}])
        assert_equal(import_res[0]["success"], True)
        assert_equal(sorted(w1.getwalletinfo()["flags"]), sorted(["last_hardened_xpub_cached", "descriptor_wallet", "disable_private_keys"]))

        self.log.info('Test that private keys cannot be imported')
        privkey, pubkey = generate_keypair(wif=True)
        result = w1.importdescriptors([{'desc': descsum_create('wpkh(' + privkey + ')'), 'timestamp': 'now'}])
        assert not result[0]['success']
        assert 'warnings' not in result[0]
        if self.chain == "mnhregtest":
            # MNH-8.3: an upstream testnet WIF is not a Menhir WIF (MNH-15.1 rebranded the base58 versions), so
            # the descriptor parser refuses the key before the wallet's own "private keys disabled" check runs.
            assert_equal(result[0]['error']['code'], -5)
            assert 'is not valid' in result[0]['error']['message']
        else:
            assert_equal(result[0]['error']['code'], -4)
            assert_equal(result[0]['error']['message'], 'Cannot import private keys to a wallet with private keys disabled')

        self.log.info("Test blank creation with private keys disabled.")
        self.nodes[0].createwallet(wallet_name='w2', disable_private_keys=True, blank=True)
        w2 = node.get_wallet_rpc('w2')
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w2.getnewaddress)
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w2.getrawchangeaddress)
        import_res = w2.importdescriptors([{"desc": w0.getaddressinfo(address1)['desc'], "timestamp": "now"}])
        assert_equal(import_res[0]["success"], True)

        self.log.info("Test blank creation with private keys enabled.")
        self.nodes[0].createwallet(wallet_name='w3', disable_private_keys=False, blank=True)
        w3 = node.get_wallet_rpc('w3')
        assert_equal(w3.getwalletinfo()['keypoolsize'], 0)
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w3.getnewaddress)
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w3.getrawchangeaddress)
        # Import private key
        if self.chain == "mnhregtest":
            # MNH-8.3: an upstream testnet WIF is not a Menhir WIF, so what this step needs is any private key
            # this chain accepts: a fresh SLH-DSA secret imported through the slh: form.
            wallet_importprivkey(w3, "slh:" + node.createslhdsakey()["seckey"], "now")
        else:
            wallet_importprivkey(w3, generate_keypair(wif=True)[0], "now")
        # Imported private keys are currently ignored by the keypool
        assert_equal(w3.getwalletinfo()['keypoolsize'], 0)
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w3.getnewaddress)
        # Set the seed
        # MNH-8.3: mnhregtest's extended-key base58 versions are its own (MNH-15.1), so the testnet
        # strings this used to import are refused there ("key '...' is not valid") and the keypool
        # would stay empty; serialize the generated xprvs with the chain's versions instead.
        w3.importdescriptors([{
            'desc': descsum_create(f'wpkh({ExtendedPrivateKey.generate().to_string(chain=self.chain)}/0h/*)'),
            'timestamp': 'now',
            'active': True
        },
        {
            'desc': descsum_create(f'wpkh({ExtendedPrivateKey.generate().to_string(chain=self.chain)}/1h/*)'),
            'timestamp': 'now',
            'active': True,
            'internal': True
        }])
        assert_equal(w3.getwalletinfo()['keypoolsize'], 1)
        if self.chain == "mnhregtest":
            # MNH-8.3: correct behaviour, not a defect: the seeds just imported are wpkh() descriptors
            # while the default address type of a Menhir chain is p2mr, and the wallet may only issue
            # p2mr addresses (EnsureWalletOutputsPayable, MNH-49/8.2) -- with no p2mr descriptor the
            # keypool has keys (keypoolsize 1 above) but none of the requested type, so getnewaddress
            # and getrawchangeaddress both return -12 "No p2mr addresses available." (measured, item-5
            # round 5). The positive seed -> address flow on mnhregtest is covered by
            # wallet_mnh_descriptors.py, which creates the default-type descriptor from a seed.
            assert_raises_rpc_error(-12, "No p2mr addresses available", w3.getnewaddress)
            assert_raises_rpc_error(-12, "No p2mr addresses available", w3.getrawchangeaddress)
        else:
            w3.getnewaddress()
            w3.getrawchangeaddress()

        self.log.info("Test blank creation with privkeys enabled and then encryption")
        self.nodes[0].createwallet(wallet_name='w4', disable_private_keys=False, blank=True)
        w4 = node.get_wallet_rpc('w4')
        assert_equal(w4.getwalletinfo()['keypoolsize'], 0)
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w4.getnewaddress)
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w4.getrawchangeaddress)
        # Encrypt the wallet. Nothing should change about the keypool
        w4.encryptwallet('pass')
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w4.getnewaddress)
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w4.getrawchangeaddress)
        with WalletUnlock(w4, "pass"):
            # Now set a seed and it should work. Wallet should also be encrypted
            # MNH-8.3: chain-aware serialization as in w3 above — mnhregtest's extended-key base58
            # versions are its own (MNH-15.1) and the testnet strings would be refused there.
            w4.importdescriptors([{
                'desc': descsum_create(f'wpkh({ExtendedPrivateKey.generate().to_string(chain=self.chain)}/0h/*)'),
                'timestamp': 'now',
                'active': True
            },
            {
                'desc': descsum_create(f'wpkh({ExtendedPrivateKey.generate().to_string(chain=self.chain)}/1h/*)'),
                'timestamp': 'now',
                'active': True,
                'internal': True
            }])
            # MNH-8.3: same correct refusal as in w3 above: the imported seeds are wpkh() descriptors
            # and a PQ-only chain's wallet only issues p2mr addresses (-12, MNH-49/8.2).
            if self.chain == "mnhregtest":
                assert_raises_rpc_error(-12, "No p2mr addresses available", w4.getnewaddress)
                assert_raises_rpc_error(-12, "No p2mr addresses available", w4.getrawchangeaddress)
            else:
                w4.getnewaddress()
                w4.getrawchangeaddress()

        self.log.info("Test blank creation with privkeys disabled and then encryption")
        self.nodes[0].createwallet(wallet_name='w5', disable_private_keys=True, blank=True)
        w5 = node.get_wallet_rpc('w5')
        assert_equal(w5.getwalletinfo()['keypoolsize'], 0)
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w5.getnewaddress)
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w5.getrawchangeaddress)
        # Encrypt the wallet
        assert_raises_rpc_error(-16, "Error: wallet does not contain private keys, nothing to encrypt.", w5.encryptwallet, 'pass')
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w5.getnewaddress)
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", w5.getrawchangeaddress)

        self.log.info('New blank and encrypted wallets can be created')
        self.nodes[0].createwallet(wallet_name='wblank', disable_private_keys=False, blank=True, passphrase='thisisapassphrase')
        wblank = node.get_wallet_rpc('wblank')
        # MNH-8.3: the unlock check runs before the address is decoded (src/wallet/rpc/signmessage.cpp), so a
        # locked wallet answers -13 whatever the address argument is, on every chain.
        assert_raises_rpc_error(-13, "Error: Please enter the wallet passphrase with walletpassphrase first.", wblank.signmessage, "needanargument", "test")
        with WalletUnlock(wblank, "thisisapassphrase"):
            assert_raises_rpc_error(-4, "Error: This wallet has no available keys", wblank.getnewaddress)
            assert_raises_rpc_error(-4, "Error: This wallet has no available keys", wblank.getrawchangeaddress)

        self.log.info('Test creating a new encrypted wallet.')
        # Born encrypted wallet is created (has keys)
        self.nodes[0].createwallet(wallet_name='w6', disable_private_keys=False, blank=False, passphrase='thisisapassphrase')
        w6 = node.get_wallet_rpc('w6')
        # MNH-8.3: the unlock check runs before the address is decoded (src/wallet/rpc/signmessage.cpp).
        assert_raises_rpc_error(-13, "Error: Please enter the wallet passphrase with walletpassphrase first.", w6.signmessage, "needanargument", "test")
        with WalletUnlock(w6, "thisisapassphrase"):
            if self.chain != "mnhregtest":
                # MNH-8.3: no legacy address type on a PQ-only chain (MNH-49), and signmessage has no P2MR path.
                w6.signmessage(w6.getnewaddress('', 'legacy'), "test")
            w6.keypoolrefill(1)
            # There should only be 1 key for legacy, 3 for descriptors. A Menhir wallet holds only the
            # P2MR descriptor pair and no legacy one, and its seed keypool (MNH-8.2) counts 100 keys
            # whatever keypoolrefill asks for — the same figure wallet_mnh_flows asserts for a
            # born-encrypted wallet created exactly like this one.
            walletinfo = w6.getwalletinfo()
            keys = 4 if self.chain != "mnhregtest" else 100
            assert_equal(walletinfo['keypoolsize'], keys)
            assert_equal(walletinfo['keypoolsize_hd_internal'], keys)
        # Allow empty passphrase, but there should be a warning
        resp = self.nodes[0].createwallet(wallet_name='w7', disable_private_keys=False, blank=False, passphrase='')
        assert_equal(resp["warnings"], [EMPTY_PASSPHRASE_MSG])

        w7 = node.get_wallet_rpc('w7')
        assert_raises_rpc_error(-15, 'Error: running with an unencrypted wallet, but walletpassphrase was called.', w7.walletpassphrase, '', 60)

        self.log.info('Test making a wallet with avoid reuse flag')
        self.nodes[0].createwallet('w8', False, False, '', True) # Use positional arguments to check for bug where avoid_reuse could not be set for wallets without needing them to be encrypted
        w8 = node.get_wallet_rpc('w8')
        assert_raises_rpc_error(-15, 'Error: running with an unencrypted wallet, but walletpassphrase was called.', w7.walletpassphrase, '', 60)
        assert_equal(w8.getwalletinfo()["avoid_reuse"], True)

        self.log.info('Using a passphrase with private keys disabled returns error')
        assert_raises_rpc_error(-4, 'Passphrase provided but private keys are disabled. A passphrase is only used to encrypt private keys, so cannot be used for wallets with private keys disabled.', self.nodes[0].createwallet, wallet_name='w9', disable_private_keys=True, passphrase='thisisapassphrase')

        self.log.info("Test that legacy wallets cannot be created")
        assert_raises_rpc_error(-4, 'descriptors argument must be set to "true"; it is no longer possible to create a legacy wallet.', self.nodes[0].createwallet, wallet_name="legacy", descriptors=False)

        self.log.info("Check that the version number is being logged correctly")

        # Craft the expected version message.
        client_version = node.getnetworkinfo()["version"]
        version_message = f"Last client version = {client_version}"

        # Should not be logged when creating.
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=[version_message]):
            node.createwallet("version_check")
            node.unloadwallet("version_check")
        # Should be logged when loading.
        with node.assert_debug_log(expected_msgs=[version_message]):
            node.loadwallet("version_check")


if __name__ == '__main__':
    CreateWalletTest(__file__).main()

#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Wallet funding follows the Menhir dust threshold for owned and external outputs."""

from decimal import Decimal
from feature_mnh_p2mr import MnhP2mrTest, SEED_A, SEED_B
from test_framework.util import assert_equal, assert_raises_rpc_error


class MnhWalletDustTest(MnhP2mrTest):
    def set_test_params(self):
        super().set_test_params()
        self.uses_wallet = None

    def run_test(self):
        node = self.nodes[0]
        owned = node.createslhdsakey(SEED_A.hex())
        external = node.createslhdsakey(SEED_B.hex())
        wallet = node.get_wallet_rpc(node.createwallet('dust', blank=True)['name'])
        desc = 'mr(slh(%s))' % owned['seckey']
        checksum = node.getdescriptorinfo(desc)['checksum']
        assert wallet.importdescriptors([{'desc': desc + '#' + checksum, 'timestamp': 0}])[0]['success']
        self.generatetoaddress(node, 104, owned['address'])
        for key, ismine in ((owned, True), (external, False)):
            address = key['address']
            assert_equal(wallet.getaddressinfo(address)['ismine'], ismine)
            options = {'changeAddress': owned['address'], 'fee_rate': 1}
            assert_raises_rpc_error(-4, 'Transaction amount too small', wallet.walletcreatefundedpsbt, [], {address: Decimal('0.00012464')}, 0, options)
            wallet.walletcreatefundedpsbt([], {address: Decimal('0.00012465')}, 0, options)
            assert_raises_rpc_error(-4, 'Transaction amount too small', wallet.send, [{address: Decimal('0.00012464')}], options={'change_address': owned['address'], 'fee_rate': 1})
            wallet.send([{address: Decimal('0.00012465')}], options={'change_address': owned['address'], 'fee_rate': 1, 'add_to_wallet': False})

        # Fix the input and transaction shape so the sample fee applies to both boundaries.
        for key in (owned, external):
            coin = wallet.listunspent()[0]
            inputs = [{'txid': coin['txid'], 'vout': coin['vout']}]
            sample = wallet.walletcreatefundedpsbt(
                inputs, {key['address']: Decimal('1')}, 0,
                {'changeAddress': owned['address'], 'fee_rate': 1,
                 'subtractFeeFromOutputs': [0], 'add_inputs': False})
            assert sample['fee'] > Decimal('0.00000001')
            boundary = Decimal('0.00012465') + sample['fee']
            options = {'inputs': inputs, 'add_inputs': False, 'change_address': owned['address'],
                       'fee_rate': 1, 'subtract_fee_from_outputs': [0]}
            assert_raises_rpc_error(-4, 'The transaction amount is too small to send after the fee has been deducted',
                                    wallet.send, [{key['address']: boundary - Decimal('0.00000001')}], options=options)
            sent = wallet.send([{key['address']: boundary}], options=options)
            assert sent['complete']
            assert sent['txid'] in node.getrawmempool()
            tx = node.getrawtransaction(sent['txid'], True)
            assert any(output['value'] == Decimal('0.00012465') and
                       output['scriptPubKey']['address'] == key['address'] for output in tx['vout'])

        coin = wallet.listunspent()[0]
        for change_address in (owned['address'], external['address']):
            funded = wallet.walletcreatefundedpsbt(
                [{'txid': coin['txid'], 'vout': coin['vout']}],
                {owned['address']: coin['amount'] - Decimal('0.00010000')}, 0,
                {'changeAddress': change_address, 'fee_rate': 1, 'subtractFeeFromOutputs': [0], 'add_inputs': False})
            assert_equal(funded['changepos'], -1)
            assert_equal(len(node.decodepsbt(funded['psbt'])['outputs']), 1)

        inputs = [{'txid': coin['txid'], 'vout': coin['vout']}]
        assert_raises_rpc_error(-8, 'below dust threshold', wallet.sendall,
                                [{external['address']: Decimal('0.00012464')}, owned['address']],
                                inputs=inputs, fee_rate=1, add_to_wallet=False)
        sample = wallet.sendall([{owned['address']: Decimal('1')}, external['address']],
                                inputs=inputs, fee_rate=1, add_to_wallet=False)
        decoded = node.decoderawtransaction(sample['hex'])
        fee = coin['amount'] - sum(output['value'] for output in decoded['vout'])
        fixed = coin['amount'] - fee - Decimal('0.00010000')
        assert_raises_rpc_error(-6, 'Dynamically assigned remainder results in dust', wallet.sendall,
                                [{owned['address']: fixed}, external['address']],
                                inputs=inputs, fee_rate=1, add_to_wallet=False)


if __name__ == '__main__':
    MnhWalletDustTest(__file__).main()

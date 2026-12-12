#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The user-visible base unit of mnhregtest is the stone and the currency MNH.

Asserts both sides of the rename: the positive side, the help of `estimatesmartfee` (MNH/kvB, from CURRENCY_UNIT),
`sendtoaddress` (stone/vB, from CURRENCY_ATOM), `send` (the composed example of the ticket in one line) and
`fundrawtransaction` (both units in one help), plus two error strings composed from the same constants; and the
negative side, no RPC help on `mnhregtest` naming the old units outside the BTC-side sites of
`doc/menhir/stone-inventory.md` s6, listed explicitly below. Display only: the amounts and their parsing are
unchanged, so this test checks text and never a value.

The three swap helps are never skipped as a whole: each exception below is one exact
BTC-side substring, every other character of those helps is scanned like any help, and the MNH amount text of each
swap help is asserted to name the stone.

`settxfee` of the ticket text does not exist in the tree: Bitcoin Core deleted it in 31.0
(doc/release-notes/release-notes-31.0.md:187). `fundrawtransaction` names the same two units (stone/vB in `fee_rate`
and MNH/kvB in `feeRate`) and is the substitute of this assertion; `send` adds the composed example of the ticket.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_raises_rpc_error

# The BTC-side sites of doc/menhir/stone-inventory.md s6 and s11: the swap offers name the BTC amount in satoshi and
# the BTC leg of a swap, each amount with its own chain's unit.
BTC_SIDE_HELP = ["getswapoffer", "listswapoffers", "publishswapoffer"]

# The exact BTC-side substrings of those three helps: each describes the BTC amount or the BTC leg, never an MNH
# amount or an MNH fee rate. The scan removes exactly these substrings from the help and prohibits the old unit
# names in whatever remains, so an old unit name anywhere else in these helps fails the test (r2).
BTC_SIDE_EXACT = {
    "getswapoffer": [
        "The BTC amount, in satoshi",
        "MNH for BTC",
        "MNH with BTC",
        "BTC per MNH",
    ],
    "listswapoffers": [
        "The BTC amount, in satoshi",
        "MNH for BTC",
        "MNH with BTC",
        "BTC per MNH",
    ],
    "publishswapoffer": [
        "The BTC amount, in satoshi",
        "MNH for BTC",
        "MNH with BTC",
    ],
}

# The MNH amount of every swap help names the base unit of the ticket (r2).
MNH_AMOUNT_TEXT = "The MNH amount, in stone"

# The old unit names, absent from every other RPC help on mnhregtest.
OLD_UNITS = ["sat/vB", "BTC/kvB", " BTC"]
OLD_ATOM = "satoshi"


class FeatureMnhUnitNamesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "mnhregtest"
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]

        self.log.info("estimatesmartfee names the currency MNH (CURRENCY_UNIT), not BTC")
        help_estimatesmartfee = node.help("estimatesmartfee")
        assert "MNH/kvB" in help_estimatesmartfee, help_estimatesmartfee
        assert "BTC/kvB" not in help_estimatesmartfee, help_estimatesmartfee

        self.log.info("sendtoaddress names the fee rate stone/vB (CURRENCY_ATOM) and the amount MNH")
        help_sendtoaddress = node.help("sendtoaddress")
        assert "Specify a fee rate in stone/vB." in help_sendtoaddress, help_sendtoaddress
        assert "The amount in MNH to send." in help_sendtoaddress, help_sendtoaddress

        self.log.info("send carries the composed example of the ticket: MNH and stone/vB in one line")
        help_send = node.help("send")
        assert "stone/vB" in help_send, help_send
        assert "Send 0.2 MNH with a fee rate of 1.1 stone/vB" in help_send, help_send

        self.log.info("fundrawtransaction (the substitute of the deleted settxfee) names both units of the ticket")
        help_fund = node.help("fundrawtransaction")
        assert "Specify a fee rate in stone/vB." in help_fund, help_fund
        assert "Specify a fee rate in MNH/kvB." in help_fund, help_fund

        self.log.info("two errors composed from CURRENCY_ATOM and CURRENCY_UNIT")
        # getnewaddress cannot be the trigger: on mnhregtest MNH-49 refuses it (PQ-only outputs), so the error
        # that wallet_send.py:314 triggers through send is triggered here through sendall, which raises
        # PreventOutdatedOptions before it looks at any recipient.
        assert_raises_rpc_error(-8, "Use fee_rate (stone/vB) instead of feeRate",
                                node.sendall, [], 6, "conservative", 1, {"feeRate": 0.01})
        rawtx = node.createrawtransaction([], [{"data": "aa"}])
        assert_raises_rpc_error(-8, "Cannot specify both fee_rate (stone/vB) and feeRate (MNH/kvB)",
                                node.fundrawtransaction, rawtx, fee_rate=0.1, feeRate=0.1, add_inputs=True)

        self.log.info("no RPC help names the old units outside the BTC-side sites of s6")
        commands = [line.split(maxsplit=1)[0] for line in node.help().splitlines() if line.strip()]
        for command in commands:
            if command in BTC_SIDE_HELP:
                continue
            help_command = node.help(command)
            for unit in OLD_UNITS:
                assert unit not in help_command, f"{command} names {unit}\n{help_command}"
            assert OLD_ATOM not in help_command.lower(), f"{command} names {OLD_ATOM}\n{help_command}"

        self.log.info("the swap helps of s6 keep the BTC side and are scanned with exact exceptions (r2)")
        for command in BTC_SIDE_HELP:
            assert command in commands, f"{command} is not registered on mnhregtest"
            full_help = node.help(command)
            # The BTC side of s6 is still there and keeps satoshi (contract item 3): both sides of the invariant.
            assert "BTC" in full_help, full_help
            assert "in satoshi" in full_help, full_help
            # Every remaining character of this help is scanned like any help.
            scanned = full_help
            for exact in BTC_SIDE_EXACT[command]:
                assert exact in full_help, f"{command} lost the BTC-side text {exact!r}\n{full_help}"
                scanned = scanned.replace(exact, "")
            for unit in OLD_UNITS:
                assert unit not in scanned, f"{command} names {unit} outside the BTC-side text\n{full_help}"
            assert OLD_ATOM not in scanned.lower(), f"{command} names {OLD_ATOM} outside the BTC-side text\n{full_help}"
            # The MNH amount of this swap help names the base unit of the ticket.
            assert MNH_AMOUNT_TEXT in full_help, f"{command} does not name the stone for its MNH amount\n{full_help}"


if __name__ == "__main__":
    FeatureMnhUnitNamesTest(__file__).main()

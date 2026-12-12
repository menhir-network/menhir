#!/usr/bin/env python3
# Copyright (c) 2026-present The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The node names itself Menhir to peers and in its banners.

The user agent that getnetworkinfo reports, and that peers see, is /Menhir:<version>/. The first line of -version and
-help names Menhir for every binary of the build, and the multicall binary names it on -version. The licence text keeps
the Bitcoin Core developers, whose copyright the MIT licence requires to stay named. the build commit is the
second line of -version and part of the startup line of debug.log; it is not in the user agent.
"""

import re
import subprocess
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

VERSION = "0.1.0"
BANNER = "Menhir version v0.1.0 (based on Bitcoin Core v32.1.0)"


class FeatureMnhClientNameTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def output(self, binary, flag):
        return subprocess.run([binary, flag], capture_output=True, text=True, check=True).stdout

    def git_head(self):
        """The short commit of the source tree, or None when it is not a git checkout."""
        result = subprocess.run(["git", "-C", self.config["environment"]["SRCDIR"], "rev-parse", "--short=12", "HEAD"],
                                capture_output=True, text=True)
        return result.stdout.strip() if result.returncode == 0 else None

    def run_test(self):
        self.log.info("getnetworkinfo.subversion carries the Menhir user agent")
        # The framework adds -uacomment=testnode0, which the node puts in brackets after the version.
        subversion = self.nodes[0].getnetworkinfo()["subversion"]
        assert re.fullmatch(rf"/Menhir:{re.escape(VERSION)}(\([^)]*\))?/", subversion), subversion
        assert self.nodes[0].getnetworkinfo()["version"] == 320100
        assert self.nodes[0].getopenrpcinfo()["info"]["version"] == "v0.1.0"
        assert "upstream Bitcoin Core base version" in self.nodes[0].help("getnetworkinfo")
        assert any(peer["subver"] == subversion for peer in self.nodes[1].getpeerinfo())

        self.log.info("-version and -help start with the Menhir banner in each binary; the multicall names it on -version")
        daemon_version = self.output(self.binary_paths.menhird, "-version")
        assert daemon_version.splitlines()[0] == BANNER, daemon_version
        # FormatParagraph rewraps the licence text: compare on single spaces.
        assert "The Bitcoin Core developers" in " ".join(daemon_version.split()), daemon_version
        for binary in (self.binary_paths.menhird, self.binary_paths.menhircli, self.binary_paths.menhirtx,
                       self.binary_paths.menhirutil, self.binary_paths.menhirwallet):
            for flag in ("-version", "-help"):
                first = self.output(binary, flag).splitlines()[0]
                assert first == BANNER, (binary, flag, first)
        assert self.output(self.binary_paths.menhir_bin, "--version").splitlines()[0] == BANNER

        self.log.info("the build commit is the second line of -version and part of the startup log, never the user agent")
        head = self.git_head()
        lines = daemon_version.splitlines()
        build = [line for line in lines if line.startswith("Build: ")]
        if head is None:
            # A build without git information (release tarball) prints no Build line.
            assert build == [], lines
        else:
            assert_equal(len(build), 1)
            assert_equal(lines[1], build[0])
            assert_equal(build[0].removeprefix("Build: ").removesuffix("-dirty"), head)
            startup = [line for line in Path(self.nodes[0].debug_log_path).read_text(encoding="utf8").splitlines()
                       if "[LogPackageVersion]" in line]
            assert len(startup) == 1 and build[0] in startup[0], startup
            assert head not in subversion, subversion


if __name__ == "__main__":
    FeatureMnhClientNameTest(__file__).main()

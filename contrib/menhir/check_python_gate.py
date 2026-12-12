#!/usr/bin/env python3
# Copyright (c) 2026 The Menhir developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Checks that every Python suite under contrib/menhir is in exactly one gate.

A suite is a file named test_*.py or *_test.py below contrib/menhir (__pycache__ excluded). Each suite is listed in one
of two gate files, with a path from the repository root:
  contrib/menhir/python-suites-fast.txt  run by ctest (label menhir-python) through run-python-suite.sh
  contrib/menhir/python-suites-slow.txt  run by contrib/menhir/python-suites.sh --slow
The check fails, naming each problem, when a suite is in neither list, in both, or listed twice; when a listed path is
not a suite of contrib/menhir or has no file. ctest runs it as menhir_python_gate. By hand:
  python3 contrib/menhir/check_python_gate.py [--root DIR]
"""

import argparse
import os
import re
import sys

FAST = "contrib/menhir/python-suites-fast.txt"
SLOW = "contrib/menhir/python-suites-slow.txt"
SUITE = re.compile(r"^(test_.*|.*_test)\.py$")


def suites_on_disk(root):
    found = set()
    for dirpath, dirnames, filenames in os.walk(os.path.join(root, "contrib", "menhir")):
        dirnames[:] = [name for name in dirnames if name != "__pycache__"]
        for name in filenames:
            if SUITE.match(name):
                found.add(os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/"))
    return found


def read_gate(path):
    entries = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            entry = line.split("#", 1)[0].strip()
            if entry:
                entries.append(entry)
    return entries


def problems_of(root):
    """Returns (problems, fast, slow): the problems as text, and the entries of each gate file."""
    fast = read_gate(os.path.join(root, FAST))
    slow = read_gate(os.path.join(root, SLOW))
    problems = []
    for label, entries in (("fast", fast), ("slow", slow)):
        for entry in sorted(set(entries)):
            if entries.count(entry) > 1:
                problems.append("%s: listed twice in the %s gate" % (entry, label))
            if not entry.startswith("contrib/menhir/") or not SUITE.match(os.path.basename(entry)):
                problems.append("%s: not a suite of contrib/menhir, but listed in the %s gate" % (entry, label))
            if not os.path.isfile(os.path.join(root, entry)):
                problems.append("%s: listed in the %s gate, but there is no such file" % (entry, label))
    for entry in sorted(set(fast) & set(slow)):
        problems.append("%s: listed in both gates" % entry)
    for entry in sorted(suites_on_disk(root) - set(fast) - set(slow)):
        problems.append("%s: in neither gate; list it in %s (ctest) or in %s (slow)" % (entry, FAST, SLOW))
    return problems, fast, slow


def main(argv=None):
    parser = argparse.ArgumentParser(description="Checks that every Python suite of contrib/menhir is in a gate.")
    parser.add_argument("--root", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."),
                        help="the repository root (default: the one this file is in)")
    args = parser.parse_args(argv)
    root = os.path.abspath(args.root)
    problems, fast, slow = problems_of(root)
    if problems:
        for problem in problems:
            print("check_python_gate: " + problem, file=sys.stderr)
        print("check_python_gate: FAIL, %d problem(s)" % len(problems), file=sys.stderr)
        return 1
    print("check_python_gate: %d suites in contrib/menhir: %d fast, %d slow, none in neither gate"
          % (len(fast) + len(slow), len(fast), len(slow)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

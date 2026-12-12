#!/bin/sh
# run-python-suite.sh: runs one Python suite of contrib/menhir for the gate (MNH-96 round 2). ctest runs the fast
# suites through it, and contrib/menhir/python-suites.sh --slow runs the slow ones.
#
# usage: contrib/menhir/run-python-suite.sh <suite.py> [suite arguments...]
#
# Exits 1 when the suite fails, and also when every test it ran was skipped: unittest then prints "Ran N tests" and
# "OK (skipped=N)" with the same N, so nothing was checked (test_slhdsa_differential.py without its OpenSSL does exactly
# that). A suite that runs no test at all fails by its own exit status. The suite reads no standard input.
# Environment: MNH_PYTHON (the interpreter, default python3). Its last line is "<suite> <seconds>s rc=<status>".
export LC_ALL=C.UTF-8
set -u

py=${MNH_PYTHON:-python3}
if [ $# -lt 1 ]; then
    echo "usage: $0 <suite.py> [suite arguments...]" >&2
    exit 2
fi
suite=$1
shift
work=$(mktemp -d "${TMPDIR:-/tmp}/menhir-suite.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT

t0=$(date +%s)
( "$py" "$suite" "$@" </dev/null 2>&1; echo $? >"$work/rc" ) | tee "$work/out"
rc=$(cat "$work/rc")
t1=$(date +%s)

ran=$(sed -n 's/^Ran \([0-9][0-9]*\) tests* in .*/\1/p' "$work/out" | tail -n 1)
skipped=$(sed -n 's/^OK .*skipped=\([0-9][0-9]*\).*/\1/p' "$work/out" | tail -n 1)
if [ "$rc" -eq 0 ] && [ -n "$ran" ] && [ "$ran" -gt 0 ] && [ "$skipped" = "$ran" ]; then
    echo "$suite: every test was skipped ($skipped of $ran): nothing was checked, so it is not a pass" >&2
    rc=1
fi
printf '%s %ss rc=%s\n' "$suite" "$((t1 - t0))" "$rc"
exit "$rc"

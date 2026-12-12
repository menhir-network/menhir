#!/bin/sh
# Runs ONE functional command inside a leased port window and releases that window when the command ends, on failure
# and on INT/TERM/HUP too (#4442, MNH-57.17). The only way for agents to take a window; never hold one for the life of
# a ticket. usage: port-run.sh <ticket> <command> [args...]
# Exports TEST_RUNNER_PORT_MIN (and PORT_BASE, same value) and TEST_RUNNER_PORT_RANGE=1667 (5,000-port window, #4614)
# to the command. PORT_LEASE_SH selects the allocator.
export LC_ALL=C.UTF-8
L=${PORT_LEASE_SH:-$(dirname "$0")/port-lease.sh}
[ $# -ge 2 ] || { echo "usage: $0 <ticket> <command> [args...]" >&2; exit 2; }
t=$1
shift
# MNH-66: disk-guard.sh (next to this script) must accept the free space of the current directory's volume first;
# a refusal exits 3 and takes no window
G=${DISK_GUARD_SH:-$(dirname "$0")/disk-guard.sh}
sh "$G" "$t" >&2 || exit $?
# MNH-101.6: a command started inside a leased run (the enclosing port-run.sh exported TEST_RUNNER_PORT_MIN) runs in that
# window and takes no lease of its own: a second acquire waits for a window the enclosing run holds, and stalls ctest.
if [ -n "${TEST_RUNNER_PORT_MIN:-}" ]; then
    echo "port-run: $t runs in the window $TEST_RUNNER_PORT_MIN of the enclosing run" >&2
    export PORT_BASE="$TEST_RUNNER_PORT_MIN" TEST_RUNNER_PORT_RANGE=1667
    exec "$@"
fi
b=$(sh "$L" acquire "$t" $$)
[ -n "$b" ] || { echo "port-run: no window acquired" >&2; exit 1; }
trap 'sh "$L" release "$b"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
echo "port-run: $t holds $b" >&2
TEST_RUNNER_PORT_MIN=$b PORT_BASE=$b TEST_RUNNER_PORT_RANGE=1667 "$@"

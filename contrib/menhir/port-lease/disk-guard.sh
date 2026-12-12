#!/bin/sh
# Free-space guard of the shared host (MNH-66, after the 2026-11-30 incident: the data volume reached 100 % at 07:21 CET
# and the live mnhdevnet relay died on ENOSPC). Prints the free GiB of the volume that holds the current directory.
# Exit 0 when that is at least the floor; otherwise it refuses on stderr and exits 3.
# usage: disk-guard.sh <ticket> [<floor-GiB>]
#   floor: the argument, else MENHIR_DISK_FLOOR_GIB (when set, even empty), else DEFAULT_FLOOR_GIB (measured, in
#   doc/menhir/devnet.md "Disk"). A floor must be a positive number of GiB: 0, a negative, an empty or a non-number is refused.
# Exit: 0 enough free space; 3 refused; 2 usage or an invalid floor; 1 the free space cannot be read (df fails or prints no row).
export LC_ALL=C.UTF-8
# the measured floor of the heaviest lane (MNH-66-r2: peak 7.69 GiB, ceil + 15; doc/menhir/devnet.md "Disk")
DEFAULT_FLOOR_GIB=23

[ -n "$1" ] || { echo "usage: $0 <ticket> [<floor-GiB>]" >&2; exit 2; }
t=$1
if [ $# -ge 2 ]; then fl=$2; else fl=${MENHIR_DISK_FLOOR_GIB-$DEFAULT_FLOOR_GIB}; fi
awk -v x="$fl" 'BEGIN { exit !(x ~ /^[0-9]+(\.[0-9]+)?$/ && x + 0 > 0) }' \
  || { echo "disk-guard: floor '$fl' is not a positive number of GiB" >&2; exit 2; }

d=$(pwd -P)
# the status of df itself decides: a row printed by a df that exits non-zero is no measurement
out=$(df -Pk "$d" 2>/dev/null) || { echo "disk-guard: $t cannot read the free space of $d" >&2; exit 1; }
kib=$(printf '%s\n' "$out" | awk 'NR == 2 { print $4 }')
case $kib in
  ''|*[!0-9]*) echo "disk-guard: $t cannot read the free space of $d" >&2; exit 1 ;;
esac
free=$(awk -v k="$kib" 'BEGIN { printf "%.2f", k / 1048576 }')
if awk -v k="$kib" -v f="$fl" 'BEGIN { exit !(k / 1048576 >= f) }'; then
  echo "disk-guard: $t ok: $free GiB free, floor $fl GiB"
  exit 0
fi
echo "disk-guard: $t refused: $free GiB free, floor $fl GiB" >&2
exit 3

#!/bin/sh
# ops.sh OP...
#
# Run the same sequence of package operations with Slackware's pkgtools on
# one throwaway root and with loaf on another, then compare the two. Runs in
# a user namespace like compare.sh. Operations:
#
#   i:FILE   installpkg FILE        / loaf install FILE
#   r:NAME   removepkg NAME         / loaf remove NAME
#   u:FILE   upgradepkg FILE        / loaf upgrade FILE
#   U:FILE   upgradepkg --reinstall / loaf upgrade --reinstall
#   n:FILE   upgradepkg --install-new / loaf upgrade --install-new
#
# Exit status 0 when the roots match.

here=$(cd "$(dirname "$0")" && pwd)
loaf=$(cd "$here/.." && pwd)/loaf
work=${WORK:-${TMPDIR:-/tmp}/loaf-ops}
[ -x "$loaf" ] || { echo "build loaf first (make)"; exit 1; }
[ $# -gt 0 ] || { echo "usage: ops.sh OP..."; exit 1; }
mkdir -p "$work"

if unshare --map-root-user --map-auto true 2>/dev/null; then
  ns="unshare --map-root-user --map-auto"
else
  ns="unshare -r"
fi

# make file arguments absolute so PACKAGE LOCATION matches in both
ops=
for op in "$@"; do
  kind=${op%%:*} arg=${op#*:}
  case $kind in
    i|u|U|n) arg=$(cd "$(dirname "$arg")" && pwd)/$(basename "$arg") ;;
  esac
  ops="$ops $kind:$arg"
done

$ns sh -c '
  w=$1; l=$2; here=$3; shift 3
  rm -rf "$w/a" "$w/b" "$w/lock"; mkdir -p "$w/a" "$w/b" "$w/lock"
  : > "$w/pkgtools.log"; : > "$w/loaf.log"
  export INSTLOCKDIR=$w/lock
  for op; do
    kind=${op%%:*} arg=${op#*:}
    case $kind in
      i) ROOT=$w/a /sbin/installpkg "$arg" ;            ROOT= "$l" install --root "$w/b" "$arg" ;;
      r) ROOT=$w/a /sbin/removepkg "$arg" ;             ROOT= "$l" remove --root "$w/b" "$arg" ;;
      u) ROOT=$w/a /sbin/upgradepkg "$arg" ;            ROOT= "$l" upgrade --root "$w/b" "$arg" ;;
      U) ROOT=$w/a /sbin/upgradepkg --reinstall "$arg" ; ROOT= "$l" upgrade --root "$w/b" --reinstall "$arg" ;;
      n) ROOT=$w/a /sbin/upgradepkg --install-new "$arg" ; ROOT= "$l" upgrade --root "$w/b" --install-new "$arg" ;;
      *) echo "unknown op $op"; exit 1 ;;
    esac >> "$w/both.log" 2>&1
  done
  python3 -I "$here/treediff.py" "$w/a" "$w/b"
' sh "$work" "$loaf" "$here" $ops
rc=$?
if [ $rc -eq 0 ]; then echo "  + $# operations: roots match"; else echo "  ! roots differ after $# operations"; fi
exit $rc

#!/bin/sh
# compare.sh PACKAGE...
#
# Install each package twice, once with Slackware's installpkg and once with
# loaf, into throwaway roots under $WORK, then compare the two trees and
# package databases. Everything runs in a user namespace: uid 0
# inside, but no real privileges, so a doinst.sh that misbehaves can't touch
# the real system. Exit status is the number of packages that differ.

here=$(cd "$(dirname "$0")" && pwd)
loaf=$(cd "$here/.." && pwd)/loaf
work=${WORK:-${TMPDIR:-/tmp}/loaf-compare}

[ -x "$loaf" ] || { echo "build loaf first (make)"; exit 1; }
[ $# -gt 0 ] || { echo "usage: compare.sh PACKAGE..."; exit 1; }
mkdir -p "$work"

# Map real users and groups too when /etc/subuid allows it, so chown to
# e.g. root:tty works like on a real system. Plain -r maps only root.
if unshare --map-root-user --map-auto true 2>/dev/null; then
  ns="unshare --map-root-user --map-auto"
else
  ns="unshare -r"
  echo "  (no subuid range: only root is mapped, files owned by other users will differ)"
fi

# STACK=1: install every package into the same root, in order (later ones
# land on top of earlier ones, like a real system), then compare once.
if [ -n "$STACK" ]; then
  list=
  for pkg in "$@"; do
    list="$list $(cd "$(dirname "$pkg")" && pwd)/$(basename "$pkg")"
  done
  out=$($ns sh -c '
    w=$1; l=$2; here=$3; shift 3
    rm -rf "$w/a" "$w/b" "$w/lock"
    mkdir -p "$w/a" "$w/b" "$w/lock"
    : > "$w/installpkg.log"; : > "$w/loaf.log"
    for p in "$@"; do
      INSTLOCKDIR=$w/lock MCOOKIE=loafcompare /sbin/installpkg --root "$w/a" "$p" >> "$w/installpkg.log" 2>&1
      INSTLOCKDIR=$w/lock MCOOKIE=loafcompare "$l" install --root "$w/b" "$p" >> "$w/loaf.log" 2>&1 \
        || { echo "    loaf failed on $p:"; tail -5 "$w/loaf.log" | sed "s/^/      /"; exit 1; }
    done
    python3 -I "$here/treediff.py" "$w/a" "$w/b"
  ' sh "$work" "$loaf" "$here" $list)
  if [ $? -eq 0 ]; then
    echo "  + all $# stacked in one root match installpkg"
    exit 0
  fi
  echo "  ! stacked roots differ"
  echo "$out"
  exit 1
fi

bad=0
for pkg in "$@"; do
  # same absolute path for both, so PACKAGE LOCATION matches
  pkg=$(cd "$(dirname "$pkg")" && pwd)/$(basename "$pkg")
  name=$(basename "$pkg")
  out=$($ns sh -c '
    w=$1; p=$2; l=$3; here=$4
    rm -rf "$w/a" "$w/b" "$w/lock"
    mkdir -p "$w/a" "$w/b" "$w/lock"
    INSTLOCKDIR=$w/lock MCOOKIE=loafcompare /sbin/installpkg --root "$w/a" "$p" > "$w/installpkg.log" 2>&1
    INSTLOCKDIR=$w/lock MCOOKIE=loafcompare "$l" install --root "$w/b" "$p" > "$w/loaf.log" 2>&1 \
      || { echo "    loaf failed:"; sed "s/^/      /" "$w/loaf.log"; exit 1; }
    python3 -I "$here/treediff.py" "$w/a" "$w/b"
  ' sh "$work" "$pkg" "$loaf" "$here")
  if [ $? -eq 0 ]; then
    echo "  + $name"
  else
    echo "  ! $name"
    echo "$out"
    bad=$((bad + 1))
  fi
done
echo
echo "  $(($# - bad))/$# match installpkg"
exit $bad

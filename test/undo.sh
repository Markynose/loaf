#!/bin/sh
# undo.sh OLD... -- NEW...
#
# root a: OLD packages, nothing else.
# root b: the same OLD packages, installed from a copy that then gets deleted
# (so loaf has to snapshot them from disk, like on a real system), upgraded to
# NEW, then `loaf undo`. a and b must match, apart from where packages were
# installed from and pkgtools' removal logs.

here=$(cd "$(dirname "$0")" && pwd)
loaf=$(cd "$here/.." && pwd)/loaf
work=${WORK:-${TMPDIR:-/tmp}/loaf-undo}
mkdir -p "$work"

if unshare --map-root-user --map-auto true 2>/dev/null; then
  ns="unshare --map-root-user --map-auto"
else
  ns="unshare -r"
fi

old= new= side=old
for a in "$@"; do
  [ "$a" = "--" ] && { side=new; continue; }
  f=$(cd "$(dirname "$a")" && pwd)/$(basename "$a")
  if [ $side = old ]; then old="$old $f"; else new="$new $f"; fi
done

$ns sh -c '
  w=$1; l=$2; here=$3; old=$4; new=$5
  rm -rf "$w/a" "$w/b" "$w/lock" "$w/copy"; mkdir -p "$w/a" "$w/b" "$w/lock" "$w/copy"
  export INSTLOCKDIR=$w/lock
  for f in $old; do cp "$f" "$w/copy/"; done
  for f in $old; do
    "$l" install --root "$w/a" "$f" > /dev/null 2>&1
    "$l" install --root "$w/b" "$w/copy/$(basename "$f")" > /dev/null 2>&1
  done
  rm -rf "$w/copy"
  "$l" upgrade --root "$w/b" $new > "$w/upgrade.log" 2>&1
  "$l" log --root "$w/b" > "$w/log.txt" 2>&1
  "$l" undo --root "$w/b" -y > "$w/undo.log" 2>&1 || { echo "    undo failed:"; sed "s/^/      /" "$w/undo.log"; exit 1; }
  LOOSE=1 python3 -I "$here/treediff.py" "$w/a" "$w/b"
' sh "$work" "$loaf" "$here" "$old" "$new"
rc=$?
if [ $rc -eq 0 ]; then echo "  + after upgrade and undo, the root matches the one that was never upgraded"; else echo "  ! undo left differences"; fi
exit $rc

#!/bin/sh
# edge.sh: corner cases the sample packages don't hit, each checked against
# installpkg the same way compare.sh does. Builds tiny packages by hand.
#
#   dirlink   package has opt/app/ but the system has opt/app -> opt/real
#             (tar --keep-directory-symlink keeps the symlink)
#   inway     a symlink sits where the package puts a regular file
#   dotslash  package made without makepkg: every name starts with ./
#   clocale   non-ASCII file name, installed under LC_ALL=C
#   links*    a big makepkg symlink block at the end of doinst.sh, which loaf
#             does itself: plain, with a dir that isnt there, a name thats a
#             dir or a symlink to one, an exit before it, set -e, links only

here=$(cd "$(dirname "$0")" && pwd)
loaf=$(cd "$here/.." && pwd)/loaf
work=${WORK:-${TMPDIR:-/tmp}/loaf-edge}
rm -rf "$work"
mkdir -p "$work/pkgs"

if unshare --map-root-user --map-auto true 2>/dev/null; then
  ns="unshare --map-root-user --map-auto"
else
  ns="unshare -r"
fi

# build NAME [makepkg-style names: yes|no]
build() {
  st=$work/stage-$1
  ( cd "$st" && if [ "$2" = no ]; then
      tar --owner=0 --group=0 -cJf "$work/pkgs/$1-1.0-noarch-1.txz" .
    else
      tar --owner=0 --group=0 --transform 's,^\./\(.\),\1,' -cJf "$work/pkgs/$1-1.0-noarch-1.txz" .
    fi )
}

stage() {
  st=$work/stage-$1
  mkdir -p "$st/install"
  printf '%s: %s (edge case test)\n%s:\n%s: built by edge.sh\n' "$1" "$1" "$1" "$1" > "$st/install/slack-desc"
}

stage dirlink
mkdir -p "$work/stage-dirlink/opt/app"
echo hello > "$work/stage-dirlink/opt/app/file"
build dirlink

stage inway
mkdir -p "$work/stage-inway/usr/bin"
echo '#!/bin/sh' > "$work/stage-inway/usr/bin/tool"
chmod 755 "$work/stage-inway/usr/bin/tool"
build inway

stage dotslash
mkdir -p "$work/stage-dotslash/usr/share/dotslash"
echo data > "$work/stage-dotslash/usr/share/dotslash/data"
build dotslash no

stage clocale
mkdir -p "$work/stage-clocale/usr/share/clocale"
echo x > "$work/stage-clocale/usr/share/clocale/Főtanúsítvány.txt"
build clocale

# links NAME HEAD: 40 makepkg link lines after HEAD, plus the awkward ones
links() {
  stage "$1"
  mkdir -p "$work/stage-$1/usr/lib/real" "$work/stage-$1/usr/bin"
  echo lib > "$work/stage-$1/usr/lib/real/libx.so.1"
  {
    printf '%s\n' "$2"
    i=0
    while [ $i -lt 40 ]; do
      echo "( cd usr/lib ; rm -rf libx$i.so )"
      echo "( cd usr/lib ; ln -sf real/libx.so.1 libx$i.so )"
      i=$((i + 1))
    done
    echo "( cd usr/nothere ; rm -rf stray )"
    echo "( cd usr/nothere ; ln -sf usr/lib stray )"
    echo "( cd usr/bin ; rm -rf wasdir )"
    echo "( cd usr/bin ; ln -sf ../lib wasdir )"
    echo "( cd usr/bin ; ln -sf ../lib/real todir )"
    echo "( cd usr/bin ; rm -rf wasfile )"
    echo "( cd usr/bin ; ln -sf ../lib/real/libx.so.1 wasfile )"
  } > "$work/stage-$1/install/doinst.sh"
  build "$1"
}
links links ''
links linksexit 'exit 0'
links linkserrexit 'set -e'
links linksonly ''
sed -i '/^$/d' "$work/stage-linksonly/install/doinst.sh"
build linksonly

# case NAME PREP [ENV]: PREP runs inside each fresh root before installing
check() {
  name=$1 prep=$2 env=$3
  pkg=$work/pkgs/$name-1.0-noarch-1.txz
  out=$($ns sh -c '
    w=$1; p=$2; l=$3; here=$4; prep=$5; env=$6
    rm -rf "$w/a" "$w/b"; mkdir -p "$w/a" "$w/b" "$w/lock"
    for r in a b; do ( cd "$w/$r" && eval "$prep" ); done
    env $env INSTLOCKDIR=$w/lock MCOOKIE=edge /sbin/installpkg --root "$w/a" "$p" > "$w/installpkg.log" 2>&1
    env $env INSTLOCKDIR=$w/lock MCOOKIE=edge "$l" install --root "$w/b" "$p" > "$w/loaf.log" 2>&1 \
      || { echo "    loaf failed:"; sed "s/^/      /" "$w/loaf.log"; exit 1; }
    python3 -I "$here/treediff.py" "$w/a" "$w/b"
  ' sh "$work" "$pkg" "$loaf" "$here" "$prep" "$env")
  if [ $? -eq 0 ]; then echo "  + $name"; else echo "  ! $name"; echo "$out"; bad=$((bad + 1)); fi
}

bad=0
check dirlink  'mkdir -p opt/real && ln -s real opt/app'
check inway    'mkdir -p usr/bin usr/lib && echo old > usr/lib/old && ln -s ../lib/old usr/bin/tool'
check dotslash ':'
check clocale  ':' 'LC_ALL=C'
check clocale  ':' 'LC_ALL=en_US.UTF-8'
prep='mkdir -p usr/bin/wasdir/sub usr/lib && echo x > usr/bin/wasdir/sub/f && echo y > usr/bin/wasfile && mkdir -p usr/elsewhere && ln -s ../elsewhere usr/bin/todir'
for n in links linksexit linkserrexit linksonly; do check $n "$prep"; done
echo
echo "  $((9 - bad))/9 edge cases match installpkg"
exit $bad

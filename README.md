# loaf

a package manager for slack, in le C

installs, removes and upgrades exactly like installpkg, removepkg and
upgradepkg, so /var/lib/pkgtools ends up the same as if pkgtools did it. on
top of that: packages from signed repos, every change logged and undoable,
and a check of the system against the original packages

## what it does

- repos: official slackware, 3rd party binary repos (alien and such) and
  slackbuilds.org, each with its own pinned gpg key. an index only gets used
  once CHECKSUMS.md5 checks out against the key and the index matches it.
  every package gets checked again (md5 and its own .asc) before it goes in
- install, remove, upgrade: by name from the repos or from package files.
  `repo/name` picks a repo, if more than one has it loaf asks. upgrades stick
  to the repo a package came from
- undo: every install, remove and upgrade is a transaction. before anything
  gets removed or replaced loaf keeps an installable copy of it (the original
  package if its still around, else a snapshot from disk). `loaf undo` puts
  it back
- check and fix: missing files, changed files and permissions, broken db
  entries, files shared between packages. hashes come from the original
  packages (`loaf check --deep` downloads them once). `loaf fix` reinstalls
  whats broken, as one change you can undo
- slackbuilds.org: `loaf install` builds SlackBuilds too, REQUIRES first (from
  a binary repo when one has it). the SlackBuild tarball gets checked against
  SBo's key, the sources against the md5 in the .info. builds run as you, never
  as root, in a user namespace so makepkg still makes root-owned packages.
  sources, build trees and logs go in ~/.cache/loaf. `loaf upgrade` rebuilds
  SBo packages on a new version or a BUILD bump, and afterwards looks at what
  every SBo package links against. one that lost a library gets offered a
  rebuild, or `loaf upgrade --rebuild NAME` does it whenever
- upgrades show each package's ChangeLog entry and flag security fixes. on
  -current they also offer what Pat added (only from series you mostly have,
  so no kde/ if you skipped kde/), and after upgrading they ask about whatever
  he dropped thats still installed. a no to the new ones sticks
- deps loaf installs get remembered as deps. remove what needed them and loaf
  offers to take them out too, once nothing else needs them
- `--dry-run` on everything that changes the system

## building

needs libcurl, gpgme, sqlite3, libgcrypt and libarchive, a full slackware
install has all of them

    make

## installing

as a slackware package, the first time:

    make dist
    su -c 'packaging/loaf.SlackBuild'
    su -c 'installpkg /tmp/loaf-*_loaf.txz'

after that loaf builds itself: `make dist && loaf upgrade ./packaging`

or straight from the tree:

    su -c 'make install'

the config goes to /etc/loaf/loaf.conf (as .new if theres one already). tab
completion for bash and zsh comes along, for commands and package names

## first run

pin each repo's key once, then fetch the indexes:

    loaf key slackware64
    loaf key alien
    loaf key sbo
    loaf update

loaf shows the key's fingerprint before pinning it. check it against one you
got somewhere other than the mirror, the mirror vouching for itself doesnt
count

run it as yourself. when a command needs root loaf runs itself again through
doas (if /etc/doas.conf exists) or sudo. `elevate =` in loaf.conf picks one,
`none` turns it off. dry runs, search, info, repos and log never ask.
started as root itself, loaf builds as a `pkgbuild` user and offers to make one
the first time

builds need a subuid range for whoever builds (/etc/subuid), so
`unshare --map-root-user --map-auto` works

## using it

    loaf search mesa              find packages (-d searches descriptions)
    loaf search alien/            everything in one repo
    loaf search -b                SlackBuilds that only repack a prebuilt binary
    loaf info ffmpeg              all about a package, from every repo
    loaf install bwbar            install from the repos
    loaf install ./foo.txz        install a package file
    loaf install sbo/ffmpegfs     build it and its REQUIRES (-j N for cores, all by default)
    loaf install ./mything        build a SlackBuild from a local dir (NAME.info optional)
    loaf upgrade                  upgrade everything
    loaf upgrade -n               show what would be upgraded
    loaf remove bwbar
    loaf log                      what loaf changed
    loaf undo                     put the last change back
    loaf check                    look for missing and changed files
    loaf clean                    drop old downloads and build leftovers
    loaf fix                      reinstall whatever check found broken
    loaf new-configs              go through .new config files
    loaf owns /usr/bin/foo        which installed package a file came from
    loaf provides libfoo.so.3     which package in the repos has it

`--root DIR` works on a system mounted somewhere else, like ROOT= for
pkgtools. `ignore = kernel-*` in the config keeps packages out of
`loaf upgrade`

## testing

the tests install the same packages with pkgtools and with loaf into
throwaway roots inside a user namespace, then compare every file and every
db entry. nothing outside the test dir gets touched

    test/compare.sh PACKAGE...          installpkg vs loaf install
    test/ops.sh i:FILE u:FILE r:NAME    any mix of install, upgrade, remove
    test/undo.sh OLD... -- NEW...       upgrade then undo, against the old root
    test/edge.sh                        hand-made corner cases

test/samples.py downloads verified test packages from the synced repos

## license

BSD-2-Clause, see LICENSE

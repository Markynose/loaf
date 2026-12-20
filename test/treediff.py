#!/usr/bin/python3 -I
"""treediff.py A B: compare two install roots, print every difference.

Compared: what exists, file type, permission bits, owner, size, contents,
symlink targets, extended attributes, which paths are hardlinked together,
and mtimes of regular files that came out of the package. Skipped: loaf's
own state (var/lib/loaf), and mtimes of anything made at install time
(doinst.sh output, the package database, directories, symlinks).
Exit status 0 when the roots match.
"""
import difflib
import hashlib
import os
import re
import stat
import sys

SKIP = ('var/lib/loaf',)
# LOOSE=1 (undo.sh): ignore pkgtools' removal logs and the db lines saying where
# a package came from and how big the file was, undo reinstalls from a copy
LOOSE = os.environ.get('LOOSE') == '1'
if LOOSE:
    SKIP += ('var/log/pkgtools', 'var/log/removed_')
LOOSE_LINES = ('PACKAGE LOCATION:', 'COMPRESSED PACKAGE SIZE:', 'UNCOMPRESSED PACKAGE SIZE:')


def db_digest(full):
    h = hashlib.sha256()
    for line in open(full, 'rb'):
        if not line.decode(errors='replace').startswith(LOOSE_LINES):
            h.update(line)
    return h.hexdigest()
INSTALL_TIME = ('var/lib/pkgtools', 'var/log')


def packaged(root):
    """Paths that come out of a package (FILE LIST entries), so their mtimes
    are the package's and must match. Anything else was made at install time."""
    paths = set()
    d = os.path.join(root, 'var/lib/pkgtools/packages')
    for name in os.listdir(d) if os.path.isdir(d) else []:
        in_list = False
        for line in open(os.path.join(d, name), errors='replace'):
            line = line.rstrip('\n')
            if line == 'FILE LIST:':
                in_list = True
            elif in_list:
                paths.add(line.rstrip('/'))
    return paths


# upgradepkg stamps the time into renamed entries, and installpkg leftovers
# carry a random cookie: the two runs can't agree on those, so normalise them
VOLATILE = [(re.compile(r'-upgraded-\d{4}-\d\d-\d\d,\d\d:\d\d:\d\d'), '-upgraded-TIME'),
            (re.compile(r'installpkg-[0-9a-f]{32}'), 'installpkg-COOKIE')]


def norm(rel):
    for rx, sub in VOLATILE:
        rel = rx.sub(sub, rel)
    return rel


def scan(root, keep_mtime):
    out, inodes = {}, {}
    for dp, dns, fns in os.walk(root):
        for n in dns + fns:
            full = os.path.join(dp, n)
            rel = os.path.relpath(full, root)
            if rel.startswith(SKIP):
                continue
            st = os.lstat(full)
            e = {'type': stat.S_IFMT(st.st_mode), 'mode': oct(stat.S_IMODE(st.st_mode)),
                 'uid': st.st_uid, 'gid': st.st_gid}
            if stat.S_ISREG(st.st_mode):
                h = hashlib.sha256()
                with open(full, 'rb') as f:
                    for chunk in iter(lambda: f.read(1 << 16), b''):
                        h.update(chunk)
                e['size'] = st.st_size
                e['sha256'] = h.hexdigest()
                if LOOSE and rel.startswith('var/lib/pkgtools/packages/'):
                    del e['size']
                    e['sha256'] = db_digest(full)
                if rel in keep_mtime and not rel.startswith(INSTALL_TIME):
                    e['mtime'] = int(st.st_mtime)
                if st.st_nlink > 1:
                    inodes.setdefault(st.st_ino, []).append(rel)
            elif stat.S_ISLNK(st.st_mode):
                e['target'] = os.readlink(full)
            try:
                names = os.listxattr(full, follow_symlinks=False)
                e['xattr'] = {k: os.getxattr(full, k, follow_symlinks=False) for k in sorted(names)}
            except OSError:
                pass
            out[rel] = e
    for group in inodes.values():
        for rel in group:
            out[rel]['links'] = sorted(norm(g) for g in group)
    return {norm(rel): e for rel, e in out.items()}


def main():
    a_root, b_root = sys.argv[1], sys.argv[2]
    # two empty roots would "match": make sure installpkg really installed something
    if not os.listdir(os.path.join(a_root, 'var/lib/pkgtools/packages')):
        print('    installpkg installed nothing, so there is nothing to compare against')
        return 1
    keep = packaged(a_root)
    a, b = scan(a_root, keep), scan(b_root, keep)
    diffs = []
    for rel in sorted(set(a) | set(b)):
        if rel not in b:
            diffs.append(f'only installpkg: {rel}')
        elif rel not in a:
            diffs.append(f'only loaf:       {rel}')
        else:
            for k in sorted(set(a[rel]) | set(b[rel])):
                va, vb = a[rel].get(k), b[rel].get(k)
                if va != vb:
                    if k == 'sha256' and rel.startswith(('var/lib/pkgtools/', 'var/log/pkgtools/')) \
                            and 'TIME' not in rel and 'COOKIE' not in rel:
                        with open(os.path.join(a_root, rel), errors='replace') as fa, \
                             open(os.path.join(b_root, rel), errors='replace') as fb:
                            d = difflib.unified_diff(fa.readlines(), fb.readlines(),
                                                     'installpkg', 'loaf', n=1)
                            diffs.append(f'{rel}: database entry differs\n' +
                                         ''.join('      ' + line for line in list(d)[:40]))
                    else:
                        diffs.append(f'{rel}: {k} installpkg={va!r} loaf={vb!r}')
    for d in diffs[:60]:
        print('    ' + d.rstrip())
    if len(diffs) > 60:
        print(f'    ... and {len(diffs) - 60} more')
    return 1 if diffs else 0


if __name__ == '__main__':
    sys.exit(main())

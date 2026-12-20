#!/usr/bin/python3 -I
"""samples.py CONFIG DEST NAME...: download test packages.

Looks each NAME up in loaf's synced index, downloads the package file from
its repo into DEST, and checks it against the repo's CHECKSUMS.md5 that
`loaf update` already verified with gpg. Run `loaf update` first.
"""
import hashlib
import os
import sqlite3
import sys
import urllib.request


def conf_values(path):
    vals, repos, cur = {}, {}, None
    base = os.path.dirname(os.path.abspath(path))
    for line in open(path):
        line = line.strip()
        if not line or line[0] in '#;':
            continue
        if line.startswith('['):
            cur = line[1:-1].strip()
            repos[cur] = {}
        elif '=' in line:
            k, v = (x.strip() for x in line.split('=', 1))
            if cur:
                repos[cur][k] = v
            else:
                vals[k] = v if v.startswith('/') else os.path.join(base, v)
    return vals, repos


def main():
    conf, dest, names = sys.argv[1], sys.argv[2], sys.argv[3:]
    vals, repos = conf_values(conf)
    db = sqlite3.connect(f"file:{vals.get('db', '/var/lib/loaf/loaf.db')}?mode=ro", uri=True)
    cache = vals.get('cache', '/var/cache/loaf')
    os.makedirs(dest, exist_ok=True)
    for want in names:
        repo_hint, _, name = want.rpartition('/')
        q = ('SELECT r.name, p.location, p.file FROM pkg p JOIN repo r ON r.id = p.repo'
             ' WHERE p.name = ? AND p.file IS NOT NULL' + (' AND r.name = ?' if repo_hint else '') +
             ' ORDER BY r.priority DESC LIMIT 1')
        row = db.execute(q, (name, repo_hint) if repo_hint else (name,)).fetchone()
        if not row:
            print(f'  ! {want}: not in the index')
            continue
        repo, loc, fname = row
        rel = f'{loc}/{fname}'
        out = os.path.join(dest, fname)
        sums = os.path.join(cache, 'repos', repo, 'CHECKSUMS.md5')
        expect = None
        for line in open(sums, errors='replace'):
            parts = line.split()
            if len(parts) == 2 and parts[1] == rel:
                expect = parts[0]
        if not expect:
            print(f'  ! {want}: {rel} not in CHECKSUMS.md5')
            continue
        if not os.path.exists(out):
            url = repos[repo]['url'].rstrip('/') + '/' + rel[2:]
            urllib.request.urlretrieve(url, out + '.part')
            os.rename(out + '.part', out)
        got = hashlib.md5(open(out, 'rb').read()).hexdigest()
        if got != expect:
            os.unlink(out)
            print(f'  ! {want}: md5 mismatch, deleted')
            continue
        print(f'  + {fname}')


if __name__ == '__main__':
    main()

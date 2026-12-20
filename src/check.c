#include "loaf.h"

#include <archive.h>
#include <archive_entry.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <gcrypt.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct ent {
	char *full, *doinst;
	char **files;
	int nfiles;
	char *bad;
};

struct own { const char *path; int ent; char *owners; };

struct prob { int ent; char *path, *what; };

struct report {
	struct ent *e;
	int ne, nbad, nmissing, nchanged, nconfig, nshared, nbase, nhidden, nunreadable, noverlap, nregen;
	struct prob *missing, *changed, *config, *overlap, *regen;
	int *needfix;
	struct own *shared;
	char **nobase;
	int nnobase;
};

static int sha256_file(const char *path, char out[65])
{
	unsigned char buf[65536], *d;
	gcry_md_hd_t h;
	ssize_t n;
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return -1;
	crypto_init();
	gcry_md_open(&h, GCRY_MD_SHA256, 0);
	while ((n = read(fd, buf, sizeof buf)) > 0)
		gcry_md_write(h, buf, (size_t)n);
	close(fd);
	d = gcry_md_read(h, GCRY_MD_SHA256);
	for (int i = 0; i < 32; i++)
		sprintf(out + i * 2, "%02x", d[i]);
	gcry_md_close(h);
	return n < 0 ? -1 : 0;
}

static int has_line(const char *db, const char *line)
{
	size_t l = strlen(line);

	for (const char *p = db; (p = strstr(p, line)); p++)
		if ((p == db || p[-1] == '\n') && (p[l] == '\n' || !p[l]))
			return 1;
	return 0;
}

static int load(const char *root, struct ent **out)
{
	char *dir = xasprintf("%s/var/lib/pkgtools/packages", root ? root : "");
	struct ent *v = NULL;
	struct dirent *d;
	int n = 0;
	DIR *dd = opendir(dir);

	if (!dd)
		die("cant read %s", dir);
	while ((d = readdir(dd))) {
		char *p, *db, *head, *list, *s;
		struct ent *e;

		if (d->d_name[0] == '.')
			continue;
		p = xasprintf("%s/%s", dir, d->d_name);
		db = slurp_file(p);
		free(p);
		v = xrealloc(v, (n + 1) * sizeof *v);
		e = &v[n++];
		memset(e, 0, sizeof *e);
		e->full = xstrdup(d->d_name);
		if (!db) {
			e->bad = xstrdup("cant read it");
			continue;
		}
		head = xasprintf("PACKAGE NAME:     %s\n", d->d_name);
		if (strstr(d->d_name, "-upgraded-"))
			e->bad = xstrdup("left over from an upgrade that didnt finish");
		else if (strncmp(db, head, strlen(head)))
			e->bad = xstrdup("PACKAGE NAME doesnt match the file name");
		else if (!strstr(db, "\nCOMPRESSED PACKAGE SIZE:") || !strstr(db, "\nUNCOMPRESSED PACKAGE SIZE:") ||
			 !strstr(db, "\nPACKAGE LOCATION:") || !strstr(db, "\nPACKAGE DESCRIPTION:\n"))
			e->bad = xstrdup("header lines missing");
		else if (!(list = strstr(db, "\nFILE LIST:\n")))
			e->bad = xstrdup("no FILE LIST");
		free(head);
		if (!e->bad && has_line(db, "install/doinst.sh")) {
			p = xasprintf("%s/var/lib/pkgtools/scripts/%s", root ? root : "", e->full);
			if (access(p, R_OK) != 0)
				e->bad = xstrdup("lists install/doinst.sh but the script isnt in scripts/");
			free(p);
		}
		if (!e->bad && (list = strstr(db, "\nFILE LIST:\n"))) {
			for (s = list + 12; *s;) {
				char *nl = strchr(s, '\n'), *line = xasprintf("%.*s", nl ? (int)(nl - s) : (int)strlen(s), s);
				size_t l = strlen(line);

				if (l && line[l - 1] != '/' && strcmp(line, "./") && strcmp(line, "install") &&
				    strncmp(line, "install/", 8)) {
					e->files = xrealloc(e->files, (e->nfiles + 1) * sizeof *e->files);
					e->files[e->nfiles++] = name_unquote(line);
				}
				free(line);
				s = nl ? nl + 1 : s + strlen(s);
			}
			p = xasprintf("%s/var/lib/pkgtools/scripts/%s", root ? root : "", e->full);
			e->doinst = slurp_file(p);
			free(p);
		}
		free(db);
	}
	closedir(dd);
	free(dir);
	*out = v;
	return n;
}

static int cmp_own(const void *a, const void *b)
{
	return strcmp(((const struct own *)a)->path, ((const struct own *)b)->path);
}

static void add(struct prob **v, int *n, int ent, const char *path, const char *what)
{
	*v = xrealloc(*v, (*n + 1) * sizeof **v);
	(*v)[*n].ent = ent;
	(*v)[*n].path = xstrdup(path);
	(*v)[*n].what = xstrdup(what);
	(*n)++;
}

static sqlite3 *state_maybe(const char *root, int rw)
{
	char *p = xasprintf("%s/var/lib/loaf/state.db", root ? root : "");
	sqlite3 *db = NULL;

	if (rw || access(p, W_OK) == 0)
		db = state_open(root);
	else if (access(p, R_OK) == 0 && sqlite3_open_v2(p, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK)
		db = NULL;
	free(p);
	return db;
}

// devs nodes sit under the devtmpfs on /dev: hidden, not gone
static int under_mount(const char *rp, const char *path)
{
	const char *sl = strchr(path, '/');
	char *top, *r0 = xasprintf("%s/", rp);
	struct stat a, b;
	int hidden;

	if (!sl) {
		free(r0);
		return 0;
	}
	top = xasprintf("%s/%.*s", rp, (int)(sl - path), path);
	hidden = stat(r0, &a) == 0 && stat(top, &b) == 0 && a.st_dev != b.st_dev;
	free(top), free(r0);
	return hidden;
}

static int script_rebuilds(const char *all, const char *path)
{
	const char *base = strrchr(path, '/') ? strrchr(path, '/') + 1 : path;
	char *dir = xasprintf("%.*s", (int)(base - path - (base > path)), path);
	int yes = 0;

	if (!strcmp(base, "fonts.dir") || !strcmp(base, "fonts.scale"))
		yes = (strstr(all, "mkfontdir") || strstr(all, "mkfontscale")) && strstr(all, dir);
	else if (strstr(path, "/graphviz/config"))
		yes = strstr(all, "dot -c") != NULL;
	else
		yes = strstr(all, path) != NULL;
	free(dir);
	return yes;
}

static void analyze(const char *root, sqlite3 *st, struct report *r, int quiet)
{
	struct own *own = NULL;
	size_t no = 0;
	const char *rp = root ? root : "";
	sqlite3_stmt *q = NULL, *acc = NULL;

	memset(r, 0, sizeof *r);
	r->ne = load(root, &r->e);
	r->needfix = xmalloc(r->ne * sizeof *r->needfix);
	sqlite3_stmt *other = NULL;
	struct buf_ { char *s; size_t n; } all = { xstrdup(""), 0 };

	if (st) {
		sqlite3_stmt *v = db_prep(st, "PRAGMA user_version");
		int ver = sqlite3_step(v) == SQLITE_ROW ? sqlite3_column_int(v, 0) : 0;

		sqlite3_finalize(v);
		q = db_prep(st, ver >= 3 ? "SELECT path, mode, size, sha256 FROM file WHERE pkg = ?1 AND type = 'f'"
					   " UNION ALL SELECT path, mode, size, sha256 FROM baseline WHERE pkg = ?1"
					 : "SELECT path, mode, size, sha256 FROM file WHERE pkg = ?1 AND type = 'f'");
		acc = ver >= 3 ? db_prep(st, "SELECT sha256, mode FROM accepted WHERE path = ?1") : NULL;
		other = db_prep(st, ver >= 3 ? "SELECT pkg, sha256 FROM baseline WHERE path = ?1 AND pkg != ?2"
					       " UNION ALL SELECT pkg, sha256 FROM file WHERE path = ?1 AND pkg != ?2"
					     : "SELECT pkg, sha256 FROM file WHERE path = ?1 AND pkg != ?2");
	}
	for (int i = 0; i < r->ne; i++) {
		size_t l = r->e[i].doinst ? strlen(r->e[i].doinst) : 0;

		all.s = xrealloc(all.s, all.n + l + 2);
		if (l)
			memcpy(all.s + all.n, r->e[i].doinst, l);
		all.n += l;
		all.s[all.n++] = '\n';
		all.s[all.n] = 0;
	}
	for (int i = 0; i < r->ne; i++) {
		struct ent *e = &r->e[i];
		int based = 0;

		r->needfix[i] = 0;
		if (!quiet) {
			ui_total("checking", i, r->ne);
			ui_status("%s", e->full);
		}
		if (e->bad) {
			r->nbad++;
			r->needfix[i] = !strstr(e->bad, "-upgraded") && !strstr(e->bad, "left over");
			continue;
		}
		for (int k = 0; k < e->nfiles; k++) {
			char *p = xasprintf("%s/%s", rp, e->files[k]);
			struct stat sb;

			own = xrealloc(own, (no + 1) * sizeof *own);
			own[no].path = e->files[k];
			own[no++].ent = i;
			if (lstat(p, &sb) < 0 && errno != ENOENT) {
				r->nunreadable++;
			} else if (lstat(p, &sb) < 0) {
				char *to = doinst_moved_to(e->doinst, e->files[k]), *tp = to ? xasprintf("%s/%s", rp, to) : NULL;
				char *inc = strstr(e->files[k], "/incoming/");

				// glibc's doinst does mv incoming/* .
				if ((!tp || lstat(tp, &sb) < 0) && inc) {
					free(tp);
					tp = xasprintf("%s/%.*s%s", rp, (int)(inc - e->files[k] + 1), e->files[k], inc + 10);
				}
				if (tp && lstat(tp, &sb) == 0) {
					;
				} else if (tp && errno != ENOENT) {
					r->nunreadable++;
				} else if (under_mount(rp, e->files[k])) {
					r->nhidden++;
				} else {
					add(&r->missing, &r->nmissing, i, e->files[k], "missing");
					r->needfix[i] = 1;
				}
				free(to), free(tp);
			}
			free(p);
		}
		if (!q)
			goto nobase;
		sqlite3_bind_text(q, 1, e->full, -1, SQLITE_STATIC);
		while (sqlite3_step(q) == SQLITE_ROW) {
			const char *path = (const char *)sqlite3_column_text(q, 0), *want = (const char *)sqlite3_column_text(q, 3);
			unsigned mode = (unsigned)sqlite3_column_int(q, 1);
			long long size = sqlite3_column_int64(q, 2);
			char *p, got[65];
			struct stat sb;
			const char *what = NULL;

			based = 1;
			if (!strncmp(path, "./", 2))
				path += 2;
			p = xasprintf("%s/%s", rp, path);
			if (lstat(p, &sb) < 0) {
				free(p);
				continue;
			}
			if (!S_ISREG(sb.st_mode))
				what = "not a regular file anymore";
			else if (sb.st_size != size || (want && sha256_file(p, got) == 0 && strcmp(got, want)))
				what = "contents changed";
			else if ((sb.st_mode & 07777) != (mode & 07777))
				what = "permissions changed";
			if (what && acc) {
				sqlite3_bind_text(acc, 1, path, -1, SQLITE_STATIC);
				if (sqlite3_step(acc) == SQLITE_ROW && S_ISREG(sb.st_mode) &&
				    sqlite3_column_int(acc, 1) == (int)(sb.st_mode & 07777) &&
				    (sha256_file(p, got) == 0 && !strcmp(got, (const char *)sqlite3_column_text(acc, 0))))
					what = NULL;
				sqlite3_reset(acc);
			}
			if (what && other && S_ISREG(sb.st_mode) && sha256_file(p, got) == 0) {
				sqlite3_bind_text(other, 1, path, -1, SQLITE_STATIC);
				sqlite3_bind_text(other, 2, e->full, -1, SQLITE_STATIC);
				while (sqlite3_step(other) == SQLITE_ROW) {
					const char *h = (const char *)sqlite3_column_text(other, 1);

					if (h && !strcmp(h, got)) {
						char *from = xasprintf("the copy from %s", sqlite3_column_text(other, 0));

						add(&r->overlap, &r->noverlap, i, path, from);
						free(from);
						what = NULL;
						break;
					}
				}
				sqlite3_reset(other);
			}
			// only if a script names the file or runs mkfontdir or dot -c.
			// half of them mention usr/bin, that alone excuses nothing
			if (what && strncmp(path, "etc/", 4) && script_rebuilds(all.s, path)) {
				add(&r->regen, &r->nregen, i, path, "rewritten by an install script");
				what = NULL;
			}
			if (what) {
				if (!strncmp(path, "etc/", 4)) {
					add(&r->config, &r->nconfig, i, path, what);
				} else {
					add(&r->changed, &r->nchanged, i, path, what);
					r->needfix[i] = 1;
				}
			}
			free(p);
		}
		sqlite3_reset(q);
nobase:
		if (based) {
			r->nbase++;
		} else {
			r->nobase = xrealloc(r->nobase, (r->nnobase + 1) * sizeof *r->nobase);
			r->nobase[r->nnobase++] = e->full;
		}
	}
	if (q)
		sqlite3_finalize(q);
	if (acc)
		sqlite3_finalize(acc);
	if (other)
		sqlite3_finalize(other);
	free(all.s);

	qsort(own, no, sizeof *own, cmp_own);
	for (size_t i = 0; i + 1 < no; i++) {
		size_t j = i;
		char *who;

		if (strcmp(own[i].path, own[i + 1].path))
			continue;
		who = xstrdup(r->e[own[i].ent].full);
		while (j + 1 < no && !strcmp(own[j + 1].path, own[i].path)) {
			char *t;

			j++;
			if (own[j].ent == own[j - 1].ent)
				continue;
			t = xasprintf("%s, %s", who, r->e[own[j].ent].full);
			free(who);
			who = t;
		}
		if (strchr(who, ',')) {
			r->shared = xrealloc(r->shared, (r->nshared + 1) * sizeof *r->shared);
			r->shared[r->nshared] = own[i];
			r->shared[r->nshared++].owners = who;
		} else {
			free(who);
		}
		i = j;
	}
	free(own);
	if (!quiet) {
		ui_total(NULL, 0, 0);
		ui_clear();
	}
}

static int baseline_from(sqlite3 *st, const char *full, const char *pkgfile)
{
	struct archive *a = archive_read_new();
	struct archive_entry *e;
	sqlite3_stmt *ins = db_prep(st, "INSERT INTO baseline(pkg, path, mode, size, sha256) VALUES(?1, ?2, ?3, ?4, ?5)");
	int n = 0;

	archive_read_support_filter_all(a);
	archive_read_support_format_tar(a);
	if (archive_read_open_filename(a, pkgfile, 1 << 16) != ARCHIVE_OK) {
		archive_read_free(a);
		sqlite3_finalize(ins);
		return -1;
	}
	crypto_init();
	while (archive_read_next_header(a, &e) == ARCHIVE_OK) {
		const char *name = archive_entry_pathname(e);
		gcry_md_hd_t h;
		const void *blk;
		size_t len;
		la_int64_t off;
		char hex[65];
		unsigned char *d;

		if (!strncmp(name, "./", 2))
			name += 2;
		if (archive_entry_filetype(e) != AE_IFREG || archive_entry_hardlink(e) || !strncmp(name, "install/", 8))
			continue;
		gcry_md_open(&h, GCRY_MD_SHA256, 0);
		while (archive_read_data_block(a, &blk, &len, &off) == ARCHIVE_OK)
			gcry_md_write(h, blk, len);
		d = gcry_md_read(h, GCRY_MD_SHA256);
		for (int i = 0; i < 32; i++)
			sprintf(hex + i * 2, "%02x", d[i]);
		gcry_md_close(h);
		sqlite3_bind_text(ins, 1, full, -1, SQLITE_STATIC);
		sqlite3_bind_text(ins, 2, name, -1, SQLITE_TRANSIENT);
		sqlite3_bind_int(ins, 3, (int)archive_entry_perm(e));
		sqlite3_bind_int64(ins, 4, archive_entry_size(e));
		sqlite3_bind_text(ins, 5, hex, -1, SQLITE_TRANSIENT);
		sqlite3_step(ins);
		sqlite3_reset(ins);
		n++;
	}
	archive_read_free(a);
	sqlite3_finalize(ins);
	return n;
}

static void deep(struct conf *c, sqlite3 *st, struct report *r, int yes)
{
	sqlite3 *idx;
	sqlite3_stmt *q;
	long long total = 0;
	int avail = 0;
	char **paths;

	if (!r->nnobase)
		return;
	if (!c->db)
		die("--deep downloads from the repos, so it needs a config with them");
	idx = db_open(c->db, 0);
	q = db_prep(idx, "SELECT p.csize FROM pkg p WHERE p.name || '-' || p.version || '-' || p.arch || '-' || p.build = ?1"
			 " AND p.file IS NOT NULL LIMIT 1");
	for (int i = 0; i < r->nnobase; i++) {
		sqlite3_bind_text(q, 1, r->nobase[i], -1, SQLITE_STATIC);
		if (sqlite3_step(q) == SQLITE_ROW) {
			total += sqlite3_column_int64(q, 0);
			avail++;
		}
		sqlite3_reset(q);
	}
	sqlite3_finalize(q);
	sqlite3_close(idx);
	ui_perm("  %d packages have no hashes yet. %d of them are still in a repo, %s to download", r->nnobase, avail,
		ui_size(total * 1024.0));
	if (r->nnobase > avail)
		ui_perm("  %sthe other %d can only be checked for missing files%s", DIM, r->nnobase - avail, RST);
	if (!avail || (!yes && !ui_confirm("download them to get the hashes? theyre deleted after", 1)))
		return;
	paths = repo_fetch_exact(c, r->nobase, r->nnobase);
	db_exec(st, "BEGIN");
	for (int i = 0; i < r->nnobase; i++) {
		char *asc;

		if (!paths[i])
			continue;
		ui_total("hashing", i, r->nnobase);
		ui_status("%s", r->nobase[i]);
		baseline_from(st, r->nobase[i], paths[i]);
		asc = xasprintf("%s.asc", paths[i]);
		unlink(paths[i]);
		unlink(asc);
		free(asc);
	}
	db_exec(st, "COMMIT");
	ui_total(NULL, 0, 0);
	ui_clear();
}

static const char *root_opt(int *i, int argc, char **argv, const char *cur)
{
	if (!strcmp(argv[*i], "--root") && *i + 1 < argc)
		return argv[++*i];
	if (!strncmp(argv[*i], "--root=", 7))
		return argv[*i] + 7;
	return cur;
}

static char *real_root(const char *root)
{
	char *real;

	if (!root && getenv("ROOT") && *getenv("ROOT"))
		root = getenv("ROOT");
	if (!root)
		return NULL;
	if (!(real = realpath(root, NULL)))
		die("cant use %s as the root: %s", root, strerror(errno));
	if (!strcmp(real, "/")) {
		free(real);
		return NULL;
	}
	return real;
}

static void list(const char *label, struct prob *v, int n, struct report *r, const char *color, int all)
{
	if (!n)
		return;
	ui_perm("  %s%-9s%s %s%d file%s%s", BOLD, label, RST, color, n, n == 1 ? "" : "s", RST);
	for (int i = 0; i < n && (all || i < 15); i++)
		ui_perm("            %-28s /%s  %s%s%s", r->e[v[i].ent].full, v[i].path, DIM, v[i].what, RST);
	if (!all && n > 15)
		ui_perm("            %s... and %d more, -v lists them all%s", DIM, n - 15, RST);
}

int cmd_check(struct conf *c, int argc, char **argv)
{
	const char *root = NULL;
	int all = 0, dodeep = 0, yes = 0, naccept = 0, real;
	char **accept = xmalloc(argc * sizeof *accept);
	struct report r;
	sqlite3 *st;
	long t0 = now_ms();

	for (int i = 1; i < argc; i++) {
		const char *nr = root_opt(&i, argc, argv, root);

		if (nr != root)
			root = nr;
		else if (!strcmp(argv[i], "-v"))
			all = 1;
		else if (!strcmp(argv[i], "--deep"))
			dodeep = 1;
		else if (!strcmp(argv[i], "-y") || !strcmp(argv[i], "--yes"))
			yes = 1;
		else if (!strcmp(argv[i], "--accept")) {
			while (i + 1 < argc && argv[i + 1][0] != '-')
				accept[naccept++] = argv[++i];
		} else
			die("usage: loaf check [--root DIR] [-v] [--deep [-y]] [--accept PATH...]");
	}
	root = real_root(root);
	ui_init(1);

	if (naccept) {
		sqlite3_stmt *q;

		st = state_open(root);
		q = db_prep(st, "INSERT OR REPLACE INTO accepted(path, sha256, mode, at) VALUES(?1, ?2, ?3, strftime('%s', 'now'))");
		for (int i = 0; i < naccept; i++) {
			const char *path = accept[i] + (accept[i][0] == '/');
			char *p = xasprintf("%s/%s", root ? root : "", path), sum[65];
			struct stat sb;

			if (lstat(p, &sb) < 0 || !S_ISREG(sb.st_mode) || sha256_file(p, sum) < 0)
				die("%s isnt a file loaf can hash", accept[i]);
			sqlite3_bind_text(q, 1, path, -1, SQLITE_STATIC);
			sqlite3_bind_text(q, 2, sum, -1, SQLITE_TRANSIENT);
			sqlite3_bind_int(q, 3, (int)(sb.st_mode & 07777));
			sqlite3_step(q);
			sqlite3_reset(q);
			ui_perm("  + accepted /%s as it is now. if it changes again, check reports it again", path);
			free(p);
		}
		sqlite3_finalize(q);
		sqlite3_close(st);
		return 0;
	}

	st = state_maybe(root, dodeep);
	analyze(root, st, &r, 0);
	if (dodeep && r.nnobase) {
		deep(c, st, &r, yes);
		analyze(root, st, &r, 0);
	}

	if (r.nbad) {
		ui_perm("  %s%-9s%s %s%d entr%s with problems%s", BOLD, "db", RST, RED, r.nbad, r.nbad == 1 ? "y" : "ies", RST);
		for (int i = 0; i < r.ne; i++)
			if (r.e[i].bad)
				ui_perm("            %-28s %s", r.e[i].full, r.e[i].bad);
	} else {
		ui_perm("  %s%-9s%s + %d entries, format good", BOLD, "db", RST, r.ne);
	}
	list("missing", r.missing, r.nmissing, &r, YEL, all);
	list("changed", r.changed, r.nchanged, &r, RED, all);
	if (r.nconfig)
		ui_perm("  %s%-9s%s %d file%s in /etc differ from the package %s(normal, -v lists them)%s", BOLD, "config", RST,
			r.nconfig, r.nconfig == 1 ? "" : "s", DIM, RST);
	if (all)
		list("", r.config, r.nconfig, &r, "", 1);
	if (r.noverlap)
		ui_perm("  %s%-9s%s %d file%s ship%s in two packages, whats on disk is the other ones original %s(normal)%s",
			BOLD, "overlap", RST, r.noverlap, r.noverlap == 1 ? "" : "s", r.noverlap == 1 ? "s" : "", DIM, RST);
	if (all)
		list("", r.overlap, r.noverlap, &r, "", 1);
	if (r.nregen)
		ui_perm("  %s%-9s%s %d file%s rewritten by install scripts, like fonts.dir %s(normal, loaf cant verify those)%s",
			BOLD, "rebuilt", RST, r.nregen, r.nregen == 1 ? "" : "s", DIM, RST);
	if (all)
		list("", r.regen, r.nregen, &r, "", 1);
	if (r.nshared) {
		ui_perm("  %s%-9s%s %d file%s owned by more than one package %s(often normal)%s", BOLD, "shared", RST,
			r.nshared, r.nshared == 1 ? "" : "s", DIM, RST);
		for (int i = 0; i < r.nshared && (all || i < 5); i++)
			ui_perm("            /%s  %s%s%s", r.shared[i].path, DIM, r.shared[i].owners, RST);
	}
	if (r.nhidden)
		ui_perm("  %s%-9s%s %d files are under something mounted on top (like /dev), cant see them %s(normal)%s", BOLD,
			"hidden", RST, r.nhidden, DIM, RST);
	if (r.nunreadable)
		ui_perm("  %s%-9s%s %d files are in places only root can look, run check as root for those", BOLD,
			"skipped", RST, r.nunreadable);
	ui_perm("  %s%-9s%s %d of %d packages have hashes to compare against%s", BOLD, "hashes", RST, r.nbase, r.ne,
		r.nnobase ? ", `loaf check --deep` gets the rest" : "");
	ui_perm("%s", "");
	real = r.nbad + r.nmissing + r.nchanged;
	ui_perm("  %d packages in %.1fs. %s", r.ne, (now_ms() - t0) / 1000.0,
		real ? "`loaf fix` shows how it would put things right" : "nothing to fix");
	if (st)
		sqlite3_close(st);
	return real ? 1 : 0;
}

int cmd_fix(struct conf *c, int argc, char **argv)
{
	const char *root = NULL;
	int yes = 0, n = 0, nargv = 0;
	char **fulls, **paths, **uargv;
	struct report r;
	sqlite3 *st;

	for (int i = 1; i < argc; i++) {
		const char *nr = root_opt(&i, argc, argv, root);

		if (nr != root)
			root = nr;
		else if (!strcmp(argv[i], "-y") || !strcmp(argv[i], "--yes"))
			yes = 1;
		else
			die("usage: loaf fix [--root DIR] [-y]");
	}
	root = real_root(root);
	ui_init(1);
	st = state_maybe(root, 0);
	analyze(root, st, &r, 0);
	if (st)
		sqlite3_close(st);

	fulls = xmalloc((r.ne + 1) * sizeof *fulls);
	for (int i = 0; i < r.ne; i++)
		if (r.needfix[i])
			fulls[n++] = r.e[i].full;
	for (int i = 0; i < r.ne; i++)
		if (r.e[i].bad && !r.needfix[i])
			ui_perm("  %s!%s %s: %s. loaf leaves that one to you", YEL, RST, r.e[i].full, r.e[i].bad);
	if (!n) {
		ui_perm("  nothing to fix");
		return 0;
	}
	ui_perm("  reinstalling these puts their files back the way the package has them:");
	for (int i = 0; i < n; i++)
		ui_perm("    = %s", fulls[i]);
	ui_perm("  %sconfig files and files you accepted are left alone%s", DIM, RST);
	if (!yes && !ui_confirm("go?", 1)) {
		ui_perm("  say less, nothing changed");
		return 1;
	}
	paths = repo_fetch_exact(c, fulls, n);
	uargv = xmalloc((n + 6) * sizeof *uargv);
	uargv[nargv++] = "upgrade";
	uargv[nargv++] = "--reinstall";
	uargv[nargv++] = "-y";
	if (root) {
		uargv[nargv++] = "--root";
		uargv[nargv++] = (char *)root;
	}
	for (int i = 0; i < n; i++) {
		if (paths[i])
			uargv[nargv++] = paths[i];
		else
			ui_perm("  %s!%s %s isnt in any repo anymore, cant reinstall it", YEL, RST, fulls[i]);
	}
	if (nargv == (root ? 5 : 3))
		return 1;
	return cmd_upgrade(c, nargv, uargv);
}

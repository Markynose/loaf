#include "loaf.h"

#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>

struct sb { char *s; size_t n, cap; };

static void sb_add(struct sb *b, const char *s)
{
	size_t l = strlen(s);

	if (b->n + l + 1 > b->cap) {
		b->cap = (b->n + l + 1) * 2;
		b->s = xrealloc(b->s, b->cap);
	}
	memcpy(b->s + b->n, s, l + 1);
	b->n += l;
}

int split_pkgname(char *s, char **name, char **version, char **arch, char **build)
{
	char *p[3];

	for (int i = 0; i < 3; i++) {
		p[i] = strrchr(s, '-');
		if (!p[i] || p[i] == s)
			return -1;
		*p[i] = 0;
	}
	*name = s;
	*version = p[2] + 1;
	*arch = p[1] + 1;
	*build = p[0] + 1;
	return **version && **arch && **build ? 0 : -1;
}

static void strip_ext(char *f)
{
	static const char *ext[] = { ".txz", ".tgz", ".tbz", ".tlz", ".tar" };
	size_t n = strlen(f);

	for (size_t i = 0; i < sizeof ext / sizeof *ext; i++)
		if (n > 4 && !strcmp(f + n - 4, ext[i])) {
			f[n - 4] = 0;
			return;
		}
}

static char *summary_of(const char *name, const char *line)
{
	size_t n = strlen(name), l = strlen(line);

	if (l > n + 3 && !strncmp(line, name, n) && line[n] == ' ' && line[n + 1] == '(' && line[l - 1] == ')')
		return xasprintf("%.*s", (int)(l - n - 3), line + n + 2);
	return xstrdup(line);
}

static char *val(char *line, const char *key)
{
	size_t n = strlen(key);

	return strncmp(line, key, n) ? NULL : trim(line + n);
}

static void bind_text(sqlite3_stmt *st, int i, const char *s)
{
	if (s && *s)
		sqlite3_bind_text(st, i, s, -1, SQLITE_TRANSIENT);
	else
		sqlite3_bind_null(st, i);
}

static sqlite3_stmt *insert_stmt(sqlite3 *db)
{
	return db_prep(db, "INSERT INTO pkg(repo, name, version, arch, build, file, location, csize, usize,"
			   " summary, descr, requires, download, md5)"
			   " VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)");
}

static int step(sqlite3 *db, sqlite3_stmt *st)
{
	if (sqlite3_step(st) != SQLITE_DONE)
		die("database: %s", sqlite3_errmsg(db));
	sqlite3_reset(st);
	sqlite3_clear_bindings(st);
	return 1;
}

struct prec {
	char *file, *loc, *req, *summary;
	long cs, us;
	struct sb descr;
	int indesc;
};

static void prec_free(struct prec *r)
{
	free(r->file);
	free(r->loc);
	free(r->req);
	free(r->summary);
	free(r->descr.s);
	memset(r, 0, sizeof *r);
}

static int prec_flush(sqlite3 *db, sqlite3_stmt *st, int repo, struct prec *r)
{
	char *full, *name, *ver, *arch, *build;
	int ok = 0;

	if (!r->file)
		return 0;
	full = xstrdup(r->file);
	strip_ext(full);
	if (split_pkgname(full, &name, &ver, &arch, &build) == 0) {
		while (r->descr.n && r->descr.s[r->descr.n - 1] == '\n')
			r->descr.s[--r->descr.n] = 0;
		sqlite3_bind_int(st, 1, repo);
		bind_text(st, 2, name);
		bind_text(st, 3, ver);
		bind_text(st, 4, arch);
		bind_text(st, 5, build);
		bind_text(st, 6, r->file);
		bind_text(st, 7, r->loc);
		sqlite3_bind_int64(st, 8, r->cs);
		sqlite3_bind_int64(st, 9, r->us);
		bind_text(st, 10, r->summary);
		bind_text(st, 11, r->descr.s);
		bind_text(st, 12, r->req);
		ok = step(db, st);
	}
	free(full);
	prec_free(r);
	return ok;
}

int index_packages(sqlite3 *db, int repo, const char *path, index_tick tick, void *arg)
{
	sqlite3_stmt *st = insert_stmt(db);
	struct prec r = { 0 };
	char *line = NULL, *v;
	size_t cap = 0;
	int count = 0;
	FILE *f;

	if (!(f = fopen(path, "r")))
		die("cant read %s", path);
	while (getline(&line, &cap, f) > 0) {
		char *s = line;

		s[strcspn(s, "\r\n")] = 0;
		if ((v = val(s, "PACKAGE NAME:"))) {
			count += prec_flush(db, st, repo, &r);
			r.file = xstrdup(v);
			if (tick && count % 500 == 0 && tick(count, arg))
				goto abort;
		} else if (!r.file) {
			continue;
		} else if ((v = val(s, "PACKAGE LOCATION:"))) {
			r.loc = xstrdup(v);
		} else if ((v = val(s, "PACKAGE SIZE (compressed):"))) {
			r.cs = atol(v);
		} else if ((v = val(s, "PACKAGE SIZE (uncompressed):"))) {
			r.us = atol(v);
		} else if ((v = val(s, "PACKAGE REQUIRED:"))) {
			r.req = xstrdup(v);
		} else if (val(s, "PACKAGE DESCRIPTION:")) {
			r.indesc = 1;
		} else if (r.indesc) {
			char *colon = strchr(s, ':');

			if (!*trim(s)) {
				count += prec_flush(db, st, repo, &r);
				continue;
			}
			if (!colon)
				continue;
			v = colon + 1;
			if (*v == ' ')
				v++;
			if (!r.summary) {
				if (*trim(v)) {
					char *full = xstrdup(r.file), *name, *ver, *arch, *build;

					strip_ext(full);
					r.summary = split_pkgname(full, &name, &ver, &arch, &build) == 0
						? summary_of(name, trim(v)) : xstrdup(trim(v));
					free(full);
				}
			} else if (r.descr.n || *trim(v)) {
				sb_add(&r.descr, v);
				sb_add(&r.descr, "\n");
			}
		}
	}
	count += prec_flush(db, st, repo, &r);
	free(line);
	fclose(f);
	sqlite3_finalize(st);
	return count;
abort:
	prec_free(&r);
	free(line);
	fclose(f);
	sqlite3_finalize(st);
	return -1;
}

struct srec { char *name, *loc, *ver, *dl, *dl64, *md5, *md564, *req, *desc; };

static void srec_free(struct srec *r)
{
	free(r->name); free(r->loc); free(r->ver); free(r->dl); free(r->dl64);
	free(r->md5); free(r->md564); free(r->req); free(r->desc);
	memset(r, 0, sizeof *r);
}

static int srec_flush(sqlite3 *db, sqlite3_stmt *st, int repo, struct srec *r, int x86_64)
{
	int use64 = x86_64 && r->dl64 && *r->dl64;
	char *summary;

	if (!r->name) {
		srec_free(r);
		return 0;
	}
	summary = r->desc ? summary_of(r->name, r->desc) : NULL;
	sqlite3_bind_int(st, 1, repo);
	bind_text(st, 2, r->name);
	bind_text(st, 3, r->ver);
	if (use64 && strcmp(r->dl64, "UNSUPPORTED") && r->dl && *r->dl && strcmp(r->dl, "UNSUPPORTED") &&
	    strcmp(r->dl, r->dl64))
		bind_text(st, 4, "x86_64");
	bind_text(st, 7, r->loc);
	bind_text(st, 10, summary);
	bind_text(st, 12, r->req);
	bind_text(st, 13, use64 ? r->dl64 : r->dl);
	bind_text(st, 14, use64 ? r->md564 : r->md5);
	step(db, st);
	free(summary);
	srec_free(r);
	return 1;
}

int index_sbo(sqlite3 *db, int repo, const char *path, index_tick tick, void *arg)
{
	sqlite3_stmt *st = insert_stmt(db);
	struct srec r = { 0 };
	struct utsname u;
	char *line = NULL, *v;
	size_t cap = 0;
	int count = 0, x86_64;
	FILE *f;

	x86_64 = uname(&u) == 0 && !strcmp(u.machine, "x86_64");
	if (!(f = fopen(path, "r")))
		die("cant read %s", path);
	while (getline(&line, &cap, f) > 0) {
		char *s = line;

		s[strcspn(s, "\r\n")] = 0;
		if ((v = val(s, "SLACKBUILD NAME:"))) {
			count += srec_flush(db, st, repo, &r, x86_64);
			r.name = xstrdup(v);
			if (tick && count % 500 == 0 && tick(count, arg)) {
				srec_free(&r);
				free(line);
				fclose(f);
				sqlite3_finalize(st);
				return -1;
			}
		}
#define F(key, field) else if ((v = val(s, key))) { free(r.field); r.field = xstrdup(v); }
		F("SLACKBUILD LOCATION:", loc)
		F("SLACKBUILD VERSION:", ver)
		F("SLACKBUILD DOWNLOAD:", dl)
		F("SLACKBUILD DOWNLOAD_x86_64:", dl64)
		F("SLACKBUILD MD5SUM:", md5)
		F("SLACKBUILD MD5SUM_x86_64:", md564)
		F("SLACKBUILD REQUIRES:", req)
		F("SLACKBUILD SHORT DESCRIPTION:", desc)
#undef F
	}
	count += srec_flush(db, st, repo, &r, x86_64);
	free(line);
	fclose(f);
	sqlite3_finalize(st);
	return count;
}

int checksums_lookup(const char *checksums, const char *rel, char md5[33])
{
	char *line = NULL;
	size_t cap = 0;
	int found = -1;
	FILE *f;

	if (!(f = fopen(checksums, "r")))
		return -1;
	while (found && getline(&line, &cap, f) > 0) {
		char *s = trim(line), *p = s;

		if (strspn(s, "0123456789abcdef") != 32)
			continue;
		p += 32;
		while (*p == ' ' || *p == '*')
			p++;
		if (!strcmp(p, rel)) {
			memcpy(md5, s, 32);
			md5[32] = 0;
			found = 0;
		}
	}
	free(line);
	fclose(f);
	return found;
}

static int inst_cmp(const void *a, const void *b)
{
	return strcmp(((const struct inst *)a)->name, ((const struct inst *)b)->name);
}

int installed_load(const char *root, struct inst **out)
{
	char *dir;
	struct inst *v = NULL;
	struct dirent *e;
	int n = 0;
	DIR *d;

	if (!root)
		root = getenv("ROOT");
	dir = xasprintf("%s/var/lib/pkgtools/packages", root ? root : "");

	*out = NULL;
	if (!(d = opendir(dir))) {
		free(dir);
		return 0;
	}
	while ((e = readdir(d))) {
		struct inst x;
		char *copy;

		if (e->d_name[0] == '.')
			continue;
		copy = xstrdup(e->d_name);
		if (split_pkgname(copy, &x.name, &x.version, &x.arch, &x.build) < 0) {
			free(copy);
			continue;
		}
		x.full = xstrdup(e->d_name);
		v = xrealloc(v, (n + 1) * sizeof *v);
		v[n++] = x;
	}
	closedir(d);
	free(dir);
	qsort(v, n, sizeof *v, inst_cmp);
	*out = v;
	return n;
}

struct inst *installed_find(struct inst *v, int n, const char *name)
{
	struct inst key = { .name = (char *)name };

	return n ? bsearch(&key, v, n, sizeof *v, inst_cmp) : NULL;
}

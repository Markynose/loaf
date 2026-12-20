#include "loaf.h"

#include <archive.h>
#include <archive_entry.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int txn_begin(sqlite3 *db, const char *cmd)
{
	sqlite3_stmt *st;
	int id;

	db_exec(db, "UPDATE txn SET status = 'incomplete' WHERE status = 'running'");
	st = db_prep(db, "INSERT INTO txn(started, cmd, status) VALUES(strftime('%s', 'now'), ?1, 'running')");
	sqlite3_bind_text(st, 1, cmd, -1, SQLITE_STATIC);
	if (sqlite3_step(st) != SQLITE_DONE)
		die("state: %s", sqlite3_errmsg(db));
	sqlite3_finalize(st);
	id = (int)sqlite3_last_insert_rowid(db);
	return id;
}

void txn_op(sqlite3 *db, int txn, const char *op, const char *old, const char *new_, const char *oldfile,
	    const char *newfile)
{
	sqlite3_stmt *st = db_prep(db, "INSERT INTO txn_op(txn, seq, op, old, new, oldfile, newfile)"
				       " VALUES(?1, (SELECT count(*) FROM txn_op WHERE txn = ?1), ?2, ?3, ?4, ?5, ?6)");

	sqlite3_bind_int(st, 1, txn);
	sqlite3_bind_text(st, 2, op, -1, SQLITE_STATIC);
	if (old)
		sqlite3_bind_text(st, 3, old, -1, SQLITE_STATIC);
	if (new_)
		sqlite3_bind_text(st, 4, new_, -1, SQLITE_STATIC);
	if (oldfile)
		sqlite3_bind_text(st, 5, oldfile, -1, SQLITE_STATIC);
	if (newfile)
		sqlite3_bind_text(st, 6, newfile, -1, SQLITE_STATIC);
	if (sqlite3_step(st) != SQLITE_DONE)
		die("state: %s", sqlite3_errmsg(db));
	sqlite3_finalize(st);
}

void txn_end(sqlite3 *db, int txn, const char *status)
{
	sqlite3_stmt *st = db_prep(db, "UPDATE txn SET status = ?1, finished = strftime('%s', 'now') WHERE id = ?2");

	sqlite3_bind_text(st, 1, status, -1, SQLITE_STATIC);
	sqlite3_bind_int(st, 2, txn);
	sqlite3_step(st);
	sqlite3_finalize(st);
}

char *name_unquote(const char *s)
{
	char *o = xmalloc(strlen(s) + 1), *p = o;

	while (*s) {
		if (*s != '\\' || !s[1]) {
			*p++ = *s++;
			continue;
		}
		s++;
		if (*s >= '0' && *s <= '7') {
			int v = 0;

			for (int i = 0; i < 3 && *s >= '0' && *s <= '7'; i++)
				v = v * 8 + (*s++ - '0');
			*p++ = (char)v;
			continue;
		}
		switch (*s) {
		case 'a': *p++ = '\a'; break;
		case 'b': *p++ = '\b'; break;
		case 'f': *p++ = '\f'; break;
		case 'n': *p++ = '\n'; break;
		case 'r': *p++ = '\r'; break;
		case 't': *p++ = '\t'; break;
		case 'v': *p++ = '\v'; break;
		default: *p++ = *s; break;
		}
		s++;
	}
	*p = 0;
	return o;
}

static void add_mem(struct archive *a, const char *name, int dir, const char *data)
{
	struct archive_entry *e = archive_entry_new();
	size_t n = data ? strlen(data) : 0;

	archive_entry_set_pathname(e, name);
	archive_entry_set_filetype(e, dir ? AE_IFDIR : AE_IFREG);
	archive_entry_set_perm(e, dir ? 0755 : 0644);
	archive_entry_set_size(e, dir ? 0 : (la_int64_t)n);
	archive_entry_set_mtime(e, time(NULL), 0);
	archive_write_header(a, e);
	if (n)
		archive_write_data(a, data, n);
	archive_entry_free(e);
}

// doinst moved it (mv bin/bash5.new bin/bash). leave it out and undo deletes bash,
// found that out the fun way
char *doinst_moved_to(const char *doinst, const char *name)
{
	size_t nl = strlen(name);

	for (const char *l = doinst; l && *l;) {
		const char *end = strchr(l, '\n');
		char *line = xasprintf("%.*s", end ? (int)(end - l) : (int)strlen(l), l), *save, *tok, *args[2];
		int mode = 0, n = 0;

		for (tok = strtok_r(line, " \t;()", &save); tok; tok = strtok_r(NULL, " \t;()", &save)) {
			if (!strcmp(tok, "mv") || !strcmp(tok, "cp")) {
				mode = 1, n = 0;
			} else if (!strcmp(tok, "config")) {
				mode = 2, n = 0;
			} else if (mode && tok[0] != '-' && n < 2) {
				args[n++] = tok;
				if (mode == 2 && !strcmp(args[0], name) && nl > 4 && !strcmp(name + nl - 4, ".new")) {
					free(line);
					return xasprintf("%.*s", (int)(nl - 4), name);
				}
				if (mode == 1 && n == 2 && !strcmp(args[0], name)) {
					char *to = xstrdup(args[1]);

					free(line);
					return to;
				}
			}
		}
		free(line);
		l = end ? end + 1 : NULL;
	}
	if (nl > 4 && !strcmp(name + nl - 4, ".new"))
		return xasprintf("%.*s", (int)(nl - 4), name);
	return NULL;
}

static void add_disk(struct archive *a, struct archive_entry_linkresolver *lr, const char *root, const char *name,
		     const char *doinst)
{
	struct archive_entry *e, *sparse = NULL;
	char *real = name_unquote(name), *path;
	struct stat st;
	size_t l = strlen(real);

	if (l && real[l - 1] == '/')
		real[l - 1] = 0;
	path = xasprintf("%s/%s", root, real);
	if (l && name[strlen(name) - 1] == '/' && stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
		struct stat ls;

		if (lstat(path, &ls) == 0 && S_ISLNK(ls.st_mode))
			goto have;
	}
	if (lstat(path, &st) < 0) {
		char *to = doinst_moved_to(doinst, real);

		free(path);
		path = to ? xasprintf("%s/%s", root, to) : NULL;
		free(to);
		if (!path || lstat(path, &st) < 0 || !S_ISREG(st.st_mode)) {
			free(path);
			free(real);
			return;
		}
	}
have:
	e = archive_entry_new();
	archive_entry_copy_stat(e, &st);
	archive_entry_copy_pathname(e, S_ISDIR(st.st_mode) ? xasprintf("%s/", real) : real);
	if (S_ISLNK(st.st_mode)) {
		char buf[4096];
		ssize_t n = readlink(path, buf, sizeof buf - 1);

		if (n >= 0) {
			buf[n] = 0;
			archive_entry_copy_symlink(e, buf);
		}
	}
	archive_entry_linkify(lr, &e, &sparse);
	if (e) {
		archive_write_header(a, e);
		if (S_ISREG(st.st_mode) && !archive_entry_hardlink(e) && archive_entry_size(e) > 0) {
			char buf[65536];
			ssize_t n;
			int fd = open(path, O_RDONLY | O_CLOEXEC);

			while (fd >= 0 && (n = read(fd, buf, sizeof buf)) > 0)
				archive_write_data(a, buf, (size_t)n);
			if (fd >= 0)
				close(fd);
		}
		archive_entry_free(e);
	}
	free(path);
	free(real);
}

static int snapshot(const char *root, const char *shortname, const char *dbtext, const char *dest)
{
	char *tmp = xasprintf("%s.part", dest), *s, *base = package_name(shortname), *p, *doinst;
	struct archive_entry_linkresolver *lr = archive_entry_linkresolver_new();
	struct archive *a = archive_write_new();
	struct archive_entry *e;
	size_t bl = strlen(base);
	int inlist = 0;

	archive_entry_linkresolver_set_strategy(lr, ARCHIVE_FORMAT_TAR_GNUTAR);
	archive_write_set_format_gnutar(a);
	archive_write_add_filter_gzip(a);
	if (archive_write_open_filename(a, tmp) != ARCHIVE_OK) {
		archive_write_free(a);
		free(tmp);
		free(base);
		return -1;
	}
	add_mem(a, "./", 1, NULL);
	add_mem(a, "install/", 1, NULL);

	{
		char *desc = xstrdup(""), *line = NULL;

		for (const char *l = dbtext; l && *l;) {
			const char *nl = strchr(l, '\n');
			size_t ll = nl ? (size_t)(nl - l) : strlen(l);

			if (ll > bl && !strncmp(l, base, bl) && l[bl] == ':') {
				line = xasprintf("%s%.*s\n", desc, (int)ll, l);
				free(desc);
				desc = line;
			}
			l = nl ? nl + 1 : NULL;
		}
		add_mem(a, "install/slack-desc", 0, desc);
		free(desc);
	}
	p = xasprintf("%s/var/lib/pkgtools/scripts/%s", root, shortname);
	if ((doinst = slurp_file(p)))
		add_mem(a, "install/doinst.sh", 0, doinst);
	free(p);
	p = xasprintf("%s/var/lib/pkgtools/douninst.sh/%s", root, shortname);
	if ((s = slurp_file(p))) {
		add_mem(a, "install/douninst.sh", 0, s);
		free(s);
	}
	free(p);

	for (const char *l = dbtext; l && *l;) {
		const char *nl = strchr(l, '\n');
		size_t ll = nl ? (size_t)(nl - l) : strlen(l);
		char *line = xasprintf("%.*s", (int)ll, l);

		if (!strcmp(line, "FILE LIST:"))
			inlist = 1;
		else if (inlist && *line && strcmp(line, "./") && strncmp(line, "install/", 8) && strcmp(line, "install") &&
			 strncmp(line, "var/lib/pkgtools/", 17))
			add_disk(a, lr, root, line, doinst);
		free(line);
		l = nl ? nl + 1 : NULL;
	}
	e = NULL;
	{
		struct archive_entry *sparse = NULL;

		archive_entry_linkify(lr, &e, &sparse);
		while (e) {
			archive_write_header(a, e);
			archive_entry_free(e);
			e = NULL;
			archive_entry_linkify(lr, &e, &sparse);
		}
	}
	archive_entry_linkresolver_free(lr);
	free(doinst);
	if (archive_write_close(a) != ARCHIVE_OK) {
		archive_write_free(a);
		unlink(tmp);
		free(tmp);
		free(base);
		return -1;
	}
	archive_write_free(a);
	if (rename(tmp, dest) < 0) {
		unlink(tmp);
		free(tmp);
		free(base);
		return -1;
	}
	free(tmp);
	free(base);
	return 0;
}

char *undo_save(const char *root, const char *shortname)
{
	char *dir = xasprintf("%s/var/lib/loaf/undo", root ? root : ""), *dbf, *db, *dest;
	const char *loc;
	struct stat st;

	if (mkdirp(dir, 0755) < 0) {
		free(dir);
		return NULL;
	}
	dbf = xasprintf("%s/var/lib/pkgtools/packages/%s", root ? root : "", shortname);
	db = slurp_file(dbf);
	free(dbf);
	if (!db) {
		free(dir);
		return NULL;
	}

	if ((loc = strstr(db, "\nPACKAGE LOCATION: "))) {
		char *path = xasprintf("%.*s", (int)strcspn(loc + 19, "\n"), loc + 19), *b = pkgbase(path);
		size_t pl = strlen(path);

		if (!strcmp(b, shortname) && pl > 4 && stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
			dest = xasprintf("%s/%s%s", dir, shortname, path + pl - 4);
			if (access(dest, F_OK) == 0 || link(path, dest) == 0) {
				free(path), free(b), free(db), free(dir);
				return dest;
			}
			{
				int in = open(path, O_RDONLY | O_CLOEXEC), out;
				char buf[65536];
				ssize_t n;
				int ok = 0;

				if (in >= 0 && (out = open(dest, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644)) >= 0) {
					ok = 1;
					while ((n = read(in, buf, sizeof buf)) > 0)
						if (write(out, buf, (size_t)n) != n)
							ok = 0;
					close(out);
				}
				if (in >= 0)
					close(in);
				if (ok) {
					free(path), free(b), free(db), free(dir);
					return dest;
				}
				unlink(dest);
				free(dest);
			}
		}
		free(path);
		free(b);
	}

	dest = xasprintf("%s/%s.tgz", dir, shortname);
	if (access(dest, F_OK) != 0 && snapshot(root ? root : "", shortname, db, dest) < 0) {
		free(dest);
		dest = NULL;
	}
	free(db);
	free(dir);
	return dest;
}

void undo_prune(sqlite3 *db, const char *root, int keep)
{
	char *dir = xasprintf("%s/var/lib/loaf/undo", root ? root : "");
	sqlite3_stmt *st = db_prep(db, "SELECT 1 FROM txn_op WHERE oldfile = ?1"
				       " AND txn IN (SELECT id FROM txn ORDER BY id DESC LIMIT ?2)");
	struct dirent *e;
	DIR *d;

	if ((d = opendir(dir))) {
		while ((e = readdir(d))) {
			char *p;

			if (e->d_name[0] == '.')
				continue;
			p = xasprintf("%s/%s", dir, e->d_name);
			sqlite3_bind_text(st, 1, p, -1, SQLITE_STATIC);
			sqlite3_bind_int(st, 2, keep);
			if (sqlite3_step(st) != SQLITE_ROW)
				unlink(p);
			sqlite3_reset(st);
			free(p);
		}
		closedir(d);
	}
	sqlite3_finalize(st);
	free(dir);
}

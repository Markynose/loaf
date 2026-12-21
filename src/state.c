#include "loaf.h"

#include <stdlib.h>
#include <sys/stat.h>

static const char *SCHEMA =
	"CREATE TABLE IF NOT EXISTS installed("
	"  shortname TEXT PRIMARY KEY,"
	"  name TEXT NOT NULL,"
	"  repo TEXT,"
	"  reason INTEGER DEFAULT 1,"
	"  at INTEGER);"
	"CREATE INDEX IF NOT EXISTS installed_name ON installed(name);"
	"CREATE TABLE IF NOT EXISTS file("
	"  pkg TEXT NOT NULL,"
	"  path TEXT NOT NULL,"
	"  type TEXT,"
	"  mode INTEGER, uid INTEGER, gid INTEGER, size INTEGER,"
	"  sha256 TEXT, target TEXT);"
	"CREATE INDEX IF NOT EXISTS file_pkg ON file(pkg);"
	"CREATE INDEX IF NOT EXISTS file_path ON file(path);";

static const char *SCHEMA2 =
	"CREATE TABLE IF NOT EXISTS txn("
	"  id INTEGER PRIMARY KEY,"
	"  started INTEGER, finished INTEGER,"
	"  cmd TEXT,"
	"  status TEXT);"
	"CREATE TABLE IF NOT EXISTS txn_op("
	"  txn INTEGER NOT NULL REFERENCES txn(id),"
	"  seq INTEGER NOT NULL,"
	"  op TEXT NOT NULL,"
	"  old TEXT, new TEXT,"
	"  oldfile TEXT, newfile TEXT);"
	"CREATE INDEX IF NOT EXISTS txn_op_txn ON txn_op(txn);";

static const char *SCHEMA3 =
	"CREATE TABLE IF NOT EXISTS baseline("
	"  pkg TEXT NOT NULL, path TEXT NOT NULL,"
	"  mode INTEGER, size INTEGER, sha256 TEXT);"
	"CREATE INDEX IF NOT EXISTS baseline_pkg ON baseline(pkg);"
	"CREATE INDEX IF NOT EXISTS baseline_path ON baseline(path);"
	"CREATE TABLE IF NOT EXISTS accepted("
	"  path TEXT PRIMARY KEY, sha256 TEXT, mode INTEGER, at INTEGER);";

sqlite3 *state_open(const char *root)
{
	char *p = xasprintf("%s/var/lib/loaf/state.db", root ? root : "");
	sqlite3_stmt *st;
	sqlite3 *db;
	int ver;

	if (mkparent(p) < 0)
		die("cant create the directory for %s (need root?)", p);
	if (sqlite3_open_v2(p, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK)
		die("cant open %s: %s", p, sqlite3_errmsg(db));
	sqlite3_busy_timeout(db, 10000);
	st = db_prep(db, "PRAGMA user_version");
	ver = sqlite3_step(st) == SQLITE_ROW ? sqlite3_column_int(st, 0) : 0;
	sqlite3_finalize(st);
	if (ver > 3)
		die("%s was made by a newer loaf", p);
	if (ver < 3) {
		db_exec(db, "BEGIN");
		db_exec(db, SCHEMA);
		db_exec(db, SCHEMA2);
		db_exec(db, SCHEMA3);
		db_exec(db, "PRAGMA user_version=3");
		db_exec(db, "COMMIT");
		chmod(p, 0644);
	}
	if (ver == 3)
		db_exec(db, "CREATE INDEX IF NOT EXISTS baseline_path ON baseline(path)");
	free(p);
	return db;
}

void state_record(sqlite3 *db, const struct installed_pkg *p, const char *repo, int reason)
{
	sqlite3_stmt *st;
	char type[2] = { 0 };

	db_exec(db, "BEGIN");
	st = db_prep(db, "DELETE FROM file WHERE pkg = ?1");
	sqlite3_bind_text(st, 1, p->shortname, -1, SQLITE_STATIC);
	sqlite3_step(st);
	sqlite3_finalize(st);

	st = db_prep(db, "INSERT OR REPLACE INTO installed(shortname, name, repo, reason, at)"
			 " VALUES(?1, ?2, ?3, ?4, strftime('%s', 'now'))");
	sqlite3_bind_text(st, 1, p->shortname, -1, SQLITE_STATIC);
	sqlite3_bind_text(st, 2, p->name, -1, SQLITE_STATIC);
	if (repo)
		sqlite3_bind_text(st, 3, repo, -1, SQLITE_STATIC);
	sqlite3_bind_int(st, 4, reason);
	if (sqlite3_step(st) != SQLITE_DONE)
		die("state: %s", sqlite3_errmsg(db));
	sqlite3_finalize(st);

	st = db_prep(db, "INSERT INTO file(pkg, path, type, mode, uid, gid, size, sha256, target)"
			 " VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)");
	for (size_t i = 0; i < p->nfiles; i++) {
		const struct file_rec *f = &p->files[i];

		type[0] = (char)f->type;
		sqlite3_bind_text(st, 1, p->shortname, -1, SQLITE_STATIC);
		sqlite3_bind_text(st, 2, f->path, -1, SQLITE_STATIC);
		sqlite3_bind_text(st, 3, type, -1, SQLITE_TRANSIENT);
		sqlite3_bind_int(st, 4, (int)f->mode);
		sqlite3_bind_int64(st, 5, f->uid);
		sqlite3_bind_int64(st, 6, f->gid);
		sqlite3_bind_int64(st, 7, f->size);
		if (f->sha256[0])
			sqlite3_bind_text(st, 8, f->sha256, -1, SQLITE_STATIC);
		if (f->target)
			sqlite3_bind_text(st, 9, f->target, -1, SQLITE_STATIC);
		if (sqlite3_step(st) != SQLITE_DONE)
			die("state: %s", sqlite3_errmsg(db));
		sqlite3_reset(st);
		sqlite3_clear_bindings(st);
	}
	sqlite3_finalize(st);
	db_exec(db, "COMMIT");
}

void state_forget(sqlite3 *db, const char *shortname)
{
	sqlite3_stmt *st;

	db_exec(db, "BEGIN");
	st = db_prep(db, "DELETE FROM file WHERE pkg = ?1");
	sqlite3_bind_text(st, 1, shortname, -1, SQLITE_STATIC);
	sqlite3_step(st);
	sqlite3_finalize(st);
	st = db_prep(db, "DELETE FROM installed WHERE shortname = ?1");
	sqlite3_bind_text(st, 1, shortname, -1, SQLITE_STATIC);
	sqlite3_step(st);
	sqlite3_finalize(st);
	db_exec(db, "COMMIT");
}

// 1 asked for, 2 came in as a dependency, 0 when loaf doesnt know the package
int state_reason(sqlite3 *db, const char *name)
{
	sqlite3_stmt *st = db_prep(db, "SELECT reason FROM installed WHERE name = ?1");
	int r = 0;

	sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
	if (sqlite3_step(st) == SQLITE_ROW)
		r = sqlite3_column_int(st, 0);
	sqlite3_finalize(st);
	return r;
}

#include "loaf.h"

#include <sys/stat.h>
#include <unistd.h>

// no WAL: it wants a writable -shm, tf. then users cant search
#define SCHEMA_VERSION 1

static const char *SCHEMA =
	"CREATE TABLE IF NOT EXISTS repo("
	"  id INTEGER PRIMARY KEY,"
	"  name TEXT UNIQUE NOT NULL,"
	"  url TEXT, type INTEGER, priority INTEGER,"
	"  fpr TEXT,"
	"  synced INTEGER,"
	"  npkgs INTEGER DEFAULT 0);"
	"CREATE TABLE IF NOT EXISTS pkg("
	"  id INTEGER PRIMARY KEY,"
	"  repo INTEGER NOT NULL REFERENCES repo(id) ON DELETE CASCADE,"
	"  name TEXT NOT NULL, version TEXT, arch TEXT, build TEXT,"
	"  file TEXT, location TEXT,"
	"  csize INTEGER, usize INTEGER,"
	"  summary TEXT, descr TEXT, requires TEXT,"
	"  download TEXT, md5 TEXT);"
	"CREATE INDEX IF NOT EXISTS pkg_name ON pkg(name);"
	"CREATE INDEX IF NOT EXISTS pkg_repo ON pkg(repo);";

void db_exec(sqlite3 *db, const char *sql)
{
	char *err = NULL;

	if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK)
		die("database: %s", err ? err : sqlite3_errmsg(db));
}

sqlite3_stmt *db_prep(sqlite3 *db, const char *sql)
{
	sqlite3_stmt *st;

	if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
		die("database: %s", sqlite3_errmsg(db));
	return st;
}

sqlite3 *db_open(const char *path, int rw)
{
	sqlite3 *db;
	sqlite3_stmt *st;
	int ver;

	if (!rw && access(path, F_OK) != 0)
		die("no package index yet, run `loaf update` first");
	if (rw && mkparent(path) < 0)
		die("cant create the directory for %s (need root?)", path);
	if (sqlite3_open_v2(path, &db, rw ? SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE : SQLITE_OPEN_READONLY,
			    NULL) != SQLITE_OK)
		die("cant open %s: %s", path, sqlite3_errmsg(db));
	sqlite3_busy_timeout(db, 10000);
	db_exec(db, "PRAGMA foreign_keys=ON");

	st = db_prep(db, "PRAGMA user_version");
	ver = sqlite3_step(st) == SQLITE_ROW ? sqlite3_column_int(st, 0) : 0;
	sqlite3_finalize(st);
	if (ver > SCHEMA_VERSION)
		die("%s was made by a newer loaf", path);
	if (rw && ver < SCHEMA_VERSION) {
		db_exec(db, "BEGIN");
		db_exec(db, SCHEMA);
		db_exec(db, "PRAGMA user_version=1");
		db_exec(db, "COMMIT");
		chmod(path, 0644);
	} else if (!rw && ver == 0) {
		die("no package index yet, run `loaf update` first");
	}
	return db;
}

void db_sync_repos(sqlite3 *db, struct conf *c)
{
	sqlite3_stmt *up, *all, *del;
	int i;

	db_exec(db, "BEGIN");
	up = db_prep(db, "INSERT INTO repo(name, url, type, priority) VALUES(?1, ?2, ?3, ?4) "
			 "ON CONFLICT(name) DO UPDATE SET url = ?2, type = ?3, priority = ?4");
	for (i = 0; i < c->nrepos; i++) {
		struct repo *r = &c->repos[i];

		sqlite3_bind_text(up, 1, r->name, -1, SQLITE_STATIC);
		sqlite3_bind_text(up, 2, r->url, -1, SQLITE_STATIC);
		sqlite3_bind_int(up, 3, r->type);
		sqlite3_bind_int(up, 4, r->priority);
		if (sqlite3_step(up) != SQLITE_DONE)
			die("database: %s", sqlite3_errmsg(db));
		sqlite3_reset(up);
	}
	sqlite3_finalize(up);

	all = db_prep(db, "SELECT name FROM repo");
	del = db_prep(db, "DELETE FROM repo WHERE name = ?1");
	while (sqlite3_step(all) == SQLITE_ROW) {
		const char *name = (const char *)sqlite3_column_text(all, 0);

		if (conf_repo(c, name))
			continue;
		sqlite3_bind_text(del, 1, name, -1, SQLITE_TRANSIENT);
		sqlite3_step(del);
		sqlite3_reset(del);
	}
	sqlite3_finalize(all);
	sqlite3_finalize(del);
	db_exec(db, "COMMIT");
}

int db_repo_id(sqlite3 *db, const char *name)
{
	sqlite3_stmt *st = db_prep(db, "SELECT id FROM repo WHERE name = ?1");
	int id = -1;

	sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
	if (sqlite3_step(st) == SQLITE_ROW)
		id = sqlite3_column_int(st, 0);
	sqlite3_finalize(st);
	return id;
}

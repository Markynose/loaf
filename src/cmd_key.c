#include "loaf.h"

#include <stdlib.h>
#include <string.h>

static void grouped(const char *fpr, char *out, size_t n)
{
	size_t o = 0, l = strlen(fpr);

	for (size_t i = 0; i < l && o + 3 < n; i++) {
		if (i && i % 4 == 0)
			out[o++] = ' ';
		if (i == l / 2 && l == 40)
			out[o++] = ' ';
		out[o++] = fpr[i];
	}
	out[o] = 0;
}

int cmd_key(struct conf *c, int argc, char **argv)
{
	char fpr[128], uid[512], nice[160], *old = NULL;
	const char *name = NULL;
	struct fetch f = { 0 };
	struct repo *r;
	sqlite3_stmt *st;
	sqlite3 *db;
	int yes = 0, nkeys, i, rc;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-y") || !strcmp(argv[i], "--yes"))
			yes = 1;
		else if (argv[i][0] == '-')
			die("unknown option %s. usage: loaf key [-y|--yes] REPO", argv[i]);
		else if (!name)
			name = argv[i];
		else
			die("usage: loaf key [-y|--yes] REPO");
	}
	if (!name)
		return cmd_repos(c, 1, argv);
	if (!(r = conf_repo(c, name)))
		die("theres no repo called %s in %s", name, c->path);
	if (!r->gpg)
		die("%s has gpg = no in %s, so theres nothing to pin", name, c->path);

	lock_or_die(c);
	db = db_open(c->db, 1);
	db_sync_repos(db, c);
	ui_init(1);
	gpg_init_home(c->gnupg);

	f.url = r->key;
	f.dest = xasprintf("%s/repos/%s/GPG-KEY", c->cache, r->name);
	f.label = xasprintf("%s GPG-KEY", r->name);
	rc = fetch_run(&f, 1, 1);
	if (rc < 0) {
		ui_perm("  %s^C%s stopped, nothing pinned", BOLD, RST);
		return 130;
	}
	if (rc)
		die("couldnt download %s", r->key);
	fetch_commit(&f);
	if (gpg_import(c->gnupg, f.dest, fpr, sizeof fpr, uid, sizeof uid, &nkeys))
		die("%s doesnt contain a usable public key", r->key);

	st = db_prep(db, "SELECT fpr FROM repo WHERE name = ?1");
	sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
	if (sqlite3_step(st) == SQLITE_ROW && sqlite3_column_text(st, 0))
		old = xstrdup((const char *)sqlite3_column_text(st, 0));
	sqlite3_finalize(st);

	grouped(fpr, nice, sizeof nice);
	ui_perm("%s", "");
	ui_perm("  key for %s%s%s from %s", BOLD, name, RST, r->key);
	ui_perm("    %s", uid[0] ? uid : "(no user id)");
	ui_perm("    %s%s%s", BOLD, nice, RST);
	if (nkeys > 1)
		ui_perm("  %s!%s that file has %d keys, this is the first one", YEL, RST, nkeys);
	if (old && !strcasecmp(old, fpr)) {
		ui_perm("  already pinned for %s, nothing to do", name);
		return 0;
	}
	if (old) {
		grouped(old, nice, sizeof nice);
		ui_perm("  %s! THIS REPLACES THE KEY PINNED NOW: %s%s", RED, nice, RST);
	}
	ui_perm("%s", "");
	ui_perm("  %sloaf will trust anything this key signs for %s. check the fingerprint%s", DIM, name, RST);
	ui_perm("  %sagainst one you got somewhere else, not from this mirror.%s", DIM, RST);
	if (!yes && !ui_confirm("pin it?", 0)) {
		ui_perm("  not pinned");
		return 1;
	}

	st = db_prep(db, "UPDATE repo SET fpr = ?1 WHERE name = ?2");
	sqlite3_bind_text(st, 1, fpr, -1, SQLITE_STATIC);
	sqlite3_bind_text(st, 2, name, -1, SQLITE_STATIC);
	if (sqlite3_step(st) != SQLITE_DONE)
		die("database: %s", sqlite3_errmsg(db));
	sqlite3_finalize(st);
	sqlite3_close(db);
	ui_perm("  + pinned. %sloaf update%s will now accept %s", BOLD, RST, name);
	free(old);
	return 0;
}

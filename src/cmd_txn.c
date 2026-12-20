#include "loaf.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>

struct top {
	char *op, *old, *new_, *oldfile;
};

static char *col(sqlite3_stmt *st, int i)
{
	const unsigned char *s = sqlite3_column_text(st, i);

	return s ? xstrdup((const char *)s) : NULL;
}

static const char *root_arg(int *argc, char **argv)
{
	const char *root = getenv("ROOT") && *getenv("ROOT") ? getenv("ROOT") : NULL;
	int o = 1;

	for (int i = 1; i < *argc; i++) {
		if (!strcmp(argv[i], "--root") && i + 1 < *argc)
			root = argv[++i];
		else if (!strncmp(argv[i], "--root=", 7))
			root = argv[i] + 7;
		else
			argv[o++] = argv[i];
	}
	*argc = o;
	if (root) {
		char *real = realpath(root, NULL);

		if (!real)
			die("cant use %s as the root: %s", root, strerror(errno));
		return !strcmp(real, "/") ? NULL : real;
	}
	return NULL;
}

static int load_ops(sqlite3 *db, int txn, struct top **out)
{
	sqlite3_stmt *st = db_prep(db, "SELECT op, old, new, oldfile FROM txn_op WHERE txn = ?1 ORDER BY seq");
	struct top *v = NULL;
	int n = 0;

	sqlite3_bind_int(st, 1, txn);
	while (sqlite3_step(st) == SQLITE_ROW) {
		v = xrealloc(v, (n + 1) * sizeof *v);
		v[n].op = col(st, 0);
		v[n].old = col(st, 1);
		v[n].new_ = col(st, 2);
		v[n].oldfile = col(st, 3);
		n++;
	}
	sqlite3_finalize(st);
	*out = v;
	return n;
}

static void print_op(const struct top *t)
{
	int have = t->oldfile && access(t->oldfile, R_OK) == 0;
	const char *undo = !strcmp(t->op, "install") ? "" : have ? "" : "  (no undo copy)";

	if (!strcmp(t->op, "install"))
		ui_perm("    + %s", t->new_);
	else if (!strcmp(t->op, "remove"))
		ui_perm("    - %s%s%s%s", t->old, YEL, undo, RST);
	else if (!strcmp(t->old, t->new_))
		ui_perm("    = %s  %sreinstalled%s%s%s%s", t->new_, DIM, RST, YEL, undo, RST);
	else
		ui_perm("    + %s -> %s%s%s%s", t->old, t->new_, YEL, undo, RST);
}

int cmd_log(struct conf *c, int argc, char **argv)
{
	const char *root = root_arg(&argc, argv);
	char *path = xasprintf("%s/var/lib/loaf/state.db", root ? root : "");
	sqlite3_stmt *st;
	sqlite3 *db;
	int id = argc > 1 ? atoi(argv[1]) : 0, n = 0;

	(void)c;
	ui_init(0);
	if (access(path, R_OK) != 0) {
		ui_perm("  nothing logged yet");
		return 0;
	}
	db = state_open(root);
	st = db_prep(db, id ? "SELECT id, datetime(started, 'unixepoch', 'localtime'), cmd, status FROM txn WHERE id = ?1"
			    : "SELECT id, datetime(started, 'unixepoch', 'localtime'), cmd, status FROM txn"
			      " ORDER BY id DESC LIMIT 20");
	if (id)
		sqlite3_bind_int(st, 1, id);
	if (!id)
		ui_perm("  %s  id  when              what%s", DIM, RST);
	while (sqlite3_step(st) == SQLITE_ROW) {
		const char *status = (const char *)sqlite3_column_text(st, 3);
		struct top *ops;
		int t = sqlite3_column_int(st, 0), nops = load_ops(db, t, &ops);

		ui_perm("  %4d  %.16s  %s%s%s%s", t, sqlite3_column_text(st, 1), sqlite3_column_text(st, 2),
			strcmp(status, "done") ? "  " : "", strcmp(status, "done") ? status : "",
			nops ? "" : "  (nothing)");
		if (id)
			for (int i = 0; i < nops; i++)
				print_op(&ops[i]);
		n++;
	}
	sqlite3_finalize(st);
	sqlite3_close(db);
	if (!n)
		ui_perm(id ? "  no transaction %d" : "  nothing logged yet", id);
	return id && !n ? 1 : 0;
}

int cmd_undo(struct conf *c, int argc, char **argv)
{
	const char *root = root_arg(&argc, argv);
	struct install_opts o = { 0 };
	sqlite3_stmt *st;
	struct top *ops;
	sqlite3 *db;
	int id = 0, yes = 0, nops, missing = 0, txn, failed = 0, lockfd;
	char *cmd, *lock;

	(void)c;
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-y") || !strcmp(argv[i], "--yes"))
			yes = 1;
		else if (argv[i][0] == '-' || !(id = atoi(argv[i])))
			die("usage: loaf undo [--root DIR] [-y] [ID]");
	}
	o.root = root;
	o.lockdir = getenv("INSTLOCKDIR") && *getenv("INSTLOCKDIR") ? getenv("INSTLOCKDIR") : "/run/lock/pkgtools";
	if (mkdirp(o.lockdir, 0755) < 0)
		die("cant create %s: %s", o.lockdir, strerror(errno));
	ui_init(1);
	lock = xasprintf("%s/var/lib/loaf/lock", root ? root : "");
	if (mkparent(lock) < 0 || (lockfd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0644)) < 0)
		die("cant open %s (need root?)", lock);
	if (flock(lockfd, LOCK_EX | LOCK_NB) < 0)
		die("another loaf is already on it, let that one finish");
	db = state_open(root);

	if (!id) {
		st = db_prep(db, "SELECT id FROM txn WHERE status IN ('done', 'incomplete') ORDER BY id DESC LIMIT 1");
		if (sqlite3_step(st) == SQLITE_ROW)
			id = sqlite3_column_int(st, 0);
		sqlite3_finalize(st);
		if (!id)
			die("nothing to undo");
	}
	st = db_prep(db, "SELECT cmd, status FROM txn WHERE id = ?1");
	sqlite3_bind_int(st, 1, id);
	if (sqlite3_step(st) != SQLITE_ROW)
		die("no transaction %d", id);
	if (!strcmp((const char *)sqlite3_column_text(st, 1), "undone"))
		die("transaction %d was already undone", id);
	ui_perm("  %d: %s", id, sqlite3_column_text(st, 0));
	sqlite3_finalize(st);

	nops = load_ops(db, id, &ops);
	if (!nops)
		die("transaction %d didnt change anything", id);
	ui_perm("  undoing it does this:");
	for (int i = nops; i-- > 0;) {
		struct top *t = &ops[i];

		if (!strcmp(t->op, "install")) {
			ui_perm("    - %s", t->new_);
		} else {
			int have = t->oldfile && access(t->oldfile, R_OK) == 0;

			if (!strcmp(t->op, "remove"))
				ui_perm("    + %s%s%s%s", t->old, RED, have ? "" : "  NO COPY TO PUT BACK", RST);
			else
				ui_perm("    + %s -> %s%s%s%s", t->new_, t->old, RED, have ? "" : "  NO COPY TO PUT BACK", RST);
			missing += !have;
		}
	}
	if (missing)
		die("%d package%s cant be put back, so nothing was changed", missing, missing == 1 ? "" : "s");
	if (!yes && !ui_confirm("go?", 1)) {
		ui_perm("  say less, nothing changed");
		return 1;
	}

	cmd = xasprintf("loaf undo %d", id);
	txn = txn_begin(db, cmd);
	free(cmd);
	char **keeps = xmalloc(nops * sizeof *keeps);
	for (int i = 0; i < nops; i++)
		keeps[i] = strcmp(ops[i].op, "remove") ? undo_save(root, ops[i].new_) : NULL;
	for (int i = nops; i-- > 0 && !ui_interrupted();) {
		struct top *t = &ops[i];

		if (!strcmp(t->op, "install")) {
			char *keep = keeps[i];
			struct removed_pkg rp;

			if (pkg_remove(&o, t->new_, &rp)) {
				free(keep);
				failed++;
				continue;
			}
			txn_op(db, txn, "remove", rp.shortname, NULL, keep, NULL);
			state_forget(db, rp.shortname);
			ui_perm("  - %s", rp.shortname);
			removed_pkg_free(&rp);
			free(keep);
		} else if (!strcmp(t->op, "remove")) {
			struct installed_pkg res;

			if (pkg_install(&o, t->oldfile, &res)) {
				failed++;
				continue;
			}
			txn_op(db, txn, "install", NULL, res.shortname, NULL, t->oldfile);
			state_record(db, &res, NULL, 1);
			ui_perm("  + %s", res.shortname);
			installed_pkg_free(&res);
		} else {
			char *keep = keeps[i], *old = NULL;
			struct installed_pkg res;
			int rc = pkg_upgrade(&o, t->oldfile, 1, &res, &old);

			if (rc == -1)
				rc = pkg_install(&o, t->oldfile, &res);
			if (rc) {
				free(keep);
				failed++;
				continue;
			}
			txn_op(db, txn, old ? "upgrade" : "install", old, res.shortname, old ? keep : NULL, t->oldfile);
			if (old)
				state_forget(db, old);
			state_record(db, &res, NULL, 1);
			ui_perm("  + %s -> %s", t->new_, res.shortname);
			installed_pkg_free(&res);
			free(keep);
			free(old);
		}
	}
	txn_end(db, txn, ui_interrupted() || failed ? "incomplete" : "done");
	if (!ui_interrupted() && !failed) {
		st = db_prep(db, "UPDATE txn SET status = 'undone' WHERE id = ?1");
		sqlite3_bind_int(st, 1, id);
		sqlite3_step(st);
		sqlite3_finalize(st);
	}
	undo_prune(db, root, 5);
	ui_clear();
	ui_perm("  %sdone, logged as transaction %d%s", DIM, txn, RST);
	sqlite3_close(db);
	if (ui_interrupted())
		return 130;
	return failed ? 1 : 0;
}

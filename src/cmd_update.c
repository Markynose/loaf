#include "loaf.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>

struct job {
	struct repo *r;
	int id, first, nf, npkgs, clog, ok;
	char *fpr;
};

void lock_or_die(struct conf *c)
{
	char *p = xasprintf("%s/lock", c->cache);
	int fd;

	if (mkdirp(c->cache, 0755) < 0)
		die("cant create %s (need root?)", c->cache);
	if ((fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC, 0644)) < 0)
		die("cant open %s: %s (need root?)", p, strerror(errno));
	if (flock(fd, LOCK_EX | LOCK_NB) < 0)
		die("another loaf is already on it, let that one finish");
	free(p);
}

static void add(struct fetch **f, int *nf, struct conf *c, struct repo *r, const char *rel)
{
	struct fetch *x;

	*f = xrealloc(*f, (*nf + 1) * sizeof **f);
	x = &(*f)[(*nf)++];
	memset(x, 0, sizeof *x);
	x->url = xasprintf("%s%s", r->url, rel);
	x->dest = xasprintf("%s/repos/%s/%s", c->cache, r->name, rel);
	x->label = xasprintf("%s %s", r->name, rel);
	x->conditional = 1;
}

static void take_changelog(struct conf *c, struct job *j, struct fetch *f)
{
	struct fetch *x;
	char *sums, want[33], got[33];

	if (j->clog < 0)
		return;
	x = &f[j->clog];
	if (x->status != FETCH_OK)
		return;
	sums = xasprintf("%s/repos/%s/CHECKSUMS.md5", c->cache, j->r->name);
	if (checksums_lookup(sums, "./ChangeLog.txt", want) == 0 && md5_file(x->part, got) == 0 && !strcmp(want, got)) {
		fetch_commit(x);
	} else {
		fetch_discard(x);
		ui_perm("  %s  %s: ChangeLog.txt doesnt match CHECKSUMS.md5 (mirror mid-sync?), the next update tries again%s",
			DIM, j->r->name, RST);
	}
	free(sums);
}

static int tick(int count, void *arg)
{
	ui_status("indexing %s  %d", (const char *)arg, count);
	return ui_interrupted();
}

static struct fetch *g_f;
static int g_nf;

static void interrupted(void)
{
	for (int i = 0; i < g_nf; i++)
		fetch_discard(&g_f[i]);
	ui_clear();
	ui_perm("  %s^C%s stopped, old index kept", BOLD, RST);
	exit(130);
}

static int verify(struct conf *c, struct job *j, struct fetch *f)
{
	struct repo *r = j->r;
	const char *sums = fetch_result(&f[0]);
	char err[512], want[33], got[33];
	int off = r->gpg ? 2 : 1;

	if (r->gpg) {
		ui_status("checking the %s signature", r->name);
		if (gpg_verify(c->gnupg, fetch_result(&f[1]), sums, j->fpr, err, sizeof err)) {
			ui_perm("  %s! %s: SIGNATURE CHECK FAILED: %s. old index kept%s", RED, r->name, err, RST);
			return -1;
		}
	}
	for (int k = 0; k < r->nindex; k++) {
		char *rel = xasprintf("./%s", r->index[k]);
		int found = checksums_lookup(sums, rel, want);

		free(rel);
		if (found < 0) {
			ui_perm("  %s! %s: %s isnt listed in CHECKSUMS.md5, old index kept%s", RED, r->name,
				r->index[k], RST);
			return -1;
		}
		if (md5_file(fetch_result(&f[off + k]), got) < 0 || strcmp(want, got)) {
			ui_perm("  %s! %s: %s doesnt match CHECKSUMS.md5 (mirror mid-sync? try later). old index kept%s",
				RED, r->name, r->index[k], RST);
			return -1;
		}
	}
	return 0;
}

// MANIFEST.bz2 for loaf provides, only for dirs the index actually uses
static void manifests(struct conf *c, sqlite3 *db, struct job *jobs, int nj)
{
	struct fetch *f = NULL;
	char **sums = NULL;
	int nf = 0;
	sqlite3_stmt *st = db_prep(db, "SELECT 1 FROM pkg WHERE repo = ?1 AND (location = ?2 OR location LIKE ?3) LIMIT 1");

	for (int i = 0; i < nj; i++) {
		struct job *j = &jobs[i];
		char *path, *line = NULL;
		size_t cap = 0;
		FILE *in;

		if (!j->ok || j->r->type != REPO_PACKAGES)
			continue;
		path = xasprintf("%s/repos/%s/CHECKSUMS.md5", c->cache, j->r->name);
		in = fopen(path, "r");
		while (in && getline(&line, &cap, in) > 0) {
			char *rel = trim(line), *dir;
			size_t l;

			if (strspn(rel, "0123456789abcdef") != 32)
				continue;
			rel += 32 + strspn(rel + 32, " *");
			l = strlen(rel);
			if (strncmp(rel, "./", 2) || l < 14 || strcmp(rel + l - 13, "/MANIFEST.bz2"))
				continue;
			dir = xasprintf("%.*s", (int)(l - 13), rel);
			if (strcmp(dir, ".")) {
				char *deep = xasprintf("%s/%%", dir);
				int used;

				sqlite3_bind_int(st, 1, j->id);
				sqlite3_bind_text(st, 2, dir, -1, SQLITE_STATIC);
				sqlite3_bind_text(st, 3, deep, -1, SQLITE_STATIC);
				used = sqlite3_step(st) == SQLITE_ROW;
				sqlite3_reset(st);
				free(deep);
				if (!used) {
					free(dir);
					continue;
				}
			}
			free(dir);
			add(&f, &nf, c, j->r, rel + 2);
			f[nf - 1].optional = 1;
			sums = xrealloc(sums, nf * sizeof *sums);
			sums[nf - 1] = xstrdup(path);
		}
		if (in)
			fclose(in);
		free(line);
		free(path);
	}
	sqlite3_finalize(st);
	if (!nf)
		return;
	if (fetch_run(f, nf, 4) < 0)
		interrupted();
	for (int i = 0; i < nf; i++) {
		char want[33], got[33], *rel = f[i].url;

		if (f[i].status == FETCH_UNCHANGED) {
			char *idx = xasprintf("%.*s.idx", (int)(strlen(f[i].dest) - 4), f[i].dest);

			if (access(idx, F_OK) != 0) {
				ui_status("indexing %s", f[i].label);
				manifest_index(f[i].dest);
			}
			free(idx);
		}
		if (f[i].status != FETCH_OK)
			continue;
		for (int k = 0; k < nj; k++)
			if (!strncmp(f[i].url, jobs[k].r->url, strlen(jobs[k].r->url)))
				rel = xasprintf("./%s", f[i].url + strlen(jobs[k].r->url));
		if (checksums_lookup(sums[i], rel, want) == 0 && md5_file(f[i].part, got) == 0 && !strcmp(want, got)) {
			fetch_commit(&f[i]);
			ui_status("indexing %s", f[i].label);
			manifest_index(f[i].dest);
		} else {
			fetch_discard(&f[i]);
		}
	}
}

static int reindex(sqlite3 *db, struct job *j, struct fetch *f)
{
	struct repo *r = j->r;
	sqlite3_stmt *st;
	int off = r->gpg ? 2 : 1, total = 0, n;

	db_exec(db, "BEGIN");
	st = db_prep(db, "DELETE FROM pkg WHERE repo = ?1");
	sqlite3_bind_int(st, 1, j->id);
	sqlite3_step(st);
	sqlite3_finalize(st);
	for (int k = 0; k < r->nindex; k++) {
		const char *path = f[off + k].dest;

		n = r->type == REPO_SBO ? index_sbo(db, j->id, path, tick, r->name)
					: index_packages(db, j->id, path, tick, r->name);
		if (n < 0) {
			db_exec(db, "ROLLBACK");
			interrupted();
		}
		total += n;
	}
	st = db_prep(db, "UPDATE repo SET synced = strftime('%s', 'now'), npkgs = ?1 WHERE id = ?2");
	sqlite3_bind_int(st, 1, total);
	sqlite3_bind_int(st, 2, j->id);
	sqlite3_step(st);
	sqlite3_finalize(st);
	db_exec(db, "COMMIT");
	return total;
}

int cmd_update(struct conf *c, int argc, char **argv)
{
	struct fetch *f = NULL;
	struct job *jobs;
	sqlite3_stmt *st;
	sqlite3 *db;
	int nf = 0, nj = 0, bad = 0, skipped = 0, total = 0, i, k;
	long t0 = now_ms();

	(void)argv;
	if (argc > 1)
		die("usage: loaf update");
	lock_or_die(c);
	db = db_open(c->db, 1);
	db_sync_repos(db, c);
	ui_init(1);

	jobs = xmalloc(c->nrepos * sizeof *jobs);
	st = db_prep(db, "SELECT id, fpr, npkgs FROM repo WHERE name = ?1");
	for (i = 0; i < c->nrepos; i++) {
		struct repo *r = &c->repos[i];
		struct job *j;

		if (!r->enabled)
			continue;
		sqlite3_bind_text(st, 1, r->name, -1, SQLITE_STATIC);
		if (sqlite3_step(st) != SQLITE_ROW)
			die("repo %s missing from the database", r->name);
		j = &jobs[nj];
		j->r = r;
		j->id = sqlite3_column_int(st, 0);
		j->fpr = sqlite3_column_text(st, 1) ? xstrdup((const char *)sqlite3_column_text(st, 1)) : NULL;
		j->npkgs = sqlite3_column_int(st, 2);
		sqlite3_reset(st);
		if (r->gpg && !j->fpr) {
			ui_perm("  %s!%s %s has no pinned key yet, run %sloaf key %s%s", YEL, RST, r->name, BOLD,
				r->name, RST);
			skipped++;
			continue;
		}
		j->first = nf;
		add(&f, &nf, c, r, "CHECKSUMS.md5");
		if (r->gpg)
			add(&f, &nf, c, r, "CHECKSUMS.md5.asc");
		for (k = 0; k < r->nindex; k++)
			add(&f, &nf, c, r, r->index[k]);
		j->nf = nf - j->first;
		j->clog = -1;
		j->ok = 0;
		if (r->type == REPO_PACKAGES) {
			j->clog = nf;
			add(&f, &nf, c, r, "ChangeLog.txt");
			f[nf - 1].optional = 1;
		}
		nj++;
	}
	sqlite3_finalize(st);
	if (!nj)
		die("nothing to update: no enabled repo has a pinned key");
	gpg_init_home(c->gnupg);

	g_f = f;
	g_nf = nf;
	if (fetch_run(f, nf, 4) < 0)
		interrupted();

	for (i = 0; i < nj; i++) {
		struct job *j = &jobs[i];
		struct fetch *jf = f + j->first;
		int failed = 0, same = 1, n;

		if (ui_interrupted())
			interrupted();
		for (k = 0; k < j->nf; k++) {
			failed |= jf[k].status == FETCH_FAIL;
			same &= jf[k].status == FETCH_UNCHANGED;
		}
		if (failed) {
			ui_perm("  %s! %s: download failed, old index kept%s", RED, j->r->name, RST);
			for (k = 0; k < j->nf; k++)
				fetch_discard(&jf[k]);
			if (j->clog >= 0)
				fetch_discard(&f[j->clog]);
			bad++;
			continue;
		}
		if (same && j->npkgs > 0) {
			j->ok = 1;
			take_changelog(c, j, f);
			ui_perm("  = %-12s %sup to date, %d packages%s", j->r->name, DIM, j->npkgs, RST);
			total += j->npkgs;
			continue;
		}
		if (verify(c, j, jf)) {
			for (k = 0; k < j->nf; k++)
				fetch_discard(&jf[k]);
			if (j->clog >= 0)
				fetch_discard(&f[j->clog]);
			bad++;
			continue;
		}
		for (k = 0; k < j->nf; k++)
			fetch_commit(&jf[k]);
		take_changelog(c, j, f);
		n = reindex(db, j, jf);
		j->ok = 1;
		total += n;
		ui_perm("  + %-12s %d packages, signature good", j->r->name, n);
	}

	manifests(c, db, jobs, nj);
	ui_clear();
	ui_perm("%s", "");
	ui_perm("  %d packages from %d repos in %.1fs%s", total, nj - bad, (now_ms() - t0) / 1000.0,
		bad ? ", some repos failed (see above)" : "");
	sqlite3_close(db);
	return bad || skipped ? 1 : 0;
}

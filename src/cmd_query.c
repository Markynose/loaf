#include "loaf.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void need_index(sqlite3 *db)
{
	sqlite3_stmt *st = db_prep(db, "SELECT EXISTS(SELECT 1 FROM pkg)");
	int any = sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0);

	sqlite3_finalize(st);
	if (!any)
		die("the package index is empty. pin keys with `loaf key REPO`, then run `loaf update`");
}

struct row { char *name, *ver, *build, *arch, *repo, *summary, *status; int type; char *label; };

static char *col(sqlite3_stmt *st, int i)
{
	const unsigned char *s = sqlite3_column_text(st, i);

	return s ? xstrdup((const char *)s) : NULL;
}

static char *status_of(struct inst *in, int ni, struct row *r)
{
	struct inst *x = installed_find(in, ni, r->name);
	int exact;

	if (!x)
		return NULL;
	if (r->type == REPO_SBO)
		exact = r->ver && !strcmp(x->version, r->ver) && strstr(x->build, "_SBo");
	else
		exact = r->ver && r->build && r->arch && !strcmp(x->version, r->ver) && !strcmp(x->build, r->build) &&
			!strcmp(x->arch, r->arch);
	return exact ? xstrdup("installed") : xasprintf("installed %s-%s", x->version, x->build);
}

static char *like(const char *term, int prefix_only)
{
	char *o = xmalloc(strlen(term) * 2 + 3), *p = o;

	if (!prefix_only)
		*p++ = '%';
	for (; *term; term++) {
		if (*term == '%' || *term == '_' || *term == '\\')
			*p++ = '\\';
		*p++ = *term;
	}
	*p++ = '%';
	*p = 0;
	return o;
}

static void print_name(const char *name, const char *term, int w)
{
	const char *m = term ? strcasestr(name, term) : NULL;
	int pad = w - (int)strlen(name);

	if (m && *term)
		printf("%.*s%s%.*s%s%s", (int)(m - name), name, BOLD, (int)strlen(term), m, RST, m + strlen(term));
	else
		fputs(name, stdout);
	printf("%*s", pad > 0 ? pad : 0, "");
}

int cmd_search(struct conf *c, int argc, char **argv)
{
	int desc = 0, bin = 0, nterms = 0, n = 0, i, nw = 4, vw = 4, rw = 4, sw = 0, ni;
	char **terms = xmalloc(argc * sizeof *terms), *sql, *tmp, *repo = NULL;
	struct row *rows = NULL;
	struct inst *in;
	sqlite3_stmt *st;
	sqlite3 *db;
	long t0 = now_ms();

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-d") || !strcmp(argv[i], "--desc"))
			desc = 1;
		else if (!strcmp(argv[i], "-b") || !strcmp(argv[i], "--bin"))
			bin = 1;
		else if (!strcmp(argv[i], "--"))
			for (i++; i < argc; i++)
				terms[nterms++] = argv[i];
		else if (argv[i][0] == '-')
			die("unknown option %s. usage: loaf search [-d|--desc] [-b|--bin] WORD...", argv[i]);
		else
			terms[nterms++] = argv[i];
	}
	if (nterms && strchr(terms[0], '/')) {
		char *sl = strchr(terms[0], '/');

		repo = xasprintf("%.*s", (int)(sl - terms[0]), terms[0]);
		terms[0] = sl + 1;
		if (!*terms[0]) {
			memmove(terms, terms + 1, (nterms - 1) * sizeof *terms);
			nterms--;
		}
	}
	if (!nterms && !repo && !bin)
		die("usage: loaf search [-d|--desc] [-b|--bin] [REPO/]WORD...   (-d also searches descriptions,"
		    " -b only SlackBuilds that repack a prebuilt binary)");
	ui_init(0);
	db = db_open(c->db, 0);
	need_index(db);

	sql = xstrdup("SELECT p.name, p.version, p.build, p.arch, r.name, p.summary, r.type, p.download"
		      " FROM pkg p JOIN repo r ON r.id = p.repo WHERE 1");
	for (i = 0; i < nterms; i++) {
		int a = i + 3;

		tmp = desc ? xasprintf("%s AND (p.name LIKE ?%d ESCAPE '\\' OR p.summary LIKE ?%d ESCAPE '\\'"
				       " OR p.descr LIKE ?%d ESCAPE '\\')", sql, a, a, a)
			   : xasprintf("%s AND p.name LIKE ?%d ESCAPE '\\'", sql, a);
		free(sql);
		sql = tmp;
	}
	if (repo) {
		tmp = xasprintf("%s AND r.name = ?99", sql);
		free(sql);
		sql = tmp;
	}
	tmp = xasprintf("%s ORDER BY lower(p.name) = lower(?1) DESC, p.name LIKE ?2 ESCAPE '\\' DESC,"
			" lower(p.name), r.priority DESC, r.name", sql);
	free(sql);
	sql = tmp;

	st = db_prep(db, sql);
	sqlite3_bind_text(st, 1, nterms ? terms[0] : "", -1, SQLITE_STATIC);
	sqlite3_bind_text(st, 2, nterms ? like(terms[0], 1) : xstrdup("%"), -1, free);
	if (repo)
		sqlite3_bind_text(st, 99, repo, -1, SQLITE_STATIC);
	for (i = 0; i < nterms; i++)
		sqlite3_bind_text(st, i + 3, like(terms[i], 0), -1, free);

	ni = installed_load(NULL, &in);
	while (sqlite3_step(st) == SQLITE_ROW) {
		struct row *r;
		int repack = sqlite3_column_int(st, 6) == REPO_SBO &&
			     sbo_repack((const char *)sqlite3_column_text(st, 0), (const char *)sqlite3_column_text(st, 3),
					(const char *)sqlite3_column_text(st, 7));

		if (bin && !repack)
			continue;
		rows = xrealloc(rows, (n + 1) * sizeof *rows);
		r = &rows[n++];
		r->name = col(st, 0);
		r->ver = col(st, 1);
		r->build = col(st, 2);
		r->arch = col(st, 3);
		r->repo = col(st, 4);
		r->summary = col(st, 5);
		r->type = sqlite3_column_int(st, 6);
		r->status = status_of(in, ni, r);
		r->label = repack ? xasprintf("%s bin", r->repo) : xstrdup(r->repo);
		nw = ui_clamp((int)strlen(r->name), nw, 28);
		vw = ui_clamp(r->ver ? (int)strlen(r->ver) : 0, vw, 16);
		rw = ui_clamp((int)strlen(r->label), rw, 16);
		if (r->status)
			sw = ui_clamp((int)strlen(r->status), sw, 30);
	}
	sqlite3_finalize(st);
	sqlite3_close(db);

	for (i = 0; i < n; i++) {
		struct row *r = &rows[i];
		int used = 2 + nw + 1 + vw + 1 + rw + 1 + (sw ? sw + 1 : 0), room = ui_cols - used - 1;

		printf("  ");
		print_name(r->name, nterms ? terms[0] : NULL, nw);
		printf(" %-*s %s%-*s%s ", vw, r->ver ? r->ver : "", DIM, rw, r->label, RST);
		if (sw)
			printf("%-*s ", sw, r->status ? r->status : "");
		if (r->summary) {
			if (!ui_tty)
				printf("%s", r->summary);
			else if (room >= 12 && (int)strlen(r->summary) > room)
				printf("%s%.*s...%s", DIM, room - 3, r->summary, RST);
			else if (room >= 12)
				printf("%s%s%s", DIM, r->summary, RST);
		}
		putchar('\n');
	}
	if (!n) {
		printf("  nothing matches\n");
		return 1;
	}
	printf("  %s%d result%s, %ldms%s\n", DIM, n, n == 1 ? "" : "s", now_ms() - t0, RST);
	return 0;
}

static void kv(const char *k, const char *v)
{
	if (v && *v)
		printf("    %s%-10s%s %s\n", DIM, k, RST, v);
}

int cmd_info(struct conf *c, int argc, char **argv)
{
	sqlite3_stmt *st;
	struct inst *in;
	sqlite3 *db;
	char *repo = NULL;
	const char *name;
	int n = 0, ni, pass;

	if (argc != 2)
		die("usage: loaf info [REPO/]NAME");
	name = argv[1];
	if (strchr(name, '/')) {
		repo = xasprintf("%.*s", (int)(strchr(name, '/') - name), name);
		name = strchr(name, '/') + 1;
	}
	ui_init(0);
	db = db_open(c->db, 0);
	need_index(db);
	ni = installed_load(NULL, &in);

	for (pass = 0; pass < 2 && !n; pass++) {
		st = db_prep(db, pass == 0
			? "SELECT p.name, p.version, p.build, p.arch, r.name, p.summary, r.type, p.file, p.location,"
			  " p.csize, p.usize, p.requires, p.descr, p.download, p.md5"
			  " FROM pkg p JOIN repo r ON r.id = p.repo WHERE p.name = ?1 AND (?2 IS NULL OR r.name = ?2)"
			  " ORDER BY r.priority DESC, r.name"
			: "SELECT p.name, p.version, p.build, p.arch, r.name, p.summary, r.type, p.file, p.location,"
			  " p.csize, p.usize, p.requires, p.descr, p.download, p.md5"
			  " FROM pkg p JOIN repo r ON r.id = p.repo WHERE lower(p.name) = lower(?1)"
			  " AND (?2 IS NULL OR r.name = ?2)"
			  " ORDER BY r.priority DESC, r.name");
		sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
		if (repo)
			sqlite3_bind_text(st, 2, repo, -1, SQLITE_STATIC);
		while (sqlite3_step(st) == SQLITE_ROW) {
			struct row r = { col(st, 0), col(st, 1), col(st, 2), col(st, 3), col(st, 4), col(st, 5), NULL,
					 sqlite3_column_int(st, 6), NULL };
			char *file = col(st, 7), *loc = col(st, 8), *req = col(st, 11), *descr = col(st, 12);
			char *dl = col(st, 13), *md5 = col(st, 14), *tmp;

			r.status = status_of(in, ni, &r);
			if (n++)
				putchar('\n');
			if (r.type == REPO_SBO)
				printf("  %s%s %s%s   %s%s%s\n", BOLD, r.name, r.ver ? r.ver : "", RST, DIM, r.repo, RST);
			else
				printf("  %s%s %s-%s-%s%s   %s%s%s\n", BOLD, r.name, r.ver, r.arch, r.build, RST, DIM,
				       r.repo, RST);
			if (r.summary)
				printf("  %s\n", r.summary);
			putchar('\n');
			if (r.type == REPO_SBO) {
				kv("slackbuild", loc);
				kv("kind", sbo_repack(r.name, r.arch, dl) ? "repacks upstream's prebuilt binary, little or nothing compiles"
									  : "built from source");
				if (dl) {
					char *save, *u = strtok_r(dl, " ", &save);

					kv("source", u);
					while ((u = strtok_r(NULL, " ", &save)))
						printf("    %-10s %s\n", "", u);
				}
				kv("md5", md5);
			} else {
				tmp = loc && file ? xasprintf("%s/%s", loc, file) : NULL;
				kv("file", tmp);
				free(tmp);
				tmp = xasprintf("%s download, %s installed", ui_size(sqlite3_column_int64(st, 9) * 1024.0),
						ui_size(sqlite3_column_int64(st, 10) * 1024.0));
				kv("size", tmp);
				free(tmp);
			}
			kv("requires", req);
			kv("status", r.status ? r.status : "not installed");
			if (descr) {
				char *l = descr, *nl;

				putchar('\n');
				for (; l; l = nl ? nl + 1 : NULL) {
					if ((nl = strchr(l, '\n')))
						*nl = 0;
					printf("  %s%s%s\n", DIM, l, RST);
				}
			}
		}
		sqlite3_finalize(st);
	}
	sqlite3_close(db);
	if (!n)
		die("no package called %s%s%s, typo o algo? try `loaf search %s`", name, repo ? " in " : "", repo ? repo : "", name);
	return 0;
}

int cmd_repos(struct conf *c, int argc, char **argv)
{
	sqlite3_stmt *st = NULL;
	sqlite3 *db = NULL;
	int i, nw = 4;

	(void)argv;
	if (argc > 1)
		die("usage: loaf repos");
	ui_init(0);
	if (access(c->db, R_OK) == 0) {
		db = db_open(c->db, 0);
		st = db_prep(db, "SELECT fpr, datetime(synced, 'unixepoch', 'localtime'), npkgs FROM repo WHERE name = ?1");
	}
	for (i = 0; i < c->nrepos; i++)
		nw = ui_clamp((int)strlen(c->repos[i].name), nw, 24);
	printf("  %s%-*s %-8s %4s %6s  %-16s  key%s\n", DIM, nw, "repo", "type", "prio", "pkgs", "synced", RST);
	for (i = 0; i < c->nrepos; i++) {
		struct repo *r = &c->repos[i];
		const char *fpr = NULL, *synced = NULL;
		int npkgs = 0;

		if (st) {
			sqlite3_bind_text(st, 1, r->name, -1, SQLITE_STATIC);
			if (sqlite3_step(st) == SQLITE_ROW) {
				fpr = (const char *)sqlite3_column_text(st, 0);
				synced = (const char *)sqlite3_column_text(st, 1);
				npkgs = sqlite3_column_int(st, 2);
			}
		}
		printf("  %-*s %-8s %4d %6d  %-16.16s  ", nw, r->name, r->type == REPO_SBO ? "sbo" : "packages",
		       r->priority, npkgs, synced ? synced : "never");
		if (!r->gpg)
			printf("%sgpg off%s", YEL, RST);
		else if (fpr)
			printf("%s", fpr + (strlen(fpr) > 16 ? strlen(fpr) - 16 : 0));
		else
			printf("%snot pinned, run loaf key %s%s", YEL, r->name, RST);
		if (!r->enabled)
			printf("  %s(disabled)%s", DIM, RST);
		putchar('\n');
		if (st)
			sqlite3_reset(st);
	}
	if (st)
		sqlite3_finalize(st);
	if (db)
		sqlite3_close(db);
	return 0;
}

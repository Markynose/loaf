#include "loaf.h"

#include <dirent.h>
#include <fnmatch.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct cand {
	char *repo, *url, *file, *loc, *ver, *build, *fpr, *name, *req, *dl, *md5, *have, *newbuild, *dir;
	int type, priority, gpg, readme, repack, asked;
	long long csize;
};

static int *g_dep, g_ndep;

static char *col(sqlite3_stmt *st, int i)
{
	const unsigned char *s = sqlite3_column_text(st, i);

	return s ? xstrdup((const char *)s) : NULL;
}

static int find(sqlite3 *db, struct conf *c, const char *name, const char *repo, struct cand **out)
{
	sqlite3_stmt *st = db_prep(db, "SELECT r.name, r.url, p.file, p.location, p.version, p.build, r.fpr, r.type,"
				       " r.priority, p.csize, p.requires, p.download, p.md5, p.arch"
				       " FROM pkg p JOIN repo r ON r.id = p.repo"
				       " WHERE p.name = ?1 AND (?2 IS NULL OR r.name = ?2)"
				       " ORDER BY r.priority DESC, r.name");
	struct cand *v = NULL;
	int n = 0;

	sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
	if (repo)
		sqlite3_bind_text(st, 2, repo, -1, SQLITE_STATIC);
	while (sqlite3_step(st) == SQLITE_ROW) {
		struct repo *r;
		struct cand *x;

		v = xrealloc(v, (n + 1) * sizeof *v);
		x = &v[n++];
		x->repo = col(st, 0);
		x->url = col(st, 1);
		x->file = col(st, 2);
		x->loc = col(st, 3);
		x->ver = col(st, 4);
		x->build = col(st, 5);
		x->fpr = col(st, 6);
		x->type = sqlite3_column_int(st, 7);
		x->priority = sqlite3_column_int(st, 8);
		x->csize = sqlite3_column_int64(st, 9);
		x->req = col(st, 10);
		x->dl = col(st, 11);
		x->md5 = col(st, 12);
		x->name = xstrdup(name);
		x->readme = 0;
		x->repack = 0;
		x->asked = 0;
		x->have = x->newbuild = x->dir = NULL;
		if (x->type == REPO_SBO && x->loc) {
			char *sl = strrchr(x->loc, '/');

			x->repack = sbo_repack(name, (const char *)sqlite3_column_text(st, 13), x->dl);
			x->file = xasprintf("%s.tar.gz", name);
			x->loc = sl ? xasprintf("%.*s", (int)(sl - x->loc), x->loc) : xstrdup(".");
		}
		r = conf_repo(c, x->repo);
		x->gpg = !r || r->gpg;
		if (r && !r->enabled)
			n--;
	}
	sqlite3_finalize(st);
	*out = v;
	return n;
}

static const char *tag_of(const char *build)
{
	while (build && *build >= '0' && *build <= '9')
		build++;
	return build ? build : "";
}

static int choose(const char *name, struct cand *v, int n, int yes)
{
	char buf[16];
	int pick;

	if (n == 1 || yes)
		return 0;
	ui_perm("  %s%s%s is in %d repos:", BOLD, name, RST, n);
	for (int i = 0; i < n; i++)
		ui_perm("    %d  %-12s %-14s %s", i + 1, v[i].repo, v[i].ver ? v[i].ver : "",
			v[i].type == REPO_SBO ? "build" : "binary");
	if (ui_ask("which one? [1]", buf, sizeof buf) < 0)
		return -1;
	pick = *buf ? atoi(buf) : 1;
	if (pick < 1 || pick > n)
		die("thats not one of the %d", n);
	return pick - 1;
}

static void fetch_verify(struct conf *c, struct cand **v, int n, char **paths)
{
	struct fetch *f = xmalloc(2 * n * sizeof *f);
	int nf = 0, i;

	memset(f, 0, 2 * n * sizeof *f);
	for (i = 0; i < n; i++) {
		char *rel = xasprintf("%s/%s", v[i]->loc + (strncmp(v[i]->loc, "./", 2) ? 0 : 2), v[i]->file);
		char *dest = xasprintf("%s/packages/%s/%s", c->cache, v[i]->repo, v[i]->file);

		paths[i] = dest;
		f[nf].url = xasprintf("%s%s", v[i]->url, rel);
		f[nf].dest = dest;
		f[nf].label = v[i]->file;
		f[nf].conditional = 1;
		nf++;
		if (v[i]->gpg) {
			f[nf].url = xasprintf("%s%s.asc", v[i]->url, rel);
			f[nf].dest = xasprintf("%s.asc", dest);
			f[nf].label = xasprintf("%s.asc", v[i]->file);
			f[nf].conditional = 1;
			nf++;
		}
		free(rel);
	}
	if (fetch_run(f, nf, 4) < 0) {
		for (i = 0; i < nf; i++)
			fetch_discard(&f[i]);
		ui_perm("  %s^C%s stopped, nothing installed", BOLD, RST);
		exit(130);
	}
	for (i = 0; i < nf; i++)
		fetch_commit(&f[i]);

	gpg_init_home(c->gnupg);
	for (i = 0, nf = 0; i < n; i++) {
		char *sums = xasprintf("%s/repos/%s/CHECKSUMS.md5", c->cache, v[i]->repo);
		char *rel = xasprintf("%s/%s", v[i]->loc, v[i]->file), want[33], got[33], err[512];
		int ok = f[nf].status != FETCH_FAIL;

		ui_status("checking %s", v[i]->file);
		if (ok && (checksums_lookup(sums, rel, want) < 0 || md5_file(paths[i], got) < 0 || strcmp(want, got))) {
			ui_perm("  %s! %s doesnt match the repos CHECKSUMS.md5, not installing it%s", RED, v[i]->file, RST);
			ok = 0;
		}
		nf++;
		if (v[i]->gpg) {
			if (ok && f[nf].status == FETCH_FAIL) {
				ui_perm("  %s! %s has no signature file, not installing it%s", RED, v[i]->file, RST);
				ok = 0;
			} else if (ok && (!v[i]->fpr || gpg_verify(c->gnupg, f[nf].dest, paths[i], v[i]->fpr, err, sizeof err))) {
				ui_perm("  %s! %s: SIGNATURE CHECK FAILED: %s%s", RED, v[i]->file, v[i]->fpr ? err : "no pinned key", RST);
				ok = 0;
			}
			nf++;
		}
		if (!ok) {
			unlink(paths[i]);
			free(paths[i]);
			paths[i] = NULL;
		}
		free(sums);
		free(rel);
	}
	free(f);
}

struct plan {
	struct cand **pick;
	int n;
};

static int planned(struct plan *p, const char *name)
{
	for (int i = 0; i < p->n; i++)
		if (!strcmp(p->pick[i]->name, name))
			return 1;
	return 0;
}

static void plan_add(struct plan *p, struct cand *x)
{
	p->pick = xrealloc(p->pick, (p->n + 1) * sizeof *p->pick);
	p->pick[p->n++] = x;
}

static struct cand **g_pend;
static int g_npend;

// SBo lists "a b c", binary repos (slapt-get style) "a,b >= 1.2,c|d". each entry: its alternatives, versions cut off
static char ***req_list(const struct cand *x, int *n)
{
	char *req = xstrdup(x->req ? x->req : ""), *save, *tok, ***out = NULL;

	*n = 0;
	for (tok = strtok_r(req, x->type == REPO_SBO ? " \t" : ",", &save); tok;
	     tok = strtok_r(NULL, x->type == REPO_SBO ? " \t" : ",", &save)) {
		char **alts = NULL, *s2, *a;
		int na = 0;

		for (a = strtok_r(tok, "|", &s2); a; a = strtok_r(NULL, "|", &s2)) {
			a += strspn(a, " \t");
			a[strcspn(a, " \t<>=")] = 0;
			if (!*a)
				continue;
			alts = xrealloc(alts, (na + 2) * sizeof *alts);
			alts[na++] = xstrdup(a);
			alts[na] = NULL;
		}
		if (!na)
			continue;
		out = xrealloc(out, (*n + 1) * sizeof *out);
		out[(*n)++] = alts;
	}
	free(req);
	return out;
}

// REQUIRES first, depth first, so everything is installed before whatever builds against it
static void plan_deps(sqlite3 *db, struct conf *c, struct inst *in, int ni, struct plan *p, struct cand *x, int depth,
		      int self)
{
	char ***reqs;
	int nr;

	if (depth > 64)
		die("%s: REQUIRES goes in circles", x->name);
	if (x->type == REPO_SBO && x->dl && !strcmp(x->dl, "UNSUPPORTED"))
		die("%s doesnt build on this arch, SBo says UNSUPPORTED", x->name);
	reqs = req_list(x, &nr);
	for (int r = 0; r < nr; r++) {
		char **alts = reqs[r];
		struct cand *v = NULL;
		int done = 0, k;

		if (x->type == REPO_SBO && !strcmp(alts[0], "%README%")) {
			x->readme = 1;
			continue;
		}
		for (k = 0; alts[k] && !done; k++)
			done = planned(p, alts[k]);
		for (k = 0; alts[k] && !done; k++) {
			if (!installed_find(in, ni, alts[k]))
				continue;
			done = 1;
			for (int q = 0; q < g_npend; q++)
				if (!strcmp(g_pend[q]->name, alts[k]))
					plan_deps(db, c, in, ni, p, g_pend[q], depth + 1, 1);
		}
		for (k = 0; alts[k] && !done; k++)
			if (find(db, c, alts[k], NULL, &v)) {
				plan_deps(db, c, in, ni, p, &v[0], depth + 1, 1);
				done = 1;
			}
		if (!done)
			die("%s needs %s%s, and no repo has it", x->name, alts[0], alts[1] ? " (or something like it)" : "");
	}
	free(reqs);
	if (self && !planned(p, x->name))
		plan_add(p, x);
}

static int g_local_upgrade;

void repo_local_upgrade(int on)
{
	g_local_upgrade = on;
}

// KEY="value" out of a .info, the way sh reads it: backslash-newline is a space
static char *info_get(const char *text, const char *key)
{
	char *pat = xasprintf("%s=\"", key), *out = NULL;
	const char *p = text;

	while ((p = strstr(p, pat))) {
		if (p == text || p[-1] == '\n') {
			const char *q = p + strlen(pat);
			size_t n = 0;

			out = xmalloc(strlen(q) + 1);
			for (; *q && *q != '"'; q++) {
				if (*q == '\\' && q[1] == '\n') {
					q++;
					out[n++] = ' ';
				} else {
					out[n++] = *q == '\n' || *q == '\t' ? ' ' : *q;
				}
			}
			out[n] = 0;
			break;
		}
		p++;
	}
	free(pat);
	if (out) {
		char *t = trim(out), *w = out;

		for (char *r = t; *r; r++)
			if (*r != ' ' || (w > out && w[-1] != ' '))
				*w++ = *r;
		*w = 0;
	}
	return out;
}

int repo_is_local(const char *arg)
{
	struct stat st;
	size_t l = strlen(arg);

	if (strncmp(arg, "./", 2) && strncmp(arg, "../", 3) && arg[0] != '/' && strcmp(arg, ".") && strcmp(arg, ".."))
		return 0;
	if (stat(arg, &st) < 0)
		return 0;
	return S_ISDIR(st.st_mode) || (S_ISREG(st.st_mode) && l > 11 && !strcmp(arg + l - 11, ".SlackBuild"));
}

// a dir with one NAME.SlackBuild in it, or the .SlackBuild itself. NAME.info is optional
static struct cand *local_cand(const char *arg)
{
	struct cand *x = xmalloc(sizeof *x);
	char *dir, *name = NULL, *sb, *info, *text;
	struct stat st;
	int x86_64 = 1;

	memset(x, 0, sizeof *x);
	if (stat(arg, &st) < 0 || !(dir = realpath(arg, NULL)))
		die("cant use %s", arg);
	if (S_ISREG(st.st_mode)) {
		char *sl = strrchr(dir, '/');

		name = xasprintf("%.*s", (int)(strlen(sl + 1) - 11), sl + 1);
		*sl = 0;
	} else {
		DIR *d = opendir(dir);
		struct dirent *e;
		int n = 0;

		while (d && (e = readdir(d))) {
			size_t l = strlen(e->d_name);

			if (l > 11 && !strcmp(e->d_name + l - 11, ".SlackBuild")) {
				free(name);
				name = xasprintf("%.*s", (int)(l - 11), e->d_name);
				n++;
			}
		}
		if (d)
			closedir(d);
		if (n != 1)
			die("%s has %d SlackBuilds, point at the one u mean", arg, n);
	}
	sb = xasprintf("%s/%s.SlackBuild", dir, name);
	info = xasprintf("%s/%s.info", dir, name);
	x->type = REPO_SBO;
	x->repo = "local";
	x->name = name;
	x->dir = dir;
	x->file = xstrdup(arg);
	if ((text = slurp_file(info))) {
		char *d64 = info_get(text, "DOWNLOAD_x86_64"), *m64 = info_get(text, "MD5SUM_x86_64");

		x->ver = info_get(text, "VERSION");
		x->req = info_get(text, "REQUIRES");
		if (x86_64 && d64 && *d64) {
			x->dl = d64, x->md5 = m64;
		} else {
			x->dl = info_get(text, "DOWNLOAD");
			x->md5 = info_get(text, "MD5SUM");
		}
		free(text);
	}
	if (!x->ver && (text = slurp_file(sb))) {
		char *v = strstr(text, "VERSION=${VERSION:-");

		if (v) {
			v += 19;
			x->ver = xasprintf("%.*s", (int)strcspn(v, "}"), v);
		}
		free(text);
	}
	if (!x->ver)
		x->ver = xstrdup("?");
	x->repack = sbo_repack(x->name, NULL, x->dl);
	free(sb), free(info);
	return x;
}

static sqlite3 *index_db(struct conf *c);

// plan_deps needs a handle after the main one is closed
static sqlite3 *db_reopen(struct conf *c)
{
	static sqlite3 *db;

	if (!db)
		db = index_db(c);
	return db;
}

static sqlite3 *index_db(struct conf *c)
{
	if (!c->db)
		die("installing by name needs the repos from a config. see %s", DEFAULT_CONF);
	return db_open(c->db, 0);
}

int repo_for_install(struct conf *c, const char *root, char **names, int n, int yes, int dry, char ***files,
		     char ***repos, struct sbo ***builds)
{
	sqlite3 *db = index_db(c);
	struct plan p = { 0 };
	struct inst *in, *have;
	int ni = installed_load(root ? root : "", &in), nb = 0, nbin = 0, asked = 0;

	*builds = NULL;
	for (int i = 0; i < n; i++) {
		char *slash = strchr(names[i], '/'), *repo = slash ? xasprintf("%.*s", (int)(slash - names[i]), names[i]) : NULL;
		const char *name = slash ? slash + 1 : names[i];
		struct cand *v;
		int nv, k;

		if (repo_is_local(names[i])) {
			struct cand *lx = local_cand(names[i]);

			if ((have = installed_find(in, ni, lx->name)) && !g_local_upgrade) {
				ui_perm("  = %s is installed. %sloaf upgrade %s%s builds it again", have->full, BOLD, names[i], RST);
			} else {
				lx->asked = 1;
				lx->have = have ? have->full : NULL;
				plan_deps(db, c, in, ni, &p, lx, 0, 1);
				asked++;
			}
			free(repo);
			continue;
		}
		nv = find(db, c, name, repo, &v);
		if (!nv)
			die("no package called %s%s%s, typo o algo? try `loaf search %s`", name, repo ? " in " : "", repo ? repo : "", name);
		if ((have = installed_find(in, ni, name))) {
			char *from = repo_origin(c, root, name);

			if (repo && (!from || strcmp(from, repo)))
				ui_perm("  = %s is installed%s%s. %sloaf upgrade %s/%s%s switches it", have->full,
					from ? " from " : "", from ? from : "", BOLD, repo, name, RST);
			else
				ui_perm("  = %s  %salready installed%s%s%s", have->full, DIM, from ? " from " : "",
					from ? from : "", RST);
			free(from);
			free(repo);
			continue;
		}
		if ((k = choose(name, v, nv, yes)) < 0)
			exit(130);
		v[k].asked = 1;
		plan_deps(db, c, in, ni, &p, &v[k], 0, 1);
		asked++;
		free(repo);
	}
	sqlite3_close(db);
	for (int i = 0; i < p.n; i++)
		nb += p.pick[i]->type == REPO_SBO;
	if (nb || dry || p.n > asked) {
		for (int i = 0; i < p.n; i++) {
			struct cand *x = p.pick[i];

			if (x->type == REPO_SBO && x->dir)
				ui_perm("  %s %s-%s  %sfrom %s, local, nobody checked it%s", dry ? "would build" : "build  ",
					x->name, x->ver, DIM, x->file, RST);
			else if (x->type == REPO_SBO)
				ui_perm("  %s %s-%s  %sfrom %s%s%s", x->repack ? (dry ? "would repack" : "repack ")
									      : (dry ? "would build" : "build  "),
					x->name, x->ver, DIM, x->repo, x->repack ? ", a prebuilt binary" : "", RST);
			else
				ui_perm("  %s %s-%s-%s  %sfrom %s, %s%s", dry ? "would install" : "install", x->name,
					x->ver, x->build, DIM, x->repo, ui_size(x->csize * 1024.0), RST);
		}
		for (int i = 0; i < p.n; i++)
			if (p.pick[i]->readme)
				ui_perm("  %s!%s %s's README has more deps or options, %sloaf info %s%s", YEL, RST,
					p.pick[i]->name, BOLD, p.pick[i]->name, RST);
	}
	if (dry) {
		*files = NULL;
		return 0;
	}
	if ((nb || p.n > asked) && !yes && !ui_confirm(nb ? (p.n > nb ? "build and install?" : "build?") : "install them?", 1)) {
		ui_perm("  say less, nothing changed");
		exit(1);
	}
	{
		struct cand **bin = xmalloc((p.n + 1) * sizeof *bin), **src = xmalloc((p.n + 1) * sizeof *src);
		char **gotb, **gots;
		int ns = 0;

		for (int i = 0; i < p.n; i++) {
			if (p.pick[i]->type == REPO_SBO && !p.pick[i]->dir)
				src[ns++] = p.pick[i];
			else if (p.pick[i]->type != REPO_SBO)
				bin[nbin++] = p.pick[i];
		}
		gotb = xmalloc((nbin + 1) * sizeof *gotb);
		gots = xmalloc((ns + 1) * sizeof *gots);
		if (nbin)
			fetch_verify(c, bin, nbin, gotb);
		if (ns)
			fetch_verify(c, src, ns, gots);
		*files = xmalloc(p.n * sizeof **files);
		*repos = xmalloc(p.n * sizeof **repos);
		*builds = xmalloc(p.n * sizeof **builds);
		g_dep = xmalloc((p.n + 1) * sizeof *g_dep);
		g_ndep = p.n;
		for (int i = 0, b = 0, sb = 0; i < p.n; i++) {
			struct cand *x = p.pick[i];

			g_dep[i] = !x->asked;
			(*repos)[i] = x->repo;
			(*files)[i] = NULL;
			(*builds)[i] = NULL;
			if (x->type != REPO_SBO) {
				(*files)[i] = gotb[b++];
			} else if (x->dir || gots[sb++]) {
				struct sbo *s = xmalloc(sizeof *s);

				s->dir = x->dir;
				s->name = x->name;
				s->version = x->ver;
				s->tarball = x->dir ? NULL : gots[sb - 1];
				s->download = x->dl;
				s->md5 = x->md5;
				(*builds)[i] = s;
			}
		}
		free(bin), free(src), free(gotb), free(gots);
	}
	return p.n;
}

static void changelog_entry(struct conf *c, const char *repo, const char *file)
{
	static char *text, *for_repo;
	char *needle, *p;
	int lines = 0;

	if (!for_repo || strcmp(for_repo, repo)) {
		char *path = xasprintf("%s/repos/%s/ChangeLog.txt", c->cache, repo);

		free(text), free(for_repo);
		text = slurp_file(path);
		for_repo = xstrdup(repo);
		free(path);
	}
	if (!text)
		return;
	needle = xasprintf("/%s:", file);
	p = strstr(text, needle);
	free(needle);
	if (!p)
		return;
	p += strlen(file) + 2;
	while (*p == ' ')
		p++;
	{
		size_t l = strcspn(p, "\n");

		if ((l == 9 && !strncmp(p, "Upgraded.", 9)) || (l == 8 && !strncmp(p, "Rebuilt.", 8)))
			if (!p[l] || strncmp(p + l + 1, "  ", 2))
				return;
	}
	int sec = 0;
	for (char *q = p;;) {
		char *nl = strchr(q, '\n');
		char *hit = strstr(q, "Security fix");

		if (hit && (!nl || hit < nl))
			sec = 1;
		if (!nl || strncmp(nl + 1, "  ", 2))
			break;
		q = nl + 1;
	}
	for (;;) {
		char *nl = strchr(p, '\n');
		int len = nl ? (int)(nl - p) : (int)strlen(p);

		if (len && lines < 4)
			ui_perm("        %s%.*s%s%s", sec && !lines ? RED : DIM, len, p, sec && !lines ? "  (security fix)" : "",
				RST);
		lines++;
		if (!nl || strncmp(nl + 1, "  ", 2))
			break;
		p = nl + 1;
		while (*p == ' ')
			p++;
	}
	if (lines > 4)
		ui_perm("        %s...%s", DIM, RST);
}

static int ignored(struct conf *c, const char *name)
{
	for (int i = 0; i < c->nignore; i++)
		if (!fnmatch(c->ignore[i], name, 0))
			return 1;
	return 0;
}

struct clog {
	char *name, *series;
	int added;
};

// newest Added. or Removed. per package in a repo's ChangeLog, main series only (not extra/, pasture/, testing/)
static struct clog *clog_read(struct conf *c, const char *repo, int *n)
{
	char *path = xasprintf("%s/repos/%s/ChangeLog.txt", c->cache, repo), *line = NULL;
	struct clog *v = NULL;
	size_t cap = 0;
	FILE *f = fopen(path, "r");

	*n = 0;
	free(path);
	if (!f)
		return NULL;
	while (getline(&line, &cap, f) > 0) {
		char *colon = strstr(line, ":"), *slash = strchr(line, '/'), *st, *base, *nm, *ver, *arch, *bld;
		int added, dup = 0;

		if (!colon || !slash || slash > colon || slash - line > 4 || slash == line ||
		    strspn(line, "abcdefghijklmnopqrstuvwxyz") != (size_t)(slash - line) ||
		    (strchr(slash + 1, '/') && strchr(slash + 1, '/') < colon))
			continue;
		st = colon + 1 + strspn(colon + 1, " \t");
		if (strncmp(st, "Added.", 6) && strncmp(st, "Removed.", 8))
			continue;
		added = st[0] == 'A';
		*colon = 0;
		base = xstrdup(slash + 1);
		if (strlen(base) > 4 && base[strlen(base) - 4] == '.')
			base[strlen(base) - 4] = 0;
		if (split_pkgname(base, &nm, &ver, &arch, &bld) == 0 && strspn(bld, "0123456789") == strlen(bld)) {
			for (int k = 0; k < *n && !dup; k++)
				dup = !strcmp(v[k].name, nm);
			if (!dup) {
				v = xrealloc(v, (*n + 1) * sizeof *v);
				v[*n].name = xstrdup(nm);
				v[*n].series = xasprintf("%.*s", (int)(slash - line), line);
				v[(*n)++].added = added;
			}
		}
		free(base);
	}
	free(line);
	fclose(f);
	return v;
}

// a series counts when at least half of it is installed: whoever skipped all of kde/ doesnt want its new stuff
static int series_wanted(sqlite3 *db, const char *repo, const char *series, struct inst *in, int ni)
{
	sqlite3_stmt *st = db_prep(db, "SELECT p.name FROM pkg p JOIN repo r ON r.id = p.repo WHERE r.name = ?1"
				       " AND (p.location = ?2 OR p.location LIKE ?3)");
	char *loc = xasprintf("./%s", series), *deep = xasprintf("./%%/%s", series);
	int total = 0, have = 0;

	sqlite3_bind_text(st, 1, repo, -1, SQLITE_STATIC);
	sqlite3_bind_text(st, 2, loc, -1, SQLITE_STATIC);
	sqlite3_bind_text(st, 3, deep, -1, SQLITE_STATIC);
	while (sqlite3_step(st) == SQLITE_ROW) {
		total++;
		have += installed_find(in, ni, (const char *)sqlite3_column_text(st, 0)) != NULL;
	}
	sqlite3_finalize(st);
	free(loc), free(deep);
	return total && have * 2 >= total;
}

static int declined(const char *root, const char *name)
{
	char *path = xasprintf("%s/var/lib/loaf/declined-new", root ? root : ""), *line = NULL;
	size_t cap = 0;
	int hit = 0;
	FILE *f = fopen(path, "r");

	free(path);
	if (!f)
		return 0;
	while (!hit && getline(&line, &cap, f) > 0) {
		line[strcspn(line, "\n")] = 0;
		hit = !strcmp(line, name);
	}
	free(line);
	fclose(f);
	return hit;
}

static void decline(const char *root, struct cand **v, int n)
{
	char *path = xasprintf("%s/var/lib/loaf/declined-new", root ? root : "");
	FILE *f = fopen(path, "a");

	if (f) {
		for (int i = 0; i < n; i++)
			fprintf(f, "%s\n", v[i]->name);
		fclose(f);
	}
	free(path);
}

int repo_is_dep(int i)
{
	return g_dep && i >= 0 && i < g_ndep && g_dep[i];
}

static char **g_gone;
static int g_ngone;

int repo_gone(char ***names)
{
	*names = g_gone;
	return g_ngone;
}

static char *build_number(const char *build)
{
	size_t n = strspn(build ? build : "", "0123456789");

	return xasprintf("%.*s", (int)n, build ? build : "");
}

static void fetch_split(struct conf *c, struct cand **v, int n, char **bin, char **src)
{
	struct cand **b = xmalloc((n + 1) * sizeof *b), **s = xmalloc((n + 1) * sizeof *s);
	char **gb = xmalloc((n + 1) * sizeof *gb), **gs = xmalloc((n + 1) * sizeof *gs);
	int nb = 0, ns = 0;

	for (int i = 0; i < n; i++) {
		if (v[i]->type == REPO_SBO)
			s[ns++] = v[i];
		else
			b[nb++] = v[i];
	}
	if (nb)
		fetch_verify(c, b, nb, gb);
	if (ns)
		fetch_verify(c, s, ns, gs);
	for (int i = 0, ib = 0, is = 0; i < n; i++) {
		if (v[i]->type == REPO_SBO)
			bin[i] = NULL, src[i] = gs[is++];
		else
			bin[i] = gb[ib++], src[i] = NULL;
	}
	free(b), free(s), free(gb), free(gs);
}

// slackpkg's rule: a different build is an upgrade, not only a newer one
int repo_for_upgrade(struct conf *c, const char *root, char **names, int n, int yes, int dry, int rebuild,
		     char ***files, char ***repos, struct sbo ***builds)
{
	sqlite3 *db = index_db(c);
	struct inst *in;
	struct cand **pick = NULL, **chk = NULL, **fresh = NULL;
	struct plan p = { 0 };
	int ni = installed_load(root ? root : "", &in), np = 0, nchk = 0, skipped = 0, nall, nfresh = 0;
	long long total = 0;

	*repos = NULL;
	*builds = NULL;
	g_pend = NULL;
	g_npend = 0;
	for (int i = 0; i < ni; i++) {
		struct cand *v, *best = NULL;
		const char *forced = NULL;
		int nv, want = !n;

		for (int k = 0; k < n && !want; k++) {
			const char *sl = strchr(names[k], '/'), *nm = sl ? sl + 1 : names[k];

			if ((want = !strcmp(nm, in[i].name)) && sl)
				forced = xasprintf("%.*s", (int)(sl - names[k]), names[k]);
		}
		if (!want)
			continue;
		if (ignored(c, in[i].name)) {
			if (!n) {
				skipped++;
				continue;
			}
			ui_perm("  %s!%s %s is on the ignore list, upgrading it anyway since you named it", YEL, RST, in[i].name);
		}
		nv = find(db, c, in[i].name, forced, &v);
		if (forced && !nv)
			die("theres no %s in %s", in[i].name, forced);
		if (forced && v[0].type != REPO_SBO)
			best = &v[0];
		if (rebuild && strcmp(tag_of(in[i].build), "_SBo") && !(forced && v[0].type == REPO_SBO)) {
			ui_perm("  %s!%s %s isnt from SBo, nothing to rebuild", YEL, RST, in[i].full);
			continue;
		}
		if (forced ? v[0].type == REPO_SBO : !strcmp(tag_of(in[i].build), "_SBo")) {
			int onsbo = 0;

			for (int k = 0; k < nv && !onsbo; k++)
				onsbo = v[k].type == REPO_SBO;
			if (!onsbo && n)
				ui_perm("  %s!%s %s isnt on SBo anymore, theres nothing to build it from", YEL, RST, in[i].full);
			for (int k = 0; k < nv; k++) {
				struct cand *x = &v[k];

				if (x->type != REPO_SBO)
					continue;
				x->have = in[i].full;
				if (rebuild || !x->ver || strcmp(x->ver, in[i].version) || strcmp(tag_of(in[i].build), "_SBo")) {
					g_pend = xrealloc(g_pend, (g_npend + 1) * sizeof *g_pend);
					g_pend[g_npend++] = x;
				} else {
					chk = xrealloc(chk, (nchk + 1) * sizeof *chk);
					chk[nchk++] = x;
				}
				break;
			}
			continue;
		}
		for (int k = 0; k < nv && !best && !forced; k++)
			if (v[k].type != REPO_SBO && v[k].build && !strcmp(tag_of(v[k].build), tag_of(in[i].build)))
				best = &v[k];
		if (!best) {
			if (n)
				ui_perm("  %s!%s cant tell which repo %s came from", YEL, RST, in[i].full);
			continue;
		}
		{
			char *full = xasprintf("%s-%s-%s", in[i].name, best->ver, best->build);
			char *installed = xasprintf("%s-%s-%s", in[i].name, in[i].version, in[i].build);

			if (strcmp(full, installed)) {
				pick = xrealloc(pick, (np + 1) * sizeof *pick);
				pick[np++] = best;
				int same = !strcmp(in[i].version, best->ver);
				char *from = same ? xasprintf("%s-%s", in[i].version, in[i].build) : xstrdup(in[i].version);
				char *to = same ? xasprintf("%s-%s", best->ver, best->build) : xstrdup(best->ver);

				ui_perm("    %-24s %-14s -> %-14s %s%7s  %s%s", in[i].name, from, to, DIM,
					ui_size(best->csize * 1024.0), best->repo, RST);
				changelog_entry(c, best->repo, best->file);
				free(from), free(to);
				total += best->csize;
			}
			free(full);
			free(installed);
		}
	}

	// same version, so only the .SlackBuild knows if BUILD went up
	if (nchk && !dry) {
		char **got = xmalloc((nchk + 1) * sizeof *got);

		fetch_verify(c, chk, nchk, got);
		for (int k = 0; k < nchk; k++) {
			struct inst *x;
			char *b = got[k] ? sbo_tarball_build(got[k], chk[k]->name) : NULL, *mine;

			if (!b || !(x = installed_find(in, ni, chk[k]->name))) {
				free(b);
				continue;
			}
			mine = build_number(x->build);
			if (strcmp(b, mine)) {
				chk[k]->newbuild = b;
				g_pend = xrealloc(g_pend, (g_npend + 1) * sizeof *g_pend);
				g_pend[g_npend++] = chk[k];
			} else {
				free(b);
			}
			free(mine);
		}
		free(got);
	}
	for (int k = 0; k < np; k++)
		plan_deps(db, c, in, ni, &p, pick[k], 0, 0);
	for (int k = 0; k < g_npend; k++)
		if (!planned(&p, g_pend[k]->name))
			plan_deps(db, c, in, ni, &p, g_pend[k], 0, 1);

	// -current: what Pat added that isnt here yet, and what he dropped thats still here
	g_gone = NULL;
	g_ngone = 0;
	if (!n) {
		for (int r = 0; r < c->nrepos; r++) {
			struct repo *rp = &c->repos[r];
			struct clog *cl;
			int ncl;

			if (!rp->enabled || rp->type != REPO_PACKAGES || !(cl = clog_read(c, rp->name, &ncl)))
				continue;
			for (int k = 0; k < ncl; k++) {
				struct inst *have = installed_find(in, ni, cl[k].name);
				struct cand *v;
				int nv = find(db, c, cl[k].name, rp->name, &v);

				if (cl[k].added && !have && nv && !ignored(c, cl[k].name) && !declined(root, cl[k].name) &&
				    !planned(&p, cl[k].name) && series_wanted(db, rp->name, cl[k].series, in, ni)) {
					fresh = xrealloc(fresh, (nfresh + 1) * sizeof *fresh);
					fresh[nfresh++] = &v[0];
				} else if (!cl[k].added && have && !nv && !*tag_of(have->build)) {
					g_gone = xrealloc(g_gone, (g_ngone + 1) * sizeof *g_gone);
					g_gone[g_ngone++] = xstrdup(have->full);
				}
			}
		}
	}
	sqlite3_close(db);
	for (int k = 0; k < p.n; k++) {
		struct cand *x = p.pick[k];
		char *from = NULL, *to;

		if (x->have) {
			char *copy = xstrdup(x->have), *nm, *ver, *arch, *bld;

			if (split_pkgname(copy, &nm, &ver, &arch, &bld) == 0)
				from = x->newbuild ? xasprintf("%s-%s", ver, bld) : xstrdup(ver);
			free(copy);
		}
		to = x->newbuild ? xasprintf("%s-%s_SBo", x->ver, x->newbuild) : xstrdup(x->ver ? x->ver : "");
		if (x->type == REPO_SBO)
			ui_perm("    %-24s %-14s -> %-14s %s %s  %s%s", x->name, from ? from : "(new)", to, DIM,
				x->repack ? "repack" : " build", x->repo, RST);
		else
			ui_perm("    %-24s %-14s -> %-14s %s%7s  %s%s", x->name, "(new)", to, DIM, ui_size(x->csize * 1024.0),
				x->repo, RST);
		if (x->readme)
			ui_perm("  %s!%s %s's README has more deps or options, %sloaf info %s%s", YEL, RST, x->name, BOLD,
				x->name, RST);
		free(from), free(to);
	}
	if (nfresh) {
		long long fs = 0;

		ui_perm("  %snew in -current:%s", BOLD, RST);
		for (int k = 0; k < nfresh; k++) {
			ui_perm("    %-24s %-14s -> %-14s %s%7s  %s%s", fresh[k]->name, "(new)", fresh[k]->ver, DIM,
				ui_size(fresh[k]->csize * 1024.0), fresh[k]->repo, RST);
			fs += fresh[k]->csize;
		}
		if (dry) {
			ui_perm("  %sa real run asks about those %d, %s%s", DIM, nfresh, ui_size(fs * 1024.0), RST);
		} else if (yes || ui_confirm("install the new ones?", 1)) {
			for (int k = 0; k < nfresh; k++)
				if (!planned(&p, fresh[k]->name)) {
					fresh[k]->asked = 1;
					plan_deps(db_reopen(c), c, in, ni, &p, fresh[k], 0, 1);
				}
		} else {
			decline(root, fresh, nfresh);
			ui_perm("  %sok, they wont be offered again. loaf install NAME still works%s", DIM, RST);
		}
	}
	if (g_ngone && dry)
		ui_perm("  %sgone from -current but still here: %d, a real run asks after upgrading%s", DIM, g_ngone, RST);
	if (skipped)
		ui_perm("  %s%d on the ignore list, left alone%s", DIM, skipped, RST);
	if (nchk && dry)
		ui_perm("  %s%d SBo package%s checked by version only, a BUILD bump shows up on a real run%s", DIM, nchk,
			nchk == 1 ? "" : "s", RST);
	nall = np + p.n;
	if (!nall && g_ngone && !dry) {
		*files = NULL;
		return 0;
	}
	if (!nall) {
		ui_perm("  everything is up to date");
		*files = NULL;
		return 0;
	}
	{
		int fresh = 0, nbuild = 0, nrepack = 0;
		char *what, *tail;

		for (int k = 0; k < p.n; k++) {
			fresh += !p.pick[k]->have;
			nbuild += p.pick[k]->type == REPO_SBO && !p.pick[k]->repack;
			nrepack += p.pick[k]->type == REPO_SBO && p.pick[k]->repack;
			if (p.pick[k]->type != REPO_SBO)
				total += p.pick[k]->csize;
		}
		what = xasprintf("%d upgrade%s%s%.0d%s", nall - fresh, nall - fresh == 1 ? "" : "s",
				 fresh ? ", " : "", fresh, fresh ? " new" : "");
		tail = xasprintf("%s%.0d%s%s%.0d%s", nbuild ? ", " : "", nbuild, nbuild ? " to build" : "",
				 nrepack ? ", " : "", nrepack, nrepack ? " to repack" : "");
		if (total)
			ui_perm("  %s%s%s, %s to download%s", BOLD, what, RST, ui_size(total * 1024.0), tail);
		else
			ui_perm("  %s%s%s%s", BOLD, what, RST, tail);
		free(what), free(tail);
	}
	if (dry) {
		ui_perm("  %sdry run, nothing changed%s", DIM, RST);
		*files = NULL;
		return 0;
	}
	if (!yes && !ui_confirm(p.n ? "go? SlackBuilds get built first" : "go?", 1)) {
		ui_perm("  say less, nothing changed");
		exit(1);
	}
	{
		struct cand **all = xmalloc((nall + 1) * sizeof *all);
		char **bin = xmalloc((nall + 1) * sizeof *bin), **src = xmalloc((nall + 1) * sizeof *src);

		for (int i = 0; i < np; i++)
			all[i] = pick[i];
		for (int i = 0; i < p.n; i++)
			all[np + i] = p.pick[i];
		fetch_split(c, all, nall, bin, src);
		*files = xmalloc(nall * sizeof **files);
		*repos = xmalloc(nall * sizeof **repos);
		*builds = xmalloc(nall * sizeof **builds);
		g_dep = xmalloc((nall + 1) * sizeof *g_dep);
		g_ndep = nall;
		for (int i = 0; i < nall; i++) {
			g_dep[i] = !all[i]->have && !all[i]->asked && i >= np;
			(*repos)[i] = all[i]->repo;
			(*files)[i] = bin[i];
			(*builds)[i] = NULL;
			if (all[i]->type == REPO_SBO && src[i]) {
				struct sbo *s = xmalloc(sizeof *s);

				s->dir = NULL;
				s->name = all[i]->name;
				s->version = all[i]->ver;
				s->tarball = src[i];
				s->download = all[i]->dl;
				s->md5 = all[i]->md5;
				(*builds)[i] = s;
			}
		}
		free(all), free(bin), free(src);
	}
	free(pick);
	return nall;
}

char *repo_origin(struct conf *c, const char *root, const char *name)
{
	struct inst *in, *x;
	int ni = installed_load(root ? root : "", &in), nv;
	struct cand *v;
	sqlite3 *db;
	char *out = NULL;

	if (!(x = installed_find(in, ni, name)))
		return NULL;
	db = index_db(c);
	nv = find(db, c, name, NULL, &v);
	for (int k = 0; k < nv && !out; k++) {
		if (v[k].type == REPO_SBO ? !strcmp(tag_of(x->build), "_SBo")
					  : v[k].build && !strcmp(tag_of(v[k].build), tag_of(x->build)))
			out = xstrdup(v[k].repo);
	}
	sqlite3_close(db);
	return out;
}

char **repo_fetch_exact(struct conf *c, char **fulls, int n)
{
	sqlite3 *db = index_db(c);
	struct cand **pick = xmalloc((n + 1) * sizeof *pick);
	char **out = xmalloc((n + 1) * sizeof *out), **got;
	int *at = xmalloc((n + 1) * sizeof *at), np = 0;

	for (int i = 0; i < n; i++) {
		char *copy = xstrdup(fulls[i]), *name, *ver, *arch, *build;
		struct cand *v;
		int nv;

		out[i] = NULL;
		if (split_pkgname(copy, &name, &ver, &arch, &build) < 0) {
			free(copy);
			continue;
		}
		nv = find(db, c, name, NULL, &v);
		for (int k = 0; k < nv; k++) {
			if (v[k].type == REPO_SBO || !v[k].ver || !v[k].build || strcmp(v[k].ver, ver) ||
			    strcmp(v[k].build, build))
				continue;
			pick[np] = &v[k];
			at[np++] = i;
			break;
		}
		free(copy);
	}
	sqlite3_close(db);
	got = xmalloc((np + 1) * sizeof *got);
	if (np)
		fetch_verify(c, pick, np, got);
	for (int k = 0; k < np; k++)
		out[at[k]] = got[k];
	free(pick), free(at), free(got);
	return out;
}

static int in_list(char **v, int n, const char *name)
{
	for (int i = 0; i < n; i++)
		if (!strcmp(v[i], name))
			return 1;
	return 0;
}

// packages that only came in as deps, that nothing installed needs anymore (and what only those needed)
int repo_orphans(struct conf *c, const char *root, sqlite3 *state, char ***out)
{
	sqlite3_stmt *st;
	sqlite3 *db;
	struct inst *in;
	char **dep = NULL, **gone = NULL;
	int ndep = 0, ngone = 0, ni, more = 1;

	*out = NULL;
	if (!c->db || access(c->db, R_OK) != 0)
		return 0;
	ni = installed_load(root ? root : "", &in);
	st = db_prep(state, "SELECT name FROM installed WHERE reason = 2");
	while (sqlite3_step(st) == SQLITE_ROW) {
		const char *nm = (const char *)sqlite3_column_text(st, 0);

		if (installed_find(in, ni, nm)) {
			dep = xrealloc(dep, (ndep + 1) * sizeof *dep);
			dep[ndep++] = xstrdup(nm);
		}
	}
	sqlite3_finalize(st);
	if (!ndep)
		return 0;
	db = index_db(c);
	while (more) {
		char **need = NULL;
		int nneed = 0;

		more = 0;
		for (int i = 0; i < ni; i++) {
			struct cand *v;
			int nv;

			if (in_list(gone, ngone, in[i].name))
				continue;
			nv = find(db, c, in[i].name, NULL, &v);
			for (int k = 0; k < nv; k++) {
				char ***reqs;
				int nr;

				if (v[k].type == REPO_SBO ? strcmp(tag_of(in[i].build), "_SBo")
							  : !v[k].build || strcmp(tag_of(v[k].build), tag_of(in[i].build)))
					continue;
				reqs = req_list(&v[k], &nr);
				for (int r = 0; r < nr; r++)
					for (int a = 0; reqs[r][a]; a++) {
						need = xrealloc(need, (nneed + 1) * sizeof *need);
						need[nneed++] = reqs[r][a];
					}
				break;
			}
		}
		for (int d = 0; d < ndep; d++)
			if (!in_list(gone, ngone, dep[d]) && !in_list(need, nneed, dep[d])) {
				gone = xrealloc(gone, (ngone + 1) * sizeof *gone);
				gone[ngone++] = dep[d];
				more = 1;
			}
		free(need);
	}
	sqlite3_close(db);
	for (int g = 0; g < ngone; g++) {
		struct inst *x = installed_find(in, ni, gone[g]);

		gone[g] = xstrdup(x->full);
	}
	*out = gone;
	return ngone;
}

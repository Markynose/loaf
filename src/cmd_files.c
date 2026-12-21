#include "loaf.h"

#include <archive.h>
#include <archive_entry.h>
#include <dirent.h>
#include <limits.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *root_arg(int *argc, char **argv)
{
	const char *root = getenv("ROOT") && *getenv("ROOT") ? getenv("ROOT") : NULL;
	int n = 1;

	for (int i = 1; i < *argc; i++) {
		if (!strcmp(argv[i], "--root") && i + 1 < *argc)
			root = argv[++i];
		else if (!strncmp(argv[i], "--root=", 7))
			root = argv[i] + 7;
		else
			argv[n++] = argv[i];
	}
	*argc = n;
	return root ? root : "";
}

// a path as the package database spells it: no leading slash, relative ones made absolute first
static char *db_path(const char *arg)
{
	char cwd[PATH_MAX], *abs, *out;
	size_t l;

	if (arg[0] == '/' || !getcwd(cwd, sizeof cwd))
		abs = xstrdup(arg);
	else
		abs = xasprintf("%s/%s", strcmp(cwd, "/") ? cwd : "", arg);
	out = xstrdup(abs + strspn(abs, "/"));
	free(abs);
	while ((l = strlen(out)) > 1 && out[l - 1] == '/')
		out[l - 1] = 0;
	return out;
}

int cmd_owns(struct conf *c, int argc, char **argv)
{
	const char *root = root_arg(&argc, argv);
	char *dir = xasprintf("%s/var/lib/pkgtools/packages", root), **want, **hits;
	struct dirent *e;
	int bad = 0;
	DIR *d;

	(void)c;
	if (argc < 2)
		die("usage: loaf owns PATH...");
	want = xmalloc(argc * sizeof *want);
	hits = xmalloc(argc * sizeof *hits);
	for (int i = 1; i < argc; i++) {
		want[i] = db_path(argv[i]);
		hits[i] = NULL;
	}
	if (!(d = opendir(dir)))
		die("cant read %s", dir);
	while ((e = readdir(d))) {
		char *path, *line = NULL;
		size_t cap = 0;
		int in = 0;
		FILE *f;

		if (e->d_name[0] == '.')
			continue;
		path = xasprintf("%s/%s", dir, e->d_name);
		if ((f = fopen(path, "r"))) {
			while (getline(&line, &cap, f) > 0) {
				size_t l = strcspn(line, "\n");

				line[l] = 0;
				if (!in) {
					in = !strcmp(line, "FILE LIST:");
					continue;
				}
				if (l && line[l - 1] == '/')
					line[--l] = 0;
				for (int i = 1; i < argc; i++)
					if (!strcmp(line, want[i])) {
						char *t = hits[i] ? xasprintf("%s %s", hits[i], e->d_name) : xstrdup(e->d_name);

						free(hits[i]);
						hits[i] = t;
					}
			}
			fclose(f);
		}
		free(path);
		// symlinks come from the install script, not the file list
		path = xasprintf("%s/var/lib/pkgtools/scripts/%s", root, e->d_name);
		if ((f = fopen(path, "r"))) {
			while (getline(&line, &cap, f) > 0) {
				char ldir[PATH_MAX], tgt[PATH_MAX], name[PATH_MAX];

				if (sscanf(line, "( cd %4095s ; ln -sf %4095s %4095s )", ldir, tgt, name) != 3)
					continue;
				for (int i = 1; i < argc; i++) {
					char *full = xasprintf("%s/%s", ldir, name);

					if (!strcmp(full, want[i])) {
						char *t = hits[i] ? xasprintf("%s %s (symlink)", hits[i], e->d_name)
								  : xasprintf("%s (symlink)", e->d_name);

						free(hits[i]);
						hits[i] = t;
					}
					free(full);
				}
			}
			fclose(f);
		}
		free(path);
		free(line);
	}
	closedir(d);
	for (int i = 1; i < argc; i++) {
		int owners = 0;
		char *copy = xstrdup(hits[i] ? hits[i] : ""), *save;

		for (char *t = strtok_r(copy, " ", &save); t; t = strtok_r(NULL, " ", &save))
			owners += strcmp(t, "(symlink)") != 0;
		free(copy);
		if (owners > 4) {
			printf("  /%s  %sa dir, shared by %d packages%s\n", want[i], DIM, owners, RST);
		} else if (hits[i]) {
			printf("  /%s  %s\n", want[i], hits[i]);
		} else {
			printf("  /%s  %sno installed package has it%s\n", want[i], DIM, RST);
			bad++;
		}
	}
	return bad ? 1 : 0;
}

struct hit {
	char *path, *pkg, *repo;
};

typedef void (*file_cb)(const char *path, const char *pkg, void *arg);

// every file in a MANIFEST.bz2 (tar tv output per package), symlink and hardlink targets cut off
static int manifest_each(const char *file, file_cb cb, void *arg)
{
	struct archive *a = archive_read_new();
	struct archive_entry *e;
	char buf[65536], *carry = NULL, *pkg = NULL;
	size_t cl = 0;
	ssize_t got;

	archive_read_support_filter_all(a);
	archive_read_support_format_raw(a);
	if (archive_read_open_filename(a, file, sizeof buf) != ARCHIVE_OK || archive_read_next_header(a, &e) != ARCHIVE_OK) {
		archive_read_free(a);
		return -1;
	}
	while ((got = archive_read_data(a, buf, sizeof buf)) > 0) {
		char *chunk = xmalloc(cl + (size_t)got + 1), *l, *nl;

		if (carry)
			memcpy(chunk, carry, cl);
		memcpy(chunk + cl, buf, (size_t)got);
		chunk[cl + (size_t)got] = 0;
		free(carry);
		for (l = chunk; (nl = strchr(l, '\n')); l = nl + 1) {
			char *p, *arrow;
			int f;

			*nl = 0;
			if ((p = strstr(l, "Package:")) && !strncmp(l, "||", 2)) {
				p += 8 + strspn(p + 8, " ");
				free(pkg);
				pkg = pkgbase(p);
				continue;
			}
			if (!pkg || (l[0] != '-' && l[0] != 'l' && l[0] != 'h'))
				continue;
			for (p = l, f = 0; *p && f < 5; f++) {
				p += strcspn(p, " ");
				p += strspn(p, " ");
			}
			if (!*p)
				continue;
			if ((arrow = strstr(p, " -> ")) || (arrow = strstr(p, " link to ")))
				*arrow = 0;
			cb(p, pkg, arg);
		}
		cl = strlen(l);
		carry = xstrdup(l);
		free(chunk);
	}
	free(carry);
	free(pkg);
	archive_read_free(a);
	return 0;
}

static void write_line(const char *path, const char *pkg, void *arg)
{
	fprintf(arg, "%s\t%s\n", path, pkg);
}

// MANIFEST.idx next to MANIFEST.bz2: path TAB package. bzip2 takes 2s a read, this takes a blink
void manifest_index(const char *bz2)
{
	char *idx = xasprintf("%.*s.idx", (int)(strlen(bz2) - 4), bz2), *part = xasprintf("%s.part", idx);
	FILE *f = fopen(part, "w");

	if (f && manifest_each(bz2, write_line, f) == 0 && fclose(f) == 0)
		rename(part, idx);
	else {
		if (f)
			fclose(f);
		unlink(part);
	}
	free(idx), free(part);
}

struct want {
	const char *name, *repo;
	size_t len;
	int slash;
	struct hit *exact, *prefix;
	int nexact, nprefix;
};

static void add_hit(struct hit **v, int *n, const char *path, const char *pkg, const char *repo)
{
	*v = xrealloc(*v, (*n + 1) * sizeof **v);
	(*v)[*n].path = xstrdup(path);
	(*v)[*n].pkg = xstrdup(pkg);
	(*v)[(*n)++].repo = xstrdup(repo);
}

static void match(const char *p, const char *pkg, void *arg)
{
	struct want *w = arg;
	const char *base = strrchr(p, '/') ? strrchr(p, '/') + 1 : p;
	size_t pl;

	if (w->slash) {
		pl = strlen(p);
		if (!strcmp(p, w->name) || (pl > w->len && !strcmp(p + pl - w->len, w->name) && p[pl - w->len - 1] == '/'))
			add_hit(&w->exact, &w->nexact, p, pkg, w->repo);
	} else if (!strncmp(base, w->name, w->len)) {
		if (!base[w->len])
			add_hit(&w->exact, &w->nexact, p, pkg, w->repo);
		else if (w->nprefix < 200)
			add_hit(&w->prefix, &w->nprefix, p, pkg, w->repo);
	}
}

static void scan(const char *bz2, struct want *w)
{
	char *idx = xasprintf("%.*s.idx", (int)(strlen(bz2) - 4), bz2), *line = NULL;
	struct stat a, b;
	size_t cap = 0;
	ssize_t l;
	FILE *f;

	if (stat(idx, &a) || stat(bz2, &b) || a.st_mtime < b.st_mtime || !(f = fopen(idx, "r"))) {
		manifest_each(bz2, match, w);
		free(idx);
		return;
	}
	while ((l = getline(&line, &cap, f)) > 0) {
		char *tab = strchr(line, '\t');

		if (!tab)
			continue;
		*tab = 0;
		line[l - 1] = line[l - 1] == '\n' ? 0 : line[l - 1];
		if (strstr(line, w->name))
			match(line, tab + 1, w);
	}
	free(line);
	fclose(f);
	free(idx);
}

static void manifests_of(struct conf *c, const char *repo, char ***out, int *n)
{
	char *base = xasprintf("%s/repos/%s", c->cache, repo), *top = xasprintf("%s/MANIFEST.bz2", base);
	DIR *d;
	struct dirent *e;

	if (access(top, R_OK) == 0) {
		*out = xrealloc(*out, (*n + 1) * sizeof **out);
		(*out)[(*n)++] = top;
	} else {
		free(top);
	}
	if ((d = opendir(base))) {
		while ((e = readdir(d))) {
			char *m = xasprintf("%s/%s/MANIFEST.bz2", base, e->d_name);

			if (e->d_name[0] != '.' && access(m, R_OK) == 0) {
				*out = xrealloc(*out, (*n + 1) * sizeof **out);
				(*out)[(*n)++] = m;
			} else {
				free(m);
			}
		}
		closedir(d);
	}
	free(base);
}

int cmd_provides(struct conf *c, int argc, char **argv)
{
	struct want w = { 0 };
	struct hit *v;
	struct inst *in;
	int n, nfiles = 0, ni, shown = 0;

	if (argc != 2)
		die("usage: loaf provides FILE   (a name like libfoo.so.3 or a path like usr/bin/foo)");
	w.name = argv[1] + strspn(argv[1], "/");
	w.len = strlen(w.name);
	w.slash = strchr(w.name, '/') != NULL;
	if (!w.len)
		die("usage: loaf provides FILE");
	ui_init(0);
	for (int r = 0; r < c->nrepos; r++) {
		char **files = NULL;
		int nf = 0;

		if (!c->repos[r].enabled || c->repos[r].type != REPO_PACKAGES)
			continue;
		manifests_of(c, c->repos[r].name, &files, &nf);
		nfiles += nf;
		w.repo = c->repos[r].name;
		for (int k = 0; k < nf; k++) {
			ui_status("reading %s", files[k] + strlen(c->cache) + 7);
			scan(files[k], &w);
			free(files[k]);
		}
		free(files);
	}
	ui_clear();
	if (!nfiles)
		die("no file lists yet, the next `loaf update` fetches them");
	v = w.nexact ? w.exact : w.prefix;
	n = w.nexact ? w.nexact : w.nprefix;
	ni = installed_load(NULL, &in);
	for (int i = 0; i < n && shown < 40; i++, shown++) {
		char *copy = xstrdup(v[i].pkg), *nm, *ver, *arch, *bld;
		struct inst *x = split_pkgname(copy, &nm, &ver, &arch, &bld) == 0 ? installed_find(in, ni, nm) : NULL;

		printf("  /%s  %s %s%s%s%s\n", v[i].path, v[i].pkg, DIM, v[i].repo,
		       x ? (strcmp(x->full, v[i].pkg) ? ", another version installed" : ", installed") : "", RST);
		free(copy);
	}
	if (n > shown)
		printf("  %s...and %d more, say more of the path%s\n", DIM, n - shown, RST);
	if (!n) {
		printf("  nothing in the repos has %s. SBo has no file lists, so it could still be a SlackBuild\n", w.name);
		return 1;
	}
	return 0;
}

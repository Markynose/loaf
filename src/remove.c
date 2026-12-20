#include "loaf.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <gcrypt.h>
#include <glob.h>
#include <regex.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>


struct sset { char **v; size_t n, cap; };

static void ss_add(struct sset *s, const char *str, size_t len)
{
	if (s->n == s->cap) {
		s->cap = s->cap ? s->cap * 2 : 256;
		s->v = xrealloc(s->v, s->cap * sizeof *s->v);
	}
	s->v[s->n] = xmalloc(len + 1);
	memcpy(s->v[s->n], str, len);
	s->v[s->n++][len] = 0;
}

static int cmp_str(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static void ss_finish(struct sset *s)
{
	size_t i, o = 0;

	qsort(s->v, s->n, sizeof *s->v, cmp_str);
	for (i = 0; i < s->n; i++) {
		if (o && !strcmp(s->v[o - 1], s->v[i]))
			free(s->v[i]);
		else
			s->v[o++] = s->v[i];
	}
	s->n = o;
}

static int ss_has(const struct sset *s, const char *k)
{
	return s->n && bsearch(&k, s->v, s->n, sizeof *s->v, cmp_str);
}

static void ss_free(struct sset *s)
{
	for (size_t i = 0; i < s->n; i++)
		free(s->v[i]);
	free(s->v);
	memset(s, 0, sizeof *s);
}

static void ss_lines(struct sset *s, const char *text)
{
	for (const char *l = text; l && *l;) {
		const char *nl = strchr(l, '\n');
		size_t ll = nl ? (size_t)(nl - l) : strlen(l);

		ss_add(s, l, ll);
		l = nl ? nl + 1 : NULL;
	}
}

static void extract_links(const char *text, struct sset *out)
{
	static regex_t re;
	static int compiled;
	regmatch_t m[3];

	if (!compiled) {
		if (regcomp(&re, "^[ ]*( [ ]*cd[ ]* \\(.*\\) [ ]*; [ ]*rm [ ]*-rf[ ]* \\(.*\\) [ ]*)[ ]*$", 0))
			die("cant compile the symlink pattern");
		compiled = 1;
	}
	for (const char *l = text; l && *l;) {
		const char *nl = strchr(l, '\n');
		size_t ll = nl ? (size_t)(nl - l) : strlen(l);
		char *line = xmalloc(ll + 1);

		memcpy(line, l, ll);
		line[ll] = 0;
		if (!regexec(&re, line, 3, m, 0)) {
			char *link = xasprintf("%.*s/%.*s", (int)(m[1].rm_eo - m[1].rm_so), line + m[1].rm_so,
					       (int)(m[2].rm_eo - m[2].rm_so), line + m[2].rm_so);

			ss_add(out, link, strlen(link));
			free(link);
		}
		free(line);
		l = nl ? nl + 1 : NULL;
	}
}

// removepkg skips any entry its name matches as a grep regex, idk what they were
// smoking, and reads none when only one is left
static char *cat_except(const char *dir, const char *pkg)
{
	char *out = xstrdup(""), **names = NULL;
	size_t n = 0, len = 0, i;
	struct dirent *e;
	regex_t re;
	int have_re;
	DIR *d;

	if (!(d = opendir(dir)))
		return out;
	while ((e = readdir(d))) {
		char *p = xasprintf("%s/%s", dir, e->d_name);
		struct stat st;

		if (lstat(p, &st) == 0 && S_ISREG(st.st_mode)) {
			names = xrealloc(names, (n + 1) * sizeof *names);
			names[n++] = xstrdup(e->d_name);
		}
		free(p);
	}
	closedir(d);
	have_re = !regcomp(&re, pkg, REG_NOSUB);
	for (i = 0; n != 1 && i < n; i++) {
		char *dotname = xasprintf("./%s", names[i]);
		int skip = have_re ? !regexec(&re, dotname, 0, NULL, 0) : !!strstr(dotname, pkg);

		free(dotname);
		if (!skip) {
			char *p = xasprintf("%s/%s", dir, names[i]), *t = slurp_file(p);

			if (t) {
				size_t tl = strlen(t);

				out = xrealloc(out, len + tl + 1);
				memcpy(out + len, t, tl + 1);
				len += tl;
				free(t);
			}
			free(p);
		}
	}
	if (have_re)
		regfree(&re);
	for (i = 0; i < n; i++)
		free(names[i]);
	free(names);
	return out;
}

static int copy_keep(const char *src, const char *dst)
{
	char tmp[8192];
	struct stat st;
	int in, out;
	ssize_t n;

	if ((in = open(src, O_RDONLY | O_CLOEXEC)) < 0)
		return -1;
	fstat(in, &st);
	unlink(dst);
	if ((out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600)) < 0) {
		close(in);
		return -1;
	}
	while ((n = read(in, tmp, sizeof tmp)) > 0)
		if (write(out, tmp, (size_t)n) != n)
			break;
	if (fchown(out, st.st_uid, st.st_gid) < 0) {
	}
	fchmod(out, st.st_mode & 07777);
	{
		struct timespec ts[2] = { st.st_atim, st.st_mtim };

		futimens(out, ts);
	}
	close(in);
	close(out);
	return 0;
}

static void move_into(const char *src, const char *dir)
{
	const char *b = strrchr(src, '/');
	char *dst = xasprintf("%s/%s", dir, b ? b + 1 : src);

	if (rename(src, dst) < 0 && errno == EXDEV && copy_keep(src, dst) == 0)
		unlink(src);
	free(dst);
}

static int rm_one(const char *p, const struct stat *st, int flag, struct FTW *f)
{
	(void)st;
	(void)f;
	if (flag == FTW_DP)
		rmdir(p);
	else
		unlink(p);
	return 0;
}

static void rm_rf(const char *p)
{
	struct stat st;

	if (lstat(p, &st) < 0)
		return;
	if (S_ISDIR(st.st_mode))
		nftw(p, rm_one, 16, FTW_DEPTH | FTW_PHYS);
	else
		unlink(p);
}

static int readable(const char *p) { return access(p, R_OK) == 0; }

char *resolve_installed(const char *root, const char *want)
{
	char *base = pkgbase(want), *dir = xasprintf("%s/var/lib/pkgtools/packages", root ? root : ""), *p;
	char *best = NULL;
	struct timespec bt = { 0, 0 };
	struct dirent *e;
	size_t bl = strlen(base);
	DIR *d;

	p = xasprintf("%s/%s", dir, base);
	if (access(p, F_OK) == 0) {
		free(p);
		free(dir);
		return base;
	}
	free(p);
	if ((d = opendir(dir))) {
		while ((e = readdir(d))) {
			const char *rest = e->d_name + bl;
			int segs = 0, len = 0;
			struct stat st;

			if (strncmp(e->d_name, base, bl) || *rest != '-')
				continue;
			for (const char *c = rest; *c; c++) {
				if (*c == '-') {
					if (segs && !len)
						break;
					segs++;
					len = 0;
				} else {
					len++;
				}
			}
			if (segs != 3 || !len)
				continue;
			p = xasprintf("%s/%s", dir, e->d_name);
			if (lstat(p, &st) == 0 &&
			    (!best || st.st_mtim.tv_sec > bt.tv_sec ||
			     (st.st_mtim.tv_sec == bt.tv_sec && st.st_mtim.tv_nsec > bt.tv_nsec) ||
			     (st.st_mtim.tv_sec == bt.tv_sec && st.st_mtim.tv_nsec == bt.tv_nsec &&
			      strcmp(e->d_name, best) < 0))) {
				free(best);
				best = xstrdup(e->d_name);
				bt = st.st_mtim;
			}
			free(p);
		}
		closedir(d);
	}
	free(dir);
	free(base);
	return best;
}

static int run_sh(const char *cwd, const char *script, int outfd)
{
	int st = 0;
	pid_t pid;

	fflush(stdout);
	if ((pid = fork()) < 0)
		die("fork: %s", strerror(errno));
	if (pid == 0) {
		if (chdir(cwd) < 0)
			_exit(127);
		dup2(outfd, 1);
		dup2(outfd, 2);
		execl("/bin/sh", "sh", script, (char *)NULL);
		_exit(127);
	}
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

int pkg_remove(const struct install_opts *o, const char *pkgname, struct removed_pkg *res)
{
	static const char *logs[] = { "removed_packages", "removed_scripts", "removed_uninstall_scripts" };
	const char *root = o->root ? o->root : "";
	char *adm = xasprintf("%s/var/lib/pkgtools", root), *logd = xasprintf("%s/var/log/pkgtools", root);
	char *tmp = xasprintf("%s/setup/tmp", adm), *name, *dbf, *db, *tmpu, *un, *scr, *others, *p;
	struct sset del = { 0 }, req = { 0 }, links = { 0 }, dirs = { 0 };
	struct stat st;
	size_t i;
	int inr = 0, dotslash;

	memset(res, 0, sizeof *res);
	if (!o->dry_run) {
		if (stat(tmp, &st) < 0) {
			mkdirp(tmp, 0755);
			chmod(tmp, 0700);
		}
		mkdirp(o->lockdir, 0755);
	}

	if (!(name = resolve_installed(o->root, pkgname))) {
		ui_perm("  %s!%s no such package: %s", RED, RST, pkgname);
		free(adm), free(logd), free(tmp);
		return 1;
	}
	dbf = xasprintf("%s/packages/%s", adm, name);
	if (!(db = slurp_file(dbf))) {
		ui_perm("  %s!%s no such package: %s", RED, RST, name);
		free(name), free(dbf), free(adm), free(logd), free(tmp);
		return 1;
	}
	if (strstr(name, "-upgraded-"))
		ui_status("%.*s  removing old files", (int)(strstr(name, "-upgraded-") - name), name);
	else
		ui_status("%s  removing", name);

	tmpu = xasprintf("%s/%s", tmp, name);
	un = xasprintf("%s/douninst.sh/%s", adm, name);
	if (o->dry_run) {
		char *up = strstr(name, "-upgraded"), *un2;

		un2 = xasprintf("%s/douninst.sh/%.*s", adm, up ? (int)(up - name) : (int)strlen(name), name);
		res->ran_douninst = readable(un) || readable(un2);
		free(un2);
	} else if (readable(un)) {
		copy_keep(un, tmpu);
	} else {
		char *up = strstr(name, "-upgraded");

		free(un);
		un = xasprintf("%s/douninst.sh/%.*s", adm, up ? (int)(up - name) : (int)strlen(name), name);
		if (readable(un))
			copy_keep(un, tmpu);
		else
			unlink(tmpu);
	}
	free(un);

	// ./ anywhere in the db: the list starts at the first ./ line, else at FILE LIST: and allat
	dotslash = strstr(db, "./") != NULL;
	for (const char *l = db; l && *l;) {
		const char *nl = strchr(l, '\n');
		size_t ll = nl ? (size_t)(nl - l) : strlen(l);
		char *line = xasprintf("%.*s", (int)ll, l);
		int emit = 0;

		if (!inr) {
			if (dotslash ? !strncmp(line, "./", 2) : !!strstr(line, "FILE LIST:"))
				inr = emit = 1;
		} else {
			emit = 1;
			if (!*line)
				inr = 0;
		}
		if (emit && !strstr(line, "FILE LIST:"))
			ss_add(&del, line, ll);
		free(line);
		l = nl ? nl + 1 : NULL;
	}
	ss_finish(&del);

	p = xasprintf("%s/packages", adm);
	others = cat_except(p, name);
	free(p);
	ss_lines(&req, others);
	free(others);

	scr = xasprintf("%s/scripts/%s", adm, name);
	if (readable(scr)) {
		char *mine = slurp_file(scr);

		extract_links(mine, &links);
		free(mine);
		p = xasprintf("%s/scripts", adm);
		others = cat_except(p, name);
		free(p);
		extract_links(others, &req);
		free(others);
		ss_finish(&req);
		ss_finish(&links);
		for (i = 0; i < links.n; i++) {
			size_t l = strlen(links.v[i]);

			if (ss_has(&req, links.v[i]) || (l && links.v[i][l - 1] == '/'))
				continue;
			p = xasprintf("%s/%s", root, links.v[i]);
			if (o->dry_run)
				res->nfiles += lstat(p, &st) == 0;
			else
				unlink(p);
			free(p);
		}
	} else {
		glob_t g;
		char *pat = xasprintf("%s/scripts/*", adm);

		if (glob(pat, 0, NULL, &g) == 0) {
			for (i = 0; i < g.gl_pathc; i++) {
				char *t = stat(g.gl_pathv[i], &st) == 0 && S_ISREG(st.st_mode) ? slurp_file(g.gl_pathv[i]) : NULL;

				if (t)
					extract_links(t, &req);
				free(t);
			}
			globfree(&g);
		}
		free(pat);
		ss_finish(&req);
	}

	for (i = 0; i < del.n; i++) {
		size_t l = strlen(del.v[i]);

		if (ss_has(&req, del.v[i]))
			continue;
		if (l && del.v[i][l - 1] == '/') {
			ss_add(&dirs, del.v[i], l);
			continue;
		}
		p = xasprintf("%s/%s", root, del.v[i]);
		if (o->dry_run ? lstat(p, &st) == 0 && !S_ISDIR(st.st_mode) : unlink(p) == 0)
			res->nfiles++;
		free(p);
	}
	ss_finish(&dirs);
	for (i = dirs.n; i-- > 0;) {
		p = xasprintf("%s/%s", root, dirs.v[i]);
		if (o->dry_run)
			res->ndirs += stat(p, &st) == 0 && S_ISDIR(st.st_mode);
		else
			rmdir(p);
		free(p);
	}
	if (o->dry_run)
		goto done;

	for (i = 0; i < 3; i++) {
		p = xasprintf("%s/%s", logd, logs[i]);
		mkdirp(p, 0755);
		free(p);
	}
	for (i = 0; i < 3; i++) {
		char *target = xasprintf("pkgtools/%s", logs[i]);

		p = xasprintf("%s/var/log/%s", root, logs[i]);
		if (lstat(p, &st) < 0 || !S_ISLNK(st.st_mode)) {
			rm_rf(p);
			if (symlink(target, p) < 0)
				ui_perm("  %s!%s cant link %s: %s", YEL, RST, p, strerror(errno));
		}
		free(p);
		free(target);
	}

	p = xasprintf("%s/removed_packages", logd);
	move_into(dbf, p);
	free(p);
	if (readable(scr)) {
		p = xasprintf("%s/removed_scripts", logd);
		move_into(scr, p);
		free(p);
	}

	if (readable(tmpu)) {
		char *cwd = xasprintf("%s/", root), *outp = xasprintf("%s/douninst-out-%d", tmp, (int)getpid());
		int fd = open(outp, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);

		run_sh(cwd, tmpu, fd >= 0 ? fd : 2);
		res->ran_douninst = 1;
		if (fd >= 0) {
			close(fd);
			res->douninst_output = slurp_file(outp);
			unlink(outp);
		}
		p = xasprintf("%s/removed_uninstall_scripts", logd);
		move_into(tmpu, p);
		free(p);
		free(cwd);
		free(outp);
	}

	if (!o->root)
		run_ldconfig(o->lockdir);

done:
	res->shortname = name;
	ss_free(&del);
	ss_free(&req);
	ss_free(&links);
	ss_free(&dirs);
	free(db), free(dbf), free(scr), free(tmpu), free(adm), free(logd), free(tmp);
	return 0;
}

void removed_pkg_free(struct removed_pkg *p)
{
	free(p->shortname);
	free(p->douninst_output);
	memset(p, 0, sizeof *p);
}

static char *random_cookie(void)
{
	unsigned char r[16];
	char *s = xmalloc(33);

	crypto_init();
	gcry_randomize(r, sizeof r, GCRY_STRONG_RANDOM);
	for (int i = 0; i < 16; i++)
		sprintf(s + i * 2, "%02x", r[i]);
	return s;
}

static void rename_entries(const char *dir, const char *shortn, const char *ts, int need_readable)
{
	char *pat = xasprintf("%s/%s*", dir, shortn);
	glob_t g;

	if (glob(pat, 0, NULL, &g) == 0) {
		for (size_t i = 0; i < g.gl_pathc; i++) {
			const char *b = strrchr(g.gl_pathv[i], '/') + 1;
			char *pn = package_name(b);

			if (!strcmp(pn, shortn) && (!need_readable || readable(g.gl_pathv[i]))) {
				char *to = xasprintf("%s-upgraded-%s", g.gl_pathv[i], ts);

				rename(g.gl_pathv[i], to);
				free(to);
			}
			free(pn);
		}
		globfree(&g);
	}
	free(pat);
}

// rename the old entries, install without doinst, removepkg the old ones, then
// install again with --skip-old-files and doinst. installs it twice to be sure
int pkg_upgrade(const struct install_opts *o, const char *package, int reinstall, struct installed_pkg *res,
		char **old)
{
	const char *root = o->root ? o->root : "";
	char *adm = xasprintf("%s/var/lib/pkgtools", root), *newn = pkgbase(package), *oldn, *shortn, *p, *ck;
	const char *nname = strrchr(package, '/') ? strrchr(package, '/') + 1 : package;
	struct install_opts o1 = *o, o2 = *o;
	struct pkg_meta meta = { 0 };
	struct installed_pkg second;
	char ts[32];
	time_t now = time(NULL);
	glob_t g;
	int rc, lockfd;

	*old = NULL;
	memset(res, 0, sizeof *res);
	if (access(package, F_OK) != 0) {
		ui_perm("  %s!%s cant install %s: file not found", RED, RST, package);
		free(adm), free(newn);
		return 4;
	}
	if (!strcmp(nname, newn)) {
		ui_perm("  %s!%s cant install %s: invalid package extension", RED, RST, package);
		free(adm), free(newn);
		return 3;
	}

	oldn = xstrdup(newn);
	shortn = package_name(oldn);
	p = xasprintf("%s/packages/%s", adm, oldn);
	if (!readable(p)) {
		char *pat = xasprintf("%s/packages/%s*", adm, shortn);

		if (glob(pat, 0, NULL, &g) == 0) {
			for (size_t i = 0; i < g.gl_pathc; i++) {
				const char *b = strrchr(g.gl_pathv[i], '/') + 1;
				char *pn = package_name(b);
				int hit = !strcmp(pn, shortn);

				free(pn);
				if (hit) {
					free(oldn);
					oldn = xstrdup(b);
					break;
				}
			}
			globfree(&g);
		}
		free(pat);
	}
	free(p);
	p = xasprintf("%s/packages/%s", adm, oldn);
	if (!readable(p)) {
		free(p), free(adm), free(newn), free(oldn), free(shortn);
		return -1;
	}
	free(p);
	if (!reinstall && !strcmp(oldn, newn)) {
		free(adm), free(newn), free(oldn), free(shortn);
		return -2;
	}

	strftime(ts, sizeof ts, "%Y-%m-%d,%T", localtime(&now));
	p = xasprintf("%s/packages", adm);
	rename_entries(p, shortn, ts, 0);
	free(p);
	p = xasprintf("%s/scripts", adm);
	rename_entries(p, shortn, ts, 1);
	free(p);

	ck = random_cookie();
	o1.cookie = o2.cookie = ck;
	o1.meta = o2.meta = &meta;
	o1.pre_install = 1;
	o1.no_overwrite = 0;
	if ((rc = pkg_install(&o1, package, res))) {
		char *pat = xasprintf("%s/*/*-upgraded-%s", adm, ts);

		if (glob(pat, 0, NULL, &g) == 0) {
			for (size_t i = 0; i < g.gl_pathc; i++) {
				char *back = xstrdup(g.gl_pathv[i]);

				back[strlen(back) - strlen("-upgraded-") - strlen(ts)] = 0;
				rename(g.gl_pathv[i], back);
				free(back);
			}
			globfree(&g);
		}
		free(pat);
		ui_perm("  %s!%s %s did not install, %s is left as it was", RED, RST, nname, oldn);
		free(adm), free(newn), free(oldn), free(shortn), free(ck), free(meta.descl);
		return rc;
	}

	lockfd = lock_file(o->lockdir, "removepkg.lock");
	p = xasprintf("%s/packages/*-%s", adm, ts);
	if (glob(p, 0, NULL, &g) == 0) {
		for (size_t i = 0; i < g.gl_pathc; i++) {
			struct removed_pkg rp;

			if (pkg_remove(o, strrchr(g.gl_pathv[i], '/') + 1, &rp) == 0) {
				if (rp.douninst_output && *rp.douninst_output) {
					free(res->doinst_output);
					res->doinst_output = rp.douninst_output;
					rp.douninst_output = NULL;
				}
				removed_pkg_free(&rp);
			}
		}
		globfree(&g);
	}
	free(p);
	if (lockfd >= 0)
		close(lockfd);

	o2.no_overwrite = 1;
	o2.pre_install = 0;
	if (pkg_install(&o2, package, &second) == 0) {
		res->warnings += second.warnings;
		res->ran_doinst = second.ran_doinst;
		res->doinst_status = second.doinst_status;
		if (second.doinst_output && *second.doinst_output) {
			char *both = xasprintf("%s%s", res->doinst_output ? res->doinst_output : "", second.doinst_output);

			free(res->doinst_output);
			res->doinst_output = both;
		}
		installed_pkg_free(&second);
	}
	*old = oldn;
	free(adm), free(newn), free(shortn), free(ck), free(meta.descl);
	return 0;
}

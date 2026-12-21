#include "loaf.h"

#include <archive.h>
#include <archive_entry.h>
#include <dirent.h>
#include <ftw.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

enum { BUILT, NOT_BUILT, BUILD_FAILED, STOPPED = 130 };

struct who {
	char *name, *home;
	uid_t uid;
	gid_t gid;
};

int sbo_jobs(void)
{
	cpu_set_t set;
	long n;

	if (sched_getaffinity(0, sizeof set, &set) == 0 && CPU_COUNT(&set) > 0)
		return CPU_COUNT(&set);
	n = sysconf(_SC_NPROCESSORS_ONLN);
	return n > 0 ? (int)n : 1;
}

static int run(char *const argv[], int quiet)
{
	int st;
	pid_t pid = fork();

	if (pid < 0)
		die("cant fork: %s", strerror(errno));
	if (!pid) {
		if (quiet) {
			int null = open("/dev/null", O_RDWR);

			dup2(null, 0), dup2(null, 1), dup2(null, 2);
		}
		execvp(argv[0], argv);
		_exit(127);
	}
	while (waitpid(pid, &st, 0) < 0)
		if (errno != EINTR)
			return -1;
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

// a build leaves files owned by subuids, only the namespace can delete those
static void wipe(const char *path)
{
	char *ns[] = { "unshare", "--map-root-user", "--map-auto", "rm", "-rf", "--", (char *)path, NULL };
	char *plain[] = { "rm", "-rf", "--", (char *)path, NULL };

	if (access(path, F_OK) != 0)
		return;
	if (run(ns, 1) != 0)
		run(plain, 1);
}

static struct who who_from(const struct passwd *pw)
{
	struct who w = { xstrdup(pw->pw_name), xstrdup(pw->pw_dir), pw->pw_uid, pw->pw_gid };

	return w;
}

static int has_subids(const char *file, const char *name, long *top)
{
	char *line = NULL;
	size_t cap = 0, nl = strlen(name);
	int found = 0;
	FILE *f = fopen(file, "r");

	if (!f)
		return 0;
	while (getline(&line, &cap, f) > 0) {
		char *c1 = strchr(line, ':'), *c2 = c1 ? strchr(c1 + 1, ':') : NULL;

		if (!c2)
			continue;
		if ((size_t)(c1 - line) == nl && !strncmp(line, name, nl))
			found = 1;
		if (atol(c1 + 1) + atol(c2 + 1) > *top)
			*top = atol(c1 + 1) + atol(c2 + 1);
	}
	free(line);
	fclose(f);
	return found;
}

static void give_subids(const char *name)
{
	long top = 100000;
	int u = has_subids("/etc/subuid", name, &top), g = has_subids("/etc/subgid", name, &top);
	char *range, *argv[8];
	int n = 0;

	if (u && g)
		return;
	range = xasprintf("%ld-%ld", top, top + 65535);
	argv[n++] = "usermod";
	if (!u)
		argv[n++] = "--add-subuids", argv[n++] = range;
	if (!g)
		argv[n++] = "--add-subgids", argv[n++] = range;
	argv[n++] = (char *)name;
	argv[n] = NULL;
	if (run(argv, 0) != 0)
		die("usermod couldnt give %s a subuid range, builds need one", name);
	free(range);
}

static struct who builder(int yes)
{
	const char *b = getenv("LOAF_BUILDER");
	struct passwd *pw;

	if (geteuid() != 0) {
		if (!(pw = getpwuid(geteuid())))
			die("cant look myself up in /etc/passwd");
		return who_from(pw);
	}
	if (b && atol(b) > 0 && (pw = getpwuid((uid_t)atol(b))))
		return who_from(pw);
	if (!getpwnam("pkgbuild")) {
		char *argv[] = { "useradd", "-r", "-m", "-d", "/var/lib/pkgbuild", "-s", "/bin/false", "-c", "loaf builds",
				 "pkgbuild", NULL };

		ui_perm("  loaf doesnt build as root. started as root, it builds as a pkgbuild user and theres none yet");
		if (!yes && !ui_confirm("make one? (system user, home /var/lib/pkgbuild, own subuid range)", 1))
			die("nobody to build as. run loaf as yourself, it calls doas or sudo for the install");
		if (run(argv, 0) != 0)
			die("useradd couldnt make pkgbuild");
	}
	give_subids("pkgbuild");
	if (!(pw = getpwnam("pkgbuild")))
		die("pkgbuild still isnt in /etc/passwd");
	return who_from(pw);
}

static void become(const struct who *w)
{
	if (getuid() == w->uid && geteuid() == w->uid)
		return;
	if (initgroups(w->name, w->gid) < 0 || setgid(w->gid) < 0 || setuid(w->uid) < 0 || setuid(0) == 0)
		die("cant switch to %s to build", w->name);
}

static void last_line(const char *log, char *out, size_t size)
{
	char buf[1024], *p, *end;
	ssize_t n;
	int fd = open(log, O_RDONLY);
	off_t len;

	out[0] = 0;
	if (fd < 0)
		return;
	len = lseek(fd, 0, SEEK_END);
	lseek(fd, len > (off_t)sizeof buf - 1 ? len - (off_t)sizeof buf + 1 : 0, SEEK_SET);
	n = read(fd, buf, sizeof buf - 1);
	close(fd);
	if (n <= 0)
		return;
	buf[n] = 0;
	end = buf + n;
	while (end > buf && (end[-1] == '\n' || end[-1] == '\r' || end[-1] == ' '))
		*--end = 0;
	for (p = end; p > buf && p[-1] != '\n' && p[-1] != '\r'; p--)
		;
	for (size_t i = 0; *p && i + 1 < size; p++)
		if ((unsigned char)*p >= 0x20 && *p != 0x7f)
			out[i++] = *p, out[i] = 0;
}

static void show_tail(const char *log, int lines)
{
	char *text = slurp_file(log), *p;
	int seen = 0;

	if (!text)
		return;
	p = text + strlen(text);
	while (p > text && p[-1] == '\n')
		*--p = 0;
	while (p > text && seen < lines)
		if (*--p == '\n')
			seen++;
	if (*p == '\n')
		p++;
	for (char *l = p, *nl; l && *l; l = nl ? nl + 1 : NULL) {
		if ((nl = strchr(l, '\n')))
			*nl = 0;
		ui_perm("    %s| %s%s", DIM, l, RST);
	}
	free(text);
}

static int sources(const struct sbo *s, const char *srcdir, const char *work)
{
	char *dl = xstrdup(s->download ? s->download : ""), *md = xstrdup(s->md5 ? s->md5 : ""), *a, *b, *sa, *sb;
	struct fetch *f = NULL;
	char **file = NULL, **want = NULL;
	int n = 0, nf = 0, bad = 0;

	for (a = strtok_r(dl, " \t", &sa), b = strtok_r(md, " \t", &sb); a; a = strtok_r(NULL, " \t", &sa),
	    b = strtok_r(NULL, " \t", &sb)) {
		const char *base = strrchr(a, '/');

		if (!b || !base || !base[1])
			die("%s: the DOWNLOAD and MD5SUM lines dont line up", s->name);
		file = xrealloc(file, (n + 1) * sizeof *file);
		want = xrealloc(want, (n + 1) * sizeof *want);
		file[n] = xasprintf("%s/%s", srcdir, base + 1);
		want[n] = b;
		n++;
		{
			char got[33];

			if (md5_file(file[n - 1], got) == 0 && !strcmp(got, b))
				continue;
		}
		f = xrealloc(f, (nf + 1) * sizeof *f);
		memset(&f[nf], 0, sizeof *f);
		f[nf].url = a;
		f[nf].dest = file[n - 1];
		f[nf].label = (char *)base + 1;
		nf++;
	}
	if (nf && fetch_run(f, nf, 4) < 0)
		return STOPPED;
	for (int i = 0; i < nf; i++)
		fetch_commit(&f[i]);
	for (int i = 0; i < n; i++) {
		char got[33], *link = xasprintf("%s/%s", work, strrchr(file[i], '/') + 1);

		if (md5_file(file[i], got) < 0) {
			ui_perm("  %s! %s: couldnt get %s%s", RED, s->name, strrchr(file[i], '/') + 1, RST);
			bad++;
		} else if (strcmp(got, want[i])) {
			ui_perm("  %s! %s: %s doesnt match the md5 SBo has for it, not building%s", RED, s->name,
				strrchr(file[i], '/') + 1, RST);
			unlink(file[i]);
			bad++;
		} else if (symlink(file[i], link) < 0 && errno != EEXIST) {
			die("cant link %s into %s: %s", file[i], work, strerror(errno));
		}
		free(link);
	}
	return bad ? NOT_BUILT : BUILT;
}

static int build_child(const struct sbo *s, const struct who *w, const char *makeflags)
{
	char *cache = xasprintf("%s/.cache/loaf", w->home);
	char *work = xasprintf("%s/sbo/%s", cache, s->name), *srcdir = xasprintf("%s/src/%s", cache, s->name);
	char *tmp = xasprintf("%s/tmp/%s", cache, s->name), *out = xasprintf("%s/out/%s", cache, s->name);
	char *log = xasprintf("%s/logs/%s.log", cache, s->name), *script = xasprintf("%s/%s.SlackBuild", work, s->name);
	char *sbo = xasprintf("%s/sbo", cache);
	char *tar[] = { "tar", "xzf", s->tarball, "-C", sbo, NULL };
	char *lang = getenv("LANG") && *getenv("LANG") ? xasprintf("LANG=%s", getenv("LANG")) : "LANG=C.UTF-8";
	char *env[] = { "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			xasprintf("HOME=%s", w->home), "SHELL=/bin/bash", "TERM=dumb", lang,
			xasprintf("TMP=%s", tmp), xasprintf("OUTPUT=%s", out), xasprintf("MAKEFLAGS=%s", makeflags), NULL };
	char line[512];
	long t0;
	int st, fd, rc;
	pid_t pid;

	umask(022);
	setenv("HOME", w->home, 1);
	wipe(work), wipe(tmp), wipe(out);
	if (mkdirp(sbo, 0755) < 0 || mkdirp(srcdir, 0755) < 0 || mkdirp(tmp, 0755) < 0 || mkdirp(out, 0755) < 0 ||
	    mkparent(log) < 0)
		die("cant make the build dirs under %s: %s", cache, strerror(errno));
	if (s->dir) {
		char *src = xasprintf("%s/.", s->dir);
		char *cp[] = { "cp", "-a", src, work, NULL };

		ui_status("%s  copying %s", s->name, s->dir);
		if (mkdirp(work, 0755) < 0 || run(cp, 1) != 0 || access(script, R_OK) != 0)
			die("%s: cant copy %s to build in (can %s read it?)", s->name, s->dir, w->name);
		free(src);
	} else {
		ui_status("%s  unpacking the SlackBuild", s->name);
		if (run(tar, 1) != 0 || access(script, R_OK) != 0)
			die("%s: the SlackBuild tarball didnt unpack into %s", s->name, work);
	}
	if ((rc = sources(s, srcdir, work)) != BUILT)
		return rc;

	if ((fd = open(log, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644)) < 0)
		die("cant write %s: %s", log, strerror(errno));
	t0 = now_ms();
	if (!(pid = fork())) {
		char *argv[] = { "unshare", "--map-root-user", "--map-auto", "/bin/bash", script, NULL };
		int null = open("/dev/null", O_RDONLY);

		if (chdir(work) < 0)
			_exit(126);
		dup2(null, 0), dup2(fd, 1), dup2(fd, 2);
		execve("/usr/bin/unshare", argv, env);
		_exit(127);
	}
	close(fd);
	if (pid < 0)
		die("cant fork: %s", strerror(errno));
	while (waitpid(pid, &st, WNOHANG) == 0) {
		long secs = (now_ms() - t0) / 1000;

		last_line(log, line, sizeof line);
		ui_status("%s  building %ld:%02ld  %s%s%s", s->name, secs / 60, secs % 60, DIM, line, RST);
		usleep(100000);
	}
	ui_clear();
	if (ui_interrupted())
		return STOPPED;
	if (!WIFEXITED(st) || WEXITSTATUS(st)) {
		show_tail(log, 15);
		ui_perm("  %s! %s didnt build%s, whole log: %s", RED, s->name, RST, log);
		return BUILD_FAILED;
	}
	wipe(tmp);
	ui_perm("  %s built in %ld:%02ld  %slog: %s%s", s->name, (now_ms() - t0) / 60000, (now_ms() - t0) / 1000 % 60,
		DIM, log, RST);
	return BUILT;
}

static char *find_package(const char *dir, const char *name)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	char *found = NULL;
	size_t nl = strlen(name);

	if (!d)
		return NULL;
	while ((e = readdir(d))) {
		size_t n = strlen(e->d_name);

		if (n > 4 && !strncmp(e->d_name, name, nl) && e->d_name[nl] == '-' && e->d_name[n - 4] == '.' &&
		    e->d_name[n - 3] == 't' && strchr("bglx", e->d_name[n - 2]) && e->d_name[n - 1] == 'z') {
			free(found);
			found = xasprintf("%s/%s", dir, e->d_name);
		}
	}
	closedir(d);
	return found;
}

static int copy(const char *src, const char *dst)
{
	char buf[65536], *part = xasprintf("%s.part", dst);
	int in = open(src, O_RDONLY | O_CLOEXEC), out, ok = 1;
	ssize_t n;

	if (in < 0 || mkparent(dst) < 0 || (out = open(part, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644)) < 0) {
		if (in >= 0)
			close(in);
		free(part);
		return -1;
	}
	while ((n = read(in, buf, sizeof buf)) > 0)
		if (write(out, buf, n) != n)
			ok = 0;
	if (n < 0)
		ok = 0;
	close(in);
	if (close(out) < 0 || !ok || rename(part, dst) < 0) {
		unlink(part);
		free(part);
		return -1;
	}
	free(part);
	return 0;
}

char *sbo_build(struct conf *c, const struct sbo *s, const char *makeflags, int yes)
{
	struct who w = builder(yes);
	char *out = xasprintf("%s/.cache/loaf/out/%s", w.home, s->name), *pkg, *dst;
	int st, rc;

	for (;;) {
		pid_t pid;

		fflush(stdout);
		if ((pid = fork()) < 0)
			die("cant fork: %s", strerror(errno));
		if (!pid) {
			become(&w);
			rc = build_child(s, &w, makeflags);
			fflush(stdout);
			_exit(rc);
		}
		while (waitpid(pid, &st, 0) < 0)
			if (errno != EINTR)
				die("lost the build: %s", strerror(errno));
		rc = WIFEXITED(st) ? WEXITSTATUS(st) : NOT_BUILT;
		if (rc == BUILT)
			break;
		if (rc == BUILD_FAILED && strcmp(makeflags, "-j1") && !yes && !ui_interrupted() &&
		    ui_confirm("retry with 1 core?", 0)) {
			makeflags = "-j1";
			continue;
		}
		return NULL;
	}
	if (!(pkg = find_package(out, s->name))) {
		ui_perm("  %s! %s built but left no package in %s%s", RED, s->name, out, RST);
		return NULL;
	}
	dst = xasprintf("%s/packages/sbo/%s", c->cache, strrchr(pkg, '/') + 1);
	if (copy(pkg, dst) < 0)
		die("cant copy %s to %s: %s", pkg, dst, strerror(errno));
	free(pkg);
	free(out);
	return dst;
}

// BUILD=${BUILD:-N} out of the .SlackBuild inside the tarball, NULL when its not there
char *sbo_tarball_build(const char *tarball, const char *name)
{
	struct archive *a = archive_read_new();
	struct archive_entry *e;
	char *want = xasprintf("%s/%s.SlackBuild", name, name), *build = NULL;

	archive_read_support_filter_all(a);
	archive_read_support_format_all(a);
	if (archive_read_open_filename(a, tarball, 16384) == ARCHIVE_OK) {
		while (archive_read_next_header(a, &e) == ARCHIVE_OK) {
			const char *p = archive_entry_pathname(e);
			la_int64_t size = archive_entry_size(e);
			char *buf;

			if (!strncmp(p, "./", 2))
				p += 2;
			if (strcmp(p, want))
				continue;
			if (size <= 0 || size > (1 << 20))
				break;
			buf = xmalloc((size_t)size + 1);
			if (archive_read_data(a, buf, (size_t)size) == size) {
				buf[size] = 0;
				for (char *l = buf; l && !build; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) {
					l += strspn(l, " \t");
					if (!strncmp(l, "BUILD=${BUILD:-", 15) && l[15] >= '0' && l[15] <= '9')
						build = xasprintf("%.*s", (int)strspn(l + 15, "0123456789"), l + 15);
				}
			}
			free(buf);
			break;
		}
	}
	archive_read_free(a);
	free(want);
	return build;
}

// no flag for it on SBo, so: its own x86_64 download next to a normal one, a -bin name, or the url
int sbo_repack(const char *name, const char *arch, const char *download)
{
	static const char *const ends[] = { ".deb", ".rpm", ".appimage", ".snap" };
	static const char *const has[] = { "linux_amd64", "linux-amd64", "linux_x86_64", "linux-x86_64", "x86_64-linux",
					   "x86_64-unknown-linux", "amd64-linux", "linux64", "linux-x64", "linux_x64",
					   "_amd64.", "-amd64.", "_x86_64.", "-x86_64.", "_x64.", "-x64.", ".pkg.tar." };
	size_t nl = name ? strlen(name) : 0;
	char *dl, *save, *u;
	int hit = 0;

	if ((arch && !strcmp(arch, "x86_64")) || (nl > 4 && !strcmp(name + nl - 4, "-bin")))
		return 1;
	dl = xstrdup(download ? download : "");
	for (char *p = dl; *p; p++)
		if (*p >= 'A' && *p <= 'Z')
			*p += 'a' - 'A';
	for (u = strtok_r(dl, " \t", &save); u && !hit; u = strtok_r(NULL, " \t", &save)) {
		size_t ul = strlen(u);

		for (size_t k = 0; k < sizeof ends / sizeof *ends && !hit; k++)
			hit = ul > strlen(ends[k]) && !strcmp(u + ul - strlen(ends[k]), ends[k]);
		for (size_t k = 0; k < sizeof has / sizeof *has && !hit; k++)
			hit = strstr(u, has[k]) != NULL;
	}
	free(dl);
	return hit;
}

static long long g_du;

static int du_one(const char *p, const struct stat *sb, int type, struct FTW *f)
{
	(void)p, (void)f;
	if (type == FTW_F)
		g_du += sb->st_size;
	return 0;
}

// the build caches of whoever builds: the caller (LOAF_BUILDER or me) and pkgbuild if it exists
long long sbo_clean(int dry)
{
	static const char *const dirs[] = { "sbo", "src", "out", "tmp" };
	struct who v[2];
	struct passwd *pw;
	const char *b = getenv("LOAF_BUILDER");
	long long total = 0;
	int n = 0;

	if (geteuid() != 0 && (pw = getpwuid(geteuid())))
		v[n++] = who_from(pw);
	else if (b && atol(b) > 0 && (pw = getpwuid((uid_t)atol(b))))
		v[n++] = who_from(pw);
	if (geteuid() == 0 && (pw = getpwnam("pkgbuild")))
		v[n++] = who_from(pw);
	for (int i = 0; i < n; i++) {
		int p[2], st;
		pid_t pid;

		if (pipe(p) < 0)
			continue;
		fflush(stdout);
		if ((pid = fork()) == 0) {
			close(p[0]);
			become(&v[i]);
			g_du = 0;
			for (size_t k = 0; k < sizeof dirs / sizeof *dirs; k++) {
				char *d = xasprintf("%s/.cache/loaf/%s", v[i].home, dirs[k]);

				nftw(d, du_one, 16, FTW_PHYS);
				if (!dry)
					wipe(d);
				free(d);
			}
			if (write(p[1], &g_du, sizeof g_du) != sizeof g_du)
				_exit(1);
			_exit(0);
		}
		close(p[1]);
		if (pid > 0) {
			long long got = 0;

			if (read(p[0], &got, sizeof got) == sizeof got)
				total += got;
			waitpid(pid, &st, 0);
		}
		close(p[0]);
	}
	return total;
}

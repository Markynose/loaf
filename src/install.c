#include "loaf.h"

#include <archive.h>
#include <archive_entry.h>
#include <errno.h>
#include <fcntl.h>
#include <gcrypt.h>
#include <glob.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>

// installpkg, byte for byte in the db. test/compare.sh says so

struct buf { char *s; size_t n, cap; };

static void buf_add(struct buf *b, const void *p, size_t n)
{
	if (b->n + n + 1 > b->cap) {
		b->cap = (b->n + n + 1) * 2;
		b->s = xrealloc(b->s, b->cap);
	}
	memcpy(b->s + b->n, p, n);
	b->n += n;
	b->s[b->n] = 0;
}

static void buf_str(struct buf *b, const char *s) { buf_add(b, s, strlen(s)); }

char *pkgbase(const char *path)
{
	const char *b = strrchr(path, '/');
	size_t n;

	b = b ? b + 1 : path;
	n = strlen(b);
	if (n > 4 && b[n - 4] == '.' && b[n - 3] == 't' && strchr("bglx", b[n - 2]) && b[n - 1] == 'z')
		return xasprintf("%.*s", (int)(n - 4), b);
	return xstrdup(b);
}

char *package_name(const char *shortname)
{
	const char *p = shortname + strlen(shortname);
	int dashes = 0;

	while (p > shortname) {
		if (*--p == '-' && ++dashes == 3)
			return xasprintf("%.*s", (int)(p - shortname), shortname);
	}
	return xstrdup(shortname);
}

// du -h and numfmt --to=iec round up like this
void human_iec(uint64_t n, char *out, size_t len)
{
	static const char units[] = "KMGTPE";
	uint64_t base = 1024;
	int k = 0;

	if (n < 1024) {
		snprintf(out, len, "%llu", (unsigned long long)n);
		return;
	}
	while (k < 5 && n / base >= 1024) {
		base *= 1024;
		k++;
	}
	for (;;) {
		uint64_t tenths = (n * 10 + base - 1) / base, whole = (n + base - 1) / base;

		if (tenths < 100) {
			snprintf(out, len, "%llu.%llu%c", (unsigned long long)(tenths / 10),
				 (unsigned long long)(tenths % 10), units[k]);
			return;
		}
		if (whole < 1024 || k == 5) {
			snprintf(out, len, "%llu%c", (unsigned long long)whole, units[k]);
			return;
		}
		base *= 1024;
		k++;
	}
}

// installpkg counts the size with dd, tar padding and all. slack-desc comes
// along so its not 3 decompressions
struct tw {
	unsigned char blk[512];
	size_t have;
	uint64_t skip, keep;
	int zeros, done, bad, mode;
	struct buf cap;
	char *nextname, *slackdesc;
};

static uint64_t tar_num(const unsigned char *p, int n)
{
	uint64_t v = 0;
	int i = 0;

	if (p[0] & 0x80) {
		v = p[0] & 0x7f;
		for (i = 1; i < n; i++)
			v = v << 8 | p[i];
		return v;
	}
	while (i < n && (p[i] == ' ' || p[i] == 0))
		i++;
	for (; i < n && p[i] >= '0' && p[i] <= '7'; i++)
		v = v * 8 + (uint64_t)(p[i] - '0');
	return v;
}

static int tar_cksum_ok(const unsigned char *b)
{
	unsigned long u = 0;
	long s = 0;
	uint64_t want = tar_num(b + 148, 8);

	for (int i = 0; i < 512; i++) {
		unsigned char c = i >= 148 && i < 156 ? ' ' : b[i];

		u += c;
		s += (signed char)c;
	}
	return want == u || (long)want == s;
}

static void tw_member_done(struct tw *t)
{
	if (t->mode == 1) {
		free(t->slackdesc);
		t->slackdesc = xstrdup(t->cap.s ? t->cap.s : "");
	} else if (t->mode == 2) {
		free(t->nextname);
		t->nextname = xstrdup(t->cap.s ? t->cap.s : "");
	} else if (t->mode == 3 && t->cap.s) {
		char *p = t->cap.s, *end = t->cap.s + t->cap.n;

		while (p < end) {
			char *sp = memchr(p, ' ', end - p);
			long len = atol(p);

			if (!sp || len <= 0 || p + len > end)
				break;
			if (!strncmp(sp + 1, "path=", 5)) {
				free(t->nextname);
				t->nextname = xasprintf("%.*s", (int)(p + len - (sp + 6) - 1), sp + 6);
			}
			p += len;
		}
	}
	t->mode = 0;
	t->cap.n = 0;
	if (t->cap.s)
		t->cap.s[0] = 0;
}

static void tw_header(struct tw *t)
{
	const unsigned char *b = t->blk;
	char type = (char)b[156], name[300];
	uint64_t size;

	if (!tar_cksum_ok(b)) {
		t->bad = 1;
		return;
	}
	size = tar_num(b + 124, 12);
	if (t->nextname) {
		snprintf(name, sizeof name, "%s", t->nextname);
	} else if (!memcmp(b + 257, "ustar\0", 6) && b[345]) {
		snprintf(name, sizeof name, "%.155s/%.100s", (const char *)b + 345, (const char *)b);
	} else {
		snprintf(name, sizeof name, "%.100s", (const char *)b);
	}
	t->skip = (size + 511) & ~(uint64_t)511;
	t->keep = size;
	if (type == 'L')
		t->mode = 2;
	else if (type == 'x')
		t->mode = 3;
	else if (type == 'g')
		t->mode = 0;
	else {
		free(t->nextname);
		t->nextname = NULL;
		t->mode = !strcmp(name, "install/slack-desc") && (type == '0' || type == 0) && size < (1 << 20) ? 1 : 0;
	}
	if (!t->skip)
		tw_member_done(t);
}

static void tw_feed(struct tw *t, const unsigned char *p, size_t n)
{
	while (n && !t->done && !t->bad) {
		size_t take;

		if (t->skip) {
			take = n < t->skip ? n : (size_t)t->skip;
			if (t->mode && t->keep) {
				size_t c = take < t->keep ? take : (size_t)t->keep;

				buf_add(&t->cap, p, c);
				t->keep -= c;
			}
			t->skip -= take;
			p += take;
			n -= take;
			if (!t->skip)
				tw_member_done(t);
			continue;
		}
		take = 512 - t->have;
		if (take > n)
			take = n;
		memcpy(t->blk + t->have, p, take);
		t->have += take;
		p += take;
		n -= take;
		if (t->have < 512)
			break;
		t->have = 0;
		{
			int zero = 1;

			for (int i = 0; i < 512 && zero; i++)
				zero = !t->blk[i];
			if (zero) {
				if (++t->zeros == 2)
					t->done = 1;
				continue;
			}
		}
		t->zeros = 0;
		tw_header(t);
	}
}

struct scan { uint64_t usize; char *slackdesc; };

static int scan_package(const char *path, struct scan *s, char *err, size_t el)
{
	struct archive *a = archive_read_new();
	struct archive_entry *e;
	struct tw t = { 0 };
	const void *blk;
	size_t len;
	la_int64_t off;
	int r;

	memset(s, 0, sizeof *s);
	archive_read_support_filter_all(a);
	archive_read_support_format_raw(a);
	if (archive_read_open_filename(a, path, 1 << 16) != ARCHIVE_OK ||
	    archive_read_next_header(a, &e) != ARCHIVE_OK) {
		snprintf(err, el, "%s", archive_error_string(a) ? archive_error_string(a) : "cant read it");
		archive_read_free(a);
		return -1;
	}
	while ((r = archive_read_data_block(a, &blk, &len, &off)) == ARCHIVE_OK) {
		s->usize += len;
		tw_feed(&t, blk, len);
	}
	if (r != ARCHIVE_EOF) {
		snprintf(err, el, "corrupt compression: %s", archive_error_string(a) ? archive_error_string(a) : "?");
		r = -1;
	} else if (t.bad || t.skip || t.have) {
		snprintf(err, el, "tar archive is corrupt");
		r = -1;
	} else {
		r = 0;
	}
	archive_read_free(a);
	s->slackdesc = t.slackdesc;
	free(t.cap.s);
	free(t.nextname);
	return r;
}

static int grep_prefix(const char *text, const char *prefix, struct buf *out)
{
	size_t pl = strlen(prefix);
	int hits = 0;

	for (const char *l = text; l && *l;) {
		const char *nl = strchr(l, '\n');
		size_t ll = nl ? (size_t)(nl - l) : strlen(l);

		if (ll > pl && !strncmp(l, prefix, pl) && l[pl] == ':') {
			if (out) {
				buf_add(out, l, ll);
				buf_add(out, "\n", 1);
			}
			hits++;
		}
		l = nl ? nl + 1 : NULL;
	}
	return hits;
}

char *slurp_file(const char *path)
{
	struct buf b = { 0 };
	char tmp[8192];
	size_t n;
	FILE *f = fopen(path, "r");

	if (!f)
		return NULL;
	while ((n = fread(tmp, 1, sizeof tmp, f)) > 0)
		buf_add(&b, tmp, n);
	fclose(f);
	return b.s ? b.s : xstrdup("");
}

// tar -v's quoting: printable utf-8 stays in a utf-8 locale, so the db follows the locale
static char *tar_quote(const char *s)
{
	struct buf b = { 0 };
	int mb = MB_CUR_MAX > 1;
	char tmp[8];

	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		const char *esc = NULL;

		if (*p >= 0x80 && mb) {
			mbstate_t ms = { 0 };
			wchar_t wc;
			size_t n = mbrtowc(&wc, (const char *)p, strlen((const char *)p), &ms);

			if (n != (size_t)-1 && n != (size_t)-2 && n > 0 && iswprint((wint_t)wc)) {
				buf_add(&b, p, n);
				p += n - 1;
				continue;
			}
		}

		switch (*p) {
		case '\\': esc = "\\\\"; break;
		case '\a': esc = "\\a"; break;
		case '\b': esc = "\\b"; break;
		case '\f': esc = "\\f"; break;
		case '\n': esc = "\\n"; break;
		case '\r': esc = "\\r"; break;
		case '\t': esc = "\\t"; break;
		case '\v': esc = "\\v"; break;
		}
		if (esc) {
			buf_str(&b, esc);
		} else if (*p < 0x20 || *p >= 0x7f) {
			snprintf(tmp, sizeof tmp, "\\%03o", *p);
			buf_str(&b, tmp);
		} else {
			buf_add(&b, p, 1);
		}
	}
	return b.s ? b.s : xstrdup("");
}

static int cmp_str(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

int lock_file(const char *dir, const char *name)
{
	char *p = xasprintf("%s/%s", dir, name);
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

	free(p);
	if (fd >= 0)
		flock(fd, LOCK_EX);
	return fd;
}

// installpkg's sed: ( cd x ; y ) becomes pushd x ; y ; popd
static char *pushd_rewrite(const char *script)
{
	struct buf b = { 0 };

	for (const char *l = script; l && *l;) {
		const char *nl = strchr(l, '\n');
		size_t ll = nl ? (size_t)(nl - l) : strlen(l);
		const char *semi;

		if (ll >= 9 && !strncmp(l, "( cd ", 5) && !strncmp(l + ll - 2, " )", 2) &&
		    (semi = memchr(l + 5, ';', ll - 5)) && semi < l + ll - 2) {
			buf_str(&b, "pushd ");
			buf_add(&b, l + 5, semi - (l + 5));
			buf_str(&b, " &> /dev/null ;");
			buf_add(&b, semi + 1, (l + ll - 2) - (semi + 1));
			buf_str(&b, " ; popd &> /dev/null");
		} else {
			buf_add(&b, l, ll);
		}
		if (nl)
			buf_add(&b, "\n", 1);
		l = nl ? nl + 1 : NULL;
	}
	return b.s ? b.s : xstrdup("");
}

struct link {
	char *dir, *target, *name;
};

static int safe_word(const char *w)
{
	return *w && strspn(w, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-/@%,:") == strlen(w);
}

// exactly what makepkg writes: ( cd DIR ; rm -rf NAME ) or ( cd DIR ; ln -sf TARGET NAME )
static int parse_link(const char *l, size_t ll, struct link *k)
{
	char *in, *tok[7], *save;
	int n = 0;

	if (ll < 9 || strncmp(l, "( cd ", 5) || strncmp(l + ll - 2, " )", 2))
		return 0;
	in = xasprintf("%.*s", (int)(ll - 7), l + 5);
	if (strstr(in, "  ") || *in == ' ') {
		free(in);
		return 0;
	}
	for (char *t = strtok_r(in, " ", &save); t; t = strtok_r(NULL, " ", &save)) {
		if (n == 7)
			break;
		tok[n++] = t;
	}
	if (!((n == 5 && !strcmp(tok[2], "rm") && !strcmp(tok[3], "-rf")) ||
	      (n == 6 && !strcmp(tok[2], "ln") && !strcmp(tok[3], "-sf"))) ||
	    strcmp(tok[1], ";") || !safe_word(tok[0]) || !safe_word(tok[4]) || (n == 6 && !safe_word(tok[5]))) {
		free(in);
		return 0;
	}
	if (k) {
		k->dir = xstrdup(tok[0]);
		k->target = n == 6 ? xstrdup(tok[4]) : NULL;
		k->name = xstrdup(tok[n - 1]);
	}
	free(in);
	return 1;
}

// the popd decides $?: 1 when the cd failed, rm and ln ran from the root then
static int link_native(int rootfd, const struct link *k, int *status)
{
	int d = openat(rootfd, k->dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC), base = d >= 0 ? d : rootfd, done = 0;
	size_t nl = strlen(k->name);
	struct stat st;

	if (k->name[nl - 1] != '/') {
		if (fstatat(base, k->name, &st, AT_SYMLINK_NOFOLLOW) == 0)
			done = !k->target && !S_ISDIR(st.st_mode) && unlinkat(base, k->name, 0) == 0;
		else if (errno == ENOENT)
			done = !k->target || symlinkat(k->target, base, k->name) == 0;
	}
	if (done)
		*status = d >= 0 ? 0 : 1;
	if (d >= 0)
		close(d);
	return done;
}

static int bash_feed(const char *cwd, const char *instdir, int outfd, const char *feed, int syncfd)
{
	int bash = access("/bin/bash", X_OK) == 0, p[2] = { -1, -1 }, st = 0;
	struct sigaction ign = { .sa_handler = SIG_IGN }, old;
	pid_t pid;

	if (bash && pipe(p) < 0)
		die("pipe: %s", strerror(errno));
	fflush(stdout);
	if ((pid = fork()) < 0)
		die("fork: %s", strerror(errno));
	if (pid == 0) {
		if (chdir(cwd) < 0)
			_exit(127);
		dup2(outfd, 1);
		dup2(outfd, 2);
		if (syncfd >= 0)
			dup2(syncfd, 199);
		if (bash) {
			dup2(p[0], 0);
			close(p[0]);
			close(p[1]);
			execl("/bin/bash", "bash", (char *)NULL);
		} else {
			char *rel = xasprintf("%s/doinst.sh", instdir);
			execl("/bin/sh", "sh", rel, (char *)NULL);
		}
		_exit(127);
	}
	if (bash) {
		size_t off = 0, n = strlen(feed);

		close(p[0]);
		sigaction(SIGPIPE, &ign, &old);
		while (off < n) {
			ssize_t w = write(p[1], feed + off, n - off);

			if (w <= 0 && errno != EINTR)
				break;
			if (w > 0)
				off += (size_t)w;
		}
		close(p[1]);
		sigaction(SIGPIPE, &old, NULL);
	}
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

// a head that could make rm, ln, pushd or the marker act different keeps the slow road
static int changes_the_rules(const char *text, size_t len)
{
	static const char *const words[] = { "alias", "set -", "set\t-", "errexit", "trap", "enable", "PATH", "shopt",
					     "exec", "eval", "source", ". /", "BASH_ENV", "command_not_found" };
	static const char *const fns[] = { "rm", "ln", "cd", "pushd", "popd", "printf" };
	char *head = xasprintf("%.*s", (int)len, text);
	int hit = 0;

	for (size_t i = 0; i < sizeof words / sizeof *words && !hit; i++)
		hit = strstr(head, words[i]) != NULL;
	for (size_t i = 0; i < sizeof fns / sizeof *fns && !hit; i++) {
		size_t n = strlen(fns[i]);

		for (const char *p = head; !hit && (p = strstr(p, fns[i])); p += n) {
			const char *q = p + n;

			while (*q == ' ' || *q == '\t')
				q++;
			hit = *q == '(' && q[1] == ')' && (p == head || !strchr("abcdefghijklmnopqrstuvwxyz_", p[-1]));
		}
		hit = hit || strstr(head, "function ") != NULL;
	}
	free(head);
	return hit;
}

/* ncurses has 3748 symlink lines, thats 7500 rm and ln processes and 26 seconds.
 * the block makepkg puts at the end gets done here instead, once bash got
 * through the rest without an exit. anything odd still goes through bash */
static int run_doinst(const char *cwd, const char *instdir, const char *lockdir, int outfd)
{
	char *path = xasprintf("%s/%s/doinst.sh", cwd, instdir), *text = slurp_file(path), *feed;
	int lockfd = -1, st = 0, links = 0, rootfd, ran, sync[2];
	const char *tail;
	size_t plen;

	free(path);
	if (!text)
		return 0;
	if (!strstr(text, "NOLOCK"))
		lockfd = lock_file(lockdir, "doinst.sh.lock");
	plen = strlen(text);
	for (;;) {
		size_t end = plen, start;

		while (end > 0 && (text[end - 1] == '\n' || text[end - 1] == ' ' || text[end - 1] == '\t'))
			end--;
		if (!end)
			break;
		for (start = end; start > 0 && text[start - 1] != '\n'; start--)
			;
		if (!parse_link(text + start, end - start, NULL))
			break;
		links++;
		plen = start;
	}
	if (links < 32 || access("/bin/bash", X_OK) != 0 || changes_the_rules(text, plen)) {
		feed = pushd_rewrite(text);
		st = bash_feed(cwd, instdir, outfd, feed, -1);
		goto out;
	}
	tail = text + plen;
	if (pipe2(sync, O_CLOEXEC) < 0)
		die("pipe: %s", strerror(errno));
	{
		char *cut = xasprintf("%.*s", (int)plen, text), *head = pushd_rewrite(cut), *s = head;

		while (*s == ' ' || *s == '\t' || *s == '\n')
			s++;
		feed = *s ? xasprintf("%s\nprintf x >&199\n", head) : NULL;
		free(cut);
		free(head);
	}
	if (feed) {
		char x;

		st = bash_feed(cwd, instdir, outfd, feed, sync[1]);
		close(sync[1]);
		ran = read(sync[0], &x, 1) == 1;
	} else {
		close(sync[1]);
		ran = 1;
	}
	close(sync[0]);
	if (!ran || (rootfd = open(cwd, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0)
		goto out;
	for (const char *l = tail + strspn(tail, " \t\n"); *l; l += strspn(l, " \t\n")) {
		const char *nl = strchr(l, '\n');
		size_t ll = nl ? (size_t)(nl - l) : strlen(l);
		struct link k;

		while (ll && (l[ll - 1] == ' ' || l[ll - 1] == '\t'))
			ll--;
		parse_link(l, ll, &k);
		if (!link_native(rootfd, &k, &st)) {
			char *one = xasprintf("%.*s\n", (int)ll, l), *re = pushd_rewrite(one);

			st = bash_feed(cwd, instdir, outfd, re, -1);
			free(one), free(re);
		}
		free(k.dir), free(k.target), free(k.name);
		l += nl ? (size_t)(nl - l) : strlen(l);
	}
	close(rootfd);
out:
	if (lockfd >= 0)
		close(lockfd);
	free(text);
	free(feed);
	return st;
}

void run_ldconfig(const char *lockdir)
{
	int lockfd = lock_file(lockdir, "ldconfig.lock"), st;
	pid_t pid = -1;

	if (access("/sbin/ldconfig", X_OK) == 0 && (pid = fork()) == 0) {
		int nul = open("/dev/null", O_WRONLY);

		if (nul >= 0)
			dup2(nul, 2);
		execl("/sbin/ldconfig", "ldconfig", (char *)NULL);
		_exit(127);
	} else if (pid > 0) {
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
	}
	if (lockfd >= 0)
		close(lockfd);
}

static void copy_755(const char *src, const char *dst)
{
	char tmp[8192];
	struct stat st;
	int in, out;
	ssize_t n;

	if ((in = open(src, O_RDONLY | O_CLOEXEC)) < 0)
		return;
	fstat(in, &st);
	if ((out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, st.st_mode & 07777)) < 0) {
		close(in);
		return;
	}
	while ((n = read(in, tmp, sizeof tmp)) > 0)
		if (write(out, tmp, (size_t)n) != n)
			break;
	fchmod(out, 0755);
	close(in);
	close(out);
}

static void init_pkgdb(const char *root)
{
	static const char *adm[] = { "douninst.sh", "packages", "scripts", "setup" };
	static const char *logd[] = { "removed_packages", "removed_scripts" };
	static const char *links[] = { "packages", "scripts", "setup" };
	struct stat st;
	char *p;
	size_t i;

	for (i = 0; i < 4; i++) {
		p = xasprintf("%s/var/lib/pkgtools/%s", root, adm[i]);
		if (stat(p, &st) < 0 || !S_ISDIR(st.st_mode)) {
			if (mkdirp(p, 0755) < 0)
				die("cant create %s: %s", p, strerror(errno));
			chmod(p, 0755);
		}
		free(p);
	}
	for (i = 0; i < 2; i++) {
		p = xasprintf("%s/var/log/pkgtools/%s", root, logd[i]);
		if (stat(p, &st) < 0 || !S_ISDIR(st.st_mode)) {
			unlink(p);
			if (mkdirp(p, 0755) < 0)
				die("cant create %s: %s", p, strerror(errno));
			chmod(p, 0755);
		}
		free(p);
	}
	for (i = 0; i < 3; i++) {
		p = xasprintf("%s/var/log/%s", root, links[i]);
		if (lstat(p, &st) < 0 || (!S_ISLNK(st.st_mode) && !S_ISDIR(st.st_mode))) {
			char *target = xasprintf("../lib/pkgtools/%s", links[i]);

			unlink(p);
			if (symlink(target, p) < 0)
				die("cant create %s: %s", p, strerror(errno));
			free(target);
		}
		free(p);
	}
	p = xasprintf("%s/var/lib/pkgtools/setup/tmp", root);
	if (stat(p, &st) < 0 || !S_ISDIR(st.st_mode)) {
		mkdirp(p, 0755);
		chmod(p, 0700);
	}
	free(p);
}

static char *cookie(void)
{
	const char *env = getenv("MCOOKIE");
	unsigned char r[16];
	char *s;

	if (env && *env)
		return xstrdup(env);
	gcry_randomize(r, sizeof r, GCRY_STRONG_RANDOM);
	s = xmalloc(33);
	for (int i = 0; i < 16; i++)
		sprintf(s + i * 2, "%02x", r[i]);
	return s;
}

static char *xform(const char *name, const char *instdir)
{
	if (!strcmp(name, "install"))
		return xstrdup(instdir);
	if (!strncmp(name, "install/", 8))
		return xasprintf("%s/%s", instdir, name + 8);
	return NULL;
}

int pkg_install(const struct install_opts *o, const char *package, struct installed_pkg *res)
{
	char *shortname = pkgbase(package), *base, *dir, *txt, *desc = NULL, *instdir, *ck;
	char *adm, *dbfile, *cwd, comp[32], uncomp[32], err[512];
	const char *root = o->root ? o->root : "";
	struct buf dbtext = { 0 }, descl = { 0 };
	struct archive *a, *w;
	struct archive_entry *e;
	struct scan sc;
	struct stat st;
	char **list = NULL;
	size_t nlist = 0, i;
	int r, dot = 0, flags, outfd;
	long last_ui = 0;
	FILE *f;
	const char *bslash = strrchr(package, '/');

	memset(res, 0, sizeof *res);
	crypto_init();
	umask(022);
	init_pkgdb(root);

	if (stat(package, &st) < 0 || !S_ISREG(st.st_mode)) {
		ui_perm("  %s!%s cant install %s: file not found", RED, RST, package);
		free(shortname);
		return 4;
	}
	if (!bslash)
		bslash = package - 1;
	if (!strcmp(shortname, bslash + 1)) {
		ui_perm("  %s!%s cant install %s: file does not end in .tgz, .tbz, .tlz, or .txz", RED, RST, package);
		free(shortname);
		return 3;
	}
	base = package_name(shortname);
	dir = bslash > package ? xasprintf("%.*s", (int)(bslash - package), package) : xstrdup(".");

	if (o->meta && o->meta->valid) {
		snprintf(comp, sizeof comp, "%s", o->meta->comp);
		snprintf(uncomp, sizeof uncomp, "%s", o->meta->uncomp);
		if (o->meta->descl)
			buf_str(&descl, o->meta->descl);
	} else {
		{
			// du -sh: blocks on disk, not the size o algo
		char *real = realpath(package, NULL);
			struct stat rs;

			if (!real || stat(real, &rs) < 0)
				die("cant stat %s", package);
			human_iec((uint64_t)rs.st_blocks * 512, comp, sizeof comp);
			free(real);
		}

		txt = xasprintf("%s/%s.txt", dir, shortname);
		{
			char *t = slurp_file(txt);

			if (t && (grep_prefix(t, base, NULL) || grep_prefix(t, shortname, NULL)))
				desc = t;
			else
				free(t);
		}
		free(txt);

		ui_status("%s  checking", shortname);
		if (scan_package(package, &sc, err, sizeof err) < 0) {
			ui_perm("  %s!%s cant install %s: %s", RED, RST, package, err);
			free(shortname);
			free(base);
			free(dir);
			free(desc);
			return 1;
		}
		human_iec(sc.usize, uncomp, sizeof uncomp);
		if (!desc && sc.slackdesc && (grep_prefix(sc.slackdesc, base, NULL) || grep_prefix(sc.slackdesc, shortname, NULL))) {
			desc = sc.slackdesc;
			sc.slackdesc = NULL;
		}
		free(sc.slackdesc);
		if (desc) {
			grep_prefix(desc, base, &descl);
			if (strcmp(shortname, base))
				grep_prefix(desc, shortname, &descl);
		}
		if (o->meta) {
			snprintf(o->meta->comp, sizeof o->meta->comp, "%s", comp);
			snprintf(o->meta->uncomp, sizeof o->meta->uncomp, "%s", uncomp);
			o->meta->descl = descl.s ? xstrdup(descl.s) : NULL;
			o->meta->valid = 1;
		}
	}

	adm = xasprintf("%s/var/lib/pkgtools", root);
	dbfile = xasprintf("%s/packages/%s", adm, shortname);
	buf_str(&dbtext, "PACKAGE NAME:     ");
	buf_str(&dbtext, shortname);
	buf_str(&dbtext, "\nCOMPRESSED PACKAGE SIZE:     ");
	buf_str(&dbtext, comp);
	buf_str(&dbtext, "\nUNCOMPRESSED PACKAGE SIZE:     ");
	buf_str(&dbtext, uncomp);
	buf_str(&dbtext, "\nPACKAGE LOCATION: ");
	buf_str(&dbtext, package);
	buf_str(&dbtext, "\nPACKAGE DESCRIPTION:\n");
	if (descl.s)
		buf_str(&dbtext, descl.s);
	buf_str(&dbtext, "FILE LIST:\n");
	if (!(f = fopen(dbfile, "w")))
		die("cant write %s: %s", dbfile, strerror(errno));
	fputs(dbtext.s, f);
	fclose(f);

	ck = o->cookie ? xstrdup(o->cookie) : cookie();
	instdir = xasprintf("installpkg-%s", ck);
	cwd = xasprintf("%s/", root);
	{
		int here = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);

		if (chdir(cwd) < 0)
			die("cant cd to %s: %s", cwd, strerror(errno));
		a = archive_read_new();
		archive_read_support_filter_all(a);
		archive_read_support_format_tar(a);
		w = archive_write_disk_new();
		flags = ARCHIVE_EXTRACT_OWNER | ARCHIVE_EXTRACT_PERM | ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_ACL |
			ARCHIVE_EXTRACT_XATTR | ARCHIVE_EXTRACT_SECURE_NODOTDOT;
		archive_write_disk_set_options(w, flags);
		archive_write_disk_set_standard_lookup(w);
		if (archive_read_open_filename(a, package, 1 << 16) != ARCHIVE_OK)
			die("cant read %s: %s", package, archive_error_string(a));

		while ((r = archive_read_next_header(a, &e)) == ARCHIVE_OK || r == ARCHIVE_WARN) {
			const char *name = archive_entry_pathname(e), *p;
			char *nn, *ln;
			size_t nl = strlen(name);
			int isreg = archive_entry_filetype(e) == AE_IFREG && !archive_entry_hardlink(e);
			struct file_rec fr = { 0 };
			gcry_md_hd_t md = NULL;

			list = xrealloc(list, (nlist + 1) * sizeof *list);
			list[nlist++] = tar_quote(name);
			if (now_ms() - last_ui > 80) {
				ui_status("%s  unpacking %zu", shortname, nlist);
				last_ui = now_ms();
			}
			fr.path = xstrdup(name);

			if ((nn = xform(name, instdir))) {
				archive_entry_copy_pathname(e, nn);
				free(nn);
			}
			if (archive_entry_hardlink(e) && (ln = xform(archive_entry_hardlink(e), instdir))) {
				archive_entry_copy_hardlink(e, ln);
				free(ln);
			}
			if (archive_entry_symlink(e) && (ln = xform(archive_entry_symlink(e), instdir))) {
				archive_entry_copy_symlink(e, ln);
				free(ln);
			}
			p = archive_entry_pathname(e);

			if (nl && name[nl - 1] == '/') {
				struct stat ls, ts;

				if (archive_entry_filetype(e) == AE_IFDIR && lstat(p, &ls) == 0 && S_ISLNK(ls.st_mode) &&
				    stat(p, &ts) == 0 && S_ISDIR(ts.st_mode)) {
					archive_read_data_skip(a);
					free(fr.path);
					continue;
				}
			} else {
				struct stat ls;

				if (lstat(p, &ls) == 0 && S_ISLNK(ls.st_mode))
					unlink(p);
				if (o->no_overwrite && lstat(p, &ls) == 0) {
					archive_read_data_skip(a);
					free(fr.path);
					continue;
				}
			}

			r = archive_write_header(w, e);
			if (r < ARCHIVE_WARN) {
				ui_perm("  %s!%s %s: %s", YEL, RST, name, archive_error_string(w));
				res->warnings++;
				archive_read_data_skip(a);
				free(fr.path);
				continue;
			}
			if (r == ARCHIVE_WARN) {
				ui_perm("  %s!%s %s: %s", YEL, RST, name, archive_error_string(w));
				res->warnings++;
			}
			if (isreg) {
				const void *blk;
				size_t len;
				la_int64_t off;

				gcry_md_open(&md, GCRY_MD_SHA256, 0);
				while ((r = archive_read_data_block(a, &blk, &len, &off)) == ARCHIVE_OK) {
					gcry_md_write(md, blk, len);
					if (archive_write_data_block(w, blk, len, off) < ARCHIVE_OK) {
						ui_perm("  %s!%s %s: %s", YEL, RST, name, archive_error_string(w));
						res->warnings++;
						break;
					}
				}
				if (r < ARCHIVE_WARN && r != ARCHIVE_EOF)
					die("%s: %s", package, archive_error_string(a));
			}
			if (archive_write_finish_entry(w) < ARCHIVE_OK) {
				ui_perm("  %s!%s %s: %s", YEL, RST, name, archive_error_string(w));
				res->warnings++;
			}

			fr.type = archive_entry_hardlink(e) ? 'h' : archive_entry_filetype(e) == AE_IFDIR ? 'd'
				: archive_entry_filetype(e) == AE_IFLNK ? 'l' : archive_entry_filetype(e) == AE_IFREG ? 'f' : 'o';
			fr.mode = archive_entry_perm(e);
			fr.uid = archive_entry_uid(e);
			fr.gid = archive_entry_gid(e);
			fr.size = archive_entry_size(e);
			if (archive_entry_hardlink(e))
				fr.target = xstrdup(archive_entry_hardlink(e));
			else if (archive_entry_symlink(e))
				fr.target = xstrdup(archive_entry_symlink(e));
			if (md) {
				unsigned char *d = gcry_md_read(md, GCRY_MD_SHA256);

				for (int k = 0; k < 32; k++)
					sprintf(fr.sha256 + k * 2, "%02x", d[k]);
				gcry_md_close(md);
			}
			if (strncmp(fr.path, "install/", 8) && strcmp(fr.path, "install")) {
				res->files = xrealloc(res->files, (res->nfiles + 1) * sizeof *res->files);
				res->files[res->nfiles++] = fr;
			} else {
				free(fr.path);
				free(fr.target);
			}
		}
		if (r != ARCHIVE_EOF)
			die("%s: %s", package, archive_error_string(a));
		if (archive_write_close(w) < ARCHIVE_OK) {
			ui_perm("  %s!%s %s", YEL, RST, archive_error_string(w));
			res->warnings++;
		}
		archive_write_free(w);
		archive_read_free(a);
		if (here >= 0) {
			if (fchdir(here) < 0)
				die("cant get back to the old directory");
			close(here);
		}
	}

	qsort(list, nlist, sizeof *list, cmp_str);
	// not made by makepkg: ./ on every line. installpkg calls whoever did that a dumb bunny
	// and keeps only the first
	for (i = 0; i < nlist; i++)
		dot += !strncmp(list[i], "./", 2);
	if (!(f = fopen(dbfile, "a")))
		die("cant write %s: %s", dbfile, strerror(errno));
	for (i = 0; i < nlist; i++) {
		fputs(dot != 1 && i > 0 && !strncmp(list[i], "./", 2) ? list[i] + 2 : list[i], f);
		fputc('\n', f);
		free(list[i]);
	}
	fclose(f);
	free(list);

	if (!o->root)
		run_ldconfig(o->lockdir);

	{
		char *script = xasprintf("%s/%s/doinst.sh", cwd, instdir), *outp;

		outp = xasprintf("%s/setup/tmp/doinst-%s", adm, ck);
		char *stext = stat(script, &st) == 0 && S_ISREG(st.st_mode) ? slurp_file(script) : NULL;

		if (stext && o->pre_install && !strstr(stext, "ALWAYS_RUN_INSTALL_SCRIPT")) {
			free(stext);
			stext = NULL;
		}
		if (stext) {
			free(stext);
			ui_status("%s  running doinst.sh", shortname);
			outfd = open(outp, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
			res->doinst_status = run_doinst(cwd, instdir, o->lockdir, outfd >= 0 ? outfd : 2);
			res->ran_doinst = 1;
			if (outfd >= 0) {
				close(outfd);
				res->doinst_output = slurp_file(outp);
				unlink(outp);
			}
		}
		free(outp);
		free(script);
	}

	{
		char *idir = xasprintf("%s/%s", cwd, instdir), *src, *dst, *pat;
		glob_t g;

		if (stat(idir, &st) == 0 && S_ISDIR(st.st_mode)) {
			src = xasprintf("%s/doinst.sh", idir);
			if (access(src, R_OK) == 0) {
				dst = xasprintf("%s/scripts/%s", adm, shortname);
				copy_755(src, dst);
				free(dst);
			}
			free(src);
			src = xasprintf("%s/douninst.sh", idir);
			if (access(src, R_OK) == 0) {
				dst = xasprintf("%s/douninst.sh/%s", adm, shortname);
				copy_755(src, dst);
				free(dst);
				if ((f = fopen(dbfile, "a"))) {
					fprintf(f, "var/lib/pkgtools/douninst.sh/%s\n", shortname);
					fclose(f);
				}
			}
			free(src);
			pat = xasprintf("%s/do*inst.sh", idir);
			if (glob(pat, 0, NULL, &g) == 0)
				for (i = 0; i < g.gl_pathc; i++)
					unlink(g.gl_pathv[i]);
			globfree(&g);
			free(pat);
			pat = xasprintf("%s/slack-*", idir);
			if (glob(pat, 0, NULL, &g) == 0)
				for (i = 0; i < g.gl_pathc; i++)
					unlink(g.gl_pathv[i]);
			globfree(&g);
			free(pat);
			rmdir(idir);
		}
		free(idir);
	}

	res->shortname = shortname;
	res->name = base;
	free(dir);
	free(desc);
	free(descl.s);
	free(dbtext.s);
	free(adm);
	free(dbfile);
	free(cwd);
	free(ck);
	free(instdir);
	return 0;
}

void installed_pkg_free(struct installed_pkg *p)
{
	for (size_t i = 0; i < p->nfiles; i++) {
		free(p->files[i].path);
		free(p->files[i].target);
	}
	free(p->files);
	free(p->shortname);
	free(p->name);
	free(p->doinst_output);
	memset(p, 0, sizeof *p);
}

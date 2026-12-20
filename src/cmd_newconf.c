#include "loaf.h"

#include <dirent.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int cmp_str(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static int find_new(const char *rp, char ***out)
{
	char *dir = xasprintf("%s/var/lib/pkgtools/packages", rp), **v = NULL;
	struct dirent *d;
	int n = 0;
	DIR *dd = opendir(dir);

	if (!dd)
		die("cant read %s", dir);
	while ((d = readdir(dd))) {
		char *p, *db, *list;

		if (d->d_name[0] == '.')
			continue;
		p = xasprintf("%s/%s", dir, d->d_name);
		db = slurp_file(p);
		free(p);
		if (!db || !(list = strstr(db, "\nFILE LIST:\n"))) {
			free(db);
			continue;
		}
		for (char *s = list + 12; *s;) {
			char *nl = strchr(s, '\n'), *line = xasprintf("%.*s", nl ? (int)(nl - s) : (int)strlen(s), s);
			size_t l = strlen(line);
			struct stat st;

			if (l > 4 && !strcmp(line + l - 4, ".new")) {
				char *full = xasprintf("%s/%s", rp, line);

				if (lstat(full, &st) == 0 && S_ISREG(st.st_mode)) {
					v = xrealloc(v, (n + 1) * sizeof *v);
					v[n++] = xstrdup(line);
				}
				free(full);
			}
			free(line);
			s = nl ? nl + 1 : s + strlen(s);
		}
		free(db);
	}
	closedir(dd);
	free(dir);
	qsort(v, n, sizeof *v, cmp_str);
	for (int i = 1; i < n; i++)
		if (!strcmp(v[i], v[i - 1])) {
			free(v[i]);
			memmove(v + i, v + i + 1, (n - i - 1) * sizeof *v);
			n--, i--;
		}
	*out = v;
	return n;
}

static void show_diff(const char *old, const char *new_)
{
	pid_t pid;
	int st;

	fflush(stdout);
	if ((pid = fork()) == 0) {
		execlp("diff", "diff", "-u", old, new_, (char *)NULL);
		_exit(127);
	}
	if (pid > 0)
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
}

int cmd_newconf(struct conf *c, int argc, char **argv)
{
	const char *root = getenv("ROOT") && *getenv("ROOT") ? getenv("ROOT") : NULL;
	char **v, *rp;
	int n, tty, kept = 0, replaced = 0, left = 0;

	(void)c;
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--root") && i + 1 < argc)
			root = argv[++i];
		else if (!strncmp(argv[i], "--root=", 7))
			root = argv[i] + 7;
		else
			die("usage: loaf new-configs [--root DIR]");
	}
	if (root && !(rp = realpath(root, NULL)))
		die("cant use %s as the root: %s", root, strerror(errno));
	rp = root ? realpath(root, NULL) : xstrdup("");
	if (!strcmp(rp, "/"))
		rp[0] = 0;
	ui_init(1);
	n = find_new(rp, &v);
	if (!n) {
		ui_perm("  no .new config files waiting");
		return 0;
	}
	tty = isatty(0) && ui_tty;
	ui_perm("  %d .new file%s waiting%s", n, n == 1 ? "" : "s",
		tty ? ". k keep yours, o overwrite with the new one, d diff, s skip" : "");
	for (int i = 0; i < n && !ui_interrupted(); i++) {
		char *nw = xasprintf("%s/%s", rp, v[i]), *old = xasprintf("%.*s", (int)strlen(nw) - 4, nw);
		int have = access(old, F_OK) == 0;

		if (!tty) {
			ui_perm("    /%s%s", v[i], have ? "" : "  (nothing there yet)");
			free(nw), free(old);
			continue;
		}
		for (;;) {
			char buf[8], *prompt = xasprintf("/%s%s [k/o/d/s]", v[i], have ? "" : " (nothing there yet)");
			int r = ui_ask(prompt, buf, sizeof buf);

			free(prompt);
			if (r < 0 || buf[0] == 's' || !buf[0]) {
				left++;
				break;
			}
			if (buf[0] == 'd') {
				if (have)
					show_diff(old, nw);
				else
					ui_perm("    nothing to diff against");
				continue;
			}
			if (buf[0] == 'k') {
				unlink(nw);
				ui_perm("    kept yours");
				kept++;
				break;
			}
			if (buf[0] == 'o') {
				char *orig = xasprintf("%s.orig", old);

				if (have && rename(old, orig) < 0)
					die("cant keep a copy of %s: %s", old, strerror(errno));
				if (rename(nw, old) < 0)
					die("cant move %s into place: %s", nw, strerror(errno));
				ui_perm(have ? "    replaced, yours is in %s.orig" : "    installed %s", have ? old + strlen(rp) : old + strlen(rp));
				free(orig);
				replaced++;
				break;
			}
		}
		free(nw), free(old);
	}
	if (tty)
		ui_perm("  %d kept, %d replaced, %d left for later", kept, replaced, left);
	return 0;
}

#include "loaf.h"

#include <errno.h>
#include <libgen.h>
#include <limits.h>
#include <locale.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const struct {
	const char *name;
	int (*fn)(struct conf *, int, char **);
} CMDS[] = {
	{ "update", cmd_update },
	{ "search", cmd_search },
	{ "info", cmd_info },
	{ "key", cmd_key },
	{ "repos", cmd_repos },
	{ "install", cmd_install },
	{ "remove", cmd_remove },
	{ "upgrade", cmd_upgrade },
	{ "log", cmd_log },
	{ "undo", cmd_undo },
	{ "check", cmd_check },
	{ "fix", cmd_fix },
	{ "new-configs", cmd_newconf },
	{ "owns", cmd_owns },
	{ "provides", cmd_provides },
	{ "clean", cmd_clean },
};

static int usage(FILE *o, int rc)
{
	fputs("usage: loaf [-c|--config FILE] COMMAND [ARGS]\n"
	      "\n"
	      "  update                   fetch and check every repo's index\n"
	      "  search [-d] [-b] [REPO/]WORD\n"
	      "                           find packages by name (-d: descriptions too, REPO/: only there,\n"
	      "                           -b: only SlackBuilds that repack a prebuilt binary)\n"
	      "  info [REPO/]NAME         everything about a package\n"
	      "  repos                    list repos, when they synced, which key is pinned\n"
	      "  key [-y|--yes] REPO      download a repo's gpg key and pin it\n"
	      "  install [-y] [-n] [-j N] [REPO/]NAME...|FILE...\n"
	      "                           install from the repos or package files, like installpkg.\n"
	      "                           SlackBuilds get built first, with their REQUIRES, on N cores\n"
	      "  remove [-n] [REPO/]NAME...\n"
	      "                           remove installed packages, like removepkg\n"
	      "  upgrade [-y] [-n] [-j N] [--reinstall] [--install-new] [--rebuild] [[REPO/]NAME...|FILE...]\n"
	      "                           upgrade from the repos (all if no names) or files, like upgradepkg.\n"
	      "                           --rebuild builds SBo packages again, same version or not\n"
	      "  log [--root DIR] [ID]    what loaf changed, or the details of one change\n"
	      "  undo [--root DIR] [-y] [ID]\n"
	      "                           put a change back (the last one if no ID)\n"
	      "  check [-v] [--deep] [--accept PATH...]\n"
	      "                           look for missing, changed and broken things. changes nothing\n"
	      "  fix [-y]                 reinstall whatever check found broken, as one undoable change\n"
	      "  new-configs              go through .new config files: keep, overwrite, diff\n"
	      "  clean [-y] [-n]          delete downloaded packages and build leftovers loaf doesnt need\n"
	      "  owns PATH...             which installed package a file came from\n"
	      "  provides FILE            which package in the repos has a file, like libfoo.so.3\n"
	      "\n"
	      "  -n, --dry-run            show what install, remove or upgrade would do, change nothing\n"
	      "  --root DIR               work on the system mounted at DIR, like ROOT= for pkgtools\n"
	      "  -h, --help               this\n"
	      "  -V, --version            loaf's version\n"
	      "\n"
	      "config: --config FILE, else $LOAF_CONF, else " DEFAULT_CONF "\n",
	      o);
	return rc;
}

static int writable(const char *path)
{
	char *p = xstrdup(path);
	int ok;

	while (access(p, F_OK) != 0 && strcmp(p, "/") && strcmp(p, ".")) {
		char *up = xstrdup(dirname(p));

		free(p);
		p = up;
	}
	ok = access(p, W_OK) == 0;
	free(p);
	return ok;
}

static int needs_root(const char *cmd, struct conf *c, int argc, char **argv)
{
	const char *root = getenv("ROOT");
	int pkgs = 0, i;

	if (geteuid() == 0)
		return 0;
	if (!strcmp(cmd, "clean"))
		for (i = 1; i < argc; i++)
			if (!strcmp(argv[i], "-n") || !strcmp(argv[i], "--dry-run"))
				return 0;
	if (!strcmp(cmd, "update") || !strcmp(cmd, "key") || !strcmp(cmd, "clean")) {
		char *db = xstrdup(c->db);
		int ok = writable(dirname(db)) && writable(c->cache) && writable(c->gnupg);

		free(db);
		return !ok;
	}
	if (!strcmp(cmd, "install") || !strcmp(cmd, "remove") || !strcmp(cmd, "upgrade"))
		pkgs = 1;
	else if (strcmp(cmd, "undo") && strcmp(cmd, "check") && strcmp(cmd, "fix") && strcmp(cmd, "new-configs"))
		return 0;
	for (i = 1; i < argc; i++) {
		if (pkgs && (!strcmp(argv[i], "-n") || !strcmp(argv[i], "--dry-run")))
			return 0;
		if (!strcmp(argv[i], "--root") && i + 1 < argc)
			root = argv[++i];
		else if (!strncmp(argv[i], "--root=", 7))
			root = argv[i] + 7;
	}
	if (!root)
		root = "";
	{
		char *a = xasprintf("%s/var/lib/pkgtools", root), *b = xasprintf("%s/var/lib/loaf", root);
		int fetches = c->cache && strcmp(cmd, "remove") && strcmp(cmd, "undo") && strcmp(cmd, "new-configs");
		const char *lock = getenv("INSTLOCKDIR") && *getenv("INSTLOCKDIR") ? getenv("INSTLOCKDIR") : "/run/lock/pkgtools";
		int locks = strcmp(cmd, "check") && strcmp(cmd, "new-configs");
		int ok = writable(a) && writable(b) && (!fetches || writable(c->cache)) && (!locks || writable(lock));

		free(a);
		free(b);
		return !ok;
	}
}

// sudo and doas throw the env away. lose ROOT on the way and its the real system
static void elevate(struct conf *c, const char *conf, int explicit, int argc, char **argv)
{
	static const char *const keep[] = { "ROOT", "INSTLOCKDIR", "MCOOKIE", "MAKEFLAGS" };
	const char *tool = c->elevate == ELEVATE_DOAS ? "doas" : "sudo";
	char exe[PATH_MAX], *abs = NULL;
	char **av = xmalloc((argc + 9 + sizeof keep / sizeof *keep) * sizeof *av);
	int n = 0;

	if (c->elevate != ELEVATE_SUDO && access("/etc/doas.conf", F_OK) == 0)
		tool = "doas";
	if (c->elevate == ELEVATE_NONE)
		die("%s needs root, try %s loaf %s", argv[0], tool, argv[0]);
	if (!realpath("/proc/self/exe", exe))
		die("cant find my own binary: %s", strerror(errno));
	av[n++] = (char *)tool;
	av[n++] = "env";
	av[n++] = xasprintf("LOAF_BUILDER=%u", (unsigned)getuid());
	for (size_t k = 0; k < sizeof keep / sizeof *keep; k++) {
		const char *v = getenv(keep[k]);

		if (v && *v)
			av[n++] = xasprintf("%s=%s", keep[k], v);
	}
	av[n++] = exe;
	if (explicit) {
		av[n++] = "-c";
		av[n++] = (abs = realpath(conf, NULL)) ? abs : (char *)conf;
	}
	for (int i = 0; i < argc; i++)
		av[n++] = argv[i];
	av[n] = NULL;
	fflush(stdout);
	execvp(tool, av);
	die("cant run %s: %s, run loaf as root", tool, strerror(errno));
}

int main(int argc, char **argv)
{
	const char *conf = getenv("LOAF_CONF");
	struct conf c;
	int i = 1, explicit = conf && *conf;

	// only LC_CTYPE, db file names follow it like tar
	setlocale(LC_CTYPE, "");
	if (!explicit)
		conf = DEFAULT_CONF;
	while (i < argc && argv[i][0] == '-') {
		if ((!strcmp(argv[i], "-c") || !strcmp(argv[i], "--config")) && i + 1 < argc) {
			conf = argv[i + 1];
			explicit = 1;
			i += 2;
		} else if (!strncmp(argv[i], "--config=", 9)) {
			conf = argv[i] + 9;
			explicit = 1;
			i++;
		} else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
			return usage(stdout, 0);
		} else if (!strcmp(argv[i], "-V") || !strcmp(argv[i], "--version")) {
			puts("loaf " LOAF_VERSION);
			return 0;
		} else {
			return usage(stderr, 1);
		}
	}
	if (i >= argc)
		return usage(stderr, 1);
	if (!strcmp(argv[i], "help"))
		return usage(stdout, 0);
	for (size_t k = 0; k < sizeof CMDS / sizeof *CMDS; k++) {
		if (strcmp(argv[i], CMDS[k].name))
			continue;
		if ((CMDS[k].fn == cmd_install || CMDS[k].fn == cmd_remove || CMDS[k].fn == cmd_upgrade ||
		     CMDS[k].fn == cmd_log || CMDS[k].fn == cmd_undo || CMDS[k].fn == cmd_check || CMDS[k].fn == cmd_fix ||
		     CMDS[k].fn == cmd_newconf) &&
		    !explicit && access(conf, R_OK) != 0)
			memset(&c, 0, sizeof c);
		else
			conf_load(&c, conf);
		if (needs_root(argv[i], &c, argc - i, argv + i))
			elevate(&c, conf, explicit, argc - i, argv + i);
		return CMDS[k].fn(&c, argc - i, argv + i);
	}
	fprintf(stderr, "loaf: no command called %s\n", argv[i]);
	return usage(stderr, 1);
}

#include "loaf.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *g_root;
static int g_txn, g_nops;

struct cli {
	char *root;
	int reinstall, install_new, yes, dry, jobs, rebuild;
	char **args;
	int nargs;
};

static int jobs_arg(const char *a)
{
	char *e;
	long n = strtol(a, &e, 10);

	if (*e || e == a || n < 1 || n > 4096)
		die("-j wants a number of cores, like -j 4");
	return (int)n;
}

static void parse(int argc, char **argv, struct cli *c, const char *usage, int upgrade_flags)
{
	memset(c, 0, sizeof *c);
	c->args = xmalloc((argc + 1) * sizeof *c->args);
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--root") && i + 1 < argc)
			c->root = argv[++i];
		else if (!strncmp(argv[i], "--root=", 7))
			c->root = argv[i] + 7;
		else if (!strcmp(argv[i], "-y") || !strcmp(argv[i], "--yes"))
			c->yes = 1;
		else if (!strcmp(argv[i], "-n") || !strcmp(argv[i], "--dry-run"))
			c->dry = 1;
		else if ((!strcmp(argv[i], "-j") || !strcmp(argv[i], "--jobs")) && i + 1 < argc)
			c->jobs = jobs_arg(argv[++i]);
		else if (!strncmp(argv[i], "--jobs=", 7))
			c->jobs = jobs_arg(argv[i] + 7);
		else if (!strncmp(argv[i], "-j", 2) && argv[i][2])
			c->jobs = jobs_arg(argv[i] + 2);
		else if (upgrade_flags && !strcmp(argv[i], "--reinstall"))
			c->reinstall = 1;
		else if (upgrade_flags && !strcmp(argv[i], "--install-new"))
			c->install_new = 1;
		else if (upgrade_flags && !strcmp(argv[i], "--rebuild"))
			c->rebuild = c->reinstall = 1;
		else if (argv[i][0] == '-')
			die("unknown option %s. usage: %s", argv[i], usage);
		else
			c->args[c->nargs++] = argv[i];
	}
	if (!c->nargs && !upgrade_flags)
		die("usage: %s", usage);
}

static char *make_flags(struct cli *cli)
{
	if (cli->jobs)
		return xasprintf("-j%d", cli->jobs);
	if (getenv("MAKEFLAGS") && *getenv("MAKEFLAGS"))
		return xstrdup(getenv("MAKEFLAGS"));
	return xasprintf("-j%d", sbo_jobs());
}

static int is_file(const char *a)
{
	size_t n = strlen(a);

	return n > 4 && a[n - 4] == '.' && a[n - 3] == 't' && strchr("bglx", a[n - 2]) && a[n - 1] == 'z';
}

static int by_name(struct cli *cli)
{
	int files = 0;

	for (int i = 0; i < cli->nargs; i++)
		files += is_file(cli->args[i]);
	if (files && files != cli->nargs)
		die("give either package files or names, not both");
	return !files;
}

static void lock_root(const char *root)
{
	char *p = xasprintf("%s/var/lib/loaf/lock", root ? root : "");
	int fd;

	if (mkparent(p) < 0 || (fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC, 0644)) < 0)
		die("cant open %s: %s (need root?)", p, strerror(errno));
	if (flock(fd, LOCK_EX | LOCK_NB) < 0)
		die("another loaf is already on it, let that one finish");
	free(p);
}

static sqlite3 *prepare(struct cli *c, struct install_opts *o)
{
	memset(o, 0, sizeof *o);
	if (!c->root && getenv("ROOT") && *getenv("ROOT"))
		c->root = getenv("ROOT");
	if (c->root) {
		char *real;

		if ((!c->dry && mkdirp(c->root, 0755) < 0) || !(real = realpath(c->root, NULL)))
			die("cant use %s as the root: %s", c->root, strerror(errno));
		c->root = !strcmp(real, "/") ? NULL : real;
	}
	o->root = g_root = c->root;
	o->dry_run = c->dry;
	o->lockdir = getenv("INSTLOCKDIR") && *getenv("INSTLOCKDIR") ? getenv("INSTLOCKDIR") : "/run/lock/pkgtools";
	ui_init(1);
	if (c->dry)
		return NULL;
	if (mkdirp(o->lockdir, 0755) < 0)
		die("cant create %s: %s", o->lockdir, strerror(errno));
	lock_root(o->root);
	return state_open(o->root);
}

static void show_output(const char *out)
{
	char *copy, *l, *nl;

	if (!out || !*out)
		return;
	copy = xstrdup(out);
	for (l = copy; l && *l; l = nl ? nl + 1 : NULL) {
		if ((nl = strchr(l, '\n')))
			*nl = 0;
		ui_perm("    %s| %s%s", DIM, l, RST);
	}
	free(copy);
}

static void show_installed(struct installed_pkg *r, const char *old)
{
	show_output(r->doinst_output);
	if (r->ran_doinst && r->doinst_status)
		ui_perm("  %s!%s %s: doinst.sh exited with %d", YEL, RST, r->shortname, r->doinst_status);
	if (old)
		ui_perm("  + %s -> %s  %s%zu files%s%s", old, r->shortname, DIM, r->nfiles,
			r->warnings ? ", see warnings above" : "", RST);
	else
		ui_perm("  + %s  %s%zu files%s%s", r->shortname, DIM, r->nfiles,
			r->warnings ? ", see warnings above" : "", RST);
}

static void begin(sqlite3 *state, int argc, char **argv)
{
	char *cmd = xstrdup("loaf"), *t;

	if (!state)
		return;
	for (int i = 0; i < argc; i++) {
		t = xasprintf("%s %s", cmd, argv[i]);
		free(cmd);
		cmd = t;
	}
	g_txn = txn_begin(state, cmd);
	g_nops = 0;
	free(cmd);
}

static void op(sqlite3 *state, const char *kind, const char *old, const char *new_, const char *oldfile,
	       const char *file)
{
	char *abs = file ? realpath(file, NULL) : NULL;

	txn_op(state, g_txn, kind, old, new_, oldfile, abs ? abs : file);
	g_nops++;
	free(abs);
}

static char *keep_for_undo(const char *root, const char *shortname)
{
	char *f;

	ui_status("%s  keeping a copy for undo", shortname);
	if (!(f = undo_save(root, shortname)))
		ui_perm("  %s!%s couldnt keep a copy of %s, undo wont be able to bring it back", YEL, RST, shortname);
	return f;
}

static int finish(sqlite3 *state, int failed)
{
	ui_total(NULL, 0, 0);
	ui_clear();
	if (!state) {
		ui_perm("  %sdry run, nothing changed%s", DIM, RST);
		return failed ? 1 : 0;
	}
	if (g_txn && !g_nops) {
		sqlite3_stmt *st = db_prep(state, "DELETE FROM txn WHERE id = ?1");

		sqlite3_bind_int(st, 1, g_txn);
		sqlite3_step(st);
		sqlite3_finalize(st);
	} else if (g_txn) {
		txn_end(state, g_txn, ui_interrupted() ? "incomplete" : "done");
		undo_prune(state, g_root, 5);
		ui_perm("  %slogged as transaction %d, %sloaf undo %d%s%s puts it back%s", DIM, g_txn, BOLD, g_txn, RST,
			DIM, RST);
	}
	sqlite3_close(state);
	if (ui_interrupted()) {
		ui_perm("  %s^C%s stopped after the package in progress", BOLD, RST);
		return 130;
	}
	return failed ? 1 : 0;
}

int cmd_install(struct conf *c, int argc, char **argv)
{
	struct install_opts o;
	struct inst *in;
	struct cli cli;
	sqlite3 *state;
	char **repos = NULL, *makeflags = NULL;
	struct sbo **builds = NULL;
	int failed = 0, ni, named;

	parse(argc, argv, &cli, "loaf install [--root DIR] [-y] [-n|--dry-run] [-j N] FILE|NAME|REPO/NAME...", 0);
	named = by_name(&cli);
	state = prepare(&cli, &o);
	if (named)
		cli.nargs = repo_for_install(c, o.root, cli.args, cli.nargs, cli.yes, cli.dry, &cli.args, &repos, &builds);
	makeflags = make_flags(&cli);
	begin(state, argc, argv);
	ni = installed_load(o.root ? o.root : "", &in);

	for (int i = 0; i < cli.nargs && !ui_interrupted(); i++) {
		if (builds && builds[i]) {
			ui_total("installing", i, cli.nargs);
			if (!(cli.args[i] = sbo_build(c, builds[i], makeflags, cli.yes))) {
				failed += cli.nargs - i;
				if (i + 1 < cli.nargs && !ui_interrupted())
					ui_perm("  %s!%s stopped there, %d more after it might need %s", YEL, RST,
						cli.nargs - i - 1, builds[i]->name);
				break;
			}
		}
		if (!cli.args[i]) {
			failed++;
			continue;
		}
		struct installed_pkg res;
		char *mine = pkgbase(cli.args[i]), *name = package_name(mine), *oldfile = NULL;
		struct inst *have = installed_find(in, ni, name);

		if (named && have && !strcmp(mine, have->full)) {
			ui_perm("  = %s  %salready installed%s", mine, DIM, RST);
			free(mine), free(name);
			continue;
		}
		if (have && strcmp(mine, have->full)) {
			ui_perm("  %s!%s %s is installed as %s. use %sloaf upgrade%s for a different version", YEL, RST,
				name, have->full, BOLD, RST);
			free(mine), free(name);
			failed++;
			continue;
		}
		if (cli.dry) {
			ui_perm("  would %s %s", have ? "reinstall" : "install", mine);
			free(mine), free(name);
			continue;
		}
		free(mine), free(name);
		ui_total("installing", i, cli.nargs);
		if (have)
			oldfile = keep_for_undo(o.root, have->full);
		if (pkg_install(&o, cli.args[i], &res)) {
			free(oldfile);
			failed++;
			continue;
		}
		op(state, have ? "upgrade" : "install", have ? have->full : NULL, res.shortname, oldfile, cli.args[i]);
		state_record(state, &res, repos ? repos[i] : NULL, named && repo_is_dep(i) ? 2 : 1);
		show_installed(&res, NULL);
		installed_pkg_free(&res);
		free(oldfile);
	}
	return finish(state, failed);
}

int cmd_remove(struct conf *c, int argc, char **argv)
{
	struct install_opts o;
	struct cli cli;
	sqlite3 *state;
	char **keep;
	int failed = 0;

	parse(argc, argv, &cli, "loaf remove [--root DIR] [-n|--dry-run] [REPO/]NAME...", 0);
	state = prepare(&cli, &o);
	for (int i = 0; i < cli.nargs; i++) {
		char *sl = strchr(cli.args[i], '/'), *repo, *from;

		if (!sl)
			continue;
		repo = xasprintf("%.*s", (int)(sl - cli.args[i]), cli.args[i]);
		cli.args[i] = sl + 1;
		from = repo_origin(c, o.root, cli.args[i]);
		if (from && strcmp(from, repo))
			die("%s didnt come from %s, it came from %s", cli.args[i], repo, from);
		if (!from)
			die("%s isnt installed from %s", cli.args[i], repo);
		free(repo), free(from);
	}
	begin(state, argc, argv);
	// all undo copies first, a later doinst changes what an earlier snapshot sees
	keep = xmalloc(cli.nargs * sizeof *keep);
	for (int i = 0; i < cli.nargs; i++) {
		char *name = cli.dry ? NULL : resolve_installed(o.root, cli.args[i]);

		keep[i] = name ? keep_for_undo(o.root, name) : NULL;
		free(name);
	}
	for (int i = 0; i < cli.nargs && !ui_interrupted(); i++) {
		char *oldfile = keep[i];
		struct removed_pkg res;

		ui_total("removing", i, cli.nargs);
		if (pkg_remove(&o, cli.args[i], &res)) {
			free(oldfile);
			failed++;
			continue;
		}
		if (cli.dry) {
			ui_perm("  would remove %s  %s%zu files, %zu dirs if theyre empty%s%s", res.shortname, DIM, res.nfiles,
				res.ndirs, res.ran_douninst ? ", runs its uninstall script" : "", RST);
			removed_pkg_free(&res);
			continue;
		}
		op(state, "remove", res.shortname, NULL, oldfile, NULL);
		free(oldfile);
		state_forget(state, res.shortname);
		show_output(res.douninst_output);
		ui_perm("  - %s  %s%zu files deleted%s", res.shortname, DIM, res.nfiles, RST);
		removed_pkg_free(&res);
	}
	if (state && !ui_interrupted()) {
		char **orphan;
		int n = repo_orphans(c, o.root, state, &orphan);

		if (n) {
			ui_perm("  %s!%s these only came in as deps and nothing needs them now:", YEL, RST);
			for (int k = 0; k < n; k++)
				ui_perm("    %s", orphan[k]);
			if (cli.yes || !ui_confirm("remove them too?", 0)) {
				ui_perm("  %sleft as is%s", DIM, RST);
			} else {
				for (int k = 0; k < n && !ui_interrupted(); k++) {
					char *oldfile = keep_for_undo(o.root, orphan[k]);
					struct removed_pkg res;

					if (pkg_remove(&o, orphan[k], &res)) {
						free(oldfile);
						failed++;
						continue;
					}
					op(state, "remove", res.shortname, NULL, oldfile, NULL);
					free(oldfile);
					state_forget(state, res.shortname);
					show_output(res.douninst_output);
					ui_perm("  - %s  %s%zu files deleted%s", res.shortname, DIM, res.nfiles, RST);
					removed_pkg_free(&res);
				}
			}
		}
	}
	return finish(state, failed);
}

static void dry_upgrade(struct cli *cli, struct install_opts *o)
{
	struct inst *in;
	int ni = installed_load(o->root ? o->root : "", &in);

	for (int i = 0; i < cli->nargs; i++) {
		char *mine = pkgbase(cli->args[i]), *name = package_name(mine);
		struct inst *have = installed_find(in, ni, name);

		if (!have)
			ui_perm(cli->install_new ? "  would install %s" : "  %s isnt installed, would skip it", mine);
		else if (!strcmp(have->full, mine) && !cli->reinstall)
			ui_perm("  = %s  %salready installed%s", mine, DIM, RST);
		else
			ui_perm("  would upgrade %s -> %s", have->full, mine);
		free(mine), free(name);
	}
}

// after an upgrade: SBo packages that lost a library get rebuilt in a transaction of their own
static void offer_rebuild(struct conf *c, struct cli *cli, const char *root)
{
	char **names, **av, exe[4096];
	int n = libscan(root, &names), k = 0;
	ssize_t l;

	if (!n)
		return;
	ui_perm("  %s!%s %d SBo package%s lost a library and need%s a rebuild", YEL, RST, n, n == 1 ? "" : "s",
		n == 1 ? "s" : "");
	if (cli->yes || !ui_confirm("rebuild now?", 0)) {
		char *cmd = xstrdup("loaf upgrade --rebuild");

		for (int i = 0; i < n; i++) {
			char *t = xasprintf("%s %s", cmd, names[i]);

			free(cmd);
			cmd = t;
		}
		ui_perm("  %sleft as is. later: %s%s", DIM, cmd, RST);
		free(cmd);
		return;
	}
	if ((l = readlink("/proc/self/exe", exe, sizeof exe - 1)) < 0)
		die("cant find my own binary: %s", strerror(errno));
	exe[l] = 0;
	av = xmalloc((n + 12) * sizeof *av);
	av[k++] = "loaf";
	if (c->path)
		av[k++] = "-c", av[k++] = c->path;
	av[k++] = "upgrade";
	av[k++] = "--rebuild";
	av[k++] = "-y";
	if (cli->jobs)
		av[k++] = "-j", av[k++] = xasprintf("%d", cli->jobs);
	if (root)
		av[k++] = "--root", av[k++] = (char *)root;
	for (int i = 0; i < n; i++)
		av[k++] = names[i];
	av[k] = NULL;
	fflush(stdout);
	execv(exe, av);
	die("cant start the rebuild: %s", strerror(errno));
}

int cmd_upgrade(struct conf *c, int argc, char **argv)
{
	struct install_opts o;
	struct cli cli;
	sqlite3 *state;
	char **repos = NULL, **newconf = NULL, **keep, *makeflags;
	struct sbo **builds = NULL;
	struct inst *in;
	int failed = 0, kernel = 0, nnew = 0, named, ni;

	parse(argc, argv, &cli,
	      "loaf upgrade [--root DIR] [-y] [-n|--dry-run] [-j N] [--reinstall] [--install-new] [--rebuild] [FILE|NAME...]",
	      1);
	if (cli.rebuild && !cli.nargs)
		die("--rebuild wants the SBo packages to rebuild, like loaf upgrade --rebuild ffmpegfs");
	state = prepare(&cli, &o);
	named = !cli.nargs || by_name(&cli);
	if (cli.rebuild && !named)
		die("--rebuild takes names, not package files");
	{
		int local = 0;

		for (int i = 0; i < cli.nargs; i++)
			local |= repo_is_local(cli.args[i]);
		if (named && local) {
			repo_local_upgrade(1);
			cli.nargs = repo_for_install(c, o.root, cli.args, cli.nargs, cli.yes, cli.dry, &cli.args, &repos,
						     &builds);
		} else if (named) {
			cli.nargs = repo_for_upgrade(c, o.root, cli.args, cli.nargs, cli.yes, cli.dry, cli.rebuild, &cli.args,
						     &repos, &builds);
		} else if (cli.dry) {
			dry_upgrade(&cli, &o);
			return finish(NULL, 0);
		}
	}
	if (cli.dry)
		return 0;
	makeflags = make_flags(&cli);
	begin(state, argc, argv);
	keep = xmalloc((cli.nargs + 1) * sizeof *keep);
	ni = installed_load(o.root ? o.root : "", &in);
	{
		for (int i = 0; i < cli.nargs; i++) {
			char *mine = cli.args[i] ? pkgbase(cli.args[i]) : NULL, *name = mine ? package_name(mine) : NULL;
			struct inst *have = name ? installed_find(in, ni, name) : NULL;

			ui_total("undo copies", i, cli.nargs);
			keep[i] = have && (cli.reinstall || strcmp(have->full, mine)) ? keep_for_undo(o.root, have->full) : NULL;
			free(mine), free(name);
		}
	}
	for (int i = 0; i < cli.nargs && !ui_interrupted(); i++) {
		if (builds && builds[i]) {
			struct inst *have = installed_find(in, ni, builds[i]->name);

			ui_total("upgrading", i, cli.nargs);
			if (!(cli.args[i] = sbo_build(c, builds[i], makeflags, cli.yes))) {
				failed += cli.nargs - i;
				if (i + 1 < cli.nargs && !ui_interrupted())
					ui_perm("  %s!%s stopped there, %d more after it might need %s", YEL, RST,
						cli.nargs - i - 1, builds[i]->name);
				break;
			}
			keep[i] = have ? keep_for_undo(o.root, have->full) : NULL;
		}
		if (!cli.args[i]) {
			failed++;
			continue;
		}
		struct installed_pkg res;
		char *old = NULL, *oldfile = keep[i];
		int rc;

		ui_total("upgrading", i, cli.nargs);
		rc = pkg_upgrade(&o, cli.args[i], cli.reinstall, &res, &old);
		if (rc == -1) {
			if (!cli.install_new && !named) {
				ui_perm("  %s!%s nothing installed to upgrade with %s. use --install-new or %sloaf install%s",
					YEL, RST, cli.args[i], BOLD, RST);
				failed++;
				continue;
			}
			if (pkg_install(&o, cli.args[i], &res)) {
				failed++;
				continue;
			}
		} else if (rc == -2) {
			char *s = pkgbase(cli.args[i]);

			ui_perm("  = %s  %salready installed, --reinstall to do it anyway%s", s, DIM, RST);
			free(s);
			continue;
		} else if (rc) {
			failed++;
			continue;
		}
		if (!strncmp(res.name, "kernel-", 7))
			kernel = 1;
		for (size_t k = 0; k < res.nfiles; k++) {
			size_t l = strlen(res.files[k].path);
			char *p;

			if (l < 5 || strcmp(res.files[k].path + l - 4, ".new"))
				continue;
			p = xasprintf("%s/%s", o.root ? o.root : "", res.files[k].path);
			if (access(p, F_OK) == 0) {
				newconf = xrealloc(newconf, (nnew + 1) * sizeof *newconf);
				newconf[nnew++] = xasprintf("/%s", res.files[k].path);
			}
			free(p);
		}
		op(state, old ? "upgrade" : "install", old, res.shortname, old ? oldfile : NULL, cli.args[i]);
		free(oldfile);
		{
			int reason = old ? state_reason(state, res.name) : 0;

			if (old)
				state_forget(state, old);
			state_record(state, &res, repos ? repos[i] : NULL,
				     reason ? reason : named && repo_is_dep(i) ? 2 : 1);
		}
		show_installed(&res, old && strcmp(old, res.shortname) ? old : NULL);
		installed_pkg_free(&res);
		free(old);
	}
	if (kernel)
		ui_perm("  %s!%s kernel changed: rebuild the initrd and update the bootloader before rebooting", YEL, RST);
	if (nnew) {
		ui_perm("  %s!%s %d new config file%s to compare with yours, %sloaf new-configs%s goes through them:", YEL, RST,
			nnew, nnew == 1 ? "" : "s", BOLD, RST);
		for (int k = 0; k < nnew; k++)
			ui_perm("    %s", newconf[k]);
	}
	{
		char **gone;
		int ngone = named ? repo_gone(&gone) : 0;

		if (ngone && !ui_interrupted()) {
			ui_perm("  %s!%s gone from -current but still installed:", YEL, RST);
			for (int k = 0; k < ngone; k++)
				ui_perm("    %s", gone[k]);
			if (cli.yes || !ui_confirm("remove them?", 0)) {
				ui_perm("  %sleft as is. loaf remove NAME whenever%s", DIM, RST);
			} else {
				for (int k = 0; k < ngone && !ui_interrupted(); k++) {
					char *oldfile = keep_for_undo(o.root, gone[k]);
					struct removed_pkg res;

					if (pkg_remove(&o, gone[k], &res)) {
						free(oldfile);
						failed++;
						continue;
					}
					op(state, "remove", res.shortname, NULL, oldfile, NULL);
					free(oldfile);
					state_forget(state, res.shortname);
					show_output(res.douninst_output);
					ui_perm("  - %s  %s%zu files deleted%s", res.shortname, DIM, res.nfiles, RST);
					removed_pkg_free(&res);
				}
			}
		}
	}
	{
		int changed = g_nops, rc = finish(state, failed);

		if (changed && !cli.rebuild && !ui_interrupted())
			offer_rebuild(c, &cli, o.root);
		return rc;
	}
}

static long long files_size(const char *dir, sqlite3 *state, int dry, int *n)
{
	sqlite3_stmt *st = state ? db_prep(state, "SELECT 1 FROM txn_op WHERE oldfile = ?1"
						  " AND txn IN (SELECT id FROM txn ORDER BY id DESC LIMIT 5)") : NULL;
	long long total = 0;
	struct dirent *e;
	DIR *d = opendir(dir);

	if (!d) {
		if (st)
			sqlite3_finalize(st);
		return 0;
	}
	while ((e = readdir(d))) {
		char *p = xasprintf("%s/%s", dir, e->d_name);
		struct stat sb;
		int keep = 0;

		if (e->d_name[0] == '.' || lstat(p, &sb) < 0) {
			free(p);
			continue;
		}
		if (S_ISDIR(sb.st_mode)) {
			total += files_size(p, state, dry, n);
			free(p);
			continue;
		}
		if (st) {
			sqlite3_bind_text(st, 1, p, -1, SQLITE_STATIC);
			keep = sqlite3_step(st) == SQLITE_ROW;
			sqlite3_reset(st);
		}
		if (!keep) {
			total += sb.st_size;
			(*n)++;
			if (!dry)
				unlink(p);
		}
		free(p);
	}
	closedir(d);
	if (st)
		sqlite3_finalize(st);
	return total;
}

int cmd_clean(struct conf *c, int argc, char **argv)
{
	struct cli cli;
	struct install_opts o;
	sqlite3 *state;
	char *pk;
	long long sys, build;
	int n = 0, m = 0;

	parse(argc, argv, &cli, "loaf clean [-y] [-n|--dry-run]", 1);
	if (cli.nargs || cli.reinstall || cli.install_new || cli.rebuild)
		die("usage: loaf clean [-y] [-n|--dry-run]");
	if (!c->cache)
		die("clean needs a config, see %s", DEFAULT_CONF);
	if (!(state = prepare(&cli, &o))) {
		char *p = xasprintf("%s/var/lib/loaf/state.db", o.root ? o.root : "");

		if (sqlite3_open_v2(p, &state, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
			sqlite3_close(state);
			state = NULL;
		}
		free(p);
	}
	pk = xasprintf("%s/packages", c->cache);
	sys = files_size(pk, state, 1, &n);
	build = sbo_clean(1);
	ui_perm("  %d downloaded package%s and SlackBuild tarball%s, %s  %s(not what the last 5 transactions undo to)%s",
		n, n == 1 ? "" : "s", n == 1 ? "" : "s", ui_size((double)sys), DIM, RST);
	ui_perm("  build trees, sources and finished builds in ~/.cache/loaf, %s  %s(logs stay)%s", ui_size((double)build),
		DIM, RST);
	if (!sys && !build) {
		ui_perm("  say less, nothing to clean");
		return 0;
	}
	if (cli.dry) {
		ui_perm("  %sdry run, nothing deleted%s", DIM, RST);
		return 0;
	}
	if (!cli.yes && !ui_confirm("delete all that?", 1)) {
		ui_perm("  say less, nothing deleted");
		return 1;
	}
	files_size(pk, state, 0, &m);
	sbo_clean(0);
	ui_perm("  + freed %s", ui_size((double)(sys + build)));
	sqlite3_close(state);
	return 0;
}

#ifndef LOAF_H
#define LOAF_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#include <time.h>
#include <sqlite3.h>

#define LOAF_VERSION "0.1"
#define DEFAULT_CONF "/etc/loaf/loaf.conf"

void die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
void *xmalloc(size_t n);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);
char *xasprintf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
char *trim(char *s);
int mkdirp(const char *path, mode_t mode);
int mkparent(const char *path);
int md5_file(const char *path, char out[33]);
long now_ms(void);

enum { REPO_PACKAGES, REPO_SBO };
enum { ELEVATE_AUTO, ELEVATE_SUDO, ELEVATE_DOAS, ELEVATE_NONE };

struct repo {
	char *name, *url, *key;
	char **index;
	int nindex, type, priority, gpg, enabled;
};

struct conf {
	char *path, *db, *cache, *gnupg;
	char **ignore;
	int nignore;
	int elevate;
	struct repo *repos;
	int nrepos;
};

void conf_load(struct conf *c, const char *path);
struct repo *conf_repo(struct conf *c, const char *name);

extern int ui_tty, ui_cols;
const char *ui_sty(const char *code);
#define BOLD ui_sty("\033[1m")
#define DIM  ui_sty("\033[2m")
#define RED  ui_sty("\033[31m")
#define YEL  ui_sty("\033[33m")
#define RST  ui_sty("\033[0m")

void ui_init(int animated);
int ui_interrupted(void);
void ui_fb(void);
void ui_fe(void);
void ui_perm(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void ui_live(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void ui_clear(void);
void ui_status(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void ui_total(const char *label, int done, int total);
char ui_spin(void);
const char *ui_bar(double f, int w);
const char *ui_size(double bytes);
int ui_clamp(int v, int lo, int hi);
int ui_confirm(const char *question, int def);
int ui_ask(const char *prompt, char *buf, size_t size);

sqlite3 *db_open(const char *path, int rw);
void db_exec(sqlite3 *db, const char *sql);
sqlite3_stmt *db_prep(sqlite3 *db, const char *sql);
void db_sync_repos(sqlite3 *db, struct conf *c);
int db_repo_id(sqlite3 *db, const char *name);

enum { FETCH_PENDING, FETCH_OK, FETCH_UNCHANGED, FETCH_FAIL };

struct fetch {
	char *url, *dest, *label;
	int conditional;
	int status;
	char err[256];
	double got, total, rate;
	void *h;
	FILE *fp;
	char *part;
	int shown, tries, optional;
};

int fetch_run(struct fetch *f, int n, int par);
char *fetch_result(struct fetch *f);
void fetch_commit(struct fetch *f);
void fetch_discard(struct fetch *f);

void gpg_init_home(const char *home);
int gpg_import(const char *home, const char *keyfile, char *fpr, size_t fl, char *uid, size_t ul, int *nkeys);
int gpg_verify(const char *home, const char *sig, const char *data, const char *pin, char *err, size_t el);

typedef int (*index_tick)(int count, void *arg);
int index_packages(sqlite3 *db, int repo, const char *path, index_tick tick, void *arg);
int index_sbo(sqlite3 *db, int repo, const char *path, index_tick tick, void *arg);
int checksums_lookup(const char *checksums, const char *rel, char md5[33]);

struct inst { char *full, *name, *version, *arch, *build; };
int split_pkgname(char *s, char **name, char **version, char **arch, char **build);
int installed_load(const char *root, struct inst **out);
struct inst *installed_find(struct inst *v, int n, const char *name);

void crypto_init(void);

struct pkg_meta {
	int valid;
	char comp[32], uncomp[32];
	char *descl;
};

struct install_opts {
	const char *root;
	const char *lockdir;
	const char *cookie;
	struct pkg_meta *meta;
	int no_overwrite;
	int pre_install;
	int dry_run;
};

struct file_rec {
	char *path, *target;
	int type;
	unsigned mode;
	long long uid, gid, size;
	char sha256[65];
};

struct installed_pkg {
	char *shortname, *name, *doinst_output;
	struct file_rec *files;
	size_t nfiles;
	int warnings, ran_doinst, doinst_status;
};

void human_iec(uint64_t n, char *out, size_t len);
char *pkgbase(const char *path);
char *package_name(const char *shortname);
char *slurp_file(const char *path);
int lock_file(const char *dir, const char *name);
void run_ldconfig(const char *lockdir);
int pkg_install(const struct install_opts *o, const char *package, struct installed_pkg *res);
void installed_pkg_free(struct installed_pkg *p);

struct removed_pkg {
	char *shortname, *douninst_output;
	int ran_douninst;
	size_t nfiles, ndirs;
};

char *resolve_installed(const char *root, const char *want);
int pkg_remove(const struct install_opts *o, const char *pkgname, struct removed_pkg *res);
int pkg_upgrade(const struct install_opts *o, const char *package, int reinstall, struct installed_pkg *res,
		char **old);
void removed_pkg_free(struct removed_pkg *p);

sqlite3 *state_open(const char *root);
void state_record(sqlite3 *db, const struct installed_pkg *p, const char *repo, int reason);
void state_forget(sqlite3 *db, const char *shortname);
int state_reason(sqlite3 *db, const char *name);

int txn_begin(sqlite3 *db, const char *cmd);
void txn_op(sqlite3 *db, int txn, const char *op, const char *old, const char *new_, const char *oldfile,
	    const char *newfile);
void txn_end(sqlite3 *db, int txn, const char *status);
char *undo_save(const char *root, const char *shortname);
char *name_unquote(const char *s);
char *doinst_moved_to(const char *doinst, const char *name);
void undo_prune(sqlite3 *db, const char *root, int keep);

int cmd_install(struct conf *c, int argc, char **argv);
int cmd_remove(struct conf *c, int argc, char **argv);
int cmd_upgrade(struct conf *c, int argc, char **argv);
int cmd_log(struct conf *c, int argc, char **argv);
char *repo_origin(struct conf *c, const char *root, const char *name);
char **repo_fetch_exact(struct conf *c, char **fulls, int n);
int cmd_check(struct conf *c, int argc, char **argv);
int cmd_fix(struct conf *c, int argc, char **argv);
int cmd_newconf(struct conf *c, int argc, char **argv);
int cmd_owns(struct conf *c, int argc, char **argv);
int cmd_provides(struct conf *c, int argc, char **argv);
void manifest_index(const char *bz2);
struct sbo {
	char *name, *version, *tarball, *download, *md5, *dir;
};

int repo_for_install(struct conf *c, const char *root, char **names, int n, int yes, int dry, char ***files,
		     char ***repos, struct sbo ***builds);
char *sbo_build(struct conf *c, const struct sbo *s, const char *makeflags, int yes);
int sbo_jobs(void);
int repo_for_upgrade(struct conf *c, const char *root, char **names, int n, int yes, int dry, int rebuild,
		     char ***files, char ***repos, struct sbo ***builds);
int libscan(const char *root, char ***names);
int repo_gone(char ***names);
int repo_is_dep(int i);
int repo_is_local(const char *arg);
void repo_local_upgrade(int on);
int repo_orphans(struct conf *c, const char *root, sqlite3 *state, char ***out);
long long sbo_clean(int dry);
int cmd_clean(struct conf *c, int argc, char **argv);
char *sbo_tarball_build(const char *tarball, const char *name);
int sbo_repack(const char *name, const char *arch, const char *download);
int cmd_undo(struct conf *c, int argc, char **argv);
void lock_or_die(struct conf *c);
int cmd_update(struct conf *c, int argc, char **argv);
int cmd_search(struct conf *c, int argc, char **argv);
int cmd_info(struct conf *c, int argc, char **argv);
int cmd_key(struct conf *c, int argc, char **argv);
int cmd_repos(struct conf *c, int argc, char **argv);

#endif

#include "loaf.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

static int yesno(const char *v, const char *path, int ln)
{
	if (!strcmp(v, "yes") || !strcmp(v, "true") || !strcmp(v, "1"))
		return 1;
	if (!strcmp(v, "no") || !strcmp(v, "false") || !strcmp(v, "0"))
		return 0;
	die("%s:%d: expected yes or no, got \"%s\"", path, ln, v);
}

static char *conf_path(const char *conf, const char *v)
{
	const char *slash;

	if (v[0] == '/')
		return xstrdup(v);
	slash = strrchr(conf, '/');
	if (!slash)
		return xstrdup(v);
	return xasprintf("%.*s/%s", (int)(slash - conf), conf, v);
}

static void split_list(struct repo *r, char *v)
{
	char *tok, *save;

	r->nindex = 0;
	for (tok = strtok_r(v, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
		r->index = xrealloc(r->index, (r->nindex + 1) * sizeof *r->index);
		r->index[r->nindex++] = xstrdup(tok);
	}
}

void conf_load(struct conf *c, const char *path)
{
	char *line = NULL, *s, *eq, *k, *v, *end;
	size_t cap = 0;
	struct repo *r = NULL;
	FILE *f;
	int ln = 0, i;

	memset(c, 0, sizeof *c);
	c->path = xstrdup(path);
	if (!(f = fopen(path, "r")))
		die("cant read config %s: %s", path, strerror(errno));

	while (getline(&line, &cap, f) > 0) {
		ln++;
		s = trim(line);
		if (!*s || *s == '#' || *s == ';')
			continue;
		if (*s == '[') {
			if (!(end = strchr(s, ']')) || end[1])
				die("%s:%d: bad section header", path, ln);
			*end = 0;
			s = trim(s + 1);
			if (!*s || strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != strlen(s))
				die("%s:%d: repo names can only use letters, digits, . _ -", path, ln);
			if (conf_repo(c, s))
				die("%s:%d: repo %s defined twice", path, ln, s);
			c->repos = xrealloc(c->repos, (c->nrepos + 1) * sizeof *c->repos);
			r = &c->repos[c->nrepos++];
			memset(r, 0, sizeof *r);
			r->name = xstrdup(s);
			r->gpg = r->enabled = 1;
			continue;
		}
		if (!(eq = strchr(s, '=')))
			die("%s:%d: expected key = value", path, ln);
		*eq = 0;
		k = trim(s);
		v = trim(eq + 1);

		if (!r) {
			if (!strcmp(k, "db"))
				c->db = conf_path(path, v);
			else if (!strcmp(k, "cache"))
				c->cache = conf_path(path, v);
			else if (!strcmp(k, "gnupg"))
				c->gnupg = conf_path(path, v);
			else if (!strcmp(k, "ignore")) {
				char *save, *tok;

				for (tok = strtok_r(v, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
					c->ignore = xrealloc(c->ignore, (c->nignore + 1) * sizeof *c->ignore);
					c->ignore[c->nignore++] = xstrdup(tok);
				}
			}
			else if (!strcmp(k, "elevate")) {
				static const char *const how[] = { "auto", "sudo", "doas", "none" };

				for (c->elevate = 0; c->elevate < 4 && strcmp(v, how[c->elevate]); c->elevate++)
					;
				if (c->elevate == 4)
					die("%s:%d: elevate is auto, sudo, doas or none, not \"%s\"", path, ln, v);
			}
			else
				die("%s:%d: unknown setting \"%s\"", path, ln, k);
			continue;
		}
		if (!strcmp(k, "url")) {
			size_t n = strlen(v);
			r->url = n && v[n - 1] == '/' ? xstrdup(v) : xasprintf("%s/", v);
		} else if (!strcmp(k, "type")) {
			if (!strcmp(v, "packages"))
				r->type = REPO_PACKAGES;
			else if (!strcmp(v, "sbo"))
				r->type = REPO_SBO;
			else
				die("%s:%d: type is packages or sbo, not \"%s\"", path, ln, v);
		} else if (!strcmp(k, "index")) {
			split_list(r, v);
		} else if (!strcmp(k, "key")) {
			r->key = xstrdup(v);
		} else if (!strcmp(k, "priority")) {
			char *e;
			long p = strtol(v, &e, 10);
			if (*e || e == v)
				die("%s:%d: priority must be a number", path, ln);
			r->priority = (int)p;
		} else if (!strcmp(k, "gpg")) {
			r->gpg = yesno(v, path, ln);
		} else if (!strcmp(k, "enabled")) {
			r->enabled = yesno(v, path, ln);
		} else {
			die("%s:%d: unknown repo setting \"%s\"", path, ln, k);
		}
	}
	free(line);
	fclose(f);

	if (!c->db)
		c->db = xstrdup("/var/lib/loaf/loaf.db");
	if (!c->cache)
		c->cache = xstrdup("/var/cache/loaf");
	if (!c->gnupg)
		c->gnupg = xstrdup("/var/lib/loaf/gnupg");

	for (i = 0; i < c->nrepos; i++) {
		r = &c->repos[i];
		if (!r->url)
			die("%s: repo %s has no url", path, r->name);
		if (!r->nindex) {
			char tmp[32];
			strcpy(tmp, r->type == REPO_SBO ? "SLACKBUILDS.TXT" : "PACKAGES.TXT");
			split_list(r, tmp);
		}
		if (!r->key)
			r->key = xasprintf("%sGPG-KEY", r->url);
	}
}

struct repo *conf_repo(struct conf *c, const char *name)
{
	for (int i = 0; i < c->nrepos; i++)
		if (!strcmp(c->repos[i].name, name))
			return &c->repos[i];
	return NULL;
}

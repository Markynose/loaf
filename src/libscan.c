#include "loaf.h"

#include <elf.h>
#include <fcntl.h>
#include <glob.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

struct elf {
	int cls;
	char **needed;
	int nneeded;
	char *rpath, *runpath;
};

static void elf_free(struct elf *e)
{
	for (int i = 0; i < e->nneeded; i++)
		free(e->needed[i]);
	free(e->needed);
	free(e->rpath);
	free(e->runpath);
}

// ELFCLASS32 or 64 for a little endian ELF we could run, else 0
static int elf_class(const char *path)
{
	unsigned char h[EI_NIDENT];
	int fd = open(path, O_RDONLY | O_CLOEXEC), cls = 0;

	if (fd < 0)
		return 0;
	if (read(fd, h, sizeof h) == (ssize_t)sizeof h && !memcmp(h, ELFMAG, SELFMAG) && h[EI_DATA] == ELFDATA2LSB)
		cls = h[EI_CLASS];
	close(fd);
	return cls == ELFCLASS32 || cls == ELFCLASS64 ? cls : 0;
}

#define ELF_READ(Ehdr, Phdr, Dyn)                                                                                    \
	do {                                                                                                         \
		const Ehdr *eh = (const Ehdr *)m;                                                                    \
		const Phdr *ph;                                                                                      \
		const Dyn *dyn = NULL;                                                                               \
		size_t ndyn = 0, strtab = 0, strsz = 0, stroff = (size_t)-1;                                         \
                                                                                                                     \
		if (eh->e_type != ET_EXEC && eh->e_type != ET_DYN)                                                   \
			break;                                                                                       \
		if (eh->e_phoff > len || eh->e_phnum > (len - eh->e_phoff) / sizeof(Phdr))                           \
			break;                                                                                       \
		ph = (const Phdr *)(m + eh->e_phoff);                                                                \
		for (int i = 0; i < eh->e_phnum; i++)                                                                \
			if (ph[i].p_type == PT_DYNAMIC && ph[i].p_offset < len &&                                    \
			    ph[i].p_filesz <= len - ph[i].p_offset) {                                                \
				dyn = (const Dyn *)(m + ph[i].p_offset);                                             \
				ndyn = ph[i].p_filesz / sizeof(Dyn);                                                 \
			}                                                                                            \
		if (!dyn)                                                                                            \
			break;                                                                                       \
		for (size_t i = 0; i < ndyn && dyn[i].d_tag != DT_NULL; i++) {                                       \
			if (dyn[i].d_tag == DT_STRTAB)                                                               \
				strtab = dyn[i].d_un.d_ptr;                                                          \
			else if (dyn[i].d_tag == DT_STRSZ)                                                           \
				strsz = dyn[i].d_un.d_val;                                                           \
		}                                                                                                    \
		for (int i = 0; i < eh->e_phnum; i++)                                                                \
			if (ph[i].p_type == PT_LOAD && strtab >= ph[i].p_vaddr &&                                    \
			    strtab < ph[i].p_vaddr + ph[i].p_filesz)                                                 \
				stroff = strtab - ph[i].p_vaddr + ph[i].p_offset;                                    \
		if (stroff >= len)                                                                                   \
			break;                                                                                       \
		if (!strsz || strsz > len - stroff)                                                                  \
			strsz = len - stroff;                                                                        \
		e->cls = m[EI_CLASS];                                                                                \
		for (size_t i = 0; i < ndyn && dyn[i].d_tag != DT_NULL; i++) {                                       \
			size_t o = dyn[i].d_un.d_val;                                                                \
			const char *str;                                                                             \
                                                                                                                     \
			if (dyn[i].d_tag != DT_NEEDED && dyn[i].d_tag != DT_RPATH && dyn[i].d_tag != DT_RUNPATH)     \
				continue;                                                                            \
			if (o >= strsz || !memchr(m + stroff + o, 0, strsz - o))                                     \
				continue;                                                                            \
			str = (const char *)m + stroff + o;                                                          \
			if (dyn[i].d_tag == DT_NEEDED) {                                                             \
				e->needed = xrealloc(e->needed, (e->nneeded + 1) * sizeof *e->needed);               \
				e->needed[e->nneeded++] = xstrdup(str);                                              \
			} else if (dyn[i].d_tag == DT_RPATH) {                                                       \
				free(e->rpath);                                                                      \
				e->rpath = xstrdup(str);                                                             \
			} else {                                                                                     \
				free(e->runpath);                                                                    \
				e->runpath = xstrdup(str);                                                           \
			}                                                                                            \
		}                                                                                                    \
	} while (0)

// the dynamic section of a program or library, -1 when its not one
static int elf_read(const char *path, struct elf *e)
{
	struct stat st;
	const unsigned char *m;
	size_t len;
	int fd;

	memset(e, 0, sizeof *e);
	if ((fd = open(path, O_RDONLY | O_CLOEXEC)) < 0)
		return -1;
	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
		close(fd);
		return -1;
	}
	len = (size_t)st.st_size;
	m = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (m == MAP_FAILED)
		return -1;
	if (!memcmp(m, ELFMAG, SELFMAG) && m[EI_DATA] == ELFDATA2LSB) {
		if (m[EI_CLASS] == ELFCLASS64)
			ELF_READ(Elf64_Ehdr, Elf64_Phdr, Elf64_Dyn);
		else if (m[EI_CLASS] == ELFCLASS32)
			ELF_READ(Elf32_Ehdr, Elf32_Phdr, Elf32_Dyn);
	}
	munmap((void *)m, len);
	if (!e->cls) {
		elf_free(e);
		return -1;
	}
	return 0;
}

struct dirs {
	char **v;
	int n;
};

static void dirs_add(struct dirs *d, const char *dir)
{
	for (int i = 0; i < d->n; i++)
		if (!strcmp(d->v[i], dir))
			return;
	d->v = xrealloc(d->v, (d->n + 1) * sizeof *d->v);
	d->v[d->n++] = xstrdup(dir);
}

static void ldconf(const char *root, const char *path, struct dirs *d, int depth)
{
	char *full = xasprintf("%s%s", root, path), *line = NULL;
	size_t cap = 0;
	FILE *f;

	if (depth > 8 || !(f = fopen(full, "r"))) {
		free(full);
		return;
	}
	while (getline(&line, &cap, f) > 0) {
		char *s = line, *hash = strchr(s, '#');

		if (hash)
			*hash = 0;
		s = trim(s);
		if (!strncmp(s, "include", 7) && (s[7] == ' ' || s[7] == '\t')) {
			char *pat = trim(s + 8), *abs;
			glob_t g;

			abs = pat[0] == '/' ? xasprintf("%s%s", root, pat) : xasprintf("%s/etc/%s", root, pat);
			if (glob(abs, 0, NULL, &g) == 0) {
				for (size_t i = 0; i < g.gl_pathc; i++)
					ldconf(root, g.gl_pathv[i] + strlen(root), d, depth + 1);
				globfree(&g);
			}
			free(abs);
		} else {
			for (char *t = strtok(s, " \t,:="); t; t = strtok(NULL, " \t,:="))
				if (t[0] == '/')
					dirs_add(d, t);
		}
	}
	free(line);
	fclose(f);
	free(full);
}

struct seen {
	char *key;
	int ok;
	struct seen *next;
};

static struct seen *g_seen[4096];

static int lib_here(const char *root, const char *dir, const char *name, int cls)
{
	char *key = xasprintf("%d%s%s/%s", cls, root, dir, name), *p;
	unsigned h = 5381;
	struct seen *s;

	for (p = key; *p; p++)
		h = h * 33 + (unsigned char)*p;
	h %= 4096;
	for (s = g_seen[h]; s; s = s->next)
		if (!strcmp(s->key, key)) {
			free(key);
			return s->ok;
		}
	s = xmalloc(sizeof *s);
	s->key = key;
	s->ok = elf_class(key + 1) == cls;
	s->next = g_seen[h];
	g_seen[h] = s;
	return s->ok;
}

// $ORIGIN and $LIB the way ld.so fills them in
static int search_path(const char *root, const char *list, const char *origin, const char *name, int cls)
{
	char *copy = xstrdup(list), *save, *t;
	int found = 0;

	for (t = strtok_r(copy, ":", &save); t && !found; t = strtok_r(NULL, ":", &save)) {
		char *dir = xstrdup(t), *at;
		const char *subs[][2] = { { "${ORIGIN}", origin }, { "$ORIGIN", origin },
					  { "${LIB}", cls == ELFCLASS64 ? "lib64" : "lib" },
					  { "$LIB", cls == ELFCLASS64 ? "lib64" : "lib" } };

		for (size_t k = 0; k < sizeof subs / sizeof *subs; k++)
			while ((at = strstr(dir, subs[k][0]))) {
				char *n = xasprintf("%.*s%s%s", (int)(at - dir), dir, subs[k][1], at + strlen(subs[k][0]));

				free(dir);
				dir = n;
			}
		found = dir[0] == '/' && lib_here(root, dir, name, cls);
		free(dir);
	}
	free(copy);
	return found;
}

static int resolves(const char *root, const struct dirs *d, const struct elf *e, const char *file, const char *name)
{
	char *origin = xasprintf("/%s", file), *slash = strrchr(origin, '/');
	const char *const def64[] = { "/lib64", "/usr/lib64" }, *const def32[] = { "/lib", "/usr/lib" };
	int found = 0;

	*slash = 0;
	if (strchr(name, '/')) {
		char *p = xasprintf("%s%s", root, name);

		found = elf_class(p) == e->cls;
		free(p);
	} else if (e->rpath && !e->runpath && search_path(root, e->rpath, origin, name, e->cls)) {
		found = 1;
	} else if (e->runpath && search_path(root, e->runpath, origin, name, e->cls)) {
		found = 1;
	} else {
		for (int i = 0; i < d->n && !found; i++)
			found = lib_here(root, d->v[i], name, e->cls);
		for (int i = 0; i < 2 && !found; i++)
			found = lib_here(root, e->cls == ELFCLASS64 ? def64[i] : def32[i], name, e->cls);
	}
	free(origin);
	return found;
}

static char **file_list(const char *root, const char *pkg, int *n)
{
	char *path = xasprintf("%s/var/lib/pkgtools/packages/%s", root, pkg), *line = NULL;
	char **v = NULL;
	size_t cap = 0;
	int in = 0;
	FILE *f = fopen(path, "r");

	*n = 0;
	free(path);
	if (!f)
		return NULL;
	while (getline(&line, &cap, f) > 0) {
		line[strcspn(line, "\n")] = 0;
		if (!in) {
			in = !strcmp(line, "FILE LIST:");
			continue;
		}
		if (!*line || line[strlen(line) - 1] == '/' || !strncmp(line, "install/", 8))
			continue;
		v = xrealloc(v, (*n + 1) * sizeof *v);
		v[(*n)++] = xstrdup(line);
	}
	free(line);
	fclose(f);
	return v;
}

int libscan(const char *root, char ***names)
{
	struct inst *in;
	struct dirs d = { 0 };
	int ni, nbroken = 0;
	const char *r = root ? root : "";

	*names = NULL;
	ni = installed_load(r, &in);
	ldconf(r, "/etc/ld.so.conf", &d, 0);
	for (int i = 0; i < ni && !ui_interrupted(); i++) {
		size_t bl = strlen(in[i].build);
		char **files, **missing = NULL;
		const char *first = NULL;
		int nf, nmiss = 0;

		if (bl < 4 || strcmp(in[i].build + bl - 4, "_SBo"))
			continue;
		ui_status("%s  looking at its libraries", in[i].name);
		files = file_list(r, in[i].full, &nf);
		for (int k = 0; k < nf; k++) {
			char *p = xasprintf("%s/%s", r, files[k]);
			struct stat st;
			struct elf e;

			if (lstat(p, &st) == 0 && S_ISREG(st.st_mode) && elf_read(p, &e) == 0) {
				for (int j = 0; j < e.nneeded; j++) {
					int dup = 0;

					if (resolves(r, &d, &e, files[k], e.needed[j]))
						continue;
					for (int q = 0; q < nmiss && !dup; q++)
						dup = !strcmp(missing[q], e.needed[j]);
					if (dup)
						continue;
					missing = xrealloc(missing, (nmiss + 1) * sizeof *missing);
					missing[nmiss++] = xstrdup(e.needed[j]);
					if (!first)
						first = files[k];
				}
				elf_free(&e);
			}
			free(p);
		}
		if (nmiss) {
			char *list = xstrdup(missing[0]);

			for (int q = 1; q < nmiss; q++) {
				char *t = xasprintf("%s %s", list, missing[q]);

				free(list);
				list = t;
			}
			ui_perm("    %-24s %smisses %s (/%s)%s", in[i].name, DIM, list, first, RST);
			*names = xrealloc(*names, (nbroken + 1) * sizeof **names);
			(*names)[nbroken++] = xstrdup(in[i].name);
			free(list);
		}
		for (int q = 0; q < nmiss; q++)
			free(missing[q]);
		free(missing);
		for (int k = 0; k < nf; k++)
			free(files[k]);
		free(files);
	}
	ui_clear();
	return nbroken;
}

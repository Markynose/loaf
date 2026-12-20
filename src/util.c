#include "loaf.h"

#include <errno.h>
#include <gcrypt.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

void die(const char *fmt, ...)
{
	va_list ap;

	ui_clear();
	fflush(stdout);
	fputs("loaf: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(1);
}

void *xmalloc(size_t n)
{
	void *p = malloc(n ? n : 1);

	if (!p)
		die("out of memory");
	return p;
}

void *xrealloc(void *p, size_t n)
{
	p = realloc(p, n ? n : 1);
	if (!p)
		die("out of memory");
	return p;
}

char *xstrdup(const char *s)
{
	char *p = strdup(s);

	if (!p)
		die("out of memory");
	return p;
}

char *xasprintf(const char *fmt, ...)
{
	va_list ap;
	char *s;
	int r;

	va_start(ap, fmt);
	r = vasprintf(&s, fmt, ap);
	va_end(ap);
	if (r < 0)
		die("out of memory");
	return s;
}

char *trim(char *s)
{
	char *e;

	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
		s++;
	e = s + strlen(s);
	while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n'))
		*--e = 0;
	return s;
}

int mkdirp(const char *path, mode_t mode)
{
	char *p = xstrdup(path), *s;

	for (s = p + 1; *s; s++) {
		if (*s != '/')
			continue;
		*s = 0;
		if (mkdir(p, mode) < 0 && errno != EEXIST) {
			free(p);
			return -1;
		}
		*s = '/';
	}
	if (mkdir(p, mode) < 0 && errno != EEXIST) {
		free(p);
		return -1;
	}
	free(p);
	return 0;
}

int mkparent(const char *path)
{
	char *p = xstrdup(path), *s = strrchr(p, '/');
	int r = 0;

	if (s && s != p) {
		*s = 0;
		r = mkdirp(p, 0755);
	}
	free(p);
	return r;
}

void crypto_init(void)
{
	static int inited;

	if (inited)
		return;
	if (!gcry_check_version(NULL))
		die("libgcrypt init failed");
	gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
	inited = 1;
}

int md5_file(const char *path, char out[33])
{
	unsigned char buf[65536], *d;
	gcry_md_hd_t h;
	size_t n;
	FILE *f;
	int i;

	crypto_init();
	if (!(f = fopen(path, "rb")))
		return -1;
	if (gcry_md_open(&h, GCRY_MD_MD5, 0)) {
		fclose(f);
		return -1;
	}
	while ((n = fread(buf, 1, sizeof buf, f)) > 0)
		gcry_md_write(h, buf, n);
	if (ferror(f)) {
		gcry_md_close(h);
		fclose(f);
		return -1;
	}
	fclose(f);
	d = gcry_md_read(h, GCRY_MD_MD5);
	for (i = 0; i < 16; i++)
		sprintf(out + i * 2, "%02x", d[i]);
	gcry_md_close(h);
	return 0;
}

long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

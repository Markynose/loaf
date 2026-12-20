#include "loaf.h"

#include <errno.h>
#include <fcntl.h>
#include <gpgme.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// no-autostart or gpg-agent moves in as root and never leaves. empty common.conf or
// a fresh home turns into keyboxd
static void write_if_missing(const char *home, const char *name, const char *text)
{
	char *p = xasprintf("%s/%s", home, name);
	int fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0600);

	if (fd >= 0) {
		if (write(fd, text, strlen(text)) < 0)
			die("cant write %s: %s", p, strerror(errno));
		close(fd);
	} else if (errno != EEXIST) {
		die("cant write %s: %s", p, strerror(errno));
	}
	free(p);
}

void gpg_init_home(const char *home)
{
	if (mkdirp(home, 0700) < 0)
		die("cant create %s (need root?)", home);
	chmod(home, 0700);
	write_if_missing(home, "gpg.conf", "no-autostart\nno-auto-check-trustdb\ntrust-model always\n");
	write_if_missing(home, "common.conf", "");
}

static gpgme_ctx_t ctx_new(const char *home)
{
	static int inited;
	gpgme_ctx_t ctx;
	gpgme_error_t e;

	if (!inited) {
		gpgme_check_version(NULL);
		inited = 1;
	}
	if ((e = gpgme_new(&ctx)))
		die("gpgme: %s", gpgme_strerror(e));
	gpgme_set_protocol(ctx, GPGME_PROTOCOL_OpenPGP);
	if ((e = gpgme_ctx_set_engine_info(ctx, GPGME_PROTOCOL_OpenPGP, NULL, home)))
		die("gpgme: %s", gpgme_strerror(e));
	return ctx;
}

int gpg_import(const char *home, const char *keyfile, char *fpr, size_t fl, char *uid, size_t ul, int *nkeys)
{
	gpgme_ctx_t ctx = ctx_new(home);
	gpgme_import_result_t res;
	gpgme_import_status_t im;
	gpgme_key_t key;
	gpgme_data_t d;
	int rc = -1;

	*nkeys = 0;
	if (gpgme_data_new_from_file(&d, keyfile, 1)) {
		gpgme_release(ctx);
		return -1;
	}
	if (!gpgme_op_import(ctx, d) && (res = gpgme_op_import_result(ctx))) {
		for (im = res->imports; im; im = im->next) {
			if (im->result || !im->fpr)
				continue;
			if (!*nkeys)
				snprintf(fpr, fl, "%s", im->fpr);
			++*nkeys;
		}
		if (*nkeys) {
			rc = 0;
			uid[0] = 0;
			if (!gpgme_get_key(ctx, fpr, &key, 0)) {
				if (key->uids && key->uids->uid)
					snprintf(uid, ul, "%s", key->uids->uid);
				if (key->subkeys && key->subkeys->fpr)
					snprintf(fpr, fl, "%s", key->subkeys->fpr);
				gpgme_key_unref(key);
			}
		}
	}
	gpgme_data_release(d);
	gpgme_release(ctx);
	return rc;
}

int gpg_verify(const char *home, const char *sig, const char *data, const char *pin, char *err, size_t el)
{
	gpgme_ctx_t ctx = ctx_new(home);
	gpgme_verify_result_t res;
	gpgme_signature_t s;
	gpgme_data_t ds, dd;
	gpgme_error_t e;
	int rc = 1;

	snprintf(err, el, "no signature");
	if (gpgme_data_new_from_file(&ds, sig, 1)) {
		snprintf(err, el, "cant read %s", sig);
		gpgme_release(ctx);
		return 1;
	}
	if (gpgme_data_new_from_file(&dd, data, 1)) {
		snprintf(err, el, "cant read %s", data);
		gpgme_data_release(ds);
		gpgme_release(ctx);
		return 1;
	}
	if ((e = gpgme_op_verify(ctx, ds, dd, NULL))) {
		snprintf(err, el, "%s", gpgme_strerror(e));
	} else if ((res = gpgme_op_verify_result(ctx))) {
		for (s = res->signatures; s && rc; s = s->next) {
			gpgme_key_t key;

			if (gpgme_err_code(s->status) != GPG_ERR_NO_ERROR) {
				snprintf(err, el, "%s", gpgme_strerror(s->status));
				continue;
			}
			if (!s->fpr || gpgme_get_key(ctx, s->fpr, &key, 0)) {
				snprintf(err, el, "signed by an unknown key");
				continue;
			}
			if (key->subkeys && key->subkeys->fpr && !strcasecmp(key->subkeys->fpr, pin))
				rc = 0;
			else
				snprintf(err, el, "signed by %s, not the pinned key",
					 key->subkeys && key->subkeys->fpr ? key->subkeys->fpr : s->fpr);
			gpgme_key_unref(key);
		}
	}
	gpgme_data_release(ds);
	gpgme_data_release(dd);
	gpgme_release(ctx);
	return rc;
}

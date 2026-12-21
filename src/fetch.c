#include "loaf.h"

#include <curl/curl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

static void start(CURLM *m, struct fetch *f)
{
	struct stat st;
	CURL *h = curl_easy_init();

	if (!h)
		die("curl init failed");
	f->part = xasprintf("%s.part", f->dest);
	if (mkparent(f->dest) < 0)
		die("cant create the directory for %s (need root?)", f->dest);
	if (!(f->fp = fopen(f->part, "wb")))
		die("cant write %s: %s", f->part, strerror(errno));
	f->err[0] = 0;
	f->got = f->total = f->rate = 0;

	curl_easy_setopt(h, CURLOPT_URL, f->url);
	curl_easy_setopt(h, CURLOPT_WRITEDATA, f->fp);
	curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 1L);
	curl_easy_setopt(h, CURLOPT_MAXREDIRS, 5L);
	curl_easy_setopt(h, CURLOPT_FAILONERROR, 1L);
	curl_easy_setopt(h, CURLOPT_USERAGENT, "loaf/" LOAF_VERSION);
	curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT, 15L);
	curl_easy_setopt(h, CURLOPT_LOW_SPEED_LIMIT, 1L);
	curl_easy_setopt(h, CURLOPT_LOW_SPEED_TIME, 60L);
	curl_easy_setopt(h, CURLOPT_ACCEPT_ENCODING, "");
	curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "http,https,ftp");
	curl_easy_setopt(h, CURLOPT_REDIR_PROTOCOLS_STR, "http,https,ftp");
	curl_easy_setopt(h, CURLOPT_FILETIME, 1L);
	curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
	curl_easy_setopt(h, CURLOPT_ERRORBUFFER, f->err);
	curl_easy_setopt(h, CURLOPT_PRIVATE, f);
	if (f->conditional && stat(f->dest, &st) == 0) {
		curl_easy_setopt(h, CURLOPT_TIMECONDITION, (long)CURL_TIMECOND_IFMODSINCE);
		curl_easy_setopt(h, CURLOPT_TIMEVALUE_LARGE, (curl_off_t)st.st_mtime);
	}
	f->h = h;
	curl_multi_add_handle(m, h);
}

static void drop(CURLM *m, struct fetch *f)
{
	curl_multi_remove_handle(m, f->h);
	curl_easy_cleanup(f->h);
	f->h = NULL;
}

static int transient(CURL *h, CURLcode rc)
{
	long code = 0;

	switch (rc) {
	case CURLE_COULDNT_RESOLVE_HOST:
	case CURLE_COULDNT_CONNECT:
	case CURLE_OPERATION_TIMEDOUT:
	case CURLE_RECV_ERROR:
	case CURLE_SEND_ERROR:
	case CURLE_GOT_NOTHING:
	case CURLE_PARTIAL_FILE:
		return 1;
	case CURLE_HTTP_RETURNED_ERROR:
		curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
		return code >= 500;
	default:
		return 0;
	}
}

static int finish(CURLM *m, struct fetch *f, CURLcode rc)
{
	curl_off_t ft = -1, got = 0;
	long unmet = 0;
	int werr, retry = rc != CURLE_OK && transient(f->h, rc) && ++f->tries < 3;

	curl_easy_getinfo(f->h, CURLINFO_CONDITION_UNMET, &unmet);
	curl_easy_getinfo(f->h, CURLINFO_FILETIME_T, &ft);
	curl_easy_getinfo(f->h, CURLINFO_SIZE_DOWNLOAD_T, &got);
	f->got = (double)got;
	werr = fclose(f->fp) != 0;
	f->fp = NULL;
	drop(m, f);

	if (retry && !werr) {
		unlink(f->part);
		free(f->part);
		start(m, f);
		return 1;
	}
	if (rc != CURLE_OK || werr) {
		if (werr)
			snprintf(f->err, sizeof f->err, "write failed: %s", strerror(errno));
		else if (!f->err[0])
			snprintf(f->err, sizeof f->err, "%s", curl_easy_strerror(rc));
		f->status = FETCH_FAIL;
		unlink(f->part);
	} else if (unmet) {
		f->status = FETCH_UNCHANGED;
		unlink(f->part);
	} else {
		f->status = FETCH_OK;
		if (ft >= 0) {
			struct timeval tv[2] = { { (time_t)ft, 0 }, { (time_t)ft, 0 } };
			utimes(f->part, tv);
		}
	}
	return 0;
}

static void poll_sizes(struct fetch *f)
{
	curl_off_t got = 0, total = -1, rate = 0;

	curl_easy_getinfo(f->h, CURLINFO_SIZE_DOWNLOAD_T, &got);
	curl_easy_getinfo(f->h, CURLINFO_CONTENT_LENGTH_DOWNLOAD_T, &total);
	curl_easy_getinfo(f->h, CURLINFO_SPEED_DOWNLOAD_T, &rate);
	f->got = (double)got;
	f->total = (double)total;
	f->rate = (double)rate;
}

// too long: cut the middle, the end is the part that tells a .txz from its .asc
static const char *fit(const char *label, int w)
{
	static char buf[4][128];
	static int i;
	int len = (int)strlen(label), tail;
	char *b = buf[i++ % 4];

	if (len <= w || w < 12 || w >= (int)sizeof *buf)
		return label;
	tail = w / 2;
	snprintf(b, sizeof *buf, "%.*s..%s", w - tail - 2, label, label + len - tail);
	return b;
}

static void show_done(struct fetch *f, int nw)
{
	f->shown = 1;
	if (f->status == FETCH_OK)
		ui_perm("  + %-*s %7s", nw, fit(f->label, nw), ui_size(f->got));
	else if (f->status == FETCH_FAIL && !f->optional)
		ui_perm("  %s!%s %-*s %s%s%s", RED, RST, nw, fit(f->label, nw), RED, f->err, RST);
}

int fetch_run(struct fetch *f, int n, int par)
{
	static int inited;
	int next = 0, active = 0, failed = 0, nw = 8, bw, i, running, q;
	long last = 0;
	CURLMsg *msg;
	CURLM *m;

	if (!inited) {
		if (curl_global_init(CURL_GLOBAL_DEFAULT))
			die("curl init failed");
		inited = 1;
	}
	if (!(m = curl_multi_init()))
		die("curl init failed");
	for (i = 0; i < n; i++) {
		f[i].status = FETCH_PENDING;
		f[i].shown = 0;
		f[i].tries = 0;
		f[i].h = NULL;
		if ((int)strlen(f[i].label) > nw)
			nw = (int)strlen(f[i].label);
	}
	nw = ui_clamp(nw, 8, 34);
	bw = ui_clamp(ui_cols - nw - 38, 6, 40);

	while (next < n || active) {
		int finished = 0;
		long now;

		while (active < par && next < n) {
			start(m, &f[next++]);
			active++;
		}
		curl_multi_perform(m, &running);
		while ((msg = curl_multi_info_read(m, &q))) {
			struct fetch *x;

			if (msg->msg != CURLMSG_DONE)
				continue;
			curl_easy_getinfo(msg->easy_handle, CURLINFO_PRIVATE, (char **)&x);
			if (finish(m, x, msg->data.result))
				continue;
			failed += x->status == FETCH_FAIL && !x->optional;
			active--;
			finished = 1;
		}

		now = now_ms();
		if (finished || now - last >= 60) {
			double got = 0, frac = 0, rate = 0;
			int ndone = 0;

			last = now;
			ui_fb();
			for (i = 0; i < n; i++) {
				if (f[i].status != FETCH_PENDING && !f[i].shown)
					show_done(&f[i], nw);
				if (f[i].status != FETCH_PENDING) {
					got += f[i].got;
					frac += 1;
					ndone++;
				}
			}
			for (i = 0; i < n; i++) {
				struct fetch *x = &f[i];

				if (!x->h)
					continue;
				poll_sizes(x);
				got += x->got;
				rate += x->rate;
				if (x->total > 0) {
					frac += x->got / x->total;
					ui_live("  %c %-*s %s %7s/%-7s %7s/s", ui_spin(), nw, fit(x->label, nw),
						ui_bar(x->got / x->total, bw), ui_size(x->got), ui_size(x->total),
						ui_size(x->rate));
				} else {
					ui_live("  %c %-*s %s %7s/%-7s %7s/s", ui_spin(), nw, fit(x->label, nw),
						ui_bar(-1, bw), ui_size(x->got), "?", ui_size(x->rate));
				}
			}
			if (ndone < n)
				ui_live("    %s%-*s%s %s %7s %7s/s  %d/%d", BOLD, nw, "total", RST,
					ui_bar(frac / n, bw), ui_size(got), ui_size(rate), ndone, n);
			ui_fe();
		}

		if (ui_interrupted()) {
			for (i = 0; i < n; i++) {
				fetch_discard(&f[i]);
				if (!f[i].h)
					continue;
				fclose(f[i].fp);
				drop(m, &f[i]);
				unlink(f[i].part);
				f[i].status = FETCH_FAIL;
			}
			curl_multi_cleanup(m);
			return -1;
		}
		if (active)
			curl_multi_poll(m, NULL, 0, 50, NULL);
	}
	curl_multi_cleanup(m);
	return failed;
}

char *fetch_result(struct fetch *f)
{
	return f->status == FETCH_OK ? f->part : f->dest;
}

void fetch_commit(struct fetch *f)
{
	if (f->status != FETCH_OK)
		return;
	if (rename(f->part, f->dest) < 0)
		die("cant move %s into place: %s", f->part, strerror(errno));
	f->status = FETCH_UNCHANGED;
}

void fetch_discard(struct fetch *f)
{
	if (f->status == FETCH_OK) {
		unlink(f->part);
		f->status = FETCH_FAIL;
	}
}

#include "loaf.h"

#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

int ui_tty, ui_cols = 80;

static volatile sig_atomic_t g_int;
static int g_drawn, g_inframe, g_hidden, g_tio_saved;
static struct termios g_tio;

const char *ui_sty(const char *code) { return ui_tty ? code : ""; }

static void on_int(int s) { (void)s; g_int = 1; }

int ui_interrupted(void) { return g_int; }

static void restore(void)
{
	if (g_hidden) {
		fputs("\033[?2026l\033[0m\033[?25h", stdout);
		fflush(stdout);
	}
	if (g_tio_saved)
		tcsetattr(0, TCSANOW, &g_tio);
}

void ui_init(int animated)
{
	struct winsize ws;
	struct sigaction sa;

	ui_tty = isatty(1);
	if (ui_tty && ioctl(1, TIOCGWINSZ, &ws) == 0 && ws.ws_col)
		ui_cols = ws.ws_col;
	if (!animated)
		return;

	memset(&sa, 0, sizeof sa);
	sa.sa_handler = on_int;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	// background jobs get SIGTTOU for touching the terminal
	if (ui_tty && isatty(0) && tcgetpgrp(0) == getpgrp() && tcgetattr(0, &g_tio) == 0) {
		struct termios t = g_tio;

		g_tio_saved = 1;
		t.c_lflag &= ~(ECHO | ECHOCTL);
		tcsetattr(0, TCSANOW, &t);
	}
	atexit(restore);
	if (ui_tty) {
		fputs("\033[?25l", stdout);
		g_hidden = 1;
	}
}

void ui_fb(void)
{
	g_inframe = 1;
	if (!ui_tty)
		return;
	fputs("\033[?2026h\r", stdout);
	if (g_drawn)
		printf("\033[%dA", g_drawn);
	g_drawn = 0;
}

void ui_fe(void)
{
	g_inframe = 0;
	if (ui_tty)
		fputs("\033[J\033[?2026l", stdout);
	fflush(stdout);
}

static void vline(const char *fmt, va_list ap)
{
	vprintf(fmt, ap);
	fputs(ui_tty ? "\033[K\n" : "\n", stdout);
}

void ui_perm(const char *fmt, ...)
{
	int wrap = !g_inframe && g_drawn;
	va_list ap;

	if (wrap)
		ui_fb();
	va_start(ap, fmt);
	vline(fmt, ap);
	va_end(ap);
	if (wrap)
		ui_fe();
	if (!ui_tty)
		fflush(stdout);
}

void ui_live(const char *fmt, ...)
{
	va_list ap;

	if (!ui_tty)
		return;
	va_start(ap, fmt);
	vline(fmt, ap);
	va_end(ap);
	g_drawn++;
}

void ui_clear(void)
{
	if (g_drawn) {
		ui_fb();
		ui_fe();
	}
}

static char g_tlabel[32];
static int g_tdone, g_ttotal;

void ui_total(const char *label, int done, int total)
{
	snprintf(g_tlabel, sizeof g_tlabel, "%s", label ? label : "");
	g_tdone = done;
	g_ttotal = total;
}

void ui_status(const char *fmt, ...)
{
	char buf[512];
	va_list ap;

	if (!ui_tty)
		return;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof buf, fmt, ap);
	va_end(ap);
	ui_fb();
	ui_live("  %c %.*s", ui_spin(), ui_cols - 5, buf);
	if (g_ttotal > 1)
		ui_live("    %s%-12s%s %s %d/%d", BOLD, g_tlabel, RST, ui_bar((double)g_tdone / g_ttotal,
			ui_clamp(ui_cols - 32, 6, 40)), g_tdone, g_ttotal);
	ui_fe();
}

char ui_spin(void) { return "|/-\\"[(now_ms() / 100) % 4]; }

int ui_clamp(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }

const char *ui_bar(double f, int w)
{
	static char buf[4][256];
	static int k;
	char *o = buf[k = (k + 1) & 3], *p = o;
	int i = 0;

	w = ui_clamp(w, 4, 200);
	*p++ = '[';
	if (f < 0) {
		int span = w - 3, pos = (int)((now_ms() / 60) % (2 * span));

		if (pos > span)
			pos = 2 * span - pos;
		for (; i < w; i++)
			*p++ = i >= pos && i < pos + 3 ? "<=>"[i - pos] : ' ';
	} else {
		int full;

		if (f > 1)
			f = 1;
		full = (int)(f * w);
		for (; i < full; i++)
			*p++ = '=';
		if (i < w && f > 0)
			*p++ = '>', i++;
		for (; i < w; i++)
			*p++ = ' ';
	}
	*p++ = ']';
	*p = 0;
	return o;
}

const char *ui_size(double b)
{
	static char buf[4][24];
	static int k;
	char *o = buf[k = (k + 1) & 3];

	if (b < 1024)
		snprintf(o, 24, "%.0fB", b);
	else if (b < 1024.0 * 1024)
		snprintf(o, 24, "%.0fK", b / 1024);
	else if (b < 1024.0 * 1024 * 1024)
		snprintf(o, 24, "%.1fM", b / (1024 * 1024));
	else
		snprintf(o, 24, "%.2fG", b / (1024.0 * 1024 * 1024));
	return o;
}

int ui_ask(const char *prompt, char *buf, size_t size)
{
	int fd = open("/dev/tty", O_RDWR | O_CLOEXEC), on = 0;
	struct termios t, old;
	size_t n = 0;
	ssize_t r;
	char ch;

	if (fd < 0)
		die("no terminal to ask \"%s\" on, use -y", prompt);
	ui_clear();
	fflush(stdout);
	if (tcgetattr(fd, &old) == 0) {
		t = old;
		t.c_lflag |= ECHO | ICANON;
		tcsetattr(fd, TCSANOW, &t);
		on = 1;
	}
	// a paste already said no to a key once, it doesnt get to say yes
	tcflush(fd, TCIFLUSH);
	dprintf(fd, "  %s ", prompt);
	while ((r = read(fd, &ch, 1)) == 1 && ch != '\n')
		if (n < size - 1)
			buf[n++] = ch;
	buf[n] = 0;
	if (on)
		tcsetattr(fd, TCSANOW, &old);
	close(fd);
	return g_int || r < 0 ? -1 : (int)n;
}

int ui_confirm(const char *q, int def)
{
	char buf[16], *prompt = xasprintf("%s %s", q, def ? "[Y/n]" : "[y/N]");
	int n = ui_ask(prompt, buf, sizeof buf);

	free(prompt);
	if (n < 0)
		return 0;
	if (!n)
		return def;
	return (buf[0] == 'y' || buf[0] == 'Y') && (n == 1 || !strcasecmp(buf, "yes"));
}

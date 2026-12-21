PREFIX  ?= /usr
SYSCONF ?= /etc
LIBS     = libcurl gpgme sqlite3 libgcrypt libarchive

VERSION  = $(shell sed -n 's/^\#define LOAF_VERSION "\(.*\)"/\1/p' src/loaf.h)

CFLAGS  ?= -O2 -g -Wall -Wextra
override CFLAGS += -std=c11 $(shell pkg-config --cflags $(LIBS))
LDLIBS  += $(shell pkg-config --libs $(LIBS))

SRC = $(wildcard src/*.c)
OBJ = $(SRC:.c=.o)

loaf: $(OBJ)
	$(CC) $(LDFLAGS) -o $@ $(OBJ) $(LDLIBS)

$(OBJ): src/loaf.h

install: loaf
	install -Dm755 loaf $(DESTDIR)$(PREFIX)/bin/loaf
	install -Dm644 etc/loaf.conf $(DESTDIR)$(SYSCONF)/loaf/loaf.conf.new
	install -Dm644 completions/loaf.bash $(DESTDIR)$(PREFIX)/share/bash-completion/completions/loaf
	install -Dm644 completions/_loaf $(DESTDIR)$(PREFIX)/share/zsh/site-functions/_loaf

dist:
	git archive --prefix=loaf-$(VERSION)/ -o loaf-$(VERSION).tar.gz HEAD
	cp loaf-$(VERSION).tar.gz packaging/

clean:
	rm -f loaf $(OBJ) loaf-*.tar.gz packaging/loaf-*.tar.gz

.PHONY: install dist clean

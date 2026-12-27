CC ?= gcc
CFLAGS ?= -O2 -g -Wall -Wextra -std=gnu11 -Iinclude
PKG_CFLAGS := $(shell pkg-config --cflags libpcre2-8 libmicrohttpd jansson libcurl 2>/dev/null)
PKG_LIBS := $(shell pkg-config --libs libpcre2-8 libmicrohttpd jansson libcurl 2>/dev/null)
ifeq ($(PKG_LIBS),)
PKG_LIBS := -lpcre2-8 -lmicrohttpd -ljansson -lcurl
endif
LIBS := $(PKG_LIBS) -lcrypto -lm -lpthread

SRC := src/common.c src/suid.c src/pdl.c src/condexpr.c src/store.c src/eval.c src/rest.c src/cli.c
OBJ := $(SRC:.c=.o)

.PHONY: all clean test install

all: speedle-pms speedle-ads spctl

%.o: %.c include/speedle.h
	$(CC) $(CFLAGS) $(PKG_CFLAGS) -c $< -o $@

speedle-pms: $(OBJ) cmd/speedle-pms.o
	$(CC) $(CFLAGS) -o $@ $^ $(LIBS)

speedle-ads: $(OBJ) cmd/speedle-ads.o
	$(CC) $(CFLAGS) -o $@ $^ $(LIBS)

spctl: $(OBJ) cmd/spctl.o
	$(CC) $(CFLAGS) -o $@ $^ $(LIBS)

cmd/%.o: cmd/%.c include/speedle.h
	$(CC) $(CFLAGS) $(PKG_CFLAGS) -c $< -o $@

tests/test_main.o: tests/test_main.c include/speedle.h
	$(CC) $(CFLAGS) $(PKG_CFLAGS) -c $< -o $@

speedle-unit-tests: $(OBJ) tests/test_main.o
	$(CC) $(CFLAGS) -o $@ $^ $(LIBS)

test: all speedle-unit-tests
	./speedle-unit-tests

install: all
	mkdir -p $(DESTDIR)$(GOPATH)/bin
	cp speedle-pms speedle-ads spctl $(DESTDIR)$(GOPATH)/bin/

clean:
	rm -f $(OBJ) cmd/*.o tests/*.o speedle-pms speedle-ads spctl speedle-unit-tests

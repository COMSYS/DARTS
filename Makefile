# DARTS library, tools, client, server and self-tests, linked against the
# in-tree wolfSSL build (see README.md for its configure flags).

WOLFSSL_DIR ?= $(abspath depends/wolfssl)
WOLFSSL_LIB := $(WOLFSSL_DIR)/src/.libs

D := darts

# gnu11, not c11: glibc hides strdup, strtok_r etc. under strict ANSI.
CFLAGS  += -std=gnu11 -Wall -Wextra -Wshadow -O2 -g -I$(WOLFSSL_DIR) -I$(D)
LDFLAGS += -L$(WOLFSSL_LIB) -Wl,-rpath,$(WOLFSSL_LIB)
LDLIBS  += -lwolfssl

COMMON_OBJ := $(addprefix $(D)/,darts_wire.o darts_sign.o)

CLIENT_OBJ := $(addprefix $(D)/,darts_anchor.o darts_resolve.o darts_tls.o \
              darts_fetch.o darts_decide.o darts_metrics.o darts_suite.o)

RESOLV_LIB := -lresolv -lpthread

BINS := $(addprefix $(D)/,genzone checkzone darts_test dartsc anchord \
        darts_server darts_client)

all: $(BINS)

# macOS: wolfSSL is not installed, so point its install_name at the rpath.
ifeq ($(shell uname),Darwin)
define fix_install_name
	@old=$$(otool -L $@ | awk '/libwolfssl/ {print $$1; exit}'); \
	if [ -n "$$old" ] && [ "$${old#@rpath}" = "$$old" ]; then \
		install_name_tool -change "$$old" \
			"@rpath/$$(basename $$old)" $@; \
	fi
endef
else
define fix_install_name
endef
endif

$(D)/genzone: $(D)/genzone.o $(COMMON_OBJ)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)
	$(fix_install_name)

$(D)/checkzone: $(D)/checkzone.o $(COMMON_OBJ)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)
	$(fix_install_name)

$(D)/darts_test: $(D)/darts_test.o $(COMMON_OBJ) $(D)/darts_anchor.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)
	$(fix_install_name)

$(D)/dartsc: $(D)/dartsc.o $(COMMON_OBJ) $(CLIENT_OBJ)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS) $(RESOLV_LIB)
	$(fix_install_name)

$(D)/anchord: $(D)/anchord.o $(D)/darts_tls.o $(D)/darts_metrics.o \
              $(D)/darts_wire.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)
	$(fix_install_name)

$(D)/darts_server: $(D)/darts_server.o $(D)/darts_tls.o $(D)/darts_suite.o \
                   $(D)/darts_metrics.o $(D)/darts_wire.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS) -lpthread
	$(fix_install_name)

$(D)/darts_client: $(D)/darts_client.o $(COMMON_OBJ) $(CLIENT_OBJ) \
                   $(D)/darts_suite.o $(D)/darts_marker.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS) $(RESOLV_LIB)
	$(fix_install_name)

# Every object depends on every header, so a header change rebuilds all.
HEADERS := $(wildcard $(D)/*.h)

$(D)/%.o: $(D)/%.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $<

check: $(D)/darts_test
	./$(D)/darts_test

format:
	clang-format -i $(D)/*.c $(D)/*.h eval/*.c

clean:
	rm -f $(BINS) $(D)/*.o

.PHONY: all check format clean

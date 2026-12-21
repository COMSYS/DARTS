# Evaluation tools and targets for the measurement scripts.  Every target
# builds the DARTS binaries in ../darts first.

WOLFSSL_DIR ?= $(abspath ../depends/wolfssl)
WOLFSSL_LIB := $(WOLFSSL_DIR)/src/.libs
DARTS       := ../darts

CFLAGS  += -std=gnu11 -Wall -Wextra -Wshadow -O2 -g -I$(WOLFSSL_DIR) \
           -I$(DARTS)
LDFLAGS += -L$(WOLFSSL_LIB) -Wl,-rpath,$(WOLFSSL_LIB)
LDLIBS  += -lwolfssl

# Generated zone, keys and server configurations.
OUT      ?= out
# Extra run.sh arguments, e.g. RUN_ARGS="--n 10".
RUN_ARGS ?=

BINS := darts_run rogued

all: darts $(BINS)

# Same install_name rewrite as in the top-level Makefile.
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

darts:
	$(MAKE) -C ..

# No wolfSSL, so it runs on any host.
darts_run: darts_run.o
	$(CC) -o $@ $^

rogued: rogued.o $(DARTS)/darts_wire.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)
	$(fix_install_name)

# Built by the top-level Makefile, never here.
$(DARTS)/darts_wire.o: darts ;

%.o: %.c $(wildcard $(DARTS)/*.h)
	$(CC) $(CFLAGS) -c -o $@ $<

pki:
	pki/mkpki.sh pki

zone: all
	./mkzone.sh $(OUT)

servers-start: all
	OUT=$(OUT) ./servers.sh start

servers-stop:
	OUT=$(OUT) ./servers.sh stop

run: all
	./run.sh $(RUN_ARGS)

rogue: all
	./rogue.sh $(OUT)

zonescale: all
	./zonescale.sh $(OUT)

firstcontact: all
	./firstcontact.sh $(OUT)

clean:
	rm -f $(BINS) *.o

distclean: clean
	rm -rf $(OUT) keys

.PHONY: all darts pki zone servers-start servers-stop run rogue zonescale \
        firstcontact clean distclean

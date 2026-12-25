CC       ?= cc
CSTD     ?= -std=c11
WARN     := -Wall -Wextra -Werror -Wpedantic -Wshadow -Wformat=2 \
	-Wconversion -Wsign-conversion -Wcast-qual -Wundef -Wformat-security \
	-Wvla -Wstrict-prototypes -Wmissing-prototypes
CPPFLAGS := -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -D_DARWIN_C_SOURCE -Iinclude -DCL_CRYPTO_STUB=1
CFLAGS   := $(CSTD) $(WARN) -O2 -g -fno-common -fno-strict-overflow \
	-fstack-protector-strong -D_FORTIFY_SOURCE=2

ifeq ($(SANITIZE),1)
CFLAGS   := $(filter-out -D_FORTIFY_SOURCE=2,$(CFLAGS))
CFLAGS   += -fsanitize=address,undefined -fno-omit-frame-pointer
LDFLAGS  += -fsanitize=address,undefined
endif

BUILD_DIR := build
BIN_DIR   := bin
PREFIX    ?= /usr/local
DESTDIR   ?=
VERSION   := $(shell cat VERSION)
CPPFLAGS += -DCYBERLOGIC_VERSION=\"$(VERSION)\"
INSTALL_BIN_DIR := $(DESTDIR)$(PREFIX)/bin
INSTALL_MAN_DIR := $(DESTDIR)$(PREFIX)/share/man
INSTALL_DOC_DIR := $(DESTDIR)$(PREFIX)/share/doc/cyberlogic

CORE_SRCS := src/sha256.c src/term.c src/checker.c src/prover.c src/sign_ipc.c src/time_service.c src/time_wire.c src/envelope.c src/net_bloom.c src/tools/smt_lib2.c
CORE_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(CORE_SRCS))

BINS := $(BIN_DIR)/cyberlogicd $(BIN_DIR)/cyberlogic-signer $(BIN_DIR)/cyberlogic-time $(BIN_DIR)/test_core $(BIN_DIR)/test_time $(BIN_DIR)/test_time_wire $(BIN_DIR)/test_envelope

.PHONY: all test clean dirs man-check docs-check install uninstall dist

all: dirs $(BINS)

dirs:
	@mkdir -p $(BUILD_DIR)/tools $(BIN_DIR)

$(BUILD_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/tests_core.o: tests/test_core.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BIN_DIR)/cyberlogicd: $(CORE_OBJS) $(BUILD_DIR)/net_daemon.o | dirs
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

$(BIN_DIR)/cyberlogic-signer: $(CORE_OBJS) $(BUILD_DIR)/sign_daemon.o | dirs
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

$(BUILD_DIR)/time_daemon.o: src/time_daemon.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BIN_DIR)/cyberlogic-time: $(CORE_OBJS) $(BUILD_DIR)/time_daemon.o | dirs
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

$(BIN_DIR)/test_core: $(CORE_OBJS) $(BUILD_DIR)/tests_core.o | dirs
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

$(BUILD_DIR)/tests_time.o: tests/test_time.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BIN_DIR)/test_time: $(CORE_OBJS) $(BUILD_DIR)/tests_time.o | dirs
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

$(BUILD_DIR)/tests_time_wire.o: tests/test_time_wire.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BIN_DIR)/test_time_wire: $(CORE_OBJS) $(BUILD_DIR)/tests_time_wire.o | dirs
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS) -pthread

$(BUILD_DIR)/tests_envelope.o: tests/test_envelope.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BIN_DIR)/test_envelope: $(BUILD_DIR)/envelope.o $(BUILD_DIR)/tests_envelope.o | dirs
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

test: all
	./$(BIN_DIR)/test_core
	./$(BIN_DIR)/test_time
	./$(BIN_DIR)/test_time_wire
	./$(BIN_DIR)/test_envelope
	sh tests/run_time_agent.sh
	sh tests/run_3agents.sh

man-check:
	@command -v mandoc >/dev/null 2>&1 || { echo "mandoc is required for man-check" >&2; exit 1; }
	@set -e; for page in man/*.1 man/*.3; do mandoc -Tlint -W error "$$page"; done

docs-check:
	python3 tests/check_docs.py

install: all
	install -d -m 755 "$(INSTALL_BIN_DIR)" "$(INSTALL_MAN_DIR)/man1" \
		"$(INSTALL_MAN_DIR)/man3" "$(INSTALL_DOC_DIR)" "$(INSTALL_DOC_DIR)/docs"
	install -m 755 $(BIN_DIR)/cyberlogicd $(BIN_DIR)/cyberlogic-signer \
		$(BIN_DIR)/cyberlogic-time "$(INSTALL_BIN_DIR)/"
	install -m 644 man/*.1 "$(INSTALL_MAN_DIR)/man1/"
	install -m 644 man/*.3 "$(INSTALL_MAN_DIR)/man3/"
	install -m 644 README.md LICENSE VERSION CHANGELOG.md "$(INSTALL_DOC_DIR)/"
	install -m 644 docs/*.md "$(INSTALL_DOC_DIR)/docs/"

uninstall:
	rm -f "$(INSTALL_BIN_DIR)/cyberlogicd" "$(INSTALL_BIN_DIR)/cyberlogic-signer" \
		"$(INSTALL_BIN_DIR)/cyberlogic-time"
	rm -f "$(INSTALL_MAN_DIR)/man1/cyberlogicd.1" \
		"$(INSTALL_MAN_DIR)/man1/cyberlogic-time.1" \
		"$(INSTALL_MAN_DIR)/man1/cyberlogic-signer.1" \
		"$(INSTALL_MAN_DIR)/man3/cl_time_service.3"
	rm -f "$(INSTALL_DOC_DIR)/README.md" "$(INSTALL_DOC_DIR)/LICENSE" \
		"$(INSTALL_DOC_DIR)/VERSION" "$(INSTALL_DOC_DIR)/CHANGELOG.md"
	rm -f "$(INSTALL_DOC_DIR)/docs/"*.md
	-rmdir "$(INSTALL_DOC_DIR)/docs" "$(INSTALL_DOC_DIR)" 2>/dev/null

dist: clean
	@mkdir -p "$(BUILD_DIR)"
	git archive --format=tar --prefix="cyberlogic-$(VERSION)/" -o \
		"$(BUILD_DIR)/cyberlogic-$(VERSION).tar" HEAD
	gzip -n -f "$(BUILD_DIR)/cyberlogic-$(VERSION).tar"
	LC_ALL=C shasum -a 256 "$(BUILD_DIR)/cyberlogic-$(VERSION).tar.gz" > \
		"$(BUILD_DIR)/cyberlogic-$(VERSION).tar.gz.sha256"

clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)

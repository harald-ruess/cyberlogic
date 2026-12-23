CC       ?= cc
CSTD     ?= -std=c11
WARN     := -Wall -Wextra -Werror -Wpedantic -Wshadow -Wformat=2
CPPFLAGS := -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -D_DARWIN_C_SOURCE -Iinclude -DCL_CRYPTO_STUB=1
CFLAGS   := $(CSTD) $(WARN) -O2 -g

ifeq ($(SANITIZE),1)
CFLAGS   += -fsanitize=address,undefined -fno-omit-frame-pointer
LDFLAGS  += -fsanitize=address,undefined
endif

BUILD_DIR := build
BIN_DIR   := bin

CORE_SRCS := src/sha256.c src/term.c src/checker.c src/prover.c src/sign_ipc.c src/net_bloom.c src/tools/smt_lib2.c
CORE_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(CORE_SRCS))

BINS := $(BIN_DIR)/cyberlogicd $(BIN_DIR)/cyberlogic-signer $(BIN_DIR)/test_core

.PHONY: all test clean dirs

all: dirs $(BINS)

dirs:
	@mkdir -p $(BUILD_DIR)/tools $(BIN_DIR)

$(BUILD_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/tests_core.o: tests/test_core.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BIN_DIR)/cyberlogicd: $(CORE_OBJS) $(BUILD_DIR)/net_daemon.o
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

$(BIN_DIR)/cyberlogic-signer: $(CORE_OBJS) $(BUILD_DIR)/sign_daemon.o
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

$(BIN_DIR)/test_core: $(CORE_OBJS) $(BUILD_DIR)/tests_core.o
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

test: all
	./$(BIN_DIR)/test_core
	sh tests/run_3agents.sh

clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)

# Copied from font's Makefile, which was copied from model's. SUITE, PROJECT,
# the dependency, and the gates that are this library's (the constant-time
# plant, the oracle pins, the secret-idiom check) are the parts that changed.

SUITE := ghoti.io
PROJECT := security

BUILD ?= release
MAJOR_VERSION := 0
MINOR_VERSION := 0.0
VERSION_MINOR_ONLY := $(word 1,$(subst ., ,$(MINOR_VERSION)))
VERSION_PATCH_ONLY := $(or $(word 2,$(subst ., ,$(MINOR_VERSION))),0)
VERSION := $(MAJOR_VERSION).$(MINOR_VERSION)

# Names this build everywhere: the .pc file, the install directory, the soname
# and the symbol token. Defaults to the major version. Override for a build
# that wants its own identity: make BRANCH=-dev
BRANCH ?= -$(MAJOR_VERSION)

ifeq ($(BRANCH),-$(MAJOR_VERSION))
VERSION_STRING := $(VERSION)
else
VERSION_STRING := $(VERSION)$(BRANCH)
endif

# override: BRANCH may have come from the command line, and a command-line
# variable otherwise beats a plain assignment. Without it, `make BRANCH=-dev
# BUILD=debug` produced a debug build carrying the release token.
ifeq ($(BUILD),debug)
    override BRANCH := $(BRANCH)-debug
    override VERSION_STRING := $(VERSION_STRING)-debug
endif

# Decided here, before the platform rewrite below. `BUILD := linux/$(BUILD)`
# is a plain assignment, so a command-line BUILD=debug stays "debug" and an
# environment BUILD=debug becomes "linux/debug". Testing it up here is true
# in both cases. Release is -O2 because that is what ships, and the
# constant-time gate builds with these flags so it measures that level.
ifeq ($(BUILD),debug)
OPT_CFLAGS := -O0
else
OPT_CFLAGS := -O2
endif

BASE_NAME := lib$(SUITE)-$(PROJECT)$(BRANCH).so
LIBVER_SYMBOL := $(shell echo "ghotiio_$(PROJECT)$(BRANCH)" | sed 's/[.-]/_/g')
BASE_NAME_PREFIX := lib$(SUITE)-$(PROJECT)$(BRANCH)
SO_NAME := $(BASE_NAME).$(MAJOR_VERSION)
STATIC_TARGET := $(BASE_NAME_PREFIX).a
ENV_VARS :=

# Do not assign PKG_CONFIG_PATH. Make exports an inherited variable with
# whatever value the makefile last gave it, so overwriting it handed every
# sub-make a different path from the parent's.
PKG_CONFIG_PATH_ENV := $(PKG_CONFIG_PATH)

UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S), Linux)
	OS_NAME := Linux
	LIB_EXTENSION := so
	OS_SPECIFIC_CXX_FLAGS := -shared
	OS_SPECIFIC_LIBRARY_NAME_FLAG := -Wl,-soname,$(SO_NAME)
	TARGET := $(SO_NAME).$(MINOR_VERSION)
	EXE_EXTENSION :=
	PC_INSTALL_PATH := /usr/local/share/pkgconfig
	INCLUDE_INSTALL_PATH := /usr/local/include
	LIB_INSTALL_PATH := /usr/local/lib
	PC_INCLUDE_DIR := $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	PC_LIB_DIR := $(LIB_INSTALL_PATH)/$(SUITE)
	override BUILD := linux/$(BUILD)

else ifeq ($(UNAME_S), Darwin)
	OS_NAME := Mac
	LIB_EXTENSION := dylib
	OS_SPECIFIC_CXX_FLAGS := -shared
	OS_SPECIFIC_LIBRARY_NAME_FLAG := -Wl,-install_name,$(BASE_NAME_PREFIX).dylib
	TARGET := $(BASE_NAME_PREFIX).dylib
	EXE_EXTENSION :=
	PC_INSTALL_PATH := /usr/local/share/pkgconfig
	INCLUDE_INSTALL_PATH := /usr/local/include
	LIB_INSTALL_PATH := /usr/local/lib
	PC_INCLUDE_DIR := $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	PC_LIB_DIR := $(LIB_INSTALL_PATH)/$(SUITE)
	override BUILD := mac/$(BUILD)

# TODO(windows): the Windows branches in this file were adapted from font's.
# They have run once, on 2026-10-06: tools/xwin/certificate.sh with
# WITH_SECURITY=1 cross-builds the DLL and archive with them, under a shim
# that makes the container answer MINGW64_NT, and runs all 120 tests under
# wine. That imitates MSYS2 and wine is not Windows. Not run: GSEC_API's
# dllimport arm (the tests link the archive, so they take GSEC_STATIC),
# `make install` into /mingw64, and a real MSYS2. The entropy call itself is
# tools/xwin/run-security.sh's.
else ifeq ($(findstring MINGW32_NT,$(UNAME_S)),MINGW32_NT)
	OS_NAME := Windows
	LIB_EXTENSION := dll
	OS_SPECIFIC_CXX_FLAGS := -shared
	OS_SPECIFIC_LIBRARY_NAME_FLAG = -Wl,--out-implib,$(APP_DIR)/$(BASE_NAME_PREFIX).dll.a
	TARGET := $(BASE_NAME_PREFIX).dll
	EXE_EXTENSION := .exe
	PC_INSTALL_PATH := /mingw32/lib/pkgconfig
	INCLUDE_INSTALL_PATH := /mingw32/include
	LIB_INSTALL_PATH := /mingw32/lib
	BIN_INSTALL_PATH := /mingw32/bin
	PC_INCLUDE_DIR = $(shell cygpath -m $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH))
	PC_LIB_DIR = $(shell cygpath -m $(LIB_INSTALL_PATH)/$(SUITE))
	override BUILD := win32/$(BUILD)

else ifeq ($(findstring MINGW64_NT,$(UNAME_S)),MINGW64_NT)
	OS_NAME := Windows
	LIB_EXTENSION := dll
	OS_SPECIFIC_CXX_FLAGS := -shared
	OS_SPECIFIC_LIBRARY_NAME_FLAG = -Wl,--out-implib,$(APP_DIR)/$(BASE_NAME_PREFIX).dll.a
	TARGET := $(BASE_NAME_PREFIX).dll
	EXE_EXTENSION := .exe
	PC_INSTALL_PATH := /mingw64/lib/pkgconfig
	INCLUDE_INSTALL_PATH := /mingw64/include
	LIB_INSTALL_PATH := /mingw64/lib
	BIN_INSTALL_PATH := /mingw64/bin
	PC_INCLUDE_DIR = $(shell cygpath -m $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH))
	PC_LIB_DIR = $(shell cygpath -m $(LIB_INSTALL_PATH)/$(SUITE))
	override BUILD := win64/$(BUILD)

else
    $(error Unsupported OS: $(UNAME_S))
endif

ifdef PREFIX
INCLUDE_INSTALL_PATH := $(PREFIX)/include
LIB_INSTALL_PATH := $(PREFIX)/lib
BIN_INSTALL_PATH := $(PREFIX)/bin
PC_INSTALL_PATH := $(PREFIX)/share/pkgconfig
ifeq ($(OS_NAME), Windows)
PC_INCLUDE_DIR = $(shell cygpath -m $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH))
PC_LIB_DIR = $(shell cygpath -m $(LIB_INSTALL_PATH)/$(SUITE))
else
PC_INCLUDE_DIR := $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
PC_LIB_DIR := $(LIB_INSTALL_PATH)/$(SUITE)
endif
LDCONF_INSTALL_PATH :=
endif

PKG_CONFIG_LOOKUP_PATH := $(if $(PKG_CONFIG_PATH_ENV),$(PKG_CONFIG_PATH_ENV):)$(PC_INSTALL_PATH)

CXX := g++
CXXFLAGS := -pedantic-errors -Wall -Wextra -Werror -Wno-error=unused-function -Wfatal-errors -std=c++20 -O1 -g $(EXTRA_CXXFLAGS)
CC := cc
# -Wstrict-aliasing=1 and -fstrict-aliasing, named rather than inherited.
# -Wall sets the aliasing warning to level 3, which is silent on the probe
# check-aliasing compiles. An explicit level beats -Wall from either side.
# -fstrict-aliasing is off below -O2 unless named, so a debug or coverage
# tree would otherwise have the warning armed and the assumption off.
# The probe is a pointer parameter stored through a second variable: that
# shape is reported at level 1 and silent at 0, 2, and 3. Do not simplify it
# to `*(int *)&local`, which fires at every level from 1 up and certifies
# nothing. check-aliasing is the measurement.
BASE_CFLAGS := -pedantic-errors -Wall -Wextra -Werror -Wfloat-conversion -fstrict-aliasing -Wstrict-aliasing=1 -Wno-error=unused-function -Wfatal-errors -std=c17 $(OPT_CFLAGS) -g

# Hardening. A crypto library is worth the exploit-mitigation flags the
# distributions have compiled everything else with for a decade: a canary in
# every function with an array on its stack, a probe of each page of a large
# frame, a landing pad at every indirect branch's target (x86), and the C
# library's checked copies where the compiler can size the destination.
#
# They are probed rather than assumed, because this tree builds with GCC on
# Linux, clang on macOS and mingw on Windows, and none has all of them.
# `-U_FORTIFY_SOURCE` first because a distribution compiler may define it
# already, and a redefinition is a diagnostic. A sanitizer tree undefines it
# again: a checked copy goes around the interceptor that would have reported the
# overflow. check-harden reads all of this back.
#
# gsec_flag_ok answers with the flags it was given if this compiler takes them, and
# with nothing if not. It asks the way the library is compiled, because an
# easier question gets a yes that the build then takes back:
#   - with the library's own flags, -Werror among them. Clang takes
#     -fstack-clash-protection for macOS and Windows with only a warning that it
#     did nothing, and that warning would stop the build at its first object;
#   - on a source that includes a C library header. Only those read
#     _FORTIFY_SOURCE, and glibc warns of level 3 under a compiler older than
#     GCC 12, where the answer has to be no for level 2 to be asked about.
# --coverage is left out, since it would write its notes file beside /dev/null.
# The source shows its array to another function, or clang does without it.
# \043 is a number sign: make versions differ on how one is quoted here.
HARDEN_PROBE_CFLAGS := $(BASE_CFLAGS) $(filter-out --coverage -fprofile%,$(EXTRA_CFLAGS))
HARDEN_PROBE_SOURCE := \043include <string.h>\n\
void gsec_harden_seen(char * copy);\n\
void gsec_harden_probe(char * into, const char * from, size_t n);\n\
void gsec_harden_probe(char * into, const char * from, size_t n) {\n\
  char copy[1 << 18];\n  memcpy(copy, from, n);\n  gsec_harden_seen(copy);\n\
  memcpy(into, copy, n);\n}\n
gsec_flag_ok = $(shell printf '$(HARDEN_PROBE_SOURCE)' | \
	$(CC) $(HARDEN_PROBE_CFLAGS) $(1) -x c -c -o /dev/null - >/dev/null 2>&1 && printf '%s' '$(1)')
HARDEN_CFLAGS := $(call gsec_flag_ok,-fstack-protector-strong) \
	$(call gsec_flag_ok,-fstack-clash-protection) \
	$(call gsec_flag_ok,-fcf-protection=full)
# _FORTIFY_SOURCE does nothing at -O0, whatever asked for that (a debug build,
# coverage), and some C libraries warn of it there. A sanitizer checks the C
# library's calls itself, and knows them by their ordinary names.
ifneq ($(lastword $(filter -O%,$(HARDEN_PROBE_CFLAGS))),-O0)
ifeq ($(filter -fsanitize=%,$(HARDEN_PROBE_CFLAGS)),)
HARDEN_CFLAGS += $(or \
	$(call gsec_flag_ok,-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3), \
	$(call gsec_flag_ok,-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2))
endif
endif

CFLAGS := $(BASE_CFLAGS) $(HARDEN_CFLAGS) $(EXTRA_CFLAGS)
# A build that reserves x18, or keeps a shadow call stack in it, must not have
# it zeroed. GCC defines nothing that says so of either, so
# src/core/registers_a64.c is told.
ifneq ($(filter -ffixed-x18,$(CC) $(CFLAGS))$(findstring shadow-call-stack,$(CC) $(CFLAGS)),)
CFLAGS += -DGSEC_KEEP_X18
endif
ifeq ($(OS_NAME), Windows)
CFLAGS += -DGSEC_STATIC
CXXFLAGS += -DGSEC_STATIC
endif
# -fno-lto comes last, after the caller's flags. Under link-time optimization a
# compiler inlines field arithmetic into the public function's own frame, which
# no stack clear below that frame can reach, and rewrites code the
# constant-time gates judged one file at a time. An object without the
# compiler's intermediate code is opaque to an application's LTO, so what a
# program links is what the gates ran. check-lto holds this.
LIB_CFLAGS := $(CFLAGS) -fvisibility=hidden -DGSEC_BUILD $(EXTRA_CFLAGS) -fno-lto
LDFLAGS := -L /usr/lib -lstdc++ -lm $(EXTRA_LDFLAGS)
# System libraries the archive needs, named AFTER it on a link line. -lbcrypt is
# here and not in LDFLAGS because LDFLAGS precedes the archive on every link
# line, and a static import library is searched once, in order: bcrypt
# before the archive that references BCryptGenRandom resolves nothing. The
# first run of this Makefile's own Windows arm (tools/xwin/certificate.sh,
# 2026-10-06) failed to link every test for exactly that reason.
SYS_LIBS :=
ifeq ($(OS_NAME), Windows)
SYS_LIBS := -lbcrypt
endif
ifeq ($(OS_NAME), Linux)
# Full RELRO. Partial is what a bare link gives: the GOT stays writable for
# lazy binding, which is a write target in a process that holds keys.
HARDEN_LDFLAGS := -Wl,-z,relro,-z,now
LDFLAGS += $(HARDEN_LDFLAGS)
# The private stacks (src/core/private_stack.c) are freed by a thread key.
LDFLAGS += -pthread
endif
ifdef PREFIX
LDFLAGS += -Wl,-rpath,$(LIB_INSTALL_PATH)/$(SUITE)
ifeq ($(OS_NAME), Windows)
export PATH := $(BIN_INSTALL_PATH):$(PATH)
endif
endif

BUILD_DIR := ./build/$(BUILD)
OBJ_DIR := $(BUILD_DIR)/objects
FLAGS_STAMP := $(OBJ_DIR)/.flags
GEN_DIR := $(BUILD_DIR)/generated
APP_DIR := $(BUILD_DIR)/apps

ifeq ($(UNAME_S), Linux)
	LIB_CFLAGS += -fPIC
endif

INCLUDE := -I include/ -I $(GEN_DIR)/

DEPLESS_GOALS := docs docs-pdf clean fuzz-clean cloc help
ifeq ($(filter-out $(DEPLESS_GOALS),$(or $(MAKECMDGOALS),all)),)
SKIP_DEP_CHECK := 1
endif

# The name carries $(BRANCH). ghoti.io-cutil never matches the installed file.
CUTIL_PC ?= ghoti.io-cutil$(BRANCH)
CUTIL_CFLAGS := $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_LOOKUP_PATH) pkg-config --cflags $(CUTIL_PC) 2>/dev/null)
CUTIL_LIBS := $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_LOOKUP_PATH) pkg-config --libs $(CUTIL_PC) 2>/dev/null)
ifeq ($(strip $(CUTIL_CFLAGS)),)
ifndef SKIP_DEP_CHECK
$(error ghoti.io-cutil was not found by pkg-config. Install it - the suite's install.sh (https://github.com/Ghoti-io/suite) builds and installs every library in dependency order - and pass the same PREFIX here, or point PKG_CONFIG_PATH at the directory holding its .pc file. There is deliberately no sibling-checkout fallback.)
endif
endif
INCLUDE += $(CUTIL_CFLAGS)

SOURCES := $(shell find src -type f -name '*.c')
LIBOBJECTS := $(patsubst src/%.c,$(OBJ_DIR)/%.o,$(SOURCES))

TESTFLAGS := `PKG_CONFIG_PATH=$(PKG_CONFIG_LOOKUP_PATH) pkg-config --libs --cflags gtest`

# coverage clears this: --coverage links the gcov runtime, whose mangle_path
# check-symbols is right to reject in a shipping library.
TEST_GATES ?= check-symbols check-aliasing check-stamps check-secret check-harden \
	check-depfiles check-analyzer check-foundation check-ec-vectors check-ec-tables check-brainpool-params check-curve448-params check-lifetime-anchors check-ct check-ct-clang check-fuzz-ub check-sbox check-mirror check-sanitizer-build \
	check-stack-levels check-ct-O0 check-ct-portable check-ct-Os check-lto check-burn-depth \
	check-registers check-registers-asm check-stack-clear \
	check-private-stack check-static-wipe check-rsa-wipes

VALGRIND_FLAGS := --leak-check=full --show-leak-kinds=definite,indirect,possible --track-origins=yes --error-exitcode=1 --suppressions=tests/valgrind.supp

TEST_HELPER_SRC := $(wildcard tests/test_helpers.cpp)
TEST_HELPER_OBJ := $(patsubst tests/%.cpp,$(OBJ_DIR)/tests/%.o,$(TEST_HELPER_SRC))

# The archive, not the shared library: a static link resolves hidden symbols.
# --whole-archive because a constructor-registered object would otherwise be
# dropped. The archive is a normal prerequisite of every test, so a clean
# tree builds it; the .so is order-only because check-symbols wants it and
# the tests do not link it.
SECLIBRARY := -Wl,--whole-archive $(APP_DIR)/$(STATIC_TARGET) -Wl,--no-whole-archive $(CUTIL_LIBS) $(SYS_LIBS)

ifeq ($(OS_NAME), Windows)
TEST_LDFLAGS := -Wl,--wrap=__mingw_fprintf
else
TEST_LDFLAGS :=
endif

TEST_PAIRS := $(shell find tests -type f -name 'test_*.cpp' 2>/dev/null | sort | grep -v test_helpers | while read f; do \
	echo "$$f|$$(basename "$$f" .cpp | sed 's/test_/test/; s/^test\([a-z]\)/test\U\1/')"; done)
TEST_SOURCES := $(foreach pair,$(TEST_PAIRS),$(word 1,$(subst |, ,$(pair))))
TEST_NAMES := $(foreach pair,$(TEST_PAIRS),$(word 2,$(subst |, ,$(pair))))
TEST_EXECUTABLES := $(addprefix $(APP_DIR)/,$(addsuffix $(EXE_EXTENSION),$(TEST_NAMES)))

EXAMPLE_SOURCES := $(shell find examples -type f -name '*.c' 2>/dev/null)
EXAMPLES := $(patsubst examples/%.c,$(APP_DIR)/examples/%$(EXE_EXTENSION),$(EXAMPLE_SOURCES))

SECURITY_ROOT := $(CURDIR)
TEST_DATA := $(CURDIR)/tests/data

all: $(APP_DIR)/$(TARGET) $(APP_DIR)/$(STATIC_TARGET) ## Build shared + static libraries

TEST_DEPFILES := $(foreach pair,$(TEST_PAIRS),$(OBJ_DIR)/tests/$(basename $(notdir $(word 1,$(subst |, ,$(pair))))).d)
DEPFILES := $(LIBOBJECTS:.o=.d) $(TEST_HELPER_OBJ:.o=.d) $(TEST_DEPFILES)
-include $(DEPFILES)

LIBVER_GEN := $(GEN_DIR)/ghoti.io/$(PROJECT)/libver_gen.h

.PHONY: force-libver
force-libver:

$(LIBVER_GEN): force-libver
	@if [ -z "$(LIBVER_SYMBOL)" ]; then \
		printf "### LIBVER_SYMBOL is empty ###\n" >&2; \
		printf "Every exported symbol would lose its version namespace.\n" >&2; \
		exit 1; \
	fi
	@mkdir -p $(@D)
	@printf '%s\n' \
		'// Generated by the Makefile. Do not edit; it is rewritten on every build.' \
		'#ifndef GHOTI_IO_GSEC_LIBVER_GEN_H' \
		'#define GHOTI_IO_GSEC_LIBVER_GEN_H' \
		'' \
		'/** The symbol namespace for this build, from the Makefile'"'"'s BRANCH. */' \
		'#define GHOTIIO_SECURITY_NAME $(LIBVER_SYMBOL)' \
		'' \
		'/** Human-readable version of this build. */' \
		'#define GHOTIIO_SECURITY_VERSION "$(VERSION_STRING)"' \
		'' \
		'/** The same version as three integers. */' \
		'#define GHOTIIO_SECURITY_VERSION_MAJOR $(MAJOR_VERSION)' \
		'#define GHOTIIO_SECURITY_VERSION_MINOR $(VERSION_MINOR_ONLY)' \
		'#define GHOTIIO_SECURITY_VERSION_PATCH $(VERSION_PATCH_ONLY)' \
		'' \
		'#endif // GHOTI_IO_GSEC_LIBVER_GEN_H' > $@.tmp
	@if cmp -s $@.tmp $@; then rm -f $@.tmp; else mv $@.tmp $@; fi

$(OBJ_DIR)/%.o: src/%.c $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(LIB_CFLAGS) $(INCLUDE) -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(APP_DIR)/$(TARGET): $(LIBOBJECTS)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) -shared -o $@ $^ $(LDFLAGS) $(CUTIL_LIBS) $(SYS_LIBS) $(OS_SPECIFIC_LIBRARY_NAME_FLAG)
ifeq ($(OS_NAME), Linux)
	@ln -f -s $(TARGET) $(APP_DIR)/$(SO_NAME)
	@ln -f -s $(SO_NAME) $(APP_DIR)/$(BASE_NAME)
endif

$(APP_DIR)/$(STATIC_TARGET): $(LIBOBJECTS)
	@mkdir -p $(@D)
	@rm -f $@
	$(AR) rcs $@ $^

ifneq ($(TEST_HELPER_SRC),)
$(TEST_HELPER_OBJ): $(TEST_HELPER_SRC) $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDE) -c $< -MMD -MP -MF $(@:.o=.d) -o $@
endif

$(OBJ_DIR)/tests/%.o: tests/%.cpp $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDE) -Itests -DGSEC_TEST_DATA=\"$(TEST_DATA)\" -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(OBJ_DIR)/tests/%.o: tests/unit/%.cpp $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $(INCLUDE) -Itests -DGSEC_TEST_DATA=\"$(TEST_DATA)\" -c $< -MMD -MP -MF $(@:.o=.d) -o $@

# Built ahead of the tests, which link the archive. check-burn-depth-cross
# empties it on Windows: its probe build leaves a symbol for the test to define,
# which a DLL cannot.
TEST_AFTER ?= $(APP_DIR)/$(TARGET)

define test-executable-rule
TEST_OBJ_$1 := $(OBJ_DIR)/tests/$(basename $(notdir $1)).o

$(APP_DIR)/$2$(EXE_EXTENSION): $$(TEST_OBJ_$1) $(TEST_HELPER_OBJ) \
		$(APP_DIR)/$(STATIC_TARGET) | $(TEST_AFTER)
	@mkdir -p $$(@D)
	$(CXX) $(CXXFLAGS) -o $$@ $$(TEST_OBJ_$1) $(TEST_HELPER_OBJ) $(LDFLAGS) $(TEST_LDFLAGS) $(SECLIBRARY) $(CUTIL_LIBS) $(TESTFLAGS)
endef

$(foreach pair,$(TEST_PAIRS),\
	$(eval $(call test-executable-rule,$(word 1,$(subst |, ,$(pair))),$(word 2,$(subst |, ,$(pair))))))

$(APP_DIR)/examples/%$(EXE_EXTENSION): examples/%.c $(APP_DIR)/$(STATIC_TARGET) \
		$(FLAGS_STAMP) | $(APP_DIR)/$(TARGET) $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $< $(LDFLAGS) $(SECLIBRARY) $(CUTIL_LIBS)

.PHONY: clean cloc docs docs-pdf examples bench coverage check-symbols check-stamps check-aliasing check-sanitizer-build check-stack-levels check-ct-O0 check-ct-portable
.PHONY: check-ec-tables check-ec-vectors check-brainpool-params check-curve448-params check-lifetime-anchors check-container-lifetime check-secret check-foundation check-ct check-ct-clang check-fuzz-ub check-harden check-depfiles
.PHONY: check-ct-clang check-analyzer analyze check-sbox check-mirror check-lto check-burn-depth check-burn-depth-cross check-ct-Os check-registers check-rsa-wipes check-stack-clear check-registers-asm check-registers-cross check-cross-build
.PHONY: all install test test-quiet test-asan test-valgrind test-valgrind-quiet test-watch uninstall watch
.PHONY: all-debug install-debug test-debug test-valgrind-debug test-watch-debug uninstall-debug watch-debug
.PHONY: fuzz fuzz-clean fuzz-replay-aes
.PHONY: oracle-build oracle-version check-oracle check-oracle-aes

watch: ## Watch sources and rebuild
	@while true; do \
		make --no-print-directory all; \
		inotifywait -qr -e modify -e create -e delete -e move src include tests Makefile; \
		done

test-watch: ## Watch sources and rerun the tests
	@while true; do \
		make --no-print-directory test; \
		inotifywait -qr -e modify -e create -e delete -e move src include tests Makefile; \
		done

examples: $(APP_DIR)/$(TARGET) $(EXAMPLES) ## Build the examples

# For a person to read. The figures are this machine's, so nothing gates on
# them. BENCH_ARGS is the program's: a name filter, then `--rsa FILE` for a
# file holding n, e and d in hex, one per line.
BENCH_ARGS ?=
$(APP_DIR)/bench$(EXE_EXTENSION): bench/bench.c $(APP_DIR)/$(STATIC_TARGET) \
		$(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $< $(LDFLAGS) $(SECLIBRARY) $(CUTIL_LIBS)

bench: $(APP_DIR)/bench$(EXE_EXTENSION) ## Print how fast each primitive is here
	@LD_LIBRARY_PATH="$(TEST_LD_PATH)" $(APP_DIR)/bench$(EXE_EXTENSION) $(BENCH_ARGS)

TEST_LD_PATH := $(APP_DIR):$(LIB_INSTALL_PATH)/$(SUITE)

check-aliasing: ## Fail if -Wstrict-aliasing is not armed at level 1
	@mkdir -p $(BUILD_DIR)
	@printf 'int gsec_alias_probe(float * f);\nint gsec_alias_probe(float * f) { int * i = (int *)f; *i = 7; return *i; }\n' > $(BUILD_DIR)/alias_probe.c
	@printf 'int gsec_alias_clean(int * i);\nint gsec_alias_clean(int * i) { *i = 7; return *i; }\n' > $(BUILD_DIR)/alias_clean.c
	@probe=$$($(CC) $(CFLAGS) -Wno-error -c $(BUILD_DIR)/alias_probe.c -o $(BUILD_DIR)/alias_probe.o 2>&1); \
	ctl=$$($(CC) $(CFLAGS) -Wno-error -c $(BUILD_DIR)/alias_clean.c -o $(BUILD_DIR)/alias_clean.o 2>&1); ctlrc=$$?; \
	if [ $$ctlrc -ne 0 ]; then \
		printf 'check-aliasing: the control file did not compile, so this gate is measuring nothing:\n%s\n' "$$ctl" >&2; \
		exit 1; \
	fi; \
	if printf '%s' "$$ctl" | grep -q 'strict-aliasing'; then \
		printf 'check-aliasing: the control file drew a strict-aliasing diagnostic, so the probe proves nothing:\n%s\n' "$$ctl" >&2; \
		exit 1; \
	fi; \
	if printf '%s' "$$probe" | grep -q 'strict-aliasing'; then \
		printf 'check-aliasing: the planted violation is reported\n'; \
		exit 0; \
	fi; \
	qout=$$($(CC) -Q --help=warnings $(CFLAGS) 2>/dev/null); qrc=$$?; \
	level=$$(printf '%s' "$$qout" | awk '/-Wstrict-aliasing=</{print $$2}'); \
	if [ $$qrc -ne 0 ] || [ -z "$$level" ]; then \
		printf 'check-aliasing: no diagnostic, and %s reports no -Wstrict-aliasing level. That is a compiler which accepts the option and implements nothing.\n' "$(CC)" >&2; \
	elif [ "$$level" = 1 ]; then \
		printf 'check-aliasing: level 1 is set and the planted store still drew no diagnostic.\n' >&2; \
	else \
		printf 'check-aliasing: CFLAGS resolves to -Wstrict-aliasing=%s; only level 1 reports this probe.\n' "$$level" >&2; \
	fi; \
	exit 1

check-stamps: ## Fail if a compile rule names no flags stamp, or a stamp omits a variable
	@python3 tools/check-stamps.py

# The hardening flags, read back: a probe that stops matching, a flag lost from a
# variable, or one a tool took and did nothing with, all look like flags that
# worked. On Linux:
#
#   what to ask for   is what this compiler and C library can do, found out here
#                     and not taken from HARDEN_CFLAGS, which is what is being
#                     judged: a flag is asked for if, with the library's own
#                     flags, it is accepted and changes the code of one function;
#   the compiler      has to make different code of that function when the flag
#                     is turned off after LIB_CFLAGS, so it was on in them. The
#                     same flags twice have to make the same code;
#   the library       has to have RELRO and BIND_NOW, the canary's failure call,
#                     and a checked copy. The control is that function built with
#                     none of them, where each has to be found missing.
HARDEN_DIR := $(BUILD_DIR)/harden
check-harden: ## Fail if the library was not built and linked with the hardening flags
check-harden: $(APP_DIR)/$(TARGET)
	@if [ -n '$(call gsec_flag_ok,-fgsec-not-a-real-flag)' ]; then \
		printf 'check-harden: the probe accepted a flag that does not exist, so it certifies nothing\n' >&2; \
		exit 1; \
	fi
	@if [ -z '$(strip $(HARDEN_CFLAGS))' ]; then \
		printf 'check-harden: no hardening flag survived the probe on this platform\n' >&2; \
		exit 1; \
	fi
ifeq ($(OS_NAME), Linux)
	@fail() { printf '\033[0;31mcheck-harden: %s\033[0m\n' "$$*" >&2; exit 1; }; \
	command -v readelf >/dev/null 2>&1 || fail 'readelf is required'; \
	mkdir -p $(HARDEN_DIR) && printf '$(HARDEN_PROBE_SOURCE)' > $(HARDEN_DIR)/probe.c || exit 1; \
	base() { $(CC) $(HARDEN_PROBE_CFLAGS) "$$@" -g0 -S -o - $(HARDEN_DIR)/probe.c 2>/dev/null; }; \
	built() { $(CC) $(LIB_CFLAGS) "$$@" -g0 -S -o - $(HARDEN_DIR)/probe.c; }; \
	with=$$(built) && again=$$(built) || fail 'the probe did not compile with LIB_CFLAGS'; \
	[ "$$with" = "$$again" ] || fail 'the same flags made different code, so this certifies nothing'; \
	offs=; wanted='relro now'; \
	judge() { \
		off=$$1; mark=$$2; shift 2; \
		on=$$(base "$$@") && none=$$(base "$$off") && [ "$$on" != "$$none" ] || return 0; \
		offs="$$offs $$off"; wanted="$$wanted$$mark"; \
		without=$$(built "$$off") || fail "the probe did not compile with $$off"; \
		[ "$$with" != "$$without" ] || fail "$$off changes nothing, so what it turns off is not on in LIB_CFLAGS"; \
	}; \
	judge -fno-stack-protector ' canary' -fstack-protector-strong; \
	judge -fno-stack-clash-protection '' -fstack-clash-protection; \
	judge -fcf-protection=none '' -fcf-protection=full; \
	$(if $(filter -fsanitize=%,$(HARDEN_PROBE_CFLAGS)),,judge -U_FORTIFY_SOURCE ' checked-copies' \
		-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2;) \
	missing() { \
		dynamic=$$(readelf -dW "$$1") && segments=$$(readelf -lW "$$1") && \
			symbols=$$(readelf --dyn-syms -W "$$1") || { echo unreadable; return; }; \
		found=; \
		case $$segments in *GNU_RELRO*) found="$$found relro" ;; esac; \
		case $$dynamic in *BIND_NOW*) found="$$found now" ;; esac; \
		case $$symbols in *__stack_chk_fail*) found="$$found canary" ;; esac; \
		case $$symbols in *_chk@*|*"_chk "*) found="$$found checked-copies" ;; esac; \
		lacks=; \
		for property in $$wanted; do \
			case " $$found " in *" $$property "*) ;; *) lacks="$$lacks $$property" ;; esac; \
		done; \
		echo $$lacks; \
	}; \
	$(CC) $(LIB_CFLAGS) $$offs -shared -Wl,-z,norelro,-z,lazy \
		-o $(HARDEN_DIR)/control.so $(HARDEN_DIR)/probe.c || fail 'the control did not build'; \
	control=$$(missing $(HARDEN_DIR)/control.so); \
	[ "$$control" = "$$wanted" ] || \
		fail "built without any of it, the control was found missing only \"$$control\" of \"$$wanted\", so this certifies nothing"; \
	library=$$(missing $(APP_DIR)/$(TARGET)); \
	[ -z "$$library" ] || fail "$(TARGET) is missing: $$library"; \
	printf 'check-harden: the library has %s; each of%s changes the code\n' "$$wanted" "$$offs"
endif
	@printf 'check-harden: %s\n' '$(strip $(HARDEN_CFLAGS) $(HARDEN_LDFLAGS))'

# The fuzz flags must turn undefined behaviour into a failing run. They did
# not: UBSan's default is to print and continue, libFuzzer only fails on a
# crash, and a planted signed overflow in gsec_sha256_update printed its
# diagnostic while the run exited 0 after 270,975 inputs. Every campaign
# recorded up to 2026-09-28 was therefore incapable of failing on UB.
#
# One harness with the overflow in it, built with the flags the fuzzers use,
# and required to exit nonzero. A control harness without the overflow must
# exit 0, because a gate that fails for some other reason - a missing clang,
# a link error - is measuring nothing. So without clang++ this gate fails,
# except on Windows, where the toolchains that build this library need not
# carry it and it is reported as skipped.
FUZZ_CXX ?= clang++
ifeq ($(OS_NAME)$(shell which $(FUZZ_CXX) 2>/dev/null),Windows)
check-fuzz-ub: ## Fail unless the fuzz flags make undefined behaviour a failing run
	@printf 'check-fuzz-ub: skipped (no %s on this Windows host)\n' '$(FUZZ_CXX)'
else
check-fuzz-ub: ## Fail unless the fuzz flags make undefined behaviour a failing run
	@mkdir -p $(BUILD_DIR)/fuzzub
	@printf '#include <cstddef>\n#include <cstdint>\nextern "C" int LLVMFuzzerTestOneInput(const uint8_t * d, size_t n) {\n  static int v = 0x7ffffff0;\n  if (n > 0) { v += d[0] | 0x10; }\n  return v == 0 ? 0 : 0;\n}\n' > $(BUILD_DIR)/fuzzub/ub.cpp
	@printf '#include <cstddef>\n#include <cstdint>\nextern "C" int LLVMFuzzerTestOneInput(const uint8_t * d, size_t n) {\n  static unsigned v = 0u;\n  if (n > 0) { v += d[0]; }\n  return v == 0u ? 0 : 0;\n}\n' > $(BUILD_DIR)/fuzzub/clean.cpp
	@$(FUZZ_CXX) $(FUZZ_BIN_FLAGS) -std=c++20 -w -o $(BUILD_DIR)/fuzzub/ub \
		$(BUILD_DIR)/fuzzub/ub.cpp 2>/dev/null || { \
		printf 'check-fuzz-ub: the probe did not build, so this gate is measuring nothing\n' >&2; exit 1; }
	@$(FUZZ_CXX) $(FUZZ_BIN_FLAGS) -std=c++20 -w -o $(BUILD_DIR)/fuzzub/clean \
		$(BUILD_DIR)/fuzzub/clean.cpp 2>/dev/null || { \
		printf 'check-fuzz-ub: the control did not build, so this gate is measuring nothing\n' >&2; exit 1; }
	@rm -rf $(BUILD_DIR)/fuzzub/seed && mkdir -p $(BUILD_DIR)/fuzzub/seed
	@printf 'A' > $(BUILD_DIR)/fuzzub/seed/one
	@if ! $(BUILD_DIR)/fuzzub/clean $(BUILD_DIR)/fuzzub/seed -runs=0 \
			-print_final_stats=0 \
			-artifact_prefix=$(BUILD_DIR)/fuzzub/ >/dev/null 2>&1; then \
		printf 'check-fuzz-ub: the control run failed, so a nonzero status proves nothing\n' >&2; \
		exit 1; \
	fi
	@if $(BUILD_DIR)/fuzzub/ub $(BUILD_DIR)/fuzzub/seed -runs=0 \
			-print_final_stats=0 \
			-artifact_prefix=$(BUILD_DIR)/fuzzub/ >/dev/null 2>&1; then \
		printf 'check-fuzz-ub: a planted signed overflow ran to a zero exit. FUZZ_SAN needs -fno-sanitize-recover, or every campaign is unable to fail on UB.\n' >&2; \
		exit 1; \
	fi
	@printf 'check-fuzz-ub: planted undefined behaviour fails the run, and the control does not\n'
endif

check-secret: ## Fail if src/ calls memcmp, a userspace generator, or printf, or divides by q
	@python3 tools/check-secret.py

check-mirror: ## Fail if a P-384 or P-521 file is not its P-256 file renamed
	@python3 tools/check-mirror.py

check-sbox: ## Fail if the AES circuits are not what their generator writes
	@python3 tools/gen-aes-sbox.py --check

check-ec-vectors: ## Fail if the elliptic-curve edge vectors are not what their generator writes
	@python3 tools/gen-ec-vectors.py --check

check-ec-tables: ## Fail if the tables of multiples of G are not what their generator writes
	@python3 tools/gen-ec-tables.py --check

check-brainpool-params: ## Fail if the Brainpool constants are not what their generator writes
	@python3 tools/gen-brainpool.py --check

check-curve448-params: ## Fail if the edwards448 constants are not what their generator writes
	@python3 tools/gen-curve448.py --check

check-foundation: ## Fail if the registry, the manifest, or the oracle pins disagree
	@python3 tools/check_foundation.py

check-lifetime-anchors: ## Fail if a plant of a container safeguard is stale, or a harness starts one without them
	@python3 tools/oracle/lifetime.py --anchors

check-container-lifetime: ## Kill a harness holding a container, require it to go, and plant each safeguard away (needs the oracle image)
	@python3 tools/oracle/lifetime.py --control localhost/ghoti-security-oracle-openssl:3.5.7
	@python3 tools/oracle/lifetime.py --plants localhost/ghoti-security-oracle-openssl:3.5.7

check-depfiles: ## Fail if an object tree does not track its header dependencies
	@python3 tools/check-depfiles.py

# Static analysis, gated rather than occasional. cppcheck is clean over this
# tree and costs a few seconds, so there is no reason for it to be a thing
# somebody remembers to run. A plant keeps it honest: if cppcheck stops
# reporting an obvious defect - a newer version, a different default, a
# missing binary mistaken for success - the gate says so instead of passing.
#
# `make analyze` is the slower sweep, GCC's -fanalyzer over the same sources.
# It is not in TEST_GATES because it takes minutes rather than seconds.
check-analyzer: ## Fail if cppcheck reports anything, or stops reporting a plant
	@if ! command -v cppcheck >/dev/null 2>&1; then \
		printf 'check-analyzer: no cppcheck, static analysis is not gated\n' >&2; \
		exit 0; \
	fi; \
	mkdir -p $(BUILD_DIR)/analyzer; \
	printf 'int gsec_plant(void);\nint gsec_plant(void) { int * p = 0; return *p; }\n' \
		> $(BUILD_DIR)/analyzer/plant.c; \
	if cppcheck --enable=warning --std=c17 --quiet --error-exitcode=2 \
			$(BUILD_DIR)/analyzer/plant.c >/dev/null 2>&1; then \
		printf 'check-analyzer: cppcheck did not report the planted null dereference, so this gate certifies nothing\n' >&2; \
		exit 1; \
	fi; \
	out=$$(cppcheck --enable=warning,portability --inline-suppr --std=c17 \
		--max-configs=64 --quiet -I include -I $(BUILD_DIR)/generated src/ 2>&1 \
		| grep -vE 'normalCheckLevelMaxBranches|^\^$$|^$$'); \
	if [ -n "$$out" ]; then \
		printf 'check-analyzer: cppcheck reports:\n%s\n' "$$out" >&2; \
		exit 1; \
	fi; \
	printf 'check-analyzer: cppcheck is clean, and still reports the plant\n'

analyze: ## GCC's -fanalyzer over src/, slower than check-analyzer
	@status=0; \
	for f in $(SOURCES); do \
		out=$$($(CC) -fanalyzer $(LIB_CFLAGS) $(INCLUDE) -c $$f -o /dev/null 2>&1); \
		if [ -n "$$out" ]; then printf '%s\n' "$$out"; status=1; fi; \
	done; \
	if [ $$status -eq 0 ]; then \
		printf 'analyze: -fanalyzer is clean over every source\n'; \
	fi; \
	exit $$status

####################################################################
# Constant-time gate
####################################################################
# A separate object tree, compiled with GSEC_CT_TEST so the Valgrind client
# requests exist. The shipping library does not contain them.
#
# Two programs. `clean` poisons its inputs and calls gsec_equal and gsec_wipe;
# memcheck must be silent. `leak` branches on a byte it marked undefined;
# memcheck must report it. A silent leak means the gate is measuring nothing,
# and that fails the build. Both programs refuse to run outside Valgrind.
# `clean` runs its AES calls once under each AES implementation the host can
# run and prints the ones it cannot; memcheck sees around an AES instruction,
# not inside it. On a processor whose kernel reports the instructions an
# instruction path needs, that path has to have run: the gate reads
# /proc/cpuinfo itself, so a dispatcher that never chooses the path cannot
# also be what excuses it.

# The instruction path this host's processor offers, or nothing, as a shell
# expression for the recipe. Nothing when the build leaves the paths out.
CT_HOST_AES = $(if $(findstring GSEC_AES_PORTABLE_ONLY,$(CT_CFLAGS)),,$$( \
	case "$$(uname -m)" in \
	(x86_64) grep -m1 '^flags' /proc/cpuinfo | grep -w aes | grep -w pclmulqdq \
		| grep -qw ssse3 && echo x86-aesni ;; \
	(aarch64) grep -m1 '^Features' /proc/cpuinfo | grep -w aes \
		| grep -qw pmull && echo arm64-ce ;; \
	esac))

CT_DIR := $(BUILD_DIR)/ct
CT_OBJ := $(CT_DIR)/objects
CT_APP := $(CT_DIR)/apps
CT_FLAGS_STAMP := $(CT_OBJ)/.flags
CT_DEPFILES := $(patsubst src/%.c,$(CT_OBJ)/%.d,$(SOURCES)) $(CT_OBJ)/clean.d \
    $(CT_OBJ)/leak.d
# Read them. The rule below has written .d files since this gate existed and
# nothing included them, so a header change rebuilt core.c and left random.o
# alone - and one GSEC_Limits grew a field, which put two sizes of the same
# struct in one archive. gsec_limits_default then wrote past its caller's
# local and the new stack protector caught it as stack smashing inside
# gsec_random_bytes. A gate built from stale objects certifies nothing.
-include $(CT_DEPFILES)
CT_CFLAGS := $(LIB_CFLAGS) -DGSEC_CT_TEST -Wno-pedantic
CT_OBJECTS := $(patsubst src/%.c,$(CT_OBJ)/%.o,$(SOURCES))
CT_ARCHIVE := $(CT_APP)/$(STATIC_TARGET)

$(CT_OBJ)/%.o: src/%.c $(CT_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(CT_CFLAGS) $(INCLUDE) -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(CT_ARCHIVE): $(CT_OBJECTS)
	@mkdir -p $(@D)
	@rm -f $@
	ar rcs $@ $^

$(CT_OBJ)/clean.o: tools/ct/clean.c $(CT_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(CT_CFLAGS) $(INCLUDE) -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(CT_APP)/clean: $(CT_OBJ)/clean.o $(CT_ARCHIVE) | $(CT_FLAGS_STAMP)
	@mkdir -p $(@D)
	$(CC) $(CT_CFLAGS) -o $@ $(CT_OBJ)/clean.o $(LDFLAGS) -Wl,--whole-archive $(CT_ARCHIVE) -Wl,--no-whole-archive $(CUTIL_LIBS)

$(CT_APP)/leak: tools/ct/leak.c $(CT_FLAGS_STAMP)
	@mkdir -p $(@D)
	$(CC) $(CT_CFLAGS) -o $@ $<

# Its programs need valgrind's headers, so elsewhere nothing is built for it.
ifeq ($(OS_NAME), Linux)
check-ct: $(CT_APP)/clean $(CT_APP)/leak
endif

check-ct: ## Fail unless memcheck sees a planted leak and not gsec_equal
ifeq ($(OS_NAME), Linux)
	@out=$$(valgrind --error-exitcode=1 --leak-check=no --undef-value-errors=yes $(CT_APP)/clean 2>&1); \
	rc=$$?; \
	if [ $$rc -ne 0 ]; then \
		printf 'check-ct: memcheck reported a branch or an address that depends on a secret in the clean run:\n%s\n' "$$out" >&2; \
		exit 1; \
	fi; \
	if ! printf '%s\n' "$$out" | grep -q '^ct-aes: portable checked'; then \
		printf 'check-ct: the AES cases did not run:\n%s\n' "$$out" >&2; \
		exit 1; \
	fi; \
	want=$(CT_HOST_AES); \
	if [ -n "$$want" ] && \
		! printf '%s\n' "$$out" | grep -q "^ct-aes: $$want checked"; then \
		printf 'check-ct: this processor offers %s, and the AES cases did not run on it:\n%s\n' \
			"$$want" "$$out" >&2; \
		exit 1; \
	fi; \
	if ! printf '%s\n' "$$out" | grep -q '^ct-rsa-keygen: checked$$'; then \
		printf 'check-ct: the RSA key generation case did not run:\n%s\n' "$$out" >&2; \
		exit 1; \
	fi; \
	if ! printf '%s\n' "$$out" | grep -q '^ct-mlkem: checked$$'; then \
		printf 'check-ct: the ML-KEM cases did not run:\n%s\n' "$$out" >&2; \
		exit 1; \
	fi; \
	if ! printf '%s\n' "$$out" | grep -q '^ct-mldsa: checked$$'; then \
		printf 'check-ct: the ML-DSA cases did not run:\n%s\n' "$$out" >&2; \
		exit 1; \
	fi; \
	if ! printf '%s\n' "$$out" | grep -q '^ct-slhdsa: checked$$'; then \
		printf 'check-ct: the SLH-DSA cases did not run:\n%s\n' "$$out" >&2; \
		exit 1; \
	fi; \
	printf '%s\n' "$$out" | grep '^ct-aes: ' | sed 's/^ct-aes: /check-ct: AES /'; \
	printf 'check-ct: ML-KEM-512, -768 and -1024 keygen, encaps and decaps (both arms) checked\n'; \
	printf 'check-ct: ML-DSA keygen, sign and public, all three parameter sets, checked\n'; \
	printf 'check-ct: RSA key generation and private-key export checked\n'; \
	printf 'check-ct: SLH-DSA keygen, sign and public checked\n'
	@out=$$(valgrind --error-exitcode=1 --leak-check=no --undef-value-errors=yes $(CT_APP)/leak 2>&1); \
	rc=$$?; \
	if [ $$rc -eq 0 ]; then \
		printf 'check-ct: the planted secret branch was not reported, so this gate is measuring nothing\n%s\n' "$$out" >&2; \
		exit 1; \
	fi
	@printf 'check-ct: a secret branch is reported, and gsec_equal is not\n'
else
	@printf 'check-ct: skipped (Linux only)\n'
endif

# The same gate over clang's code. A compiler is free to turn a mask into a
# branch, and the two choose differently, so one being quiet says nothing about
# the other. It builds in a tree of its own.
check-ct-clang: ## check-ct over the code clang generates
ifeq ($(OS_NAME), Linux)
	@command -v clang >/dev/null 2>&1 || { \
		printf 'check-ct-clang: no clang, so its code is not checked. Install it.\n' >&2; \
		exit 1; }; \
	$(MAKE) --no-print-directory -s check-ct CC=clang \
		BUILD_DIR=$(BUILD_DIR)/clang-ct
else
	@printf 'check-ct-clang: skipped (Linux only)\n'
endif

# The same gate over unoptimized code. memcheck reports a conditional jump or
# an address that depends on a secret, and not a conditional move: at -O2
# both GCC and clang compile a short secret if/else (`(r >> 31) ? r + Q : r`
# in place of the masked subtraction) to cmov, which memcheck passes, and
# which is constant time on x86-64 but is not what the C promises on another
# target. At -O0 the compiler keeps the branch the source wrote, so a secret
# branch in the source is reported here whatever a later optimizer does with
# it. Valgrind also says nothing about a division's operands, which is what
# check-secret's division rule is for.
check-ct-O0: ## check-ct over unoptimized code, where a source-level branch stays a branch
ifeq ($(OS_NAME), Linux)
	@out=$$($(MAKE) --no-print-directory -s check-ct EXTRA_CFLAGS=-O0 \
		BUILD_DIR=$(BUILD_DIR)/O0-ct 2>&1); rc=$$?; \
	printf '%s\n' "$$out" | sed 's/^check-ct:/check-ct-O0:/'; \
	exit $$rc
else
	@printf 'check-ct-O0: skipped (Linux only)\n'
endif

# And over the 64-bit arithmetic written without a 128-bit product, which is
# what a 32-bit target runs and no other build here would look at.
check-ct-portable: ## check-ct over the code of a target without __int128
ifeq ($(OS_NAME), Linux)
	@out=$$($(MAKE) --no-print-directory -s check-ct EXTRA_CFLAGS=-DGSEC_NO_INT128 \
		BUILD_DIR=$(BUILD_DIR)/portable-ct 2>&1); rc=$$?; \
	printf '%s\n' "$$out" | sed 's/^check-ct:/check-ct-portable:/'; \
	exit $$rc
else
	@printf 'check-ct-portable: skipped (Linux only)\n'
endif

# And optimized for size, where a compiler rewrites loops the other levels
# leave alone: GCC counted the CTR counter blocks' loop in the counter.
check-ct-Os: ## check-ct over code compiled with -Os, by each compiler
ifeq ($(OS_NAME), Linux)
	@$(call need_gate_compilers,check-ct-Os)
	@for cc in $(GATE_COMPILERS); do \
		$(call need_compiler,check-ct-Os,$$cc); \
		out=$$($(MAKE) --no-print-directory -s check-ct CC=$$cc EXTRA_CFLAGS=-Os \
			BUILD_DIR=$(BUILD_DIR)/Os-ct-$$(basename $$cc) 2>&1); rc=$$?; \
		printf '%s\n' "$$out" | sed "s/^check-ct:/check-ct-Os ($$cc):/"; \
		[ $$rc -eq 0 ] || exit $$rc; \
	done
else
	@printf 'check-ct-Os: skipped (Linux only)\n'
endif

####################################################################
# Symbols
####################################################################

# An internal name carries the namespace too, so the namespace test alone
# passes a hidden function made visible by mistake; the deterministic ML-KEM
# functions must never be exported (FIPS 203 section 3.3). So every exported
# symbol must also be a gsec_ function that a header in include/ declares
# with GSEC_API.
check-symbols: $(APP_DIR)/$(TARGET) $(APP_DIR)/$(STATIC_TARGET) ## Fail if an exported symbol lacks the namespace or is not a declared public function
ifeq ($(OS_NAME), Linux)
	@leaked=$$(nm -D --defined-only $(APP_DIR)/$(TARGET) \
		| awk '$$2 ~ /^[TDBR]$$/ {print $$3}' \
		| grep -v '^$(LIBVER_SYMBOL)_' | grep -v '^_' || true); \
	if [ -n "$$leaked" ]; then \
		printf '### Exported symbols missing the $(LIBVER_SYMBOL)_ namespace ###\n%s\n' "$$leaked" >&2; \
		exit 1; \
	fi
	@leaked=$$(nm -g --defined-only $(APP_DIR)/$(STATIC_TARGET) 2>/dev/null \
		| awk 'NF == 3 {print $$3}' | grep -v '^$(LIBVER_SYMBOL)_' || true); \
	if [ -n "$$leaked" ]; then \
		printf '### Archive symbols missing the $(LIBVER_SYMBOL)_ namespace ###\n%s\n' "$$leaked" >&2; \
		exit 1; \
	fi
	@mkdir -p $(BUILD_DIR)
	@cat $$(find include -name '*.h' | sort) | tr '\n' ' ' \
		| grep -oE 'GSEC_API[^;{}]*[^A-Za-z0-9_]gsec_[a-z0-9_]+[[:space:]]*\(' \
		| grep -oE 'gsec_[a-z0-9_]+[[:space:]]*\($$' | grep -oE 'gsec_[a-z0-9_]+' \
		| sort -u > $(BUILD_DIR)/declared-api.txt
	@nm -D --defined-only $(APP_DIR)/$(TARGET) | awk '$$2 ~ /^[TDBR]$$/ {print $$3}' \
		| sed 's/^$(LIBVER_SYMBOL)_//' | sort -u > $(BUILD_DIR)/exported-api.txt
	@if [ $$(wc -l < $(BUILD_DIR)/declared-api.txt) -lt 100 ]; then \
		printf '### Fewer than 100 GSEC_API declarations found in include/: the reader is broken ###\n' >&2; \
		exit 1; \
	fi
	@extra=$$(comm -23 $(BUILD_DIR)/exported-api.txt $(BUILD_DIR)/declared-api.txt); \
	if [ -n "$$extra" ]; then \
		printf '### Exported but not a gsec_ function declared GSEC_API in include/ ###\n%s\n' "$$extra" >&2; \
		exit 1; \
	fi
	@unexported=$$(find include -name '*.h' -exec awk '/^#if DOXYGEN/{d=1} d==0 && /^[a-z_][A-Za-z0-9_ ]*\**[[:space:]]*gsec_[a-z0-9_]+[[:space:]]*\(/{print FILENAME": "$$0} /^#endif/{d=0}' {} + \
		| grep -vE 'typedef|static inline' || true); \
	if [ -n "$$unexported" ]; then \
		printf '### Public declarations without GSEC_API ###\n%s\n' "$$unexported" >&2; \
		exit 1; \
	fi
	@split=$$(nm -D --undefined-only $(APP_DIR)/$(TARGET) \
		| awk '{print $$2}' | grep '^$(LIBVER_SYMBOL)_' || true); \
	if [ -n "$$split" ]; then \
		printf '### Renamed but undefined - a split symbol ###\n%s\n' "$$split" >&2; \
		exit 1; \
	fi
	@nomacros=$$(find include src -name '*.h' \
		! -name 'libver.h' ! -name 'libver_gen.h' ! -name 'namespace.h' ! -name 'macros.h' \
		-exec grep -L '#include <ghoti.io/security/macros.h>' {} + || true); \
	if [ -n "$$nomacros" ]; then \
		printf '### Headers that do not include macros.h ###\n%s\n' "$$nomacros" >&2; \
		exit 1; \
	fi
	@badguards=$$(find include src -name '*.h' -exec awk 'FNR==1{d=0} !d && /^#ifndef/{print $$2; d=1}' {} + \
		| awk '$$1 !~ /^GHOTI_IO_GSEC_/ {print $$1}' || true); \
	if [ -n "$$badguards" ]; then \
		printf '### Include guards with the wrong prefix ###\n%s\n' "$$badguards" >&2; \
		exit 1; \
	fi
	@dupguards=$$(find include src -name '*.h' -exec awk 'FNR==1{d=0} !d && /^#ifndef/{print $$2; d=1}' {} + \
		| sort | uniq -d || true); \
	if [ -n "$$dupguards" ]; then \
		printf '### Headers sharing an include guard ###\n%s\n' "$$dupguards" >&2; \
		exit 1; \
	fi
	@printf 'Every exported symbol carries the %s_ namespace.\n' "$(LIBVER_SYMBOL)"
else
	@printf 'check-symbols: skipped (Linux only)\n'
endif

# The programs are a target beside the gates, not the recipe of `test`: make does not run the recipe of a target one of
# whose prerequisites failed, with -k either, so one failing gate used to leave every test program unrun. With `make -k
# test` the programs now run whatever a gate does, and `test` fails if either does. .WAIT keeps them after the gates under
# -j; a make older than 4.4 takes it for the empty target it is here.
.PHONY: run-tests .WAIT
.WAIT:

test: $(APP_DIR)/$(TARGET) $(TEST_EXECUTABLES) $(TEST_GATES) .WAIT run-tests ## Build and run the tests

run-tests: $(APP_DIR)/$(TARGET) $(TEST_EXECUTABLES)
	@failed=""; \
	for test_exe in $(TEST_EXECUTABLES); do \
		test_name=$$(basename $$test_exe $(EXE_EXTENSION)); \
		printf '\n### Running %s ###\n\n' "$$test_name"; \
		LD_LIBRARY_PATH="$(TEST_LD_PATH)" $$test_exe --gtest_brief=1 || failed="$$failed $$test_name"; \
	done; \
	if [ -n "$$failed" ]; then printf '\n### Failing suites:%s ###\n' "$$failed" >&2; exit 1; fi

test-quiet: $(APP_DIR)/$(TARGET) $(TEST_EXECUTABLES) ## Run tests, one line per suite
	@total_tests=0; total_passed=0; total_failed=0; total_time=0; failed_suites=""; any_failed=0; \
	printf '\n%-30s %8s %10s %s\n' "Test Suite" "Tests" "Time" "Status"; \
	for test_exe in $(TEST_EXECUTABLES); do \
		test_name=$$(basename $$test_exe $(EXE_EXTENSION)); \
		output=$$(LD_LIBRARY_PATH="$(TEST_LD_PATH)" $$test_exe --gtest_brief=1 2>&1); \
		exit_code=$$?; \
		num_tests=$$(echo "$$output" | grep -oP '\[\s*=+\s*\]\s*\K\d+(?=\s+tests?)' | head -1); \
		time_ms=$$(echo "$$output" | grep -oP '\(\K\d+(?=\s*ms\s*total\))' | head -1); \
		[ -z "$$num_tests" ] && num_tests=0; \
		[ -z "$$time_ms" ] && time_ms=0; \
		total_tests=$$((total_tests + num_tests)); \
		total_time=$$((total_time + time_ms)); \
		if [ $$exit_code -eq 0 ]; then \
			total_passed=$$((total_passed + num_tests)); \
			printf '%-30s %8d %8dms PASS\n' "$$test_name" "$$num_tests" "$$time_ms"; \
		else \
			any_failed=1; \
			failures=$$(echo "$$output" | grep -oP '\[\s*FAILED\s*\]\s*\K\d+' | head -1); \
			[ -z "$$failures" ] && failures=$$num_tests; \
			[ "$$failures" -eq 0 ] && failures=1; \
			total_failed=$$((total_failed + failures)); \
			total_passed=$$((total_passed + num_tests - failures)); \
			printf '%-30s %8d %8dms FAIL (exit %d)\n' "$$test_name" "$$num_tests" "$$time_ms" "$$exit_code"; \
			failed_suites="$$failed_suites\n=== $$test_name FAILURES ===\n$$output\n"; \
		fi; \
	done; \
	if [ $$any_failed -eq 0 ]; then \
		printf '%-30s %8d %6dms PASS\n\n' "TOTAL" "$$total_tests" "$$total_time"; \
	else \
		printf '%-30s %8d %6dms FAIL (%d failed)\n' "TOTAL" "$$total_tests" "$$total_time" "$$total_failed"; \
		printf '%s\n' "$$failed_suites"; \
		exit 1; \
	fi

test-valgrind: $(APP_DIR)/$(TARGET) $(TEST_EXECUTABLES) ## Run the tests under Valgrind
ifeq ($(OS_NAME), Linux)
	@for test_exe in $(TEST_EXECUTABLES); do \
		printf '\n### Valgrind %s ###\n\n' "$$(basename $$test_exe)"; \
		GSEC_TEST_SLOW_TOOL=1 LD_LIBRARY_PATH="$(TEST_LD_PATH)" valgrind $(VALGRIND_FLAGS) $$test_exe --gtest_brief=1 || exit 1; \
	done
else
	@printf 'Valgrind is only available on Linux\n' >&2; exit 1
endif

test-valgrind-quiet: $(APP_DIR)/$(TARGET) $(TEST_EXECUTABLES) ## Valgrind, one line per suite
ifeq ($(OS_NAME), Linux)
	@total_tests=0; total_failed=0; total_time=0; failed_suites=""; \
	printf '\n%-30s %8s %10s %s\n' "Test Suite (Valgrind)" "Tests" "Time" "Status"; \
	for test_exe in $(TEST_EXECUTABLES); do \
		test_name=$$(basename $$test_exe $(EXE_EXTENSION)); \
		output=$$(GSEC_TEST_SLOW_TOOL=1 LD_LIBRARY_PATH="$(TEST_LD_PATH)" valgrind $(VALGRIND_FLAGS) $$test_exe --gtest_brief=1 2>&1); \
		exit_code=$$?; \
		num_tests=$$(echo "$$output" | grep -oP '\[\s*=+\s*\]\s*\K\d+(?=\s+tests?)' | head -1); \
		time_ms=$$(echo "$$output" | grep -oP '\(\K\d+(?=\s*ms\s*total\))' | head -1); \
		[ -z "$$num_tests" ] && num_tests=0; \
		[ -z "$$time_ms" ] && time_ms=0; \
		total_tests=$$((total_tests + num_tests)); \
		total_time=$$((total_time + time_ms)); \
		has_leak=$$(echo "$$output" | grep -c "are definitely lost\|are indirectly lost\|are possibly lost" || true); \
		if [ $$exit_code -eq 0 ] && [ $$has_leak -eq 0 ]; then \
			printf '%-30s %8d %8dms PASS\n' "$$test_name" "$$num_tests" "$$time_ms"; \
		else \
			total_failed=$$((total_failed + 1)); \
			printf '%-30s %8d %8dms FAIL\n' "$$test_name" "$$num_tests" "$$time_ms"; \
			failed_suites="$$failed_suites\n=== $$test_name ===\n$$output\n"; \
		fi; \
	done; \
	if [ $$total_failed -eq 0 ]; then \
		printf '%-30s %8d %6dms PASS\n\n' "TOTAL" "$$total_tests" "$$total_time"; \
	else \
		printf '%-30s %8d %6dms FAIL (%d suites)\n' "TOTAL" "$$total_tests" "$$total_time" "$$total_failed"; \
		printf '%s\n' "$$failed_suites"; \
		exit 1; \
	fi
else
	@printf 'Valgrind is only available on Linux\n' >&2; exit 1
endif

####################################################################
# ASan + UBSan, in their own tree
####################################################################

UBSAN_CHECKS := undefined,float-cast-overflow
ASAN_UBSAN_FLAGS := -fsanitize=address,$(UBSAN_CHECKS) -fno-sanitize-recover=$(UBSAN_CHECKS) -fno-omit-frame-pointer -g -O1
COV_BUILD_DIR := ./build/$(BUILD)-cov
ASAN_BUILD_DIR := ./build/$(BUILD)-asan
ASAN_OBJ_DIR := $(ASAN_BUILD_DIR)/objects
ASAN_FLAGS_STAMP := $(ASAN_OBJ_DIR)/.flags
ASAN_APP_DIR := $(ASAN_BUILD_DIR)/apps
ASAN_LIBOBJECTS := $(patsubst src/%.c,$(ASAN_OBJ_DIR)/%.o,$(SOURCES))
ASAN_DEPFILES := $(ASAN_LIBOBJECTS:.o=.d) \
    $(foreach pair,$(TEST_PAIRS),$(ASAN_OBJ_DIR)/tests/$(basename $(notdir $(word 1,$(subst |, ,$(pair))))).d)
-include $(ASAN_DEPFILES)
ASAN_ARCHIVE := $(ASAN_APP_DIR)/$(STATIC_TARGET)
ASAN_SECLIBRARY := -Wl,--whole-archive $(ASAN_ARCHIVE) -Wl,--no-whole-archive $(CUTIL_LIBS)
ASAN_CFLAGS := $(CFLAGS) -U_FORTIFY_SOURCE $(ASAN_UBSAN_FLAGS) -DGSEC_BUILD
# GSEC_TEST_ASAN tells a test that it is an ASan build: the stack-residue scans
# skip there, because ASan moves locals off the stack they read.
ASAN_CXXFLAGS := $(CXXFLAGS) $(ASAN_UBSAN_FLAGS) -DGSEC_TEST_ASAN
ASAN_LDFLAGS := $(LDFLAGS) $(ASAN_UBSAN_FLAGS)
ifeq ($(UNAME_S), Linux)
	ASAN_CFLAGS += -fPIC
endif

$(ASAN_OBJ_DIR)/%.o: src/%.c $(ASAN_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(ASAN_CFLAGS) $(INCLUDE) -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(ASAN_ARCHIVE): $(ASAN_LIBOBJECTS)
	@mkdir -p $(@D)
	@rm -f $@
	ar rcs $@ $^

$(ASAN_OBJ_DIR)/tests/%.o: tests/%.cpp $(ASAN_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(ASAN_CXXFLAGS) $(INCLUDE) -Itests -DGSEC_TEST_DATA=\"$(TEST_DATA)\" -c $< -MMD -MP -MF $(@:.o=.d) -o $@

$(ASAN_OBJ_DIR)/tests/%.o: tests/unit/%.cpp $(ASAN_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CXX) $(ASAN_CXXFLAGS) $(INCLUDE) -Itests -DGSEC_TEST_DATA=\"$(TEST_DATA)\" -c $< -MMD -MP -MF $(@:.o=.d) -o $@

define asan-test-executable-rule
ASAN_TEST_OBJ_$1 := $(ASAN_OBJ_DIR)/tests/$(basename $(notdir $1)).o

$(ASAN_APP_DIR)/$2$(EXE_EXTENSION): $$(ASAN_TEST_OBJ_$1) $(ASAN_ARCHIVE)
	@mkdir -p $$(@D)
	$(CXX) $(ASAN_CXXFLAGS) -o $$@ $$(ASAN_TEST_OBJ_$1) $(ASAN_LDFLAGS) $(ASAN_SECLIBRARY) $(CUTIL_LIBS) $(TESTFLAGS)
endef

$(foreach pair,$(TEST_PAIRS),\
	$(eval $(call asan-test-executable-rule,$(word 1,$(subst |, ,$(pair))),$(word 2,$(subst |, ,$(pair))))))

ASAN_TEST_EXECUTABLES := $(addprefix $(ASAN_APP_DIR)/,$(addsuffix $(EXE_EXTENSION),$(TEST_NAMES)))

# The compilers that the gates asking more than one of them ask. A gate fails
# when one is missing, because a run without it has not checked what it says it
# has; setting this is how to ask fewer on purpose.
GATE_COMPILERS ?= $(CC) $(if $(findstring clang,$(shell $(CC) --version 2>/dev/null)),gcc,clang)
need_compiler = command -v $(2) >/dev/null 2>&1 || { \
	printf '%s: no %s, so its code is not checked. Install it, or set GATE_COMPILERS.\n' \
		$(1) $(2) >&2; exit 1; }
# A gate that loops over the list asks nothing of an empty one, and would pass.
need_gate_compilers = [ -n "$(strip $(GATE_COMPILERS))" ] || { \
	printf '%s: GATE_COMPILERS is empty, so no compiler is asked and nothing is checked.\n' \
		$(1) >&2; exit 1; }

# The stack-residue scans look for secrets the compiler copied where no wipe
# by name reaches, and what the compiler copies depends on the optimization
# level: a copy of z that GCC made at -O1 was found by no build `make test`
# then ran; and at -O3 GCC's frames under ML-KEM were deeper than the clear
# below them. So `make test` also builds the library and the tests that scan with
# each compiler at -O0, -O1, -O3, -Og and -Os, each in a tree of its own, and
# runs the scans there.
STACK_LEVELS := O0 O1 O3 Og Os
STACK_SCAN_FILTER := *LeftOnTheStack*
STACK_SCAN_TESTS := testMlkem testMldsa testSlhdsa testEc_stack testRsa_stack testCurve25519_stack \
	testSymmetric_stack testPrivate_stack testBrainpool_curve448_stack

check-stack-levels: ## Run the stack-residue scans with each compiler at -O0, -O1, -O3, -Og and -Os
ifeq ($(OS_NAME), Linux)
	@$(call need_gate_compilers,check-stack-levels)
	@for cc in $(GATE_COMPILERS); do \
		$(call need_compiler,check-stack-levels,$$cc); \
	case $$cc in *clang*) cxx=clang++;; *) cxx='$(CXX)';; esac; \
	for level in $(STACK_LEVELS); do \
		dir=./build/$(BUILD)-stack-$$(basename $$cc)-$$level; \
		for test in $(STACK_SCAN_TESTS); do \
			$(MAKE) --no-print-directory BUILD_DIR=$$dir CC=$$cc CXX=$$cxx \
				EXTRA_CFLAGS=-$$level TEST_GATES= \
				$$dir/apps/$$test$(EXE_EXTENSION) > /dev/null || exit 1; \
			LD_LIBRARY_PATH="$(TEST_LD_PATH)" $$dir/apps/$$test$(EXE_EXTENSION) \
				--gtest_brief=1 --gtest_filter='$(STACK_SCAN_FILTER)' > $$dir/$$test.log 2>&1 \
				|| { cat $$dir/$$test.log; exit 1; }; \
			grep -q '\[  PASSED  \] 1 test' $$dir/$$test.log \
				|| { cat $$dir/$$test.log; printf 'check-stack-levels: the scan of %s did not run at -%s\n' $$test $$level >&2; exit 1; }; \
			printf 'check-stack-levels: the %s stack scan passes with %s at -%s\n' $$test $$cc $$level; \
		done; \
	done; \
	done
else
	@printf 'check-stack-levels: skipped (Linux only)\n'
endif

# Each clear of the stack reaches past everything its call used.
# The scans above look for secrets they can name; this asks whether there was
# anywhere left for one to be. In a build with GSEC_BURN_PROBE a clear reports
# how far it would have written instead, and tests/unit/test_burn_depth.cpp
# holds every call that handles a secret to it, with a kilobyte to spare. Which compiler
# and level builds the deepest frames differs from function to function, so
# all of them are asked.
BURN_LEVELS := O0 O1 O2 O3 Og Os
# The calls whose code differs without a 128-bit product: the other arm of the
# curves' field arithmetic, and RSA, encryption included, on 32-bit limbs.
BURN_PORTABLE_FILTER := BurnDepth.Curves:BurnDepth.Rsa:BurnDepth.Symmetric

# Build the depth test in a tree of its own with one compiler and level, run
# it, and require that every test in it ran. $(1) names the build, $(2) adds to
# EXTRA_CFLAGS, $(3) is the test filter and $(4) the number of tests it picks.
# Without debug information, which changes no frame: with it, Clang 19 on arm64
# needed more than 3 GB to compile the P-521 scalars without a 128-bit product.
define burn_depth_run
dir=./build/$(BUILD)-burn-$$name-$$level$(1); \
$(MAKE) --no-print-directory BUILD_DIR=$$dir CC="$$cc" CXX="$$cxx" \
	EXTRA_CFLAGS="-$$level -g0 -DGSEC_BURN_PROBE $(2)" TEST_GATES= \
	$$dir/apps/testBurn_depth$(EXE_EXTENSION) > /dev/null || exit 1; \
GSEC_BURN_DEPTH=1 LD_LIBRARY_PATH="$(TEST_LD_PATH)" \
	$$dir/apps/testBurn_depth$(EXE_EXTENSION) --gtest_filter='$(3)' > $$dir/burn.log 2>&1 \
	|| { grep -v '^depth ' $$dir/burn.log; exit 1; }; \
grep -q '\[  PASSED  \] $(4) test' $$dir/burn.log && ! grep -q SKIPPED $$dir/burn.log \
	|| { cat $$dir/burn.log; printf 'check-burn-depth: the calls were not all measured with %s at -%s $(2)\n' $$cc $$level >&2; exit 1; }; \
printf 'check-burn-depth: %s calls within their clears with %s at -%s $(2)\n' \
	$$(grep -c '^depth ' $$dir/burn.log) $$cc $$level
endef

check-burn-depth: ## Fail when a call that handles a secret goes deeper than it clears
ifeq ($(OS_NAME), Linux)
	@$(call need_gate_compilers,check-burn-depth)
	@for cc in $(GATE_COMPILERS); do \
	$(call need_compiler,check-burn-depth,$$cc); \
	case $$cc in *clang*) cxx=clang++;; *) cxx='$(CXX)';; esac; \
	name=$$(basename $$cc); \
	for level in $(BURN_LEVELS); do \
		$(call burn_depth_run,,,*,8); \
		$(call burn_depth_run,-portable,-DGSEC_NO_INT128,$(BURN_PORTABLE_FILTER),3); \
		$(call burn_depth_run,-shallow,-DGSEC_SHALLOW_UPDATE,BurnDepth.Symmetric,1); \
	done; \
	done
# A 32-bit build needs compilers that take -m32, and a 32-bit cutil and gtest
# behind the same pkg-config. Where any is missing this says so, in `make test`'s own
# output, and the 32-bit frames are not measured.
	@mkdir -p $(BUILD_DIR)
	@printf 'int main(void) { return 0; }\n' > $(BUILD_DIR)/m32-probe.c; \
	printf '#include <gtest/gtest.h>\nint main() { return RUN_ALL_TESTS(); }\n' > $(BUILD_DIR)/m32-probe.cpp; \
	case $$($(CC) -dumpmachine) in arm*|i?86*) \
		printf 'check-burn-depth: %s builds 32-bit code, which the levels above measured\n' '$(CC)' ;; \
	*) \
	if $(CC) -m32 $(BUILD_DIR)/m32-probe.c -o $(BUILD_DIR)/m32-probe $(LDFLAGS) $(CUTIL_LIBS) > $(BUILD_DIR)/m32-probe.log 2>&1 \
		&& $(CXX) -m32 $(CXXFLAGS) $(BUILD_DIR)/m32-probe.cpp -o $(BUILD_DIR)/m32-probe-gtest $(LDFLAGS) $(TESTFLAGS) $(CUTIL_LIBS) >> $(BUILD_DIR)/m32-probe.log 2>&1; then \
		cc='$(CC) -m32'; cxx='$(CXX) -m32'; name=m32; \
		for level in $(BURN_LEVELS); do \
			$(call burn_depth_run,,,*,8); \
		done; \
	else \
		printf 'check-burn-depth: SKIPPED the 32-bit build: %s -m32 cannot build a gtest program against cutil here, so 32-bit x86 frames are NOT measured (make check-burn-depth-cross CROSS_TARGETS=i686 measures them)\n' '$(CC)'; \
	fi ;; \
	esac
else
	@printf 'check-burn-depth: skipped (Linux only)\n'
endif

# The same two questions on every target check-cross-build builds, whose frames
# are not the host's: cross-compiled and run under qemu or wine. It needs cutil
# and gtest built for those targets, so like check-registers-cross it is not one
# of TEST_GATES; tools/check-burn-depth-cross.py says what to set.
BURN_CROSS_LEVELS ?= $(BURN_LEVELS) O3-unroll O0-protector O2-protector
BURN_CROSS_FILTER ?= *
BURN_CROSS_SCANS ?= $(STACK_SCAN_TESTS) testStack_scan
check-burn-depth-cross: ## Fail when a clear is too shallow on any target the library claims
	@python3 tools/check-burn-depth-cross.py ./build/$(BUILD)-burn-cross '$(CC)' '$(CROSS_TARGETS)' '$(CROSS_COMPILERS)' '$(BURN_CROSS_LEVELS)' '$(CROSS_JOBS)' '$(BURN_CROSS_FILTER)' '$(BURN_CROSS_SCANS)' '$(STACK_SCAN_TESTS) testStack_scan' $(if $(PREFIX),PREFIX='$(PREFIX)')

# The scan of what the symmetric calls leave has to fail against a library that
# clears no stack, or its passing means nothing. `make test` runs it against
# the library that does, and check-stack-levels at each level.
# The kinds of call whose clear the scan has to be seen to be needed for, as
# name:calls, one for each clear in src/core/stack_clear.c but RSA
# encryption's: what that leaves is made with fresh random padding, which the
# scan mostly cannot tell from noise. The build is at -O0, where each compiler
# leaves something of every one of these; optimized, several leave nothing of
# some.
STACK_FAMILIES := 'hash:sha|md5' 'mac:hmac|hkdf|pbkdf2' 'aes:aes' \
	'chacha:chacha20' 'cipher:des|rc2|rc4' 'kdf:argon2|scrypt' \
	'bcrypt:bcrypt'

check-private-stack: ## Fail if the private stack tests pass a library that does not wipe one
ifeq ($(OS_NAME), Linux)
	@$(call need_gate_compilers,check-private-stack)
	@for cc in $(GATE_COMPILERS); do \
	$(call need_compiler,check-private-stack,$$cc); \
	case $$cc in *clang*) cxx=clang++;; *) cxx='$(CXX)';; esac; \
	for plant in NO_PRIVATE_WIPE:NothingIsLeftOnTheStack NO_ALT_STACK:AHandlerOnAnAlternateStackLeavesTheProgramsStackAlone; do \
		name=$${plant%%:*}; test=PrivateStack.$${plant#*:}; \
		dir=./build/$(BUILD)-planted-$$name-$$(basename $$cc); \
		$(MAKE) --no-print-directory BUILD_DIR=$$dir CC=$$cc CXX=$$cxx \
			EXTRA_CFLAGS=-DGSEC_PLANT_$$name TEST_GATES= \
			$$dir/apps/testPrivate_stack$(EXE_EXTENSION) > /dev/null || exit 1; \
		if LD_LIBRARY_PATH="$(TEST_LD_PATH)" $$dir/apps/testPrivate_stack$(EXE_EXTENSION) \
			--gtest_filter=$$test > $$dir/planted.log 2>&1; then \
			printf 'check-private-stack: %s passed a library built by %s with GSEC_PLANT_%s\n' $$test $$cc $$name >&2; exit 1; \
		fi; \
		grep -q "\[  FAILED  \] $$test" $$dir/planted.log \
			|| { cat $$dir/planted.log; printf 'check-private-stack: %s did not fail by its own assertion with %s\n' $$test $$cc >&2; exit 1; }; \
		printf 'check-private-stack: %s fails with GSEC_PLANT_%s, built by %s\n' $$test $$name $$cc; \
	done; \
	done
else
	@printf 'check-private-stack: skipped (Linux only)\n'
endif

# A program that only wipes a buffer takes in no fiber code: cutil's fiber
# object lacks the mark that lets an executable enforce a shadow stack. The
# second program is the control, which calls the one and must be seen to have
# them. Without --whole-archive, as a program links.
check-static-wipe: $(APP_DIR)/$(STATIC_TARGET) ## Fail if linking gsec_wipe statically takes in the private stacks
ifeq ($(OS_NAME), Linux)
	@mkdir -p $(BUILD_DIR)/static-wipe
	@for name in wipe prepare; do \
		case $$name in \
			wipe) call='unsigned char b[4]; return (int)gsec_wipe(b, sizeof b);';; \
			prepare) call='return (int)gsec_private_stack_prepare();';; \
		esac; \
		printf '#include <ghoti.io/security/secret.h>\nint main(void) { %s }\n' "$$call" \
			> $(BUILD_DIR)/static-wipe/$$name.c; \
		$(CC) $(CFLAGS) $(INCLUDE) -o $(BUILD_DIR)/static-wipe/$$name \
			$(BUILD_DIR)/static-wipe/$$name.c $(LDFLAGS) \
			$(APP_DIR)/$(STATIC_TARGET) $(CUTIL_LIBS) || exit 1; \
		nm $(BUILD_DIR)/static-wipe/$$name > $(BUILD_DIR)/static-wipe/$$name.nm || exit 1; \
	done; \
	if ! grep -q 'gcu_fiber' $(BUILD_DIR)/static-wipe/prepare.nm \
			&& grep -q 'private_stack_run' $(BUILD_DIR)/static-wipe/prepare.nm; then \
		printf 'check-static-wipe: there are no private stacks here\n'; exit 0; \
	fi; \
	grep -q 'gcu_fiber' $(BUILD_DIR)/static-wipe/prepare.nm \
		|| { printf 'check-static-wipe: the control shows no fiber\n' >&2; exit 1; }; \
	if grep -E 'gcu_fiber|private_stack' $(BUILD_DIR)/static-wipe/wipe.nm >&2; then \
		printf 'check-static-wipe: a program that only calls gsec_wipe links the above\n' >&2; exit 1; \
	fi; \
	printf 'check-static-wipe: gsec_wipe takes in no fiber\n'
else
	@printf 'check-static-wipe: skipped (Linux only)\n'
endif

# The clear below an RSA private call hides a missing wipe from the stack scans,
# so this asks for the wipes themselves: in a build with GSEC_WIPE_PROBE every
# wipe shows its buffer to tests/unit/test_rsa_wipes.cpp first.
check-rsa-wipes: ## Fail if implicit rejection leaves one of its secrets unwiped
ifeq ($(OS_NAME), Linux)
	@dir=./build/$(BUILD)-wipe-probe; \
	$(MAKE) --no-print-directory BUILD_DIR=$$dir \
		EXTRA_CFLAGS=-DGSEC_WIPE_PROBE TEST_GATES= \
		$$dir/apps/testRsa_wipes$(EXE_EXTENSION) > /dev/null || exit 1; \
	GSEC_WIPE_PROBE=1 LD_LIBRARY_PATH="$(TEST_LD_PATH)" \
		$$dir/apps/testRsa_wipes$(EXE_EXTENSION) \
		> $$dir/wipes.log 2>&1 || { cat $$dir/wipes.log; exit 1; }; \
	grep -q '\[  PASSED  \] 1 test' $$dir/wipes.log && ! grep -q SKIPPED $$dir/wipes.log \
		|| { cat $$dir/wipes.log; printf 'check-rsa-wipes: the wipes were not looked at\n' >&2; exit 1; }; \
	printf 'check-rsa-wipes: implicit rejection wipes what it derives\n'
else
	@printf 'check-rsa-wipes: skipped (Linux only)\n'
endif

check-stack-clear: ## Fail if the symmetric stack scan passes a library that clears nothing
ifeq ($(OS_NAME), Linux)
	@$(call need_gate_compilers,check-stack-clear)
	@for cc in $(GATE_COMPILERS); do \
	$(call need_compiler,check-stack-clear,$$cc); \
	case $$cc in *clang*) cxx=clang++;; *) cxx='$(CXX)';; esac; \
	dir=./build/$(BUILD)-unclear-$$(basename $$cc); \
	$(MAKE) --no-print-directory BUILD_DIR=$$dir CC=$$cc CXX=$$cxx \
		EXTRA_CFLAGS='-O0 -DGSEC_NO_STACK_CLEAR' TEST_GATES= \
		$$dir/apps/testSymmetric_stack$(EXE_EXTENSION) > /dev/null || exit 1; \
	if LD_LIBRARY_PATH="$(TEST_LD_PATH)" $$dir/apps/testSymmetric_stack$(EXE_EXTENSION) \
		> $$dir/unclear.log 2>&1; then \
		printf 'check-stack-clear: the scan passed a library built by %s that clears nothing\n' $$cc >&2; exit 1; \
	fi; \
	grep -q '^left ' $$dir/unclear.log \
		|| { cat $$dir/unclear.log; printf 'check-stack-clear: the scan failed for another reason with %s\n' $$cc >&2; exit 1; }; \
	for family in $(STACK_FAMILIES); do \
		grep -qE "^left ($${family#*:})" $$dir/unclear.log \
			|| { printf 'check-stack-clear: nothing of the %s calls is found in the unclear build by %s, so their clear is not shown to be seen\n' $${family%%:*} $$cc >&2; exit 1; }; \
	done; \
	printf 'check-stack-clear: without the clears the scan finds what %s calls leave, built by %s\n' \
		$$(grep -c '^left ' $$dir/unclear.log) $$cc; \
	done
else
	@printf 'check-stack-clear: skipped (Linux only)\n'
endif

# No register may still hold anything when a function that handles a secret
# returns. tests/unit/test_registers.cpp asks it of every such function in the
# build `make test` runs; this asks each compiler at each level, holds the list
# of public functions to that test, and builds the library with the clear left
# out to require that every test then fails.
REGISTER_LEVELS := O0 O1 O2 O3 Og Os
# The tests in test_registers.cpp that call the library.
REGISTER_TESTS := 10

# Build the register test in a tree of its own with one compiler and level and
# run it, leaving its exit status in $$status. $(1) names the build and $(2)
# adds to EXTRA_CFLAGS.
define registers_run
dir=./build/$(BUILD)-registers-$$name-$$level$(1); \
$(MAKE) --no-print-directory BUILD_DIR=$$dir CC="$$cc" CXX="$$cxx" \
	EXTRA_CFLAGS="-$$level -g0 $(2)" TEST_GATES= \
	$$dir/apps/testRegisters$(EXE_EXTENSION) > /dev/null || exit 1; \
status=0; LD_LIBRARY_PATH="$(TEST_LD_PATH)" \
	$$dir/apps/testRegisters$(EXE_EXTENSION) > $$dir/registers.log 2>&1 || status=$$?
endef

check-registers: ## Fail when a function that handles a secret leaves a register uncleared
	@python3 tools/check-registers.py
ifeq ($(OS_NAME), Linux)
	@$(call need_gate_compilers,check-registers)
	@for cc in $(GATE_COMPILERS); do \
	$(call need_compiler,check-registers,$$cc); \
	case $$cc in *clang*) cxx=clang++;; *) cxx='$(CXX)';; esac; \
	name=$$(basename $$cc); \
	for level in $(REGISTER_LEVELS); do \
		$(call registers_run,,); \
		[ $$status -eq 0 ] && ! grep -q SKIPPED $$dir/registers.log \
			|| { cat $$dir/registers.log; printf 'check-registers: registers not cleared, or not checked, with %s at -%s\n' $$cc $$level >&2; exit 1; }; \
		printf 'check-registers: cleared with %s at -%s: %s\n' $$cc $$level \
			"$$(sed -n 's/^registers: //p' $$dir/registers.log)"; \
	done; \
	level=O2; \
	$(call registers_run,-protector,-fstack-protector-all); \
	[ $$status -eq 0 ] && ! grep -q SKIPPED $$dir/registers.log \
		|| { cat $$dir/registers.log; printf 'check-registers: registers not cleared, or not checked, with %s at -%s -fstack-protector-all\n' $$cc $$level >&2; exit 1; }; \
	printf 'check-registers: cleared with %s at -%s -fstack-protector-all\n' $$cc $$level; \
	$(call registers_run,-unclear,-DGSEC_NO_REGISTER_CLEAR); \
	failed=$$(grep -c '^\[  FAILED  \] Registers\.[A-Za-z0-9]* ([0-9]* ms)' $$dir/registers.log); \
	[ $$status -ne 0 ] && [ $$failed -eq $(REGISTER_TESTS) ] \
		|| { cat $$dir/registers.log; printf 'check-registers: with the clear left out, %s of $(REGISTER_TESTS) tests failed with %s, so the test cannot see that it is missing\n' $$failed $$cc >&2; exit 1; }; \
	printf 'check-registers: with the clear left out, all $(REGISTER_TESTS) tests fail with %s\n' $$cc; \
	done
else
	@printf 'check-registers: SKIPPED the other compilers, levels and the control (Linux only); make test runs the register test in this build\n'
endif

# The register test reads registers on the machine it runs on. This reads what
# Clang writes for every target with a clear, and GCC for the host and for each
# cross compiler installed: a clear the compiler dropped or never had is
# missing there whatever machine this is.
check-registers-asm: $(LIBVER_GEN) ## Fail when a target's register clear is missing from what was compiled
ifeq ($(OS_NAME), Linux)
	@python3 tools/check-registers-asm.py '$(CC)' $(GEN_DIR) $(GATE_CFLAGS) $(CUTIL_CFLAGS)
# Through this makefile, which is what reads the caller's flags. The first arm
# is the control: without them the clear does write x18.
	@if ! command -v aarch64-linux-gnu-gcc > /dev/null; then \
		printf 'check-registers-asm: SKIPPED x18 under a reserving build (no aarch64-linux-gnu-gcc)\n'; \
		exit 0; \
	fi; \
	arm=0; \
	for flags in '' -ffixed-x18 '-ffixed-x18 -fsanitize=shadow-call-stack'; do \
		arm=$$((arm + 1)); \
		dir=./build/$(BUILD)-x18-$$arm; \
		object=$$dir/objects/core/registers_a64.o; \
		$(MAKE) --no-print-directory BUILD_DIR=$$dir CC=aarch64-linux-gnu-gcc \
			EXTRA_CFLAGS="$$flags" TEST_GATES= $$object > /dev/null || exit 1; \
		writes=$$(aarch64-linux-gnu-objdump -d --no-show-raw-insn $$object | grep -c 'mov[[:space:]]*x18, xzr'); \
		if [ -z "$$flags" ]; then want=1; else want=0; fi; \
		[ "$$writes" -eq $$want ] \
			|| { printf 'check-registers-asm: with "%s" the clear writes x18 %s times, not %s\n' "$$flags" $$writes $$want >&2; exit 1; }; \
	done; \
	printf 'check-registers-asm: x18 is left alone under -ffixed-x18 and a shadow call stack\n'
else
	@printf 'check-registers-asm: SKIPPED (Linux only)\n'
endif

# The library's flags for the gates that compile its files without building it:
# all but the level, which each asks for itself.
GATE_CFLAGS = $(filter-out -O% -g,$(BASE_CFLAGS))

# Needs GCC cross compilers and qemu-user, so it is not one of TEST_GATES. It
# says which targets it skipped, and fails if it could run none.
check-registers-cross: $(LIBVER_GEN) ## Read the registers after a clear, on each target qemu can run
	@python3 tools/check-registers-cross.py ./build/$(BUILD)-registers-cross $(GEN_DIR) $(GATE_CFLAGS) $(CUTIL_CFLAGS)

# The whole library, through this makefile, so that each compiler gets the
# flags it would be given: the warnings and -Werror, and whichever hardening it
# accepts. Once as released, once at each other level and once under each kind
# of instrumentation. It needs a GCC cross compiler and Clang for every target;
# one that is missing fails it, and CROSS_TARGETS and CROSS_COMPILERS are how
# to ask for fewer.
#
# A build says nothing about the stack, and a clear deep enough on the host can
# be too shallow for the same call elsewhere. So a clean build is followed by
# check-burn-depth-cross over the same targets and compilers, which also needs
# qemu, Wine, and cutil and gtest for each target, and takes hours.
CROSS_TARGETS ?= all
CROSS_COMPILERS ?= gcc clang
CROSS_JOBS ?= 4
check-cross-build: ## Build for every target claimed, then check-burn-depth-cross over them
	@python3 tools/check-cross-build.py ./build/$(BUILD)-cross '$(STATIC_TARGET)' '$(CC)' '$(CROSS_TARGETS)' '$(CROSS_COMPILERS)' '$(CROSS_JOBS)' $(if $(PREFIX),PREFIX='$(PREFIX)')
	@$(MAKE) --no-print-directory check-burn-depth-cross

# A caller who asks for -flto still gets an archive of plain machine code, and
# the stack scans pass over it. Each compiler is asked, because each has its own
# intermediate form: GCC's is a section of the object, and Clang's is a file
# that is not ELF at all. readelf reads every member of the archive in place.
check-lto: ## Check that -flto in EXTRA_CFLAGS does not reach the library
ifeq ($(OS_NAME), Linux)
	@$(call need_gate_compilers,check-lto)
	@for cc in $(GATE_COMPILERS); do \
		$(call need_compiler,check-lto,$$cc); \
		case $$cc in *clang*) cxx=clang++;; *) cxx='$(CXX)';; esac; \
		dir=./build/$(BUILD)-lto-$$(basename $$cc); \
		lib=$$dir/apps/$(STATIC_TARGET); \
		$(MAKE) --no-print-directory BUILD_DIR=$$dir CC=$$cc CXX=$$cxx \
			EXTRA_CFLAGS=-flto TEST_GATES= $$lib > /dev/null || exit 1; \
		headers=$$(LC_ALL=C readelf -SW $$lib 2>&1) \
			|| { printf 'check-lto: readelf cannot read all of %s\n' $$lib >&2; exit 1; }; \
		if printf '%s\n' "$$headers" | grep -q '\.gnu\.lto_\|\.llvm\.lto\|Error:'; then \
			printf 'check-lto: %s from %s carries LTO code\n' $$lib $$cc >&2; exit 1; \
		fi; \
		n=$$(printf '%s\n' "$$headers" | grep -c '^File: '); \
		[ $$n -gt 50 ] || { printf 'check-lto: only %s members read\n' $$n >&2; exit 1; }; \
		for test in $(STACK_SCAN_TESTS); do \
			$(MAKE) --no-print-directory BUILD_DIR=$$dir CC=$$cc CXX=$$cxx \
				EXTRA_CFLAGS=-flto TEST_GATES= $$dir/apps/$$test$(EXE_EXTENSION) \
				> /dev/null || exit 1; \
			LD_LIBRARY_PATH="$(TEST_LD_PATH)" $$dir/apps/$$test$(EXE_EXTENSION) \
				--gtest_brief=1 --gtest_filter='$(STACK_SCAN_FILTER)' > $$dir/$$test.log 2>&1 \
				|| { cat $$dir/$$test.log; exit 1; }; \
			grep -q '\[  PASSED  \] 1 test' $$dir/$$test.log \
				|| { cat $$dir/$$test.log; printf 'check-lto: the scan of %s did not run\n' $$test >&2; exit 1; }; \
		done; \
		printf 'check-lto: %s, %s members without LTO code, the stack scans pass\n' $$cc $$n; \
	done
else
	@printf 'check-lto: skipped (Linux only)\n'
endif

# The ASan+UBSan tree is built with its own flags (-O1 and the
# instrumentation), and with -Werror a warning that only those flags raise
# fails test-asan while `make test` passes; that went unseen until someone ran
# test-asan, because nothing else built the tree. So `make test` builds every
# ASan+UBSan test program, the sanitized library objects, the test objects and
# the links, without running them: running is test-asan's job. A build that
# adds the sanitizers to the ordinary flags keeps -O2, and GCC warns about
# other things there, so the library alone is built that way too, in a tree of
# its own. Linux only, where the sanitizer is part of the toolchain.
check-sanitizer-build: ## Fail if the ASan+UBSan test programs stop building
ifeq ($(OS_NAME), Linux)
check-sanitizer-build: $(ASAN_TEST_EXECUTABLES)
	@$(MAKE) --no-print-directory BUILD_DIR=$(BUILD_DIR)/O2-asan \
		EXTRA_CFLAGS="$(filter-out -O1,$(ASAN_UBSAN_FLAGS))" TEST_GATES= \
		$(BUILD_DIR)/O2-asan/apps/$(STATIC_TARGET) > /dev/null
	@printf 'The library builds with ASan+UBSan at -O2.\n'
	@printf 'The ASan+UBSan test programs build.\n'
else
	@printf 'check-sanitizer-build: skipped (Linux only)\n'
endif
ASAN_RUNTIME := $(shell $(CC) -print-file-name=libasan.so 2>/dev/null)

test-asan: $(ASAN_TEST_EXECUTABLES) ## Build with ASan+UBSan and run the tests
	@for test_exe in $(ASAN_TEST_EXECUTABLES); do \
		printf '\n### ASan+UBSan %s ###\n\n' "$$(basename $$test_exe)"; \
		LD_PRELOAD="$(ASAN_RUNTIME)$${LD_PRELOAD:+:$$LD_PRELOAD}" \
		LD_LIBRARY_PATH="$(ASAN_APP_DIR):$(LIB_INSTALL_PATH)/$(SUITE)" \
			$$test_exe --gtest_brief=1 || exit 1; \
	done
	@printf '\nASan+UBSan suite clean.\n'

####################################################################
# Fuzzing
####################################################################

FUZZ_CC ?= clang
FUZZ_CXX ?= clang++
FUZZ_CC_OK := $(shell which $(FUZZ_CC) 2>/dev/null)
# -fno-sanitize-recover is not optional here. Without it UBSan prints the
# diagnostic and the run continues, libFuzzer sees no crash, and `make fuzz`
# exits 0 with undefined behaviour in the log: a campaign that cannot fail.
# ASan aborts on its own, so only the UBSan half needed saying.
# implicit-conversion is clang's and not GCC's, so it cannot go in
# UBSAN_CHECKS, which the GCC-built ASan tree shares: `-fsanitize=` rejects
# the name outright there. The fuzz tree is clang, so it gets it, probed the
# same way the hardening flags are - a clang without the check must degrade
# rather than fail to build. It catches the narrowing this code does by the
# thousand, all of it currently explicit; four harnesses were run with it
# enabled and reported nothing.
FUZZ_EXTRA := $(shell printf 'int gsec_fuzz_probe(void);\n' | \
	$(FUZZ_CC) -fsanitize=implicit-conversion -x c -c -o /dev/null - \
	>/dev/null 2>&1 && printf '%s' '-fsanitize=implicit-conversion -fno-sanitize-recover=implicit-conversion')
FUZZ_SAN := -fsanitize=address,$(UBSAN_CHECKS) \
    -fno-sanitize-recover=$(UBSAN_CHECKS) $(FUZZ_EXTRA) \
    -fno-omit-frame-pointer -g -O1 -fstrict-aliasing
FUZZ_LIB_FLAGS := $(FUZZ_SAN) -fsanitize=fuzzer-no-link
FUZZ_BIN_FLAGS := $(FUZZ_SAN) -fsanitize=fuzzer
FUZZ_DIR := $(BUILD_DIR)/fuzz
FUZZ_OBJ_DIR := $(FUZZ_DIR)/objects
FUZZ_FLAGS_STAMP := $(FUZZ_OBJ_DIR)/.flags
FUZZ_APP_DIR := $(FUZZ_DIR)/apps
FUZZ_OBJECTS := $(patsubst src/%.c,$(FUZZ_OBJ_DIR)/%.o,$(SOURCES))
FUZZ_CORPUS := tests/fuzz/corpus
FUZZ_TIME ?= 60

FUZZ_DEPFILES := $(patsubst src/%.c,$(FUZZ_OBJ_DIR)/%.d,$(SOURCES))
-include $(FUZZ_DEPFILES)

$(FUZZ_OBJ_DIR)/%.o: src/%.c $(FUZZ_FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	@$(FUZZ_CC) $(FUZZ_LIB_FLAGS) -std=c17 -w $(INCLUDE) -DGSEC_BUILD \
		-MMD -MP -MF $(@:.o=.d) -c $< -o $@

define fuzz-rule
fuzz-$2: $$(FUZZ_APP_DIR)/$1 ## Build the $2 fuzzer

$$(FUZZ_APP_DIR)/$1: tests/fuzz/$1.cpp $$(wildcard tests/fuzz/*.h) $$(FUZZ_OBJECTS) \
		$$(FUZZ_FLAGS_STAMP) | $(LIBVER_GEN)
	@if [ -z "$$(FUZZ_CC_OK)" ]; then \
		echo "fuzzing requires $$(FUZZ_CXX)"; \
		exit 1; \
	fi
	@mkdir -p $$(@D) $$(FUZZ_CORPUS)/$2
	$$(FUZZ_CXX) $$(FUZZ_BIN_FLAGS) -std=c++20 -w $$(INCLUDE) \
		-o $$@ $$< $$(FUZZ_OBJECTS) $(CUTIL_LIBS)

fuzz-run-$2: $$(FUZZ_APP_DIR)/$1 ## Run the $2 fuzzer for $$(FUZZ_TIME) seconds
	@mkdir -p $$(FUZZ_CORPUS)/$2
	@LD_LIBRARY_PATH="$(TEST_LD_PATH)" $$(FUZZ_APP_DIR)/$1 $$(FUZZ_CORPUS)/$2 \
		-max_total_time=$$(FUZZ_TIME) -print_final_stats=1
endef

$(eval $(call fuzz-rule,fuzz_des,des))
$(eval $(call fuzz-rule,fuzz_rc2,rc2))
$(eval $(call fuzz-rule,fuzz_rc4,rc4))
$(eval $(call fuzz-rule,fuzz_scrypt,scrypt))
$(eval $(call fuzz-rule,fuzz_bcrypt,bcrypt))
$(eval $(call fuzz-rule,fuzz_argon2,argon2))
$(eval $(call fuzz-rule,fuzz_aes,aes))
$(eval $(call fuzz-rule,fuzz_aes_cbc,aes_cbc))
$(eval $(call fuzz-rule,fuzz_aes_ctr,aes_ctr))
$(eval $(call fuzz-rule,fuzz_aes_gcm,aes_gcm))
$(eval $(call fuzz-rule,fuzz_aes_kw,aes_kw))
$(eval $(call fuzz-rule,fuzz_x963kdf,x963kdf))
$(eval $(call fuzz-rule,fuzz_chacha20_poly1305,chacha20_poly1305))
$(eval $(call fuzz-rule,fuzz_x25519,x25519))
$(eval $(call fuzz-rule,fuzz_mlkem512_decaps,mlkem512_decaps))
$(eval $(call fuzz-rule,fuzz_mlkem512_ek,mlkem512_ek))
$(eval $(call fuzz-rule,fuzz_mlkem768_decaps,mlkem768_decaps))
$(eval $(call fuzz-rule,fuzz_mlkem768_ek,mlkem768_ek))
$(eval $(call fuzz-rule,fuzz_mlkem1024_decaps,mlkem1024_decaps))
$(eval $(call fuzz-rule,fuzz_mlkem1024_ek,mlkem1024_ek))
$(eval $(call fuzz-rule,fuzz_mldsa_verify,mldsa_verify))
$(eval $(call fuzz-rule,fuzz_mldsa_sk,mldsa_sk))
$(eval $(call fuzz-rule,fuzz_slhdsa_verify,slhdsa_verify))
$(eval $(call fuzz-rule,fuzz_slhdsa_sk,slhdsa_sk))
$(eval $(call fuzz-rule,fuzz_ed25519,ed25519))
$(eval $(call fuzz-rule,fuzz_ed448,ed448))
$(eval $(call fuzz-rule,fuzz_x448,x448))
$(eval $(call fuzz-rule,fuzz_ecdh_p256,ecdh_p256))
$(eval $(call fuzz-rule,fuzz_ecdh_p384,ecdh_p384))
$(eval $(call fuzz-rule,fuzz_ecdh_brainpool,ecdh_brainpool))
$(eval $(call fuzz-rule,fuzz_ecdsa_brainpool,ecdsa_brainpool))
$(eval $(call fuzz-rule,fuzz_ecdh_p521,ecdh_p521))
$(eval $(call fuzz-rule,fuzz_ecdsa_p256,ecdsa_p256))
$(eval $(call fuzz-rule,fuzz_ecdsa_p384,ecdsa_p384))
$(eval $(call fuzz-rule,fuzz_ecdsa_p521,ecdsa_p521))
$(eval $(call fuzz-rule,fuzz_rsa_verify,rsa_verify))
$(eval $(call fuzz-rule,fuzz_rsa_sign,rsa_sign))
$(eval $(call fuzz-rule,fuzz_rsa_crypt,rsa_crypt))
$(eval $(call fuzz-rule,fuzz_equal,equal))
$(eval $(call fuzz-rule,fuzz_hmac,hmac))
$(eval $(call fuzz-rule,fuzz_hkdf,hkdf))
$(eval $(call fuzz-rule,fuzz_pbkdf2,pbkdf2))
$(eval $(call fuzz-rule,fuzz_wipe,wipe))
$(eval $(call fuzz-rule,fuzz_md5,md5))
$(eval $(call fuzz-rule,fuzz_sha1,sha1))
$(eval $(call fuzz-rule,fuzz_sha256,sha256))
$(eval $(call fuzz-rule,fuzz_sha512,sha512))
$(eval $(call fuzz-rule,fuzz_sha3,sha3))

FUZZERS := aes aes_cbc aes_ctr aes_gcm aes_kw x963kdf des rc2 rc4 scrypt bcrypt argon2 chacha20_poly1305 x25519 mlkem512_decaps mlkem512_ek mlkem768_decaps mlkem768_ek mlkem1024_decaps mlkem1024_ek mldsa_verify mldsa_sk slhdsa_verify slhdsa_sk ed25519 ed448 x448 ecdh_brainpool ecdsa_brainpool ecdh_p256 ecdh_p384 ecdsa_p256 ecdsa_p384 ecdh_p521 ecdsa_p521 rsa_verify rsa_sign rsa_crypt equal wipe hkdf hmac md5 pbkdf2 sha1 sha256 sha512 sha3

fuzz: $(addprefix fuzz-run-,$(FUZZERS)) ## Build and run every fuzzer

# The committed AES corpora, each input run once on every AES implementation,
# numbered from 0 until the harness says there are no more (exit 3), so one
# added later is in the sweep. One this host cannot run exits 77 and is
# reported as skipped, never as passed.
FUZZ_AES := aes aes_cbc aes_ctr aes_gcm

fuzz-replay-aes: $(addprefix $(FUZZ_APP_DIR)/fuzz_,$(FUZZ_AES)) ## Replay the AES corpora once on each AES implementation
	@for f in $(FUZZ_AES); do \
		n=$$(find $(FUZZ_CORPUS)/$$f -type f | wc -l); \
		i=0; \
		while :; do \
			out=$$(LD_LIBRARY_PATH="$(TEST_LD_PATH)" $(FUZZ_APP_DIR)/fuzz_$$f \
				$(FUZZ_CORPUS)/$$f -runs=0 -ignore_remaining_args=1 \
				aes_impl=$$i 2>&1); \
			rc=$$?; \
			name=$$(printf '%s\n' "$$out" | sed -n 's/^aes_impl: \([^ ]*\).*/\1/p' | head -1); \
			if [ $$rc -eq 3 ]; then break; fi; \
			if [ $$rc -eq 77 ]; then \
				printf 'fuzz-replay-aes: %s on %s skipped, not run on this host\n' "$$f" "$$name"; \
			elif [ $$rc -ne 0 ]; then \
				printf '%s\n' "$$out" >&2; \
				printf 'fuzz-replay-aes: %s on %s failed\n' "$$f" "$$name" >&2; \
				exit 1; \
			else \
				printf 'fuzz-replay-aes: %s on %s, %s inputs\n' "$$f" "$$name" "$$n"; \
			fi; \
			i=$$((i + 1)); \
		done; \
	done

fuzz-clean: ## Remove the fuzz build
	-@rm -rf $(FUZZ_DIR)

####################################################################
# Oracles
####################################################################
# The image is built here. `make test` does not need it: check-foundation
# is the gate that the pin files agree, and it has no engine. check-oracle
# asks the image, and a missing image is a failure — the only caller is
# someone who typed the target.

ORACLE := tools/oracle
ORACLE_RUN := python3 $(ORACLE)/oracle_run.py

# The AES examples again, each with its main renamed and linked to
# tools/oracle/aes_impl_main.c, which forces the AES implementation numbered
# GSEC_ORACLE_AES_IMPL first. check-oracle-aes runs the oracle's AES block,
# CTR, GCM (all of Wycheproof's aes_gcm_test.json) and CBC sections once per
# implementation, numbered from 0 until the probe says there are no more, and
# reports one this host cannot run as skipped.
ORACLE_AES := aes aes_cbc aes_ctr aes_gcm
ORACLE_AES_DIR := $(APP_DIR)/oracle-aes
ORACLE_AES_BINS := $(addprefix $(ORACLE_AES_DIR)/,$(addsuffix $(EXE_EXTENSION),$(ORACLE_AES)))

$(ORACLE_AES_DIR)/%$(EXE_EXTENSION): examples/%.c $(ORACLE)/aes_impl_main.c \
		$(APP_DIR)/$(STATIC_TARGET) $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(INCLUDE) -Dmain=example_main -c $< -o $@.example.o
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $(ORACLE)/aes_impl_main.c $@.example.o \
		$(LDFLAGS) $(SECLIBRARY) $(CUTIL_LIBS)

# The ML-KEM example with FIPS 203's deterministic forms added, for the
# Wycheproof cases that give d, z or m. tools/oracle/mlkem_main.c says how.
ORACLE_MLKEM := $(APP_DIR)/oracle-mlkem/mlkem$(EXE_EXTENSION)

$(ORACLE_MLKEM): examples/mlkem.c $(ORACLE)/mlkem_main.c \
		$(APP_DIR)/$(STATIC_TARGET) $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(INCLUDE) -Dmain=example_main -c $< -o $@.example.o
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $(ORACLE)/mlkem_main.c $@.example.o \
		$(LDFLAGS) $(SECLIBRARY) $(CUTIL_LIBS)

# The same for ML-DSA: tools/oracle/mldsa_main.c adds signing with given
# randomness and signing of a message representative.
ORACLE_MLDSA := $(APP_DIR)/oracle-mldsa/mldsa$(EXE_EXTENSION)

$(ORACLE_MLDSA): examples/mldsa.c $(ORACLE)/mldsa_main.c \
		$(APP_DIR)/$(STATIC_TARGET) $(FLAGS_STAMP) | $(LIBVER_GEN)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(INCLUDE) -Dmain=example_main -c $< -o $@.example.o
	$(CC) $(CFLAGS) $(INCLUDE) -o $@ $(ORACLE)/mldsa_main.c $@.example.o \
		$(LDFLAGS) $(SECLIBRARY) $(CUTIL_LIBS)

check-oracle-aes: $(ORACLE_AES_BINS) ## Hold every AES implementation to OpenSSL and Wycheproof
	@i=0; \
	while :; do \
		name=$$(GSEC_ORACLE_AES_IMPL=$$i $(ORACLE_AES_DIR)/aes$(EXE_EXTENSION) --aes-impl-probe); \
		rc=$$?; \
		if [ $$rc -eq 3 ]; then break; fi; \
		if [ $$rc -eq 77 ]; then \
			printf 'check-oracle-aes: %s skipped, not run on this host\n' "$$name"; \
		elif [ $$rc -ne 0 ]; then \
			exit 1; \
		else \
			GSEC_ORACLE_AES_IMPL=$$i GSEC_ORACLE_AES_ONLY=1 GHOTI_ORACLE_REQUIRED=1 \
				GSEC_AES_BIN="$(ORACLE_AES_DIR)/aes$(EXE_EXTENSION)" \
				GSEC_AES_CBC_BIN="$(ORACLE_AES_DIR)/aes_cbc$(EXE_EXTENSION)" \
				GSEC_AES_CTR_BIN="$(ORACLE_AES_DIR)/aes_ctr$(EXE_EXTENSION)" \
				GSEC_AES_GCM_BIN="$(ORACLE_AES_DIR)/aes_gcm$(EXE_EXTENSION)" \
				$(ORACLE_RUN) openssl,wycheproof -- python3 $(ORACLE)/openssl_kat.py \
				> $(ORACLE_AES_DIR)/$$name.log 2>&1; \
			rc=$$?; \
			sed 's/^/check-oracle-aes: '"$$name"': /' $(ORACLE_AES_DIR)/$$name.log; \
			if [ $$rc -ne 0 ]; then \
				printf 'check-oracle-aes: %s disagrees with the oracle\n' "$$name" >&2; \
				exit 1; \
			fi; \
		fi; \
		i=$$((i + 1)); \
	done

oracle-build: ## Build the pinned openssl and Wycheproof image
	docker build -t localhost/ghoti-security-oracle-openssl:3.5.7 \
		-f $(ORACLE)/containers/openssl/Containerfile \
		$(ORACLE)/containers/openssl

oracle-version: ## Print which reference would answer, and fail if none would
	@GHOTI_ORACLE_REQUIRED=1 $(ORACLE_RUN) openssl,wycheproof -- true

check-oracle: $(APP_DIR)/examples/sha256$(EXE_EXTENSION) \
		$(APP_DIR)/examples/hash$(EXE_EXTENSION) \
		$(APP_DIR)/examples/hmac$(EXE_EXTENSION) \
		$(APP_DIR)/examples/hkdf$(EXE_EXTENSION) \
		$(APP_DIR)/examples/x963kdf$(EXE_EXTENSION) \
		$(APP_DIR)/examples/aes_kw$(EXE_EXTENSION) \
		$(APP_DIR)/examples/pbkdf2$(EXE_EXTENSION) \
		$(APP_DIR)/examples/aes$(EXE_EXTENSION) \
		$(APP_DIR)/examples/aes_cbc$(EXE_EXTENSION) \
		$(APP_DIR)/examples/des$(EXE_EXTENSION) \
		$(APP_DIR)/examples/rc2$(EXE_EXTENSION) \
		$(APP_DIR)/examples/rc4$(EXE_EXTENSION) \
		$(APP_DIR)/examples/scrypt$(EXE_EXTENSION) \
		$(APP_DIR)/examples/aes_ctr$(EXE_EXTENSION) \
		$(APP_DIR)/examples/aes_gcm$(EXE_EXTENSION) \
		$(APP_DIR)/examples/chacha20_poly1305$(EXE_EXTENSION) \
		$(APP_DIR)/examples/x25519$(EXE_EXTENSION) \
		$(APP_DIR)/examples/ed25519$(EXE_EXTENSION) \
		$(APP_DIR)/examples/ecdh_p256$(EXE_EXTENSION) \
		$(APP_DIR)/examples/ecdsa_p256$(EXE_EXTENSION) \
		$(APP_DIR)/examples/ecdsa_p384$(EXE_EXTENSION) \
		$(APP_DIR)/examples/ecdsa_p521$(EXE_EXTENSION) \
		$(APP_DIR)/examples/rsa_verify$(EXE_EXTENSION) \
		$(APP_DIR)/examples/argon2$(EXE_EXTENSION) \
		$(APP_DIR)/examples/bcrypt$(EXE_EXTENSION) \
		$(APP_DIR)/examples/ecdh_p384$(EXE_EXTENSION) \
		$(APP_DIR)/examples/ecdh_brainpool$(EXE_EXTENSION) \
		$(APP_DIR)/examples/curve448$(EXE_EXTENSION) \
		$(APP_DIR)/examples/ecdsa_brainpool$(EXE_EXTENSION) \
		$(APP_DIR)/examples/ecdh_p521$(EXE_EXTENSION) \
		$(APP_DIR)/examples/rsa_crypt$(EXE_EXTENSION) \
		$(APP_DIR)/examples/rsa_keygen$(EXE_EXTENSION) \
		$(APP_DIR)/examples/slhdsa$(EXE_EXTENSION) \
		$(ORACLE_MLKEM) $(ORACLE_MLDSA) ## Fail if OpenSSL and this library disagree
	@GHOTI_ORACLE_REQUIRED=1 GSEC_SHA256_BIN="$(APP_DIR)/examples/sha256$(EXE_EXTENSION)" \
		GSEC_HASH_BIN="$(APP_DIR)/examples/hash$(EXE_EXTENSION)" \
		GSEC_HMAC_BIN="$(APP_DIR)/examples/hmac$(EXE_EXTENSION)" \
		GSEC_HKDF_BIN="$(APP_DIR)/examples/hkdf$(EXE_EXTENSION)" \
		GSEC_X963KDF_BIN="$(APP_DIR)/examples/x963kdf$(EXE_EXTENSION)" \
		GSEC_AES_KW_BIN="$(APP_DIR)/examples/aes_kw$(EXE_EXTENSION)" \
		GSEC_PBKDF2_BIN="$(APP_DIR)/examples/pbkdf2$(EXE_EXTENSION)" \
		GSEC_AES_BIN="$(APP_DIR)/examples/aes$(EXE_EXTENSION)" \
		GSEC_AES_CBC_BIN="$(APP_DIR)/examples/aes_cbc$(EXE_EXTENSION)" \
		GSEC_DES_BIN="$(APP_DIR)/examples/des$(EXE_EXTENSION)" \
		GSEC_RC2_BIN="$(APP_DIR)/examples/rc2$(EXE_EXTENSION)" \
		GSEC_RC4_BIN="$(APP_DIR)/examples/rc4$(EXE_EXTENSION)" \
		GSEC_SCRYPT_BIN="$(APP_DIR)/examples/scrypt$(EXE_EXTENSION)" \
		GSEC_AES_CTR_BIN="$(APP_DIR)/examples/aes_ctr$(EXE_EXTENSION)" \
		GSEC_AES_GCM_BIN="$(APP_DIR)/examples/aes_gcm$(EXE_EXTENSION)" \
		GSEC_CHACHA20_POLY1305_BIN="$(APP_DIR)/examples/chacha20_poly1305$(EXE_EXTENSION)" \
		GSEC_X25519_BIN="$(APP_DIR)/examples/x25519$(EXE_EXTENSION)" \
		GSEC_ED25519_BIN="$(APP_DIR)/examples/ed25519$(EXE_EXTENSION)" \
		GSEC_ECDH_P256_BIN="$(APP_DIR)/examples/ecdh_p256$(EXE_EXTENSION)" \
		GSEC_ECDSA_P256_BIN="$(APP_DIR)/examples/ecdsa_p256$(EXE_EXTENSION)" \
		GSEC_ECDSA_P384_BIN="$(APP_DIR)/examples/ecdsa_p384$(EXE_EXTENSION)" \
		GSEC_ECDSA_P521_BIN="$(APP_DIR)/examples/ecdsa_p521$(EXE_EXTENSION)" \
		GSEC_RSA_BIN="$(APP_DIR)/examples/rsa_verify$(EXE_EXTENSION)" \
		GSEC_ARGON2_BIN="$(APP_DIR)/examples/argon2$(EXE_EXTENSION)" \
		GSEC_BCRYPT_BIN="$(APP_DIR)/examples/bcrypt$(EXE_EXTENSION)" \
		GSEC_ECDH_P384_BIN="$(APP_DIR)/examples/ecdh_p384$(EXE_EXTENSION)" \
		GSEC_CURVE448_BIN="$(APP_DIR)/examples/curve448$(EXE_EXTENSION)" \
		GSEC_ECDH_BRAINPOOL_BIN="$(APP_DIR)/examples/ecdh_brainpool$(EXE_EXTENSION)" \
		GSEC_ECDSA_BRAINPOOL_BIN="$(APP_DIR)/examples/ecdsa_brainpool$(EXE_EXTENSION)" \
		GSEC_ECDH_P521_BIN="$(APP_DIR)/examples/ecdh_p521$(EXE_EXTENSION)" \
		GSEC_RSA_CRYPT_BIN="$(APP_DIR)/examples/rsa_crypt$(EXE_EXTENSION)" \
		GSEC_RSA_KEYGEN_BIN="$(APP_DIR)/examples/rsa_keygen$(EXE_EXTENSION)" \
		GSEC_MLKEM_BIN="$(ORACLE_MLKEM)" \
		GSEC_MLDSA_BIN="$(ORACLE_MLDSA)" \
		GSEC_SLHDSA_BIN="$(APP_DIR)/examples/slhdsa$(EXE_EXTENSION)" \
		$(ORACLE_RUN) openssl,wycheproof,libcrypt -- python3 $(ORACLE)/openssl_kat.py

####################################################################
# Install
####################################################################

LDCONF_INSTALL_PATH ?= /etc/ld.so.conf.d
PC_REQUIRES := $(CUTIL_PC)
PKGCONFIG_INSTALL_PATH ?= $(PC_INSTALL_PATH)

install: all ## Install the library
	@mkdir -p $(LIB_INSTALL_PATH)/$(SUITE)
ifeq ($(OS_NAME), Linux)
	@cp $(APP_DIR)/$(TARGET) $(LIB_INSTALL_PATH)/$(SUITE)/
	@ln -f -s $(TARGET) $(LIB_INSTALL_PATH)/$(SUITE)/$(SO_NAME)
	@ln -f -s $(SO_NAME) $(LIB_INSTALL_PATH)/$(SUITE)/$(BASE_NAME)
	@if [ -n "$(LDCONF_INSTALL_PATH)" ]; then mkdir -p $(LDCONF_INSTALL_PATH); fi
	@if [ -n "$(LDCONF_INSTALL_PATH)" ]; then echo "$(LIB_INSTALL_PATH)/$(SUITE)" > $(LDCONF_INSTALL_PATH)/$(SUITE)-$(PROJECT)$(BRANCH).conf; fi
endif
ifeq ($(OS_NAME), Windows)
	@mkdir -p $(BIN_INSTALL_PATH) $(LIB_INSTALL_PATH)/$(SUITE)
	@cp $(APP_DIR)/$(TARGET).a $(LIB_INSTALL_PATH)/$(SUITE)/
	@cp $(APP_DIR)/$(TARGET) $(BIN_INSTALL_PATH)/
endif
	@rm -rf $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	@mkdir -p $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	@if [ -d include/ghoti.io ]; then \
		cp -r include/ghoti.io $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)/ ; \
	fi
	@if [ -d $(GEN_DIR)/ghoti.io ]; then \
		cp -r $(GEN_DIR)/ghoti.io $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)/ ; \
	fi
	@mkdir -p $(PKGCONFIG_INSTALL_PATH)
	@cat pkgconfig/$(SUITE)-$(PROJECT).pc | sed 's/(SUITE)/$(SUITE)/g; s/(PROJECT)/$(PROJECT)/g; s/(BRANCH)/$(BRANCH)/g; s/(VERSION)/$(VERSION)/g; s|(PC_LIB_DIR)|$(PC_LIB_DIR)|g; s|(PC_INCLUDE_DIR)|$(PC_INCLUDE_DIR)|g; s|(REQUIRES)|$(PC_REQUIRES)|g' > $(PKGCONFIG_INSTALL_PATH)/$(SUITE)-$(PROJECT)$(BRANCH).pc
ifeq ($(OS_NAME), Linux)
	@if [ -n "$(LDCONF_INSTALL_PATH)" ]; then ldconfig >> /dev/null 2>&1; fi
endif
	@echo "Ghoti.io $(PROJECT)$(BRANCH) installed"

uninstall: ## Delete the installed files
ifeq ($(OS_NAME), Linux)
	@rm -f $(LIB_INSTALL_PATH)/$(SUITE)/$(BASE_NAME)*
	@rm -f $(LDCONF_INSTALL_PATH)/$(SUITE)-$(PROJECT)$(BRANCH).conf
endif
ifeq ($(OS_NAME), Windows)
	@rm -f $(LIB_INSTALL_PATH)/$(SUITE)/$(TARGET).a
	@rm -f $(BIN_INSTALL_PATH)/$(TARGET)
endif
	@rm -rf $(INCLUDE_INSTALL_PATH)/$(SUITE)/$(PROJECT)$(BRANCH)
	@rm -f $(PKGCONFIG_INSTALL_PATH)/$(SUITE)-$(PROJECT)$(BRANCH).pc
ifeq ($(OS_NAME), Linux)
	@if [ -n "$(LDCONF_INSTALL_PATH)" ]; then ldconfig >> /dev/null 2>&1; fi
endif
	@echo "Ghoti.io $(PROJECT)$(BRANCH) has been uninstalled"

debug: ## Build in DEBUG mode
	make all BUILD=debug

install-debug: ## Install the DEBUG library
	make install BUILD=debug

uninstall-debug: ## Uninstall the DEBUG library
	make uninstall BUILD=debug

test-debug: ## Run the tests in DEBUG mode
	make test BUILD=debug

test-valgrind-debug: ## Valgrind in DEBUG mode
	make test-valgrind BUILD=debug

watch-debug: ## Watch and rebuild in DEBUG mode
	make watch BUILD=debug

test-watch-debug: ## Watch and test in DEBUG mode
	make test-watch BUILD=debug

docs: ## Generate documentation under docs/
	doxygen

docs-pdf: docs ## Generate the PDF manual
	cd ./docs/latex/ && make
	mv -f ./docs/latex/refman.pdf ./docs/$(SUITE)-$(PROJECT)$(BRANCH)-docs.pdf

# The counters are updated atomically where the target has the instructions.
# Some do not (32-bit Arm before armv7, 32-bit PowerPC), and GCC then warns,
# which -Werror makes a failed build. It warns only of code it instruments, so
# the probe asks with --coverage, and writes its notes file in the build tree.
COVERAGE_ATOMIC = $(shell mkdir -p $(COV_BUILD_DIR) && \
	printf 'int gsec_probe(int x);\nint gsec_probe(int x) { return x; }\n' | \
	$(CC) $(BASE_CFLAGS) --coverage -fprofile-update=atomic -x c -c \
		-o $(COV_BUILD_DIR)/atomic_probe.o - >/dev/null 2>&1 && \
	printf '%s' -fprofile-update=atomic)

cloc: ## Count the lines of code used in the project
	cloc src include tests Makefile

coverage: ## Build instrumented, run the tests, and report line coverage
	@rm -rf $(COV_BUILD_DIR)/objects/*.gcda \
		$(COV_BUILD_DIR)/objects/*/*.gcda 2> /dev/null || true
	@status=0; \
	$(MAKE) --no-print-directory test TEST_GATES= \
		BUILD_DIR=$(COV_BUILD_DIR) \
		EXTRA_CFLAGS="--coverage -O0 $(COVERAGE_ATOMIC)" \
		EXTRA_LDFLAGS="--coverage" > /dev/null || status=$$?; \
	if [ $$status -eq 0 ]; then \
		tools/coverage.sh $(COV_BUILD_DIR)/objects || status=$$?; \
	else \
		printf 'coverage: the instrumented test run failed; no report\n' >&2; \
	fi; \
	exit $$status

clean: ## Remove the build directories
	-@rm -rf ./build

help: ## Display this help
	@grep -E '^[ a-zA-Z_-]+:.*?## .*$$' Makefile | sort | sed 's/\([^:]*\):.*## \(.*\)/\1:\2/' | awk -F: '{printf "%-22s %s\n", $$1, $$2}'

####################################################################
# Flag stamps. At the end so they are not the default goal, and so the
# directories they name have already been assigned.
####################################################################

.PHONY: force-flags

$(FLAGS_STAMP): force-flags
	@mkdir -p $(@D)
	@printf '%s\n' '$(AR) $(CC) $(CXX) $(LIB_CFLAGS) $(CFLAGS) $(CXXFLAGS) $(LDFLAGS) $(INCLUDE) $(TEST_DATA) $(SECLIBRARY) $(CUTIL_LIBS) $(SYS_LIBS) $(TESTFLAGS) $(TEST_LDFLAGS) $(OS_SPECIFIC_LIBRARY_NAME_FLAG)' > $@.new
	@cmp -s $@.new $@ 2>/dev/null && rm -f $@.new || mv -f $@.new $@

$(ASAN_FLAGS_STAMP): force-flags
	@mkdir -p $(@D)
	@printf '%s\n' '$(CC) $(CXX) $(ASAN_CFLAGS) $(ASAN_CXXFLAGS) $(ASAN_LDFLAGS) $(INCLUDE) $(TEST_DATA) $(ASAN_SECLIBRARY) $(CUTIL_LIBS) $(TESTFLAGS)' > $@.new
	@cmp -s $@.new $@ 2>/dev/null && rm -f $@.new || mv -f $@.new $@

$(FUZZ_FLAGS_STAMP): force-flags
	@mkdir -p $(@D)
	@printf '%s\n' '$(FUZZ_CC) $(FUZZ_CXX) $(FUZZ_SAN) $(FUZZ_LIB_FLAGS) $(FUZZ_BIN_FLAGS) $(INCLUDE) $(CUTIL_LIBS)' > $@.new
	@cmp -s $@.new $@ 2>/dev/null && rm -f $@.new || mv -f $@.new $@

$(CT_FLAGS_STAMP): force-flags
	@mkdir -p $(@D)
	@printf '%s\n' '$(CC) $(CT_CFLAGS) $(INCLUDE) $(LDFLAGS) $(CUTIL_LIBS)' > $@.new
	@cmp -s $@.new $@ 2>/dev/null && rm -f $@.new || mv -f $@.new $@

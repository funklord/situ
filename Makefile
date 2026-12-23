# situ -- top-level build
#
# Sub-projects (runtime/c, test/generated) are self-contained and are never
# handed an include file from here. Configuration reaches them through the
# environment only, which is what keeps them independently usable: cd into
# runtime/c and `make` works with its own defaults.

PYTHON		?= python3
BUILD_ROOT	?= $(CURDIR)/build

# Toolchain. CROSS_COMPILE is the usual prefix convention; ARCH only names the
# build directory and is not otherwise interpreted. Nothing is compiled at this
# level, so the toolchain is propagated rather than used here.
CROSS_COMPILE	?=
ARCH		?= host
CROSS_AARCH64	?= aarch64-linux-gnu-

# Install location. DESTDIR is honoured for staged/package builds.
PREFIX		?= /usr/local
DESTDIR		?=

WARNFLAGS	:= -Wall -Wextra -Werror -Wconversion -Wsign-conversion
# What the code requires, in every build, kept out of CFLAGS: a CFLAGS
# from the environment replaces a `?=` default whole, and dpkg-buildpackage
# exports its own (`-g -O2` and the hardening), so with everything in CFLAGS
# a package built straight from dpkg had no -std, no warnings and -O2
# (measured 2026-11-25). CFLAGS keeps only what a builder may choose: the
# optimisation and the debug info.
# Each sub-project states the same set for itself, so a run from anywhere
# compiles alike (claude-guidelines inbox 20261123T1244Z); only CFLAGS and
# LDFLAGS are exported to them.
REQUIRED_CFLAGS	:= -std=c11 -pedantic-errors -ffunction-sections -fdata-sections $(WARNFLAGS)
REQUIRED_LDFLAGS := -Wl,--gc-sections
CFLAGS		?= -Os -g
LDFLAGS		?=

BUILD_DIR	:= $(BUILD_ROOT)/$(ARCH)

# The one place the version is stated; situc.__version__ reads the same
# file and `make version-check` holds debian/changelog to it.
VERSION		:= $(shell cat VERSION)
RUNTIME_DIR	:= $(CURDIR)/runtime/c
RUNTIME_INC	:= $(RUNTIME_DIR)
RUNTIME_LIB	:= $(BUILD_DIR)/runtime/libsitu.a
# The embedded walker as a library a program links (26.1227).
WALK_LIB	:= $(BUILD_DIR)/walker/libsitu-walk.a

# GNU make supplies built-in defaults for CC, AR and LD, so `?=` never fires
# for them and an unconditional export would clobber each sub-project's own
# CROSS_COMPILE handling with the host tools. Propagate only what the user
# actually chose, and let CROSS_COMPILE carry the rest.
ifneq ($(origin CC),default)
export CC
endif
ifneq ($(origin AR),default)
export AR
endif
ifneq ($(origin LD),default)
export LD
endif

export CROSS_COMPILE CFLAGS LDFLAGS
export RUNTIME_INC RUNTIME_LIB

# The Python suite in TEST_SHARDS pieces, every Nth test file each (test-py
# below). Ahead of .PHONY, which expands its list where it is read.
TEST_SHARDS ?= 8
TEST_PY_SHARDS := $(addprefix test-py-,$(shell $(PYTHON) -c 'print(*range($(TEST_SHARDS)))'))

.PHONY: all runtime compiler test test-c test-py $(TEST_PY_SHARDS) check typecheck lint bench \
	fuzz fuzz-generated fuzz-cpp fuzz-walker fuzz-walker-differ \
	fuzz-walker-c-differ fuzz-python \
	fuzz-rust test-codec-san \
	veryclean distclean style style-source style-tool style-docs hooks walk-c walk-lib gui gui-example install-gui screenshots FORCE \
	cross cross-test install uninstall clean deb-clean help deb deb-check deb-install-check

all: runtime

help:
	@echo 'situ build targets:'
	@echo '  all        build the C runtime (default)'
	@echo '  test       run the test suite: python and generated C'
	@echo '  test-py    run the compiler test suite only (make -j8: eight pieces at once)'
	@echo '  test-c     build and run the C tests only'
	@echo '  check      everything: style, types, tests, cross'
	@echo '  style      indentation, ASCII and whitespace, plus project.md'
	@echo '  typecheck  mypy over situc, walker, editor, tool and test'
	@echo '  lint       alias for style-source'
	@echo '  hooks      install the commit-message hook from tool/hooks/'
	@echo '  walk       the walker over an image: bin/situ-walk'
	@echo '  walk-c     build the embedded walker: situ-walk-c (0035)'
	@echo '  walk-lib   the embedded walker as libsitu-walk.a, for a program to link'
	@echo '  edit       read a message: bin/situ-edit, -tui (0034)'
	@echo '  gui        build the Qt window: situ-edit-gui, --tui with qtty (0034)'
	@echo '  gui-example  open the window on an NTP reply (GUI_FLAGS=--tui on a terminal)'
	@echo '  install-gui  install situ-edit-gui beside situ-edit (after install)'
	@echo '  screenshots  the README pictures, from this build (doc/screenshot/)'
	@echo '  bench      what the offset cache costs, in all four backends'
	@echo '  fuzz       run every generated harness under libFuzzer + ASan'
	@echo '  fuzz-python  the Python harnesses under atheris (pip install --user atheris)'
	@echo '  fuzz-walker-differ  the Python walker against the Python reader, under atheris'
	@echo '  fuzz-walker-c-differ  the C walker against the C reader, under libFuzzer'
	@echo '  fuzz-rust  the Rust harnesses under cargo-fuzz (cargo install cargo-fuzz)'
	@echo '  test-codec-san  the codec property suites under ASan + UBSan'
	@echo '  cross      compile-only build for aarch64'
	@echo '  cross-test run generated accessors on aarch64 under emulation'
	@echo '  install    install situc and the runtime under PREFIX'
	@echo '  uninstall  remove what install put there'
	@echo '  deb        build situc and libsitu-dev .deb packages'
	@echo '  deb-check  build them, then install into a scratch root and run'
	@echo '  deb-install-check  build them, then install them in throwaway'
	@echo '             hull machines by emerge and apt (host-test)'
	@echo '  clean      remove the build tree'
	@echo ''
	@echo 'Variables: CC AR LD CFLAGS CROSS_COMPILE ARCH BUILD_ROOT PYTHON'
	@echo '           PREFIX DESTDIR (install)  DEB_BUILD_DIR (deb)  HOST_TEST'

runtime:
	@$(MAKE) --no-print-directory -C runtime/c BUILD_DIR='$(BUILD_DIR)/runtime'

check: style typecheck lint test cross-test

test: test-py test-c

# `runtime` is a prerequisite because the Python suite compiles and links C:
# a dozen tests build a generated module against `libsitu.a`, and nothing
# here made the archive before using it. `test-c` had the edge and `test-py`
# did not, and `test` runs the second one first -- so on any tree where the
# archive did not already exist, ten tests failed at the linker. It never
# happened on a machine that had built once, which is every machine this ran
# on until there was CI (26.87).
#
# In TEST_SHARDS pieces, so `make -j8 test` runs them at once: one pytest
# is hours on one core -- a fresh clone measured 2% in fifteen minutes
# (26.1263) -- and the gate here runs eight such pieces in about an hour. A
# plain `make test` runs them one after another, the same suite one pytest
# was. `-Otarget` keeps each piece's output together.
test-py: $(TEST_PY_SHARDS)

$(TEST_PY_SHARDS): test-py-%: runtime
	$(PYTHON) -m pytest -q -rs -p no:cacheprovider $$($(PYTHON) -c 'import glob; print(*sorted(glob.glob("test/unit/test_*.py"))[$*::$(TEST_SHARDS)])')

# The shipped Python runtime is checked too, and was not: `mypy situc tools
# tests` reads the compiler and its suite, and `runtime/python` is neither --
# so the module every generated module imports was the one nothing checked. It
# had four dead `type: ignore` comments, which strict mode calls errors.
#
# `walker` is named for the same reason. It arrived checked only because the
# suite imports it, which is a coverage that disappears the moment a module
# has no test importing it -- the exact shape of the gap above.
#
# `editor` is named on arrival rather than after the same lesson a third
# time (0034).
#
# The oracle libraries are a hard prerequisite here, which is not the
# accommodation the suite makes: `test` skips an oracle whose tool is absent
# and prints that it did, while this refuses to run at all. That asymmetry is
# deliberate. A skipped test still reports honestly on what it did not do,
# whereas an unresolvable import makes the module `Any` -- so mypy would check
# `oracles.py` against nothing and say it was fine, which is the vacuous pass
# in its purest form.
#
# Configuring around it was measured rather than assumed. `ignore_missing_imports`
# for the two modules silences the import errors and leaves the `type: ignore`
# comments they needed reported as unused, because an `Any` module raises no
# `attr-defined` for them to suppress -- so a machine without the libraries
# still fails, with 2 errors instead of 8. Silencing those too needs
# `warn_unused_ignores` off for the file, which withdraws a real check on every
# machine, including the ones that have the libraries, to accommodate the ones
# that do not. Excluding `oracles.py` was rejected for the same reason as the
# `Any`: it reports success over a file nobody checked.
#
# So the requirement stays and only the diagnosis improves. Ten mypy errors
# about missing stubs read as defects in the code; a named prerequisite reads
# as what it is.
TYPECHECK_MODULES := pymodbus paho.mqtt.client

typecheck:
	@for m in $(TYPECHECK_MODULES); do \
		$(PYTHON) -c "import $$m" >/dev/null 2>&1 || { \
			echo "typecheck: needs the python module '$$m', which the" >&2; \
			echo "typecheck: oracles import and mypy must resolve to check" >&2; \
			echo "typecheck: them. Install: python3-pymodbus python3-paho-mqtt" >&2; \
			echo "typecheck: (\`make test\` skips these oracles instead; 22)" >&2; \
			exit 1; }; \
	done
	$(PYTHON) -m mypy situc walker editor tool test
	$(PYTHON) -m mypy --strict runtime/python

# `style` replaced `lint_conventions.py`, and this target kept invoking the
# deleted file -- so `make check`, which lists both, could not run at all.
# Kept as an alias rather than removed: a target name is a surface other
# people and scripts type, and withdrawing one is a convention change rather
# than a repair. Whether `check` should list both is for whoever settles the
# target vocabulary.
lint: style-source

# Not part of `test`, and not a threshold. A wall-clock number belongs to the
# machine that took it (26.30), so this reports and asserts nothing.
bench:
	$(PYTHON) tool/bench.py

# situ-edit-gui, the Qt window of decision 0034, and with qtty the
# same window on a terminal (`situ-edit-gui --tui`). Its own target, not
# all's: it is the one part of situ with a third-party dependency, and the
# terminal frontend that needs only Python is bin/situ-edit-tui. qmake, as
# hull and netcfgd build theirs, out of the tree.
#
# qtty is fetched for `make gui` where it was never checked out, at
# the commit the gitlink names and no other. Without it -- no git, no
# network -- the window is built alone and `make gui` says so, rather than
# a build that quietly has no --tui.
#
# Each dependency's directory is taken from outside (harmonization.md,
# "the leaf decides"): a tree vendoring situ beside its own copy of qtty or
# qtkit sets QTTY_DIR / QTKIT_DIR to that copy, and one copy is built. A
# directory given is never fetched into; absent, the build stops naming the
# variable.
QMAKE       ?= qmake6
QTTY_DIR    ?= qtty
QTTY_LIB     = $(BUILD_DIR)/qtty/lib/libqtty.a
GUI_BIN      = $(BUILD_DIR)/situ-edit-gui
GUI_SOURCES  = $(wildcard gui/*.cpp gui/*.h gui/*.qrc) \
               packaging/se.vibes.situ-edit-gui.svg
# The menu entry's id, reverse-DNS (desktop-entry skill); the binary keeps
# its own name. And the icon's PNG sizes, rendered from the SVG and
# committed under packaging/icon: TDE takes a PNG before an SVG.
GUI_ID         = se.vibes.situ-edit-gui
GUI_ICON_SIZES = 16 22 32 48 64 128

# What a package build hands the window and qtty, added to what the .pro
# files say and never replacing it. dh puts Debian's CPPFLAGS, CXXFLAGS and
# LDFLAGS in the environment, and qmake writes a Makefile that reads none of
# them, so the shipped window had no _FORTIFY_SOURCE, no stack protector and
# no -g -- its -dbgsym package held no debug information (lintian:
# debug-file-with-no-debug-symbols). -O is filtered out because the .pro
# files own the level (-Os); every other flag adds. A plain build, with all
# three unset, hands over nothing and qmake's lines are as they were.
# raidcfgd's handover to qmake is the same shape.
#
# From the environment only: a CXXFLAGS on the command line reaches the
# Makefile qmake writes and replaces its CXXFLAGS -- -Os, -fPIC and every
# -D with it -- so it is refused. CPPFLAGS and LDFLAGS are safe either way,
# since the generated Makefile defines neither.
GUI_HANDED_CXXFLAGS = $(filter-out -O%,$(CPPFLAGS) $(CXXFLAGS))
GUI_HANDED_LFLAGS   = $(LDFLAGS)
ifneq ($(filter gui gui-example install-gui,$(MAKECMDGOALS)),)
ifeq ($(origin CXXFLAGS),command line)
$(error CXXFLAGS on the command line would replace qmake's own; set it in the environment instead: CXXFLAGS='...' $(MAKE) $(MAKECMDGOALS))
endif
endif

ifneq ($(filter gui gui-example install-gui,$(MAKECMDGOALS)),)
ifeq ($(wildcard $(QTTY_DIR)/qtty.pri),)
ifneq ($(QTTY_DIR),qtty)
$(error QTTY_DIR=$(QTTY_DIR) holds no qtty.pri; a directory given is not fetched into)
endif
QTTY_FETCH := $(shell \
	if ! command -v git >/dev/null 2>&1; then \
		echo "make: $(QTTY_DIR)/ is empty and git is not installed." >&2; \
	elif [ -z "$$(git rev-parse --git-common-dir 2>/dev/null)" ]; then \
		echo "make: $(QTTY_DIR)/ is empty and this is not a git checkout." >&2; \
	else \
		echo "make: fetching the $(QTTY_DIR) submodule" >&2; \
		git submodule update --init $(QTTY_DIR) >&2; \
	fi)
endif
endif
GUI_QTTY = $(if $(wildcard $(QTTY_DIR)/qtty.pri),$(QTTY_LIB))

# qtkit, the Qt Widgets pieces the GUIs share (its theme here), fetched as
# qtty is -- at the commit the gitlink names -- and REQUIRED: the window
# has no theme without it, so where it cannot be fetched `make gui` stops
# and says why, rather than building something else.
QTKIT_DIR   ?= qtkit
ifneq ($(filter gui gui-example install-gui,$(MAKECMDGOALS)),)
ifeq ($(wildcard $(QTKIT_DIR)/qtkit.pri),)
ifneq ($(QTKIT_DIR),qtkit)
$(error QTKIT_DIR=$(QTKIT_DIR) holds no qtkit.pri; a directory given is not fetched into)
endif
QTKIT_FETCH := $(shell \
	if ! command -v git >/dev/null 2>&1; then \
		echo "make: $(QTKIT_DIR)/ is empty and git is not installed." >&2; \
	elif [ -z "$$(git rev-parse --git-common-dir 2>/dev/null)" ]; then \
		echo "make: $(QTKIT_DIR)/ is empty and this is not a git checkout." >&2; \
	else \
		echo "make: fetching the $(QTKIT_DIR) submodule" >&2; \
		git submodule update --init $(QTKIT_DIR) >&2; \
	fi)
endif
ifeq ($(wildcard $(QTKIT_DIR)/qtkit.pri),)
$(error $(QTKIT_DIR)/ is not checked out and could not be fetched; the window needs it: git submodule update --init $(QTKIT_DIR))
endif
endif
GUI_SOURCES += $(wildcard $(QTKIT_DIR)/src/*.cpp $(QTKIT_DIR)/src/*.h \
                          $(QTKIT_DIR)/include/qtkit/*.h)

gui: $(GUI_BIN)
	@$(if $(GUI_QTTY),:,echo 'gui: built without qtty ($(QTTY_DIR) is not checked out): no --tui' >&2)

# The flags handed to qmake, rewritten only when they change. qmake reruns
# when they do, and what the old ones compiled is cleaned first: an object
# depends on its sources and not on the flags it was compiled with, so a
# tree built plainly and then with Debian's flags would otherwise link
# hardened objects beside unhardened ones. No stamp means a tree from before
# the handover, which handed nothing. Read from the environment rather than
# pasted into the shell line, so no quote in a flag can end the string.
#
# The guard at the head: make runs a line holding $(MAKE) even under -n, -t
# or -q, and this one writes (harmonization.md). -o Makefile: after a .pro
# edit the generated Makefile would regenerate itself before cleaning, with
# the old flags it recorded, only for the rules below to run qmake again.
GUI_FLAGS_STAMP = $(BUILD_DIR)/gui/flags.stamp
# And how qtty's headers are found for the dependencies, which is part of it:
# a word, so a tree configured before this cleans once and is done.
# qmake looks for an INCLUDEPATH entry one level too high first, so beside a
# ~/src/qtty the objects depended on THAT checkout's headers and were compiled
# with the vendored ones: moving the pin rebuilt nothing that includes them.
# Said here because the .pro is qtty's, and after it is read.
QTTY_DEPENDS = own-headers
$(GUI_FLAGS_STAMP) $(BUILD_DIR)/qtty/Makefile $(BUILD_DIR)/gui/Makefile: \
	export GUI_HANDED_CXXFLAGS := $(GUI_HANDED_CXXFLAGS)
$(GUI_FLAGS_STAMP) $(BUILD_DIR)/qtty/Makefile $(BUILD_DIR)/gui/Makefile: \
	export GUI_HANDED_LFLAGS := $(GUI_HANDED_LFLAGS)
$(GUI_FLAGS_STAMP): FORCE
	@case "$(firstword $(MAKEFLAGS))" in -*) ;; *[ntq]*) exit 0 ;; esac; \
	new="$$GUI_HANDED_CXXFLAGS|$$GUI_HANDED_LFLAGS|$(QTTY_DEPENDS)"; \
	if [ -f '$@' ]; then old=$$(cat '$@'); else old='|'; fi; \
	if [ "$$new" != "$$old" ]; then \
		for d in qtty gui; do \
			[ -f '$(BUILD_DIR)/'$$d/Makefile ] || continue; \
			echo "gui: the flags handed to qmake changed; cleaning $$d"; \
			$(MAKE) --no-print-directory -o Makefile -C '$(BUILD_DIR)/'$$d \
				clean >/dev/null || exit 1; \
		done; \
	elif [ -f '$@' ]; then exit 0; fi; \
	mkdir -p '$(@D)' && printf '%s\n' "$$new" > '$@'

# Which copy of qtty its Makefile was generated from, rewritten only when
# that changes. Without it a tree built before 3a6aeada moved qtty from
# vendor/qtty to the root kept a Makefile naming the old path, which its
# own qmake rule then could not find, and the window never built again.
QTTY_DIR_STAMP = $(BUILD_DIR)/qtty/dir.stamp
$(QTTY_DIR_STAMP): FORCE
	@mkdir -p '$(@D)'
	@printf '%s\n' '$(abspath $(QTTY_DIR))' > '$@.new'
	@if cmp -s '$@.new' '$@'; then rm -f '$@.new'; else mv '$@.new' '$@'; fi

$(BUILD_DIR)/qtty/Makefile: $(QTTY_DIR)/src/src.pro $(QTTY_DIR)/qtty.pri \
                            $(QTTY_DIR_STAMP) $(GUI_FLAGS_STAMP)
	@mkdir -p '$(@D)'
	cd '$(@D)' && $(QMAKE) '$(abspath $(QTTY_DIR))/src/src.pro' \
	    QTTY_LIB_DIR='$(abspath $(BUILD_DIR))/qtty/lib' \
	    "QMAKE_CXXFLAGS+=$$GUI_HANDED_CXXFLAGS" "QMAKE_LFLAGS+=$$GUI_HANDED_LFLAGS" \
	    -after 'CONFIG-=depend_includepath' 'DEPENDPATH+=$$$$INCLUDEPATH'

# FORCE: only qtty's own make knows whether its sources moved; recursing
# every time is a no-op sub-make, and the archive's date moves only on a
# real rebuild.
$(QTTY_LIB): $(BUILD_DIR)/qtty/Makefile FORCE
	$(MAKE) -C '$(BUILD_DIR)/qtty'

FORCE:

# Which copies the window is built from, rewritten only when they change,
# so a changed QTTY_DIR or QTKIT_DIR reruns qmake and an unchanged one
# writes nothing (makefile-hazards: a second make writes no file).
GUI_DIRS_STAMP = $(BUILD_DIR)/gui/dirs.stamp
$(GUI_DIRS_STAMP): FORCE
	@mkdir -p '$(@D)'
	@printf '%s\n' '$(abspath $(QTTY_DIR))' '$(abspath $(QTKIT_DIR))' > '$@.new'
	@if cmp -s '$@.new' '$@'; then rm -f '$@.new'; else mv '$@.new' '$@'; fi

# Written again only when the project, the copies it is built from, or
# whether qtty is there, changes.
# And when VERSION moves, which qmake writes into a header the window includes.
$(BUILD_DIR)/gui/Makefile: gui/gui.pro VERSION $(QTKIT_DIR)/qtkit.pri $(GUI_QTTY) \
                           $(GUI_DIRS_STAMP) $(GUI_FLAGS_STAMP)
	@mkdir -p '$(@D)'
	cd '$(@D)' && $(QMAKE) '$(CURDIR)/gui/gui.pro' \
	    SITU_BUILD='$(abspath $(BUILD_DIR))' \
	    QTTY_DIR='$(abspath $(QTTY_DIR))' QTKIT_DIR='$(abspath $(QTKIT_DIR))' \
	    $(if $(GUI_QTTY),QTTY_LIB_DIR='$(abspath $(BUILD_DIR))/qtty/lib') \
	    "QMAKE_CXXFLAGS+=$$GUI_HANDED_CXXFLAGS" "QMAKE_LFLAGS+=$$GUI_HANDED_LFLAGS"

$(GUI_BIN): $(BUILD_DIR)/gui/Makefile $(GUI_QTTY) $(GUI_SOURCES)
	$(MAKE) -C '$(BUILD_DIR)/gui'

# The window beside the tools it drives: it finds situ-edit and situc next
# to itself first, so it goes in the same bin/ as `make install` puts them.
# Its own target, as hull's and netcfgd's are, so installing situ never
# needs Qt; `make install` first, since the window is nothing without them.
# The README's pictures (harmonization: "Show it"), made from this build
# rather than by hand: the window grabbed headless and `situc advise` as
# SVG text. Overwritten when what they show changes, not per build.
screenshots: gui
	$(PYTHON) tool/screenshot.py '$(GUI_BIN)'

install-gui: gui
	install -Dm755 '$(GUI_BIN)' '$(DESTDIR)$(PREFIX)/bin/situ-edit-gui'
	install -Dm644 packaging/situ-edit-gui.1 \
		'$(DESTDIR)$(PREFIX)/share/man/man1/situ-edit-gui.1'
	@# On the desktop's menu, with its icon (harmonization.md, GUI).
	install -Dm644 packaging/$(GUI_ID).desktop \
		'$(DESTDIR)$(PREFIX)/share/applications/$(GUI_ID).desktop'
	install -Dm644 packaging/$(GUI_ID).svg \
		'$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/$(GUI_ID).svg'
	for n in $(GUI_ICON_SIZES); do \
		install -Dm644 packaging/icon/$$n.png \
			"$(DESTDIR)$(PREFIX)/share/icons/hicolor/$${n}x$${n}/apps/$(GUI_ID).png" \
			|| exit 1; \
	done
	@# The id was `situ-edit-gui` until 2026-11-24: its two files go, so
	@# the menu holds one entry (a launcher pinned to it breaks once).
	rm -f '$(DESTDIR)$(PREFIX)/share/applications/situ-edit-gui.desktop'
	rm -f '$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/situ-edit-gui.svg'
	@# A live install refreshes the desktop's caches, where each tool is
	@# present; a packager's (DESTDIR set) leaves that to dpkg's triggers.
	@if [ -z '$(DESTDIR)' ]; then \
		if command -v update-desktop-database >/dev/null; then \
			update-desktop-database -q '$(PREFIX)/share/applications' || true; fi; \
		if command -v gtk-update-icon-cache >/dev/null; then \
			gtk-update-icon-cache -q -t -f '$(PREFIX)/share/icons/hicolor' || true; fi; \
		if command -v tdebuildsycoca >/dev/null; then \
			tdebuildsycoca >/dev/null 2>&1 || true; fi; \
	fi
	@echo 'installed situ-edit-gui; it needs the Qt 6 Widgets libraries$(if $(GUI_QTTY),, (built without qtty: no --tui))'

# The window, opened on a message the repository ships: NTP's server reply
# from example/ntp's golden vectors -- a real protocol, four nested structs
# to double-click into, and the bytes every backend is held to. Writes only
# that message's hex into the build directory: Save asks where, and nothing
# in the tree is the answer unless it is named. GUI_FLAGS=--tui for the
# same window on this terminal.
GUI_EXAMPLE = $(BUILD_DIR)/gui-example/ntp-server-reply.hex

$(GUI_EXAMPLE): example/ntp/ntp.vectors
	@mkdir -p '$(@D)'
	awk '$$1 == "ntp_packet" && $$2 == "server_reply" { for (i = 3; i <= NF; i++) printf "%s ", $$i; found = 1 } END { exit !found }' $< > '$@.new'
	@mv '$@.new' '$@'

gui-example: gui $(GUI_EXAMPLE)
	SITU_BIN='$(CURDIR)/bin' '$(GUI_BIN)' $(GUI_FLAGS) --hex --struct ntp_packet \
	    example/ntp/ntp.situ '$(GUI_EXAMPLE)'


# The embedded walker (0035): the one 0026 was argued from, and the one a
# device links. Built with the same warnings as the generated code, because
# a reader that needs a relaxed set is one nobody can put in a build.
walk-c: $(BUILD_DIR)/situ-walk-c

$(BUILD_DIR)/situ-walk-c: walker/c/situ_walk.c walker/c/main.c walker/c/situ_walk.h
	@mkdir -p '$(@D)'
	$(CC) $(REQUIRED_CFLAGS) $(CPPFLAGS) $(CFLAGS) -Iwalker/c \
		walker/c/situ_walk.c walker/c/main.c \
		$(REQUIRED_LDFLAGS) $(LDFLAGS) -o $@

# The same walker as a library, for a program that reads a format it learns
# at run time -- a store created with its record layout -- through a packed
# image rather than generated code (26.1227). Installed beside libsitu.a, and
# its two source files under share/situc/walker/c for a tree that vendors
# rather than links, as the embedded builds do.
walk-lib: $(WALK_LIB)

$(WALK_LIB): walker/c/situ_walk.c walker/c/situ_walk.h
	@mkdir -p '$(@D)'
	$(CC) $(REQUIRED_CFLAGS) $(CPPFLAGS) $(CFLAGS) -Iwalker/c \
		-c walker/c/situ_walk.c -o '$(@D)/situ_walk.o'
	rm -f '$@'
	$(CROSS_COMPILE)ar rcs '$@' '$(@D)/situ_walk.o'

test-c: runtime
	@$(MAKE) --no-print-directory -C test/generated BUILD_DIR='$(BUILD_DIR)/tests' test

# Not part of `test`: minutes rather than seconds, and a compiler `test` does
# not need. FUZZ_SECONDS is per harness.
fuzz:
	@$(MAKE) --no-print-directory -C test/generated BUILD_DIR='$(BUILD_DIR)/tests' fuzz

# The two halves, so a caller with a time budget can take one. `fuzz` is
# both and is what somebody at a terminal means.
fuzz-generated:
	@$(MAKE) --no-print-directory -C test/generated BUILD_DIR='$(BUILD_DIR)/tests' fuzz-generated

fuzz-cpp:
	@$(MAKE) --no-print-directory -C test/generated BUILD_DIR='$(BUILD_DIR)/tests' fuzz-cpp

fuzz-walker:
	@$(MAKE) --no-print-directory -C test/generated BUILD_DIR='$(BUILD_DIR)/tests' fuzz-walker

# The Python walker against the generated Python reader, under atheris with
# the walk instrumented (26.1142). Not in `fuzz`: atheris is not packaged
# for Debian.
fuzz-walker-differ:
	@$(MAKE) --no-print-directory -C test/generated BUILD_DIR='$(BUILD_DIR)/tests' fuzz-walker-differ

# The C walker's verdict against the generated C reader's, under libFuzzer
# (26.1152). Not in `fuzz`, which gates on crashes rather than answers.
fuzz-walker-c-differ:
	@$(MAKE) --no-print-directory -C test/generated BUILD_DIR='$(BUILD_DIR)/tests' fuzz-walker-c-differ

# The Python and Rust harnesses under their own engines, atheris and
# cargo-fuzz. Neither is packaged for Debian, so neither is in `fuzz`.
fuzz-python:
	@$(MAKE) --no-print-directory -C test/generated BUILD_DIR='$(BUILD_DIR)/tests' fuzz-python

fuzz-rust:
	@$(MAKE) --no-print-directory -C test/generated BUILD_DIR='$(BUILD_DIR)/tests' fuzz-rust

# The codec property suites rebuilt under a sanitizer. `test-c` runs them with
# the ordinary compiler, where the hostile-input property's guard catches a
# write past the output capacity; an over-read needs the redzone this gets
# (26.826, 26.827). Separate because it needs clang, as `fuzz` does.
test-codec-san:
	@$(MAKE) --no-print-directory -C test/generated BUILD_DIR='$(BUILD_DIR)/tests' test-codec-san

# aarch64 has a cross compiler here but no cmocka build and no emulator, so
# the cross target compiles the runtime warning-clean and stops there.
# See doc/decision/0004-aarch64-compile-only.md.
#
# CROSS_COMPILE goes on the command line, not the environment, so that it
# outranks anything this level exported.
cross:
	@$(MAKE) --no-print-directory \
		CROSS_COMPILE='$(CROSS_AARCH64)' ARCH=aarch64 runtime

# Behavioural, not just warning-clean: the generated accessors are run on
# aarch64 under emulation, and compiled big endian with a static assertion on
# the byte-order marker. See doc/decision/0007-cross-architecture-testing.md.
cross-test:
	@$(MAKE) --no-print-directory -C test/cross BUILD_DIR='$(BUILD_DIR)/cross' check

# situc is a Python program with no dependencies, so installing it is copying
# the package and a launcher that finds it. Section 24 requires it to run from
# a bare interpreter -- no pip, no virtualenv, no network -- because the build
# machine it has to vendor into may have none of them.
#
# `runtime` rather than `$(RUNTIME_LIB)`: the library is built by a sub-make and
# nothing at this level has a rule that produces that path, so naming the file
# made `make install` work only where a previous build had already left one
# there. From a clean tree it stopped with "No rule to make target", which is
# the first command a packager runs.
install: runtime walk-lib
	install -d '$(DESTDIR)$(PREFIX)/lib/situc'
	find situc -name '*.py' -exec install -Dm644 '{}' '$(DESTDIR)$(PREFIX)/lib/{}' \;
	@# The schemas, laid out exactly as they are here. `import std "..."`
	@# resolves under this directory, so mirroring the tree is what makes one
	@# path name the same file whether situ is installed or run in place --
	@# `import std "std/kernels.situ"`, `import std "example/ipv4/ipv4.situ"`.
	@#
	@# The examples ship because they were written to be used and read, not
	@# only to be tested against. `example/designed.txt` says which of them
	@# situ invented rather than described, and ships with them: a described
	@# schema can be imported and held to a real specification, a designed one
	@# names no external authority.
	@#
	@# Only the schemas and the committed contracts beside them -- the map and
	@# the wire file are what a consumer diffs in review. Vectors stay here:
	@# they are this suite's inputs, some of them large, and nothing installed
	@# reads them.
	install -d '$(DESTDIR)$(PREFIX)/share/situc/std'
	install -m644 std/*.situ '$(DESTDIR)$(PREFIX)/share/situc/std'
	install -m644 example/designed.txt '$(DESTDIR)$(PREFIX)/share/situc/example/designed.txt' \
		2>/dev/null || { install -d '$(DESTDIR)$(PREFIX)/share/situc/example'; \
		install -m644 example/designed.txt '$(DESTDIR)$(PREFIX)/share/situc/example'; }
	@# One directory per schema, as here, so a rename of this tree's layout is
	@# a rename of the installed one and needs no change to any import.
	for dir in example/*/; do \
		name=$$(basename "$$dir"); \
		[ -f "$$dir$$name.situ" ] || continue; \
		install -d "$(DESTDIR)$(PREFIX)/share/situc/example/$$name"; \
		install -m644 "$$dir$$name.situ" "$$dir$$name.situ.map" \
			"$$dir$$name.situ.wire" \
			"$(DESTDIR)$(PREFIX)/share/situc/example/$$name"; \
	done
	install -Dm644 runtime/python/situ_runtime.py \
		'$(DESTDIR)$(PREFIX)/lib/situc/_runtime/situ_runtime.py'
	@# VERSION ships beside the module: situc.__version__ reads it, and
	@# without it the installed package fails on import while the source
	@# tree works fine.
	install -Dm644 VERSION '$(DESTDIR)$(PREFIX)/lib/situc/VERSION'
	install -Dm755 bin/situc '$(DESTDIR)$(PREFIX)/bin/situc'
	@# The walker is a second program, not a mode of the first: decision
	@# 0026 keeps the compiler and the interpreter apart, and installing
	@# them from one rule is as close as they get.
	find walker -name '*.py' -exec install -Dm644 '{}' \
		'$(DESTDIR)$(PREFIX)/lib/{}' \;
	install -Dm755 bin/situ-walk '$(DESTDIR)$(PREFIX)/bin/situ-walk'
	@# The editor and its frontends. `editor/` is pure stdlib, like the rest
	@# of the tool, and imports no compiler (0026, 0034).
	find editor -name '*.py' -exec install -Dm644 '{}' '$(DESTDIR)$(PREFIX)/lib/{}' \;
	install -Dm755 bin/situ-edit '$(DESTDIR)$(PREFIX)/bin/situ-edit'
	install -Dm755 bin/situ-edit-tui '$(DESTDIR)$(PREFIX)/bin/situ-edit-tui'
	install -Dm644 runtime/c/situ.h '$(DESTDIR)$(PREFIX)/include/situ.h'
	install -Dm644 runtime/cpp/situ.hpp '$(DESTDIR)$(PREFIX)/include/situ.hpp'
	@# And every language's, laid out as here: generated Rust and Python have
	@# no include path to find theirs on, and a consumer that vendors one
	@# copies it from the situc it generated with (26.1411).
	for f in c/situ.h c/situ.c cpp/situ.hpp python/situ_runtime.py rust/situ_rt.rs; do \
		install -Dm644 "runtime/$$f" \
			"$(DESTDIR)$(PREFIX)/share/situc/runtime/$$f" || exit 1; \
	done
	install -Dm644 '$(RUNTIME_LIB)' '$(DESTDIR)$(PREFIX)/lib/libsitu.a'
	install -Dm644 walker/c/situ_walk.h '$(DESTDIR)$(PREFIX)/include/situ_walk.h'
	install -Dm644 '$(WALK_LIB)' '$(DESTDIR)$(PREFIX)/lib/libsitu-walk.a'
	install -Dm644 walker/c/situ_walk.c '$(DESTDIR)$(PREFIX)/share/situc/walker/c/situ_walk.c'
	install -Dm644 walker/c/situ_walk.h '$(DESTDIR)$(PREFIX)/share/situc/walker/c/situ_walk.h'
	@# The manual page ships from here rather than from debhelper, so that a
	@# source install gets `man situc` too. It was previously installed only
	@# by the deb, which left the one complete command reference reachable
	@# only to people who did not build from the tree.
	install -Dm644 packaging/situc.1 \
		'$(DESTDIR)$(PREFIX)/share/man/man1/situc.1'
	@# A manual page per command in bin/ (Debian policy 12.1, lintian).
	for page in situ-edit situ-edit-tui situ-walk; do \
		install -Dm644 packaging/$$page.1 \
			"$(DESTDIR)$(PREFIX)/share/man/man1/$$page.1" || exit 1; \
	done
	@echo 'installed situc to $(DESTDIR)$(PREFIX)/bin/situc'

uninstall:
	rm -rf '$(DESTDIR)$(PREFIX)/lib/situc' '$(DESTDIR)$(PREFIX)/share/situc'
	rm -rf '$(DESTDIR)$(PREFIX)/lib/walker'
	rm -f '$(DESTDIR)$(PREFIX)/bin/situc' '$(DESTDIR)$(PREFIX)/bin/situ-walk'
	@# The editor, which install has put in place since 0034 and this
	@# never took away: lib/editor and both frontends outlived every
	@# uninstall. And the window, where install-gui put it.
	rm -rf '$(DESTDIR)$(PREFIX)/lib/editor'
	rm -f '$(DESTDIR)$(PREFIX)/bin/situ-edit' '$(DESTDIR)$(PREFIX)/bin/situ-edit-tui'
	rm -f '$(DESTDIR)$(PREFIX)/bin/situ-edit-gui'
	rm -f '$(DESTDIR)$(PREFIX)/share/applications/$(GUI_ID).desktop'
	rm -f '$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/$(GUI_ID).svg'
	for n in $(GUI_ICON_SIZES); do \
		rm -f "$(DESTDIR)$(PREFIX)/share/icons/hicolor/$${n}x$${n}/apps/$(GUI_ID).png"; \
	done
	@# The names before the reverse-DNS id (2026-11-24).
	rm -f '$(DESTDIR)$(PREFIX)/share/applications/situ-edit-gui.desktop'
	rm -f '$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/situ-edit-gui.svg'
	rm -f '$(DESTDIR)$(PREFIX)/include/situ.h' '$(DESTDIR)$(PREFIX)/include/situ.hpp'
	rm -f '$(DESTDIR)$(PREFIX)/lib/libsitu.a'
	rm -f '$(DESTDIR)$(PREFIX)/include/situ_walk.h'
	rm -f '$(DESTDIR)$(PREFIX)/lib/libsitu-walk.a'
	rm -f '$(DESTDIR)$(PREFIX)/share/man/man1/situc.1'
	rm -f '$(DESTDIR)$(PREFIX)/share/man/man1/situ-edit.1'
	rm -f '$(DESTDIR)$(PREFIX)/share/man/man1/situ-edit-tui.1'
	rm -f '$(DESTDIR)$(PREFIX)/share/man/man1/situ-walk.1'
	rm -f '$(DESTDIR)$(PREFIX)/share/man/man1/situ-edit-gui.1'

# -- packaging ---------------------------------------------------------------
#
# `situc` and `libsitu-dev` are two packages because they do not have the
# same architecture: `situc` is Python and runs anywhere, `libsitu.a` is
# compiled objects and does not. One package would have to claim the
# narrower of the two, which would make the schema compiler uninstallable on
# every machine it was not built on -- for a tool whose whole purpose is
# generating code for targets other than the build host, exactly the wrong
# way round. `situ-edit-gui` is the window. See packaging/README.md.
#
# The version is VERSION, and the maintainer is in debian/control and
# debian/changelog; nothing here overrides either.
DEB_DIR		:= $(BUILD_ROOT)/deb
# The package build's own object tree, at the root and not under
# BUILD_ROOT: debian/rules builds with BUILD_ROOT set to it. dpkg's flags
# are not a plain build's, so sharing build/ would rebuild everything at
# each switch between `make` and `make deb`. debian/rules states the same
# default; this one is for `make clean`.
DEB_BUILD_DIR	?= build-deb

# Removing a directory wholesale is allowed for a staging tree this rule
# created and nothing else, and only after checking the path resolved to what
# it should: an unset or mistyped variable in `rm -rf $(VAR)` is precisely how
# a build target eats a source tree. Every removal below goes through here.
deb_discard = \
	test -n '$(1)' || { echo 'deb: empty path, refusing to remove'; exit 1; }; \
	case '$(1)' in \
		'$(DEB_DIR)'|'$(DEB_DIR)'/*) rm -rf '$(1)' ;; \
		*) echo 'deb: $(1) is not under $(DEB_DIR); refusing'; exit 1 ;; \
	esac

# Native Debian packaging: debian/ holds the metadata, debhelper does the
# work and splits the tree into situc and libsitu-dev.
# `$(DEB_DIR)` and not `$(BUILD_DIR)/deb`: the two are different directories
# whenever ARCH is set, which is always, since BUILD_DIR is BUILD_ROOT/ARCH.
# This rule wrote the packages to one and `deb-check`, `deb_discard` and the
# clean targets all named the other, so the verification step could not find
# what the build had just produced and every package survived `veryclean`.
deb: version-check
	@test -n "$(DEB_DIR)" || { echo "deb: DEB_DIR is empty, refusing" >&2; exit 1; }
	@# Without CFLAGS and LDFLAGS: this Makefile exports them for its
	@# sub-projects, and dh hands dpkg's flags only to a build that has none,
	@# so a package made here got this tree's and none of Debian's hardening.
	@# Debian's builders call dpkg-buildpackage with neither; so does this.
	@#
	@# -nc, so a second `make deb` compiles nothing: without it
	@# dpkg-buildpackage first runs debian/rules clean, which is this
	@# file's distclean, and every package was built from nothing -- with
	@# the previous packages deleted along with build/. The stamp goes
	@# first: while dh finds it, it skips the whole build sequence and
	@# packages whatever the last build left, edits or not. And
	@# debian/.debhelper, debhelper's own working state, which only the
	@# skipped clean removes: dh_strip adds each build's debug file to
	@# dbgsym-root there and dh_prep never empties it, so with -nc alone
	@# situ-edit-gui-dbgsym shipped the debug files of every binary
	@# built before (four after four builds, measured). Not dh_clean,
	@# which also deletes every *.orig, *.rej and *~ in the tree. A
	@# from-clean package is `make clean deb`.
	@#
	@# And debian/files, which each build adds its own to: the last
	@# version's .buildinfo stayed named there and had been moved away, so
	@# the first build after a new VERSION stopped at dpkg-genchanges.
	rm -f debian/debhelper-build-stamp debian/files
	rm -rf debian/.debhelper
	env -u CFLAGS -u LDFLAGS dpkg-buildpackage -b -us -uc -nc
	@mkdir -p '$(DEB_DIR)'
	@# The last version's first: `deb-check` unpacks what is here.
	@rm -f '$(DEB_DIR)'/situc_*.deb '$(DEB_DIR)'/libsitu-dev_*.deb \
	       '$(DEB_DIR)'/situ-edit-gui_*.deb \
	       '$(DEB_DIR)'/situ-edit-gui-dbgsym_*.deb \
	       '$(DEB_DIR)'/situ_*.buildinfo '$(DEB_DIR)'/situ_*.changes
	@for f in ../situc_$(VERSION)_*.deb \
	          ../libsitu-dev_$(VERSION)_*.deb \
	          ../situ-edit-gui_$(VERSION)_*.deb \
	          ../situ-edit-gui-dbgsym_$(VERSION)_*.deb \
	          ../situ_$(VERSION)_*.buildinfo ../situ_$(VERSION)_*.changes; do \
		[ -e "$$f" ] && mv -f "$$f" '$(DEB_DIR)/' || true; \
	done
	@ls -1 '$(DEB_DIR)'/*.deb

# The VERSION file is the source; debian/changelog is checked against it.
#
# Two readers, and the second one is the point. This used to call
# `dpkg-parsechangelog` alone and print "skipped" when it was absent -- a
# check reporting success over nothing, on exactly the machine least likely
# to have dpkg-dev installed. The topmost changelog entry *is* the current
# version, by the format's own definition, so `sed` can read it and there is
# no machine where this has to give up.
#
# `dpkg-parsechangelog` is still asked where it exists, and the two are
# compared with each other rather than one being preferred. That is what
# keeps the fallback honest: a path that only ever runs where nothing can
# check it is a path that is wrong the first time it matters.
version-check:
	@file=$$(cat VERSION); \
	line=$$(sed -n '1s/^[^ ]* (\([^)]*\)).*/\1/p' debian/changelog); \
	if [ -z "$$line" ]; then \
		echo "version-check: debian/changelog line 1 names no version" >&2; \
		sed -n '1p' debian/changelog >&2; \
		exit 1; \
	fi; \
	tool=$$(dpkg-parsechangelog -SVersion 2>/dev/null); \
	if [ -n "$$tool" ] && [ "$$tool" != "$$line" ]; then \
		echo "version-check: dpkg-parsechangelog reads $$tool where" >&2; \
		echo "               line 1 reads $$line -- this rule's own" >&2; \
		echo "               fallback is wrong, not the changelog" >&2; \
		exit 1; \
	fi; \
	if [ "$$file" != "$$line" ]; then \
		echo "version-check: VERSION says $$file but" >&2; \
		echo "               debian/changelog says $$line" >&2; \
		exit 1; \
	fi; \
	if [ -n "$$tool" ]; then \
		echo "version-check: $$file, in step (both readers agree)"; \
	else \
		echo "version-check: $$file, in step (no dpkg-dev; read line 1)"; \
	fi

deb-check: deb
	@$(call deb_discard,$(DEB_DIR)/root)
	@mkdir -p '$(DEB_DIR)/root'
	@# One version, VERSION's, in all of them and in what one asks of
	@# another, or apt refuses them together.
	@for deb in '$(DEB_DIR)'/*.deb; do \
		got=$$(dpkg-deb -f "$$deb" Version); \
		[ "$$got" = '$(VERSION)' ] || { echo "deb-check: $$deb is $$got" >&2; exit 1; }; \
	done
	@dpkg-deb -f '$(DEB_DIR)'/situ-edit-gui_*.deb Depends \
		| grep -qF 'situc (= $(VERSION))' \
		|| { echo "deb-check: the window asks for another situc" >&2; exit 1; }
	@for deb in '$(DEB_DIR)'/*.deb; do dpkg-deb -x "$$deb" '$(DEB_DIR)/root'; done
	@# Nothing installed names the directory it was built in: packages of one
	@# source are compared to find a fault, and have to be the same bytes
	@# wherever they were built (holder, 2026-12-10; 26.1412).
	@found=$$(grep -rlF '$(CURDIR)/' '$(DEB_DIR)/root/usr'); \
	if [ -n "$$found" ]; then \
		echo "deb-check: built-in path in: $$found" >&2; exit 1; fi
	@# Asked of the programs: a version-check that read the files passed a
	@# window that said the last one.
	@for program in situc situ-edit-gui; do \
		said=$$(QT_QPA_PLATFORM=offscreen \
			'$(DEB_DIR)/root/usr/bin/'$$program --version | head -1); \
		echo "$$said"; \
		[ "$$said" = "$$program $(VERSION)" ] || { \
			echo "deb-check: $$program is not $(VERSION)" >&2; exit 1; }; \
	done
	@cd '$(DEB_DIR)/root' && ./usr/bin/situc build --target c \
		'$(CURDIR)/example/modbus/modbus.situ' --out . >/dev/null
	@$(CC) -std=c11 $(WARNFLAGS) -c '$(DEB_DIR)/root/modbus.c' \
		-I'$(DEB_DIR)/root/usr/include' -o '$(DEB_DIR)/root/modbus.o'
	@# `verify` runs the accessors in memory, so it needs the Python runtime
	@# the package installs beside the module. It was missing at first, and
	@# nothing noticed until it was run from a scratch root.
	@'$(DEB_DIR)/root/usr/bin/situc' verify \
		'$(CURDIR)/example/arp/arp.situ' '$(CURDIR)/example/arp/arp.vectors'
	@echo 'deb-check: the installed situc built a schema against the installed runtime'

# The packages installed where a user would install them, before debrepo is
# given them (holder, 2026-12-23: testing on a spare machine "is a mistake",
# hull being for exactly this). `host-test` puts the three into a throwaway
# Devuan machine with debrepo as its source -- by emerge and by apt, two
# machines at once -- and passes only where both installs held, `dpkg
# --audit` is silent, each package is at its file's version and the check
# below passed in each: the programs say this version, the module is
# compiled, and an installed example is mapped and built. The examples are
# installed without their vectors, and the image has no compiler, so
# `verify` and the C build stay in `deb-check`. The debug symbols are not tested:
# `debrepo add --untested` for them. `host-test` is the guidelines' tool
# until debrepo's package carries it; HOST_TEST= names another.
HOST_TEST ?= $(HOME)/.claude/tool/host-test
deb-install-check: deb
	@command -v '$(HOST_TEST)' >/dev/null 2>&1 || [ -x '$(HOST_TEST)' ] || { \
		echo "deb-install-check: no host-test at $(HOST_TEST); give HOST_TEST=" >&2; exit 1; }
	@'$(HOST_TEST)' '$(DEB_DIR)'/situc_$(VERSION)_all.deb \
		'$(DEB_DIR)'/libsitu-dev_$(VERSION)_amd64.deb \
		'$(DEB_DIR)'/situ-edit-gui_$(VERSION)_amd64.deb -- \
		"situc --version | head -1 | grep -qx 'situc $(VERSION)' && \
		 QT_QPA_PLATFORM=offscreen situ-edit-gui --version | head -1 | grep -qx 'situ-edit-gui $(VERSION)' && \
		 test \$$(find /usr/lib/situc -name '*.pyc' | wc -l) -gt 100 && \
		 situc map /usr/share/situc/example/arp/arp.situ >/dev/null && \
		 situc build --target python /usr/share/situc/example/arp/arp.situ --out /tmp/arp >/dev/null 2>&1 && \
		 test -s /tmp/arp/arp.py"

clean: deb-clean
	@$(MAKE) --no-print-directory -C runtime/c BUILD_DIR='$(BUILD_DIR)/runtime' clean
	@$(MAKE) --no-print-directory -C test/generated BUILD_DIR='$(BUILD_DIR)/tests' clean
	@$(MAKE) --no-print-directory -C test/cross BUILD_DIR='$(BUILD_DIR)/cross' clean
	rm -rf '$(BUILD_ROOT)'
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
	rm -rf .mypy_cache .pytest_cache

# The package's object tree alone: what debian/rules' clean runs, so a bare
# dpkg-buildpackage no longer takes the plain build (and every package in
# it) through `distclean`. Removed whole only once the name is known to be
# a relative path below this tree holding nothing tracked.
deb-clean:
	@d='$(DEB_BUILD_DIR)'; \
	case "$$d" in ''|.|./|..|../*|/*|*/..|*/../*) \
		echo "deb-clean: DEB_BUILD_DIR='$$d' is not a directory below this tree; not removing it" >&2; \
		exit 1 ;; \
	esac; \
	if [ -n "$$(git ls-files -- "$$d" 2>/dev/null | head -n 1)" ]; then \
		echo "deb-clean: $$d holds tracked files; not removing it" >&2; exit 1; \
	fi; \
	echo "rm -rf '$$d'"; rm -rf "$$d"

# The shared style gate: one tool, copied verbatim from
# ~/.claude/tool/style_gate.py into every private project. It refuses to
# run against a collapsed file list, so a pass means it actually looked.
style: style-tool style-source style-docs

# The style gate's own suite, run ahead of the gate's verdict. A checker
# that has stopped inspecting anything passes exactly as loudly as one
# that works, so its pass is worth reading only once its suite has.
# tool/test_style_gate.py arrives beside tool/style_gate.py and was
# carried here unrun until 2026-11-12, on the holder's word.
style-tool:
	$(PYTHON) tool/test_style_gate.py

style-source:
	$(PYTHON) tool/style_gate.py check

# project.md is authoritative, so it is held to the tree: a heading
# that appears twice means whichever one you find, the other is the
# one with the answer.
style-docs:
	$(PYTHON) tool/style_gate.py docs

# The clean ladder, matching the sibling projects. `clean` already removes
# the build root; `veryclean` adds the packaging output, `distclean` the
# editor and tool droppings.
veryclean: clean
	rm -rf packaging/out dist

# **`distclean` no longer sweeps the tree for editor droppings.** `*~`,
# `*.swp` and `*.orig` are not build output: they belong to somebody's
# editor, and a `.orig` belongs to a merge they may be in the middle of.
# The sweep was also unbounded -- `find .` walks `.git`, and it was measured
# deleting files in there. `git clean -xdn` lists that class and is the
# person's call rather than the build system's.
#
# What is left is what the tooling here really wrote. The two names are
# grouped so that both are reached: `-a` binds tighter than `-o`, so
# `-name a -o -name b -type d -prune -exec rm` runs the action on b alone
# and silently leaves every a in place. A sibling had exactly that and
# removed no `__pycache__` at all. Both caches are named exactly and are
# disposable by construction; `.git` is pruned and every removal is
# printed, because a clean target that deletes silently cannot be checked.
distclean: veryclean
	@find . -name .git -prune -o \
	        \( -name __pycache__ -o -name .pytest_cache \) \
	        -type d -prune -print -exec rm -rf {} +

# The commit-msg hook lives in the tree so it is reviewable, survives a
# clone, and can be kept in sync. .git/hooks is untracked, so a hook that
# exists only there enforces a rule nobody can see and vanishes silently on
# a fresh clone.
# **Where the hooks live is git's question, not the filesystem's.** This
# asked `test -d .git`, which is false in a linked worktree and in a
# submodule checkout: there `.git` is a regular FILE naming the real
# gitdir, and both are git repositories. So `make hooks` refused with
# "not a git repository" inside one that is.
#
# Testing -e instead would only move the failure one line down, because
# the install writes into `.git/hooks/`, which is not a directory there
# either. Asking git answers both halves at once, and from a worktree it
# returns the MAIN repository's hooks directory -- which is the one git
# actually runs.
#
# git's absence is reported as its own thing rather than as "not a git
# repository", which would be a message naming a cause nothing tested.
hooks:
	@if ! command -v git >/dev/null 2>&1; then \
		echo "hooks: git is not installed, so there is nowhere to install to." >&2; \
		exit 1; \
	fi; \
	dir=$$(git rev-parse --git-common-dir 2>/dev/null); \
	if [ -z "$$dir" ]; then \
		echo "hooks: not a git repository, so there is nowhere to install to." >&2; \
		exit 1; \
	fi; \
	set -e; \
	mkdir -p "$$dir/hooks"; \
	install -m 0755 tool/hooks/commit-msg "$$dir/hooks/commit-msg"; \
	echo "hooks: commit-msg installed from tool/hooks/ into $$dir/hooks/"

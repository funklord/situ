# Tests over the situ runtime and, from phase 4, over generated code.
#
# Self-contained: builds standalone against ../../runtime/c. The parent
# overrides RUNTIME_INC and RUNTIME_LIB through the environment so it can
# point this at a per-architecture build directory.

CROSS_COMPILE	?=

# See the note in runtime/c/Makefile: CC and LD have built-in defaults, so
# `?=` never fires and `origin` is the only way to tell a built-in from a
# deliberate choice.
ifeq ($(origin CC),default)
CC		:= $(CROSS_COMPILE)gcc
endif
ifeq ($(origin LD),default)
LD		:= $(CC)
endif

WARNFLAGS	:= -Wall -Wextra -Werror -Wconversion -Wsign-conversion
# -Os, as the shipped build is: a suite compiled at another level has never
# seen the code that ships. Run from the root, the root's CFLAGS win.
# What the code requires, in every build, kept out of CFLAGS: a CFLAGS
# from the environment replaces a `?=` default whole, and dpkg-buildpackage
# exports its own (`-g -O2` and the hardening), so with everything in CFLAGS
# a package built straight from dpkg had no -std, no warnings and -O2
# (measured 2026-11-25). CFLAGS keeps only what a builder may choose: the
# optimisation and the debug info.
# Section collection as the shipped build: run from the root this suite
# always had it, through the CFLAGS and LDFLAGS exported to it.
REQUIRED_CFLAGS	:= -std=c11 -pedantic-errors -ffunction-sections -fdata-sections $(WARNFLAGS)
REQUIRED_LDFLAGS := -Wl,--gc-sections
CFLAGS		?= -Os -g
LDFLAGS		?=

BUILD_DIR	?= build

# Standalone defaults: build the runtime here if the parent did not.
RUNTIME_INC	?= ../../runtime/c
RUNTIME_LIB	?= $(BUILD_DIR)/runtime/libsitu.a

# Every test is compiled twice: the checked build exercises the bounds and
# generation assertions, the release build proves they compile out cleanly.
TESTS		:= test_runtime test_header test_tiff test_message test_protobuf \
		   test_packet test_kernels test_sqlite test_bmp test_icmp \
		   test_spans
BINS		:= $(TESTS:%=$(BUILD_DIR)/%) $(TESTS:%=$(BUILD_DIR)/%_checked)

# Schemas whose generated accessors are exercised here. The code is generated
# into the build tree rather than committed, so a codegen change cannot leave a
# stale copy behind.
PYTHON		?= python3
SITUC		?= $(PYTHON) -m situc.cli
GEN_DIR		:= $(BUILD_DIR)/gen

# Schemas are named by their path relative to the repository root, so an
# example can be exercised where it lives rather than copied here to drift.
#
# Every example is here, not a sample: `gen-checks` derives its suite from the
# schema, so adding one costs nothing to maintain and buys executed generated
# code for whatever construct it uses. Before this, half the constructs in the
# language had generated code that compiled and had never run.
SCHEMAS		:= test/schema/header.situ test/schema/edges.situ \
		   test/schema/lenient.situ test/schema/padded.situ \
		   test/schema/native.situ test/schema/bit_runs.situ \
		   test/schema/shared.situ test/schema/importer.situ \
		   example/arp/arp.situ example/ble/ble.situ example/bmp/bmp.situ \
		   example/coap/coap.situ example/cpio/cpio.situ \
		   example/ustar/ustar.situ example/pcap/pcap.situ \
		   example/gitidx/gitidx.situ \
		   example/dns/dns.situ example/dnsname/dnsname.situ example/dtls/dtls.situ example/ethernet/ethernet.situ example/http/http.situ \
		   example/icmp/icmp.situ example/ipv6ext/ipv6ext.situ example/ipv4/ipv4.situ \
		   example/id3/id3.situ \
		   example/json/json.situ \
		   example/message/message.situ example/modbus/modbus.situ \
		   example/keystore/keystore.situ \
		   example/bitcoin/bitcoin.situ \
		   example/cbor/cbor.situ \
		   example/hpack/hpack.situ \
		   example/wasm/wasm.situ \
		   example/matroska/matroska.situ \
		   example/flac/flac.situ \
		   example/git/git.situ \
		   example/riff/riff.situ \
		   example/elf/elf.situ example/zip/zip.situ example/dhcp/dhcp.situ example/gpt/gpt.situ example/gif/gif.situ example/icmpv6/icmpv6.situ example/jpeg/jpeg.situ example/ext4/ext4.situ example/fat/fat.situ example/bgp/bgp.situ example/zstd/zstd.situ \
		   example/isobmff/isobmff.situ example/websocket/websocket.situ \
		   example/http2/http2.situ example/gzip/gzip.situ \
		   example/pcapng/pcapng.situ example/mpegts/mpegts.situ \
		   example/pe/pe.situ example/ssh/ssh.situ \
		   example/opentype/opentype.situ example/tzif/tzif.situ \
		   example/gettext/gettext.situ \
		   example/classfile/classfile.situ example/cff/cff.situ example/dex/dex.situ \
		   example/kafka/kafka.situ example/stun/stun.situ \
		   example/squashfs/squashfs.situ example/tga/tga.situ \
		   example/gitdelta/gitdelta.situ \
		   example/ogg/ogg.situ example/msgpack/msgpack.situ \
		   example/mpa/mpa.situ \
		   example/pci/pci.situ \
		   example/sctp/sctp.situ \
		   example/smbios/smbios.situ \
		   example/ubx/ubx.situ \
		   example/mqtt/mqtt.situ example/mqtt5/mqtt5.situ \
		   example/quic/quic.situ \
		   example/x509/x509.situ example/xz/xz.situ \
		   example/netlink/netlink.situ \
		   example/ntp/ntp.situ \
		   example/packet/packet.situ example/pes/pes.situ example/pickle/pickle.situ \
		   example/radiotap/radiotap.situ \
		   example/png/png.situ \
		   example/dbus/dbus.situ \
		   example/h264/h264.situ \
		   example/lz4/lz4.situ \
		   example/openpgp/openpgp.situ \
		   example/postgres/postgres.situ \
		   example/protobuf/protobuf.situ \
		   example/register/register.situ example/rtc/rtc.situ example/rtp/rtp.situ \
		   example/smtp/smtp.situ \
		   example/sexpr/sexpr.situ \
		   example/sqlite/sqlite.situ \
		   example/slip/slip.situ \
		   example/tcp/tcp.situ \
		   example/telemetry/telemetry.situ example/tiff/tiff.situ \
		   example/tls/tls.situ \
		   example/udp/udp.situ example/usb/usb.situ \
		   std/kernels.situ std/image.situ std/grammars.situ
GEN_NAMES	:= $(notdir $(basename $(SCHEMAS)))
GEN_HEADERS	:= $(GEN_NAMES:%=$(GEN_DIR)/%.h)
GEN_OBJS	:= $(GEN_NAMES:%=$(GEN_DIR)/%.o)

# Generated golden-vector suites and fuzz harnesses, built alongside the
# hand-written tests. The vector suites are plain programs; the fuzz harness is
# built standalone so a harness nobody can compile cannot go unnoticed.
# Where the tree is, needed here rather than two hundred lines down because
# VECTOR_SCHEMAS asks the filesystem a question and `:=` answers it now.
REPO_ROOT	:= $(abspath ../..)

# Schemas with golden vectors beside them, in the `gen-tests` format. This was
# `header` alone, and one schema is a sample of the constructs that schema
# happens to have -- the argument FUZZ_SCHEMAS above already makes. `bmp` is
# among them because its vectors are two files ImageMagick wrote (26.35).
#
# DERIVED by asking which schemas have a `.vectors` beside them, for
# RELATE_NAMES' reason below: a hand-kept list is a second answer to a
# question the filesystem already answers, and the two drift in the
# direction nobody notices -- a corpus file that is never run looks exactly
# like one that passes. Measured when this became a wildcard: the list named
# nine and fourteen exist, so `json`, `packet`, `tcp`, `tiff` and `udp` had
# 32 vectors between them that nothing had ever executed. All five built and
# passed on the first run, and a deliberately wrong expectation in
# `example/json/json.vectors` was watched failing, so they discriminate.
VECTOR_SCHEMAS	:= $(sort $(notdir $(basename \
		   $(wildcard $(SCHEMAS:%.situ=$(REPO_ROOT)/%.vectors)))))
VECTOR_BINS	:= $(VECTOR_SCHEMAS:%=$(BUILD_DIR)/%_vectors)

# Fuzz harnesses, for every schema. This was `header` alone once: the harness
# declared `buf[SITU_X_SIZE_FIXED]` for every struct, and that macro exists
# only where a struct has one size, so `gen-fuzz` emitted C that did not
# compile for anything with a length field, a `[remaining]` tail or a
# delimiter -- and nothing noticed, because the one harness built here was
# over a schema that had none of them.
#
# The answer then was to add `edges`, one schema carrying the shapes that had
# been missing. Which held until a variant turned up: `gen-fuzz` reached for a
# sub-view a variant does not have, and nothing noticed, because neither of
# the two schemas built here had one.
#
# So: all of them, the way CHECK_BINS already does. An artifact compiled for a
# sample of schemas is tested for the constructs that sample happens to
# contain, and which constructs those are is not a thing anyone chose.
FUZZ_SCHEMAS	:= $(GEN_NAMES)
FUZZ_BINS	:= $(FUZZ_SCHEMAS:%=$(BUILD_DIR)/%_fuzz)

# The capability-conformance suites, one per schema, generated from the schema
# alone. These are what hold the emitted accessors to what the map claims.
CHECK_BINS	:= $(GEN_NAMES:%=$(BUILD_DIR)/%_checks)

# The conformance harness, generated and *run*. It calls the ABI of section
# 13.2a under the symbol a codec's `impl` binds, so `test/schema/edges.situ`
# -- which binds `doubling` to `my_doubling` -- gets a suite that links against
# `codec_impl.c` beside this file and executes.
#
# It had never run. The harness named `situ_codec_<codec>_encode`, which is not
# what the accessors call and not what any `impl` binds, so it could not be
# linked with an implementation this repository produces; compiling it was the
# most that could be said (26.35).
#
# `std/codecs.situ` still only compiles, and now emits a stated refusal per
# signature rather than a suite: it is a library of contracts with no `impl` at
# all, which is what it is for.
CODEC_SUITE	:= $(GEN_DIR)/codecs_codec_tests.o
CODEC_BINS	:= $(BUILD_DIR)/edges_codec_tests \
		   $(BUILD_DIR)/kernels_codec_tests

# Which generated objects each test needs. Linking all of them into every
# binary would collide: two schemas may both declare a `Header`, and each
# generates its own accessors for it.
OBJS_test_runtime	:=
OBJS_test_header	:= $(GEN_DIR)/header.o
OBJS_test_tiff		:= $(GEN_DIR)/tiff.o
OBJS_test_message	:= $(GEN_DIR)/message.o
OBJS_test_protobuf	:= $(GEN_DIR)/protobuf.o
OBJS_test_packet	:= $(GEN_DIR)/packet.o
OBJS_test_kernels	:= $(GEN_DIR)/kernels.o $(GEN_DIR)/kernels_derived.o
OBJS_test_sqlite	:= $(GEN_DIR)/sqlite.o
OBJS_test_bmp		:= $(GEN_DIR)/bmp.o
OBJS_test_icmp		:= $(GEN_DIR)/icmp.o
# The scattered ABI needs the mask behind it, so this one links the
# implementation as well as the generated accessors.
OBJS_test_spans		:= $(GEN_DIR)/edges.o codec_impl.c

# The per-test object lists are named after the target, so the prerequisites
# have to be expanded a second time to see them. Without this a test linking a
# generated object nobody else needs fails at the linker rather than building
# it (which is how test_kernels first failed).
.SECONDEXPANSION:

.PHONY: all test clean generate fuzz fuzz-generated fuzz-cpp \
	fuzz-walker fuzz-walker-differ fuzz-walker-c-differ fuzz-python \
	fuzz-rust run-fuzz \
	test-codec-san

all: $(BINS) $(VECTOR_BINS) $(FUZZ_BINS) $(CHECK_BINS) $(CODEC_SUITE) \
	$(CODEC_BINS)

generate: $(GEN_HEADERS)

# One rule per schema, because they live in different directories and a single
# pattern rule cannot serve both. situc runs from the repository root so
# `python3 -m situc.cli` finds the package; GEN_DIR may be absolute (parent) or
# relative (standalone), so it is resolved before the directory change.
#
# Built at `--layer converse` rather than the default: a rung emits every file
# the rung below emits, byte-identical, plus new ones, so the accessors these
# suites have always checked are unchanged while `<name>_frame.h` and
# `<name>_converse.h` arrive beside them for the ones that now check the reader
# and the conversation table. The headers are side effects of this recipe
# rather than targets of their own, which is what keeps make from treating
# them as intermediates and deleting them between runs.
#
# Not `drive`: rung 6 owns I/O, and what it emits is not something a suite
# built out of buffers can execute. The ladder stops here for the same reason
# the checks do.
define situ_generate
$$(GEN_DIR)/$(notdir $(basename $(1))).h $$(GEN_DIR)/$(notdir $(basename $(1))).c: \
		$$(REPO_ROOT)/$(1) $$(SITUC_SOURCES)
	@mkdir -p '$$(GEN_DIR)'
	cd '$$(REPO_ROOT)' && $$(SITUC) build '$(1)' --layer converse \
		--out '$$(abspath $$(GEN_DIR))'
endef

# Generated code depends on the generator, which make cannot see from the
# schema alone. Without this a codegen change leaves the whole suite running
# against stale output and passing -- which is exactly how the validator bug
# below survived a full `make test` after it was fixed. The shared codegen
# modules too: `codegen/instance.py` decides which generated checks exist,
# and a change there left matroska's suite running a check it no longer
# writes (26.1466).
SITUC_SOURCES	:= $(wildcard $(REPO_ROOT)/situc/*.py) \
		   $(wildcard $(REPO_ROOT)/situc/codegen/*.py) \
		   $(wildcard $(REPO_ROOT)/situc/codegen/c/*.py)

$(foreach schema,$(SCHEMAS),$(eval $(call situ_generate,$(schema))))

# Which schema each generated name came from, so the checks rule can find it.
$(foreach schema,$(SCHEMAS),\
	$(eval SCHEMA_$(notdir $(basename $(schema))) := $(schema)))

# And where its vectors are, which is beside it. The rule below hardcoded
# `test/schema/`, so a vector file could only exist for a schema in that one
# directory -- the same shape as the compile checks that globbed `example/`
# and never read `edges.situ` (26.31).
$(foreach name,$(VECTOR_SCHEMAS),\
	$(eval VECTORS_$(name) := $(basename $(SCHEMA_$(name))).vectors))

# Which schemas declare a relation, and therefore have a predicate for the
# checks suite to call. Derived by reading them rather than listed: this file
# is already the third answer to "which schemas are there" (26.31), and a
# fourth kept in step by hand is exactly how a relation comes to be generated
# and linked by nothing. Reading the list this file already names means the
# two cannot disagree.
RELATE_NAMES	:= $(sort $(notdir $(basename \
		   $(shell grep -l '^relation ' $(SCHEMAS:%=$(REPO_ROOT)/%) 2>/dev/null))))

$(foreach name,$(RELATE_NAMES),\
	$(eval RELATE_OBJS_$(name) := $(GEN_DIR)/$(name)_relate.o))

# Keep the relation sources, and name them rather than writing a bare
# `.SECONDARY:` that would catch every pattern rule in the file.
#
# Make deletes an intermediate once it has served its purpose, and then does
# not rebuild a *missing* one when the thing depending on it already exists.
# The header is what the checks suite includes while the object is what it
# links, so the first build passed, the header was deleted as spent, and the
# second build failed compiling a suite whose header no longer existed. A
# build bug that appears only on the second run is the expensive kind, and
# this is the third time this repository has met that rule.
#
# The fuzz sources are here for a second reason: the `fuzz` summary reads them
# to say how many harnesses could actually have failed. Two schemas generate
# an empty `LLVMFuzzerTestOneInput` -- `std/kernels.situ` declares no struct,
# and a register is a bus transaction rather than bytes off a wire -- and a
# count that includes them reports more tests than exist. Deleted as spent,
# they were unreadable by the time the summary ran.
# The walker images are here for the plain reason: each is a `situc pack`
# run, and deleted as spent they are 37 of them again on the next build.
.SECONDARY: $(RELATE_NAMES:%=$(GEN_DIR)/%_relate.c) \
	    $(RELATE_NAMES:%=$(GEN_DIR)/%_relate.h) \
	    $(FUZZ_SCHEMAS:%=$(GEN_DIR)/%_fuzz.c) \
	    $(FUZZ_SCHEMAS:%=$(GEN_DIR)/%_walk_image.h) \
	    $(FUZZ_SCHEMAS:%=$(GEN_DIR)/%_cpp_fuzz.cpp) \
	    $(FUZZ_SCHEMAS:%=$(GEN_DIR)/%.hpp)

$(GEN_DIR)/%.o: $(GEN_DIR)/%.c $(GEN_DIR)/%.h
	$(CC) $(REQUIRED_CFLAGS) $(CFLAGS) -I'$(RUNTIME_INC)' -I'$(GEN_DIR)' -c $< -o $@

# The checks and runner every suite here uses, written from the module the
# generated suites carry them from, so the two cannot drift (26.977). No
# test framework: what these need is a C compiler and the runtime.
$(GEN_DIR)/situ_check.h: $(REPO_ROOT)/situc/codegen/c/selfcheck.py
	@mkdir -p '$(@D)'
	cd '$(REPO_ROOT)' && $(PYTHON) -c 'import sys; from situc.codegen.c.selfcheck import header; sys.stdout.write(header())' > '$(abspath $@)'

$(BUILD_DIR)/%_checked: %.c $(GEN_DIR)/situ_check.h $(RUNTIME_LIB) $(GEN_OBJS) \
		$$(OBJS_$$*)
	@mkdir -p '$(@D)'
	$(CC) $(REQUIRED_CFLAGS) $(CFLAGS) -DSITU_CHECKED -I'$(RUNTIME_INC)' -I'$(GEN_DIR)' \
		$< $(OBJS_$*) $(RUNTIME_LIB) $(REQUIRED_LDFLAGS) $(LDFLAGS) -o $@

$(BUILD_DIR)/%: %.c $(GEN_DIR)/situ_check.h $(RUNTIME_LIB) $(GEN_OBJS) \
		$$(OBJS_$$*)
	@mkdir -p '$(@D)'
	$(CC) $(REQUIRED_CFLAGS) $(CFLAGS) -I'$(RUNTIME_INC)' -I'$(GEN_DIR)' \
		$< $(OBJS_$*) $(RUNTIME_LIB) $(REQUIRED_LDFLAGS) $(LDFLAGS) -o $@

# Standalone fallback: only reached when the parent did not supply a library.
$(BUILD_DIR)/runtime/libsitu.a:
	@$(MAKE) --no-print-directory -C ../../runtime/c \
		BUILD_DIR='$(abspath $(BUILD_DIR))/runtime'

# BUILD_DIR may be absolute (parent) or relative (standalone), so resolve the
# invocation rather than blindly prefixing './'.
$(GEN_DIR)/%_vectors.c: $(REPO_ROOT)/$$(SCHEMA_$$*) \
		$(REPO_ROOT)/$$(VECTORS_$$*) $(SITUC_SOURCES)
	@mkdir -p '$(GEN_DIR)'
	cd '$(REPO_ROOT)' && $(SITUC) gen-tests '$(SCHEMA_$*)' \
		'$(VECTORS_$*)' --out '$(abspath $(GEN_DIR))'

$(GEN_DIR)/codecs_codec_tests.c: $(REPO_ROOT)/std/codecs.situ $(SITUC_SOURCES)
	@mkdir -p '$(GEN_DIR)'
	cd '$(REPO_ROOT)' && $(SITUC) gen-codec-tests std/codecs.situ \
		--out '$(abspath $(GEN_DIR))'

$(GEN_DIR)/codecs_codec_tests.o: $(GEN_DIR)/codecs_codec_tests.c
	$(CC) $(REQUIRED_CFLAGS) $(CFLAGS) -I'$(RUNTIME_INC)' -I'$(GEN_DIR)' -c $< -o $@

# The runnable one: `edges.situ` binds `doubling` to `my_doubling`, which
# `codec_impl.c` implements against 13.2a's ABI.
$(GEN_DIR)/edges_codec_tests.c: $(REPO_ROOT)/test/schema/edges.situ \
		$(SITUC_SOURCES)
	@mkdir -p '$(GEN_DIR)'
	cd '$(REPO_ROOT)' && $(SITUC) gen-codec-tests test/schema/edges.situ \
		--out '$(abspath $(GEN_DIR))'

# `edges_derived.o` as well as the hand-written implementations: the schema
# binds tier-1 codecs to `codec_impl.c` and also describes a tier-2 one, whose
# implementation situ writes itself. Both tiers get a property suite in the
# same file, so both have to be linked into it.
$(BUILD_DIR)/edges_codec_tests: $(GEN_DIR)/edges_codec_tests.c codec_impl.c \
		$(GEN_DIR)/edges_derived.o $(RUNTIME_LIB)
	@mkdir -p '$(@D)'
	$(CC) $(REQUIRED_CFLAGS) $(CFLAGS) -I'$(RUNTIME_INC)' -I'$(GEN_DIR)' \
		$< codec_impl.c $(GEN_DIR)/edges_derived.o $(RUNTIME_LIB) \
		$(REQUIRED_LDFLAGS) $(LDFLAGS) -o $@

# And the tier-2 half: the property tests for every codec `std/kernels.situ`
# describes, run against the implementations `gen-derived` writes from the same
# descriptions. Nothing supplies anything here -- both sides are generated,
# which is what a derived codec means.
$(GEN_DIR)/kernels_codec_tests.c: $(REPO_ROOT)/std/kernels.situ $(SITUC_SOURCES)
	@mkdir -p '$(GEN_DIR)'
	cd '$(REPO_ROOT)' && $(SITUC) gen-codec-tests std/kernels.situ \
		--out '$(abspath $(GEN_DIR))'

$(BUILD_DIR)/kernels_codec_tests: $(GEN_DIR)/kernels_codec_tests.c \
		$(GEN_DIR)/kernels_derived.o $(RUNTIME_LIB)
	@mkdir -p '$(@D)'
	$(CC) $(REQUIRED_CFLAGS) $(CFLAGS) -I'$(RUNTIME_INC)' -I'$(GEN_DIR)' \
		$< $(GEN_DIR)/kernels_derived.o $(RUNTIME_LIB) $(REQUIRED_LDFLAGS) $(LDFLAGS) \
		-o $@

$(GEN_DIR)/%_fuzz.c: $(GEN_DIR)/%.h $(SITUC_SOURCES)
	cd '$(REPO_ROOT)' && $(SITUC) gen-fuzz '$(SCHEMA_$*)' \
		--out '$(abspath $(GEN_DIR))'

# The packed layout image, as a C array the walker harness compiles in. A
# walker trusts its image -- that is the schema -- so it is fixed and the
# message is what the fuzzer supplies. Written through a temporary and
# renamed, so an interrupted `situc pack` leaves no half-written header for
# the next build to include.
# The C++ header, which this suite otherwise has no use for -- everything
# here compiles C. The fuzz harness is the first thing in `test/generated`
# that needs one, so the rule arrives with it rather than earlier.
$(GEN_DIR)/%.hpp: $(SITUC_SOURCES)
	@mkdir -p '$(@D)'
	cd '$(REPO_ROOT)' && $(SITUC) build '$(SCHEMA_$*)' --target cpp \
		--out '$(abspath $(GEN_DIR))'

$(GEN_DIR)/%_cpp_fuzz.cpp: $(GEN_DIR)/%.hpp $(SITUC_SOURCES)
	cd '$(REPO_ROOT)' && $(SITUC) gen-fuzz '$(SCHEMA_$*)' --target cpp \
		--out '$(abspath $(GEN_DIR))'

$(GEN_DIR)/%_walk_image.h: $(SITUC_SOURCES)
	@mkdir -p '$(@D)'
	cd '$(REPO_ROOT)' && $(SITUC) pack '$(SCHEMA_$*)' > '$(abspath $@).bin'
	$(PYTHON) -c "import sys; \
	  b = open(sys.argv[1] + '.bin', 'rb').read(); \
	  rows = ',\n\t'.join(', '.join('0x%02x' % x for x in b[i:i+12]) \
	                       for i in range(0, len(b), 12)); \
	  open(sys.argv[1] + '.tmp', 'w').write( \
	    '/* generated: situc pack -- do not edit. */\n' \
	    'static const unsigned char IMAGE_BLOB[] = {\n\t%s\n};\n' % rows)" \
	  '$(abspath $@)'
	mv '$@.tmp' '$@'
	rm -f '$@.bin'

# The derived implementations, generated beside the accessors from the same
# kernel descriptions. That they come from one source is the whole point of
# tier 2, so they are built from one command run.
$(GEN_DIR)/%_derived.c: $(GEN_DIR)/%.h $(SITUC_SOURCES)
	cd '$(REPO_ROOT)' && $(SITUC) gen-derived '$(SCHEMA_$*)' \
		--out '$(abspath $(GEN_DIR))'

$(GEN_DIR)/%_derived.o: $(GEN_DIR)/%_derived.c
	$(CC) $(REQUIRED_CFLAGS) $(CFLAGS) -I'$(RUNTIME_INC)' -I'$(GEN_DIR)' -c $< -o $@

$(GEN_DIR)/%_checks.c: $(GEN_DIR)/%.h $(SITUC_SOURCES)
	cd '$(REPO_ROOT)' && $(SITUC) gen-checks '$(SCHEMA_$*)' \
		--out '$(abspath $(GEN_DIR))'

# The predicate a relation compiles to. `situc build` at the default rung does
# not emit it, so a schema that declares one needs this second invocation --
# and the checks suite calls it, which is what makes rung 3 executed rather
# than merely generated. The rung emits the view-level files again on the way
# past, byte-identical, so the only cost is one rebuild of the object below.
$(GEN_DIR)/%_relate.c $(GEN_DIR)/%_relate.h: $(REPO_ROOT)/$$(SCHEMA_$$*) \
		$(SITUC_SOURCES)
	@mkdir -p '$(GEN_DIR)'
	cd '$(REPO_ROOT)' && $(SITUC) build '$(SCHEMA_$*)' --layer relate \
		--out '$(abspath $(GEN_DIR))'

$(BUILD_DIR)/%_checks: $(GEN_DIR)/%_checks.c $(GEN_DIR)/%.o \
		$$(RELATE_OBJS_$$*) $(RUNTIME_LIB)
	@mkdir -p '$(@D)'
	$(CC) $(REQUIRED_CFLAGS) $(CFLAGS) -I'$(RUNTIME_INC)' -I'$(GEN_DIR)' \
		$< $(GEN_DIR)/$*.o $(RELATE_OBJS_$*) $(RUNTIME_LIB) $(REQUIRED_LDFLAGS) $(LDFLAGS) \
		-o $@

$(BUILD_DIR)/%_vectors: $(GEN_DIR)/%_vectors.c $(GEN_DIR)/%.o $(RUNTIME_LIB)
	@mkdir -p '$(@D)'
	$(CC) $(REQUIRED_CFLAGS) $(CFLAGS) -I'$(RUNTIME_INC)' -I'$(GEN_DIR)' \
		$< $(GEN_DIR)/$*.o $(RUNTIME_LIB) $(REQUIRED_LDFLAGS) $(LDFLAGS) -o $@

# A relation between two of one message is asked of the fuzzed pair too,
# DHCP's answer to its query, so its object is linked as the checks' is.
$(BUILD_DIR)/%_fuzz: $(GEN_DIR)/%_fuzz.c $(GEN_DIR)/%.o \
		$$(RELATE_OBJS_$$*) $(RUNTIME_LIB)
	@mkdir -p '$(@D)'
	$(CC) $(REQUIRED_CFLAGS) $(CFLAGS) -DSITU_FUZZ_STANDALONE -I'$(RUNTIME_INC)' -I'$(GEN_DIR)' \
		$< $(GEN_DIR)/$*.o $(RELATE_OBJS_$*) $(RUNTIME_LIB) $(REQUIRED_LDFLAGS) $(LDFLAGS) -o $@

test: all
	@for t in $(BINS) $(VECTOR_BINS) $(CHECK_BINS) $(CODEC_BINS); do \
		echo "--- $$t"; \
		case "$$t" in /*) "$$t";; *) "./$$t";; esac || exit 1; \
	done
	@# The fuzz harnesses get a handful of inputs each, enough to catch a
	@# harness that no longer runs. Fuzzing them properly is `make fuzz`,
	@# which needs a compiler with libFuzzer and takes as long as it is told.
	@#
	@# 256 bytes rather than 32, because a harness returns at its struct's
	@# SIZE_MIN and the dispatcher spends one byte choosing the struct: at 32
	@# it reached 168 of the 181 structs in this tree and returned
	@# immediately for the other 13, `cpio_entry` at 111 and `keystore` at 87
	@# among them. Those 13 include both schemas whose sealed interiors this
	@# harness now opens, so the smoke test was silent about exactly the code
	@# that had just stopped being unreachable. An input below the floor is
	@# not a weak test of a struct, it is no test of it. 1024 since ustar
	@# (26.948), whose header is one 512-byte block; 2048 since gitidx,
	@# whose index is 1072 bytes before it holds a single object; 4096 since
	@# ext4 (26.1582), whose boot sector and superblock are 2048 together.
	@for t in $(FUZZ_BINS); do \
		echo "--- $$t (smoke)"; \
		for i in 0 1 2 3 4 5 6 7; do \
			head -c 4096 /dev/urandom | { case "$$t" in /*) "$$t";; *) "./$$t";; esac; } \
				|| exit 1; \
		done; \
	done

# -- the codec suites under a sanitizer -------------------------------------
#
# The hostile-input property (26.826, 26.827) catches a WRITE past the output
# capacity with a guard byte, which works under the ordinary test compiler and
# is why it was built that way. An over-READ it cannot see at all: the input
# sits inside a `SITU_CODEC_MAX_INPUT` array, so reading past `n` stays in
# bounds of the object and no guard is between.
#
# ASan redzones a stack array, so it sees a read past the array itself -- and
# the sweeps reach `MAX_INPUT` exactly for that reason, since any shorter
# length leaves slack ASan cannot distinguish from legitimate use. UBSan is
# here for the same reason `fuzz` has it: this is bit and byte manipulation,
# and shift exponents and index arithmetic are what it reads.
#
# `-fno-sanitize-recover=undefined` is load-bearing exactly as it is above: a
# UBSan report with recovery leaves the harness exiting 0, which is a gate
# that prints a finding and passes.
#
# Separate from `test` because it needs a compiler `test` does not, and
# reusing `FUZZ_CC` rather than naming a second one: whichever clang is
# installed, found the same way and for the same reason.
SAN_CC		?= $(FUZZ_CC)
SAN_CFLAGS	:= -std=c11 -g -O1 -fsanitize=address,undefined \
		   -fno-sanitize-recover=undefined -fno-omit-frame-pointer
SAN_DIR		:= $(BUILD_DIR)/san
SAN_BINS	:= $(SAN_DIR)/edges_codec_tests $(SAN_DIR)/kernels_codec_tests

$(SAN_DIR)/edges_codec_tests: $(GEN_DIR)/edges_codec_tests.c codec_impl.c \
		$(GEN_DIR)/edges_derived.c $(RUNTIME_INC)/situ.c
	@mkdir -p '$(@D)'
	$(SAN_CC) $(SAN_CFLAGS) -I'$(RUNTIME_INC)' -I'$(GEN_DIR)' \
		$< codec_impl.c $(GEN_DIR)/edges_derived.c \
		'$(RUNTIME_INC)/situ.c' -o $@

$(SAN_DIR)/kernels_codec_tests: $(GEN_DIR)/kernels_codec_tests.c \
		$(GEN_DIR)/kernels_derived.c $(RUNTIME_INC)/situ.c
	@mkdir -p '$(@D)'
	$(SAN_CC) $(SAN_CFLAGS) -I'$(RUNTIME_INC)' -I'$(GEN_DIR)' \
		$< $(GEN_DIR)/kernels_derived.c \
		'$(RUNTIME_INC)/situ.c' -o $@

# The sources are rebuilt from the schemas rather than reusing `test`'s
# objects: those are compiled with `$(CFLAGS)` and an object built without
# the sanitizer is one ASan cannot see inside.
test-codec-san: $(SAN_BINS)
	@for t in $(SAN_BINS); do \
		echo "--- $$t"; \
		case "$$t" in /*) "$$t";; *) "./$$t";; esac || exit 1; \
	done
	@echo "codec suites clean under address and undefined sanitizers"

# -- fuzzing, for real ------------------------------------------------------
#
# The smoke run above proves a harness still executes. It is eight inputs, and
# eight inputs from `/dev/urandom` reach nothing: a length field is a 1-in-2^16
# guess and a varint is worse. This builds each harness against libFuzzer and
# an address sanitizer and runs it for a bounded time, which is what section 22
# means by fuzzing.
#
# Separate from `test` because it takes minutes rather than seconds, and
# because it needs a compiler `test` does not: clang, or anything else that
# understands `-fsanitize=fuzzer`.
# Whichever clang is installed. Debian ships `clang-19` and no `clang` unless
# the metapackage is there, and a target that fails with "No such file or
# directory" for a tool the machine has is a target nobody runs twice.
FUZZ_CC		?= $(firstword $(shell for c in clang clang-19 clang-18 clang-17; \
			do command -v $$c && break; done) clang)
FUZZ_SECONDS	?= 30
FUZZ_DIR	:= $(BUILD_DIR)/fuzz
# `undefined` beside `address`, because the output of this compiler is bit
# and byte manipulation and UBSan is the instrument for it: shift exponents
# derived from schema widths, offset arithmetic, `situ_base(view) + offset`.
# ASan has been gated since this target existed and `undefined` never was,
# which is how a text number read its declared width past the end of the
# frame for as long as it did (26.714).
#
# `-fno-sanitize-recover=undefined` IS LOAD-BEARING AND NOT TIDINESS. With
# recovery, UBSan prints its report and the harness carries on and exits 0 --
# measured on a deliberate `1 << 64`: one report, exit 0 with recovery and
# exit 1 without. A gate that prints a finding and passes is worse than no
# gate, so the flag is what makes this one able to fail.
FUZZ_CFLAGS	:= -g -O1 -fsanitize=fuzzer,address,undefined \
		   -fno-sanitize-recover=undefined -fno-omit-frame-pointer
FUZZ_CXX	?= $(firstword $(shell for c in clang++ clang++-19 clang++-18 \
			clang++-17; do command -v $$c && break; done) clang++)
FUZZ_CXXFLAGS	:= -std=c++17 -g -O1 -fsanitize=fuzzer,address,undefined \
		   -fno-sanitize-recover=undefined -fno-omit-frame-pointer
WALKER_DIR	:= $(REPO_ROOT)/walker/c
WALKER_SRC	:= $(WALKER_DIR)/situ_walk.c
FUZZ_RUNNERS	:= $(FUZZ_SCHEMAS:%=$(FUZZ_DIR)/%)

# The same schemas walked rather than accessed. `walk_fuzz.c` is one source
# for all of them -- the image is what differs, and it is included by name.
WALK_RUNNERS	:= $(FUZZ_SCHEMAS:%=$(FUZZ_DIR)/walk_%)

# And the same schemas through the C++ accessors, which had no harness at
# all until one found two overreads in its first minute (26.325). The
# harness is the differential's own driver with libFuzzer's entry point,
# so the accessors it names are the ones the differential already compares.
CPP_RUNNERS	:= $(FUZZ_SCHEMAS:%=$(FUZZ_DIR)/cpp_%)

# The C++ harness. `situ.c` is C and the driver is C++, so the runtime is
# an object of its own rather than a source on the same command line --
# `clang++ -std=c++17` refuses a `.c` outright. `fuzzer-no-link` because
# libFuzzer's `main` belongs to the link, which the driver does.
#
# The header goes in as `unit.hpp` because that is what the driver includes:
# the differential compiles one schema at a time into a directory of its
# own, and this keeps that true rather than teaching the generator a second
# name for the same file.
$(FUZZ_DIR)/situ_fuzz.o: $(RUNTIME_INC)/situ.c
	@mkdir -p '$(@D)'
	$(FUZZ_CC) -g -O1 -fsanitize=fuzzer-no-link,address \
		-fno-omit-frame-pointer -I'$(RUNTIME_INC)' -c $< -o $@

# The derived codecs too: the header declares a checksum's kernels with C
# linkage and C defines them, as the differential links them (26.1058).
# Without this object every schema with a checksum failed to link -- the
# Internet checksum's `_spans` in ICMP, IPv4, TCP and UDP -- and `fuzz-cpp`
# stopped at the first, building nothing it could run.
$(FUZZ_DIR)/derived_%.o: $(GEN_DIR)/%_derived.c
	@mkdir -p '$(@D)'
	$(FUZZ_CC) -g -O1 -fsanitize=fuzzer-no-link,address,undefined \
		-fno-sanitize-recover=undefined -fno-omit-frame-pointer \
		-I'$(RUNTIME_INC)' -I'$(GEN_DIR)' -c $< -o $@

$(FUZZ_DIR)/cpp_%: $(GEN_DIR)/%_cpp_fuzz.cpp $(GEN_DIR)/%.hpp \
		$(FUZZ_DIR)/situ_fuzz.o $(FUZZ_DIR)/derived_%.o
	@mkdir -p '$(@D)' '$(FUZZ_DIR)/hpp_$*'
	cp '$(GEN_DIR)/$*.hpp' '$(FUZZ_DIR)/hpp_$*/unit.hpp'
	$(FUZZ_CXX) $(FUZZ_CXXFLAGS) -DSITU_FUZZ -I'$(RUNTIME_INC)' \
		-I'$(REPO_ROOT)/runtime/cpp' -I'$(FUZZ_DIR)/hpp_$*' \
		$< $(FUZZ_DIR)/situ_fuzz.o $(FUZZ_DIR)/derived_$*.o -o $@

# The walker harness: `-I$(GEN_DIR)` is how `walk_image.h` resolves, and the
# per-schema image is renamed into place so one source can include a fixed
# name. Built from the walker's own sources rather than the runtime's: it
# links nothing else, which is the property that makes it embeddable.
$(FUZZ_DIR)/walk_%: walk_fuzz.c $(GEN_DIR)/%_walk_image.h $(WALKER_SRC)
	@mkdir -p '$(@D)' '$(FUZZ_DIR)/img_$*'
	cp '$(GEN_DIR)/$*_walk_image.h' '$(FUZZ_DIR)/img_$*/walk_image.h'
	$(FUZZ_CC) $(FUZZ_CFLAGS) -I'$(WALKER_DIR)' \
		-I'$(FUZZ_DIR)/img_$*' \
		$< $(WALKER_SRC) -o $@

$(FUZZ_DIR)/%: $(GEN_DIR)/%_fuzz.c $(GEN_DIR)/%.c
	@mkdir -p '$(@D)'
	$(FUZZ_CC) $(FUZZ_CFLAGS) -I'$(RUNTIME_INC)' -I'$(GEN_DIR)' \
		$^ '$(RUNTIME_INC)/situ.c' -o $@

# And the same schemas through the Python accessors, under atheris: the
# harness `gen-fuzz --target python` writes and the gate already runs on
# random bytes (26.847), made coverage-guided by `atheris_fuzz.py`. One
# directory per schema, because the harness imports its accessors and the
# runtime by bare name. Not in `fuzz`, as atheris is not packaged for
# Debian and that target needs only clang.
PY_FUZZ_UNITS	:= $(FUZZ_SCHEMAS:%=$(FUZZ_DIR)/py_%/unit.ok)
PY_SOURCES	:= $(wildcard $(REPO_ROOT)/situc/codegen/python/*.py) \
		   $(REPO_ROOT)/runtime/python/situ_runtime.py

$(FUZZ_DIR)/py_%/unit.ok: $$(REPO_ROOT)/$$(SCHEMA_$$*) $(SITUC_SOURCES) \
		$(PY_SOURCES)
	@mkdir -p '$(@D)'
	cd '$(REPO_ROOT)' && $(SITUC) build '$(SCHEMA_$*)' --target python \
		--out '$(abspath $(@D))' >/dev/null
	cd '$(REPO_ROOT)' && $(SITUC) gen-fuzz '$(SCHEMA_$*)' --target python \
		--out '$(abspath $(@D))' >/dev/null
	cp '$(REPO_ROOT)/runtime/python/situ_runtime.py' '$(@D)/'
	touch '$@'

fuzz-python: $(PY_FUZZ_UNITS)
	@for n in $(FUZZ_SCHEMAS); do \
		dir='$(FUZZ_DIR)'/py_$$n; corpus='$(FUZZ_DIR)'/corpus/py_$$n; \
		mkdir -p "$$corpus"; \
		echo "--- $$n, Python ($(FUZZ_SECONDS)s)"; \
		$(PYTHON) atheris_fuzz.py "$$dir" "$$n" \
			-max_total_time=$(FUZZ_SECONDS) -timeout=10 \
			-rss_limit_mb=2048 -print_final_stats=1 \
			-artifact_prefix="$$corpus/" "$$corpus" || exit 1; \
	done
	@echo "no crash in $(words $(FUZZ_SCHEMAS)) Python harnesses"

# And the Python WALKER against the generated Python reader, under atheris
# with the walk instrumented (26.1142): every line both print about a member
# compared, so a path through the walk that no generated reader takes is
# driven too. A new corpus is seeded from the C one, each input's selector
# byte dropped. Not in `fuzz`, as atheris is not packaged for Debian.
WALK_DIFFER	:= $(foreach n,$(FUZZ_SCHEMAS),$(n)=$(SCHEMA_$(n)))

fuzz-walker-differ:
	@for pair in $(WALK_DIFFER); do \
		n=$${pair%%=*}; schema=$${pair#*=}; \
		corpus='$(FUZZ_DIR)'/corpus/wd_$$n; seed='$(FUZZ_DIR)'/corpus/$$n; \
		if [ ! -d "$$corpus" ] && [ -d "$$seed" ]; then \
			mkdir -p "$$corpus"; \
			for f in "$$seed"/*; do \
				[ -f "$$f" ] && tail -c +2 "$$f" > "$$corpus/$${f##*/}"; \
			done; \
		fi; \
		mkdir -p "$$corpus"; \
		echo "--- $$n, the walker against the Python reader ($(FUZZ_SECONDS)s)"; \
		$(PYTHON) walker_differ_fuzz.py '$(REPO_ROOT)'/"$$schema" \
			'$(FUZZ_DIR)'/wd_$$n -max_total_time=$(FUZZ_SECONDS) \
			-timeout=20 -rss_limit_mb=3072 -print_final_stats=1 \
			-artifact_prefix="$$corpus/" "$$corpus" || exit 1; \
	done
	@echo "no difference in $(words $(FUZZ_SCHEMAS)) walker differentials"

# The C walker's verdict against the generated C reader's, one libFuzzer
# binary per schema (26.1152): every input the fuzzer runs is compared, not
# only the corpus it keeps. Seeded from the C walker's own corpus where
# `fuzz-walker` left one.
fuzz-walker-c-differ:
	@for pair in $(WALK_DIFFER); do \
		n=$${pair%%=*}; schema=$${pair#*=}; \
		corpus='$(FUZZ_DIR)'/corpus/wcd_$$n; seed='$(FUZZ_DIR)'/corpus/walk_$$n; \
		if [ ! -d "$$corpus" ] && [ -d "$$seed" ]; then \
			mkdir -p "$$corpus"; cp "$$seed"/* "$$corpus"/ 2>/dev/null; \
		fi; \
		mkdir -p "$$corpus"; \
		echo "--- $$n, the C walker against the C reader ($(FUZZ_SECONDS)s)"; \
		$(PYTHON) walker_c_differ.py '$(REPO_ROOT)'/"$$schema" \
			'$(FUZZ_DIR)'/wcd_$$n '$(FUZZ_CC)' \
			-max_total_time=$(FUZZ_SECONDS) -timeout=20 \
			-rss_limit_mb=3072 -print_final_stats=1 \
			-artifact_prefix="$$corpus/" "$$corpus" || exit 1; \
	done
	@echo "no difference in $(words $(FUZZ_SCHEMAS)) C walker differentials"

# And through the Rust accessors, under cargo-fuzz: `gen-fuzz --target rust`
# puts libFuzzer's entry point behind `cfg(fuzzing)`, so each harness is a
# fuzz target as it stands, one binary each in a crate written here. `-s
# none`, because Debian's rustc ships no sanitizer runtimes and these
# readers are safe Rust: what fuzzing finds in them is a panic or a hang,
# which libFuzzer reports with no sanitizer -- and with none, cargo-fuzz
# passes no nightly flag, so the stable toolchain builds it. `libfuzzer-sys`
# comes from crates.io on the first build.
RS_FUZZ_DIR	:= $(FUZZ_DIR)/rust
RS_TARGETS	:= $(RS_FUZZ_DIR)/fuzz/fuzz_targets
RS_FUZZ_UNITS	:= $(FUZZ_SCHEMAS:%=$(RS_TARGETS)/%/unit.ok)
RS_SOURCES	:= $(wildcard $(REPO_ROOT)/situc/codegen/rust/*.py) \
		   $(REPO_ROOT)/runtime/rust/situ_rt.rs
CARGO		?= cargo

# The runtime as a module rather than a crate root, where `no_std` is an
# attribute in the wrong place.
$(RS_TARGETS)/%/unit.ok: $$(REPO_ROOT)/$$(SCHEMA_$$*) $(SITUC_SOURCES) \
		$(RS_SOURCES)
	@mkdir -p '$(@D)'
	cd '$(REPO_ROOT)' && $(SITUC) build '$(SCHEMA_$*)' --target rust \
		--out '$(abspath $(@D))' >/dev/null
	cd '$(REPO_ROOT)' && $(SITUC) gen-fuzz '$(SCHEMA_$*)' --target rust \
		--out '$(abspath $(@D))' >/dev/null
	sed '/^#!\[no_std\]$$/d' '$(REPO_ROOT)/runtime/rust/situ_rt.rs' \
		> '$(@D)/situ_rt.rs'
	touch '$@'

# `edges` binds codecs to C functions by `impl ... extern`, and cargo-fuzz
# links with `-Clink-dead-code`, so every one of them is needed where a
# plain build drops the unused. `codec_impl.c` holds them, as it does for
# the C suites, with the runtime it calls; an archive contributes only
# what a binary references, so every target is handed it.
RS_IMPL		:= $(RS_FUZZ_DIR)/libcodec_impl.a

$(RS_IMPL): codec_impl.c $(RUNTIME_INC)/situ.c $(RUNTIME_INC)/situ.h
	@mkdir -p '$(@D)'
	$(CC) -O1 -fPIE -I'$(RUNTIME_INC)' -c codec_impl.c -o '$(@D)/codec_impl.o'
	$(CC) -O1 -fPIE -I'$(RUNTIME_INC)' -c '$(RUNTIME_INC)/situ.c' \
		-o '$(@D)/situ_runtime.o'
	rm -f '$@'
	ar rcs '$@' '$(@D)/codec_impl.o' '$(@D)/situ_runtime.o'

fuzz-rust: $(RS_FUZZ_UNITS) $(RS_IMPL)
	$(PYTHON) cargo_fuzz_crate.py '$(RS_FUZZ_DIR)' $(FUZZ_SCHEMAS)
	cd '$(RS_FUZZ_DIR)' && RUSTFLAGS='-C link-arg=$(abspath $(RS_IMPL))' \
		$(CARGO) fuzz build -s none -O
	@for n in $(FUZZ_SCHEMAS); do \
		corpus='$(abspath $(FUZZ_DIR))'/corpus/rs_$$n; \
		mkdir -p "$$corpus"; \
		echo "--- $$n, Rust ($(FUZZ_SECONDS)s)"; \
		( cd '$(RS_FUZZ_DIR)' && RUSTFLAGS='-C link-arg=$(abspath $(RS_IMPL))' \
			$(CARGO) fuzz run -s none -O "$$n" \
			"$$corpus" -- -max_total_time=$(FUZZ_SECONDS) \
			-timeout=10 -rss_limit_mb=2048 -print_final_stats=1 \
			-artifact_prefix="$$corpus/" ) || exit 1; \
	done
	@echo "no crash in $(words $(FUZZ_SCHEMAS)) Rust harnesses"

# Split so CI can run the two sets side by side. `fuzz` is both, which is
# what somebody at a terminal means; 74 harnesses at a minute each is over
# an hour in one job and two jobs of forty minutes in parallel.
fuzz: fuzz-generated fuzz-cpp fuzz-walker

fuzz-generated: $(FUZZ_RUNNERS) $(FUZZ_SCHEMAS:%=$(GEN_DIR)/%_fuzz.c)
	@$(MAKE) --no-print-directory RUN_FUZZ='$(FUZZ_RUNNERS)' run-fuzz
	@real=0; empty=''; \
	for n in $(FUZZ_SCHEMAS); do \
		src='$(GEN_DIR)'/$${n}_fuzz.c; \
		if [ ! -f "$$src" ]; then \
			echo "$$src is missing, so this count would call every" \
			     "harness empty; refusing to report one" >&2; \
			exit 1; \
		fi; \
		if grep -q 'static void fuzz_' "$$src"; \
		then real=$$((real + 1)); else empty="$$empty$$n "; fi; \
	done; \
	if [ -n "$$empty" ]; then \
		echo "no crash in $$real harnesses; $${empty}have no parseable" \
		     "struct and test nothing"; \
	else echo "no crash in $$real harnesses"; fi

fuzz-cpp: $(CPP_RUNNERS)
	@$(MAKE) --no-print-directory RUN_FUZZ='$(CPP_RUNNERS)' run-fuzz
	@echo "no crash in $(words $(CPP_RUNNERS)) C++ harnesses"

fuzz-walker: $(WALK_RUNNERS)
	@$(MAKE) --no-print-directory RUN_FUZZ='$(WALK_RUNNERS)' run-fuzz
	@echo "no crash in $(words $(WALK_RUNNERS)) walker harnesses"

# The loop both use. One copy, because two would be two things to keep
# agreeing about `-artifact_prefix` and the `|| exit 1` that stops at the
# first crash rather than reporting the last.
run-fuzz:
	@for t in $(RUN_FUZZ); do \
		corpus="$(FUZZ_DIR)/corpus/$$(basename $$t)"; \
		mkdir -p "$$corpus"; \
		echo "--- $$t ($(FUZZ_SECONDS)s)"; \
		"$$t" -max_total_time=$(FUZZ_SECONDS) -print_final_stats=1 \
			-artifact_prefix="$$corpus/" "$$corpus" || exit 1; \
	done

clean:
	rm -rf '$(BUILD_DIR)'

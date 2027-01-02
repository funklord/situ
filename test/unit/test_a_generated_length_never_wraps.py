"""A generated length is never `limit - at` (26.675).

bbq-predictor's C++ parser read five bytes past a nine-byte buffer inside
`validate()`, which is the function whose job is to decide whether the bytes
are acceptable. The mechanism was one subtraction:

    situ_view_t{ situ_base(raw_) + at, raw_.limit - at, ... }

With `at` past the limit -- which it reached because a clamped advance was
followed by a bare `at += 2` -- the subtraction wrapped to about four
billion, and every `situ_in_bounds` below it passed against that limit. The
hostile input was `01 c8 01 02 03 04 05 06 07`: nine bytes, one element,
`n = 200`.

**Why nothing caught it, which is what this file is for.** Three gaps, and
the first is the one that matters:

1. No corpus schema has the shape -- a fixed-width member between a dynamic
   member and a nested struct whose extent is read from the bytes. Across 43
   schemas the emitted pattern appeared once, in an offset accessor rather
   than an extent chain. Every dynamic check here is corpus-driven: the
   four-way differential, `make fuzz` (which does build C++ under libFuzzer
   and ASan), the vectors, the walkers. None could reach the path.
2. Nothing compared the backends' USE of the saturating helpers. The
   differential compares answers, which is a weaker question: it cannot see
   one backend bypassing a guard while the answers agree. C and Rust did in
   fact disagree here, 4 against 0, so the differential would have reported
   it -- given gap 1 closed.
3. `make fuzz` is not part of `make check`.

This file closes gap 2, and it closes it statically: no schema need have the
shape and nothing need be executed. `test/schema/edges.situ` closes gap 1,
which is what that file is for.

**What this test does not cover, stated because the first draft got it
wrong.** It is a property of the emitted TEXT. An earlier draft asserted "no
bare `at +=`" and C passed it with zero hits -- by spelling the same
operation `at = at + size`, three lines below a guard proving it safe. A
count inherits its detector. So the property here is the narrow one that is
genuinely spelling-independent in its remedy: the subtraction itself is
gone, replaced by a saturating helper, in every backend. The behavioural
half lives in the differential and in the sanitized probe in
`test_codegen_cpp.py`.
"""

from __future__ import annotations

import re

import pytest

from every_schema import SCHEMAS, ids, load_schema
from situc.codegen.c import generate as generate_c
from situc.codegen.cpp import generate as generate_cpp
from situc.codegen.python import generate as generate_py
from situc.codegen.rust import generate as generate_rs
from situc.layout import solve
from situc.resolve import resolve

#: `limit - x` and Rust's `self.bytes.len() - x`, which is the same
#: arithmetic in the backend whose slice panics on the result.
SUBTRACTION = re.compile(r"\blimit\s*-\s*(?!=)|\.len\(\)\s*-\s*(?!=)")

#: Rust's sites, per schema rather than as one total. They are a different
#: hazard from C's and C++'s: a wrapped `usize` makes the slice panic, which
#: 26.27 already records as a denial of service rather than a mitigation --
#: bad, but not the read past the end that C++ performed. Sweeping them wants
#: `situ_rt::remaining`, which does not exist yet, so this records where they
#: are while that is its own piece of work.
#:
#: Re-measure with this test rather than by hand: it prints each row that
#: moved and what to set it to.
#:
#: **It is a census and not a floor on the total, because a floor cannot tell
#: "the emitter regressed" from "there is more to generate".** The total
#: moved five times for corpus reasons with the emitter untouched -- 134 when
#: `shared.situ` briefly gained a pair for 26.679, back to 131 when that was
#: reverted, 132 when `edges.situ` gained one for 26.680, 134 for `hands_on`
#: and 135 for `hands_on_arms` (0068), then 136 for `relays_on` and 137 for
#: `arg_only` -- and each move asked a reader to decide which it was. The
#: last two were not decided: both landed in commits that did not re-measure,
#: so master was red on this test for two commits and the failure said only
#: that a number had grown.
#:
#: Per schema the two are distinguishable without anybody deciding. An
#: existing row growing is the emitter, which is what this gate is for; a
#: schema absent from the map is a new row to add. A row shrinking is good
#: news that has to be written down, as the floor already required, or the
#: gate stops measuring what it claims to.
RUST_CENSUS = {
	# Down on 2026-12-04 in fourteen schemas, gzip, id3, rtp and tcp to
	# none: a bound against a struct whose SIZE or SIZE_MIN is zero, which
	# no `usize` is below, is no longer emitted -- clippy denies it as
	# `absurd_extreme_comparisons` (26.1240).
	"bmp.situ": 3,
	"mpa.situ": 2,
	# Read, 2026-12-20, as each example arrived (26.1575-26.1577): every
	# site is `len() - at` behind `len() < at` in the same condition, or
	# `len() - n` behind `n > len()`, a fixed struct's or a run's bound.
	"dhcp.situ": 4,
	"gpt.situ": 6,
	"gif.situ": 8,
	"icmpv6.situ": 3,
	"ext4.situ": 2,
	# Read, 2026-12-25, when the example arrived (26.1703): ten fixed
	# structs' bounds, `len() - at` behind `len() < at`, and the two located
	# tables', `msg.len() - n` behind `n > msg.len()`.
	"fat.situ": 12,
	# Read, 2026-12-27, when the example arrived (26.1772): two fixed
	# addresses' bounds, `len() - at` behind `len() < at`.
	"bgp.situ": 2,
	# Read, 2026-12-27, when the example arrived (26.1773): the window's
	# bound, and the extents of the sequences and of the two numbers the
	# flags size, each `len() - at < n` behind `len() < at`.
	"zstd.situ": 6,
	# Read, 2026-12-28, when the schema arrived (26.1837): the nested
	# number's own bound, `len() - at` behind `len() < at`.
	"bit_runs.situ": 1,
	# Read, 2026-12-16, when the example arrived (26.1516): the unwind
	# info's four arms of a fixed struct, each its own bound, `len() - at`
	# behind `len() < at` in the same condition.
	"pe.situ": 4,
	# Read rather than added, on 2026-11-07: every site in both is a nested
	# member's own bound, and each tests `len() < at` first.
	"cbor.situ": 3,
	"cpio.situ": 1,
	# Read, 2026-11-10: the nested header's own bound, behind `len() < at`.
	"ustar.situ": 1,
	# Read, 2026-11-12: the first directory's located accessor, `msg.len()
	# - n`, behind `n > msg.len()` (26.968).
	"tiff.situ": 3,		# +2, its values' located accessors, guarded (26.1606)
	# Read 2026-12-01 (26.1210): the flat one-pass walk lifts an arm's view
	# into a helper, a copy of its body, `len() - at` behind `len() < at`.
	# 6 -> 11 with SOA and NAPTR record data (the old schema still counts 6
	# under the same emitter, measured 2026-12-14). 11 -> 7 the same day:
	# the `follow` (26.1475) took dnsname's message, question and resource
	# out of Rust's one pass, and with them its lifted copies (26.1481).
	"dnsname.situ": 7,
	"hpack.situ": 4,
	# Read rather than added too: each is a nested or an arm member's own
	# bound, behind `len() < at`, in all four (26.925).
	"wasm.situ": 1,
	# 1 -> 2 on 2026-12-02, when the document joined the flat walk
	# (26.1219): `header_lifted`, a copy of `header`'s body, `len() - at`
	# behind `len() < at`.
	"matroska.situ": 2,
	"flac.situ": 8,
	"git.situ": 1,
	# 30 -> 33 on 2026-11-03, when 26.833 added `marked_tag`,
	# `marked_index` and `marked_prefix`: a tlv and an offset table inside
	# an `endian_marker` struct, which is the arrangement where four
	# backends disagreed about one schema. The gate's own message says a row
	# cannot tell a gained construct from a regressed emitter, so this was
	# read rather than bumped. The three new sites are 1 in `MarkedTag` and
	# 2 in `MarkedPrefix`; `MarkedIndex` adds none. Discriminating control:
	# the same tlv with `value_size = prefixed(u16)` and NO marker emits 2
	# as well, so the sites are the construct's and not the
	# marker-conditional read's -- and the existing `TaggedOptions`, a tlv
	# with no prefixed length, has had 1 all along.
	# 25 -> 27 on 2026-11-17, when 26.1062 added `summed_ahead` and
	# `ahead_held`: read rather than bumped. The same emitter over edges
	# with those two structs cut gives 25, so both sites are the
	# construct's; one is `_covered_in`'s `msg.len() - here`, behind
	# `here > msg.len()` (26.1050).
	# 27 -> 28 the same day, when `unbounded_nest`, `exact_frame` and
	# `scrambled_summed` joined: read the same way, 27 with them cut.
	# 28 -> 32 on 2026-11-18, when `opaque_arm_section`, `after_opaque_arm`
	# (26.1096), `deep_switch` and `off_switch` (26.1097) joined: the
	# emitter over the edges before them still gives 28.
	# 32 -> 28 on 2026-11-23: a tlv tag's and length prefix's bound became
	# `situ_rt::remaining`, which took two sites here, coap's one and one
	# of x509's -- after the bare tlv form `typed_tlv` added two more of
	# the same shape and this census caught them.
	# 29 -> 30 on 2026-12-05, read: `linked_list.rest_following` (26.1254)
	# places its arm from the message, `msg.len() - n` behind `n >
	# msg.len()`, as ELF's and ZIP's located tables are.
	# 30 -> 33 on 2026-12-28, read: a member at `at`, behind one of a varying
	# size, in `dated`, `dated_in` and `late_count_in` (26.1792), each
	# `msg.len() - at` behind `msg.len() < at ||`. 33 -> 35
	# with `dated_part` and `dated_list` (26.1793), the same. 35 -> 36
	# with `picked_table.by_place` (26.1895), at the place an element
	# says: `at > msg.len() - n` behind `n > msg.len() ||`. 36 -> 37 with
	# `flagged_lengths.by_head` (26.1896), a variant's arm for the element.
	# 37 -> 39 with `derived_pair` (26.2127), the two structs held in it, each
	# `len() - at` behind `len() < at ||`.
	"edges.situ": 39,		# +1, the same copy (26.1210)
	"ethernet.situ": 2,
	"header.situ": 1,
	# +2, the same copies (26.1210), and +2 of a chunk's line end, each behind
	# `len() < at ||` (26.1401).
	"http.situ": 6,
	"icmp.situ": 3,
	"image.situ": 1,
	"importer.situ": 2,
	"ipv4.situ": 2,
	# 5 -> 7 on 2026-11-26, when `object` and `array` gained an empty arm
	# (`closed`): read rather than bumped. The two new sites are the two
	# `body_as_empty` accessors, behind `len() < at` exactly as the three
	# literal arms' are; the old schema through this emitter still gives 5.
	"json.situ": 7,
	# Read when they joined the corpus, 2026-11-26 (26.1177): `ident`'s and
	# `end`'s bounds behind `len() < at`, and each located table's
	# `msg.len() - n` behind `n > msg.len()` -- ELF has two tables, ZIP one.
	"elf.situ": 3,
	# 2 -> 6 with ZIP64's archive64 (the emitter unchanged; read 2026-12-14).
	"zip.situ": 6,
	# Read 2026-11-27 (26.1181): the masking key's `len() - at` behind
	# `len() < at`, and the payload's the same.
	"websocket.situ": 1,
	# Read 2026-11-27 (26.1182): `headers`' and `fields`' bounds, each
	# `len() - at` behind `len() < at`.
	"http2.situ": 2,
	# Read 2027-01-02 (26.2117): a unit's header, each `len() - at` behind
	# `len() < at` on the same line.
	"h264.situ": 2,
	# Read 2027-01-02 (26.2119): a header field's number by its width, each
	# `len() - at` behind `len() < at` on the same line.
	"dbus.situ": 5,
	# Read 2026-11-27 (26.1186): `adaptation`'s bound behind `len() < at`.
	"mpegts.situ": 1,
	# Read 2026-12-30 (26.1923): a placed member's `msg.len() - n` behind
	# `n > msg.len()`, 9 of gettext's, 44 of OpenType's and 1 of TZif's, and
	# an arm's or a nested struct's `len() - at` behind `len() < at`.
	"gettext.situ": 11,
	"opentype.situ": 53,
	"tzif.situ": 7,
	# Read 2027-01-02: 25 times `len() - at` behind `len() < at`, and once
	# of an `at` held to `len()`, the literal's text.
	"openpgp.situ": 26,
	# Read 2026-12-31 (26.1979): `len() - at` behind `len() < at`, an arm of a pair or a handle each.
	"classfile.situ": 7,
	# And (26.1984): the four INDEXes `cff` holds, each asked twice.
	"cff.situ": 8,
	# Read 2027-01-01 (26.1994): `len() - at` behind `len() < at`, a stream's
	# header and footer, a block's check and an arm's own struct.
	"xz.situ": 9,
	# And (26.2000): `at > len - n` behind `n > len`, for each table and each
	# thing that stands where an offset says, and the two in a value; then
	# the three that reach what stands behind the lead (26.2067).
	"dex.situ": 23,
	# And (26.2022, 26.2021): an inode's struct or an address where its arm
	# stands, and the blocks of an index, behind the same test.
	"squashfs.situ": 16,
	"tga.situ": 5,
	# Read 2027-01-01: `len() - at` behind `len() < at`, a fixed struct in an
	# arm or behind one, and a run placed by `at` behind `n > len`.
	"pci.situ": 13,
	"smbios.situ": 5,
	"msgpack.situ": 7,
	"stun.situ": 4,
	"keystore.situ": 2,
	"message.situ": 2,
	"modbus.situ": 22,
	"mqtt.situ": 9,		# +6, the same copies (26.1210)
	"netlink.situ": 4,
	# Read, 2026-11-21: `ntp_datagram`'s packet and its three authenticator
	# arms (26.1125), each its own bound behind `len() < at`.
	"ntp.situ": 7,
	"packet.situ": 1,
	"pes.situ": 8,
	"radiotap.situ": 8,
	"protobuf.situ": 1,
	# Read rather than added, on 2026-11-07: both rows are tlv reads and
	# certificate.outer. A varint read answers only where the bytes it
	# consumed are inside the frame, so `at` cannot pass `len()` at the
	# subtraction, and `outer` tests `len() < at` first.
	"quic.situ": 2,
	# Read 2026-12-17: every one of PNG's six, MQTT 5's 13 and SSH's 22 is
	# `len() - at <` a nested struct's size, behind `len() < at ||`.
	"png.situ": 6,
	"mqtt5.situ": 13,
	"ssh.situ": 22,
	"rtc.situ": 2,
	"telemetry.situ": 1,
	"x509.situ": 2,
}


def generated(path, backend: str) -> str:  # type: ignore[no-untyped-def]
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	if backend == "c":
		return generate_c(schema, resolved, "u").header
	if backend == "cpp":
		return generate_cpp(schema, resolved, "u").header
	if backend == "rust":
		return generate_rs(schema, resolved, "u").module
	return generate_py(schema, resolved, "u").module


@pytest.mark.parametrize("path", SCHEMAS, ids=ids(SCHEMAS))
@pytest.mark.parametrize("backend", ("c", "cpp", "python"))
def test_no_generated_length_is_a_bare_subtraction(path, backend) -> None:  # type: ignore[no-untyped-def]
	"""The three backends that are clean, held there.

	C++ had 17 of these when the bug was reported and C had 28 -- 80 more
	passed a wrapped extent to `situ_view_sub`, which refuses it, so those
	were safe by the callee and are converted anyway: a guard that is three
	lines up is a guard somebody moves.
	"""
	found = SUBTRACTION.findall(generated(path, backend))
	assert not found, (
		f"{path.name}: {len(found)} generated length(s) computed by "
		f"subtracting from a limit. A hostile length field puts the offset "
		f"past the limit and the subtraction wraps, which makes every "
		f"bounds check below it pass. Use the saturating helper "
		f"(`situ_remaining_u32`) -- 26.675")


def test_the_rust_backend_does_not_grow_more_of_them() -> None:
	"""A census, not a floor. See `RUST_CENSUS`."""
	now = {path.name: len(SUBTRACTION.findall(generated(path, "rust")))
	       for path in SCHEMAS}
	now = {name: count for name, count in now.items() if count}

	grew = sorted((name, RUST_CENSUS[name], count)
	              for name, count in now.items()
	              if name in RUST_CENSUS and count > RUST_CENSUS[name])
	assert not grew, (
		"the Rust backend computes more lengths by subtraction in these "
		"schemas than the census records: "
		+ ", ".join(f"{name} {was} -> {is_}" for name, was, is_ in grew)
		+ ". Either the emitter regressed or that schema gained a construct "
		"-- a row cannot tell those apart and this message used to claim it "
		"could, which is a count inheriting its detector one level finer "
		"than the floor it replaced. What the row DOES buy is that the "
		"question is about one schema and not about the corpus: read that "
		"schema's diff. Each site panics rather than reading out of bounds, "
		"so this is a denial of service rather than a disclosure -- but it "
		"is the same arithmetic -- 26.675")

	fresh = sorted(name for name in now if name not in RUST_CENSUS)
	assert not fresh, (
		"these schemas have sites and no row in the census: "
		+ ", ".join(f"{name} {now[name]}" for name in fresh)
		+ ". A schema the corpus did not have before is a new row rather "
		"than a regression -- read the count for sanity and add it to "
		"RUST_CENSUS")

	shrank = sorted((name, count) for name, count in RUST_CENSUS.items()
	                if now.get(name, 0) < count)
	assert not shrank, (
		"these rows are below what the census records, which is good news "
		"that has to be written down or the gate stops measuring: "
		+ ", ".join(f"{name} {was} -> {now.get(name, 0)}"
		            for name, was in shrank))


def test_every_emitted_predicate_is_called_and_every_call_defined() -> None:
	"""A generated function and its call site must agree (26.676).

	This fault bit twice, in opposite directions, within an hour:

	- `situ_pieces_two_fits` was EMITTED AND NEVER CALLED. A literal count
	  declares no length of its own, so `pieces.two` reached none of the
	  branches that emit the call, and a dead `static inline` in a header
	  raises no warning. The walker refusing where C accepted is what found
	  it -- nothing in the four backends could have.
	- then `filters_fits` was CALLED AND NEVER DEFINED, because the call's
	  condition admitted mqtt's `subscription filters[remaining]` while the
	  definition's did not. C++ failed to compile, which is the loud half of
	  the same mistake.

	So the two conditions are one now, and this holds them there. It is the
	cheap static form of a question the suites answer expensively: the
	compile gates catch a missing definition and nothing catches a missing
	call.
	"""
	called_without = []
	never_called   = []
	for path in SCHEMAS:
		for backend in ("c", "cpp", "rust", "python"):
			text    = generated(path, backend)
			called  = set(re.findall(r"(\w+_fits)\s*\(", text))
			defined = set(re.findall(r"(?:int|bool|fn|def)\s+(\w+_fits)",
			                         text))
			# C splits definitions into the header and calls into the
			# source, so the two halves are read together there.
			if backend == "c":
				schema   = load_schema(path)
				resolved = resolve(schema, solve(schema))
				built    = generate_c(schema, resolved, "u")
				whole    = built.header + built.source
				called   = set(re.findall(r"(\w+_fits)\s*\(", whole))
				defined  = set(re.findall(r"int\s+(\w+_fits)", whole))
			plain = {n for n in called if not n.endswith("_fits_at")}
			called_without += [(path.name, backend, n)
			                   for n in sorted(plain - defined)]
			never_called   += [(path.name, backend, n)
			                   for n in sorted(defined - called)]

	assert not called_without, (
		f"a predicate is called and never defined: {called_without[:6]} -- "
		f"the call's condition is broader than the definition's (26.676)")
	assert not never_called, (
		f"a predicate is defined and never called: {never_called[:6]} -- "
		f"the definition's condition is broader than the call's, which no "
		f"compiler warns about (26.676)")

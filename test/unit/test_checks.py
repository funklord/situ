"""`situc gen-checks`: tests that the generated tests are worth running.

The suite this emits holds the generated accessors to what the capability map
claims. That only means something if the checks would actually fail when the
claim is false, so the important test in this file is
`test_a_wrong_offset_is_caught`: it corrupts an accessor and requires the
generated check to notice.

Everything here derives from the schema alone. A user runs one command and gets
a suite with no vectors to write and nothing to keep in step by hand, which is
what makes it get run.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from situc.codegen.c import checks, converse, frame, generate, relate, typed
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve

ROOT    = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime" / "c"
HOST_CC = shutil.which("gcc") or shutil.which("cc")

WARNINGS = ["-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
	"-Wconversion", "-Wsign-conversion"]

PREAMBLE = "endian big;\nbit_order msb_first;\n"

SIMPLE = """struct s {
	u8  version [must_eq = 1];
	u16 length;
	u32 seq;
}
"""


def emit(body: str, preamble: str = PREAMBLE) -> str:
	schema   = parse_text(preamble + body)
	resolved = resolve(schema, solve(schema))
	return checks.generate(schema, resolved, "unit")


def build(tmp_path: Path, body: str, preamble: str = PREAMBLE,
		corrupt: tuple[str, str] | None = None) -> subprocess.CompletedProcess[str]:
	"""Generate accessors and checks, optionally breaking one, and run them."""
	schema    = parse_text(preamble + body)
	resolved  = resolve(schema, solve(schema))
	generated = generate(schema, resolved, "unit")

	header = generated.header
	source = generated.source

	applied = corrupt is None
	if corrupt is not None:
		before, after = corrupt
		if before in header:
			header  = header.replace(before, after, 1)
			applied = True
		elif before in source:
			source  = source.replace(before, after, 1)
			applied = True

	# A schema that declares a relation needs rung 3 emitted as well, because
	# the suite calls the predicate. `corrupt` reaches these too, which is what
	# lets a relation check be held to the same standard as an accessor one:
	# break the predicate, and the check has to notice.
	emitted = dict(relate.generate(schema, resolved, "unit"))
	# Rungs 4 and 5 are header-only, so they add nothing to link -- but the
	# suite includes them, so a helper that did not write them would fail every
	# test in this file at the preprocessor rather than at the thing under
	# test.
	emitted.update(frame.generate(schema, resolved, "unit"))
	emitted.update(converse.generate(schema, resolved, "unit"))

	for name, text in emitted.items():
		if corrupt is not None and not applied and corrupt[0] in text:
			emitted[name] = text.replace(corrupt[0], corrupt[1], 1)
			applied = True

	# Last, as `situc build` and `situc gen-checks` do: a struct's arguments
	# move into its view (26.1521).
	files = typed.finish({"unit.h": header, "unit.c": source, **emitted},
		resolved, "unit")
	files["unit_checks.c"] = typed.calls(
		checks.generate(schema, resolved, "unit"), schema, resolved, "unit")
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="ascii")
	sources = [tmp_path / name for name in files if name.endswith(".c")]

	# The corruption has to land somewhere. A test that silently corrupted
	# nothing would compile a correct program and report a pass, which is the
	# vacuous case this whole file exists to rule out.
	assert applied, f"nothing to corrupt: {corrupt[0] if corrupt else ''}"

	built = subprocess.run(
		[HOST_CC or "cc", *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 *(str(path) for path in sources),
		 str(ROOT / "build" / "host" / "runtime" / "libsitu.a"),
		 "-o", str(tmp_path / "run")],
		capture_output=True, text=True, cwd=tmp_path)
		# `check=True` raised a CalledProcessError whose message is the
		# command and not the compiler's reason, so a CI failure said
		# "exit status 1" and nothing else -- which is what three runs of
		# diagnosing this from a distance cost. The compiler's own words
		# are the whole value of a compile gate (26.87).
	assert built.returncode == 0, built.stderr

	return subprocess.run([str(tmp_path / "run")], capture_output=True, text=True)


# -- what it emits ----------------------------------------------------------


def test_a_field_gets_a_check_of_the_bytes_it_claims() -> None:
	emitted = emit(SIMPLE)
	assert "check_s_length_occupies_its_claimed_bytes" in emitted
	assert "The map claims bytes 1..2" in emitted


def test_a_short_buffer_check_is_emitted() -> None:
	assert "check_s_refuses_a_short_buffer" in emit(SIMPLE)
	assert "SITU_ERR_BOUNDS" in emit(SIMPLE)


def test_a_constraint_gets_a_check_that_breaks_it() -> None:
	emitted = emit(SIMPLE)
	assert "check_s_version_must_eq_is_enforced" in emitted
	assert "The schema demands 1" in emitted
	assert "SITU_ERR_CONSTRAINT" in emitted


def test_boundary_values_round_trip_and_touch_nothing_else() -> None:
	emitted = emit(SIMPLE)
	assert "check_s_seq_round_trips_in_place" in emitted
	assert "(uint32_t)0xFFFFFFFFu" in emitted
	assert "InPlaceFixed: this field's bytes, and nothing else" in emitted


def test_a_constrained_field_is_not_round_tripped_over_its_whole_range() -> None:
	"""`must_eq = 1` means 0 and 255 are not values it can take, so it is
	round-tripped at 1 and nowhere else (26.1294)."""
	emitted = emit(SIMPLE)
	body = emitted.split("check_s_version_round_trips_in_place(void")[1]
	body = body.split("\n}\n")[0]
	assert "situ_s_version_set(view, (uint8_t)1u)" in body
	assert "0xFF" not in body and "(uint8_t)0u" not in body


def test_no_comparison_is_vacuous() -> None:
	"""`i >= 0u` is always true, and -Wtype-limits says so.

	Generated code a user compiles with the project's own flags has to build,
	so the range test is written differently when the range starts at zero.
	"""
	assert "i >= 0u" not in emit(SIMPLE)


def test_what_is_skipped_is_said_out_loud() -> None:
	emitted = emit("varint_type v { encoding = leb128; max_bits = 32; minimal; }\n"
		"struct s { u16 a; v n; }\n")
	assert "Not checked here, and why:" in emitted
	assert "a varint has no fixed extent to check" in emitted


def test_a_schema_with_nothing_checkable_still_emits_a_suite() -> None:
	"""A C array may not be empty, so an empty group has to be deliberate."""
	emitted = emit("struct s { tlv opts (tag_type = u8); }")
	assert "test_nothing_to_check" in emitted
	assert "purpose rather than by accident" in emitted


def test_crypto_behaviour_is_checked() -> None:
	emitted = emit("""codec aead {
		length_preserving; seekable = linear; granularity = byte;
		authenticated; invertible; deterministic;
	}
	struct s {
		authenticated { u32 seq; }
		sealed(aead) { u32 inner; }
		tag u8[16];
	}
	""")
	assert "check_s_covered_write_marks_tag" in emitted
	assert "situ_msg_transmittable" in emitted
	assert "check_s_sealed_refuses_before_verification" in emitted


def test_registers_are_checked_against_memory() -> None:
	"""A user cannot issue a bus transaction in CI; the arithmetic is testable."""
	emitted = emit("""register ctrl @ 0x00 {
		width = 32; access_width = 32; no_rmw;
		bit  enable [rw];
		bit  start  [wo, on_write = trigger];
		bit  error  [w1c];
		reserved u29;
	}
	""", preamble="target mmio;\nendian little;\nbit_order lsb_first;\n")

	assert "check_ctrl_enable_composes_and_decodes" in emitted
	assert "check_ctrl_error_clear_leaves_the_others" in emitted
	assert "check_ctrl_start_trigger_leaves_the_others" in emitted


# -- and whether they would catch anything ----------------------------------


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_the_generated_checks_pass_on_correct_output(tmp_path: Path) -> None:
	result = build(tmp_path, SIMPLE)
	assert result.returncode == 0, result.stdout


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_wrong_offset_is_caught(tmp_path: Path) -> None:
	"""The test that makes the rest of this file worth having.

	A conformance check that cannot fail proves nothing, so an accessor is
	corrupted -- `seq` is moved one byte from where the map says it is -- and
	the generated check has to notice. It works from the outside, poking bytes
	and watching which ones the getter reacts to, so it catches this without
	knowing anything about how the accessor is written.
	"""
	result = build(tmp_path, SIMPLE,
		corrupt=("situ_get_be32(situ_base(view) + 3u)",
		         "situ_get_be32(situ_base(view) + 4u)"))

	assert result.returncode != 0, "a field moved off its claimed offset and no check noticed"
	assert "check_s_seq_occupies_its_claimed_bytes" in result.stdout


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_setter_that_touches_a_neighbour_is_caught(tmp_path: Path) -> None:
	"""`mutate = InPlaceFixed` is a promise that a write moves nothing else.

	Nothing checked it before, and it is the promise the whole language exists
	to make.
	"""
	result = build(tmp_path, SIMPLE,
		corrupt=("situ_put_be32(situ_base(view) + 3u, (uint32_t)value);",
		         "situ_put_be32(situ_base(view) + 3u, (uint32_t)value);"
		         " (situ_base(view))[0] = 0;"))

	assert result.returncode != 0, "a setter scribbled outside its field unnoticed"
	assert "round_trips_in_place" in result.stdout


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_constraint_that_stops_being_enforced_is_caught(tmp_path: Path) -> None:
	# Loosened rather than deleted: a validator that still reads the field but
	# accepts what the schema forbids is the shape this actually goes wrong in.
	result = build(tmp_path, SIMPLE,
		corrupt=("if (situ_s_version_get(view) != 1) {",
		         "if (situ_s_version_get(view) > 200) {"))

	assert result.returncode != 0, "a dropped constraint went unnoticed"
	assert "must_eq_is_enforced" in result.stdout


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_nested_struct_constraint_is_enforced(tmp_path: Path) -> None:
	"""The bug gen-checks found on its first run.

	An enclosing struct's validator ignored the constraints of a struct-typed
	member entirely, so a message whose header was wrong parsed clean.
	"""
	result = build(tmp_path, """struct inner { u8 version [must_eq = 1]; }
	struct outer { inner hdr; u16 rest; }
	""")
	assert result.returncode == 0, result.stdout

	emitted = emit("""struct inner { u8 version [must_eq = 1]; }
	struct outer { inner hdr; u16 rest; }
	""")
	assert "check_outer_hdr_version_must_eq_is_enforced" in emitted


def test_an_array_of_structs_is_walked() -> None:
	"""Every element through its own `check`, naming the run (26.789).

	This said the elements were not validated, "a cost worth stating"; the
	copyright holder set the other answer.
	"""
	schema   = parse_text(PREAMBLE + "struct r { u8 v [must_eq = 1]; }\n"
	                                 "struct s { u8 n; r recs[4]; }\n")
	resolved = resolve(schema, solve(schema))
	source   = generate(schema, resolved, "unit").source

	assert "each `r` the run holds" in source
	assert "err = situ_r_check(one, NULL);" in source
	assert "*which = SITU_S_RECS_CHECK;" in source


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_swapped_byte_order_is_caught(tmp_path: Path) -> None:
	"""The hole mutation testing found, and the reason `_encoding_check` exists.

	Every other generated check is symmetric. `occupies_its_claimed_bytes` asks
	which bytes a field reaches, and a byte-swapped accessor reaches the same
	ones. `round_trips_in_place` asks whether the setter and the getter agree
	with each other, and a swap in both keeps them agreeing. A generator
	emitting little-endian loads for big-endian fields passed the entire
	generated suite, which is a poor showing for a language whose whole subject
	is byte order.
	"""
	result = build(tmp_path, SIMPLE,
		corrupt=("situ_get_be32(situ_base(view) + 3u)",
		         "situ_get_le32(situ_base(view) + 3u)"))

	assert result.returncode != 0, "a byte-swapped getter went unnoticed"
	assert "decodes_a_known_encoding" in result.stdout


#: A member in the byte order the message says, a setter of its own to each.
EITHER_ORDER = """
endian_marker order : u16 { little = 0x4949, big = 0x4D4D, }
struct s [endian = from(order)] {
	endian_marker order;
	u16 n;
	u32 at;
}
"""


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_setter_in_the_order_the_message_says_is_checked(
		tmp_path: Path) -> None:
	"""C++, Rust and Python wrote such a member and read it back, and C's
	suite declined it, saying it was checked elsewhere (26.1922)."""
	good = tmp_path / "good"
	bad  = tmp_path / "bad"
	good.mkdir()
	bad.mkdir()
	result = build(good, EITHER_ORDER)
	assert result.returncode == 0, result.stdout
	assert "check_s_at_round_trips_in_place" in result.stdout

	result = build(bad, EITHER_ORDER,
		corrupt=("situ_put_be32(situ_base(view) + 4u",
		         "situ_put_be32(situ_base(view) + 3u"))
	assert result.returncode != 0, "a misplaced setter went unnoticed"
	assert "s_at_round_trips_in_place" in result.stdout


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_nested_struct_placed_wrong_is_caught(tmp_path: Path) -> None:
	"""A nested struct's interior is checked against its own base, not its parent's.

	So every field inside it can agree with every other and the whole thing
	still sit at the wrong offset. Only the parent's placement falsifies that.
	"""
	result = build(tmp_path, """struct inner { u16 a; u16 b; }
	struct outer { u8 tag; inner nested; }
	""", corrupt=("situ_view_sub(view, 1u", "situ_view_sub(view, 2u"))

	assert result.returncode != 0, "a nested struct moved and no check noticed"
	assert "starts_where_the_map_says" in result.stdout


def test_an_element_past_the_first_is_checked() -> None:
	"""A drifting stride leaves element zero right and the rest quietly wrong."""
	source = emit("struct s { u8 n; u16 xs[4]; }\n")

	assert "check_s_xs_element_lands_on_its_stride" in source
	# The last element, because it is the furthest a wrong stride moves it.
	assert "situ_s_xs_get(view, 3u)" in source


def test_an_index_past_the_end_is_refused() -> None:
	"""`situ_view_sub` bounds against the view, which is the weaker claim.

	An array that stops before its struct does has bytes after it that are
	inside the view and are not elements, so the count has to be checked too.
	"""
	schema   = parse_text(PREAMBLE + "struct r { u8 v; }\n"
	                                 "struct s { r recs[4]; u32 trailer; }\n")
	resolved = resolve(schema, solve(schema))
	source   = generate(schema, resolved, "unit").header

	assert "if (index >= SITU_S_RECS_COUNT) {" in source
	assert "return SITU_ERR_BOUNDS;" in source


def test_an_unbounded_struct_gets_one_concrete_instance() -> None:
	"""No buffer fits every instance, but nothing forces the general case.

	The offset functions are the whole reason such a struct is unbounded, and
	before this they were checked by nothing: `gen-checks` sized no buffer, so
	it emitted no checks at all for the struct that needed them most.
	"""
	source = emit("""struct h { u8 v; u16 n; }
	struct r { u32 a; u16 b; }
	struct s { h hdr; u8 opts[hdr.n]; r recs[hdr.n]; u8 rest[remaining]; }
	""")

	assert "check_s_places_its_members_in_one_instance" in source
	# hdr 0..3, opts 3..5 (two of them), recs 5..17 (two six-byte records).
	assert "situ_s_hdr_view(view, &inner_hdr)" in source
	assert "situ_check_eq((uint32_t)(situ_s_opts_ptr(view) - view.base), 3u);" in source
	assert "situ_check_eq((uint32_t)(first_recs.base - view.base), 5u);" in source
	assert "situ_check_eq((uint32_t)(situ_s_rest_ptr(view) - view.base), 17u);" in source


def test_an_instance_takes_the_view_again_after_sizing_it() -> None:
	"""A shifting setter bumps the generation, so the first view goes stale.

	A check that kept using it would fail in a SITU_CHECKED build for a reason
	that has nothing to do with what it is testing.
	"""
	source = emit("""struct h { u8 v; u16 n; }
	struct s { h hdr; u8 opts[hdr.n]; u8 rest[remaining]; }
	""")

	body   = source[source.index("check_s_places_its_members_in_one_instance"):]
	setter = body.index("situ_s_hdr_n_set(&msg, view, 2);")
	assert "situ_s_view(&msg, 0, " in body[setter:], \
		"the view must be taken again after a shifting setter"


def test_a_struct_with_nothing_to_place_says_so() -> None:
	"""An unbounded member with no offset accessor leaves nothing to assert."""
	source = emit("struct s { u8 head; u8 rest[remaining]; }\n",
	              preamble=PREAMBLE)

	# `rest` does expose a pointer, so this one is placed rather than skipped.
	assert "check_s_places_its_members_in_one_instance" in source


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_covered_span_that_collapsed_is_caught(tmp_path: Path) -> None:
	"""The span is bounded rather than recomputed, which is enough to falsify it.

	A region's extent is its interior through a codec's expansion, so checking
	it exactly would mean a second solver. Checking that every member the map
	calls covered is inside the span needs no solver at all.
	"""
	schema = """struct h { u8 version; u16 length; }
	struct s {
		u8   hop;
		authenticated {
			h    hdr;
			u8   nonce[12];
		}
		tag  u8[16];
	}
	"""
	result = build(tmp_path, schema, corrupt=("*len    = ", "*len    = 0 * "))

	assert result.returncode != 0, "a collapsed coverage span went unnoticed"
	assert "covers_what_it_claims" in result.stdout


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_run_length_that_stops_clamping_is_caught(tmp_path: Path) -> None:
	"""A byte run whose count the message chooses had no generated check at
	all, and it is the exact shape section 26 records costing a 65-kilobyte
	over-read: `u8 data[n]` handed back a pointer at the frame base beside the
	full declared length, so a reader who skipped validation ran past a short
	frame. The accessor clamps to what remains; dropping the clamp -- here by
	returning the field's raw claim -- left every other check in the suite
	green, which is what the differential-oracle ask (`suggestion/apt-emerge.md`)
	is about: break the generator, watch the generated suite go red."""
	# The corruption target MOVED once, and this test said so itself: the
	# count path gained 14.2b's leaf bound and clamp (26.646), so the line
	# below stopped existing and `build`'s own `assert applied` fired --
	# "nothing to corrupt". That assertion is the only reason a control
	# whose target has gone stale announces itself rather than passing
	# over an uncorrupted program, which is the vacuous case this file
	# exists to rule out. Re-aim it when the emission moves; do not relax
	# it to a substring, because a pattern loose enough to survive the
	# next change is one that no longer names the clamp.
	result = build(tmp_path, "struct s { u8 n; u8 data[n]; u8 tail; }",
		corrupt=(
			"return situ_min_u32((uint32_t)situ_nonneg_u32(situ_leaf_u64("
			"(uint8_t)(situ_base(view))[0u])),",
			"return ((uint32_t)situ_nonneg_u32(situ_leaf_u64("
			"(uint8_t)(situ_base(view))[0u])) + 0u * (uint32_t)0 +"))

	assert result.returncode != 0, "a dropped run-length clamp went unnoticed"
	assert "length_is_clamped_to_the_frame" in result.stdout


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_reserved_field_that_stops_being_enforced_is_caught(tmp_path: Path) -> None:
	"""Section 8.8: reserved bits are malleability control, not pedantry. A
	receiver that ignores them lets a sender vary bytes the format calls fixed,
	which is a bypass primitive in anything authenticated -- and nothing
	generated checked them at all."""
	# Loosened rather than deleted, and in a way that still compiles cleanly
	# under the project's own flags: the validator reads the field and accepts
	# what the schema forbids, which is the shape this goes wrong in.
	result = build(tmp_path, "struct s { u8 v; reserved u8 [must_be_zero]; }",
		corrupt=("(uint8_t)(situ_base(view))[1u] != 0",
		         "(uint8_t)(situ_base(view))[1u] != 0 && view.limit == 0u"))

	assert result.returncode != 0, "a dropped reserved check went unnoticed"
	assert "must_be_zero_is_enforced" in result.stdout


def test_the_baseline_satisfies_every_constraint_first() -> None:
	"""Without it the check is vacuous for `must_be_one`: a zeroed buffer
	already breaks that policy, so asserting a wrong value is refused would pass
	against a validator that did nothing. Establishing that the right value is
	accepted is what gives the refusal meaning."""
	source = emit("""struct s {
		u8        version  [must_eq = 4];
		u4        ihl      [min = 5];
		reserved  u4       [must_be_one];
	}
	""")

	body = source[source.index("check_s_reserved0_must_be_one_is_enforced"):]
	assert "SITU_OK" in body[:body.index("SITU_ERR_CONSTRAINT")], \
		"the baseline must be shown valid before it is broken"


def test_a_reserved_array_is_validated() -> None:
	"""`reserved u8[3]` was skipped entirely, in the one example where it
	matters most: those bytes sit inside an authenticated region."""
	schema   = parse_text(PREAMBLE + "struct s { u8 v; reserved u8[3]; }\n")
	resolved = resolve(schema, solve(schema))
	emitted  = generate(schema, resolved, "unit").source

	assert "reserved u8[3] [must_be_zero]" in emitted
	assert "SITU_ERR_CONSTRAINT" in emitted


def test_the_dirty_mask_is_checked_against_its_obligations() -> None:
	"""It is a constant for callers, like SIZE_FIXED, and nothing generated
	consumes it -- so an off-by-one in it went unnoticed until it was tested as
	the API it is."""
	source = emit("""struct s {
		u8 hop;
		authenticated inner { u8 a; }
		tag u8[16] covers(inner);
		authenticated outer { u8 b; }
		checksum u8[2] covers(outer);
	}
	""")

	assert "check_s_dirty_mask_names_every_obligation" in source
	assert "SITU_S_DIRTY_MASK & SITU_S_TAG_DIRTY" in source
	assert "SITU_S_DIRTY_MASK & SITU_S_CHECKSUM_DIRTY" in source


def test_the_dirty_mask_covers_invariants_too() -> None:
	"""Tags and invariants share the dirty word (section 16.1). A mask over the
	tags alone leaves a struct able to be stale in a way its own mask cannot
	express, which is the kind of gap a caller finds by trusting it."""
	source = emit("""struct s {
		u16 total;
		u8  a;
		authenticated inner { u8 b; }
		tag u8[16] covers(inner);
	}
	invariant s.total == size(s.a);
	""")

	assert "SITU_S_DIRTY_MASK & SITU_S_TAG_DIRTY" in source
	assert "SITU_S_DIRTY_MASK & SITU_S_TOTAL_STALE" in source


def test_each_obligation_gets_its_own_coverage_check() -> None:
	"""Pairing the first covered field with the first tag is right only while a
	struct carries one obligation. With a tag and an invariant side by side it
	wrote through a field the invariant covers and asserted the tag went dirty,
	which passes for the wrong reason or fails for a confusing one."""
	source = emit("""struct s {
		u16 total;
		u8  a;
		authenticated inner { u8 b; }
		tag u8[16] covers(inner);
	}
	invariant s.total == size(s.a);
	""")

	assert "check_s_covered_write_marks_tag" in source
	assert "check_s_covered_write_marks_total" in source
	# The discharge differs: a tag is finalized, a derived field recomputed.
	assert "situ_s_tag_finalize(&msg);" in source
	assert "situ_s_total_recompute(&msg, view);" in source


# -- a run whose length the instance cannot choose --------------------------

WHILE_RUN = """
struct link { u8 kind; u8 len; u8 data[len]; }
struct chain { link items[] while (kind == 0x11) max 6; u8 tail[remaining]; }
"""


def test_a_while_run_stops_the_offset_walk_rather_than_the_check() -> None:
	"""Where the run starts is known; where anything after it starts is not.

	The instance is zeroed, so whether the run ends at the first element is a
	question about the predicate, which this does not evaluate. It used to
	answer "one element" -- via a false `array_count`, and then via
	`size_bits`, which is the minimum and means the same thing -- and place
	the members after it at an offset the run walks straight past. That check
	asserted 8 while the accessor said 16.
	"""
	text = emit(WHILE_RUN)

	assert "chain_items_at(view, 0u, &first_items)" in text
	assert "Assertions stop at `chain.items`" in text
	assert "chain_tail_ptr" not in text


def test_a_run_gets_no_sub_view_check() -> None:
	"""It has `_at`, not `_view`: there is no one instance to take a view of.
	The nested-struct check excluded it for the wrong reason -- a false
	`array_count` -- and called an accessor that was never emitted the moment
	that went."""
	text = emit(WHILE_RUN)

	assert "chain_items_view" not in text


# -- relations ---------------------------------------------------------------
#
# Rung 3 emitted a predicate that nothing in the repository ever called. The
# suite below is what makes it executed rather than merely compiled, which is
# the distinction invariant 35 exists to draw.

PAIR = """struct frame {
	u16 msg;
	u8  index;
	u8  chunks;
}

relation response_to(request: frame, response: frame) {
	must response.msg == request.msg;
}
"""

UNEQUAL = """struct frame {
	u16 msg;
	u8  index;
	u8  chunks;
}

relation ordered(request: frame, response: frame) {
	must response.index < request.chunks;
}
"""


def test_a_relation_gets_both_a_positive_and_a_negative_case() -> None:
	"""Either alone passes for a predicate that ignores its arguments."""
	emitted = emit(PAIR)

	assert "check_relation_response_to_holds_when_the_key_matches" in emitted
	assert "check_relation_response_to_refuses_a_mismatched_key" in emitted
	assert "SITU_ERR_CONSTRAINT" in emitted


def test_the_relation_header_is_included_only_where_there_is_one() -> None:
	"""`_relate.h` is not emitted for a schema with no relation, so including
	it unconditionally would break every other suite at the preprocessor."""
	assert '#include "unit_relate.h"' in emit(PAIR)
	assert "_relate.h" not in emit(SIMPLE)


def test_a_relation_that_is_not_an_equality_says_why_it_is_skipped() -> None:
	"""Zeroed messages satisfy every equality and need not satisfy `<`, so the
	generic pair of cases cannot serve one. Recorded rather than silently
	absent: a check nobody emitted looks exactly like a check that passed."""
	emitted = emit(UNEQUAL)

	assert "relation ordered: states no equality" in emitted
	assert "check_relation_ordered" not in emitted


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_a_predicate_that_accepts_everything_is_caught(tmp_path: Path) -> None:
	"""The test that makes the two relation checks worth emitting.

	A predicate rewritten to answer `SITU_OK` whatever it is handed passes the
	positive case, and only the negative one notices. This is the relation
	half of `test_a_wrong_offset_is_caught`, and it failed as required before
	the negative case existed.
	"""
	result = build(tmp_path, PAIR,
		corrupt=("situ_err_t err = SITU_OK;",
		         "situ_err_t err = SITU_OK; return err;"))

	assert result.returncode != 0, "a predicate accepting everything went unnoticed"
	assert "check_relation_response_to_refuses_a_mismatched_key" in result.stdout


# -- framing -----------------------------------------------------------------


def test_a_framed_struct_gets_a_whole_and_a_partial_case() -> None:
	"""A reader announcing a message on every push would satisfy the first
	alone; one that never announced anything would satisfy the second."""
	emitted = emit(SIMPLE)

	assert "check_s_reader_reassembles_across_every_boundary" in emitted
	assert "check_s_reader_yields_nothing_from_a_partial_message" in emitted
	assert "SITU_ERR_TRUNCATED" in emitted
	assert '#include "unit_frame.h"' in emitted


def test_the_reassembly_loop_is_bounded_by_the_answer() -> None:
	"""A reader that answered SITU_OK for ever would spin here, and a test that
	hangs is worse than one that fails: CI reports a timeout with no name on
	it. The third message is impossible, so seeing it is the failure."""
	emitted = emit(SIMPLE)

	assert "while (seen <= 2u" in emitted
	assert "situ_check_eq(seen, 2u);" in emitted


# -- conversations -----------------------------------------------------------


CONVERSATION = """struct frame {
	u16 msg;
	u8  index;
	u8  chunks;
}

relation answers(request: frame, response: frame) {
	must response.msg == request.msg;
}
"""


def test_a_conversation_gets_the_three_questions_a_table_answers() -> None:
	"""Match, forget, and refuse. A table answering SITU_OK to anything passes
	the first alone; one that never matched passes the last alone."""
	emitted = emit(CONVERSATION)

	assert "check_conv_answers_matches_a_reply_to_its_request" in emitted
	assert "check_conv_answers_forgets_once_matched" in emitted
	assert "check_conv_answers_refuses_a_reply_nobody_asked_for" in emitted
	assert '#include "unit_converse.h"' in emitted


def test_the_handle_a_table_returns_is_the_callers_own() -> None:
	"""It stores what it was given rather than anything of its own, so the
	check records an arbitrary 7 and requires 7 back."""
	emitted = emit(CONVERSATION)

	assert "_record(&table, request_view, 7u)" in emitted
	assert "situ_check_eq(id, 7u);" in emitted


# -- a struct that takes an argument ----------------------------------------

#: A schema mixing the two, which is the case the skip exists for. `n` is
#: 0050's own example -- a `[stream]` parameter sizing a member -- so the
#: fixture is the construct rather than a cheaper relative of it.
ARGUED = """struct box {
	parameter u8 n [stream];
	u16 id;
	u8  body[n];
}

struct plain {
	u16 a;
	u8  b;
}

relation pair(x: box, y: box) {
	must y.id == x.id;
}
"""


def test_a_struct_that_takes_an_argument_is_skipped_and_the_rest_checked(
		) -> None:
	"""The point of the skip (26.402): the corpus is meant to carry every
	construct so that gates can fail on it, and a whole-file refusal turns a
	`parameter` in `edges.situ` into a red sweep rather than a gap filled.

	So the assertion is the partition rather than the absence: `plain` is
	checked and `box` is not, from one schema.
	"""
	emitted = emit(ARGUED)

	assert "check_plain_a_occupies_its_claimed_bytes" in emitted
	assert "check_plain_b_round_trips_in_place"       in emitted
	assert "check_box" not in emitted


def test_nothing_in_the_suite_names_a_struct_that_takes_an_argument() -> None:
	"""Stronger than "no check_box_", and the reason is what the skip is
	for: `situ_box_mode_get` does not exist at all -- a `parameter` gets no
	accessor (26.397) -- and `situ_box_validate` grew a trailing argument,
	so a suite naming either is a suite that does not compile.

	Measured before the skip, with the refusal commented out: the emitted
	file called both.
	"""
	assert "situ_box_" not in emit(ARGUED)


def test_the_skip_says_so_in_the_file_and_names_the_record() -> None:
	"""A silent absence is what this project dislikes, and the `Not checked
	here, and why` block already exists to say it. All four families that
	name a struct answer the same question, so all four appear."""
	emitted = emit(ARGUED)

	assert "/* Not checked here, and why:" in emitted
	assert "struct box: takes `n`, an argument the caller supplies" in emitted
	assert "relation pair: names box, which takes an argument"         in emitted
	assert "conversation pair: names box, which takes an argument"     in emitted
	assert "framing box: takes `n`"                                    in emitted
	assert emitted.count("decision 0050") == 4


def test_a_schema_with_nothing_left_to_check_refuses_rather_than_shrinking(
		) -> None:
	"""The warning `c/fuzz.py` paid for, applied to the generator that can
	empty itself the same way: `example/protobuf` was filtered out entirely
	and the harness compiled, ran under the smoke test and exercised
	nothing.

	`_render` would have emitted its `test_nothing_to_check` placeholder
	here, which is honest for a schema that genuinely has nothing checkable
	and a lie for one whose every struct was declined: a suite that
	compiles, runs, reports a pass and holds the backend to nothing.

	The refusal is the shared `refuse_parameters`, so there is one message
	to reword rather than two.
	"""
	from situc.diagnostics import SituError

	with pytest.raises(SituError) as refused:
		emit("struct only { parameter u8 n [stream]; u8 body[n]; }")

	assert "parameter n" in str(refused.value)
	assert any("decision 0050" in note
	           for note in refused.value.diagnostic.notes)


def test_a_mixed_schema_does_not_refuse() -> None:
	"""The control for the test above. Without it a refusal moved anywhere
	earlier in `generate` would pass it, and the skip would be gone with the
	test still green -- which is how the empty case reads from outside."""
	assert "check_plain_a_occupies_its_claimed_bytes" in emit(ARGUED)


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
def test_the_skipped_suite_still_compiles(tmp_path: Path) -> None:
	"""An unused static under `-Werror` is the hazard a per-struct skip
	invites, so the proof is the compiler's rather than a string match --
	and the suite is run, because a group cmocka refuses to start would
	otherwise read as a pass from here.

	It compiles rung 4's header too, `plain` being frameable: the suite
	includes it, so a reader emitted for `box` is compiled here even though
	no check names one.
	"""
	run = build(tmp_path, ARGUED)

	assert run.returncode == 0, run.stdout + run.stderr
	assert "check_plain_a_occupies_its_claimed_bytes" in run.stdout
	assert "[  FAILED  ]" not in run.stdout


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
@pytest.mark.parametrize("base", ["hex", "octal", "decimal"])
def test_a_text_number_s_digits_are_read_in_its_own_base(
		tmp_path: Path, base: str) -> None:
	"""The check writes `42` and compared the getter with 42 whatever the
	base, so a hex text number's suite failed against a correct getter:
	`0x42 != 0x2a`. No schema of the corpus has a hex one the checks
	reach, which is how it lasted."""
	result = build(tmp_path, f'struct s {{ {base} u32 v until "," max 8; }}')
	assert result.returncode == 0, result.stdout
	assert "reads_its_digits" in result.stdout


SPELLED = ('struct s { hex u32 v until "," max 8'
           ' [leading_zeros = refused, hex_case = upper]; }')


def test_each_spelling_rule_gets_a_vector_each_way() -> None:
	"""A rule refused and admitted (26.1166): one spelling, as the two
	checks above write, passes code that dropped every rule."""
	emitted = emit(SPELLED)
	for name in ("refuses_a_leading_zero", "reads_a_lone_zero",
	             "refuses_a_lower_case_digit", "reads_an_upper_case_digit",
	             "refuses_a_plus_sign"):
		assert f"check_s_v_{name}" in emitted, name
	plain = emit('struct s { decimal u32 v until "," max 8; }')
	assert "leading_zero" not in plain and "plus_sign" not in plain
	signed = emit('struct s { decimal u32 v until "," max 8 [plus_sign]; }')
	assert "check_s_v_reads_a_plus_sign" in signed


@pytest.mark.skipif(HOST_CC is None, reason="no host compiler")
@pytest.mark.parametrize(("rules", "caught"), [
	("4u", "refuses_a_leading_zero"),
	("1u", "refuses_a_lower_case_digit"),
])
def test_a_spelling_rule_the_code_drops_is_caught(tmp_path: Path,
                                                  rules: str,
                                                  caught: str) -> None:
	"""The emitted rule word is 5, a leading zero and lower case refused;
	dropping either half fails the check that asks it."""
	assert build(tmp_path, SPELLED).returncode == 0
	result = build(tmp_path, SPELLED,
	               corrupt=("16u, 5u))", f"16u, {rules}))"))
	assert result.returncode != 0
	assert f"FAILED  ] check_s_v_{caught}" in result.stdout, result.stdout


def test_a_register_at_a_microcontroller_address_is_checked(
		tmp_path: Path) -> None:
	"""A `w1c` register at 0x40001004, as every imported SVD has, declared
	a gigabyte `block` on the stack and the suite died of it (26.1275).
	The word gets its own buffer now, the base its address below it, and
	the suite runs; the corrupted clear must still be caught."""
	body = """register st @ 0x40001004 {
		width = 32; access_width = 32;
		bit en  [rw];
		bit err [w1c];
		reserved u30 [preserve];
	}
	"""
	preamble = "target mmio;\nendian little;\nbit_order lsb_first;\n"
	assert "1073745" not in emit(body, preamble=preamble)
	ran = build(tmp_path, body, preamble=preamble)
	assert ran.returncode == 0, ran.stdout + ran.stderr
	assert "check_st_err_clear_leaves_the_others" in ran.stdout + ran.stderr
	broken = build(tmp_path, body, preamble=preamble,
	               corrupt=("| (uint32_t)0x2u));", "| (uint32_t)0x0u));"))
	assert broken.returncode != 0


def test_an_update_is_checked_to_leave_a_pending_flag(tmp_path: Path) -> None:
	"""`update_x` assigns one field and writes each `w1c` flag at 0, where
	`write(with(read()))` writes a pending flag back and clears it
	(26.1271). Its check runs from a register reading all ones -- every
	flag pending -- and must fail when the update is made that obvious
	read-modify-write (26.1277)."""
	body = """register st @ 0x10 {
		width = 32; access_width = 32;
		bit en  [rw];
		bit err [w1c];
		reserved u30 [preserve];
	}
	"""
	preamble = "target mmio;\nendian little;\nbit_order lsb_first;\n"
	ran = build(tmp_path, body, preamble=preamble)
	assert ran.returncode == 0, ran.stdout + ran.stderr
	assert "check_st_en_update_leaves_the_others" in ran.stdout + ran.stderr
	broken = build(tmp_path, body, preamble=preamble,
	               corrupt=("(word & (uint32_t)0xFFFFFFFCu)",
	                        "(word & (uint32_t)0xFFFFFFFFu)"))
	assert broken.returncode != 0
	assert "check_st_en_update_leaves_the_others" in broken.stdout + broken.stderr


def test_a_register_validate_holds_each_reserved_run(tmp_path: Path) -> None:
	"""`validate` holds a register word's reserved runs at their policy
	(26.1280); its check refuses a word per run, so a validate that
	skips the must-be-zero run fails it."""
	body = """register st @ 0x10 {
		width = 32; access_width = 32;
		bit en  [rw];
		reserved u2  [must_be_one];
		reserved u29 [must_be_zero];
	}
	"""
	preamble = "target mmio;\nendian little;\nbit_order lsb_first;\n"
	ran = build(tmp_path, body, preamble=preamble)
	assert ran.returncode == 0, ran.stdout + ran.stderr
	assert "check_st_validate_holds_the_reserved_bits" in ran.stdout + ran.stderr
	broken = build(tmp_path, body, preamble=preamble,
	               corrupt=("(word & (uint32_t)0xFFFFFFFEu)",
	                        "(word & (uint32_t)0x6u)"))
	assert broken.returncode != 0
	assert "check_st_validate_holds_the_reserved_bits" \
		in broken.stdout + broken.stderr


def test_a_driving_field_round_trips_in_place(tmp_path: Path) -> None:
	"""A field that sizes a run is round-tripped like any other (26.1291).
	It was declined because its setter takes the message (26.36), which
	26.306 taught this check to pass and the decline never heard of: 18
	corpus drivers went unchecked in C, and C++ and Python checked them.
	A setter that writes the byte after its own must fail it."""
	body = """struct s {
	u8 tag;
	u8 n;
	u8 data[n];
}
"""
	ran = build(tmp_path, body)
	assert ran.returncode == 0, ran.stdout + ran.stderr
	assert "check_s_n_round_trips_in_place" in ran.stdout + ran.stderr
	broken = build(tmp_path, body,
	               corrupt=("(situ_base(view))[1u] = (uint8_t)value;",
	                        "(situ_base(view))[2u] = (uint8_t)value;"))
	assert broken.returncode != 0
	assert "check_s_n_round_trips_in_place" in broken.stdout + broken.stderr


def test_a_one_byte_struct_refuses_a_short_buffer(tmp_path: Path) -> None:
	"""C cannot declare a zero-length array, and the check was declined
	for every one-byte struct (26.1292): 38 across the corpus. The message
	can be shorter than its buffer, as C++'s check makes it; a view that
	takes no bytes at all must fail."""
	body = "struct s {\n\tu8 a;\n}\n"
	ran = build(tmp_path, body)
	assert ran.returncode == 0, ran.stdout + ran.stderr
	assert "check_s_refuses_a_short_buffer" in ran.stdout + ran.stderr
	broken = build(tmp_path, body,
	               corrupt=("situ_view_at(msg, offset, SITU_S_SIZE_FIXED, out)",
	                        "situ_view_at(msg, offset, 0u, out)"))
	assert broken.returncode != 0
	assert "check_s_refuses_a_short_buffer" in broken.stdout + broken.stderr


def test_an_unbounded_struct_checks_its_fixed_fields(tmp_path: Path) -> None:
	"""A struct with no worst case was checked only through a synthesised
	instance (26.1293): one check here, and none in `cbor`'s heads, where
	no instance can be built. Its least extent is a buffer every message
	fills, so its fixed fields are asked there, and a getter reading the
	wrong byte order must fail."""
	body = """struct s {
	u16 kind;
	u8  flags;
	u8  rest[remaining];
}
"""
	ran = build(tmp_path, body)
	assert ran.returncode == 0, ran.stdout + ran.stderr
	said = ran.stdout + ran.stderr
	for name in ("check_s_refuses_a_short_buffer",
	             "check_s_kind_occupies_its_claimed_bytes",
	             "check_s_kind_round_trips_in_place",
	             "check_s_kind_decodes_a_known_encoding",
	             "check_s_places_its_members_in_one_instance"):
		assert name in said, name
	broken = build(tmp_path, body,
	               corrupt=("situ_get_be16(situ_base(view) + 0u)",
	                        "situ_get_le16(situ_base(view) + 0u)"))
	assert broken.returncode != 0
	assert "check_s_kind_decodes_a_known_encoding" \
		in broken.stdout + broken.stderr


def test_a_constrained_field_round_trips_in_place(tmp_path: Path) -> None:
	"""A field with `must_eq` or `max` was not round-tripped in C, on the
	grounds that it cannot take arbitrary values (26.1294). Its setter
	validates nothing, so it can; a setter writing a byte past its own
	must fail the check."""
	body = """struct s {
	u8  version [must_eq = 1];
	u8  level [max = 3];
	u16 rest;
}
"""
	ran = build(tmp_path, body)
	assert ran.returncode == 0, ran.stdout + ran.stderr
	said = ran.stdout + ran.stderr
	assert "check_s_version_round_trips_in_place" in said
	assert "check_s_level_round_trips_in_place" in said
	broken = build(tmp_path, body,
	               corrupt=("(situ_base(view))[1u] = (uint8_t)value;",
	                        "(situ_base(view))[2u] = (uint8_t)value;"))
	assert broken.returncode != 0
	assert "check_s_level_round_trips_in_place" in broken.stdout + broken.stderr


def test_an_unbounded_struct_enforces_its_pins(tmp_path: Path) -> None:
	"""A pinned field of a struct with no worst case had no `must_eq`
	check in C (26.1295): gzip's magic, wasm's, id3's, 19 across the
	corpus that C++ checked. The least extent holds the pin, so the break
	is written there; a `validate` that stops comparing must fail it."""
	body = """struct s {
	u16 magic [must_eq = 0x1f8b];
	u8  flags;
	u8  rest[remaining];
}
"""
	ran = build(tmp_path, body)
	assert ran.returncode == 0, ran.stdout + ran.stderr
	assert "check_s_magic_must_eq_is_enforced" in ran.stdout + ran.stderr
	broken = build(tmp_path, body,
	               corrupt=("if (situ_s_magic_get(view) != 8075) {",
	                        "if (situ_s_magic_get(view) != situ_s_magic_get(view)) {"))
	assert broken.returncode != 0
	assert "check_s_magic_must_eq_is_enforced" in broken.stdout + broken.stderr


def test_an_unbounded_struct_places_its_nested_struct(tmp_path: Path) -> None:
	"""A nested struct inside an unbounded parent's least extent had no
	check of where the parent puts it in C (26.1296): http's heads, png's
	signature, wasm's section title. A sub-view one byte off must fail."""
	body = """struct hdr {
	u8 a;
	u8 b;
}
struct s {
	u8  tag;
	hdr h;
	u8  rest[remaining];
}
"""
	ran = build(tmp_path, body)
	assert ran.returncode == 0, ran.stdout + ran.stderr
	assert "check_s_h_starts_where_the_map_says" in ran.stdout + ran.stderr
	broken = build(tmp_path, body,
	               corrupt=("situ_view_sub(view, 1u, SITU_HDR_SIZE_FIXED, out)",
	                        "situ_view_sub(view, 0u, SITU_HDR_SIZE_FIXED, out)"))
	assert broken.returncode != 0
	assert "check_s_h_starts_where_the_map_says" in broken.stdout + broken.stderr


def test_an_instance_sets_its_drivers_in_layout_order(tmp_path: Path) -> None:
	"""`count` sorts before `n`, and `n` sizes the run ahead of `count`:
	set first, `count` was written at byte 1 and `n` then moved it onto
	zeros, so the instance check failed a correct accessor (26.1300)."""
	body = """struct s {
	u8  n;
	u8  data[n];
	u16 count;
	u8  more[count];
	u8  rest[remaining];
}
"""
	ran = build(tmp_path, body)
	assert ran.returncode == 0, ran.stdout + ran.stderr
	assert "check_s_places_its_members_in_one_instance" in ran.stdout + ran.stderr


def test_an_unbounded_struct_checks_its_delimited_member(tmp_path: Path) -> None:
	"""A delimited member of a struct with no worst case had no scan check
	in C (26.1302): 3 members asked where the other languages ask 20. A
	scan reporting one byte more than it found must fail."""
	body = """struct line {
	u8 text[] until "\\r\\n";
	u8 rest[remaining];
}
"""
	ran = build(tmp_path, body)
	assert ran.returncode == 0, ran.stdout + ran.stderr
	assert "check_line_text_stops_at_its_delimiter" in ran.stdout + ran.stderr
	broken = build(tmp_path, body,
	               corrupt=("return situ_scan(situ_base(view) + at,",
	                        "return 1u + situ_scan(situ_base(view) + at,"))
	assert broken.returncode != 0
	assert "check_line_text_stops_at_its_delimiter" \
		in broken.stdout + broken.stderr

"""The write half of rung 2: what a builder writes, and what has none.

hull adopted situ for a format it also has to WRITE, and found that no rung
emitted anything that builds a message although 0032 names rung 2 "build or
resize a message whose extent is not fixed" (suggestion/hull.md, 11).
`--owned` encodes, but only a struct whose every member has a fixed-size C
field -- so what was missing was exactly the variable-extent case.

Four things are held here, and they fail on different axes:

  - a size field is COMPUTED from the run it measures, never asked for, so
    a message cannot disagree with its own schema;
  - a layout that cannot be written forward has no builder, and is named;
  - every struct is in one of those two sets, so nothing is silently
    absent -- the partition rather than either cell, since the interesting
    cell is the one a later increment will empty;
  - what is emitted compiles, and what it writes reads back through the
    view accessors.

The compile sweep is not decoration. It caught four faults in the first
draft: `<reserved0>` reaching a parameter list verbatim in four schemas,
and a register struct whose view function does not exist because a
register is a bus transaction rather than bytes (15.1).
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest					# noqa: E402
from every_schema import SCHEMAS, load_schema	# noqa: E402
from situc import traverse			# noqa: E402
from situc.codegen.c import build, typed	# noqa: E402
from situc.codegen.c import generate as generate_c	# noqa: E402
from situc.layout import Arm, solve		# noqa: E402
from situc.resolve import resolve		# noqa: E402

RUNTIME  = ROOT / "runtime" / "c"
HOST_CC  = shutil.which("gcc") or shutil.which("cc")
WARNINGS = ("-std=c11", "-O1", "-Wall", "-Wextra", "-Werror")


def _parts(path: Path):				# type: ignore[no-untyped-def]
	parsed   = load_schema(path)
	resolved = resolve(parsed, solve(parsed))
	return parsed, resolved


def _header(parsed, resolved, stem: str) -> str:	# type: ignore[no-untyped-def]
	"""The ordinary header, which is what says who has a `_required`.

	`situc build` passes it because it has just emitted it; a test that
	did not would refuse every nested member and exercise none of them.
	"""
	return generate_c(parsed, resolved, stem).files().get(f"{stem}.h", "")


def _shape(parsed, resolved, header: str = ""):	# type: ignore[no-untyped-def]
	"""What `situc build` passes, so a test asks the same question."""
	return build.Shape(header, "situ", resolved.structs,
	                   {decl.name: decl for decl in parsed.varints()})


def _only(resolved, name: str, header: str = "",	# type: ignore[no-untyped-def]
		arm: build.Choice | None = None, parsed=None):
	struct = resolved.structs[name]
	shape = build.Shape(header, "situ", resolved.structs,
	                    {decl.name: decl for decl in parsed.varints()}
	                    if parsed is not None else None)
	return build.plan(struct, shape, arm)


def test_a_size_field_is_computed_rather_than_asked_for() -> None:
	"""mqtt_string is the length-prefixed shape, which is hull's atom with a
	binary length instead of a decimal one.

	The assertion is the relationship rather than the parameter list: the
	member named by `sized_by` must be a SIZE part and must not appear in
	the signature, because a caller able to pass both a length and a run
	is a caller able to make them disagree.
	"""
	parsed, resolved = _parts(ROOT / "example" / "mqtt" / "mqtt.situ")
	parts, why = _only(resolved, "mqtt_string")
	assert why is None, why

	roles = {part.placement.name: part.role for part in parts}
	assert roles == {"length": build.SIZE, "value": build.SPAN}, roles

	text = build.generate(parsed, resolved, "mqtt")["mqtt_build.h"]
	body = text.split("situ_mqtt_string_build(")[1].split("\n}")[0]
	assert "uint32_t value_len" in body
	assert "length" not in body.split("{")[0], \
		"the length is a parameter, so a caller can contradict the schema"
	assert "(uint16_t)value_len" in body and "situ_put_be16" in body


def test_reserved_bytes_take_no_parameter() -> None:
	"""Reserved bytes are a constraint rather than a value (8.8), so there
	is nothing for a caller to pass -- and zero is not a choice either: the
	content policy is `must_be_zero` or nothing, so zero is required where
	it is stated and refused nowhere.

	The first draft asked for them, under the compiler's own label for an
	unnamed field, and four schemas would not compile.
	"""
	parsed, resolved = _parts(ROOT / "example" / "icmp" / "icmp.situ")
	parts, why = _only(resolved, "icmp_frag")
	assert why is None, why
	assert [part.role for part in parts] == [build.ZERO, build.SCALAR]

	text = build.generate(parsed, resolved, "icmp")["icmp_build.h"]
	head = text.split("situ_icmp_frag_build(")[1].split("{")[0]
	assert "<" not in head, f"a synthesised label reached the signature: {head}"
	assert f"memset({build.OUT} + {build.AT}, 0, 2u)" in text


def test_a_member_name_a_parameter_cannot_carry_is_moved() -> None:
	"""0025's argument met by a third caller: the schema keeps its name and
	the emitter moves.

	`test/schema/edges.situ` has a member called `short`, which is legal in
	a schema and cannot be a C parameter. Mangling costs a caller nothing
	here and that is specific to C: there are no named arguments, so a
	parameter name is documentation rather than call syntax. Refusing the
	struct would have cost them the builder.

	The assertion is that the member is still itself and the parameter is
	not, rather than that any particular spelling was chosen -- which is
	`bare_name`'s to decide and is already tested where it lives.
	"""
	_, resolved = _parts(ROOT / "test" / "schema" / "edges.situ")
	parts, why  = _only(resolved, "keywords")
	assert why is None, why

	mine = [part for part in parts if part.placement.name == "short"]
	assert mine, "`short` is not a member of `keywords` any more"
	assert mine[0].local != "short", "`short` reached the signature unchanged"


def test_the_writer_s_own_locals_are_out_of_the_schema_s_namespace() -> None:
	"""`std/image.situ` has a member called `cap`.

	Against an earlier draft whose capacity parameter was `cap`, that was
	two errors from one collision -- a redefinition and then an unused
	parameter -- and the schema is a legal one.

	**Two mechanisms each save that case on their own**, which is worth
	stating because it means neither sabotage goes red alone. Measured, in
	four cells: with the prefix and the uniquifier, green; with the prefix
	removed, green, the uniquifier mangling `cap` to `cap_`; with the
	uniquifier disabled, green, the prefix keeping them apart; with both
	gone, `image` does not compile. So this test is about the prefix as a
	QUALITY property -- a member keeps the spelling the schema gave it --
	and the test below gives the uniquifier a population of its own, since
	this corpus leaves it empty.
	"""
	assert all(name.startswith("situ_") for name in build.FIXTURES)

	_, resolved = _parts(ROOT / "std" / "image.situ")
	parts, why  = _only(resolved, "image_delimiter")
	assert why is None, why
	assert "cap" in [part.local for part in parts]


@pytest.mark.parametrize("schema,name,wanted", [
	# `ipv4_header` was here twice and is gone. It was the example of a
	# layout the writer could not write forward, for a checksum inside
	# the region it sums; that was overturned in 26.629, leaving it
	# refused for `options[(ihl - 5) * 4]`; and 26.630 runs that
	# backwards, so the header builds -- checksum, computed `ihl` and
	# all. What is left here are the two refusals that are about a
	# POSITION, which no later knowledge repairs.
	# An index table held the offsets of elements after it, SQLite's leaf
	# page the example, until 26.1195 took the offsets from the caller
	# where the table ends the struct.
	# A located member lands where an expression says, not where the
	# writer had reached. BMP's pixels were the example until 26.1015
	# wrote a trailing located byte run, and TIFF's first directory until
	# 26.1190 placed a located struct at a field the caller hands, and
	# ZIP's directory until 26.1191 checked it inside the body. A member
	# with members after it lands where no forward writer has reached.
	("../test/schema/edges.situ", "located_tail", "located by an expression"),
])
def test_a_layout_that_cannot_be_written_forward_is_refused(
		schema: str, name: str, wanted: str) -> None:
	parsed, resolved = _parts(ROOT / "example" / schema)
	# With the header, because that is what `situc build` passes and
	# because without it a tag is refused for having no `_compute` --
	# which would stand in front of the refusal each of these is about.
	stem = Path(schema).stem
	parts, why = _only(resolved, name, _header(parsed, resolved, stem),
	                   parsed=parsed)
	assert not parts
	assert why is not None and wanted in why, why


def test_a_trailing_tag_does_not_make_a_layout_unwritable() -> None:
	"""The discriminating case for the positional half, and the reason
	`covered_members` is consulted rather than `tag_covers` alone.

	PNG's CRC covers the chunk's type and data and comes AFTER both, so
	nothing about appending refuses it -- it is refused for a different
	reason, that this writer computes no checksum. A predicate that
	refused every tag would pass the three cases above and say nothing.
	"""
	parsed, resolved = _parts(ROOT / "example" / "png" / "png.situ")
	chunk = resolved.structs["chunk"]
	assert traverse.late_position_refusals(chunk) == []
	assert traverse.tags_covering_later(chunk) == []

	# And it BUILDS, which is the stronger form of the same statement:
	# the trailing CRC is reserved where the writer reaches it and filled
	# once the message is whole. It used to be refused here for a second
	# reason -- that nothing computed a checksum -- and this test asserted
	# that refusal; the refusal is gone and the property it was standing
	# in for is the one left.
	# Each arm, since the chunk's body is a variant over its type
	# (26.1468): the default arm is the one IEND and IDAT are built with.
	header = _header(parsed, resolved, "png")
	cases  = {build.arm_name(one): one for one in build.arms(chunk)}
	parts, why = _only(resolved, "chunk", header, cases["data"])
	assert why is None, why
	assert any(part.role == build.TAG for part in parts), [
		(part.placement.name, part.role) for part in parts]


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.stem)
def test_every_struct_either_builds_or_is_named(path: Path) -> None:
	"""The partition, asserted instead of either cell.

	A caller who asked for a builder and found their struct missing would
	conclude the generator was broken, which is what `--owned` already
	says about its own refusals. And the cell that matters is the refused
	one: it is what a later increment empties, and an entry arriving in it
	unnamed is how that increment would go unnoticed.
	"""
	parsed, resolved = _parts(path)
	header  = _header(parsed, resolved, path.stem)
	shape   = _shape(parsed, resolved, header)
	built   = {struct.name for struct in build.buildable(resolved, shape)}
	refused = dict(build.refusals(resolved, shape))

	# A variant is refused PER ARM, so a refusal names `struct.arm` and a
	# struct can be in both sets at once -- some arms writable and some
	# not. That is the honest shape and this test caught the change to it,
	# which is what it is for.
	named = {key.split(".")[0] for key in refused}
	assert built | named == set(resolved.structs), \
		set(resolved.structs) - (built | named)
	for name, why in refused.items():
		assert why and why[0] in "`ihacr", f"{name}: {why}"

	# And every struct that is neither built nor refused would be silently
	# absent, which is the cell this test exists to keep empty.
	for name, struct in resolved.structs.items():
		if name in built:
			continue
		assert name in named, f"`{name}` is neither built nor named"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.stem)
def test_the_build_header_compiles(path: Path, tmp_path: Path) -> None:
	parsed, resolved = _parts(path)
	files = dict(build.generate(parsed, resolved, path.stem, "situ",
	                            _header(parsed, resolved, path.stem)))
	if not files:
		pytest.skip("no struct in this schema can be built forward")

	files.update(generate_c(parsed, resolved, path.stem).files())
	# As `situc build` writes them: the arguments go round last (26.1535).
	for name, text in typed.plumb(files, resolved, "situ").items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	probe = tmp_path / "tu.c"
	probe.write_text(f'#include "{path.stem}_build.h"\n'
	                 "int main(void) { return 0; }\n", encoding="ascii")
	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 "-c", str(probe), "-o", str(tmp_path / "tu.o")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_what_a_builder_writes_reads_back_through_the_view(
		tmp_path: Path) -> None:
	"""The round trip, and three refusals beside it.

	The over-long run is the discriminating one: a length no `u16` can
	hold must come back CONSTRAINT rather than BOUNDS, because BOUNDS is
	what the capacity check alone would say. With the limit check removed
	the cap check catches the same call and reports the wrong thing.
	"""
	parsed, resolved = _parts(ROOT / "example" / "mqtt" / "mqtt.situ")
	files = dict(build.generate(parsed, resolved, "mqtt"))
	files.update(generate_c(parsed, resolved, "mqtt").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "mqtt_build.h"

int main(void)
{
	uint8_t     buf[32];
	uint32_t    wrote = 0, kept = 0;
	situ_err_t  err;
	situ_msg_t  msg;
	situ_view_t view;
	const uint8_t hello[5] = { 'h', 'e', 'l', 'l', 'o' };

	if (situ_mqtt_string_build(buf, sizeof buf, hello, 5, &wrote) != SITU_OK)
		return 2;
	situ_msg_init(&msg, buf, wrote);
	if (situ_mqtt_string_view(&msg, 0, wrote, &view) != SITU_OK) return 3;
	printf("%u %u %.5s\\n", wrote,
	       (unsigned)situ_mqtt_string_length_get(view), buf + 2);

	/* zero length is a legal string, and the run may then be NULL */
	err = situ_mqtt_string_build(buf, sizeof buf, NULL, 0, &kept);
	printf("%d %u\\n", (int)err, kept);

	/* a capacity one short of what the members need */
	kept = 0;
	err = situ_mqtt_string_build(buf, wrote - 1, hello, 5, &kept);
	printf("%d %u\\n", (int)err, kept);

	/* a length no u16 can say, with a capacity too small either way */
	err = situ_mqtt_string_build(buf, 16, hello, 70000, &kept);
	printf("%d\\n", (int)err);
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "mqtt.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	assert lines[0] == "7 5 hello", lines[0]
	assert lines[1] == "0 2", f"an empty string is legal: {lines[1]}"
	assert lines[2] == "1 0", \
		f"a short capacity is BOUNDS, and leaves `*wrote` alone: {lines[2]}"
	assert lines[3] == "2", \
		f"a run longer than its size field is CONSTRAINT, not BOUNDS: {lines[3]}"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_the_schema_refuses_what_the_builder_wrote(tmp_path: Path) -> None:
	"""The control for the tail, and the reason the tail is there at all.

	A builder that bounds-checks every member can still lay down a message
	the schema refuses, because a scalar's legal RANGE is not its width:
	arp's `hardware_length` is a byte the schema pins to 6, and 7 is not
	that. The build must come back CONSTRAINT.

	It is the view's own `_validate` that says so rather than a second
	opinion written here, for the reason `owned.py` states: two checks of
	one schema is how they come to disagree. With the tail removed this
	returns SITU_OK and the bytes are still wrong.
	"""
	parsed, resolved = _parts(ROOT / "example" / "arp" / "arp.situ")
	files = dict(build.generate(parsed, resolved, "arp"))
	files.update(generate_c(parsed, resolved, "arp").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "arp_build.h"

int main(void)
{
	uint8_t  buf[64];
	uint32_t wrote = 0;
	const uint8_t six[6] = { 1, 2, 3, 4, 5, 6 };
	const uint8_t four[4] = { 10, 0, 0, 1 };

	printf("%d\\n", (int)situ_arp_packet_build(buf, sizeof buf, 1, 0x0800,
	                                           6, 4, 1, six, four, six,
	                                           four, &wrote));
	printf("%u\\n", wrote);
	/* 7 is not the length the schema pins */
	printf("%d\\n", (int)situ_arp_packet_build(buf, sizeof buf, 1, 0x0800,
	                                           7, 4, 1, six, four, six,
	                                           four, &wrote));
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "arp.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split()
	assert lines[0] == "0", f"a well-formed packet did not build: {lines}"
	assert lines[1] == "28", f"an arp packet is 28 bytes: {lines}"
	assert lines[2] == "2", \
		f"a length the schema does not allow must be refused: {lines}"


def test_two_members_that_would_reach_one_parameter_are_kept_apart() -> None:
	"""The uniquifier's own population, which the corpus does not hold.

	A span emits a `_len` beside itself, so a schema carrying both `value`
	and `value_len` reaches one parameter twice -- and a member spelled like
	one of the writer's own locals reaches it once too. Neither appears in
	any schema here, so this is constructed rather than measured: the
	alternative is a guard whose only evidence is that nothing has needed
	it, which is the same evidence a broken one leaves.

	Declaration order decides, so the member that came first keeps its
	spelling and the span moves.
	"""
	from situc.diagnostics import Source
	from situc.parser import parse as parse_text

	parsed = parse_text(Source("inline", """
target buffer;
endian big;

struct collide {
	u16 value_len;
	u16 situ_at;
	u16 value_size;
	u8  value[value_size];
}
"""))
	resolved = resolve(parsed, solve(parsed))
	parts, why = build.plan(resolved.structs["collide"])
	assert why is None, why

	locals_ = [part.local for part in parts]
	assert len(set(locals_)) == len(locals_), locals_
	assert not set(locals_) & build.FIXTURES, locals_

	spelt = {part.placement.name: part.local for part in parts}
	assert spelt["value_len"] == "value_len", "the first member keeps its name"
	assert spelt["value"] != "value", "the span's `_len` would collide"
	assert spelt["situ_at"] != "situ_at", "that is the writer's cursor"
	assert f"{spelt['value']}_len" not in locals_


def _inline(body: str):				# type: ignore[no-untyped-def]
	"""A schema from a string, for a shape no corpus schema holds."""
	from situc.diagnostics import Source
	from situc.parser import parse as parse_text

	parsed = parse_text(Source("inline", "target buffer;\nendian big;\n\n"
	                           + body))
	return parsed, resolve(parsed, solve(parsed))


#: Rivest's canonical atom, which is what hull adopted situ to write:
#: a minimal decimal length, a colon, and that many bytes. Mirrored here
#: rather than read from hull's tree, because a test that reads another
#: project's working copy measures whatever that session left it as.
ATOM = """struct atom {
\tdecimal u32 length until ":" max 10 [minimal];
\tu8 bytes[length];
}
"""


def test_a_minimal_run_of_digits_is_written_with_its_terminator() -> None:
	"""The radix path, and what it is built on.

	`situ_format_uint` already writes digits -- it is `situ_parse_uint`
	backwards -- at a fixed width, so leading zeros are mandatory and one
	value is one byte sequence. `[minimal]` is the case it cannot do, and
	what is missing for it is the WIDTH rather than the conversion: three
	lines counting digits, then the same function.

	So this asserts that the runtime's formatter is what writes the digits.
	A second implementation here is the fault `owned.py` paid for in BCD,
	where an encode and a decode were self-consistent and wrong together.
	"""
	parsed, resolved = _inline(ATOM)
	parts, why = _only(resolved, "atom")
	assert why is None, why

	roles = {part.placement.name: part.role for part in parts}
	assert roles == {"length": build.SIZE, "bytes": build.SPAN}, roles
	length = [part for part in parts if part.placement.name == "length"][0]
	assert length.radix == 10 and length.minimal
	assert length.delimiter == b":" and length.digits == 10

	text = build.generate(parsed, resolved, "canonical")["canonical_build.h"]
	assert "situ_format_uint" in text, "the digits are written here instead"
	assert "0x3Au" in text, "the colon the schema states is not written"


@pytest.mark.parametrize("member,wanted", [
	# Several delimiters, a multi-byte one, no `[minimal]` and no `max` were
	# here and are written now, in the shortest digits and the first ending
	# (26.1402). The case with NO delimiter is absent because the parser
	# refuses it before this writer ever sees it.
	#
	# `5` is a decimal digit, so the digits cannot stop at it: a minimal run
	# ends at the first byte that is not one.
	('decimal u32 n until "5" max 4 [minimal]', "which is a digit"),
	# A signed one was here, for a runtime that formatted magnitudes
	# only. `situ_format_int` writes one now and the case moved to
	# `test_a_signed_text_number_spends_a_byte_on_its_sign`, which
	# asserts the bytes rather than the absence of them. A scaled one
	# takes its place: the digits carry a point no formatter here writes,
	# and the guard for it had to arrive WITH the signed support --
	# `_radix_refusal` returns before the `scaled` check below it, so
	# handling the sign alone would have written 1.5 as 1.
	('scaled i32 n until ":" max 4', "is scaled"),
])
def test_digits_the_writer_cannot_place_are_refused(
		member: str, wanted: str) -> None:
	"""Each of these is a schema situ accepts and this writer does not.

	They are constructed rather than drawn from the corpus, which holds no
	instance of any of them -- so without these the preconditions would be
	four conditions whose only evidence is that nothing has tripped them.
	"""
	_, resolved = _inline("struct one {\n\t%s;\n\tu8 rest[4];\n}\n"
	                      % member)
	_, why = _only(resolved, "one")
	assert why is not None and wanted in why, why


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_canonical_atom_is_built_and_reads_back(tmp_path: Path) -> None:
	"""The adopter's own shape, end to end.

	`0:` is the case the digit count gets wrong if it starts from zero
	rather than one, and the empty run is legal, so it is here beside
	`4:root`. `10:` is the case a one-digit assumption gets wrong.
	"""
	parsed, resolved = _inline(ATOM)
	files = dict(build.generate(parsed, resolved, "canonical"))
	files.update(generate_c(parsed, resolved, "canonical").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include <string.h>
#include "canonical_build.h"

static void show(const uint8_t *in, uint32_t len)
{
	uint8_t     buf[64];
	uint32_t    wrote = 0;
	situ_err_t  err = situ_atom_build(buf, sizeof buf, in, len, &wrote);

	printf("%d %u ", (int)err, wrote);
	if (err == SITU_OK) fwrite(buf, 1, wrote, stdout);
	printf("\\n");
}

int main(void)
{
	uint8_t     big[20];
	uint8_t     small[8];
	uint32_t    wrote = 0;
	situ_msg_t  msg;
	situ_view_t view;

	show((const uint8_t *)"root", 4);
	show((const uint8_t *)"", 0);
	show((const uint8_t *)"0123456789", 10);
	memset(big, 'x', sizeof big);
	show(big, sizeof big);

	/* room for neither the digits, the colon, nor the run */
	printf("%d\\n", (int)situ_atom_build(small, 4,
	                                     (const uint8_t *)"root", 4, &wrote));

	/* and the length reads back through the view */
	if (situ_atom_build(big, sizeof big, (const uint8_t *)"root", 4,
	                    &wrote) != SITU_OK) return 2;
	situ_msg_init(&msg, big, wrote);
	if (situ_atom_view(&msg, 0, wrote, &view) != SITU_OK) return 3;
	{
		uint32_t back = 0;

		if (situ_atom_length_get(view, &back) != SITU_OK) return 4;
		printf("%u\\n", back);
	}
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "canonical.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, f"exited {ran.returncode}: {ran.stderr}"
	lines = ran.stdout.split("\n")

	assert lines[0] == "0 6 4:root", lines[0]
	assert lines[1] == "0 2 0:", f"an empty atom is `0:`: {lines[1]}"
	assert lines[2] == "0 13 10:0123456789", \
		f"ten bytes need two digits: {lines[2]}"
	assert lines[3] == "0 23 20:" + "x" * 20, lines[3]
	assert lines[4] == "1", f"a capacity of four cannot hold it: {lines[4]}"
	assert lines[5] == "4", f"the length does not read back: {lines[5]}"


#: A plain delimited run followed by a counted one. Deliberately carrying no
#: enum and no constraint, because that is what makes it the only fixture
#: that can answer for the scan: see the test below.
ENDED = """struct ended {
\tu8 name[] until " ";
\tu8 rest[4];
}
"""


def test_a_run_is_ended_by_writing_its_delimiter() -> None:
	"""The shape 23 of the corpus's 31 refused delimited members have.

	Measured when this was written, over the 45 schemas: a single consumed
	delimiter, no escape, no quote, no trim. The tail shapes are refused by
	name and tested below.
	"""
	parsed, resolved = _inline(ENDED)
	parts, why = _only(resolved, "ended")
	assert why is None, why
	assert [part.role for part in parts] == [build.ENDED, build.RUN]

	text = build.generate(parsed, resolved, "ended")["ended_build.h"]
	body = text.split("situ_ended_build(")[1]
	assert "uint32_t name_len" in body
	assert f"{build.OUT}[{build.AT}] = 0x20u" in body, \
		"the delimiter the schema states is not written"


def test_a_delimited_member_is_a_run_and_not_a_one_byte_scalar() -> None:
	"""`u8 name[] until " "` carries a u8 scalar and no count.

	That is exactly the shape the single-scalar branch takes, and the first
	draft let it: four more structs reported as buildable with no delimited
	part among them. The count said the work was done and the thing it
	counted had gone somewhere else -- which is why the measurement that
	found it was per ROLE rather than per struct.

	So this asserts the role, not that the struct builds.
	"""
	_, resolved = _inline(ENDED)
	parts, _ = _only(resolved, "ended")
	name = [part for part in parts if part.placement.name == "name"][0]
	assert name.role == build.ENDED, \
		f"a delimited run planned as {name.role}, which writes one byte"


@pytest.mark.parametrize("member,wanted", [
	# Several bytes may end it and one escapes, so which of them the
	# escape protects is not stated. Several alone are written with the
	# first and checked after (26.1021) -- http's `header_field.value`.
	('u8 x[] until " " | "\\t" [escape = "\\\\"]',
	 "any of 2 delimiters and escapes"),
	# The escape row went the way the `\r\n` one did: escaping is
	# written now, so there is no refusal left to assert. It moved to
	# `test_an_escaped_run_writes_the_encoding_its_reader_scans`, which
	# asserts the bytes. Trimming went too (26.1014): the writer refuses
	# content its reader would trim, so what it holds is what was given.
])
def test_a_delimiter_the_writer_cannot_place_is_refused(
		member: str, wanted: str) -> None:
	"""The shapes a run's delimiter can still not be written in.

	`\r\n` was in this list and is not any more: a multi-byte delimiter
	is written now, and the row was removed rather than reworded because
	there is no refusal left to assert. What remains is an ambiguity the
	schema has (several delimiters, and an escape that protects one of them).
	"""
	_, resolved = _inline("struct one {\n\t%s;\n\tu8 rest[2];\n}\n"
	                      % member)
	_, why = _only(resolved, "one")
	assert why is not None and wanted in why, why


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_run_carrying_its_own_delimiter_is_refused(tmp_path: Path) -> None:
	"""The control for the scan, and it took two attempts to aim.

	The first fixture was `edges.spoken`, whose runs are typed by byte-run
	enums -- and with the scan deleted that case STILL came back
	CONSTRAINT, because `greeting` closes with `default = error` and the
	truncated value is not a greeting. The scan was being credited with a
	refusal the enum was making: a control that cannot be reached, since
	something upstream answers first.

	This fixture has no enum and no constraint, so nothing but the scan can
	refuse it -- and what the absence costs is visible rather than
	theoretical. `name` = `a b` writes `a b` + `wxyz`; read back, `name`
	stops at the first space and `rest` starts two bytes early, so the
	message is valid, different from the one asked for, and SITU_OK.
	"""
	parsed, resolved = _inline(ENDED)
	files = dict(build.generate(parsed, resolved, "ended"))
	files.update(generate_c(parsed, resolved, "ended").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "ended_build.h"

int main(void)
{
	uint8_t  buf[32];
	uint32_t wrote = 0;

	/* a run with no delimiter in it. Two statements, because reading
	 * `wrote` in the same call that sets it is unsequenced. */
	{
		situ_err_t err = situ_ended_build(buf, sizeof buf,
		                                  (const uint8_t *)"ab", 2,
		                                  (const uint8_t *)"wxyz", &wrote);

		printf("%d %u\\n", (int)err, wrote);
	}
	/* and one carrying the space that ends it */
	printf("%d\\n", (int)situ_ended_build(buf, sizeof buf,
	                                     (const uint8_t *)"a b", 3,
	                                     (const uint8_t *)"wxyz", &wrote));
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "ended.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	assert lines[0] == "0 7", f"`ab wxyz` is seven bytes: {lines[0]}"
	assert lines[1] == "2", \
		f"a run containing its own delimiter must be refused: {lines[1]}"


@pytest.mark.parametrize("schema,struct,wanted", [
	# `before`, and it lists three. The count must not be what it is told
	# about, because it writes no terminator at all.
	("sexpr/sexpr.situ", "symbol", "is a `before` run"),
	# `http.header_field.value` was the second instance, `until` with two
	# delimiters, refused for the count; it is written with the first now
	# (26.1021), so the count no longer refuses anything in the corpus.
])
def test_a_before_run_is_not_told_about_its_delimiter_count(
		schema: str, struct: str, wanted: str) -> None:
	"""The `before` check comes before the delimiter count.

	A `before` run writes no terminator -- the delimiter belongs to
	whatever follows -- so the number it lists does not bear on it. Asked
	count-first, `sexpr.symbol.name` was told *which byte to write after it
	is not stated* when no byte is its to write: a refusal that was right
	with a reason that was not.

	Reported by hull, who read the function rather than its output; their
	own `symbol` lists eight delimiters. Both refusals stand -- what a
	`before` run cannot guarantee is that the bytes written AFTER it begin
	with a delimiter, and that belongs to whatever composes it, which is
	the run-of-structs case still missing.
	"""
	_, resolved = _parts(ROOT / "example" / schema)
	_, why = _only(resolved, struct)
	assert why is not None and wanted in why, why


def test_a_nested_struct_is_a_field_and_not_a_run_of_them() -> None:
	"""`mqtt_string topic;` is one struct, not a run of them.

	It was refused as *a run of `mqtt_string`, not of bytes* -- a verdict
	that was right with a reason about something else, which is the class
	hull found in the `before` diagnosis. Measured at the time: 8 of the 16
	members refused for "not of bytes" were single nested fields rather
	than runs, and nothing in the message said so.
	"""
	parsed, resolved = _parts(ROOT / "example" / "mqtt" / "mqtt.situ")
	header = _header(parsed, resolved, "mqtt")
	parts, why = _only(resolved, "will_message", header)
	assert why is None, why
	assert [part.role for part in parts] == [build.NESTED, build.NESTED]
	assert [part.inner for part in parts] == ["situ_mqtt_string",
	                                          "situ_binary_data"]


def test_a_nested_struct_whose_extent_its_bytes_do_not_state_is_refused() -> None:
	"""The guard has a corpus population, which is why it is not empty.

	**This test asserted a misdiagnosis for a day.** `edge_varint` is a
	varint TYPE, and the refusal it checked for -- "a nested
	`edge_varint`" -- called it a nested struct, which is what the planner
	said before varints had a branch of their own. A test that pins a
	message pins whatever the message says, including the part that is
	wrong, so this one was holding the fault in place.

	It was then corrected to pin the refusal that DID apply -- that the
	runtime wrote LEB128 only -- and that one has gone too, because the
	runtime writes big-endian varints now. **A message pinned twice is a
	message this test should not be pinning**, so what it checks is the
	property underneath: a varint type has no `_required`, which is what
	`frames_itself` reads from the artifact, and the planner reaches its
	varint branch rather than calling the member a nested struct.

	`mqtt_string` keeps the original point -- the header's `_required` is
	what `hands_over` reads -- which is why that half stays.
	"""
	parsed, resolved = _parts(ROOT / "test" / "schema" / "edges.situ")
	header = _header(parsed, resolved, "edges")
	parts, why = _only(resolved, "varint_driver", header, None, parsed)
	assert why is None, why
	assert [part.role for part in parts
	        if part.placement.name == "n"] == [build.VARINT]

	# And the predicate reads the artifact rather than guessing.
	assert not build.frames_itself(header, "situ_edge_varint")


def test_a_builder_with_no_header_refuses_rather_than_guesses() -> None:
	"""Without the header there is no way to know who has a `_required`.

	A caller who does not pass it gets less rather than something wrong,
	which is the direction that matters: the alternative is emitting a call
	to a function that may not exist.
	"""
	_, resolved = _parts(ROOT / "example" / "mqtt" / "mqtt.situ")
	_, why = _only(resolved, "will_message")
	assert why is not None and "nested `mqtt_string`" in why, why


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_nested_struct_is_built_by_composing_two_builders(
		tmp_path: Path) -> None:
	"""The compositional case, and the control for asking `_required`.

	Build two `mqtt_string`s with their own builder, then compose them into
	a `will_message`. That is what an adopter does, and it is why a nested
	member takes bytes rather than the inner struct's own parameters:
	`json.value` holds a `value`, so flattening would not terminate.

	The control is the TOO-LONG length, measured rather than assumed. With
	the extent check removed, a length one byte over returns SITU_OK and
	the payload starts a byte late -- `_validate` does not catch it,
	because the shifted read is still a well-formed pair of strings. The
	too-SHORT case it does catch, so only the first discriminates, and the
	byte after the topic is set deliberately so that the shifted read is
	defined rather than whatever the stack held.
	"""
	parsed, resolved = _parts(ROOT / "example" / "mqtt" / "mqtt.situ")
	files = dict(build.generate(parsed, resolved, "mqtt", "situ",
	                            _header(parsed, resolved, "mqtt")))
	files.update(generate_c(parsed, resolved, "mqtt").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "mqtt_build.h"

int main(void)
{
	uint8_t     topic[32], payload[32], whole[64];
	uint32_t    tn = 0, pn = 0, wrote = 0;
	situ_err_t  err;
	situ_msg_t  msg;
	situ_view_t view;
	uint32_t    i;

	if (situ_mqtt_string_build(topic, sizeof topic,
	                           (const uint8_t *)"a/b", 3, &tn) != SITU_OK)
		return 2;
	if (situ_mqtt_string_build(payload, sizeof payload,
	                           (const uint8_t *)"hi", 2, &pn) != SITU_OK)
		return 3;
	topic[tn] = 0x00;	/* so a shifted read is defined */

	err = situ_will_message_build(whole, sizeof whole, topic, tn,
	                              payload, pn, &wrote);
	printf("%d %u ", (int)err, wrote);
	for (i = 0; i < wrote; i++)
		printf("%02X", whole[i]);
	printf("\\n");
	if (err != SITU_OK) return 4;

	situ_msg_init(&msg, whole, wrote);
	printf("%d\\n", (int)situ_will_message_view(&msg, 0, wrote, &view));

	/* one byte too long: only the inner `_required` sees this */
	printf("%d\\n", (int)situ_will_message_build(whole, sizeof whole,
	                                            topic, tn + 1u,
	                                            payload, pn, &wrote));
	/* one byte too short, which `_validate` would also refuse */
	printf("%d\\n", (int)situ_will_message_build(whole, sizeof whole,
	                                            topic, tn - 1u,
	                                            payload, pn, &wrote));
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "mqtt.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, f"exited {ran.returncode}: {ran.stderr}"
	lines = ran.stdout.split("\n")

	assert lines[0] == "0 9 0003612F6200026869", \
		f"two length-prefixed strings, nine bytes: {lines[0]}"
	assert lines[1] == "0", f"the result does not acquire a view: {lines[1]}"
	assert lines[2] == "2", \
		f"a length one byte over must be refused: {lines[2]}"
	assert lines[3] == "2", f"and one byte under: {lines[3]}"


@pytest.mark.parametrize("schema,struct,member,shape", [
	# A count field naming the number of elements.
	("example/ble/ble.situ", "le_advertising_report", "reports", "num"),
	# The rest of the frame.
	("example/mqtt/mqtt.situ", "unsubscribe_body", "filters", "remaining"),
	# A delimiter.
	("example/sexpr/sexpr.situ", "list", "items", "delimiter"),
	# A literal count.
	("test/schema/edges.situ", "pieces", "two", "fixed"),
])
def test_every_shape_a_struct_run_takes_is_one_walk(
		schema: str, struct: str, member: str, shape: str) -> None:
	"""Four shapes, one mechanism, which is why there is one role.

	A fixed count, a count field, a run that takes the rest of the frame
	and a run ended by a delimiter all need the same question answered --
	are these bytes a whole number of elements -- and the element's own
	`_required` answers it. Deferring them as four design questions was
	wrong, and the thing that was wrong was assuming an incremental API
	where caller-supplied bytes make it a verification loop.
	"""
	parsed, resolved = _parts(ROOT / schema)
	header = _header(parsed, resolved, Path(schema).stem)
	parts, why = _only(resolved, struct, header)
	assert why is None, why

	mine = [part for part in parts if part.placement.name == member]
	assert mine and mine[0].role == build.REPEAT, [
		(part.placement.name, part.role) for part in parts]
	if shape == "fixed":
		assert mine[0].digits == 2
	if shape == "delimiter":
		assert mine[0].delimiter == b")"


def test_a_counted_run_writes_the_count_the_walk_found() -> None:
	"""ble's `num` and edges' `count` are element counts, not byte lengths.

	Both schemas say so -- "a LITERAL count of elements that have no
	single size" -- so a struct run's size field cannot be written the way
	a byte span's is. It is the walk that knows the number, which is why
	the walk happens at the count field rather than at the run.

	And the count is therefore NOT a caller parameter: a caller able to
	pass both a count and the elements is one able to make them disagree.
	"""
	parsed, resolved = _parts(ROOT / "example" / "ble" / "ble.situ")
	header = _header(parsed, resolved, "ble")
	parts, why = _only(resolved, "le_advertising_report", header)
	assert why is None, why

	num = [part for part in parts if part.placement.name == "num"][0]
	assert num.role == build.SIZE and num.inner == "situ_adv_report"

	text = build.generate(parsed, resolved, "ble", "situ",
	                      header)["ble_build.h"]
	head = text.split("situ_le_advertising_report_build(")[1].split("{")[0]
	assert "num" not in head, f"the count is a parameter: {head}"
	assert f"{build.OUT}[{build.AT}] = (uint8_t){build.COUNT}" in text


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_counted_run_is_built_by_composing_its_elements(
		tmp_path: Path) -> None:
	"""Two `adv_report`s built separately, then composed into the run.

	The control is the short blob: one byte fewer than two whole elements
	is not a whole number of them, and only the walk can say so -- the
	count field would otherwise be written from a number nobody checked.
	"""
	parsed, resolved = _parts(ROOT / "example" / "ble" / "ble.situ")
	files = dict(build.generate(parsed, resolved, "ble", "situ",
	                            _header(parsed, resolved, "ble")))
	files.update(generate_c(parsed, resolved, "ble").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include <string.h>
#include "ble_build.h"

int main(void)
{
	uint8_t     one[64], two[64], run[192], whole[256];
	uint32_t    n1 = 0, n2 = 0, wrote = 0;
	situ_err_t  err;
	situ_msg_t  msg;
	situ_view_t view;
	const uint8_t addr[6] = { 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 };
	const uint8_t ad[2]   = { 0x02, 0x01 };

	if (situ_adv_report_build(one, sizeof one, 0, 0, addr, ad, 2, -40, &n1)
	    != SITU_OK) return 2;
	if (situ_adv_report_build(two, sizeof two, 2, 1, addr, ad, 2, -50, &n2)
	    != SITU_OK) return 3;
	memcpy(run, one, n1);
	memcpy(run + n1, two, n2);

	err = situ_le_advertising_report_build(whole, sizeof whole, 0x3E,
	                                       (uint8_t)(2u + n1 + n2), 0x02,
	                                       run, n1 + n2, &wrote);
	printf("%d %u %u\\n", (int)err, wrote,
	       err == SITU_OK ? whole[3] : 0u);
	if (err != SITU_OK) return 4;

	situ_msg_init(&msg, whole, wrote);
	printf("%d\\n",
	       (int)situ_le_advertising_report_view(&msg, 0, wrote, &view));

	/* one byte short of two whole elements */
	printf("%d\\n", (int)situ_le_advertising_report_build(whole,
	        sizeof whole, 0x3E, (uint8_t)(1u + n1 + n2), 0x02, run,
	        n1 + n2 - 1u, &wrote));
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "ble.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path, timeout=60)
	assert ran.returncode == 0, f"exited {ran.returncode}: {ran.stderr}"
	lines = ran.stdout.split("\n")

	assert lines[0] == "0 28 2", \
		f"two reports, 28 bytes, and a count of 2: {lines[0]}"
	assert lines[1] == "0", f"the result does not acquire a view: {lines[1]}"
	assert lines[2] == "2", \
		f"a blob that is not whole elements must be refused: {lines[2]}"


#: A delimited run whose element is FIXED size, so `_required` always
#: measures it and the zero-progress guard can never fire. That is what
#: makes it the only fixture the boundary check alone answers -- sexpr's own
#: case is caught by both, so neither sabotage goes red on it.
BAG = """struct cell {
\tu8  a;
\tu8  b;
}

struct bag {
\tu8    open;
\tcell  cells[] until ")";
}
"""

#: A run of a struct that is zero bytes long, which `_required` measures as
#: zero. No delimiter, so only the zero-progress guard can refuse it.
HEAP = """struct empty {
}

struct heap {
\tu8     n;
\tempty  items[n];
}
"""


def _compile(tmp_path: Path, stem: str, body: str,	# type: ignore[no-untyped-def]
		probe: str):
	"""Generate, write and compile an inline schema with a probe."""
	parsed, resolved = _inline(body)
	files = dict(build.generate(parsed, resolved, stem, "situ",
	                            _header(parsed, resolved, stem)))
	files.update(generate_c(parsed, resolved, stem).files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")
	(tmp_path / "probe.c").write_text(probe, encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / f"{stem}.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr
	return tmp_path / "probe"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_delimiter_at_an_element_boundary_is_refused(
		tmp_path: Path) -> None:
	"""A struct run cannot be scanned the way a byte run is.

	A byte run refuses its delimiter anywhere in it. A struct run must
	not: a `)` inside a nested element is legitimate, and the reader walks
	structurally. What breaks it is a delimiter at an ELEMENT BOUNDARY,
	where the reader stops early -- so the check is at each boundary the
	walk reaches, which is where the reader looks.

	Measured with the check removed: the second cell beginning with `)` is
	written and accepted, and a reader then sees a one-element run. The
	fixture is constructed because sexpr's own case is caught by the
	zero-progress guard as well, so on that one neither sabotage is red.
	"""
	probe = _compile(tmp_path, "bag", BAG, """
#include <stdio.h>
#include "bag_build.h"

int main(void)
{
	uint8_t     out[32];
	uint32_t    wrote = 0;
	situ_err_t  err;
	const uint8_t good[4] = { 'a', 'b', 'c', 'd' };
	const uint8_t bad[4]  = { 'a', 'b', ')', 'd' };

	err = situ_bag_build(out, sizeof out, '(', good, 4, &wrote);
	printf("%d %u\\n", (int)err, wrote);
	printf("%d\\n", (int)situ_bag_build(out, sizeof out, '(', bad, 4,
	                                   &wrote));
	return 0;
}
""")
	ran = subprocess.run([str(probe)], capture_output=True, text=True,
	                     cwd=tmp_path, timeout=60)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")
	assert lines[0] == "0 6", f"two cells and the delimiter: {lines[0]}"
	assert lines[1] == "2", \
		f"an element beginning with the delimiter must be refused: {lines[1]}"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_an_element_that_measures_zero_stops_the_walk(
		tmp_path: Path) -> None:
	"""What makes a generated loop terminate, with a case that needs it.

	A generated loop is somebody else's unattended program, so it says
	what stops it. `empty` is zero bytes, its `_required` measures zero,
	and without this check the walk never advances: measured, the probe
	runs until `timeout` kills it at exit 124 rather than returning.

	No delimiter is involved, so the boundary check cannot cover this one
	-- which is what makes it the guard's own fixture rather than a second
	assertion about a case something else already refuses.
	"""
	probe = _compile(tmp_path, "heap", HEAP, """
#include <stdio.h>
#include "heap_build.h"

int main(void)
{
	uint8_t     out[32];
	uint32_t    wrote = 0;
	const uint8_t items[2] = { 0, 0 };

	printf("%d\\n", (int)situ_heap_build(out, sizeof out, NULL, 0, &wrote));
	printf("%d\\n", (int)situ_heap_build(out, sizeof out, items, 2,
	                                    &wrote));
	return 0;
}
""")
	ran = subprocess.run([str(probe)], capture_output=True, text=True,
	                     cwd=tmp_path, timeout=30)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")
	assert lines[0] == "0", f"a run of no elements is legal: {lines[0]}"
	assert lines[1] == "2", \
		f"an element that measures zero must be refused: {lines[1]}"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_delimited_run_of_structs_round_trips(tmp_path: Path) -> None:
	"""sexpr's `list`, built from element bytes and read back.

	Two cases, and the second is hull's finding 1 arriving on the write
	side. `a b` builds `(a b)` and reads back as two items. `a b ` -- the
	same with a trailing space -- is REFUSED, because that space makes a
	third, empty element which the schema does not accept: their finding
	says a list closed after whitespace gains a phantom element, and since
	the walk validates every element the phantom is what refuses the
	build.

	So a caller cannot write a list whose items would read back with an
	element they did not intend, which is a stronger guarantee than the
	reader gives on its own.
	"""
	parsed, resolved = _parts(ROOT / "example" / "sexpr" / "sexpr.situ")
	files = dict(build.generate(parsed, resolved, "sexpr", "situ",
	                            _header(parsed, resolved, "sexpr")))
	files.update(generate_c(parsed, resolved, "sexpr").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")
	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "sexpr_build.h"

int main(void)
{
	uint8_t     out[64];
	uint32_t    n = 0, i;
	situ_err_t  err;
	situ_msg_t  msg;
	situ_view_t view;
	const uint8_t tight[3] = { 'a', ' ', 'b' };
	const uint8_t loose[4] = { 'a', ' ', 'b', ' ' };

	err = situ_list_build(out, sizeof out, '(', tight, 3, &n);
	printf("%d %u ", (int)err, n);
	for (i = 0; i < n; i++) putchar(out[i]);
	printf("\\n");
	if (err != SITU_OK) return 2;

	situ_msg_init(&msg, out, n);
	if (situ_list_view(&msg, 0, n, &view) != SITU_OK) return 3;
	printf("%u\\n", situ_list_items_count(view));

	/* the same with a trailing space, which makes a phantom element */
	printf("%d\\n", (int)situ_list_build(out, sizeof out, '(', loose, 4,
	                                    &n));
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "sexpr.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path, timeout=60)
	assert ran.returncode == 0, f"exited {ran.returncode}: {ran.stderr}"
	lines = ran.stdout.split("\n")

	assert lines[0] == "0 5 (a b)", lines[0]
	assert lines[1] == "2", f"two items, not the phantom three: {lines[1]}"
	assert lines[2] != "0", \
		"a trailing space makes a phantom element and must be refused"



def test_a_variant_gets_one_builder_per_arm() -> None:
	"""Which arm is said by which builder, not by a parameter.

	So the discriminant is the function's to write and cannot disagree
	with the body -- the same argument as computing a size field rather
	than asking for it. modbus's `request` switches on a `function_code`
	enum, and `read_coils` is 1.
	"""
	parsed, resolved = _parts(ROOT / "example" / "modbus" / "modbus.situ")
	header = _header(parsed, resolved, "modbus")
	cases  = {build.arm_name(case): case
	          for case in build.arms(resolved.structs["request"])}
	assert "read_coils" in cases
	assert "default" not in cases, "`default: error` has no message to build"

	parts, why = _only(resolved, "request", header, cases["read_coils"])
	assert why is None, why
	tag = [part for part in parts if part.role == build.ARMTAG]
	assert len(tag) == 1 and tag[0].value == 1, [
		(part.placement.name, part.role) for part in parts]

	text = build.generate(parsed, resolved, "modbus", "situ",
	                      header)["modbus_build.h"]
	head = text.split("situ_request_build_read_coils(")[1].split("{")[0]
	assert "function" not in head, \
		f"the discriminant is a parameter, so it can disagree: {head}"


def test_the_default_arm_refuses_a_value_a_named_arm_claims() -> None:
	"""The default builder DOES take the discriminant, because the schema
	names no value for it -- and a value another arm claims would make the
	message read as that arm, so it is refused.

	The named builders are where those values are written.
	"""
	parsed, resolved = _parts(ROOT / "test" / "schema" / "edges.situ")
	header = _header(parsed, resolved, "edges")
	cases  = {build.arm_name(case): case
	          for case in build.arms(resolved.structs["arm_holder"])}

	parts, why = _only(resolved, "arm_holder", header, cases["other"])
	assert why is None, why
	disc = [part for part in parts if part.others]
	assert len(disc) == 1, [(part.placement.name, part.role)
	                        for part in parts]
	assert disc[0].others == (1,)


def test_a_peeked_discriminant_is_written_by_the_arm() -> None:
	"""A peek does not consume, so those bytes belong to the arm.

	Writing them for the discriminant too would write them twice -- and
	nothing in `_validate` could see it, because the result would simply
	be a different, valid message. So the discriminant writes nothing and
	the ARM carries the check that its first byte says which arm this is.
	"""
	parsed, resolved = _parts(ROOT / "example" / "sexpr" / "sexpr.situ")
	header = _header(parsed, resolved, "sexpr")
	cases  = {build.arm_name(case): case
	          for case in build.arms(resolved.structs["sexpr"])}

	parts, why = _only(resolved, "sexpr", header, cases["as_list"])
	assert why is None, why
	roles = [part.role for part in parts]
	assert roles == [build.PEEKED, build.NESTED], roles
	assert parts[0].placement.name == "kind"

	text = build.generate(parsed, resolved, "sexpr", "situ",
	                      header)["sexpr_build.h"]
	assert "if (as_list[0] != 40u)" in text, \
		"the arm's first byte is not checked against its own case"
	assert "if (as_symbol[0] ==" not in text, \
		"`as_symbol` should be refused outright, not emitted"


def test_an_arm_that_ends_before_a_byte_it_does_not_own_is_refused() -> None:
	"""`sexpr.as_symbol` was accepted at plan time and refused every input.

	A `symbol` is `u8 name[] before ' ' | '(' | ')'`, so it has a
	`_required` -- `frames_itself` said yes -- and that function can never
	answer the length a caller passes: with the delimiter absent it
	reports TRUNCATED, and with it present the extent stops short of it,
	because a `before` run does not consume. The parent owns the byte that
	ends it.

	Found by building one, which is the only way this shows: every static
	check said it was fine.
	"""
	parsed, resolved = _parts(ROOT / "example" / "sexpr" / "sexpr.situ")
	header = _header(parsed, resolved, "sexpr")
	cases  = {build.arm_name(case): case
	          for case in build.arms(resolved.structs["sexpr"])}

	_, why = _only(resolved, "sexpr", header, cases["as_symbol"])
	# The message says WHICH of the two reasons applies. It used to hedge
	# -- "either its own bytes do not state its extent, or it ends
	# `before` a byte it does not own" -- while the code knew every time:
	# measured over the corpus, fifteen were the first and two the second.
	assert why is not None and "ends `before` a byte it does not own" in why, \
		why

	assert build.frames_itself(header, "situ_symbol"), \
		"the header does declare a `_required` for it, which is the trap"
	assert not build.hands_over(header, "symbol", "situ", resolved.structs)


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_nested_s_expression_is_built_by_its_own_builders(
		tmp_path: Path) -> None:
	"""`(())`, every byte of it written by generated code.

	An empty list, that list as a `sexpr` element, a list holding that
	element, and the whole thing as a `sexpr` -- four builders composed,
	which is what hull's "opening and closing a list" asked for.

	The last line is the control for the arm's first-byte check: the same
	bytes asked for as a text are a VALID list, so `_validate` accepts
	them and only that check can refuse.
	"""
	parsed, resolved = _parts(ROOT / "example" / "sexpr" / "sexpr.situ")
	files = dict(build.generate(parsed, resolved, "sexpr", "situ",
	                            _header(parsed, resolved, "sexpr")))
	files.update(generate_c(parsed, resolved, "sexpr").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "sexpr_build.h"

int main(void)
{
	uint8_t     inner[16], elem[16], outer[16], top[16];
	uint32_t    n1 = 0, n2 = 0, n3 = 0, n4 = 0, n5 = 0;
	situ_err_t  err;
	situ_msg_t  msg;
	situ_view_t view;
	uint32_t    i;

	if (situ_list_build(inner, sizeof inner, '(', NULL, 0, &n1) != SITU_OK)
		return 2;
	if (situ_sexpr_build_as_list(elem, sizeof elem, inner, n1, &n2)
	    != SITU_OK) return 3;
	if (situ_list_build(outer, sizeof outer, '(', elem, n2, &n3) != SITU_OK)
		return 4;
	err = situ_sexpr_build_as_list(top, sizeof top, outer, n3, &n4);
	printf("%d %u ", (int)err, n4);
	for (i = 0; i < n4; i++) putchar(top[i]);
	printf("\\n");
	if (err != SITU_OK) return 5;

	situ_msg_init(&msg, top, n4);
	printf("%d\\n", (int)situ_sexpr_view(&msg, 0, n4, &view));

	/* a valid list, asked for as a text */
	printf("%d\\n", (int)situ_sexpr_build_as_text(top, sizeof top, outer,
	                                             n3, &n5));
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "sexpr.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path, timeout=60)
	assert ran.returncode == 0, f"exited {ran.returncode}: {ran.stderr}"
	lines = ran.stdout.split("\n")

	assert lines[0] == "0 4 (())", f"a nested list, four bytes: {lines[0]}"
	assert lines[1] == "0", f"the result does not acquire a view: {lines[1]}"
	assert lines[2] == "2", \
		f"a list asked for as a text must be refused: {lines[2]}"


#: Two arms of ONE type behind a peeked discriminant, so the arm's own
#: `_required` accepts either input and nothing upstream can refuse. That
#: is what makes it the only fixture the kind checks answer alone: against
#: `example/sexpr` the wrong-arm call is caught by `text_required` as well,
#: so neither sabotage goes red there.
PICK = """struct two {
\tu8  k;
\tu8  x;
}

struct pick {
\tpeek u8  kind;
\tvariant  body switch (kind) {
\t\tcase 'a': two  as_a;
\t\tdefault:  two  as_b;
\t}
}
"""


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_peeked_arm_is_checked_against_the_case_it_was_called_for(
		tmp_path: Path) -> None:
	"""Four calls, and the two that must be refused are refused by nothing
	else.

	A peeked discriminant is not written -- those bytes belong to the arm
	-- so a caller handing `b`-kind bytes to the `'a'` builder would get
	SITU_OK about a message that reads as the OTHER arm. `_validate`
	cannot object: it is a valid `pick`, just not the one asked for.

	The default arm is the mirror: it takes no case value, so its bytes
	must not begin with one a named arm claims.
	"""
	probe = _compile(tmp_path, "pick", PICK, """
#include <stdio.h>
#include "pick_build.h"

int main(void)
{
	uint8_t     out[16];
	uint32_t    n = 0;
	const uint8_t a[2] = { 'a', 'z' };
	const uint8_t b[2] = { 'b', 'z' };

	printf("%d %d %d %d\\n",
	       (int)situ_pick_build_as_a(out, sizeof out, a, 2, &n),
	       (int)situ_pick_build_as_a(out, sizeof out, b, 2, &n),
	       (int)situ_pick_build_as_b(out, sizeof out, b, 2, &n),
	       (int)situ_pick_build_as_b(out, sizeof out, a, 2, &n));
	return 0;
}
""")
	ran = subprocess.run([str(probe)], capture_output=True, text=True,
	                     cwd=tmp_path, timeout=60)
	assert ran.returncode == 0, ran.stderr
	assert ran.stdout.split("\n")[0] == "0 2 0 2", (
		"the four calls are: right bytes to the named arm, wrong bytes to "
		"the named arm, right bytes to the default, and a named arm's kind "
		f"to the default -- got {ran.stdout.split(chr(10))[0]}")


#: Two packed fields and no constraint on either, which is what makes it
#: the fixture the range check answers for: `example/ntp`'s own over-range
#: version is refused by its enum as well, so neither sabotage is red
#: there. `situ_bits_set_*` MASKS, so without the check 9 lands as 1.
PACKED = """bit_order msb_first;

struct pk {
\tu3  a;
\tu5  b;
}
"""


def test_a_byte_several_members_share_is_one_group() -> None:
	"""A packed group is zeroed once and then set field by field.

	ntp's first byte is leap, version and mode -- 2, 3 and 3 bits. The
	group opens on the first and closes on the last, so the capacity
	check, the zeroing and the cursor advance each happen once however
	many fields share the byte.
	"""
	parsed, resolved = _parts(ROOT / "example" / "ntp" / "ntp.situ")
	header = _header(parsed, resolved, "ntp")
	parts, why = _only(resolved, "ntp_packet", header)
	assert why is None, why

	bits = [part for part in parts if part.role == build.BITS]
	assert [part.placement.name for part in bits] == ["leap", "version",
	                                                  "mode"]
	assert [part.bit_at for part in bits] == [0, 2, 5]
	assert [part.bytes for part in bits] == [1, 1, 1]
	assert bits[0].opens and not bits[1].opens and not bits[2].opens
	assert bits[2].closes and not bits[0].closes

	text = build.generate(parsed, resolved, "ntp", "situ",
	                      header)["ntp_build.h"]
	body = text.split("situ_ntp_packet_build(")[1]
	assert body.count(f"memset({build.OUT} + {build.AT}, 0, 1u)") == 1
	# The ORDER is `traverse.bit_extractor`'s, which is also what
	# `owned.py` asks: two derivations of which way the bits run is how a
	# little-endian u24 came to be read one way and written the other.
	assert "situ_bits_set_msb" in body


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_packed_fields_land_where_the_reader_looks(tmp_path: Path) -> None:
	"""ntp's first byte, built and read back through the accessors.

	`leap = 0`, `version = 4`, `mode = 3` is `0b00100011` -- 0x23 -- which
	is the byte NTP puts on the wire, so this checks the packing against
	the format rather than against the writer's own arithmetic.
	"""
	parsed, resolved = _parts(ROOT / "example" / "ntp" / "ntp.situ")
	files = dict(build.generate(parsed, resolved, "ntp", "situ",
	                            _header(parsed, resolved, "ntp")))
	files.update(generate_c(parsed, resolved, "ntp").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include <string.h>
#include "ntp_build.h"

int main(void)
{
	uint8_t     out[64], ts[8];
	uint32_t    n = 0;
	situ_err_t  err;
	situ_msg_t  msg;
	situ_view_t view;

	memset(ts, 0, sizeof ts);
	err = situ_ntp_packet_build(out, sizeof out, 0, 4, 3, 2, 6, -20,
	                            0, 0, 0, ts, 8, ts, 8, ts, 8, ts, 8, &n);
	printf("%d %u %02X\\n", (int)err, n, err == SITU_OK ? out[0] : 0);
	if (err != SITU_OK) return 2;

	situ_msg_init(&msg, out, n);
	if (situ_ntp_packet_view(&msg, 0, &view) != SITU_OK) return 3;
	printf("%u %u %u\\n",
	       (unsigned)situ_ntp_packet_leap_get(view),
	       (unsigned)situ_ntp_packet_version_get(view),
	       (unsigned)situ_ntp_packet_mode_get(view));
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "ntp.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path, timeout=60)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")
	assert lines[0] == "0 48 23", f"NTP's first byte is 0x23: {lines[0]}"
	assert lines[1] == "0 4 3", f"and reads back as given: {lines[1]}"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_value_wider_than_its_field_is_refused_not_masked(
		tmp_path: Path) -> None:
	"""`situ_bits_set_*` masks, so without a check 9 lands in three bits
	as 1 -- a valid message saying something else, which `_validate` has
	nothing to object to.

	Measured with the check removed: this fixture returns SITU_OK. ntp's
	own over-range `version` is refused by its enum as well, so it could
	not have answered for this.
	"""
	probe = _compile(tmp_path, "pk", PACKED, """
#include <stdio.h>
#include "pk_build.h"

int main(void)
{
	uint8_t     out[8];
	uint32_t    n = 0;
	situ_err_t  err;
	situ_msg_t  msg;
	situ_view_t view;

	err = situ_pk_build(out, sizeof out, 5, 9, &n);
	printf("%d %u %02X\\n", (int)err, n, err == SITU_OK ? out[0] : 0);
	if (err != SITU_OK) return 2;
	situ_msg_init(&msg, out, n);
	if (situ_pk_view(&msg, 0, &view) != SITU_OK) return 3;
	printf("%u %u\\n", (unsigned)situ_pk_a_get(view),
	       (unsigned)situ_pk_b_get(view));
	printf("%d\\n", (int)situ_pk_build(out, sizeof out, 9, 0, &n));
	return 0;
}
""")
	ran = subprocess.run([str(probe)], capture_output=True, text=True,
	                     cwd=tmp_path, timeout=60)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")
	assert lines[0] == "0 1 A9", f"5 then 9 msb-first is 0xA9: {lines[0]}"
	assert lines[1] == "5 9", f"and reads back as given: {lines[1]}"
	assert lines[2] == "2", \
		f"9 does not fit three bits and must be refused: {lines[2]}"


#: An element with a constraint and nothing else interesting. `n = 9`
#: MEASURES fine -- two bytes, like any other element -- and its own
#: `_validate` refuses it, which is the whole of hull's finding 17.
CONSTRAINED = """struct el {
\tu8  n [max = 3];
\tu8  pad;
}

struct bag {
\tu8   open;
\tel   items[] until ")";
}
"""


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_an_element_the_schema_refuses_is_not_built(tmp_path: Path) -> None:
	"""Measuring an element is not validating it.

	`_required` answers how long one is, and the whole-message `_validate`
	does not reach a run's elements -- "an array's elements are validated
	by the caller that chooses to walk them", and the caller choosing to
	walk them is this writer's loop. So a run of elements the schema
	refuses was built and reported SITU_OK while every element's own
	`_validate` said CONSTRAINT.

	Reported by hull as finding 17, against their canonical s-expressions:
	`01:a` went through against `[minimal]`, and so did an atom whose list
	was never closed. Their finding 3 is the same division seen from the
	reader's side.

	The element's own verdict is returned rather than a flat CONSTRAINT,
	so a caller is told which failure it was.
	"""
	probe = _compile(tmp_path, "bag", CONSTRAINED, """
#include <stdio.h>
#include "bag_build.h"

int main(void)
{
	uint8_t     out[32];
	uint32_t    n = 0;
	situ_err_t  err;
	situ_msg_t  msg;
	situ_view_t view;
	const uint8_t good[2] = { 3, 0 };
	const uint8_t bad[2]  = { 9, 0 };

	printf("%d\\n", (int)situ_bag_build(out, sizeof out, '(', good, 2, &n));
	err = situ_bag_build(out, sizeof out, '(', bad, 2, &n);
	printf("%d\\n", (int)err);

	/* and what the element itself says about those bytes, which is what
	 * the build now reports */
	situ_msg_init(&msg, (uint8_t *)(uintptr_t)bad, 2);
	if (situ_el_view(&msg, 0, &view) != SITU_OK) return 2;
	printf("%d\\n", (int)situ_el_validate(view));
	return 0;
}
""")
	ran = subprocess.run([str(probe)], capture_output=True, text=True,
	                     cwd=tmp_path, timeout=60)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")
	assert lines[0] == "0", f"a conforming element builds: {lines[0]}"
	assert lines[1] == "2", \
		f"one the schema refuses must not: {lines[1]}"
	assert lines[1] == lines[2], (
		"the element's own verdict is what the build reports, so a caller "
		f"learns which failure it was: {lines[1]} vs {lines[2]}")


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_trailing_checksum_is_computed_and_proved(tmp_path: Path) -> None:
	"""PNG's chunk, built with its CRC, against a vector situ did not
	produce.

	`0000000049454E44AE426082` is the IEND chunk every PNG file ends
	with: length 0, "IEND", and the CRC `AE426082` that the PNG
	specification states. A round trip through situ's own `_check` would
	only say the writer agrees with itself; this says it agrees with PNG.
	The second case is checked against `zlib` in the assertion below,
	which is the same argument twice over.

	`validate` deliberately does not verify a checksum -- "the coverage
	may run to the end of the message, and a constraint walk that costs a
	file read is not the flat model 0051 settled on. Call it where the
	caller has the whole message" -- and the writer is that caller, which
	is 26.620's argument at a second construct.

	The tag's bytes are reserved when the writer reaches them and filled
	once the message is whole, and the store is then PROVED by the
	generated `_check` rather than asserted: a wrong byte order refuses
	the build instead of emitting a chunk whose own reader rejects it.
	"""
	parsed, resolved = _parts(ROOT / "example" / "png" / "png.situ")
	files = dict(build.generate(parsed, resolved, "png", "situ",
	                            _header(parsed, resolved, "png")))
	files.update(generate_c(parsed, resolved, "png").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	# The codec's own implementation, which `_compute` calls: a CRC is
	# `impl crc32 derived`, so the kernel is generated rather than linked
	# from the runtime.
	from situc.codegen.c import derived
	(tmp_path / "png_derived.c").write_text(
		derived.generate(parsed, "png"), encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "png_build.h"

int main(void)
{
	uint8_t     out[64];
	uint32_t    n = 0, i;
	situ_err_t  err;
	const uint8_t iend[4] = { 'I', 'E', 'N', 'D' };
	const uint8_t idat[4] = { 'I', 'D', 'A', 'T' };
	const uint8_t data[3] = { 1, 2, 3 };
	const uint8_t ihdr[4] = { 'I', 'H', 'D', 'R' };
	const uint8_t header[13] = { 0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0 };

	err = situ_chunk_build_data(out, sizeof out, iend, NULL, 0, &n);
	printf("%d ", (int)err);
	for (i = 0; i < n; i++) printf("%02X", out[i]);
	printf("\\n");

	err = situ_chunk_build_data(out, sizeof out, idat, data, 3, &n);
	printf("%d ", (int)err);
	for (i = 0; i < n; i++) printf("%02X", out[i]);
	printf("\\n");

	/* The default arm refuses a type that spells a named arm (26.1468). */
	n = 0;
	err = situ_chunk_build_data(out, sizeof out, ihdr, header, 13, &n);
	printf("%d %u\\n", (int)err, (unsigned)n);

	/* The IHDR arm, one struct the variant's size states in bytes:
	 * `length` is 13, not the one element it was written (26.1479). */
	n = 0;
	err = situ_chunk_build_ihdr(out, sizeof out, header, 13, &n);
	printf("%d ", (int)err);
	for (i = 0; i < n; i++) printf("%02X", out[i]);
	printf("\\n");
	return 0;
}
""", encoding="ascii")

	sources = [str(tmp_path / "probe.c"), str(tmp_path / "png.c"),
	           str(RUNTIME / "situ.c")]
	derived_c = tmp_path / "png_derived.c"
	if derived_c.exists():
		sources.insert(2, str(derived_c))

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}", *sources,
		 "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path, timeout=60)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	# The vector, from PNG rather than from situ.
	assert lines[0] == "0 0000000049454E44AE426082", lines[0]

	# And the second checked against zlib, which knows nothing of situ.
	import zlib
	want = zlib.crc32(b"IDAT\x01\x02\x03")
	assert lines[1] == f"0 0000000349444154010203{want:08X}", (
		f"{lines[1]} against zlib's {want:08X}")

	# Through the default arm "IHDR" would read as the IHDR arm: refused.
	assert lines[2] == "2 0", lines[2]

	# Through its own arm it is built, its length 13 and its CRC zlib's.
	body = bytes([0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0])
	crc = zlib.crc32(b"IHDR" + body)
	assert lines[3] == f"0 0000000D49484452{body.hex().upper()}{crc:08X}", (
		f"{lines[3]} against zlib's {crc:08X}")


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_sixteen_bit_sum_is_stored_in_the_codec_s_order(
		tmp_path: Path) -> None:
	"""The other width, and the one with no external constant to check.

	PNG's CRC has a vector the specification states; a `summing` codec
	over sixteen bits has none, so the generated `_check` is what stands
	between a wrong store and a message whose own reader rejects it. It is
	demonstrably capable rather than merely present: with the byte order
	deliberately flipped in the emitter, this case comes back
	`SITU_ERR_CHECKSUM` (8) instead of building.

	The assertion is on the bytes for the same reason as PNG's -- a
	round trip through `_check` alone would say only that the writer
	agrees with itself.
	"""
	parsed, resolved = _parts(ROOT / "test" / "schema" / "edges.situ")
	files = dict(build.generate(parsed, resolved, "edges", "situ",
	                            _header(parsed, resolved, "edges")))
	files.update(generate_c(parsed, resolved, "edges").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	from situc.codegen.c import derived
	(tmp_path / "edges_derived.c").write_text(
		derived.generate(parsed, "edges"), encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "edges_build.h"

int main(void)
{
	uint8_t     out[32];
	uint32_t    n = 0, i;
	situ_err_t  err = situ_inner_body_build(out, sizeof out, 0x1234, &n);

	printf("%d ", (int)err);
	for (i = 0; i < n; i++) printf("%02X", out[i]);
	printf("\\n");
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "edges.c"),
		 str(tmp_path / "edges_derived.c"), str(RUNTIME / "situ.c"),
		 "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path, timeout=60)
	assert ran.returncode == 0, ran.stderr
	# 0x1234 then its sum, which for a single u16 is itself -- stored
	# big-endian, so `12341234` and not `12343412`.
	assert ran.stdout.split("\n")[0] == "0 12341234", ran.stdout


#: One varint and two bytes after it, so the encoded width is visible in
#: the output. `leb128` with a 28-bit bound is MQTT's remaining length.
VARINT = """varint_type vlen {
\tencoding  = leb128;
\tmax_bits  = 28;
\tmax_bytes = 4;
}

struct v {
\tvlen  n;
\tu8    rest[2];
}
"""


def test_a_varint_is_not_a_nested_struct() -> None:
	"""`mqtt.packet.length` is a `remaining_length`, which is a varint type.

	It has no `scalar` and a `type_name` that names no struct, so it fell
	into the nested-struct branch and was refused as "a nested
	`remaining_length`" -- fifteen refusals naming a construct it is not.
	The fourth misdiagnosis of this family in two days, and the same cause
	every time: a branch ordered by what a member LACKS rather than by
	what it is.
	"""
	parsed, resolved = _parts(ROOT / "example" / "mqtt" / "mqtt.situ")
	header = _header(parsed, resolved, "mqtt")
	cases  = {build.arm_name(case): case
	          for case in build.arms(resolved.structs["packet"])}
	parts, why = _only(resolved, "packet", header, cases["connect"], parsed)
	assert why is None, why

	length = [part for part in parts if part.placement.name == "length"]
	assert length and length[0].role == build.VARINT, [
		(part.placement.name, part.role) for part in parts]
	assert length[0].value == 28, "the schema's own bound on the value"


def test_a_big_endian_varint_is_written_in_its_own_encoding() -> None:
	"""This asserted the refusal, and the refusal was about the runtime.

	`situ_varint_put` was the only encoder there, so the big-endian form
	-- which had a reader and a length function -- was refused rather
	than written by a second implementation here, the fault `owned.py`
	paid for in BCD where an encode and a decode were self-consistent and
	wrong together. The answer was never to write one in the generator:
	it is `situ_varint_be_put` in the runtime, beside the reader it has to
	agree with, taking its length from the same `_len` the minimality
	check reads.

	So the statement left is which encoder the writer calls, and that it
	passes the declaration's own limits rather than numbers computed a
	second time -- which is also what `emit.py` hands the reader.
	"""
	parsed, resolved = _parts(ROOT / "example" / "sqlite" / "sqlite.situ")
	header = _header(parsed, resolved, "sqlite")
	shape  = _shape(parsed, resolved, header)
	assert not [why for _, why in build.refusals(resolved, shape)
	            if "varint" in why]

	text = build.generate(parsed, resolved, "sqlite",
	                      header=header)["sqlite_build.h"]
	assert "situ_varint_be_put" in text
	assert "situ_varint_put(" not in text, "LEB128's encoder has no business"

	# 9 bytes and a terminal 8 bits are `VarintDecl.max_bytes` and
	# `.terminal_bits`, the properties `emit.py` reads for the reader's
	# own `_get` -- so the two cannot disagree about where a value ends.
	decl = {d.name: d for d in parsed.varints()}["sqlite_varint"]
	assert (decl.max_bytes, decl.terminal_bits) == (9, 8)
	assert f"{decl.max_bytes}u, {decl.terminal_bits}u);" in text


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_varint_is_written_in_the_encoding_the_spec_states(
		tmp_path: Path) -> None:
	"""A vector table from LEB128 rather than from situ.

	`321` is MQTT 2.2.3's own worked example and comes out `C1 02`; the
	others are the boundaries where the encoded width changes, which is
	what a length-prefixed format gets wrong first. One past the schema's
	28-bit bound is refused rather than written in five bytes, which is
	the standard's "the receiver MUST close the network connection" seen
	from the writing side.
	"""
	probe = _compile(tmp_path, "vi", VARINT, """
#include <stdio.h>
#include "vi_build.h"

static void show(uint64_t n)
{
	uint8_t     out[16];
	uint32_t    w = 0, i;
	const uint8_t rest[2] = { 0xAA, 0xBB };
	situ_err_t  err = situ_v_build(out, sizeof out, n, rest, &w);

	printf("%d ", (int)err);
	for (i = 0; i < w; i++) printf("%02X", out[i]);
	printf("\\n");
}

int main(void)
{
	show(0);
	show(127);
	show(128);
	show(321);
	show(268435455u);
	show(268435456u);
	return 0;
}
""")
	ran = subprocess.run([str(probe)], capture_output=True, text=True,
	                     cwd=tmp_path, timeout=60)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")
	assert lines[0] == "0 00AABB", lines[0]
	assert lines[1] == "0 7FAABB", f"127 is one byte: {lines[1]}"
	assert lines[2] == "0 8001AABB", f"128 is two: {lines[2]}"
	assert lines[3] == "0 C102AABB", f"MQTT's own example for 321: {lines[3]}"
	assert lines[4] == "0 FFFFFF7FAABB", f"the 28-bit maximum: {lines[4]}"
	assert lines[5] == "2 ", f"one past it is refused: {lines[5]}"


def test_a_two_byte_delimiter_is_one_delimiter() -> None:
	"""`\r\n` is every line in http and smtp.

	The single-byte and multi-byte forms are one emitter, because the
	one-byte case is the other with N = 1 and a second comparison written
	for it is a second thing to be wrong. The member that ends at TWO
	delimiters was refused here as an ambiguity, until RFC 9112 was read
	for which one a sender writes: the first, checked after (26.1021).
	"""
	parsed, resolved = _parts(ROOT / "example" / "http" / "http.situ")
	header = _header(parsed, resolved, "http")
	parts, why = _only(resolved, "request_line", header, None, parsed)
	assert why is None, why

	version = [part for part in parts
	           if part.placement.name == "version"][0]
	assert version.role == build.ENDED
	assert version.delimiter == b"\r\n"

	parts, why = _only(resolved, "header_field", header, None, parsed)
	assert why is None, why
	value = [part for part in parts if part.placement.name == "value"][0]
	assert value.role == build.ENDED and value.delimiter == b"\r\n"
	assert value.verify, "where the reader stops is asked afterwards"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_an_http_request_head_is_built_line_by_line(tmp_path: Path) -> None:
	"""A real HTTP message head, every byte from generated code.

	`GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n` -- the line from
	`request_line_build`, the field handed over as bytes because a
	`header_field` ends at two delimiters and is refused, and the blank
	line written by the run's own delimiter. 41 bytes, and it acquires a
	view.

	The third call is the control for the needle being a SEQUENCE. A CR
	not followed by LF is not the delimiter, so `HTTP\r1.1` must be
	ACCEPTED -- and it sits where the scan reaches, which the first
	fixture I tried did not: a trailing CR is excluded by the loop bound
	either way, so it tested the bound and not the comparison. With the
	needle cut to its first byte this case is refused.
	"""
	parsed, resolved = _parts(ROOT / "example" / "http" / "http.situ")
	files = dict(build.generate(parsed, resolved, "http", "situ",
	                            _header(parsed, resolved, "http")))
	files.update(generate_c(parsed, resolved, "http").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "http_build.h"

int main(void)
{
	uint8_t     line[64], head[256];
	uint32_t    ln = 0, hn = 0, i;
	situ_err_t  err;
	situ_msg_t  msg;
	situ_view_t view;
	const uint8_t field[] = "Host: example.invalid\\r\\n";

	if (situ_request_line_build(line, sizeof line,
	                            (const uint8_t *)"GET", 3,
	                            (const uint8_t *)"/", 1,
	                            (const uint8_t *)"HTTP/1.1", 8, &ln)
	    != SITU_OK) return 2;

	err = situ_request_head_build(head, sizeof head, line, ln,
	                              field, sizeof field - 1, &hn);
	printf("%d %u ", (int)err, hn);
	for (i = 0; i < hn; i++)
		putchar(head[i] == '\\r' ? '|' : head[i] == '\\n' ? '!' : head[i]);
	printf("\\n");
	if (err != SITU_OK) return 3;

	situ_msg_init(&msg, head, hn);
	printf("%d\\n", (int)situ_request_head_view(&msg, 0, hn, &view));

	/* a version carrying the delimiter: refused, not truncated */
	printf("%d\\n", (int)situ_request_line_build(line, sizeof line,
	        (const uint8_t *)"GET", 3, (const uint8_t *)"/", 1,
	        (const uint8_t *)"HTTP/1.1\\r\\nX", 11, &ln));

	/* a CR not followed by LF is not the delimiter */
	printf("%d\\n", (int)situ_request_line_build(line, sizeof line,
	        (const uint8_t *)"GET", 3, (const uint8_t *)"/", 1,
	        (const uint8_t *)"HTTP\\r1.1", 8, &ln));
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "http.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path, timeout=60)
	assert ran.returncode == 0, f"exited {ran.returncode}: {ran.stderr}"
	lines = ran.stdout.split("\n")

	assert lines[0] == "0 41 GET / HTTP/1.1|!Host: example.invalid|!|!", \
		lines[0]
	assert lines[1] == "0", f"the head does not acquire a view: {lines[1]}"
	assert lines[2] == "2", \
		f"a member carrying the delimiter must be refused: {lines[2]}"
	assert lines[3] == "0", (
		"a CR not followed by LF is not the delimiter, so this must be "
		f"accepted -- cut the needle to one byte and it is not: {lines[3]}")


def test_a_while_run_is_proved_by_the_reader_s_own_count() -> None:
	"""The predicate that ends a `while` run is the reader's to evaluate.

	json's `elements` is `element entries[] while (sep == ',')` -- the
	run an `array` holds once it is not empty -- and the reader tests that
	AFTER each element: elements 1..N-1 have to satisfy
	it or the reader stops early. Re-emitting the expression here would be
	a second derivation of the reader's own loop, and this project's
	answer to that is to ask the artifact instead -- so the writer walks
	the caller's bytes, counts the elements, and compares its count with
	what the reader's own `_count` reports.

	Two independent measurements that must agree, and it needs no
	knowledge of what the predicate IS: a schema whose condition this
	writer could never evaluate is written anyway.
	"""
	parsed, resolved = _parts(ROOT / "example" / "json" / "json.situ")
	header = _header(parsed, resolved, "json")
	parts, why = _only(resolved, "elements", header, None, parsed)
	assert why is None, why

	run = [part for part in parts if part.role == build.REPEAT][0]
	assert run.placement.repeat_while is not None
	assert run.inner_count == "situ_elements_entries_count"

	text = build.generate(parsed, resolved, "json", "situ",
	                      header)["json_build.h"]
	assert "situ_elements_entries_count(situ_view) != situ_count" in text


def test_a_while_run_is_always_a_run_of_structs() -> None:
	"""So there is no byte-run case, and no branch for one.

	I wrote a refusal saying a run of bytes has no element boundary for a
	count to check -- true, and unreachable: the parser refuses
	`u8 x[] while (...)` with *"`x` repeats `u8`, which is not a
	struct"*. The branch is gone.

	**Third time a guard here was written for a shape the front end
	already rejects**, after 26.611's zero-delimiter minimal run and
	26.615's zero-delimiter struct run. The remedy is the same every
	time and is one command: try the schema before writing the branch.
	"""
	from situc.diagnostics import SituError
	from situc.diagnostics import Source
	from situc.parser import parse as parse_text

	with pytest.raises(SituError) as raised:
		parse_text(Source("inline", "target buffer;\nendian big;\n\n"
		                  "struct one {\n\tu8 n;\n"
		                  "\tu8 x[] while (n == 1);\n}\n"))
	assert "which is not a struct" in str(raised.value)


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_varint_counts_a_run_of_varints(tmp_path: Path) -> None:
	"""`uleb count; uleb type_index[count]`, written and read back.

	The size field named `type_index_len` where the run's parameter is
	`type_index_count`, so wasm's builder did not compile. The bytes are
	worked by hand: two, then 0, then 300 as `ac 02`.
	"""
	parsed, resolved = _parts(ROOT / "example" / "wasm" / "wasm.situ")
	files = dict(build.generate(parsed, resolved, "wasm", "situ",
	                            _header(parsed, resolved, "wasm")))
	files.update(generate_c(parsed, resolved, "wasm").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "wasm_build.h"

int main(void)
{
	const uint64_t values[2] = { 0u, 300u };
	uint8_t        out[16];
	uint32_t       n = 0, i;
	uint64_t       got = 0;
	situ_msg_t     msg;
	situ_view_t    view;

	if (situ_function_section_build(out, sizeof out, values, 2u, &n)
	                != SITU_OK)
		return 1;
	for (i = 0; i < n; i++) printf("%02x", out[i]);
	situ_msg_init(&msg, out, n);
	if (situ_function_section_view(&msg, 0, n, &view) != SITU_OK
	    || situ_function_section_validate(view) != SITU_OK
	    || situ_function_section_type_index_at(view, 1u, &got) != SITU_OK)
		return 2;
	printf(" %u %u\\n", situ_function_section_type_index_count(view),
	       (unsigned)got);
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "wasm.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr
	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, timeout=60)
	assert (ran.returncode, ran.stdout) == (0, "0200ac02 2 300\n")


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_json_array_is_built_and_the_reader_agrees(tmp_path: Path) -> None:
	"""Real JSON, and the case the count check exists for.

	`1]2]` is the control: the first element's separator is `]`, so the
	READER stops after it and sees one element while the writer's walk
	counted two -- the second element would be bytes nobody reads. Only
	the count comparison catches that; with it removed the build returns
	SITU_OK and `_count` reports 1.

	The trailing comma was in here as the case that was NOT a
	disagreement: `1,2,` gave `[1,2,` and the reader saw two elements,
	because the run ended where the frame did. A `while` run no longer
	ends there (26.927): `[1,2,` never reads the element whose separator
	ends the array, so the reader refuses it and so does the build.

	An array is a variant since it may be empty (2026-11-26), so it is
	built by its arm -- `_build_as_elements`, or `_build_as_empty` for
	`[]` -- and the reader counts the elements through that arm.
	"""
	parsed, resolved = _parts(ROOT / "example" / "json" / "json.situ")
	files = dict(build.generate(parsed, resolved, "json", "situ",
	                            _header(parsed, resolved, "json")))
	files.update(generate_c(parsed, resolved, "json").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include <string.h>
#include "json_build.h"

static void show(const char *items)
{
	uint8_t     out[64];
	uint32_t    n = 0, i;
	situ_err_t  err = situ_array_build_as_elements(out, sizeof out, '[',
	                                   (const uint8_t *)items,
	                                   (uint32_t)strlen(items), &n);

	printf("%d ", (int)err);
	if (err == SITU_OK) {
		situ_msg_t  msg;
		situ_view_t view, run;

		for (i = 0; i < n; i++) putchar(out[i]);
		situ_msg_init(&msg, out, n);
		if (situ_array_view(&msg, 0, n, &view) == SITU_OK
		    && situ_array_body_as_elements_view(view, &run) == SITU_OK)
			printf(" %u", situ_elements_entries_count(run));
	}
	printf("\\n");
}

int main(void)
{
	uint8_t    out[8];
	uint32_t   n = 0;
	situ_err_t err;

	show("1,2]");
	show("1]");
	show("1,2,");
	show("1]2]");
	err = situ_array_build_as_empty(out, sizeof out, '[',
	                                (const uint8_t *)"]", 1u, &n);
	printf("%d %u\\n", (int)err, n);
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "json.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path, timeout=60)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	assert lines[0] == "0 [1,2] 2", lines[0]
	assert lines[1] == "0 [1] 1", lines[1]
	assert lines[2] == "2 ", (
		"a trailing comma leaves the array unended, which the reader "
		f"refuses (26.927): {lines[2]}")
	assert lines[3] == "2 ", (
		"the reader stops after the first element here, so the second is "
		f"bytes nobody reads and the build must refuse: {lines[3]}")
	assert lines[4] == "0 2", f"`[]` is built by its empty arm: {lines[4]}"


def test_a_run_of_wider_elements_is_asked_what_its_element_is() -> None:
	"""Width is not the question; what the element IS is.

	Keying the wide-run branch on `element_bits in (16, 32, 64)` alone let
	`f32 x[2]` through, and the store is `situ_put_be32((uint32_t)x[i])`
	-- a numeric CONVERSION, so 1.5 would be written as 1 rather than as
	its bits. The element gets `_scalar_refusal` asked of it, which is
	the same question a single scalar answers.

	Found by probing whether the generic "not of bytes" message was still
	reachable, which is the habit three dead branches earned (26.611,
	26.615, 26.626): try the schema.
	"""
	from situc.diagnostics import Source
	from situc.parser import parse as parse_text

	def refusal(body: str) -> str | None:
		parsed = parse_text(Source("inline", "target buffer;\nendian big;"
		                           "\n\nstruct one {\n\t%s\n\tu8 t;\n}\n"
		                           % body))
		resolved = resolve(parsed, solve(parsed))
		header = generate_c(parsed, resolved, "one").files()["one.h"]
		shape = build.Shape(header, "situ", resolved.structs, {})
		return build.plan(resolved.structs["one"], shape)[1]

	assert refusal("u16 x[2];") is None, "a u16 run is written"
	assert refusal("i32 x[3];") is None, "and a signed one"

	# Asked, and answered since 26.1389: by its bits, not by a conversion.
	assert refusal("f32 x[2];") is None, "a float run is written"
	scaled = refusal("bcd4 x[2];")
	assert scaled is not None and "packed BCD" in scaled, scaled

	# And the width the runtime has no store for, which is what keeps the
	# generic "not of bytes" message alive: the parser accepts `u24 x[4]`.
	odd = refusal("u24 x[4];")
	assert odd is not None and "24-bit elements, not of bytes" in odd, odd


def test_a_reserved_region_gets_the_content_the_schema_states() -> None:
	"""Four content policies, and the writer wrote zeros for all of them.

	`must_be_one` is the case that makes this a fault rather than a
	preference: the bytes went down as zeros and the struct's own
	`_validate`, which this builder calls before returning, then refused
	them. The builder was accepted at plan time and answered CONSTRAINT
	for every input -- measured by running one, which is how it was
	found. The comment above the branch had asserted the opposite in as
	many words: "Zero is what a `must_be_zero` policy requires and what
	no other policy refuses."

	`preserve` and `unknown` are the other half. They state no content,
	so zeros there are a value the writer invented; the caller hands them
	over instead. `--owned` refuses such a struct rather than carrying
	them, and the difference is not drift -- an owned struct holds fields
	rather than the buffer, so it has nowhere to keep them.
	"""
	_, resolved = _inline("""
	struct ones {
		u8        lead;
		reserved  u8[2] [must_be_one];
		u16       trailer;
	}

	struct kept {
		u8        lead;
		reserved  u8[2] [preserve];
	}

	struct zeroed {
		u8        lead;
		reserved  u8[2];
	}
	""")
	ones = {part.role: part for part in _only(resolved, "ones")[0]}
	assert build.ZERO in ones, _only(resolved, "ones")
	assert ones[build.ZERO].bytes == 2

	# The caller names the open ones and does not name the stated ones,
	# which is the whole of the rule in two assertions.
	kept = [part for part in _only(resolved, "kept")[0]
	        if part.role == build.OPAQUE]
	assert len(kept) == 1, _only(resolved, "kept")
	zeroed = [part for part in _only(resolved, "zeroed")[0]
	          if part.role == build.OPAQUE]
	assert not zeroed, "a `must_be_zero` region takes no parameter"


def test_a_pad_is_written_from_the_cursor() -> None:
	"""`pad_to(n)` was refused for want of a length the schema states.

	It states it exactly: the pad reaches the next n-byte boundary from
	the base of the struct that declares it (0043's amendment of
	2026-09-04), and the writer's cursor IS that offset, because it has
	written every member before it and nothing else.

	The refusal it used to get said the member "is reserved and has no
	stated length", which was the answer for every unsized reserved
	member and was wrong about four of them in three different ways.
	"""
	parsed, resolved = _parts(ROOT / "test" / "schema" / "padded.situ")
	parts, why = _only(resolved, "pickle_string",
	                   _header(parsed, resolved, "padded"), parsed=parsed)
	assert why is None, why
	pads = [part for part in parts if part.role == build.PAD]
	assert len(pads) == 1, [part.role for part in parts]

	# A static pad is not this: `aligned_header`'s folds to three bytes
	# at compile time and has been written as plain reserved bytes all
	# along, which is why only the dynamic ones were missing.
	parts, why = _only(resolved, "aligned_header",
	                   _header(parsed, resolved, "padded"), parsed=parsed)
	assert why is None, why
	assert not [part for part in parts if part.role == build.PAD]
	assert [part for part in parts if part.role == build.ZERO]


def test_a_length_hiding_pad_takes_its_length_from_the_caller() -> None:
	"""`pad_random(min, max)`, and the two spellings beside it.

	0045 settled that the construct is "a claim checked on parse" because
	situ writes readers and has no random source. A writer does not
	change that: the length is still the sender's to choose, so it is a
	parameter rather than something this compiler invents. What the
	schema does state -- the bounds, and the content policy -- is what
	the writer holds to, and the bounds are checked by the view rather
	than a second time here.

	The same part carries two more shapes that had the same wrong
	refusal: a reserved run sized by a field, whose length nobody
	measures because a reserved member has no accessor, and one that runs
	to the end of the message, which 0045 names as the shape a schema
	could already say.
	"""
	_, resolved = _inline("""
	struct hiding {
		u8   n;
		u8   body[n];
		pad_random(2, 6) u8[remaining] [unknown];
	}

	struct counted {
		u8        n;
		reserved  u8[n];
		u16       trailer;
	}

	struct tailed {
		u16       length;
		u8        body[length];
		reserved  u8[remaining] [must_be_zero];
	}
	""")
	for name in ("hiding", "counted", "tailed"):
		parts, why = _only(resolved, name)
		assert why is None, f"{name}: {why}"
		hidden = [part for part in parts if part.role == build.HIDDEN]
		assert len(hidden) == 1, f"{name}: {[p.role for p in parts]}"

	# And the field that states the length is computed from what the
	# caller passed, exactly as a byte run's size field is -- so the
	# message cannot disagree with itself about how much padding it has.
	sizes = [part for part in _only(resolved, "counted")[0]
	         if part.role == build.SIZE]
	assert len(sizes) == 1 and sizes[0].sizes is not None
	assert sizes[0].sizes.kind == "reserved"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_pad_lands_where_the_reader_looks_for_it(tmp_path: Path) -> None:
	"""Every pad length from 0 to 3, proved by the reader rather than by
	the writer agreeing with itself.

	`situ_pickle_string_pad_offset` and `_trailer_offset` are the
	reader's own arithmetic over the bytes that came out, so a pad one
	byte wrong moves the trailer and the assertion fails on the offset
	rather than on anything this test computed.

	The short-capacity call is the discriminating one. The reader's
	`situ_align_up_u32` saturates at the view's limit, which is right
	for a reader -- an offset past a short frame is a truncated message
	-- and would have had the writer emit a SHORT pad and report
	SITU_OK, leaving the trailer on no boundary at all. Hence
	`situ_pad_to_u32`: the same expression without the clamp, and a
	capacity check that refuses.
	"""
	parsed, resolved = _parts(ROOT / "test" / "schema" / "padded.situ")
	files = dict(build.generate(parsed, resolved, "padded"))
	files.update(generate_c(parsed, resolved, "padded").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include <string.h>
#include "padded_build.h"

int main(void)
{
	uint8_t     buf[64];
	uint8_t     data[8];
	uint32_t    wrote;
	situ_msg_t  msg;
	situ_view_t view;

	memset(data, 0xAB, sizeof data);
	for (uint32_t n = 0; n <= 3u; n++) {
		wrote = 0;
		if (situ_pickle_string_build(buf, sizeof buf, data, n, 0xBEEFu,
		                             &wrote) != SITU_OK) return 2;
		situ_msg_init(&msg, buf, wrote);
		if (situ_pickle_string_view(&msg, 0, wrote, &view) != SITU_OK)
			return 3;
		printf("%u %d %u %u %04X\\n", wrote,
		       (int)situ_pickle_string_validate(view),
		       situ_pickle_string_pad_offset(view),
		       situ_pickle_string_trailer_offset(view),
		       situ_pickle_string_trailer_get(view));
	}

	/* Three bytes written, a one-byte pad due, and room for none of it. */
	wrote = 0;
	printf("%d %u\\n",
	       (int)situ_pickle_string_build(buf, 4u, data, 1u, 0xBEEFu, &wrote),
	       wrote);
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "padded.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	# `used` is two bytes, so a run of n bytes puts the pad at n + 2 and
	# the trailer at the next multiple of four: a two-byte pad, a
	# one-byte pad, none at all, and three.
	assert lines[0] == "6 0 2 4 BEEF", lines[0]
	assert lines[1] == "6 0 3 4 BEEF", lines[1]
	assert lines[2] == "6 0 4 4 BEEF", f"a zero-length pad is legal: {lines[2]}"
	assert lines[3] == "10 0 5 8 BEEF", lines[3]
	assert lines[4] == "1 0", \
		f"no room for the pad is BOUNDS, not a short pad: {lines[4]}"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_reserved_bytes_the_schema_states_are_not_zeros(
		tmp_path: Path) -> None:
	"""The control for the `must_be_one` fault, run rather than read.

	Before this increment both calls here returned SITU_ERR_CONSTRAINT
	for every input, because the writer put zeros where the schema says
	ones and then validated its own output. A test that only inspected
	the plan would have passed throughout: the parts were right and the
	bytes were wrong.
	"""
	parsed, resolved = _inline("""
	struct ones {
		u8        lead;
		reserved  u8 [must_be_one];
		u16       trailer;
	}

	struct kept {
		u8        lead;
		reserved  u8[2] [preserve];
		u16       trailer;
	}
	""")
	files = dict(build.generate(parsed, resolved, "inline"))
	files.update(generate_c(parsed, resolved, "inline").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "inline_build.h"

int main(void)
{
	uint8_t       buf[16];
	uint32_t      wrote = 0;
	const uint8_t carried[2] = { 0xDE, 0xAD };

	if (situ_ones_build(buf, sizeof buf, 0x11u, 0x2233u, &wrote) != SITU_OK)
		return 2;
	printf("%u ", wrote);
	for (uint32_t i = 0; i < wrote; i++) printf("%02X", buf[i]);
	printf("\\n");

	wrote = 0;
	if (situ_kept_build(buf, sizeof buf, 0x11u, carried, 0x2233u,
	                    &wrote) != SITU_OK) return 3;
	printf("%u ", wrote);
	for (uint32_t i = 0; i < wrote; i++) printf("%02X", buf[i]);
	printf("\\n");
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "inline.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	assert lines[0] == "4 11FF2233", \
		f"a `must_be_one` byte is 0xFF, and the build succeeds: {lines[0]}"
	assert lines[1] == "5 11DEAD2233", \
		f"`preserve` bytes are the caller's, not zeros: {lines[1]}"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_pad_with_no_room_refuses_rather_than_shortening(
		tmp_path: Path) -> None:
	"""The control that the test above could not be.

	That one asks for a capacity too small for the pad and gets BOUNDS
	with the saturating helper too -- because the TRAILER has no room
	either, so the right answer arrives for the wrong reason. Sabotaging
	`situ_pad_to_u32` back to `situ_align_up_u32(...) - at` left it
	green, which is what a control is for.

	With the pad LAST there is nothing after it to run out of room, and
	the two answers separate: the clamp makes the pad zero bytes long,
	the capacity check passes over nothing, and the reader -- computing
	the same clamped arithmetic over the same short buffer -- agrees
	that the message is whole. A three-byte message, reported SITU_OK,
	that any peer reading a four-byte struct will disagree with.
	"""
	parsed, resolved = _inline("""
	struct tail_pad {
		u8   n;
		u8   data[n];
		pad_to(4);
	}
	""")
	files = dict(build.generate(parsed, resolved, "inline"))
	files.update(generate_c(parsed, resolved, "inline").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "inline_build.h"

int main(void)
{
	uint8_t       buf[16];
	uint32_t      wrote = 0;
	const uint8_t data[2] = { 0xAA, 0xBB };

	/* n = 2 puts the cursor at 3, so one byte of pad is due.
	 *
	 * The call is its own statement: `printf(f(&wrote), wrote)` reads the
	 * out-parameter in the same call that sets it, which is unsequenced
	 * and was got wrong three times in this builder's increments. */
	situ_err_t err = situ_tail_pad_build(buf, 3u, data, 2u, &wrote);
	printf("%d %u\\n", (int)err, wrote);

	wrote = 0;
	err = situ_tail_pad_build(buf, 4u, data, 2u, &wrote);
	printf("%d %u ", (int)err, wrote);
	for (uint32_t i = 0; i < wrote; i++) printf("%02X", buf[i]);
	printf("\\n");
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "inline.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	assert lines[0] == "1 0", \
		f"a pad with no room is BOUNDS, not a pad of zero bytes: {lines[0]}"
	assert lines[1] == "0 4 02AABB00", lines[1]


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_size_field_names_the_parameter_the_run_ended_up_with(
		tmp_path: Path) -> None:
	"""A run renamed for colliding with a fixture, and its size field.

	`_local` computes a parameter name from the member; the pass at the
	end of `plan` renames whatever collides with one of the writer's own
	locals or with another member's `_len`. A size field was recomputing
	the name instead of reading the settled one, so a member called
	`situ_at` became the parameter `situ_at_` with a length
	`situ_at__len`, while the size field above it read `situ_at_len` --
	an identifier declared nowhere.

	The honest half of the fault is that it cannot produce a wrong
	message, only a header that does not compile. Which is why this test
	compiles rather than inspects: the plan was right and the text was
	not.
	"""
	parsed, resolved = _inline("""
	struct collide {
		u16  n;
		u8   situ_at[n];
	}
	""")
	files = dict(build.generate(parsed, resolved, "inline"))
	files.update(generate_c(parsed, resolved, "inline").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")
	(tmp_path / "probe.c").write_text(
		'#include "inline_build.h"\nint main(void) { return 0; }\n',
		encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "inline.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	# And the two names agree, which is the fault stated rather than its
	# symptom: a compile error is what it happened to produce here.
	text = (tmp_path / "inline_build.h").read_text()
	assert "situ_at__len > 65535u" in text, text[:400]


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_reserved_bits_in_a_packed_group_follow_their_policy(
		tmp_path: Path) -> None:
	"""The sub-byte half of the content policy, which the corpus hides.

	`edges` has the only two `must_be_one` members in the corpus, 4 bits
	and 1 bit, and both sit in structs refused for an unrelated reason --
	a tag with no codec, and a 7-bit tag the runtime cannot store. So the
	group path could write zeros over a `must_be_one` field and no
	schema here would show it.

	The group is zeroed and each member set in place, which IS the whole
	of `must_be_zero` and is why the other three needed saying: ones are
	set from the schema, and `preserve` and `unknown` bits are set from a
	caller who gets a parameter for them exactly as a field does -- with
	the same refusal for a value too wide, since `situ_bits_set_*` masks
	and a truncated value is a valid message saying something else.
	"""
	parsed, resolved = _inline("""
	bit_order msb_first;

	struct packed_ones {
		u3        kind;
		reserved  u2 [must_be_one];
		u3        flags;
	}

	struct packed_kept {
		u4        kind;
		reserved  u4 [preserve];
	}
	""")
	files = dict(build.generate(parsed, resolved, "inline"))
	files.update(generate_c(parsed, resolved, "inline").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "inline_build.h"

int main(void)
{
	uint8_t     buf[8];
	uint32_t    wrote = 0;
	situ_err_t  err;
	situ_msg_t  msg;
	situ_view_t view;

	err = situ_packed_ones_build(buf, sizeof buf, 5u, 7u, &wrote);
	situ_msg_init(&msg, buf, wrote);
	if (situ_packed_ones_view(&msg, 0, &view) != SITU_OK) return 2;
	printf("%d %u %02X %d\\n", (int)err, wrote, buf[0],
	       (int)situ_packed_ones_validate(view));

	wrote = 0;
	err = situ_packed_kept_build(buf, sizeof buf, 0xAu, 0x5u, &wrote);
	printf("%d %u %02X\\n", (int)err, wrote, buf[0]);

	/* A reserved value wider than its bits is refused, not masked. */
	wrote = 0;
	err = situ_packed_kept_build(buf, sizeof buf, 0xAu, 0x1Fu, &wrote);
	printf("%d\\n", (int)err);
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "inline.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	# 101 11 111: the reserved pair is ones between the two fields, and
	# the struct's own `_validate` accepts what came out.
	assert lines[0] == "0 1 BF 0", lines[0]
	assert lines[1] == "0 1 A5", \
		f"`preserve` bits are the caller's: {lines[1]}"
	assert lines[2] == "2", \
		f"a reserved value too wide for its bits is CONSTRAINT: {lines[2]}"


def test_a_tag_covering_what_follows_is_not_a_position_the_writer_lacks(
		) -> None:
	"""26.610 refused all three breakers of append-only; two of them stand.

	The third is the nine internet checksums -- ICMP's, IPv4's, TCP's and
	UDP's -- and the reason it was refused does not survive its own
	argument. The reason building needs no permission above rung 2 is
	that no view into the buffer exists while it is being filled, so
	there is nothing to invalidate -- and that holds for a byte at offset
	ten exactly as it holds for the last byte.

	And the writer already filled tags out of order: `_tags` takes the
	field's address from the reader's own `_ptr`, so a trailing PNG CRC
	and a header checksum inside its own coverage are one code path.

	So the two questions are asked separately, and this asserts both
	answers rather than either: the struct is NOT append-only, and there
	is no position the writer cannot know.
	"""
	parsed, resolved = _parts(ROOT / "example" / "icmp" / "icmp.situ")
	struct = resolved.structs["icmp_message"]

	assert traverse.tags_covering_later(struct), \
		"a checksum inside its own coverage is not append-only"
	assert traverse.late_position_refusals(struct) == [], \
		"and nothing about it is a position the writer cannot know"

	# The tag covering later members is named with the member, so a
	# refusal built from it can say which: the list is pairs, not flags.
	pairs = traverse.tags_covering_later(struct)
	assert len(pairs) == 1
	tag, covered = pairs[0]
	assert tag.name == "checksum" and covered.name == "rest", pairs

	header = _header(parsed, resolved, "icmp")
	shape  = _shape(parsed, resolved, header)
	built  = {s.name for s in build.buildable(resolved, shape)}
	assert "icmp_message" in built, build.refusals(resolved, shape)
	for case in build.arms(struct):
		parts, why = build.plan(struct, shape, case)
		assert why is None, f"{build.arm_name(case)}: {why}"
		assert [part for part in parts if part.role == build.TAG]


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_an_icmp_echo_carries_the_checksum_rfc_792_says(
		tmp_path: Path) -> None:
	"""An external vector, computed by hand rather than by situ.

	Type 8, code 0, identifier 0x1234, sequence 1, no payload. RFC 1071's
	sum over the message with the checksum field taken as zero is
	0x0800 + 0x1234 + 0x0001 = 0x1A35, and its one's complement is
	0xE5CA. That number comes from the arithmetic in the RFC, so it is
	evidence about the bytes rather than about situ agreeing with itself
	-- which the reader's own `_check`, asserted beside it, is.
	"""
	from situc.codegen.c import derived

	parsed, resolved = _parts(ROOT / "example" / "icmp" / "icmp.situ")
	# The header is passed because that is what says the tag has a
	# `_compute`: without it the writer refuses the struct, and this test
	# would be asserting an absence it had arranged.
	header = _header(parsed, resolved, "icmp")
	files = dict(build.generate(parsed, resolved, "icmp", header=header))
	files.update(generate_c(parsed, resolved, "icmp").files())
	files["icmp_derived.c"] = derived.generate(parsed, "icmp")
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "icmp_build.h"

int main(void)
{
	uint8_t       buf[64];
	uint32_t      wrote = 0;
	situ_err_t    err;
	situ_msg_t    msg;
	situ_view_t   view;
	const uint8_t echo[4] = { 0x12, 0x34, 0x00, 0x01 };

	err = situ_icmp_message_build_echo(buf, sizeof buf, 0u, echo, 4u,
	                                   NULL, 0u, &wrote);
	printf("%d %u ", (int)err, wrote);
	for (uint32_t i = 0; i < wrote; i++) printf("%02X", buf[i]);
	printf("\\n");

	situ_msg_init(&msg, buf, wrote);
	if (situ_icmp_message_view(&msg, 0, wrote, &view) != SITU_OK) return 2;
	printf("%d\\n", (int)situ_icmp_message_checksum_check(view));
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "icmp.c"),
		 str(tmp_path / "icmp_derived.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	assert lines[0] == "0 8 0800E5CA12340001", lines[0]
	assert lines[1] == "0", f"and the reader checks it: {lines[1]}"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_checksum_over_a_pseudo_header_asks_for_it(tmp_path: Path) -> None:
	"""UDP's and TCP's shape: bytes the sum runs over that are not in the
	message at all.

	Their refusal said the tag "names no codec", which was false -- they
	name `internet_checksum` and the emitted `_compute` is right there.
	What differs is its arity: it takes `prefix` and `prefix_len`, which
	14.2a's `prefix(...)` is the schema saying so. The writer asks the
	caller for those twelve bytes, and situ emits a builder for the
	struct that holds them, so the two compose.

	The vector is hand-computed again: pseudo-header words 0x0A00, 0x0001,
	0x0A00, 0x0002, 0x0011, 0x0008 and message words 0x1234, 0x0000,
	0xDEAD, 0xBEEF sum with end-around carry to 0xC3ED, whose complement
	is 0x3C12.

	`udp_header` itself still has no builder, for the next reason along --
	`payload[length - 8]` needs an inverse this writer does not have --
	so this is the shape without that in the way. Which is why the
	fixture is inline: a test that waited for UDP would have left the
	prefix path written and unexercised.
	"""
	from situc.codegen.c import derived

	parsed, resolved = _inline("""
	codec internet_checksum {
		kernel = ones_complement(width = 16, complement);
	}
	impl internet_checksum derived;

	struct datagram {
		authenticated summed {
			u16  port;
			checksum u8 checksum[2] covers(summed) prefix(pseudo)
				is internet_checksum [self_as = 0];
			u8   payload[4];
		}
	}

	struct pseudo {
		u32  source_address;
		u32  destination_address;
		u8   zero;
		u8   protocol;
		u16  length;
	}
	""")
	header = _header(parsed, resolved, "inline")
	files = dict(build.generate(parsed, resolved, "inline", header=header))
	files.update(generate_c(parsed, resolved, "inline").files())
	files["inline_derived.c"] = derived.generate(parsed, "inline")
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "inline_build.h"

int main(void)
{
	uint8_t       buf[32];
	uint32_t      wrote = 0;
	situ_err_t    err;
	const uint8_t pseudo[12] = { 0x0A, 0x00, 0x00, 0x01,
	                             0x0A, 0x00, 0x00, 0x02,
	                             0x00, 0x11, 0x00, 0x08 };
	const uint8_t payload[4] = { 0xDE, 0xAD, 0xBE, 0xEF };

	err = situ_datagram_build(buf, sizeof buf, 0x1234u, pseudo,
	                          sizeof pseudo, payload, &wrote);
	printf("%d %u ", (int)err, wrote);
	for (uint32_t i = 0; i < wrote; i++) printf("%02X", buf[i]);
	printf("\\n");

	/* A prefix of the wrong length sums to a different number and the
	 * message still validates, so this is refused rather than summed. */
	wrote = 0;
	err = situ_datagram_build(buf, sizeof buf, 0x1234u, pseudo, 8u,
	                          payload, &wrote);
	printf("%d %u\\n", (int)err, wrote);
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "inline.c"),
		 str(tmp_path / "inline_derived.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	assert lines[0] == "0 8 12343C12DEADBEEF", lines[0]
	assert lines[1] == "1 0", \
		f"a prefix of the wrong length is refused: {lines[1]}"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_the_canonical_ipv4_header_comes_out_byte_for_byte(
		tmp_path: Path) -> None:
	"""RFC 791's worked example, which is the strongest vector here.

	`45 00 00 73 00 00 40 00 40 11 B8 61 C0 A8 00 01 C0 A8 00 C7` is the
	header everybody's checksum notes use. Two of its bytes are not given
	to the builder at all: `45`'s low nibble is `ihl`, which the writer
	derives from zero bytes of options -- `(ihl - 5) * 4 = 0` solves to
	5 -- and `B861` is the checksum, computed once the message is whole.
	Everything else is a parameter.

	So this one vector exercises both halves of the two increments that
	reached it: a tag inside the region it sums (26.629) and a size
	expression run backwards (26.630). It needed both -- with either
	missing the header has no builder.

	The second call is the exactness control. Three bytes of options
	cannot be stated by a field counting four-byte words, and the honest
	answer is a refusal: rounding `ihl` up would write a header claiming
	a length the bytes do not have, and rounding down would hide an
	option byte from every reader.
	"""
	from situc.codegen.c import derived

	parsed, resolved = _parts(ROOT / "example" / "ipv4" / "ipv4.situ")
	header = _header(parsed, resolved, "ipv4")
	files  = dict(build.generate(parsed, resolved, "ipv4", header=header))
	files.update(generate_c(parsed, resolved, "ipv4").files())
	files["ipv4_derived.c"] = derived.generate(parsed, "ipv4")
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "ipv4_build.h"

int main(void)
{
	uint8_t       buf[64];
	uint32_t      wrote = 0;
	situ_err_t    err;
	const uint8_t src[4] = { 192, 168, 0, 1 };
	const uint8_t dst[4] = { 192, 168, 0, 199 };
	const uint8_t opt[4] = { 0, 0, 0, 0 };

	err = situ_ipv4_header_build(buf, sizeof buf, 4u, 0u, 0u,
	                             0x0073u, 0x0000u, 1u, 0u, 0u, 0x40u,
	                             (situ_protocol_t)17, src, 4u, dst, 4u,
	                             NULL, 0u, &wrote);
	printf("%d %u ", (int)err, wrote);
	for (uint32_t i = 0; i < wrote; i++) printf("%02X", buf[i]);
	printf("\\n");

	/* Three bytes of options: no value of `ihl` says that. */
	wrote = 0;
	err = situ_ipv4_header_build(buf, sizeof buf, 4u, 0u, 0u,
	                             0x0073u, 0x0000u, 1u, 0u, 0u, 0x40u,
	                             (situ_protocol_t)17, src, 4u, dst, 4u,
	                             opt, 3u, &wrote);
	printf("%d %u\\n", (int)err, wrote);

	/* Four bytes of options: ihl 6, and the checksum follows. */
	wrote = 0;
	err = situ_ipv4_header_build(buf, sizeof buf, 4u, 0u, 0u,
	                             0x0073u, 0x0000u, 1u, 0u, 0u, 0x40u,
	                             (situ_protocol_t)17, src, 4u, dst, 4u,
	                             opt, 4u, &wrote);
	printf("%d %u %02X\\n", (int)err, wrote, buf[0]);
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "ipv4.c"),
		 str(tmp_path / "ipv4_derived.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	assert lines[0] == ("0 20 45000073000040004011B861C0A80001C0A800C7"), \
		lines[0]
	assert lines[1] == "2 0", \
		f"a length no `ihl` can state is refused, not rounded: {lines[1]}"
	assert lines[2] == "0 24 46", \
		f"four bytes of options make `ihl` 6: {lines[2]}"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_udp_datagram_states_its_own_length(tmp_path: Path) -> None:
	"""The other shape of the same arithmetic, with the pseudo-header.

	`length - 8` solves to `payload_len + 8`, so a two-byte payload makes
	the length ten -- which is also what the pseudo-header says, and the
	two are independent here: the caller fills the pseudo-header from the
	IP layer, and a disagreement between them is a wrong checksum rather
	than a wrong length. RFC 768's sum over
	`0A000001 0A000002 00 11 000A` and `1234 5678 000A 0000 4869` is
	0xC53D, complement 0x3AC2.
	"""
	from situc.codegen.c import derived

	parsed, resolved = _parts(ROOT / "example" / "udp" / "udp.situ")
	header = _header(parsed, resolved, "udp")
	files  = dict(build.generate(parsed, resolved, "udp", header=header))
	files.update(generate_c(parsed, resolved, "udp").files())
	files["udp_derived.c"] = derived.generate(parsed, "udp")
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "udp_build.h"

int main(void)
{
	uint8_t       buf[64];
	uint32_t      wrote = 0;
	situ_err_t    err;
	const uint8_t pseudo[12] = { 0x0A, 0x00, 0x00, 0x01,
	                             0x0A, 0x00, 0x00, 0x02,
	                             0x00, 0x11, 0x00, 0x0A };
	const uint8_t payload[2] = { 'H', 'i' };

	err = situ_udp_header_build(buf, sizeof buf, 0x1234u, 0x5678u,
	                            pseudo, sizeof pseudo, payload, 2u,
	                            &wrote);
	printf("%d %u ", (int)err, wrote);
	for (uint32_t i = 0; i < wrote; i++) printf("%02X", buf[i]);
	printf("\\n");
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "udp.c"),
		 str(tmp_path / "udp_derived.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	assert ran.stdout.split("\n")[0] == "0 10 12345678000A3AC24869", \
		ran.stdout


def test_a_packed_size_field_is_written_from_its_run() -> None:
	"""`u4 n; u32 d[n]`: two numbers for one fact, and the caller had both.

	The packed branch comes before the size-field check, so `n` became a
	caller's parameter while the run's count was another -- nothing
	stopped a message saying four elements and carrying five. It is
	computed now, like every other size field, and the parameter is gone
	rather than ignored: an unused one fails the generated file's own
	`-Wunused-parameter`.

	Found by DIFFING the buildable set rather than counting it. The
	increment that reached IPv4's `ihl` refused this struct as collateral
	-- a packed member that measures a run with no expression between
	them -- and the total still went up by six, so a count would have
	reported progress and hidden it.
	"""
	_, resolved = _parts(ROOT / "test" / "schema" / "edges.situ")
	parts, why  = _only(resolved, "packed_driver")
	assert why is None, why

	sized = [part for part in parts
	         if part.role == build.BITS and part.sizes is not None]
	assert len(sized) == 1 and sized[0].placement.name == "n"
	assert "n" not in [part.local for part in parts
	                   if build._supplies_a_value(part)]


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_sqlite_cell_writes_big_endian_varints(tmp_path: Path) -> None:
	"""`situ_varint_be_put`, against the decoder that was already there.

	The runtime could read a big-endian base-128 varint and compute its
	length and not write one, so sqlite's and three of edges' varints
	were refused. The encoder is the decoder backwards and takes its
	length from `situ_varint_be_len` -- the same function the minimality
	check reads, so a value is written at the length a reader calls
	minimal rather than at one the writer computed again.

	The vectors are SQLite's own: 200 encodes as `81 48` (one group of
	128 and 72) and 300 as `82 2C`. And `payload_size` is not a parameter
	-- it is the length of `payload`, which the varint branch was taking
	from the caller as well, two numbers for one fact.
	"""
	parsed, resolved = _parts(ROOT / "example" / "sqlite" / "sqlite.situ")
	header = _header(parsed, resolved, "sqlite")
	files  = dict(build.generate(parsed, resolved, "sqlite", header=header))
	files.update(generate_c(parsed, resolved, "sqlite").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "sqlite_build.h"

int main(void)
{
	uint8_t      buf[512];
	uint8_t      payload[200];
	uint32_t     wrote = 0;
	situ_err_t   err;
	situ_msg_t   msg;
	situ_view_t  view;
	uint64_t     size = 0, id = 0;

	for (uint32_t i = 0; i < sizeof payload; i++) payload[i] = (uint8_t)i;

	err = situ_table_leaf_cell_build(buf, sizeof buf, 1u, payload, 5u,
	                                 &wrote);
	printf("%d %u ", (int)err, wrote);
	for (uint32_t i = 0; i < wrote; i++) printf("%02X", buf[i]);
	printf("\\n");

	wrote = 0;
	err = situ_table_leaf_cell_build(buf, sizeof buf, 300u, payload, 200u,
	                                 &wrote);
	printf("%d %u %02X%02X%02X%02X\\n", (int)err, wrote,
	       buf[0], buf[1], buf[2], buf[3]);

	situ_msg_init(&msg, buf, wrote);
	if (situ_table_leaf_cell_view(&msg, 0, wrote, &view) != SITU_OK)
		return 2;
	/* Each call its own statement: an out-parameter read in the same
	 * call that sets it is unsequenced, and printed `0 0` here for a
	 * writer that was right -- the fourth time in these increments. */
	{
		const int a = (int)situ_table_leaf_cell_payload_size_get(view,
		                                                         &size);
		const int b = (int)situ_table_leaf_cell_rowid_get(view, &id);
		const int c = (int)situ_table_leaf_cell_validate(view);

		printf("%d%d%d %llu %llu\\n", a, b, c,
		       (unsigned long long)size, (unsigned long long)id);
	}
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "sqlite.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	# payload_size 5 from five bytes of payload, rowid 1, then the bytes.
	assert lines[0] == "0 7 05010001020304", lines[0]
	assert lines[1] == "0 204 8148822C", \
		f"200 is `81 48` and 300 is `82 2C`: {lines[1]}"
	assert lines[2] == "000 200 300", \
		f"and the reader gets both back: {lines[2]}"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_signed_text_number_spends_a_byte_on_its_sign(
		tmp_path: Path) -> None:
	"""`situ_format_int`, which is `situ_parse_int` backwards.

	The runtime formatted magnitudes only, so a text number the schema
	declares signed was refused. The sign costs a byte of width, and for
	`[minimal]` that width is counted in the generated code -- the
	magnitude's digits, plus one where the value is negative. INT16_MIN
	is the case worth having: its magnitude is one past INT16_MAX, so a
	writer that negates the value rather than its predecessor plus one
	gets it wrong at exactly one input.

	Each value is read back with the reader's own getter, which is what
	says the spelling is one it accepts -- `-` and never `+`, and no
	`-0`, the rules that keep a signed text number canonical.
	"""
	parsed, resolved = _parts(ROOT / "test" / "schema" / "edges.situ")
	header = _header(parsed, resolved, "edges")
	files  = dict(build.generate(parsed, resolved, "edges", header=header))
	files.update(generate_c(parsed, resolved, "edges").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "edges_build.h"

int main(void)
{
	uint8_t       buf[32];
	uint32_t      wrote;
	situ_err_t    err;
	situ_msg_t    msg;
	situ_view_t   view;
	const int16_t cases[] = { 0, 7, -7, -42, 32767, -32768 };

	for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
		int16_t back = 0;

		wrote = 0;
		err = situ_signed_number_build(buf, sizeof buf, cases[i], 0xEEu,
		                               &wrote);
		printf("%d %u %.*s", (int)err, wrote,
		       (int)(wrote > 1u ? wrote - 1u : 0u), (char *)buf);
		if (err == SITU_OK) {
			situ_msg_init(&msg, buf, wrote);
			if (situ_signed_number_view(&msg, 0, wrote, &view) == SITU_OK) {
				const int r = (int)situ_signed_number_offset_get(view,
				                                                &back);
				const int v = (int)situ_signed_number_validate(view);

				printf(" %d %d %d", r, (int)back, v);
			}
		}
		printf("\\n");
	}
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "edges.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	# err, bytes written (digits, sign and the comma), the text, then the
	# reader's own error, value and validate.
	assert lines[0] == "0 3 0, 0 0 0", lines[0]
	assert lines[1] == "0 3 7, 0 7 0", lines[1]
	assert lines[2] == "0 4 -7, 0 -7 0", lines[2]
	assert lines[3] == "0 5 -42, 0 -42 0", lines[3]
	assert lines[4] == "0 7 32767, 0 32767 0", lines[4]
	assert lines[5] == "0 8 -32768, 0 -32768 0", \
		f"INT16_MIN is the magnitude edge: {lines[5]}"


def test_a_scaled_text_number_is_refused_for_the_point() -> None:
	"""The guard that came with signed digits, not before them.

	`_radix_refusal` returns before `_scalar_refusal`'s own `scaled`
	check, so a `scaled i64` written in digits was reaching the radix
	table and being refused for its SIGN. Handle the sign and it would
	have fallen through to the writer, which formats an integer: 1.5
	written as 1, the conversion fault `f32 x[2]` had in a second
	construct.

	json's numbers and edges' `measured` are the two, and both now say
	what is actually in the way.
	"""
	for path, name, member in (
			(ROOT / "example" / "json" / "json.situ", "number", "value"),
			(ROOT / "test" / "schema" / "edges.situ", "measured",
			 "reading")):
		_, resolved = _parts(path)
		parts, why = _only(resolved, name)
		assert not parts and why is not None, why
		assert f"`{member}` is scaled" in why, why
		assert "point the runtime does not format" in why, why


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_an_escaped_run_writes_the_encoding_its_reader_scans(
		tmp_path: Path) -> None:
	"""JSON strings, which the writer refused for escaping them.

	The refusal said escaping "would write bytes other than the ones it
	was given", and that is true and is not a reason: the caller hands
	over CONTENT and the wire form is the schema's, which is the division
	every other member here follows -- a size field is computed, a pad is
	computed, and these bytes are encoded.

	What makes it not an invention is that the encoding is FORCED.
	`situ_scan_relaxed` takes the byte after an escape as content
	whatever it is, so exactly two kinds of byte must carry one: the
	delimiter, or the run reads back short, and the escape itself, or it
	swallows the byte after it. Nothing else is escaped -- a JSON encoder
	also escapes control bytes, and that is a rule this schema does not
	state.

	`ab\\\\` is the case that proves the second rule. Written bare it
	produces `"ab\\"`, whose closing quote is escaped, and the member is
	unterminated -- which `_validate` catches, so the sabotage shows as a
	build that refuses. The mid-string case `a\\\\b` is the subtler half:
	bare, it comes out `"a\\b"`, which the reader accepts at the same
	length while meaning something else under the escape rule. Only the
	bytes tell those apart, which is why this asserts bytes.
	"""
	parsed, resolved = _parts(ROOT / "example" / "json" / "json.situ")
	header = _header(parsed, resolved, "json")
	files  = dict(build.generate(parsed, resolved, "json", header=header))
	files.update(generate_c(parsed, resolved, "json").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text(r"""
#include <stdio.h>
#include "json_build.h"

static void one(const uint8_t *content, uint32_t len)
{
	uint8_t      buf[128];
	uint32_t     wrote = 0;
	situ_err_t   err;
	situ_msg_t   msg;
	situ_view_t  view;

	err = situ_text_build(buf, sizeof buf, (uint8_t)'"', content, len,
	                      &wrote);
	printf("%d %u ", (int)err, wrote);
	for (uint32_t i = 0; i < wrote; i++) printf("%c", buf[i]);
	if (err != SITU_OK) { printf("\n"); return; }

	situ_msg_init(&msg, buf, wrote);
	if (situ_text_view(&msg, 0, wrote, &view) != SITU_OK) {
		printf(" view-refused\n");
		return;
	}
	{
		const uint32_t scan = situ_text_chars_len(view);
		const int done = situ_text_chars_terminated(view);
		const situ_err_t v = situ_text_validate(view);

		printf(" %u %d %d\n", scan, done, (int)v);
	}
}

int main(void)
{
	one((const uint8_t *)"hi", 2u);
	one(NULL, 0u);
	one((const uint8_t *)"a\"b", 3u);
	one((const uint8_t *)"a\\b", 3u);
	one((const uint8_t *)"ab\\", 3u);
	one((const uint8_t *)"\"\"", 2u);
	/* A length with a null pointer is the caller's mistake, not a
	 * crash: the loops read bytes, so the check is before them. */
	{
		uint32_t wrote = 0;
		printf("%d\n", (int)situ_text_build((uint8_t[8]){0}, 8u,
		                                    (uint8_t)'"', NULL, 2u,
		                                    &wrote));
	}
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "json.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	# err, bytes written, the wire form, then the reader's scan length,
	# whether it found its delimiter, and `validate`. The scan length is
	# the ENCODED one, which is what the reader reports.
	assert lines[0] == '0 4 "hi" 2 1 0', lines[0]
	assert lines[1] == '0 2 "" 0 1 0', f"an empty string is legal: {lines[1]}"
	assert lines[2] == '0 6 "a\\"b" 4 1 0', lines[2]
	assert lines[3] == '0 6 "a\\\\b" 4 1 0', lines[3]
	assert lines[4] == '0 6 "ab\\\\" 4 1 0', \
		f"a trailing escape must not escape the delimiter: {lines[4]}"
	assert lines[5] == '0 6 "\\"\\"" 4 1 0', lines[5]
	assert lines[6] == "1", f"a length with no pointer is BOUNDS: {lines[6]}"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_cap_counts_the_delimiter_and_the_escapes(tmp_path: Path) -> None:
	"""`[max = N]` bounds the member's bytes, delimiter included.

	The reader's scan window is `min(N, remaining)`, so the delimiter has
	to land INSIDE the cap: with a one-byte delimiter the content gets
	N - 1. This writer checked the cap in three places -- a delimited
	run, an escaped run and minimal digits -- and every one of them was
	short by the delimiter's length, so each accepted exactly one length
	that `_validate` then refused.

	The checks are gone rather than corrected, which is this file's own
	rule about two checks of one schema and is what 26.628 did with a
	pad's bounds. The behaviour is pinned here instead, at the boundary,
	because that is what a caller sees however it is produced: an
	over-cap run is one whose delimiter is not in the window, which
	`_validate` catches by construction.

	`edges.escaped_run` is `until "," max 64 [escape]`, so a comma in the
	content costs two of the sixty-four and 62 bytes with one in them
	take the same budget as 63 without.
	"""
	parsed, resolved = _parts(ROOT / "test" / "schema" / "edges.situ")
	header = _header(parsed, resolved, "edges")
	files  = dict(build.generate(parsed, resolved, "edges", header=header))
	files.update(generate_c(parsed, resolved, "edges").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include <string.h>
#include "edges_build.h"

static void one(uint32_t n, int comma)
{
	uint8_t     buf[256];
	uint8_t     content[80];
	uint32_t    wrote = 0;
	situ_err_t  err;

	memset(content, 'x', sizeof content);
	if (comma) content[0] = (uint8_t)',';
	err = situ_escaped_run_build(buf, sizeof buf, content, n,
	                             (const uint8_t *)"Z", 1u, &wrote);
	printf("%d %u\\n", (int)err, wrote);
}

int main(void)
{
	one(63u, 0);	/* 63 content and the comma: exactly 64 */
	one(64u, 0);	/* one past */
	one(62u, 1);	/* 62 content, one escaped, and the comma: 64 */
	one(63u, 1);	/* one past, by the escape */
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "edges.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	assert lines[0] == "0 65", f"63 and the delimiter fit 64: {lines[0]}"
	assert lines[1] == "2 0", f"64 and the delimiter do not: {lines[1]}"
	assert lines[2] == "0 65", \
		f"an escaped comma costs two of the budget: {lines[2]}"
	assert lines[3] == "2 0", lines[3]


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_nested_struct_one_byte_wide_is_not_a_byte_run(
		tmp_path: Path) -> None:
	"""`flags flags;` was told it had no stated length.

	Its length is one byte and fixed. What went wrong is the question the
	branch asked: `element_bits != 8` sends a member to the nested path,
	and a byte-wide element is exactly what a byte RUN has -- so a nested
	struct that closes a byte went down the run path, found no count
	there, and got the fall-through refusal. Three corpus members, in
	`message`, `telemetry` and `header`, each a group of bits that closes
	a byte exactly, which is the commonest shape a protocol header has.

	What distinguishes the two is not a width: it is whether the member
	names a struct of this schema and is one of it. The sixth branch in
	these increments to key on a shape a member usually has rather than
	on what it is.

	The composition is the point, so it is exercised rather than
	asserted: `situ_flags_build` writes the byte and `situ_header_build`
	takes it as bytes, which is what every nested member does. `A8` is
	`1010 1000` -- urgent set, ack clear, priority five, and the reserved
	three bits zero because the schema says so.
	"""
	parsed, resolved = _parts(ROOT / "example" / "message" / "message.situ")
	header = _header(parsed, resolved, "message")
	files  = dict(build.generate(parsed, resolved, "message", header=header))
	files.update(generate_c(parsed, resolved, "message").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	# The plan first, because the role is the fault: a NESTED part means
	# the writer hands the inner struct's bytes over, and a RUN part
	# would mean it had been taken for a run of bytes.
	parts, why = _only(resolved, "header", header, None, parsed)
	assert why is None, why
	flags = [part for part in parts if part.placement.name == "flags"]
	assert [part.role for part in flags] == [build.NESTED], \
		[(part.placement.name, part.role) for part in parts]

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include "message_build.h"

int main(void)
{
	uint8_t      bits[4];
	uint8_t      buf[64];
	uint32_t     wrote = 0, head = 0;
	situ_err_t   err;
	situ_msg_t   msg;
	situ_view_t  view;
	situ_view_t  inner;

	err = situ_flags_build(bits, sizeof bits, 1u, 0u, 5u, &wrote);
	printf("%d %u %02X\\n", (int)err, wrote, bits[0]);
	if (err != SITU_OK) return 2;

	err = situ_header_build(buf, sizeof buf, 1u, (situ_msg_type_t)2,
	                        bits, wrote, 16u, 3u, 0x11223344u, &head);
	printf("%d %u ", (int)err, head);
	for (uint32_t i = 0; i < head; i++) printf("%02X", buf[i]);
	printf("\\n");
	if (err != SITU_OK) return 3;

	situ_msg_init(&msg, buf, head);
	if (situ_header_view(&msg, 0, &view) != SITU_OK) return 4;
	if (situ_header_flags_view(view, &inner) != SITU_OK) return 5;
	{
		const situ_err_t v = situ_header_validate(view);
		const int urgent = situ_flags_urgent_get(inner);
		const int prio = (int)situ_flags_priority_get(inner);

		printf("%d %d %d %08X\\n", (int)v, urgent, prio,
		       situ_header_seq_get(view));
	}
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "message.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	assert lines[0] == "0 1 A8", lines[0]
	assert lines[1] == "0 11 0102A80010000311223344", lines[1]
	assert lines[2] == "0 1 5 11223344", \
		f"and the reader finds the bits inside the byte: {lines[2]}"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_a_struct_argument_is_the_writers_parameter(tmp_path: Path) -> None:
	"""0050's construct, from the writing side.

	A `parameter` member is not in the message: the length it states came
	from somewhere else -- a negotiation, a transport header -- and the
	schema says so. A READER takes it per accessor,
	`situ_negotiated_payload_len(view, arg_block)`, and a WRITER takes it
	once, because it puts the whole struct down in one call.

	So the runs it sizes have no `_len` parameter at all. `payload[block]`
	is `arg_block` bytes and `trailer[block + 1]` is one more, which is
	the FORWARD direction of the same linear form a computed size field
	inverts -- and asking the caller for those lengths as well would be
	two numbers for one fact, which is the rule every size field here
	follows.

	The argument is first, in member order, because that is where the
	schema declares it and this writer's contract is "one member at a
	time in schema order". The reader puts its arguments last for its own
	reason: an accessor takes one view and whichever arguments that
	member needs.

	Two things went wrong and both were caught by a tool rather than by
	reading. The inversion pass declined `trailer` for the very fact that
	makes it writable -- that `block` is an argument -- which fired the
	assertion guarding "a size expression with no reason", exactly what
	that assertion is for. And the epilogue called `_validate(view)`
	where the reader's signature is `(view, arg_block)`, which was a
	compile error.
	"""
	parsed, resolved = _parts(ROOT / "test" / "schema" / "edges.situ")
	header = _header(parsed, resolved, "edges")
	shape  = _shape(parsed, resolved, header)
	struct = resolved.structs["negotiated"]

	# The plan: an argument writes nothing, and neither run is measured.
	parts, why = build.plan(struct, shape, build.arms(struct)[0])
	assert why is None, why
	roles = {part.placement.name: part.role for part in parts}
	assert roles["block"] == build.ARG, roles
	assert roles["payload"] == build.SPAN and roles["trailer"] == build.SPAN
	for name in ("payload", "trailer"):
		part = [p for p in parts if p.placement.name == name][0]
		assert part.length, f"{name} takes its length from the argument"

	files = dict(build.generate(parsed, resolved, "edges", header=header))
	files.update(generate_c(parsed, resolved, "edges").files())
	for name, text in files.items():
		(tmp_path / name).write_text(text, encoding="utf-8")

	(tmp_path / "probe.c").write_text("""
#include <stdio.h>
#include <string.h>
#include "edges_build.h"

int main(void)
{
	uint8_t      buf[64];
	uint8_t      body[8];
	uint8_t      tail[8];
	uint8_t      mark[8];
	uint32_t     wrote = 0;
	situ_err_t   err;
	situ_msg_t   msg;
	situ_view_t  view;

	memset(body, 0xA1, sizeof body);
	memset(tail, 0xB2, sizeof tail);
	memset(mark, 0xC3, sizeof mark);

	err = situ_negotiated_build_marker(buf, sizeof buf, 3u, body, tail,
	                                   0xBEEFu, mark, 2u, &wrote);
	printf("%d %u ", (int)err, wrote);
	for (uint32_t i = 0; i < wrote; i++) printf("%02X", buf[i]);
	printf("\\n");
	if (err != SITU_OK) return 2;

	situ_msg_init(&msg, buf, wrote);
	if (situ_negotiated_view(&msg, 0, wrote, &view) != SITU_OK) return 3;
	{
		const situ_err_t v = situ_negotiated_validate(view, 3u);
		const uint32_t plen = situ_negotiated_payload_len(view, 3u);
		const uint8_t kind = situ_negotiated_kind_get(view, 3u);

		printf("%d %u %u\\n", (int)v, plen, kind);
	}
	return 0;
}
""", encoding="ascii")

	assert HOST_CC is not None
	done = subprocess.run(
		[HOST_CC, *WARNINGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "probe.c"), str(tmp_path / "edges.c"),
		 str(RUNTIME / "situ.c"), "-o", str(tmp_path / "probe")],
		capture_output=True, text=True)
	assert done.returncode == 0, done.stderr

	ran = subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                     text=True, cwd=tmp_path)
	assert ran.returncode == 0, ran.stderr
	lines = ran.stdout.split("\n")

	# Three bytes of payload and four of trailer, from one argument of 3.
	assert lines[0] == "0 12 A1A1A1B2B2B2B2BEEF01C3C3", lines[0]
	assert lines[1] == "0 3 1", \
		f"and the reader reads it back with the same argument: {lines[1]}"

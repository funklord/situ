"""The `.proto` importer (project.md sections 19.2 and 26.13).

Section 26.13 calls this "the one component where a silent partial success does
real harm", and that shapes the tests: as much of this file is about what the
importer *refuses* as about what it translates. An importer that produced a
plausible-looking schema from a `.proto` it only half understood would be worse
than no importer, because the user would trust the output.

The translation itself is checked against `protoc` where it is available. A
schema that agrees only with situ's own reading of protobuf has demonstrated
nothing, which is the same argument the phase 6 conformance gate made.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from situc import proto
from situc.diagnostics import Source
from situc.layout import solve
from situc.parser import parse
from situc.resolve import resolve

ROOT   = Path(__file__).resolve().parents[2]
PROTOC = shutil.which("protoc")

TRANSLATABLE = """syntax = "proto2";

package example.wire;

message Profile {
	optional uint64 user_id  = 1;
	optional string username = 2;
	optional float  score    = 3;
	optional sint32 delta    = 4;
	optional fixed64 seen_at = 5;
	repeated string tags     = 6;
	optional Status status   = 7;

	oneof contact {
		string email = 8;
		uint64 phone = 9;
	}
}

enum Status {
	UNKNOWN = 0;
	ACTIVE  = 1;
	CLOSED  = 2;
}
"""


def imported(text: str) -> proto.Imported:
	return proto.read(text)


def translated(text: str, source: str = "unit.proto") -> str:
	return proto.translate(proto.read(text), source)


def compiled(text: str) -> object:
	schema = parse(Source("unit.situ", translated(text)))
	return resolve(schema, solve(schema))


# -- what translates (19.2) -------------------------------------------------


def test_a_message_becomes_a_struct_holding_one_tlv_region() -> None:
	"""Which is what a message is on the wire: no positional structure at all."""
	source = translated(TRANSLATABLE)

	assert "struct profile {" in source
	assert "tlv fields (" in source
	assert "tag_decode     = { field = tag >> 3, wire = tag & 0x7 }" in source


def test_field_numbers_and_types_become_known_entries() -> None:
	source = translated(TRANSLATABLE)

	assert "1 : { name = user_id, wire = 0, type = pb_varint }" in source
	assert "2 : { name = username, wire = 2, type = u8 }" in source
	assert "3 : { name = score, wire = 5, type = f32 }" in source
	assert "5 : { name = seen_at, wire = 1, type = u64 }" in source


def test_a_zigzag_field_gets_the_zigzag_varint() -> None:
	"""`sint32` is not `int32`: the transform is part of the encoding."""
	source = translated(TRANSLATABLE)

	assert "4 : { name = delta, wire = 0, type = pb_zigzag }" in source
	assert "transform = zigzag;" in source


def test_a_zigzag_type_is_not_declared_when_nothing_uses_it() -> None:
	source = translated("""syntax = "proto2";
	message M { optional uint64 a = 1; }
	""")
	assert "pb_zigzag" not in source


def test_repeated_becomes_duplicate_tags_allowed() -> None:
	assert "duplicate_tags = allowed" in translated(TRANSLATABLE)


def test_an_enum_becomes_one_with_default_pass_and_says_why() -> None:
	"""Protobuf's semantics, and one of the five reasons it is not canonical."""
	source = translated(TRANSLATABLE)

	assert "enum status : i32 {" in source
	assert "\tACTIVE = 1," in source
	assert "\tdefault = pass," in source
	assert "makes\n// the enclosing struct NonCanonical" in source


def test_a_oneof_is_noted_as_unenforceable() -> None:
	"""On the wire they are ordinary fields; the invariant is semantic."""
	source = translated(TRANSLATABLE)

	assert "`oneof contact` covered fields 8, 9" in source
	assert "a semantic constraint the layout cannot enforce" in source
	# And the fields are still translated, because they are still on the wire.
	assert "8 : { name = email, wire = 2, type = u8 }" in source


def test_the_imported_schema_compiles() -> None:
	"""An importer whose output its own compiler rejects has produced nothing."""
	resolved = compiled(TRANSLATABLE)
	assert resolved.find_struct("profile") is not None		# type: ignore[attr-defined]


def test_the_imported_schema_records_what_the_format_costs() -> None:
	"""The assertions fail on purpose: each is true about protobuf."""
	source = translated(TRANSLATABLE)

	assert "assert canonical(profile);" in source
	assert "assert random_access(profile.fields);" in source
	assert "require absolute_static(profile.fields);" in source


def test_message_names_are_converted_to_the_tree_convention() -> None:
	source = translated("""syntax = "proto2";
	message UserProfile { optional uint64 id = 1; }
	""")
	assert "struct user_profile {" in source


def test_messages_that_differ_in_case_are_two_types_in_every_language(
		) -> None:
	"""Chromium's `ad_auction_service` holds both; `logic_url_` for the
	second was `LogicUrl` in Rust, as the first is (26.1962)."""
	from situc.codegen.rust.emit import generate as rust

	source = translated("""syntax = "proto2";
	message LogicURL { optional uint64 id = 1; }
	message LogicUrl { optional LogicURL held = 1; }
	message Logic_url_2 { optional LogicUrl held = 1; }
	""")
	assert [one.split()[1] for one in source.splitlines()
	        if one.startswith("struct ")] == [
		"logic_url", "logic_url_2", "logic_url_2_2"]
	parsed = parse(Source("unit.situ", source))
	assert "pub struct LogicUrl2" in str(vars(
		rust(parsed, resolve(parsed, solve(parsed)), "unit")))


# -- what does not translate, and must be reported --------------------------


def losses_of(text: str) -> dict[str, proto.Loss]:
	return {loss.construct.split("`")[1] if "`" in loss.construct
	        else loss.construct: loss
	        for loss in imported(text).losses}


def test_a_map_is_repeated_entries_of_a_key_and_a_value() -> None:
	"""protobuf defines it so, and it was refused as undescribable until
	26.1953."""
	source = translated("""syntax = "proto2";
	message M { map<string, sint32> by_name = 1; }
	""")
	assert not imported('message M { map<string, int32> c = 1; }').losses
	assert "struct m_by_name_entry {" in source
	assert "1 : { name = key, wire = 2, type = u8 }" in source
	assert "2 : { name = value, wire = 0, type = pb_zigzag }" in source
	assert "1 : { name = by_name, wire = 2, type = m_by_name_entry[] }" \
	       in source
	compiled('message M { map<string, int32> c = 1; }')


def test_a_well_known_type_is_a_message_like_any_other() -> None:
	"""`Any` is a string and bytes; what the bytes mean is the caller's."""
	declared = {"google/protobuf/any.proto": 'syntax = "proto3";\n'
	            "package google.protobuf;\n"
	            "message Any { string type_url = 1; bytes value = 2; }\n"}
	found = proto.read('syntax = "proto2";\n'
	                   'import "google/protobuf/any.proto";\n'
	                   "message M { optional google.protobuf.Any p = 1; }\n",
	                   "m.proto", declared.get)
	assert not found.losses
	source = proto.translate(found, "m.proto")
	assert "1 : { name = p, wire = 2, type = any }" in source
	assert "1 : { name = type_url, wire = 2, type = u8 }" in source


def test_a_group_is_refused_and_says_why_it_cannot_be_skipped() -> None:
	found = losses_of("""syntax = "proto2";
	message M { optional group Legacy = 1 { optional int32 x = 1; } }
	""")

	assert "Legacy" in found
	assert "no length prefix" in found["Legacy"].reason


def test_a_service_is_a_note_and_refuses_nothing() -> None:
	found = imported("""syntax = "proto2";
	message M { optional int32 a = 1; }
	service Directory { rpc Lookup (M) returns (M) { option x = 1; } }
	""")
	assert not found.losses
	assert [note.construct for note in found.notes] == [
		"service `Directory`", "rpc `Lookup`"]
	assert "describe behaviour, not bytes" in found.notes[0].reason


def test_proto3_absent_versus_zero_is_a_note() -> None:
	"""No byte is misread for it, so a proto3 file imports as it is: as a
	loss it made every one of them ask for `--accept-lossy` (26.1953)."""
	found = imported("""syntax = "proto3";
	message M { int32 a = 1; }
	""")
	assert not found.losses
	assert len(found.notes) == 1
	assert "absent scalar from one set to zero" in found.notes[0].reason
	assert "1 thing(s) in" not in proto.report(found, "m.proto")
	assert "1 thing(s) m.proto says that no byte carries" \
	       in proto.report(found, "m.proto")


def test_proto2_reports_nothing_of_its_own() -> None:
	assert not imported(TRANSLATABLE).losses
	assert not imported(TRANSLATABLE).notes


def test_every_loss_carries_a_source_location() -> None:
	"""Section 19.2 asks for the location by name, and a report without one
	sends the reader hunting through a file the importer already read. A
	comment over lines moved them all (26.1953)."""
	text = """syntax = "proto2"; /* one
	two
	three */
	message M {
		optional group G = 2 { optional int32 x = 1; }
		extensions 100 to
			199;
		optional Elsewhere e = 3;
	}
	"""
	found = imported(text)
	assert [(loss.line, loss.construct) for loss in found.losses] == [
		(5, "group `G`"), (8, "field `e` of type `Elsewhere`")]
	assert [note.line for note in found.notes] == [6]


def test_the_report_names_each_construct_and_offers_a_way_out() -> None:
	text = """syntax = "proto2";
	message M { optional group G = 1 { optional int32 x = 1; } }
	"""
	rendered = proto.report(imported(text), "m.proto")

	assert "1 construct(s) in m.proto" in rendered
	assert "m.proto:2:" in rendered
	assert "--accept-lossy" in rendered


# -- the command (26.13) ----------------------------------------------------


def run(*args: str) -> subprocess.CompletedProcess[str]:
	return subprocess.run(
		["python3", "-m", "situc.cli", *args],
		cwd=ROOT, capture_output=True, text=True)


def test_a_lossy_import_exits_non_zero(tmp_path: Path) -> None:
	source = tmp_path / "m.proto"
	source.write_text('syntax = "proto2";\n'
	                  "message M { optional group G = 1 { optional int32 x = 1; } }\n", encoding="ascii")

	result = run("import-proto", str(source), "-o", str(tmp_path / "m.situ"))

	assert result.returncode == 1
	assert "group `G`" in result.stderr
	assert not (tmp_path / "m.situ").exists()


def test_accept_lossy_downgrades_to_warnings_and_still_compiles(
	tmp_path: Path,
) -> None:
	"""Section 26.13's third criterion, verbatim."""
	source = tmp_path / "m.proto"
	source.write_text('syntax = "proto2";\n'
	                  "message M {\n"
	                  "\toptional uint64 id = 1;\n"
	                  "\toptional group G = 2 { optional int32 x = 1; }\n"
	                  "}\n", encoding="ascii")
	out = tmp_path / "m.situ"

	result = run("import-proto", str(source), "-o", str(out), "--accept-lossy")

	assert result.returncode == 0
	assert "group `G`" in result.stderr		# still reported
	assert out.exists()

	# And the schema it wrote is one situ accepts.
	assert run("map", str(out)).returncode == 0


def test_a_proto_with_no_messages_is_refused(tmp_path: Path) -> None:
	source = tmp_path / "m.proto"
	source.write_text('syntax = "proto2";\npackage a.b;\n', encoding="ascii")

	result = run("import-proto", str(source), "-o", str(tmp_path / "m.situ"))
	assert result.returncode == 1
	assert "declares no messages" in result.stderr


# -- against protoc (26.13) -------------------------------------------------


@pytest.mark.skipif(PROTOC is None, reason="protoc not installed")
def test_the_imported_schema_agrees_with_what_protoc_emits(tmp_path: Path) -> None:
	"""The acceptance criterion: vectors generated by an independent encoder.

	A schema that agrees only with situ's own reading of protobuf has
	demonstrated nothing, which is the argument the phase 6 conformance gate
	made and it holds just as well here.
	"""
	source = tmp_path / "profile.proto"
	source.write_text(TRANSLATABLE, encoding="ascii")

	message = (tmp_path / "case.txt")
	message.write_text(
		"user_id: 4886718345\n"
		'username: "situ"\n'
		"score: 1.5\n"
		"delta: -7\n"
		"seen_at: 1700000000\n"
		'tags: "a"\n'
		'tags: "b"\n'
		"status: ACTIVE\n"
		'email: "x@y"\n', encoding="ascii")

	with message.open("rb") as handle:
		encoded = subprocess.run(
			[PROTOC or "protoc", "--encode=example.wire.Profile",
			 "-I", str(tmp_path), "profile.proto"],
			stdin=handle, capture_output=True, cwd=tmp_path)
	assert encoded.returncode == 0, encoded.stderr.decode()

	seen  = _walk(encoded.stdout)
	known = _known_from(translated(TRANSLATABLE))

	assert seen, "protoc produced no fields"
	for number, wire in seen:
		assert number in known, f"protoc emitted field {number}, the schema has no entry"
		assert known[number] == wire, (
			f"field {number}: protoc used wire type {wire}, the schema says "
			f"{known[number]}")


def _known_from(schema: str) -> dict[int, int]:
	"""The field-number-to-wire-type map the imported schema declares."""
	import re

	found = {}
	for number, wire in re.findall(
			r"(\d+)\s*:\s*\{\s*name\s*=\s*\w+,\s*wire\s*=\s*(\d)", schema):
		found[int(number)] = int(wire)
	return found


def _walk(data: bytes) -> list[tuple[int, int]]:
	"""Walk a protobuf message the way the runtime's TLV cursor does.

	Deliberately a re-implementation rather than a call into the generated
	code: what is being checked is that the *schema* describes these bytes, and
	borrowing situ's decoder to prove situ's description would be circular.
	"""
	found: list[tuple[int, int]] = []
	at = 0

	while at < len(data):
		tag, at = _varint(data, at)
		number, wire = tag >> 3, tag & 7
		found.append((number, wire))

		if wire == 0:
			_, at = _varint(data, at)
		elif wire == 1:
			at += 8
		elif wire == 2:
			length, at = _varint(data, at)
			at += length
		elif wire == 5:
			at += 4
		else:
			raise AssertionError(f"wire type {wire} is not translatable")

	return found


def _varint(data: bytes, at: int) -> tuple[int, int]:
	value = 0
	shift = 0
	while True:
		byte = data[at]
		at  += 1
		value |= (byte & 0x7F) << shift
		shift += 7
		if not byte & 0x80:
			return value, at


@pytest.mark.skipif(PROTOC is None, reason="protoc not installed")
def test_protoc_accepts_the_proto_this_file_imports(tmp_path: Path) -> None:
	"""Otherwise the fixture is testing the importer against a file that is not
	valid protobuf, and every other assertion here is worthless."""
	source = tmp_path / "profile.proto"
	source.write_text(TRANSLATABLE, encoding="ascii")

	result = subprocess.run(
		[PROTOC or "protoc", "-I", str(tmp_path), "--descriptor_set_out=/dev/null",
		 "profile.proto"],
		capture_output=True, cwd=tmp_path)
	assert result.returncode == 0, result.stderr.decode()


# -- the vectors the tree already keeps -------------------------------------


def test_the_committed_example_imports_to_the_same_shape() -> None:
	"""`example/protobuf/` was written by hand from `user.proto`.

	The importer should reach the same description. Not byte-identical -- the
	hand-written one carries commentary about the five causes of non-canonicity
	that no importer would produce -- but the same field numbers, wire types
	and policies, which is what decides whether the bytes parse.
	"""
	source = (ROOT / "example" / "protobuf" / "user.proto").read_text(
		encoding="ascii")
	generated = translated(source, "user.proto")
	committed = (ROOT / "example" / "protobuf" / "protobuf.situ").read_text(
		encoding="ascii")

	assert _known_from(generated) == _known_from(committed)
	for policy in ("unknown = preserve", "duplicate_tags = allowed",
	               "tag_decode     = { field = tag >> 3, wire = tag & 0x7 }"):
		assert policy in generated and policy in committed


# -- what the fidelity report was not reporting (26.186) --------------------


def test_a_type_this_file_cannot_resolve_is_a_loss() -> None:
	"""The translation's fallback for an unknown type is "a nested message:
	length-prefixed", and that is a guess.

	The same enum field reads `wire = 0, type = colour` when the enum is
	declared here and `wire = 2, type = u8` when it comes from an import --
	and the second is wrong, because a varint is not a length-delimited run.
	Both reported zero losses, which is what 19.2 says an importer must never
	do: "an importer that silently produces a plausible-looking schema is
	worse than no importer, because the user will trust it".
	"""
	here = imported('syntax = "proto2";\nenum Colour { RED = 0; }\n'
	            'message M { optional Colour c = 1; }')
	assert not here.losses, [held.construct for held in here.losses]

	elsewhere = imported('syntax = "proto2";\nimport "colour.proto";\n'
	                 'message M { optional Colour c = 1; }')
	losses = [held.construct for held in elsewhere.losses]
	assert 'field `c` of type `Colour`' in losses, losses

	# The control that matters: a message declared in this file is a genuine
	# nested message, the fallback is right for it, and it is not a loss.
	nested = imported('syntax = "proto2";\nmessage Inner { optional int32 x = 1; }\n'
	              'message M { optional Inner i = 1; }')
	assert not nested.losses, [held.construct for held in nested.losses]


def test_more_bytes_than_this_file_describes_is_said() -> None:
	"""`import` of a file nobody has and `extend` of a message no file
	declares are bytes left undescribed. `extensions` keeps numbers for
	others, whose items the region carries as unknown: a note."""
	for source, want in (
			('import "other.proto";\nmessage M { int32 a = 1; }',
			 'import "other.proto"'),
			('extend N { int32 b = 2; }\nmessage M { int32 a = 1; }',
			 "extend `N`")):
		losses = [held.construct for held in imported(source).losses]
		assert want in losses, f"{want} went unreported: {losses}"
	assert [held.construct for held in imported(
		"message M { extensions 100 to 199; int32 a = 1; }").notes] == [
			"extensions 100 to 199"]

	# And the two that genuinely have no wire meaning stay silent: `reserved`
	# forbids numbers nobody may use, and an `option` outside a field
	# configures a generator rather than an encoding.
	for source in ('message M { reserved 2, 15; int32 a = 1; }',
	               'message M { option (x) = true; int32 a = 1; }'):
		assert not imported(source).losses, source


# -- whole files (26.1953) --------------------------------------------------


SHARED = """syntax = "proto3";
package shared.kinds;
enum Colour { NONE = 0; RED = 1; }
message Point { sint32 x = 1; sint32 y = 2; }
message Never { Point p = 1; }
"""

WHOLE = """/* A header
   over lines. */
syntax = "proto2";
package example.whole;
import public "shared/kinds.proto";
option java_package = "org.example; { // not a comment }";

message Outer {
	message Inner { optional int32 a = 1; }
	enum Kind { option allow_alias = true; A = 0; B = 1; ALSO_B = 1;
		default = -2; register = 0x10; }
	optional Inner
		inner = 1 [deprecated = true,
			(custom) = { deep: "}" more: [1, 2] }];
	optional Kind kind = 2 [default = B];
	repeated int32 loose = 3;
	repeated sint64 tight = 4 [packed = true];
	repeated Kind kinds = 5 [packed=true];
	optional shared.kinds.Point at = 6;
	optional .shared.kinds.Colour colour = 7;
	map<uint32, Inner> inners = 8;
	optional Outer again = 9;
	optional string fields = 10 [default = "a, b; c"];
	repeated bytes validate = 11 [packed = false];
	oneof choice { fixed32 first = 12; Other.Inner second = 13; }
	optional int64 optional = 0x0E;
	reserved 20 to 30, 32; reserved "gone";
	extensions 100 to 199 [verification = UNVERIFIED];
}

message Other {
	message Inner { optional bool b = 1; }
	extend Outer { optional Inner added = 100; }
}
"""


def whole() -> proto.Imported:
	return proto.read(WHOLE, "whole.proto",
	                  {"shared/kinds.proto": SHARED}.get)


def test_a_whole_file_is_read_with_what_it_imports() -> None:
	found  = whole()
	assert not found.losses, [loss.construct for loss in found.losses]
	source = proto.translate(found, "whole.proto")
	schema = parse(Source("whole.situ", source))
	resolve(schema, solve(schema))
	# `again` is an `outer`, so the depth it may be read to is stated.
	outer = source[source.index("struct outer [limit = 100] {"):]
	outer = outer[:outer.index("};\n") if "};\n" in outer else outer.index("}\n\n")]
	for entry in (
			"1 : { name = inner, wire = 2, type = outer_inner }",
			"2 : { name = kind, wire = 0, type = outer_kind },\t// default B",
			"3 : { name = loose, wire = 0, type = pb_varint[] }",
			"4 : { name = tight, wire = 2, type = pb_zigzag[] },\t// packed",
			"5 : { name = kinds, wire = 2, type = pb_varint[] },"
			"\t// packed, each a `outer_kind`",
			"6 : { name = at_, wire = 2, type = point }",
			"7 : { name = colour, wire = 0, type = colour }",
			"8 : { name = inners, wire = 2, type = outer_inners_entry[] }",
			"9 : { name = again, wire = 2, type = outer }",
			'10 : { name = fields_, wire = 2, type = u8 },\t'
			'// default "a, b; c"',
			"11 : { name = validate_, wire = 2, type = u8[] }",
			"12 : { name = first, wire = 5, type = u32 }",
			"13 : { name = second, wire = 2, type = other_inner }",
			"14 : { name = optional, wire = 0, type = i64 }",
			"100 : { name = added, wire = 2, type = other_inner }"):
		assert entry in outer, f"{entry}\n{outer}"
	assert "\tdefault_ = -2," in source and "\tregister_ = 16," in source
	assert "// ALSO_B = 1, an alias of B" in source
	# What no message here holds is not brought along.
	assert "struct never" not in source


def test_a_repeated_number_is_packed_where_the_language_says() -> None:
	for syntax, option, packed in (
			('syntax = "proto2";', "", False),
			('syntax = "proto3";', "", True),
			('syntax = "proto3";', " [packed = false]", False),
			('edition = "2023";', "", True),
			('edition = "2023";',
			 " [features.repeated_field_encoding = EXPANDED]", False),
			('edition = "2023"; option features.repeated_field_encoding = '
			 'EXPANDED;', "", False)):
		found = imported(f"{syntax} message M {{ repeated int32 a = 1{option};"
		                 " repeated string s = 2; }")
		assert [held.packed for held in found.messages[0].fields] == [
			packed, False], (syntax, option)


def test_a_group_is_a_loss_and_its_fields_are_read() -> None:
	found = imported("message M { repeated group Old = 1 { optional int32 x"
	                 " = 1; } optional int32 after = 2; }")
	assert [loss.construct for loss in found.losses] == ["group `Old`"]
	assert [held.name for held in found.messages[0].fields] == ["old", "after"]
	delimited = imported('edition = "2023"; message N { int32 a = 1; } message '
	                     "M { N n = 1 [features.message_encoding = DELIMITED]; }")
	assert "encoded DELIMITED" in delimited.losses[0].construct


def test_what_does_not_read_is_refused_where_it_stops() -> None:
	"""It was passed over, and the field was missing from the schema."""
	for text, want in (("message M {\n optional int32 a 1;\n}", "m.proto:2: "
	                    "expected `=`, found `1`"),
	                   ("message M { int32 a = 1;", "expected more, found the "
	                    "end"),
	                   ("mesage M { }", "expected a declaration, found "
	                    "`mesage`")):
		with pytest.raises(proto.ProtoError, match = want):
			proto.read(text, "m.proto")


def test_the_command_finds_an_import_where_protoc_would(tmp_path: Path
		) -> None:
	(tmp_path / "elsewhere" / "shared").mkdir(parents = True)
	(tmp_path / "elsewhere" / "shared" / "kinds.proto").write_text(SHARED)
	(tmp_path / "whole.proto").write_text(WHOLE)
	out = tmp_path / "whole.situ"
	without = run("import-proto", str(tmp_path / "whole.proto"), "-o", str(out))
	assert without.returncode == 1 and "with `-I`" in without.stderr
	found = run("import-proto", str(tmp_path / "whole.proto"), "-o", str(out),
	            "-I", str(tmp_path / "elsewhere"))
	assert found.returncode == 0, found.stderr
	assert "struct point {" in out.read_text()


def descriptor(name: str, directory: Path) -> dict[str, dict[int, tuple[str, ...]]]:
	"""Each message of `name` and what it imports, as protoc describes it."""
	if not Path("/usr/include/google/protobuf/descriptor.proto").exists():
		pytest.skip("protoc's own files are not installed (libprotobuf-dev)")
	made = subprocess.run(
		[PROTOC or "protoc", f"-I{directory}", "-I/usr/include",
		 "--include_imports", "--descriptor_set_out=/dev/stdout", name],
		capture_output=True)
	assert made.returncode == 0, made.stderr.decode()
	text = subprocess.run(
		[PROTOC or "protoc", "-I/usr/include",
		 "--decode=google.protobuf.FileDescriptorSet",
		 "google/protobuf/descriptor.proto"],
		input=made.stdout, capture_output=True).stdout.decode()
	lines = iter(text.splitlines())

	def block() -> list[tuple[str, object]]:
		held: list[tuple[str, object]] = []
		for line in lines:
			line = line.strip()
			if line == "}":
				break
			if line.endswith("{"):
				held.append((line[:-1].strip(), block()))
			else:
				key, value = line.split(":", 1)
				held.append((key, value.strip().strip('"')))
		return held

	found: dict[str, dict[int, tuple[str, ...]]] = {}

	def message(prefix: str, node: list[tuple[str, object]],
			syntax: str) -> None:
		name = f"{prefix}.{dict(node)['name']}"
		found[name] = {}
		for key, value in node:
			assert isinstance(value, (str, list))
			if key == "nested_type":
				message(name, value, syntax)		# type: ignore[arg-type]
			if key != "field":
				continue
			one  = dict(value)				# type: ignore[arg-type]
			held = str(one["type"])[5:].lower()
			many = one["label"] == "LABEL_REPEATED"
			said = dict(one.get("options", [])).get("packed")
			able = held not in ("string", "bytes", "message", "group")
			packed = many and able and (
				said == "true" or said is None and syntax == "proto3")
			found[name][int(one["number"])] = (
				one["name"], one.get("type_name", held), str(many), str(packed))

	for _, each in block():
		file = dict(each)					# type: ignore[call-overload]
		for key, value in each:					# type: ignore[attr-defined]
			if key == "message_type":
				message(f".{file['package']}" if "package" in file else "",
				        value, file.get("syntax", "proto2"))
	return found


@pytest.mark.skipif(PROTOC is None, reason="protoc not installed")
@pytest.mark.parametrize("name", [
	"whole.proto", *(f"google/protobuf/{one}.proto" for one in (
		"any", "api", "descriptor", "struct", "type", "wrappers"))])
def test_every_field_is_what_protoc_says_it_is(name: str, tmp_path: Path
		) -> None:
	"""Names, numbers, types, and whether they repeat and are packed, beside
	protoc's own descriptor of the same file."""
	(tmp_path / "shared").mkdir()
	(tmp_path / "shared" / "kinds.proto").write_text(SHARED)
	valid = WHOLE.replace(" (custom) = { deep: \"}\" more: [1, 2] }", "") \
	             .replace("deprecated = true,\n\t\t\t(custom) = "
	                      "{ deep: \"}\" more: [1, 2] }", "deprecated = true") \
	             .replace(" [verification = UNVERIFIED]", "")
	assert "custom" not in valid
	(tmp_path / "whole.proto").write_text(valid)
	where = tmp_path if name == "whole.proto" else Path("/usr/include")
	if not (where / name).exists():
		pytest.skip("protoc's own files are not installed")

	def find(wanted: str) -> str | None:
		held = where / wanted
		return held.read_text() if held.exists() else None

	found = proto.read((where / name).read_text(), name, find)
	said  = descriptor(name, where)
	assert found.messages and not found.losses
	for held in found.messages:
		mine = {one.number: (one.name, one.target or one.proto_type,
		                     str(one.repeated), str(one.packed))
		        for one in held.fields if one.number < 100
		        or name != "whole.proto"}
		assert mine == said[held.whole], held.whole

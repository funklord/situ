"""A message that can hold itself is followed as deep as it says (26.1957).

A protobuf message may have a field of its own type, or of one that has a
field of it. 26.1956 looked into a message in a message and left these
alone: such a value nests as deep as the bytes say. `[limit]` or `[depth]`
on the structs that hold each other bounds it, as they bound a struct that
holds itself as a member.

The verdicts are worked by hand, and `protoc --decode` stops at the same
message as the `[limit = 100]` the importer writes.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import fourway
from situc import proto
from situc.diagnostics import SituError, Source
from situc.parser import parse
from situc.wellformed import check

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

GRAMMAR = """
		tag_type       = tag64,
		tag_decode     = { field = tag >> 3, wire = tag & 0x7 },
		tag_identity   = field,
		value_size     = switch (wire) {
			case 0: self_delimiting,
			case 2: prefixed(tag64),
			default: error,
		},
		duplicate_tags = allowed,
		unknown        = skip,
"""

SCHEMA = f"""target buffer;
endian little;
varint_type tag64 {{ encoding = leb128; max_bits = 64; }}
struct node [limit = 3] {{
	tlv items ({GRAMMAR}
		known = {{
			1 : {{ name = kid, wire = 2, type = node[] }},
			2 : {{ name = other, wire = 2, type = peer }},
		}},
	);
}}
struct peer [limit = 3] {{
	tlv items ({GRAMMAR}
		known = {{
			1 : {{ name = up, wire = 2, type = node }},
			3 : {{ name = low, wire = 2, type = leaf[] }},
		}},
	);
}}
struct leaf {{ u8 n; u8 body[n]; u8 kind [max = 3]; }}
struct strict [depth = 2] {{
	tlv items (
		tag_type       = u8,
		length_type    = u8,
		duplicate_tags = allowed,
		unknown        = skip,
		known          = {{ 1 : {{ name = kid, type = strict }} }},
	);
}}
struct top {{ u8 t; node n; }}
"""

#: The struct, what the message is, its bytes and `validate`'s answer: 0, 1
#: for bounds, 2 for a constraint or 9 for deeper than this build follows,
#: which is a walker's to decline.
CASES = [
	("node", "nothing", "", 0),
	("node", "two deep", "0a02 0a00", 0),
	("node", "three deep, the most", "0a04 0a02 0a00", 0),
	("node", "four deep", "0a06 0a04 0a02 0a00", 9),
	("node", "four deep, each other's", "1206 0a04 1202 0a00", 9),
	("node", "the second's cut in its tag", "0a01 12", 1),
	("node", "a leaf in the other", "1204 1a02 0003", 0),
	("node", "that leaf wrong", "1204 1a02 0004", 2),
	("node", "two beside each other, no deeper", "0a02 0a00 0a02 0a00", 0),
	("strict", "two deep", "0102 0100", 0),
	("strict", "three deep, past the format's own", "0104 0102 0100", 2),
	("strict", "a length past the one inside", "0102 0105", 1),
	("top", "three deep in a member", "00 0a04 0a02 0a00", 0),
	("top", "four deep in a member", "00 0a06 0a04 0a02 0a00", 9),
]

RECURSIVE = """syntax = "proto3";
message Node { int32 n = 1; repeated Node kid = 2; Other other = 3;
	map<string, Node> named = 4; }
message Other { Node back = 1; string s = 2; }
message Leaf { string s = 1; }
message Top { Node n = 1; Leaf l = 2; }
"""


def _packed(text: str) -> bytes:
	return bytes.fromhex(text.replace(" ", ""))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs the four toolchains")
def test_the_four_stop_where_it_says_and_the_walkers_with_them(
		tmp_path: Path) -> None:
	from test_walker_c import (c_verdict, packed_text, python_verdict,
	                           shape_named_text)
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	blob    = packed_text(SCHEMA)
	for struct, label, text, verdict in CASES:
		packet = _packed(text)
		shape  = shape_named_text(SCHEMA, struct)
		for name, argv in command.items():
			said = fourway.answers(argv, packet, tmp_path) \
				.split(f"-- {struct}\n")[1].split("\n-- ")[0]
			assert f"validate {verdict}" in said.splitlines(), \
				(struct, label, name, said)
		walked = "cannot-say" if verdict == 9 else str(verdict)
		assert python_verdict(blob, packet, shape) == walked, (struct, label)
		assert c_verdict(tmp_path, blob, packet, shape) == walked, \
			(struct, label)


@pytest.mark.skipif(shutil.which("pil") is None, reason="no PicoLisp")
def test_picolisp_stops_there_too(tmp_path: Path) -> None:
	from test_the_picolisp_reader_agrees_with_python import \
		_verdicts_as_python
	schema = tmp_path / "nested.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		struct: [_packed(text) for one, _, text, _ in CASES if one == struct]
		for struct in ("node", "strict")})


def test_the_importer_bounds_only_what_holds_itself() -> None:
	said = proto.translate(proto.read(RECURSIVE), "rec.proto")
	bounded = {line.split()[1] for line in said.splitlines()
	           if line.startswith("struct ") and "[limit = 100]" in line}
	assert bounded == {"node", "node_named_entry", "other"}


@pytest.mark.skipif(shutil.which("protoc") is None, reason="no protoc")
def test_protoc_stops_at_the_same_message(tmp_path: Path) -> None:
	path = tmp_path / "rec.proto"
	path.write_text(RECURSIVE, encoding="ascii")
	schema = tmp_path / "rec.situ"
	subprocess.run([sys.executable, "-m", "situc", "import-proto", str(path),
	                "-o", str(schema)], check=True, capture_output=True,
	               timeout=120)
	subprocess.run([sys.executable, "-m", "situc", "build", str(schema),
	                "--target", "python", "--out", str(tmp_path / "out")],
	               check=True, capture_output=True, timeout=120)
	program = (
		"import sys\n"
		"import rec\n"
		"held = sys.stdin.buffer.read()\n"
		"try:\n"
		"\trec.node.at(rec.Message(held), 0, len(held)).validate()\n"
		"except rec.DepthError:\n"
		"\tsys.exit(1)\n")
	runtime = HERE.parent.parent / "runtime" / "python"
	for deep, accepted in ((1, True), (100, True), (101, False)):
		packet = b""
		for _ in range(deep):
			size, left = b"", len(packet)
			while left > 127:
				size += bytes([left & 127 | 128])
				left >>= 7
			packet = b"\x12" + size + bytes([left]) + packet
		read = subprocess.run(
			[sys.executable, "-c", program], input=packet, timeout=60,
			capture_output=True, check=False,
			env={"PYTHONPATH": f"{tmp_path / 'out'}:{runtime}"})
		theirs = subprocess.run(
			["protoc", "--decode=Node", "rec.proto"], cwd=tmp_path,
			input=packet, capture_output=True, timeout=60, check=False)
		assert (read.returncode == 0) == accepted, (deep, read.stderr)
		assert (theirs.returncode == 0) == accepted, (deep, theirs.stderr)


HOLDS = """target buffer;
endian little;
struct a {first} {{ u8 n; tlv t (tag_type = u8, length_type = u8,
	known = {{ 1 : {{ name = x, type = b }} }}, unknown = skip); }}
struct b {second} {{ u8 k; {member} }}
"""
BACK = ("tlv t (tag_type = u8, length_type = u8,"
        " known = { 1 : { name = y, type = a } }, unknown = skip);")


@pytest.mark.parametrize("first, second, member, reason", [
	("[limit = 3]", "[limit = 4]", BACK, "state different bounds"),
	("[limit = 3]", "", BACK, "state different bounds"),
	("[limit = 3]", "[depth = 3]", BACK, "state different bounds"),
	("[limit = 3]", "", "a c;", "comes round to itself through a member"),
	("[limit = 3]", "", "u8 c;", "does not contain itself"),
])
def test_a_bound_that_is_not_one_is_refused(first: str, second: str,
		member: str, reason: str) -> None:
	text = HOLDS.format(first=first, second=second, member=member)
	with pytest.raises(SituError, match=reason):
		check(parse(Source("mixed.situ", text)))

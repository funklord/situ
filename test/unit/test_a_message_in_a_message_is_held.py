"""A `known` value of a struct of varying extent is held to it (26.1956).

26.1167 held a value to a struct of fixed size and left one of varying
extent alone, having no width to divide by: every message in a protobuf
message verified whatever its bytes were. Such a value is one struct over
the whole of it, and its own `validate` is asked.

The verdicts are worked by hand, and `protoc --decode` says the same of the
three that are cut short.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import fourway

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
struct outer {{
	tlv items ({GRAMMAR}
		known = {{
			1 : {{ name = mid, wire = 2, type = middle }},
			2 : {{ name = own, wire = 2, type = outer }},
		}},
	);
}}
struct middle {{
	tlv items ({GRAMMAR}
		known = {{ 3 : {{ name = low, wire = 2, type = leaf[] }} }},
	);
}}
struct leaf {{ u8 n; u8 body[n]; u8 kind [max = 3]; }}
"""

#: What it is, the message, and `validate`'s answer: 0, 1 for bounds or 2
#: for a constraint.
CASES = [
	("nothing", "", 0),
	("an empty message", "0a00", 0),
	("a leaf two messages down", "0a04 1a02 0003", 0),
	("that leaf's `kind` past its most", "0a04 1a02 0004", 2),
	("that leaf's run past its value", "0a05 1a03 020003", 1),
	("a leaf of no bytes", "0a02 1a00", 1),
	("a message ending in a tag", "0a01 08", 1),
	("a varint past the message it is in", "0a02 0880", 1),
	("a length past the message it is in", "0a02 1a03", 1),
	("a second message, wrong", "0a04 1a02 0003 0a04 1a02 0004", 2),
	("a second leaf, wrong", "0a08 1a02 0003 1a02 0009", 2),
	# On another wire it is not the value the entry names.
	("field 1 as a number", "0805", 0),
	# What holds itself would nest as deep as the bytes say, and is not
	# looked into.
	("a message holding itself, cut", "1201 ff", 0),
]


def _packed(text: str) -> bytes:
	return bytes.fromhex(text.replace(" ", ""))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs the four toolchains")
def test_the_four_and_both_walkers_look_into_it(tmp_path: Path) -> None:
	from test_walker_c import (c_verdict, packed_text, python_verdict,
	                           shape_named_text)
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	blob    = packed_text(SCHEMA)
	shape   = shape_named_text(SCHEMA, "outer")
	for label, text, verdict in CASES:
		packet = _packed(text)
		given  = {name: fourway.answers(argv, packet, tmp_path)
		          .split("-- outer\n")[1].split("\n-- ")[0]
		          for name, argv in command.items()}
		for name, said in given.items():
			assert f"validate {verdict}" in said.splitlines(), \
				(label, name, said)
		assert python_verdict(blob, packet, shape) == str(verdict), label
		assert c_verdict(tmp_path, blob, packet, shape) == str(verdict), \
			label


@pytest.mark.skipif(shutil.which("pil") is None, reason="no PicoLisp")
def test_picolisp_looks_into_it(tmp_path: Path) -> None:
	from test_the_picolisp_reader_agrees_with_python import \
		_verdicts_as_python
	schema = tmp_path / "nested.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	_verdicts_as_python(schema, tmp_path, {
		"outer": [_packed(text) for _, text, _ in CASES]})


@pytest.mark.skipif(shutil.which("protoc") is None, reason="no protoc")
def test_protoc_says_the_same(tmp_path: Path) -> None:
	"""Of the framing, which is all that protobuf states: a leaf is `bytes`
	to it."""
	(tmp_path / "m.proto").write_text(
		'syntax = "proto3";\n'
		"message outer { middle mid = 1; outer own = 2; }\n"
		"message middle { repeated bytes low = 3; }\n", encoding="ascii")
	for label, text, verdict in CASES:
		if "leaf" in label or "itself" in label or "wrong" in label:
			continue
		said = subprocess.run(
			["protoc", "--decode=outer", "m.proto"], cwd=tmp_path,
			input=_packed(text), capture_output=True, timeout=60, check=False)
		assert (said.returncode == 0) == (verdict == 0), (label, said.stderr)

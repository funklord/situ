"""What `import-ksy` read otherwise than Kaitai and said nothing of (26.1780).

Each spec below imported "with nothing lost" and gave another value, or
fewer bytes, than Kaitai does: a run of a magic read once, a type of an
imported spec reading the importing file's root, an import's bits in the
importing file's order. Three more gave the right bytes and a value Kaitai
does not: text ended by a terminator or padding inside its size, a value
instance under a condition, one typed by an enum. The first kind is held by
reading a message laid out by hand, the second by the report.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from situc.ksy import translate

ROOT = Path(__file__).resolve().parents[2]


def _verify(schema: str, vectors: str, tmp_path: Path) -> None:
	source, held = tmp_path / "one.situ", tmp_path / "one.vectors"
	source.write_text(schema, encoding="utf-8")
	held.write_text(vectors, encoding="ascii")
	checked = subprocess.run(
		[sys.executable, "-m", "situc", "verify", str(source), str(held)],
		capture_output=True, text=True, cwd=ROOT, timeout=120)
	assert checked.returncode == 0, schema + checked.stdout + checked.stderr


def _importing(spec: str, name: str, imported: str) -> tuple[str, list[str]]:
	def resolve(asked: str, base: Any) -> tuple[str, Any] | None:
		return (imported, base) if asked == name else None

	return translate(spec, "one.ksy", resolve)


PADDED = """meta: {id: padded, endian: le}
seq:
  - {id: count, type: u1}
  - id: zeros
    contents: [0]
    repeat: expr
    repeat-expr: count
  - {id: after, type: u2}
"""


def test_a_run_of_a_magic_is_every_one_of_them(tmp_path: Path) -> None:
	"""ICC pads a colour's name with a counted run of zero bytes; one
	preamble was written, and what follows read from the padding."""
	schema, lossy = translate(PADDED, "one.ksy")
	assert lossy == [], lossy
	_verify(schema, "padded  three  03 00 00 00 34 12\n\tafter_ = 0x1234\n",
	        tmp_path)


OUTER = """meta: {id: outer, endian: le, imports: [inner]}
seq:
  - {id: width, type: u1}
  - {id: held, type: inner}
"""

INNER = """meta: {id: inner, endian: le}
seq:
  - {id: width, type: u1}
  - {id: body, type: body}
types:
  body:
    seq:
      - {id: data, size: _root.width}
"""


def test_an_imported_type_s_root_is_its_own(tmp_path: Path) -> None:
	"""`_root` in what a spec imports is the import's top. Both have a
	`width`, and the importing file's was handed down: `mach_o` read a fat
	file's magic for its own."""
	schema, lossy = _importing(OUTER, "inner", INNER)
	assert lossy == [], lossy
	_verify(schema, "outer  two  01 02 aa bb\n\theld.body.data = aabb\n",
	        tmp_path)


def test_a_type_of_an_import_held_outside_it_is_said() -> None:
	"""`inner::body` with no `inner` around it has no root to read."""
	spec = OUTER.replace("type: inner}", "type: 'inner::body'}")
	_, lossy = _importing(spec, "inner", INNER)
	assert any("`_root.width` of the spec it is imported from" in one
	           for one in lossy), lossy


def test_an_import_s_bits_keep_kaitai_s_order(tmp_path: Path) -> None:
	"""An import saying nothing of its bits reads them high end first,
	whatever the importing file's order: said once, and since 26.1783 kept,
	by the struct's own `[bit_order]`."""
	outer = OUTER.replace("endian: le,", "endian: le, bit-endian: le,")
	inner = ("meta: {id: inner}\nseq:\n  - {id: high, type: b4}\n"
	         "  - {id: low, type: b4}\n")
	schema, lossy = _importing(outer, "inner", inner)
	assert lossy == [], lossy
	_verify(schema, "outer  two  01 a5\n\theld.high = 0xa\n"
	        "\theld.low = 5\n", tmp_path)


#: A member, and what the report says of it.
SAID = [
	("{id: x, type: strz, size: 8}", "ends at the first 0x00"),
	("{id: x, type: str, size: 8, terminator: 10}", "ends at the first 0x0a"),
	("{id: x, type: str, size: 8, pad-right: 32}", "drops each trailing 0x20"),
	("{id: x, type: strz, size-eos: true}", "ends at the first 0x00"),
	("{id: x, type: strz, size: 8, repeat: expr, repeat-expr: 2}",
	 "ends at the first 0x00"),
	("{id: x, type: strz, include: true}", "where Kaitai includes it"),
	("{id: x, type: strz, encoding: UTF-16LE}", "wider than a byte"),
	("{id: x, size: 4, enum: kind, type: {switch-on: n, cases: {1: u4}}}",
	 "without the enum `kind`"),
]


@pytest.mark.parametrize(("member", "said"), SAID)
def test_a_value_kaitai_shortens_or_names_is_said(member: str, said: str
                                                  ) -> None:
	spec = ("meta: {id: one, endian: le}\nseq:\n  - {id: n, type: u1}\n"
	        f"  - {member}\nenums:\n  kind: {{1: a}}\n")
	lossy = translate(spec, "one.ksy")[1]
	assert any(said in line for line in lossy), lossy


def test_a_value_under_a_condition_or_an_enum_is_said() -> None:
	spec = ("meta: {id: one, endian: le}\nseq:\n  - {id: n, type: u1}\n"
	        "instances:\n  half: {value: n / 2, if: n > 3}\n"
	        "  what: {value: n & 7, enum: kind}\n"
	        "enums:\n  kind: {1: a}\n")
	schema, lossy = translate(spec, "one.ksy")
	assert " half = " in schema and " what = " in schema, schema
	assert any("one.half: Kaitai reads it only `if n > 3`" in one
	           for one in lossy), lossy
	assert any("one.what: read as a number" in one for one in lossy), lossy

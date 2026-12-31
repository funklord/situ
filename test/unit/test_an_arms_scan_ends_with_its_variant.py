"""An arm's scan for its delimiter ends where its variant does (26.1900).

`variant b[n] switch (v) { default: u8 z[] until ";"; }` with an `n` that ends
before any `;` read `z` on to a `;` behind the variant, in the bytes of the
member after it, and `validate` accepted it. The size the variant states is
all an arm has (26.1573), so an arm with no delimiter inside it is refused as
a member with none in the frame is: CONSTRAINT. Each answer below is worked
out by hand from the bytes.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

import fourway
from every_schema import load_schema
from situc.layout import solve
from situc.resolve import resolve
from test_a_dissector_holds_a_value_to_its_check import shown_by_tshark
from test_a_generated_inflate import _module, _situc
from test_the_picolisp_reader_agrees_with_python import PIL, _verdicts_as_python
from test_walker_c import COMPILER, VERDICT, _build_driver, c_verdict, image_for, python_verdict

HEAD = """target buffer;
endian big;
struct rec { u8 k; u8 w[k]; }
"""

#: name -> what stands before the variant, its size, its arms.
SHAPES = {
	"plain":   ("", "n", 'case 1: u8 q; default: u8 z[] until ";";'),
	"several": ("", "n", 'case 1: u8 q; default: u8 z[] until ";" | ":";'),
	"quoted":  ("", "n", 'case 1: u8 q;'
	            ' default: u8 z[] until ";" [quoted = "\\""];'),
	"escaped": ("", "n", 'case 1: u8 q;'
	            ' default: u8 z[] until ";" [escape = "\\\\"];'),
	"trimmed": ("", "n", 'case 1: u8 q; default: u8 z[] until ";" [trim];'),
	"number":  ("", "n", 'case 1: u8 q; default: decimal u16 z until ";";'),
	"crlf":    ("", "n", 'case 1: u8 q; default: u8 z[] until "\\r\\n";'),
	"capped":  ("", "n", 'case 1: u8 q; default: u8 z[] until ";" max 2;'),
	"kept":    ("", "n", 'case 1: u8 q; default: u8 z[] before ";";'),
	"or_end":  ("", "n", 'case 1: u8 q; default: u8 z[] until ";" | end;'),
	"records": ("", "n", 'case 1: u8 q; default: rec z[] until ";";'),
	"moved":   ("u8 x[v]; ", "n", 'case 1: u8 q; default: u8 z[] until ";";'),
	"summed":  ("", "n + 1", 'case 1: u8 q; default: u8 z[] until ";";'),
	"written": ("", "3", 'case 1: u8 q[] until ";"; default: rec z[] until ";";'),
	"wider":   ("", "2", 'case 1: u32 q; case 2: u8 c[n]; default: u8 z[2];'),
	"behind":  ("u8 x[v]; ", "3", 'case 1: u8 q; default: rec z[] until ";";'),
}

#: shape, message, verdict: 0 clean, 1 outside the frame, 2 a constraint.
CASES = [
	# The three of the report: `A` and no `;`, nothing at all, `A` again.
	("plain",   "03 01 41 3b",          "2"),
	("plain",   "03 00 3b",             "2"),
	("plain",   "03 01 41 42 3b",       "2"),
	# A `;` that is the variant's last byte, and one with a byte behind it.
	("plain",   "03 02 41 3b 05",       "0"),
	("plain",   "03 03 41 3b 3b 05",    "0"),
	("plain",   "03 01 3b 05",          "0"),
	("several", "03 01 41 3a",          "2"),
	("several", "03 02 41 3a 05",       "0"),
	# A quote open to the variant's end hides the `;` in it.
	("quoted",  "03 03 22 41 3b 22 3b", "2"),
	("quoted",  "03 03 22 3b 22 3b",    "2"),
	("quoted",  "03 04 22 3b 22 3b 05", "0"),
	("escaped", "03 02 5c 3b 3b",       "2"),
	("escaped", "03 03 5c 3b 3b 05",    "0"),
	("trimmed", "03 02 20 41 3b",       "2"),
	("trimmed", "03 03 20 41 3b 05",    "0"),
	("number",  "03 02 31 32 3b",       "2"),
	("number",  "03 03 31 32 3b 05",    "0"),
	# The variant ends between the two bytes of the delimiter.
	("crlf",    "03 02 41 0d 0a",       "2"),
	("crlf",    "03 03 41 0d 0a 05",    "0"),
	("capped",  "03 01 41 3b",          "2"),
	("capped",  "03 02 41 3b 05",       "0"),
	# `before` asks for no delimiter, and `| end` is the variant's end.
	("kept",    "03 01 41 3b",          "0"),
	("kept",    "03 02 41 3b 05",       "0"),
	("or_end",  "03 01 41 3b",          "0"),
	("records", "03 02 01 41 3b",       "2"),
	("records", "03 03 01 41 3b 05",    "0"),
	("moved",   "02 01 61 62 41 3b",    "2"),
	("moved",   "02 02 61 62 41 3b 05", "0"),
	("summed",  "03 00 41 3b",          "2"),
	("summed",  "03 01 41 3b 05",       "0"),
	# A size the schema writes: a run that fills it has no `;`.
	("written", "01 00 41 42 43 3b",    "2"),
	("written", "01 00 41 42 3b 05",    "0"),
	("written", "03 00 02 41 42 3b",    "2"),
	("written", "03 00 01 41 3b 05",    "0"),
	# And an arm that takes more than such a size.
	("wider",   "01 00 01 02 03 04 05", "1"),
	("wider",   "02 03 01 02 03 04 05", "1"),
	("wider",   "02 02 01 02 05",       "0"),
	# A run behind bytes the message counts, and cut by the frame's end.
	("behind",  "02 00 61 62 01 41 42 3b", "2"),
	("behind",  "02 00 61 62 01 41 3b 05", "0"),
	("behind",  "02 00 61 62 01 41",       "1"),
]


def _schema(tmp_path: Path) -> Path:
	path = tmp_path / "unit.situ"
	path.write_text(HEAD + "".join(
		f"struct {name} {{ u8 v; u8 n; {front}variant b[{size}] switch (v)"
		f" {{ {arms} }} u8 e; }}\n"
		for name, (front, size, arms) in SHAPES.items())
		+ "struct outer { u8 h; moved one; u8 t; }\n", encoding="ascii")
	return path


def _cases() -> "list[tuple[str, bytes, str]]":
	"""The table, and `moved` in a struct that holds it a byte further on."""
	found = [(name, bytes.fromhex(data), want) for name, data, want in CASES]
	return found + [("outer", b"\0" + data + b"\0", want)
	                for name, data, want in found if name == "moved"]


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs all four toolchains")
def test_six_readers_look_no_further(tmp_path: Path) -> None:
	path    = _schema(tmp_path)
	parsed  = load_schema(path)
	order   = list(resolve(parsed, solve(parsed)).structs)
	blob    = image_for(path)
	drive   = _build_driver(tmp_path, blob, VERDICT)
	command = fourway.build(tmp_path, path)
	wrong   = []
	for name, data, want in _cases():
		shape = order.index(name)
		said  = {"walk.py": python_verdict(blob, data, shape),
		         "situ_walk.c": c_verdict(tmp_path, blob, data, shape, drive)}
		for one, argv in command.items():
			listed = fourway.answers(argv, data, tmp_path) \
				.split(f"-- {name}\n")[1].split("\n-- ")[0].splitlines()
			said[one] = next(line.split()[1] for line in listed
			                 if line.startswith("validate "))
		wrong += [f"{name} {data.hex()}: {one} says {got}, not {want}"
		          for one, got in said.items() if got != want]
	assert not wrong, "\n".join(wrong)


def test_an_accessor_ends_there_too(tmp_path: Path) -> None:
	"""A caller who did not validate first reads the variant's bytes and
	none behind it."""
	path = _schema(tmp_path)
	_situc(tmp_path, "build", "--target", "python", str(path))
	module = _module(tmp_path / "unit.py")
	for name, data, held, ended in (
			("plain", "03 01 41 42 3b", b"A", False),
			("plain", "03 00 3b", b"", False),
			("plain", "03 02 41 3b 05", b"A", True),
			("kept",  "03 01 41 3b", b"A", False),
			("or_end", "03 01 41 3b", b"A", False)):
		raw  = bytearray(bytes.fromhex(data))
		view = getattr(module, name).at(module.Message(raw), 0, len(raw))
		assert bytes(view.b_z) == held, (name, data)
		assert view.b_z_terminated is ended, (name, data)


@pytest.mark.skipif(PIL is None, reason="no PicoLisp")
def test_picolisp_looks_no_further(tmp_path: Path) -> None:
	cases: dict[str, list[bytes]] = {}
	for name, data, _ in _cases():
		if name in ("plain", "several", "crlf", "capped", "moved", "summed"):
			cases.setdefault(name, []).append(data)
	_verdicts_as_python(_schema(tmp_path), tmp_path, cases)


@pytest.mark.skipif(shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None,
                    reason="needs tshark and text2pcap")
def test_the_dissector_looks_no_further(tmp_path: Path) -> None:
	cases   = _cases()
	said, _ = shown_by_tshark(tmp_path, _schema(tmp_path).read_text(),
	                          [(name, data.hex(), want != "0")
	                           for name, data, want in cases])
	for (name, data, want), experts in zip(cases, said):
		if want == "0":
			assert not experts, (name, data.hex(), experts)
			continue
		if want == "1":
			assert experts, (name, data.hex())
			continue
		owner = "moved" if name == "outer" else name
		arm   = "q" if name == "written" and data[0] == 1 else "z"
		assert f"situ.{owner}.b.{arm}_terminated" in experts, \
			(name, data.hex(), experts)

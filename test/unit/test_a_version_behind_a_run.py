"""A version the data places: what `required` and an extent count by it.

`u8 n; u8 k[n]; u8 ver; u8 d [since = 2];` was measured with `d` in it
whatever `ver` said: a version-1 message was framed a byte long, and what
stood behind a nested one was read from the wrong place (26.1795). The plain
struct of what a version has is the oracle, as in
`test_a_message_older_than_a_run.py`."""

from __future__ import annotations

import random
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fourway						# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.pack import pack				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_a_message_older_than_a_run import (_framed_otherwise, _sections,	# noqa: E402
                                             _tagged)
from test_walker_c import (COMPILER, VERDICT, _build_driver, c_verdict,	# noqa: E402
                           python_verdict)
from walker.image import load				# noqa: E402

PREAMBLE = """target buffer;
endian big;
bit_order msb_first;
struct vs { u8 k [max = 9]; u8 e[k]; }
"""

#: The members every version has, and what the later ones bring.
SHAPES = {
	"one":    ("u8 n; u8 k[n]; u8 ver;", ((2, "u8 d"),)),
	"two":    ("u8 n; u8 k[n]; u8 ver;", ((2, "u8 d"), (3, "u16 e"))),
	"text":   ('u8 k[] until ";"; u8 ver;', ((2, "u16 d"),)),
	"wide":   ("u8 n; u8 k[n]; u16 ver;", ((2, "u8 d"), (2, "u8 e"))),
	"struct": ("vs k; u8 ver;", ((3, "u32 d"),)),
	"more":   ("u8 n; u8 k[n]; u8 ver; u8 m[n];", ((2, "u8 d"),)),
	"bounded": ("u8 n; u8 k[n]; u8 ver;", ((2, "u8 d [max = 9]"),)),
}
LAST = 3


def _declared(shape: str) -> str:
	lead, tail = SHAPES[shape]
	text = f"struct s_{shape} [version = ver] {{ {lead} " \
		+ " ".join(_tagged(since, decl) for since, decl in tail) + " }\n"
	for version in range(1, LAST + 1):
		text += f"struct p{version}_{shape} {{ {lead} " + " ".join(
			f"{decl};" for since, decl in tail if since <= version) + " }\n"
	for name in ("s", *(f"p{version}" for version in range(1, LAST + 1))):
		text += (f"struct {name}in_{shape} {{ {name}_{shape} one; u8 after; }}\n"
		         f"struct {name}of_{shape} {{ {name}_{shape} some[2];"
		         " u8 after; }\n")
	return text


def _messages() -> list[bytes]:
	draw  = random.Random(1795)
	found: dict[bytes, None] = {}
	for _ in range(60):
		whole = bytes([draw.choice([0, 1, 2, 3])]) + bytes(
			draw.choice([0, 0, 1, 1, 2, 2, 3, 59, 200])
			for _ in range(draw.randrange(14)))
		for one in (whole, whole[:len(whole) // 2], whole[:-1]):
			found[one] = None
	return list(found)


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs a C, a C++ and a Rust compiler")
def test_a_message_is_measured_by_the_version_behind_its_run(
		tmp_path: Path) -> None:
	text   = PREAMBLE + "".join(map(_declared, SHAPES))
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	parsed  = parse_text(text)
	raw     = pack(parsed, resolve(parsed, solve(parsed)), metadata=True)[0]
	image   = load(raw)
	at      = {image.struct_name(index): index
	           for index in range(len(image.structs))}
	drive   = _build_driver(tmp_path, b"", VERDICT)
	(tmp_path / "img").write_bytes(raw)

	wrong: list[str] = []
	framed: set[tuple[str, int]] = set()
	for message in _messages():
		said = {name: _sections(fourway.answers(argv, message, tmp_path))
		        for name, argv in command.items()}
		for shape in SHAPES:
			for one in ("s", "sin", "sof"):
				struct = f"{one}_{shape}"
				own    = said["python"][struct]
				wrong += [f"{struct} {message.hex()} {name}:"
				          f" {said[name][struct]}, python: {own}"
				          for name in ("c", "cpp", "rust")
				          if said[name][struct] != own]
				fine = own.get("validate") == "validate 0"
				for walker, verdict in (
						("walker", python_verdict(raw, message, at[struct])),
						("C walker", c_verdict(tmp_path, raw, message,
						                       at[struct], drive=drive))):
					if (verdict == "0") != fine:
						wrong.append(f"{struct} {message.hex()} {walker}:"
						             f" {verdict}, python: {own}")
			# The field is where it is in every version, so the plain
			# struct of the first says which this message is.
			first   = said["python"][f"p1_{shape}"]
			if "ver" not in first:
				continue		# shorter than any version's
			version = min(max(int(first["ver"].split()[1]), 1), LAST)
			own     = said["python"][f"s_{shape}"]
			plain   = said["python"][f"p{version}_{shape}"]
			# A frame below the struct's least is not acquired, nor judged.
			taken, whole = (one.get("validate") == "validate 0"
			                for one in (own, plain))
			if taken != whole:
				wrong.append(f"{shape} {message.hex()}: taken {taken}, and"
				             f" version {version} {whole}")
			wrong += [f"{shape} {message.hex()}: {one}"
			          for one in _framed_otherwise(own, plain)]
			if taken:
				framed.add((shape, version))
	assert not wrong, "\n".join(wrong[:20])
	assert {shape for shape, version in framed if version == 1} == set(SHAPES)
	assert {shape for shape, version in framed if version > 1} == set(SHAPES)


def test_the_dissector_and_picolisp_measure_by_it_too(tmp_path: Path) -> None:
	"""A nested one of version 1, 2 and 3 and what stands behind it. The
	dissector's extent took the newest version's bytes for each, and called
	the message cut short."""
	from test_a_dissector_holds_a_value_to_its_check import shown_by_tshark
	from test_the_picolisp_reader_agrees_with_python import _reads_as_python

	text     = PREAMBLE + _declared("two")
	messages = [bytes.fromhex(one)
	            for one in ("01aa0107", "01aa020907", "000309010207")]
	schema   = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	schema.with_suffix(".vectors").write_text("".join(
		f"sin_two v{index} {' '.join(f'{byte:02X}' for byte in one)}\n"
		for index, one in enumerate(messages)), encoding="ascii")
	if shutil.which("pil"):
		assert "(de situ_s_two:extent " in _reads_as_python(schema, tmp_path)
	if shutil.which("tshark"):
		said, _ = shown_by_tshark(tmp_path, text, [
			("sin_two", one.hex(), None) for one in (
				*messages, bytes.fromhex("0003090102"))])
		assert [bool(one) for one in said] == [False] * 3 + [True]

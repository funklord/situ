"""A variant that states its size frames its arm, and every reader says so.

Reported by openmlx4 (2026-11-19) from NVIDIA's MFA MAP section: one
record's `nimages` raised by one was accepted inside the section and refused
as a bare record. Two faults, in all six readers:

- **A run in such an arm was walked to the end of the FRAME, not the
  variant**, and an element reaching past the variant was dropped from the
  walk rather than refused -- the run has no accessors in an arm, so the
  `_fits` check a top-level run gets was never asked. So `sized` over
  `03 05 AA BB` validated, and so did `03 00 02 AA BB`, whose second record
  read the byte after the variant as its own. The four backends and the
  Python walker agreed on the first; the walkers agreed on the second; every
  one of them was wrong, which is why the verdicts below are computed by
  hand and not by comparing readers.
- **`[remaining]` in such an arm was refused** whenever a member came
  after the variant, though the arm's frame is the variant (26.1110).
- **A variant whose only arm is `default`** -- the one way to frame a single
  struct by a length the message carries -- got no arm accessor in any
  backend, while `validate` called one: the generated C did not compile and
  `verify` died on an AttributeError.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from situc import pack as packer
from situc.cli import main
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from test_walker_c import (COMPILER, WIDTHS, _build_driver, _run_driver,
                           c_verdict, image_for, python_verdict, shape_named)
from walker import report
from walker.image import load

SCHEMA = """target buffer;
endian big;

struct rec { u8 n; u8 d[n]; }
struct sized {
	u8 len;
	variant body[len] switch (len) { default: rec r[remaining]; }
}
struct sized_plain {
	u8 len;
	u8 kind [max = 0];
	variant body[len] switch (kind) { case 0: rec r[remaining]; default: error; }
}
struct one {
	u8 len;
	variant body[len] switch (len) { default: rec r; }
}
struct tailed {
	u8 len;
	variant body[len] switch (len) { default: rec r[remaining]; }
	u8 t [must_eq = 0x7e];
}
"""

#: (struct, bytes, refused?), each worked by hand. `len` frames the body;
#: a `rec` is its count byte and that many bytes.
CASES = [
	("sized", "03 02 aa bb", False),		# one rec, exactly the body
	("sized", "03 05 aa bb", True),			# rec wants 6, body is 3
	("sized", "03 00 02 aa bb", True),		# 2nd rec reaches the bb after it
	("sized_plain", "03 00 02 aa bb", False),
	("sized_plain", "03 00 05 aa bb", True),
	("one", "03 02 aa bb", False),
	("one", "03 05 aa bb", True),
	# A member after the variant: the arm's `[remaining]` ends with the
	# variant, which `layout` refused to accept until 26.1110.
	("tailed", "03 02 aa bb 7e", False),
	("tailed", "04 00 01 aa 00 7e", False),	# three recs, the last empty
	("tailed", "03 05 aa bb 7e", True),		# rec wants 6 of the body's 3
	("tailed", "03 02 aa bb 7f", True),		# the tail's own check
]


@pytest.fixture(scope="module")
def schema(tmp_path_factory: pytest.TempPathFactory) -> Path:
	path = tmp_path_factory.mktemp("sized") / "sized.situ"
	path.write_text(SCHEMA, encoding="ascii")
	return path


def test_verify_refuses_an_element_past_the_variant(schema: Path,
		tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
	vectors = tmp_path / "v.vectors"
	vectors.write_text("".join(f"{name} case{at} {data}\n"
	                           for at, (name, data, _) in enumerate(CASES)),
	                   encoding="ascii")

	main(["verify", str(schema), str(vectors)])
	out = capsys.readouterr().out
	assert "failed while checking" not in out, out
	for at, (name, _, refused) in enumerate(CASES):
		assert (f"{name} `case{at}` does not conform" in out) is refused, out


def test_four_backends_refuse_by_hand_computed_truth(schema: Path,
		tmp_path: Path) -> None:
	command = fourway.build(tmp_path, schema)
	for name, data, refused in CASES:
		for backend, run in command.items():
			said = fourway.answers(run, bytes.fromhex(data), tmp_path)
			current = None
			verdict = None
			for line in said.splitlines():
				if line.startswith("-- "):
					current = line[3:].split()[0]
				elif current == name and line.startswith("validate "):
					verdict = line.split()[1]
			assert verdict is not None, (backend, name, said)
			assert (verdict != "0") is refused, (backend, name, data, verdict)


def test_both_walkers_refuse_by_hand_computed_truth(schema: Path,
		tmp_path: Path) -> None:
	blob = image_for(schema)
	for name, data, refused in CASES:
		shape   = shape_named(schema, name)
		message = bytes.fromhex(data)
		c_said  = c_verdict(tmp_path, blob, message, shape)
		py_said = python_verdict(blob, message, shape)
		assert c_said == py_said, (name, data, c_said, py_said)
		assert (py_said != "0") is refused, (name, data, py_said)



#: What the arm's accessor hands out, by hand: the variant is four bytes and
#: four more stand behind it. Six readers read on through those (26.1425),
#: every verdict above being right, since a verdict reads no arm's bytes.
WINDOW = """target buffer;
endian big;
struct octets { u8 k; u8 n; variant v[n] switch (k) {
	case 1: u8 p[remaining]; default: u8 q; } u32 z; }
struct words { u8 k; u8 n; variant v[n] switch (k) {
	case 1: u16 p[remaining]; default: u8 q; } u32 z; }
struct halves { u8 k; u8 n; variant v[n] switch (k) {
	case 1: u16 p[remaining / 2]; default: u8 q; } u32 z; }
struct moved { u8 c; u8 g[c]; u8 k; u8 n; variant v[n] switch (k) {
	case 1: u8 p[remaining]; default: u8 q; } u32 z; }
"""
READS = [
	("octets", "01 04 01020304 0a0b0c0d", "v_p ok=1 len=4", 32),
	("octets", "01 00 0a0b0c0d", "v_p ok=1 len=0", 0),
	("words", "01 04 01020304 0a0b0c0d", "v_p ok=1 count=2 [0]=258", 32),
	("halves", "01 04 01020304 0a0b0c0d", "v_p ok=1 count=2 [0]=258", 32),
	("moved", "01 ff 01 04 01020304 0a0b0c0d", "v_p ok=1 len=4", 32),
]


def test_the_arm_reads_no_further(tmp_path: Path) -> None:
	path = tmp_path / "window.situ"
	path.write_text(WINDOW, encoding="ascii")
	command = fourway.build(tmp_path, path)
	parsed  = parse_text(WINDOW)
	image   = load(packer.pack(parsed, resolve(parsed, solve(parsed)),
	                           metadata=True)[0])
	for name, data, said, _ in READS:
		raw = bytes.fromhex(data)
		heard = {one: fourway.answers(run, raw, tmp_path)
		         for one, run in command.items()}
		heard["walker"] = report.listing(image, raw)
		for reader, text in heard.items():
			part = text.split(f"-- {name}\n", 1)[1].split("\n-- ", 1)[0]
			assert said in part.splitlines(), (reader, name, data, part)


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_the_c_walker_measures_it_so(tmp_path: Path) -> None:
	path = tmp_path / "window.situ"
	path.write_text(WINDOW, encoding="ascii")
	blob  = image_for(path)
	image = load(blob)
	for name, data, _, bits in READS:
		shape = shape_named(path, name)
		own   = image.members(image.structs[shape])
		arm   = next(arms[0][1] for variant, (_, arms) in image.arms.items()
		             if variant in own)
		drive = _build_driver(tmp_path, blob, WIDTHS.replace(
			"first + i", f"{arm}u"))
		said  = _run_driver(drive, tmp_path, bytes.fromhex(data), shape,
		                    by_line=True)
		assert set(said) == {str(bits // 8)}, (name, said)

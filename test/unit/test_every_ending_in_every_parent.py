"""Each way a struct can end, inside each thing that can hold it.

Six readers and one question: does the frame hold this member. Over random
short frames the sweep found, in an evening (26.1374, 26.1376):

- a counted run of structs ending in `[remaining]` whose C++ header did not
  compile, and whose count no `validate` held to the frame;
- the same run to `[remaining]`, which C alone counted;
- a struct placed by `at` with a run cut short, whole to C and the walkers
  and refused by the other three;
- a trailing run of records the frame cuts, refused by the four and accepted
  by both walkers, and by Python's one-pass check; a run of varints, by C's.

One schema holds them all, because the build is what costs.
"""
from __future__ import annotations

import random
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from situc import pack as packer				# noqa: E402
from situc.diagnostics import SituError			# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from test_walker_c import COMPILER, c_verdict, python_verdict	# noqa: E402
from walker import report					# noqa: E402
from walker.image import load					# noqa: E402

HEAD = """target buffer;
endian little;
struct none { }
struct pair { u8 x; u8 y; }
struct vary { u8 m; u8 e[m]; }
varint_type number { encoding = leb128; max_bits = 32; }
"""

ENDINGS = {
	"rest":    "{ u8 t; u16 u; u8 d[remaining]; }",
	"late":    "{ u8 n; u8 d[n]; u8 t; u8 e[remaining]; }",
	"records": "{ u8 t; u16 w; vary p[remaining]; }",
	"armed":   "{ u8 k; variant v switch (k) { case 1: u8 a[remaining];"
	           " case 2: pair p; default: none n; } }",
	"scanned": "{ u8 t; u8 d[] until \"\\0\"; u8 z[remaining]; }",
	"counted": "{ u8 n; vary p[n]; u8 t; }",
	"numbers": "{ u8 n; number m[remaining]; }",
}

PARENTS = {
	"first":    "{ X held; }",
	"after":    "{ u8 c; u8 pre[c]; X held; }",
	"two":      "{ u8 c; u8 pre[c]; X held; u8 last; }",
	"arm":      "{ u8 c; variant v switch (c)"
	            " { case 1: X held; default: pair o; } }",
	"placed":   "{ u8 c; X held at c; }",
	"run":      "{ u8 c; X held[c]; u8 last; }",
	"literal":  "{ u8 c; X held[2]; }",
	"to_end":   "{ u8 c; X held[remaining]; }",
	"arm_run":  "{ u8 c; variant v switch (c)"
	            " { case 1: X held[remaining]; default: pair o; } }",
	"arm_count": "{ u8 c; u8 k; variant v switch (c)"
	             " { case 1: X held[k]; default: pair o; } }",
}


#: An ending whose struct takes the rest of the frame, with bytes declared
#: after it or a second of it declared: every reader refused every message,
#: and the schema is refused now (26.1455).
NO_MESSAGE = {(parent, ending) for parent in ("two", "literal")
              for ending in ("rest", "late", "records", "scanned", "numbers")}


def _shape(parent: str, ending: str) -> str:
	shape = PARENTS[parent].replace("X ", ending + " ")
	return f"struct {parent}_{ending} {shape}\n"


def _schema() -> str:
	made = HEAD
	for ending, body in ENDINGS.items():
		made += f"struct {ending} {body}\n"
		made += "".join(_shape(parent, ending) for parent in PARENTS
		                if (parent, ending) not in NO_MESSAGE)
	return made


@pytest.mark.parametrize("parent", sorted(PARENTS))
@pytest.mark.parametrize("ending", sorted(ENDINGS))
def test_what_no_message_satisfies_is_refused(parent: str,
		ending: str) -> None:
	text = HEAD + f"struct {ending} {ENDINGS[ending]}\n" \
		+ _shape(parent, ending)
	if (parent, ending) not in NO_MESSAGE:
		solve(parse_text(text))
		return
	with pytest.raises(SituError) as caught:
		solve(parse_text(text))
	assert "26.1455" in caught.value.diagnostic.render()


def _messages(per_length: int = 4) -> list[bytes]:
	"""Short, and of the bytes that choose arms, count and terminate."""
	rng = random.Random(20261210)
	return [bytes(rng.choice((0, 1, 1, 2, 3, 4, 5, 0x80, 0xFF))
	              for _ in range(length))
	        for length in range(1, 13) for _ in range(per_length)]


def _lines(said: str) -> dict[tuple[str, str], str]:
	found, where = {}, ""
	for line in re.split(r"(?m)^-- write ", said)[0].splitlines():
		if line.startswith("-- "):
			where = line[3:]
		elif " " in line:
			found[(where, line.split(" ", 1)[0])] = line
	return found


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_six_readers_say_the_same_of_every_one(tmp_path: Path) -> None:
	schema = tmp_path / "endings.situ"
	schema.write_text(_schema(), encoding="ascii")
	command = fourway.build(tmp_path, schema)
	parsed  = parse_text(_schema())
	image   = load(packer.pack(parsed, resolve(parsed, solve(parsed)),
	                           metadata=True)[0])
	runtime = fourway.RUNTIME / "c"
	guarded = [str(tmp_path / "guarded")]
	built   = subprocess.run(
		["cc", "-g", "-O1", "-fsanitize=address,undefined",
		 "-fno-sanitize-recover=all", f"-I{runtime}", f"-I{tmp_path}",
		 *(str(tmp_path / one) for one in
		   ("c_driver.c", "unit.c", "unit_derived.c")),
		 str(runtime / "situ.c"), "-o", guarded[0]],
		capture_output=True, text=True)

	compared = 0
	for raw in _messages():
		said = fourway.answers(command["c"], raw, tmp_path)
		for name, argv in command.items():
			assert fourway.answers(argv, raw, tmp_path) == said, \
				(name, raw.hex())
		# The same driver, held to its buffer.
		if built.returncode == 0:
			assert fourway.answers(guarded, raw, tmp_path) == said
		four   = _lines(said)
		walked = _lines(report.listing(image, raw))
		for key in four.keys() & walked.keys():
			assert walked[key] == four[key], (key, raw.hex())
			compared += 1
	assert compared > 5000, compared


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("name, sent, accepted", (
	# `t`, a `u16`, and a record of two bytes: whole, then cut.
	("first_records", "010101" "020a0b", True),
	("first_records", "010101" "020a",   False),
	# Two elements declared, the first taking the rest.
	("run_rest",      "02" "0101010a",   False),
	("to_end_rest",   "02" "0101010a",   True),
	("to_end_rest",   "02" "0101",       False),
))
def test_both_walkers_by_hand(tmp_path: Path, name: str, sent: str,
		accepted: bool) -> None:
	parsed   = parse_text(_schema())
	resolved = resolve(parsed, solve(parsed))
	blob     = packer.pack(parsed, resolved)[0]
	shape    = list(resolved.structs).index(name)
	raw      = bytes.fromhex(sent)
	said     = c_verdict(tmp_path, blob, raw, shape)
	assert said == python_verdict(blob, raw, shape), (name, sent)
	assert (said == "0") is accepted, (name, sent, said)


@pytest.mark.skipif(shutil.which("c++") is None, reason="no C++ compiler")
def test_the_frame_layer_calls_what_is_there(tmp_path: Path) -> None:
	"""`frameable` did not ask a COUNTED run's element, so the reader for one
	called a `required` that all four backends decline (26.1377)."""
	schema = tmp_path / "endings.situ"
	schema.write_text(_schema(), encoding="ascii")
	for extra in ([], ["--layer", "frame"]):
		for target in ("c", "cpp"):
			done = subprocess.run(
				[sys.executable, str(ROOT / "bin" / "situc"), "build",
				 "--target", target, *extra, "--out", str(tmp_path),
				 str(schema)], capture_output=True, text=True)
			assert done.returncode == 0, done.stderr
	runtime = fourway.RUNTIME
	for compiler, header in ((["cc", "-std=c11"], "endings_frame.h"),
	                         (["c++", "-std=c++17"], "endings_frame.hpp")):
		unit = tmp_path / ("use" + (".c" if "cc" in compiler else ".cpp"))
		unit.write_text(f'#include "{header}"\nint main(void)'
		                " { return 0; }\n", encoding="ascii")
		made = subprocess.run(
			[*compiler, "-Wall", "-Wextra", "-Werror", "-fsyntax-only",
			 f"-I{tmp_path}", f"-I{runtime / 'c'}", f"-I{runtime / 'cpp'}",
			 str(unit)], capture_output=True, text=True)
		assert made.returncode == 0, made.stderr[:800]

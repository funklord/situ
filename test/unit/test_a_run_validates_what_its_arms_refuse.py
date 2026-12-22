"""A run of structs whose only refusal is inside an arm is validated (26.1602).

C++, Rust and Python decide whether a run's elements are walked by asking
whether the element's `check` can refuse, and read that from its lines. The
line an arm refuses by -- Python's `_arm_x_r.validate()`, C++'s `return
inner;`, Rust's `Ok(arm) => arm.validate()?,` -- matched no pattern, so an
element whose constraints were all behind a variant was never walked: a
value over its `[max]` passed in three languages and was refused by C and
both walkers. Each case is a verdict only one reading gives.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest						# noqa: E402

import fourway						# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_walker_c import (VERDICT, _build_driver, c_verdict,	# noqa: E402
                           image_for, python_verdict)

#: A constraint in the arm's own struct.
PLAIN = """target buffer;
endian big;
struct ref   { u8 off [max = 9]; }
struct entry { u8 kind; variant x switch (kind) { case 7: ref r; default: u8 i; } }
struct head  { u8 magic; u8 n; entry e[n]; }
"""

#: One placed by `at` from a struct further up, behind an arm chosen by the
#: entry's own kind or by a parameter the entry computes: TIFF's values.
PLACED = """target buffer;
endian big;
struct val   { u8 v [max = 9]; }
struct ref   { u8 off; val far at off from head; }
struct pick  { parameter u8 far [stream]; variant w switch (far) { case 1: ref r; default: u8 inline; } }
struct entry { u8 kind; variant x switch (kind) { case 7: ref r; default: pick(far = kind > 1) p; } }
struct dir   { u8 n; entry e[n]; }
struct head  { u8 magic; dir d; }
struct link  { u8 pad[3]; head h; }
"""

#: An arm placed by `at` and chosen by a parameter: C passed the parameter
#: twice and its header did not compile, and Rust called a `validate_in` the
#: arm's plain struct has not (26.1607).
LOCATED = """target buffer;
endian big;
struct val  { u8 v [max = 9]; }
struct pick { parameter u8 far [stream]; variant w switch (far) { case 1: val out at 3; default: u8 here; } }
struct head { u8 k; pick(far = k > 1) p; }
"""

#: schema, struct, message, verdict.
CASES = [
	(PLAIN, "head", "aa010705", "0"),
	(PLAIN, "head", "aa01070a", "2"),	# 10 is over the arm's max
	(PLAIN, "head", "aa01080a", "0"),	# another arm: nothing to refuse
	(PLACED, "link", "505050aa01070405", "0"),
	(PLACED, "link", "505050aa0107040a", "2"),
	(PLACED, "link", "505050aa01070605", "1"),	# placed past the end
	(PLACED, "link", "505050aa0102040a", "2"),	# through the parameter
	(PLACED, "link", "505050aa0101ee05", "0"),	# inline: nothing placed
	(PLACED, "head", "aa01070005", "2"),	# at 0 is the header's 0xAA
	(LOCATED, "head", "0205ee05", "0"),
	(LOCATED, "head", "0205ee0a", "2"),	# 10, placed at 3, over the max
	(LOCATED, "head", "01ee", "0"),		# the other arm
	(LOCATED, "head", "0205", "1"),		# placed past the end
]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("text", [PLAIN, PLACED, LOCATED],
                         ids=["plain", "placed", "located"])
def test_six_readers_refuse_inside_an_arm_of_a_run(tmp_path: Path,
		text: str) -> None:
	schema = tmp_path / "arm.situ"
	schema.write_text(text)
	parsed = parse_text(text)
	shapes = list(resolve(parsed, solve(parsed)).structs)
	image  = image_for(schema)
	walker = _build_driver(tmp_path, image, VERDICT)
	four   = fourway.build(tmp_path, schema)
	for _, struct, hexed, verdict in (case for case in CASES
	                                  if case[0] == text):
		message = bytes.fromhex(hexed)
		at   = shapes.index(struct)
		said = {"walk.py": python_verdict(image, message, at),
		        "situ_walk.c": c_verdict(tmp_path, image, message, at, walker)}
		for language, command in four.items():
			part = fourway.answers(command, message, tmp_path) \
				.split(f"-- {struct}\n")[1].split("\n-- ")[0]
			said[language] = next(line.split()[1] for line in part.splitlines()
			                      if line.startswith("validate "))
		assert said == dict.fromkeys(said, verdict), (struct, hexed, said)

"""A bare `default: opaque;` is as long as what is left, as `default: u8
rest[remaining];` is (26.1593).

Its struct was measured by no backend, so a run of it had no accessor, one
that ends at a delimiter did not compile, and `validate` said OK of sixty-five
elements where three bytes were: the check was a comment. The verdicts are
counted from the schema: `k` picks one byte, two, or the rest.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest						# noqa: E402

import fourway						# noqa: E402
from situc.diagnostics import SituError, Source		# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.parser import parse				# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_walker_c import (VERDICT, _build_driver, c_verdict,	# noqa: E402
                           image_for, python_verdict)

SCHEMA = """target buffer;
endian big;
struct el { parameter u8 k [stream]; variant v switch (k) {
	case 1: u8 one; case 2: u16 two; default: opaque; } }
struct counted { u8 k; u8 n; el(k = k) r[n]; }
struct ended   { u8 k; el(k = k) r[] until ";"; u8 z; }
"""

OK, BOUNDS, CONSTRAINT = "0", "1", "2"

CASES = [
	("counted", b"\x01\x03abc", OK),
	("counted", b"\x01\x41abc", BOUNDS),
	("counted", b"\x02\x02abc", BOUNDS),
	("counted", b"\x09\x01abc", OK),
	("counted", b"\x09\x02abc", BOUNDS),	# the first took all there was
	("counted", b"\x09\x00abc", OK),
	("ended", b"\x01ab;z", OK),
	("ended", b"\x01abz", CONSTRAINT),
	("ended", b"\x09ab;z", CONSTRAINT),	# the rest holds the delimiter
]


def test_a_run_of_it_is_held_to_the_frame(tmp_path: Path) -> None:
	if not all(map(shutil.which, ("cc", "c++", "rustc"))):
		pytest.skip("needs a C, a C++ and a Rust compiler")
	schema = tmp_path / "bare.situ"
	schema.write_text(SCHEMA)
	parsed = parse(Source(str(schema), SCHEMA))
	shapes = list(resolve(parsed, solve(parsed)).structs)
	image  = image_for(schema)
	walker = _build_driver(tmp_path, image, VERDICT)
	four   = fourway.build(tmp_path, schema)
	wrong  = []
	for struct, message, verdict in CASES:
		at   = shapes.index(struct)
		said = {"walk.py": python_verdict(image, message, at),
		        "situ_walk.c": c_verdict(tmp_path, image, message, at, walker)}
		for language, command in four.items():
			part = fourway.answers(command, message, tmp_path) \
				.split(f"-- {struct}\n")[1].split("\n-- ")[0]
			said[language] = next(line.split()[1] for line in part.splitlines()
			                      if line.startswith("validate "))
		if said != dict.fromkeys(said, verdict):
			wrong.append((struct, message.hex(), verdict, said))
	assert not wrong


@pytest.mark.parametrize("run", ("r[n]", 'r[] until ";"', "r[2]"))
def test_a_run_nobody_measures_is_refused(run: str) -> None:
	"""An arm that pads from a run-time offset has no length in any backend,
	and `validate` said OK of a run of them without looking (26.1594). In a
	struct by itself it stands."""
	def ask(member: str) -> None:
		parsed = parse(Source("pad.situ", "target buffer;\nendian big;\n"
			"struct el { u8 k; u8 n; u8 b[n]; variant v switch (k) {\n"
			"	case 1: pad_to(4); default: error; } }\n"
			f"struct w {{ u8 n; {member} }}\n"))
		resolve(parsed, solve(parsed))
	ask("")
	with pytest.raises(SituError, match = "whose length nothing can work out"):
		ask(f"el {run};")

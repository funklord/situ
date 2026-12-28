"""Generated C hands each argument in the place the function declares it
(26.1854).

A struct that takes a `parameter` has getters of `(view, arg_k, index)`. The
check of an enum's run and the edit layer's copy of a run called them as
`(view, i, arg_k)`: two integers in each other's place, which no compiler
says, and element `k` of `i` was read. No schema of the corpus has such a run,
so every call of one that has each kind of run is held to its declaration.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest						# noqa: E402

from situc.cli import main				# noqa: E402

SCHEMA = """target buffer;
endian big;
bit_order msb_first;
enum kind : u8 { one = 1, two = 2 }
enum wide : u16 { low = 1, high = 0x0102 }
struct pair { u8 a [max = 9]; u16 b; }
struct part { u8 n; u8 d[n]; }
struct counted {
	parameter u8 k [stream];
	kind e[k]; wide w[k]; u16 d[k]; i24 s[k]; bcd4 h[k]; f32 f[k];
	pair p[k]; part q[k]; decimal u16 t[k]; u8 z;
}
struct moved {
	parameter u8 k [stream];
	u8 v[k]; kind e[2]; wide w[2]; u16 d[2]; i24 s[2]; bcd4 h[2]; f32 f[2];
	pair p[2]; u8 b[3]; u16 at_k at k [min = 1];
}
struct digits { parameter u8 k [stream]; bcd1 d[k * 2]; }
struct bits { parameter u8 k [stream]; u4 b[k * 2]; }
struct holder { u8 n; counted(k = n) one; moved(k = n) two; }
"""


def _arguments(text: str, at: int) -> list[str]:
	"""What the call whose `(` is at `at` hands, split at its own commas."""
	depth, found = 0, [""]
	for letter in text[at:]:
		depth += (letter in "([") - (letter in ")]")
		if depth == 0:
			return [one.strip() for one in found]
		if depth == 1 and letter == ",":
			found.append("")
		elif not (depth == 1 and letter == "("):
			found[-1] += letter
	raise AssertionError(f"the call at {at} does not end")


@pytest.mark.parametrize("layer", ("view", "edit"))
def test_every_call_hands_them_in_order(tmp_path: Path, layer: str) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	assert main(["build", str(schema), "--layer", layer,
	             "--out", str(tmp_path)]) == 0
	text = "\n".join(path.read_text() for path in sorted(tmp_path.glob("*.[ch]")))
	declared = {found[1]: [part.split()[-1].lstrip("*")
	                       for part in found[2].split(",")]
	            for found in re.finditer(
		            r"(?m)^(?:static inline )?[\w *]+?\b(situ_\w+)\(([^)]*\barg_k\b[^)]*)\)",
		            text)}
	asked = 0
	for found in re.finditer(r"\b(situ_\w+)\(", text):
		if found[1] not in declared:
			continue
		handed = _arguments(text, found.end() - 1)
		wanted = declared[found[1]]
		assert len(handed) == len(wanted), (found[1], handed, wanted)
		if "arg_k" in handed:
			asked += 1
			assert handed.index("arg_k") == wanted.index("arg_k"), \
				(found[1], handed, wanted)
	assert asked > 50, asked

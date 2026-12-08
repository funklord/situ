"""Six readers agree on a recursion through a member placed by `at`
inside a run element and an arm (26.1365).

Mach-o's code signature: a blob whose arm holds requirements, a run of
eight-byte indexes, each placing another blob by its offset. Compiled at
last (26.1361), the shape had three readers wrong:

- C required the run at a byte an element -- the run, inside the cycle,
  carries no element width, and C assumed one where the others read the
  element's own size;
- Rust answered `Bounds` where the others said the depth was exceeded: an
  arm's requirements read their located blobs against the arm's own bytes
  (26.1362 carried the message into a run's elements, not an arm's);
- Python's nesting probe stepped a fixed element by an `_extent_at` it
  does not have, and raised on a run of two.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from test_walker_c import (COMPILER, c_verdict, packed_text,	# noqa: E402
                           python_verdict, shape_named_text)

SCHEMA = """target buffer;
endian little;
struct none { }
struct idx [depth = 8] { u8 kind; u8 offset; blob value at offset; }
struct reqs [depth = 8] { u8 count; idx items[count]; }
struct blob [depth = 8] {
	u8 kind;
	variant b switch (kind) {
		case 1: reqs r;
		default: none n;
	}
}
"""

MESSAGES = (bytes([1, 2, 0, 0, 0, 9]), bytes([1, 1, 0, 4, 1, 1, 0, 4]),
            bytes([0]), bytes([1, 1, 1, 4, 0]),
            bytes([1, 2, 9, 9, 9, 9, 1, 0]))


def _verdict(said: str, struct: str) -> str:
	lines = said.splitlines()
	at = lines.index(f"-- {struct}")
	end = next((index for index in range(at + 1, len(lines))
	            if lines[index].startswith("-- ")), len(lines))
	return next((line.split()[1] for line in lines[at + 1:end]
	             if line.startswith("validate ")), "no-view")


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs all four toolchains and a C compiler")
def test_six_readers_agree(tmp_path: Path) -> None:
	schema = tmp_path / "recursion.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	blob = packed_text(SCHEMA)
	for raw in MESSAGES:
		said = {name: fourway.answers(argv, raw, tmp_path)
		        for name, argv in command.items()}
		assert len(set(said.values())) == 1, (raw, said)
		for struct in ("reqs", "blob"):
			shape = shape_named_text(SCHEMA, struct)
			want = _verdict(said["c"], struct)
			walked = python_verdict(blob, raw, shape)
			# The walkers may decline a recursion they cannot bound, and
			# must then decline together; an answer is the backends'.
			assert c_verdict(tmp_path, blob, raw, shape) == walked, \
				(struct, raw)
			assert walked in (want, "cannot-say"), (struct, raw, walked)

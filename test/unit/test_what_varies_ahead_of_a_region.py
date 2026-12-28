"""Regions, runs and sizes that something of a varying length stands ahead of.

What each asks was answered from the shape without it: where a covered region
ends (26.1817), how long a struct is at most (26.1818), how deep a recursive
run goes (26.1819) and how long a sealed region is (26.1820).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402
from situc.cli import analyse				# noqa: E402
from situc.pack import pack				# noqa: E402
from situc.parser import parse				# noqa: E402
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402

HEADER = "target buffer;\nendian big;\nbit_order msb_first;\n"
INET   = ("codec inet { kernel = ones_complement(width = 16); }\n"
          "impl inet derived;\nstruct two { u8 a; u8 b; }\n"
          "enum kind : u8 { one = 1, default = error }\n")
SEAL   = ("codec gcm { tag_bytes = 2; nonce_bytes = 2; granularity = byte; "
          "length_preserving; seekable; authenticated; invertible; "
          'deterministic; }\nimpl gcm extern "app_open";\n')


def _answers(tmp_path: Path, body: str,
		messages: list[bytes]) -> dict[str, list[list[str]]]:
	"""What each language and the walker say of each message, a line each."""
	schema = tmp_path / "unit.situ"
	schema.write_text(HEADER + body + "\n", encoding="ascii")
	source, resolved, _ = analyse(schema)
	said = {name: [fourway.answers(argv, one, tmp_path).splitlines()
	               for one in messages]
	        for name, argv in fourway.build(tmp_path, schema).items()}
	image = load(pack(parse(source), resolved, metadata=True)[0])
	said["walker"] = [report.listing(image, one).splitlines()
	                  for one in messages]
	return said


@pytest.mark.parametrize("last, bytes_", [
	("u8 z;", 1), ("u16 z;", 2), ("u24 z;", 3), ("f32 z;", 4), ("two z;", 2),
	("kind z;", 1), ("u8 z[2];", 2), ("two z[2];", 4), ("reserved u8;", 1),
	("u8 y; reserved u8;", 2), ("decimal u8 z[2];", 2), ("peek u8 z;", 0),
])
def test_a_region_ends_after_its_last_fixed_field(tmp_path: Path, last: str,
		bytes_: int) -> None:
	"""C summed the region without the field, the other three to the end of
	the frame, and each checksum was wrong in its own way."""
	body = (INET + "struct r { authenticated w { u8 k; checksum u8 c[2] "
	        "covers(w) is inet [self_as = 0]; u8 n; u8 d[n]; " + last
	        + " } }")
	message = bytes([1, 1, 3, 1, 5, 1, 7, 8, 9, 10, 11, 12, 13])
	for name, (one,) in _answers(tmp_path, body, [message]).items():
		assert f"c.covered 0+{5 + bytes_}" in one, (name, one)


def test_a_located_run_is_no_half_of_a_fixed_total(tmp_path: Path) -> None:
	"""`p` stands elsewhere, so `f` and `p` are not three bytes together: the
	struct was said to be one byte long and `f` was read as empty."""
	body = "struct r { u8 n [max = 3]; u8 f[n]; u8 p[3 - n] at 1; }"
	for name, (one,) in _answers(tmp_path, body, [bytes([2, 1, 2, 3])]).items():
		assert any(line.startswith("f len=2") for line in one), (name, one)
		assert "validate 0" in one, (name, one)


def test_a_run_of_a_stated_count_is_descended_into(tmp_path: Path) -> None:
	"""C asked an accessor that a count the schema states does not have."""
	body = ("struct t [depth = 4] { u8 n; variant v switch (n) { case 1: m "
	        "one; default: u8 x; } }\nstruct m [depth = 4] "
	        "{ u8 n; t held[2]; }")
	said = _answers(tmp_path, body, [bytes([1, 1, 3, 3, 3, 3, 3]), bytes([1] * 10)])
	for name, (shallow, deep) in said.items():
		if name != "walker":
			assert shallow.count("validate 0") == 1, (name, shallow)
			assert deep.count("validate 2") == 2, (name, deep)


@pytest.mark.parametrize("inside, long_, tail", [
	("u8 p[remaining];", 4, ""), ("u8 k; u8 p[remaining];", 4, ""),
	("u8 k[2]; u8 p[remaining];", 4, ""), ("u8 k; u8 p[remaining];", 3, " u8 e;"),
])
def test_a_sealed_region_to_the_end_behind_a_run(tmp_path: Path, inside: str,
		long_: int, tail: str) -> None:
	"""C's `_range` called the offset of the run before it was declared."""
	body = (SEAL + "struct r { u8 n [max = 3]; u8 nonce[2]; u8 d[n]; "
	        "sealed(gcm, nonce = nonce) { " + inside + " } tag u8[2];" + tail
	        + " }")
	message = bytes([1, 1, 3, 3, 3, 3, 3, 3, 3, 3])
	for name, (one,) in _answers(tmp_path, body, [message]).items():
		assert f"tag.covered 4+{long_}" in one, (name, one)
		assert "validate 0" in one, (name, one)

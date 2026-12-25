"""A `[remaining] max N` run's cap is asked in its place (26.1681).

`validate` answers its first failure, so the order of its checks decides
which refusal a message earns. Every reader asks the frame against the
struct's minimum and, where a cap puts one, its maximum before any member
(`SIZE_MIN`, `SIZE_MAX`); then each member in turn, a run's own cap in the
run's place. Both walkers asked each capped run's reach ahead of the
members, so behind a variable member -- bbq-predictor's bodies, a `count
[max]` and then `trailing[remaining] max 0` -- a frame within the struct's
maximum was BOUNDS where the four found the count first and said
CONSTRAINT. And C, C++ and Python cut a struct a `max 0` run makes fixed to
its own size, so its frame never held a byte past the cap: `01 00` was 2
for the reserved byte where Rust and both walkers said 1 for the frame.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402
from situc import pack as packer			# noqa: E402
from situc.cli import analyse				# noqa: E402
from situc.parser import parse				# noqa: E402
from test_walker_c import (COMPILER, VERDICT, _build_driver,	# noqa: E402
                           _run_driver)
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402

#: `behind_a_run`'s maximum is 1 + 3 + 1 + 1 = 6 bytes.
SCHEMA = """target buffer;
endian big;
struct fixed_cap {
	reserved u8 [must_be_zero];
	u8 t[remaining] max 0;
}
struct static_cap {
	reserved u8 [must_be_zero];
	u8 t[remaining] max 1;
}
struct behind_a_run {
	u8 n [max = 3];
	u8 d[n];
	reserved u8 [must_be_zero];
	u8 t[remaining] max 1;
}
"""

#: (struct, message, validate).
CASES = [
	# The frame past a fixed struct's maximum, ahead of the reserved byte.
	("fixed_cap", "0100", "1"),
	("fixed_cap", "0000", "1"),
	("fixed_cap", "01", "2"),
	("fixed_cap", "00", "0"),
	# The same at a static offset, where the run's cap is the struct's.
	("static_cap", "010000", "1"),
	("static_cap", "0100", "2"),
	# Behind a run: the reserved byte comes before the run's cap ...
	("behind_a_run", "0001aabb", "2"),
	("behind_a_run", "02aabb01ddee", "2"),
	# ... the count's `[max]` before it too ...
	("behind_a_run", "0500", "2"),
	# ... the cap alone is BOUNDS ...
	("behind_a_run", "02aabb00ddee", "1"),
	("behind_a_run", "0000aa", "0"),
	# ... and a frame past the struct's maximum is BOUNDS before anything.
	("behind_a_run", "0001aabbccddee", "1"),
	("behind_a_run", "05aabbccddee00", "1"),
]


def _image(path: Path) -> bytes:
	source, resolved, _ = analyse(path)
	return packer.pack(parse(source), resolved, metadata=True)[0]


def _validate(text: str, struct: str) -> str:
	section = text.split(f"-- {struct}\n")[1].split("\n-- ")[0]
	return next(line.split()[1] for line in section.splitlines()
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_the_four_and_the_walker_ask_in_member_order(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	image = load(_image(path))
	for struct, message, want in CASES:
		data = bytes.fromhex(message)
		assert _validate(report.listing(image, data), struct) == want, \
			("walker", struct, message)
		for name, argv in command.items():
			said = fourway.answers(argv, data, tmp_path)
			assert _validate(said, struct) == want, (name, struct, message)


@pytest.mark.skipif(COMPILER is None, reason="needs a C compiler")
def test_the_c_walker_asks_in_member_order(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	blob = _image(path)
	names = load(blob).struct_names
	drive = _build_driver(tmp_path, blob, VERDICT)
	for struct, message, want in CASES:
		assert _run_driver(drive, tmp_path, bytes.fromhex(message),
		                   names.index(struct), True) == [want], \
			(struct, message)

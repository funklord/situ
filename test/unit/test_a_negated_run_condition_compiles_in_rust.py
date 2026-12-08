"""A run's condition negating a number compiles in Rust (26.1339).

`group groups[] while (!(has_next))` -- Kaitai's `repeat-until: not
_.has_next`, imported -- rendered in Rust as `!(element.has_next() as
usize)`: Rust's `!` is bitwise on an integer, and an `if` takes a bool,
so it did not compile (three gallery imports). A number where a
condition is read, under `!`, `&&` or `||`, is its being non-zero now,
as in C and Python; a condition already made of comparisons renders as
it did, so the corpus's Rust is byte-identical. All four count alike.
"""

from __future__ import annotations

from pathlib import Path

import fourway

SCHEMA = """target buffer;
endian little;
struct g { u8 c; u8 d; }
struct s { g gs[] while (!(c)); u8 tail; }
"""

CASES = {
	"three, the last ending it": (bytes([0, 5, 0, 6, 1, 7, 9]),
	                              ["gs count=3", "tail 9"]),
	"one":                       (bytes([1, 5, 9]), ["gs count=1", "tail 9"]),
}


def test_all_four_count_the_run_alike(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	for label, (packet, lines) in CASES.items():
		for name, argv in command.items():
			answer = fourway.answers(argv, packet, tmp_path).split("-- s")[-1]
			for line in lines:
				assert line in answer.splitlines(), (label, name, answer)

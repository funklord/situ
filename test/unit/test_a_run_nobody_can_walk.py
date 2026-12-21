"""A run of structs with an open end, which no backend could once measure.

A `default: opaque` arm gave its struct no length, so a run of them could not
be stepped over. C and Rust placed the member behind one all the same, by a
span neither had written, and no header compiled; C counted `[remaining]` of
them as a constant zero; and `validate` took two declared elements over an
empty frame for well formed, each being two bytes at least (26.1382).

Two and not four: the opaque arm may hold nothing, and the struct's minimum
was its smallest NAMED arm's, so that a message whose discriminant names
none and which ends there had no view (26.1383).

The arm is the rest of the frame since 26.1593, as `u8 any[remaining]` is, and
each answer here is that spelling's: so a run of them is walked, and one whose
last element took what the member behind the run needs is refused.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from situc.codegen.c import generate as generate_c		# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402

SCHEMA = """target buffer;
endian little;
struct pair { u8 x; u8 y; }
struct open_end {
	u8 k;
	u8 t;
	variant v switch (k) { case 1: pair p; default: opaque; }
}
struct counted { u8 n; open_end held[n]; u8 last; }
struct fixed   { u8 n; open_end held[2]; }
struct rest    { u8 n; open_end held[remaining]; }
struct placed  { u8 n; open_end held at n; }
"""

SAID = [
	("open_end", "0000",     "validate 0"),
	("open_end", "010000",   "validate 1"),
	("open_end", "01000000", "validate 0"),
	("counted", "01" "0000" "00", "validate 1"),	# the arm took `last`
	("counted", "01" "010009" "09" "00", "validate 0"),
	("counted", "02" "0000" "00", "validate 1"),
	("counted", "ff" "0000" "00", "validate 1"),
	("fixed",   "00" "00000000", "validate 1"),	# and here the second
	("fixed",   "00" "01000809" "0000", "validate 0"),
	("fixed",   "00" "000000",   "validate 1"),
	("rest",    "00",            "validate 0"),
	("rest",    "00" "00",       "validate 1"),
	("rest",    "00" "0000",     "validate 0"),
]


def _section(said: str, struct: str) -> list[str]:
	inside, found = False, []
	for line in said.split("-- write ")[0].splitlines():
		if line.startswith("-- "):
			inside = line[3:] == struct
		elif inside:
			found.append(line)
	return found


@pytest.mark.skipif(not fourway.COMPLETE, reason="a backend is missing")
def test_all_four_build_and_hold_the_least(tmp_path: Path) -> None:
	schema = tmp_path / "open.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert len(command) == 4
	for struct, text, want in SAID:
		for name, argv in command.items():
			held = _section(fourway.answers(argv, bytes.fromhex(text),
			                                tmp_path), struct)
			# `fixed` a byte short is refused by the acquisition instead.
			assert want in held or (held == ["no-view"]
			                        and want == "validate 1"), \
				(name, struct, text, held)


def test_c_counts_both_runs() -> None:
	parsed = parse_text(SCHEMA)
	header = "\n".join(generate_c(parsed, resolve(parsed, solve(parsed)),
	                              "unit").files().values())
	assert "situ_counted_held_count(" in header
	assert "situ_rest_held_count(situ_view_t" in header
	assert "situ_counted_last_get(" in header

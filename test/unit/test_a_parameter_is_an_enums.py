"""`parameter kind k`: an argument typed by an enum (26.1547)."""
from __future__ import annotations

from pathlib import Path

import pytest

import fourway
from situc.diagnostics import SituError
from situc.parser import parse_text
from test_walker_c import COMPILER, c_verdict, image_for, python_verdict

SCHEMA = """target buffer;
endian big;
enum kind : u8 { text = 1, number = 2, pair = 7 }
struct body {
	parameter kind k;
	u8 length;
	variant v switch (k) {
		case kind.text:   u8 text[remaining];
		case kind.number: u32 number;
		case kind.pair:   u16 pair[2];
	}
}
when body.k == kind.number && body.length != 4
	refuse length "a number is four bytes";
struct outer { kind k; body(k = k) held; }
"""

#: The message and `outer`'s verdict.
CASES = [("0103616263", "0"), ("020400000001", "0"), ("020300000001", "2"),
         ("070400010002", "0"), ("030400010002", "2"), ("0204000000", "1")]


def _schema(tmp_path: Path) -> Path:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	return path


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_switch_on_it(tmp_path: Path) -> None:
	command = fourway.build(tmp_path, _schema(tmp_path))
	for text, want in CASES:
		said = {one: fourway.answers(argv, bytes.fromhex(text), tmp_path)
		        for one, argv in command.items()}
		assert len(set(said.values())) == 1, (text, said)
		assert f"validate {want}" in said["c"].split("-- outer\n")[1] \
			.split("\n-- ")[0], (text, said["c"])


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_both_walkers_switch_on_it(tmp_path: Path) -> None:
	blob = image_for(_schema(tmp_path))
	for text, want in CASES:
		data = bytes.fromhex(text)
		assert python_verdict(blob, data, 1) == want, text
		assert c_verdict(tmp_path, blob, data, 1) == want, text


@pytest.mark.parametrize("old,new,why", [
	("\t\tcase kind.pair:   u16 pair[2];\n", "", "missing: `pair`"),
	("kind : u8 { text = 1, number = 2, pair = 7 }",
	 'kind : u8[2] { text = "TX", number = "NU", pair = "PA" }',
	 "must be a run of `u8`"),
	("parameter kind k;", "parameter outer k;", "has no `default` arm"),
], ids=["a_member_unnamed", "an_enum_of_bytes", "a_struct"])
def test_what_is_refused(old: str, new: str, why: str) -> None:
	assert old in SCHEMA
	with pytest.raises(SituError) as caught:
		parse_text(SCHEMA.replace(old, new))
	assert why in caught.value.diagnostic.render()

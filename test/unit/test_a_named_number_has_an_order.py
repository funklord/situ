"""`[endian]` on a member whose type is an enum (26.2066)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

import fourway

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from situc.diagnostics import SituError		# noqa: E402
from situc.parser import parse_text		# noqa: E402

TEXT = """target buffer;
endian little;
enum kind : u16 { one = 1, two = 0x0102, default = pass }
enum small : u8 { one = 1, default = pass }
enum word : u8[2] { bm = "BM", default = pass }
struct s {
	kind a;
	kind b [endian = big];
	kind c[2] [endian = big];
	variant v switch (b) {
		case kind.two: u8 x;
		default:       u16 y;
	}
}
"""


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_all_four_read_it_in_that_order(tmp_path: Path) -> None:
	schema = tmp_path / "order.situ"
	schema.write_text(TEXT, encoding="ascii")
	built = fourway.build(tmp_path, schema)
	said  = {name: fourway.answers(one, bytes.fromhex("020101020001000207"), tmp_path)
	         for name, one in built.items()}
	assert len(set(said.values())) == 1, said
	lines = next(iter(said.values())).split("\n")
	assert "a 258" in lines and "b 258" in lines and "validate 0" in lines, lines
	assert any(line.startswith("v_x") and line.endswith("7")
	           for line in lines), lines


@pytest.mark.parametrize("name", ["small", "word"])
def test_one_without_an_order_is_refused(name: str) -> None:
	with pytest.raises(SituError) as caught:
		parse_text(TEXT.replace("kind a;", f"{name} a [endian = big];"),
		           path="s.situ")
	assert "`[endian]` means nothing here" in caught.value.diagnostic.render()

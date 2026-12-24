"""A struct a Python keyword names is driven by the differential (26.1675).

fuzznet's `notes_local.situ` has a `struct import`, which the Python module
spells `import_` (`py_name`); the four-way driver spelled it `c_name`'s
way, `unit.import.at(...)`, which Python cannot parse, so no buffer of the
schema was compared at all.
"""
from __future__ import annotations

from pathlib import Path

import pytest

import fourway

SCHEMA = """target buffer;
endian big;
struct import {
	u8 kind;
	u8 lambda;
	u8 body[kind];
}
struct note {
	parameter u8 count [stream];
	u8 items[count];
}
"""

MESSAGES = [bytes.fromhex("0203aabb"), bytes.fromhex("05"), b""]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_a_struct_named_import_is_read_by_all_four(tmp_path: Path) -> None:
	path = tmp_path / "unit.situ"
	path.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, path)
	for data in MESSAGES:
		said = {one: fourway.answers(argv, data, tmp_path)
		        for one, argv in command.items()}
		assert len(set(said.values())) == 1, (data.hex(), said)
	text = fourway.answers(command["python"], MESSAGES[0], tmp_path)
	assert "-- import\nkind 2\nlambda 3\n" in text, text

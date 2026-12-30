"""PicoLisp's `validate` asks the rules over a run (26.1574).

Every schema the other readers' rules are tested with, and their messages,
which were judged by hand there: each reader agreeing with Python here is one
more that agrees with them. And what came with the rules: a variant that states
its size, text held to its encoding, a run held to a grammar.
"""
from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Any

import pytest

import test_a_rule_asks_neighbours_and_totals as neighbours
import test_a_rule_asks_what_an_element_follows as follows
import test_a_rule_reads_an_elements_arm as arms
from test_the_picolisp_reader_agrees_with_python import _reads_as_python

pytestmark = pytest.mark.skipif(shutil.which("pil") is None,
                                reason="no PicoLisp")

SCHEMAS: dict[str, tuple[str, list[str]]] = {}
for _name, (_rule, *_cases) in neighbours.RULES.items():
	SCHEMAS[f"neighbours-{_name}"] = (
		f'{neighbours.HEAD}{_rule}\n\trefuse rule "no";\n',
		[data.hex() for data, _ in _cases])
for _name, (_rule, *_cases) in follows.RULES.items():
	SCHEMAS[f"follows-{_name}"] = (
		f'{follows.HEAD}{_rule}\n\trefuse rule "no";\n',
		[text for text, _ in _cases])
for _name, (_rule, *_cases) in arms.RULES.items():
	SCHEMAS[f"arms-{_name}"] = (
		f'{arms.HEAD}{_rule}\n\trefuse rule "no";\n',
		[text for text, _ in _cases])
# A member of an argued arm, and a run of a stated number (26.1575, 26.1576).
for _name in ("through_an_argued_arm", "of_a_stated_number", "by_position",
              "stated_and_moved"):
	_text, *_cases = neighbours.CONTEXTS[_name]
	SCHEMAS[f"contexts-{_name}"] = (f"target buffer;\nendian big;\n{_text}",
	                                [told for told, _ in _cases])


def _asked(name: str, text: str, messages: "list[str]", tmp_path: Path,
		top: str = "file") -> str:
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	schema.with_suffix(".vectors").write_text("".join(
		f"{top} case{at} {' '.join(re.findall('..', one.replace(' ', '')))}\n"
		for at, one in enumerate(messages) if one.strip()), encoding="ascii")
	made = _reads_as_python(schema, tmp_path)
	assert f"(de situ_{top}_validate (Msg At)" in made, name
	return made


@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_a_rule_is_asked_as_python_asks_it(name: str, tmp_path: Path) -> None:
	_asked(name, *SCHEMAS[name], tmp_path)


OTHERS: dict[str, tuple[Any, ...]] = {
	"unique": ("""struct item { u8 k; u8 d[2]; }
struct file { u8 n; item items[n]; }
when !unique(i in file.items: i.k) refuse twice "t";
when !unique(i in file.items: i.d) refuse bytes "t";
""", ["02 010203 020304", "02 010203 010304", "02 010203 020203"]),
	"sized": ("""struct pair [fills_frame] { u8 x; u8 y; }
struct rest { u8 x; u8 d[remaining]; }
struct file {
	u8 kind;
	u8 size;
	variant body[size] switch (kind) {
		case 1:  pair pair;
		case 2:  rest rest;
		case 3:  u8   small [max = 9];
		case 4:  u8   text[remaining] [encoding = utf8];
		default: error;
	}
	u8 tail;
}
""", ["01 02 0102 00", "01 03 010203 00", "01 01 0102 00", "02 03 010203 00",
	      "02 00 00", "03 01 09 00", "03 01 0a 00", "03 02 0909 00",
	      "04 02 c3a9 00", "04 01 c3 00", "04 03 eda080 00", "04 02 c080 00",
	      "04 04 f09f9880 00", "04 04 f5808080 00", "01 ff 0102 00"]),
	"words": ("""grammar word = "[a-c]+(-[0-9]{2})?";
struct file { u8 n; u8 w[n] [matches = word]; u8 t[remaining] [encoding = ascii]; }
when matches(file.t, word) refuse same "s";
""", ["03 616263 41", "03 616263 6161", "04 612d3132", "03 612d31",
	      "01 64 00", "01 61 80"]),
	"switched": ("""struct pair { u8 x; u8 y; }
struct file {
	u8 k;
	u8 j;
	let u8 low = k & 3;
	variant v switch ((k >> 2) & 3) { case 1: pair p; case 2: u16 w; default: error; }
	variant m switch (low) { case 1: u8 a [max = 9]; default: u16 b; }
	variant c switch (k + 1 > j || j == 9) { case 1: u8 t; default: error; }
	u8 z;
}
""", ["04 01 0102 0304 05 06", "05 05 0102 09 05 06", "05 05 0102 0a 05 06",
	      "08 09 0102 0304 05 06", "04 08 0102 0304 05 06", "0c 01 0102 0304 05 06",
	      "04 01 0102 0304 05", "f5 ff 0102 09 05 06", "05", ""]),
	"one width": ("""struct file {
	u8 kind;
	u8 n;
	u8 d[n];
	variant v switch (kind) { case 1: u8 t; default: error; }
	u8 z;
}
""", ["02 01 09 05 06", "01 01 09 05 06", "02 01 09 05"]),
	"left": ("""struct nothing { }
struct pair { u8 x; u8 y; }
struct file {
	u8 n;
	variant rest switch (remaining) { case 0: nothing empty; case 2: pair two; default: u8 d[remaining]; }
}
when file.n == remaining refuse same "s";
""", ["01 0102", "01", "01 010203", "03 0102"]),
}


@pytest.mark.parametrize("name", sorted(OTHERS))
def test_what_came_with_the_rules(name: str, tmp_path: Path) -> None:
	text, messages = OTHERS[name]
	_asked(name, f"target buffer;\nendian big;\nbit_order msb_first;\n{text}",
	       messages, tmp_path)

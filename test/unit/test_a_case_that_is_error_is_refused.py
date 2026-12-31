"""`case 2: error;` refuses a 2, whatever the variant's default holds (26.1911).

It named the value and nothing more: with `default: u16 other;` all four
backends and both walkers took a message of kind 2, the walkers as an `other`,
and with `default: error;` it was one of the values an arm takes. PicoLisp
alone refused it. It is `default: error` for that one value: VERSION from
`validate`, and no bytes.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402
from situc.diagnostics import SituError			# noqa: E402
from situc.dissector import generate			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.pack import pack				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import resolve			# noqa: E402
from situc.wellformed import check			# noqa: E402
from test_a_message_older_than_a_run import _sections	# noqa: E402
from test_dissector import LUA, read_back_experts	# noqa: E402
from test_the_picolisp_reader_agrees_with_python import (	# noqa: E402
	PIL, _reads_as_python)
from test_walker_c import (COMPILER, VERDICT, _build_driver, c_verdict,	# noqa: E402
                           python_verdict)
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402

SCHEMA = """target buffer;
endian big;
enum sort : u8 { one = 1, two = 2, }
struct pair { u8 a; u8 b; }
struct number {
	u8 k;
	variant b switch (k) {
		case 1: u8 one;
		case 2: error;
		default: u16 other;
	}
	u8 z;
}
struct strict {
	u8 k;
	variant b switch (k) {
		case 1: u8 one;
		case 2: error;
		default: error;
	}
}
struct sized {
	u8 k;
	u8 n;
	variant b[n] switch (k) {
		case 1: pair one;
		case 2: error;
		default: opaque;
	}
	u8 z;
}
struct bare {
	u8 k;
	variant b switch (k) {
		case 1: pair one;
		case 2: error;
		default: opaque;
	}
}
struct rest {
	u8 k;
	u8 n;
	variant b switch (k) {
		case 1: pair one;
		case 2: error;
		case 3: error;
		default: u8 more[n];
	}
	u8 z;
}
struct named {
	sort k;
	variant b switch (k) {
		case sort.one: u8 one;
		case sort.two: error;
	}
}
struct even {
	u8 k;
	variant b switch (k) {
		case 1: u16 one;
		case 2: error;
		default: pair other;
	}
	u8 z;
}
struct below {
	i8 k;
	variant b switch (k) {
		case 1: u8 one;
		case -2: error;
		default: pair other;
	}
	u8 z;
}
struct each { number items[remaining]; }
"""

OK, BOUNDS, VERSION = "0", "1", "3"

#: A struct, its message, and `validate`'s answer worked out by hand.
CASES = [
	("number", "01aa07", OK), ("number", "02aa07", VERSION),
	("number", "02aabb07", VERSION), ("number", "03aabb07", OK),
	("number", "03aa07", BOUNDS),
	("strict", "0109", OK), ("strict", "0209", VERSION),
	("strict", "0309", VERSION),
	("sized", "0102aabb07", OK), ("sized", "0202aabb07", VERSION),
	("sized", "0302aabb07", OK), ("sized", "0209aabb07", BOUNDS),
	("bare", "01aabb", OK), ("bare", "02aabb", VERSION),
	("bare", "03aabb", OK),
	("rest", "0100aabb07", OK), ("rest", "0202aabb07", VERSION),
	("rest", "0302aabb07", VERSION), ("rest", "0402aabb07", OK),
	("named", "0109", OK), ("named", "0209", VERSION),
	("even", "01aabb07", OK), ("even", "02aabb07", VERSION),
	("even", "03aabb07", OK),
	("below", "01aa0707", OK), ("below", "feaabb07", VERSION),
	("below", "ffaabb07", OK),
]


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs gcc, g++ and rustc")
def test_every_reader_refuses_it(tmp_path: Path) -> None:
	source = tmp_path / "unit.situ"
	source.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, source)
	parsed  = parse_text(SCHEMA)
	raw     = pack(parsed, resolve(parsed, solve(parsed)), metadata=True)[0]
	image   = load(raw)
	drive   = _build_driver(tmp_path, b"", VERDICT)
	(tmp_path / "img").write_bytes(raw)
	where   = {image.struct_name(at): at for at in range(len(image.structs))}

	wrong: list[str] = []
	for struct, told, verdict in [*CASES, ("each", "01aa0702aa07", None)]:
		message = bytes.fromhex(told)
		said = {name: _sections(fourway.answers(argv, message, tmp_path))[struct]
		        for name, argv in command.items()}
		own  = said["python"]
		wrong += [f"{struct} {told} {name}: {one}, python: {own}"
		          for name, one in said.items() if one != own]
		if verdict is None:
			continue
		answered = {
			"python": own["validate"].split()[-1],
			"walker": python_verdict(raw, message, where[struct]),
			"C walker": c_verdict(tmp_path, raw, message, where[struct],
			                      drive=drive)}
		wrong += [f"{struct} {told} {name}: {one}, not {verdict}"
		          for name, one in answered.items() if one != verdict]
		for line in report.listing_of(image, message, where[struct]):
			local = line.split(" ")[0]
			if local in own and own[local] != line:
				wrong.append(f"{struct} {told} walker: {line},"
				             f" python: {own[local]}")
	assert not wrong, "\n".join(wrong)


@pytest.mark.skipif(PIL is None, reason="needs pil")
def test_picolisp_refuses_it(tmp_path: Path) -> None:
	source = tmp_path / "unit.situ"
	source.write_text(SCHEMA, encoding="ascii")
	assert "number" in _reads_as_python(source, tmp_path)


@pytest.mark.skipif(LUA is None, reason="needs lua")
def test_the_dissector_says_so(tmp_path: Path) -> None:
	parsed = parse_text(SCHEMA)
	lua    = tmp_path / "unit.lua"
	lua.write_text(generate(parsed, resolve(parsed, solve(parsed)), "unit"),
	               encoding="ascii")
	for struct, told, verdict in CASES:
		if verdict == BOUNDS:
			continue	# cut short, and the kind it says is shown too
		shown = any("no arm takes" in one[2] for one in
		            read_back_experts(lua, struct, bytes.fromhex(told)))
		assert shown == (verdict == VERSION), (struct, told)


def test_a_variant_of_errors_is_no_variant() -> None:
	with pytest.raises(SituError, match="takes no value"):
		check(parse_text("target buffer;\nstruct s { u8 k;\n"
		                 "\tvariant b switch (k) { case 1: error;"
		                 " default: error; } }\n"))

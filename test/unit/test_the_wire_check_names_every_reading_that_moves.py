"""An edit that makes a message read differently is one `wire --check` names.

One token of each example was changed at a time, and the walker asked for the
committed messages before and after: 48 of 498 edits it read differently were
"no change" to the contract (26.1810). A case here is one of each kind.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from situc import wire
from situc.diagnostics import Source
from situc.layout import solve
from situc.parser import parse
from situc.resolve import resolve

ROOT = Path(__file__).resolve().parents[2]


def _signature(text: str) -> str:
	schema = parse(Source("unit.situ", text))
	return wire.render(schema, resolve(schema, solve(schema)), "unit.situ")


def _compared(text: str, old: str, new: str) -> list[wire.Finding]:
	assert text.count(old) == 1
	return wire.compare(_signature(text),
	                    _signature(text.replace(old, new))).findings


def _example(name: str) -> str:
	return (ROOT / "example" / name / f"{name}.situ").read_text(encoding="utf-8")


RULES = """target buffer;
endian little;
const CAP = 9;
struct r { u8 a; u8 b; }
when r.a > CAP refuse a_high "a";
when r.b > 7 refuse b_high "b";
"""

ARMS = """target buffer;
endian little;
struct inner { parameter u8 n [stream]; u8 d[n]; }
struct r {
	u8 k;
	u8 size;
	variant v switch (k) {
		case 1: u16 near [min = 576];
		case 2: inner(n = 3) held;
		case 3: inner(n = 4) twice[2];
		default: u8 data[max(size, 8) - 8];
	}
}
"""


@pytest.mark.parametrize("old, new, kind, said", [
	("r.a > CAP", "r.a >= CAP", "backward", "`r refuses a_high`"),
	("CAP = 9", "CAP = 8", "backward", "where CAP=9 -> when r.a > CAP where CAP=8"),
	("r.b > 7", "r.b > 6", "backward", "`r refuses b_high`"),
	('when r.a > CAP refuse a_high "a";\n', "", "forward",
	 "`r refuses a_high` when r.a > CAP where CAP=9 is gone"),
])
def test_each_refusal_is_compared(old: str, new: str, kind: str,
		said: str) -> None:
	(found,) = _compared(RULES, old, new)
	assert found.kind == kind and said in found.detail


@pytest.mark.parametrize("old, new, kind, said", [
	("[min = 576]", "[min = 577]", "backward", "`min=576` -> `min=577`"),
	("n = 3", "n = 5", "breaking", "args:n=3 -> args:n=5"),
	("twice[2]", "twice[3]", "breaking", "[2]"),
	("max(size, 8) - 8", "max(size, 9) - 9", "breaking",
	 "sized-by=max(size,8)-8"),
])
def test_what_an_arm_holds_is_stated(old: str, new: str, kind: str,
		said: str) -> None:
	found = _compared(ARMS, old, new)
	assert any(one.kind == kind and said in one.detail for one in found), found


def test_an_enum_made_signed_reads_other_numbers() -> None:
	text = ("target buffer;\nendian big;\nbit_order msb_first;\n"
	        "enum turn : u2 { stay = 0, on = 1 }\n"
	        "struct r { turn t; u6 by; }\n")
	(found,) = _compared(text, "enum turn : u2", "enum turn : i2")
	assert found.is_break and "u2 -> i2" in found.detail


def test_padding_admits_more_digits_and_not_fewer() -> None:
	"""It was called forward-compatible to drop it, and ustar's `mode` then
	refuses every header an old writer made."""
	text = ("target buffer;\nendian little;\n"
	        "struct r { octal u32 mode[8] [padded]; }\n")
	(lost,) = _compared(text, " [padded]", "")
	assert lost.kind == "backward" and "new receiver may refuse" in lost.detail


def test_a_markers_bytes_are_the_contract() -> None:
	text = _example("tiff")
	assert "little=0x4949 big=0x4d4d" in _signature(text)
	(found,) = _compared(text, "0x4949", "0x494a")[:1]
	assert found.is_break


def test_how_deep_a_message_nests_is_the_contract() -> None:
	text  = _example("cbor")
	old   = _signature(text)
	assert "struct array size=0.. depth=64" in old or " depth=64" in old
	for depth, kind in (("65", "forward"), ("63", "backward")):
		found = wire.compare(
			old, _signature(text.replace("[depth = 64]", f"[depth = {depth}]")))
		assert {one.kind for one in found.findings} == {kind}


VARYING = """target buffer;
endian little;
struct item { u8 n; u8 d[n]; }
struct r { item two[2]; u8 n; u8 d[n]; u8 e; }
"""


def test_how_many_varying_elements_is_stated() -> None:
	(found,) = _compared(VARYING, "two[2]", "two[3]")
	assert found.is_break


def test_a_variants_bound_found_is_no_change() -> None:
	"""`header_crc` behind gzip's file name was found to be two bytes at
	most (26.1744), and every contract written before was BREAKING."""
	now  = _signature(_example("gzip"))
	line = next(one for one in now.splitlines()
	            if " header_crc" in one and "variant" in one)
	old  = now.replace(line, line.replace("0..2", "0.. "))
	assert old != now
	assert wire.compare(old, now).findings == []
	other = old.replace("header_crc case 1: crc16 u16", "header_crc case 1: crc16 u8")
	assert other != old
	assert wire.compare(other, now).breaking


def test_where_a_pointer_goes_on_is_compared() -> None:
	found = _compared(_example("dnsname"), "(form == 3) at", "(form == 2) at")
	assert [one.kind for one in found] == ["breaking"]
	assert "the same bytes continue somewhere else" in found[0].detail


def test_a_grammars_pattern_is_compared() -> None:
	text = ('target buffer;\ngrammar word = "[a-z]+";\n'
	        "struct r { u8 n; u8 s[n] [matches = word]; }\n")
	(found,) = _compared(text, "[a-z]+", "[a-y]+")
	assert found.kind == "backward" and "different words" in found.detail


NAMES = """target buffer;
endian big;
struct name { u8 text[] until "\\0"; }
struct r { u8 k; name all[remaining] max 3; }
struct s { u8 k; variant v switch (k) {
	case 1: name each[remaining] max 4;
	default: error;
} }
"""


@pytest.mark.parametrize("old, new, kind", [
	("max 3", "max 5", "forward"), ("max 3", "max 2", "backward"),
	("max 4", "max 5", "forward"), (" max 3", "", "forward"),
])
def test_how_many_elements_of_no_longest_form_is_stated(old: str, new: str,
		kind: str) -> None:
	"""Every reader counts them (26.1802), and no width says how many
	(26.1824)."""
	(found,) = _compared(NAMES, old, new)
	assert found.kind == kind and "max-count=" in found.detail
	now = _signature(NAMES)
	assert wire.compare(now.replace(" max-count=3", "")
	                    .replace(" max-count=4", ""), now).findings == []


@pytest.mark.parametrize("text", [RULES, ARMS, _example("tiff"),
                                  _example("cbor")])
def test_a_signature_from_before_these_facts_reads_as_unchanged(
		text: str) -> None:
	"""A contract already committed states none of them, and an unchanged
	schema breaks nothing in it."""
	import re

	now = _signature(text)
	old = re.sub(r"( case \w+: \w+ \w+) .*", r"\1", now)
	old = re.sub(r"  little=0x\S+ big=0x\S+| depth=\w+| where \w+=\d+", "", old)
	assert old != now
	assert wire.compare(old, now).findings == []


def test_the_command_says_an_older_contract_states_less(tmp_path: Path) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text(RULES, encoding="ascii")
	held = tmp_path / "unit.situ.wire"
	held.write_text(_signature(RULES).replace(" where CAP=9", ""),
	                encoding="ascii")
	ran = subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "wire",
	                      "--check", str(schema)], capture_output=True,
	                     text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr
	assert "states less than this situc does" in ran.stderr

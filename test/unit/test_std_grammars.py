"""`std/grammars.situ` accepts what its standards allow (26.1473).

Each grammar is held to strings its standard names valid and invalid,
written by hand from the RFC or specification the grammar's comment
cites -- the reference is the document, not another regex.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest							# noqa: E402

from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402

GRAMMARS = solve(parse_text(
	(ROOT / "std" / "grammars.situ").read_text(encoding="ascii"),
	"std/grammars.situ")).env.grammars

#: grammar -> (accepted, refused).
CASES: dict[str, tuple[list[bytes], list[bytes]]] = {
	"hostname": (
		[b"example.com", b"a", b"a-b.c", b"xn--bcher-kva.example.",
		 b"a1.b2.c3", b"A" * 63],
		[b"-a.com", b"a-.com", b"a..b", b".a", b"a b", b"a_b", b"A" * 64,
		 b""]),
	"ipv4_dotted": (
		[b"0.0.0.0", b"255.255.255.255", b"10.1.2.3", b"192.168.0.1"],
		[b"256.1.1.1", b"01.2.3.4", b"1.2.3", b"1.2.3.4.5", b"0x7f.0.0.1",
		 b"1.2.3.04"]),
	"http_token": (
		[b"GET", b"Content-Length", b"x-y_z!"],
		[b"", b"a b", b"a:b", b"a\x00", b"a\r"]),
	"http_field_value": (
		[b"text/html; q=0.9", b"", b" x ", b"caf\xc3\xa9", b"a\tb"],
		[b"a\rb", b"a\nb", b"a\x00b", b"a\x7fb", b"\x01"]),
	"http_target": (
		[b"/", b"/a?b=c", b"http://x/y%20z", b"*"],
		[b"", b"/a b", b"/\xc3\xa9", b"/\r"]),
	"mqtt_topic_name": (
		[b"a/b/c", b"/", b"sport/tennis/player1", b"a b"],
		[b"", b"a/+/c", b"a/#", b"a\x00b"]),
	"mqtt_topic_filter": (
		[b"#", b"+", b"a/+/c", b"sport/#", b"/", b"+/+", b"/#", b"a//b",
		 b"/a", b"/+/#"],
		[b"", b"a#", b"a/#/b", b"sport+", b"a/b#", b"#/a", b"+a", b"/a#"]),
	"base64": (
		[b"", b"QQ==", b"QUI=", b"QUJD", b"QUJDRA=="],
		[b"Q", b"QQ=", b"QUJDR", b"QQ==QQ==", b"QU JD"]),
	"relative_path": (
		[b"a", b"a/b", b"a/b/", b".hidden", b"a/.../b", b"./a", b"a/.b",
		 b"..a/b"],
		[b"", b"/a", b"a/../b", b"..", b"../a", b"a//b", b"a\x00b",
		 b"a/.."]),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_a_std_grammar_follows_its_standard(name: str) -> None:
	dfa = GRAMMARS[name]
	accepted, refused = CASES[name]
	assert [one for one in accepted if not dfa.matches(one)] == []
	assert [one for one in refused if dfa.matches(one)] == []

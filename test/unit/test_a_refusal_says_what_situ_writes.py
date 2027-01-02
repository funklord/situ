"""A refusal says what situ writes where another language writes this (26.2120).

`uint32_t x;`, `u8 x if (flag);`, `bit len[4]` are each right somewhere. Told
"unknown type", "expected `;`" or "not declared yet", somebody new to situ has
to find what is right here; so the note says it, and each is compiled below.
"""

from __future__ import annotations

import pytest

from situc import guesses
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.requirements import discharge
from situc.resolve import resolve

HEAD = "target buffer;\nendian big;\nbit_order msb_first;\n"
WANT = "`bit len[4]` is 4 bits, each by itself: `u4 len` is a number of 4 bits"


@pytest.mark.parametrize("text", [
	"struct s { bit len[4]; bit more[4]; u8 m[len]; }",
	"struct s { bit len[4]; bit more[4];"
	" variant v switch (len) { case 1: u8 x; default: u16 y; } }",
	"struct h { bit len[4]; bit more[4]; } struct s { h head; u8 m[head.len]; }",
	"struct h { bit len[4]; bit more[4]; } struct s { h head;"
	" variant v switch (head.len) { case 1: u8 x; default: u16 y; } }",
])
def test_the_refusal_says_how_a_number_is_written(text: str) -> None:
	with pytest.raises(SituError) as raised:
		solve(parse_text(HEAD + text))
	assert WANT in raised.value.diagnostic.notes
	solve(parse_text(HEAD + text.replace("bit len[4]", "u4 len")))


def test_a_name_nobody_declared_is_told_nothing_of_bits() -> None:
	with pytest.raises(SituError) as raised:
		solve(parse_text(HEAD + "struct s { bit len[8]; u8 m[other]; }"))
	assert not any("each by itself" in one
	               for one in raised.value.diagnostic.notes)


#: What was written, what the note says of it, and the same as situ takes it.
WRITTEN = [
	("struct s(u8 n) { u8 m[n]; }",
	 "struct s { parameter u16 n [stream]; u8 text[n]; }",
	 "struct s { parameter u16 n [stream]; u8 text[n]; }"
	 " struct t { u8 length; s(n = length) m; }"),
	("struct s { bit<4> a; bit<4> b; }", "`u4 name`",
	 "struct s { u4 a; u4 b; }"),
	("struct s { u8 a; reserved u8 gap[4]; }", "`reserved u8[4];`",
	 "struct s { u8 a; reserved u8[4]; }"),
	("struct s { u8 a; variant v switch (remaining > 0)"
	 " { case 1: u8 x; default: error; } }", "switch (remaining) { case 0:",
	 "struct n { } struct s { u8 a; variant v switch (remaining)"
	 " { case 0: n no; default: u8 x; } }"),
	("struct s { uint32_t x; }", "`u32`", "struct s { u32 x; }"),
	("struct s { uint8 x; }", "`u8`", "struct s { u8 x; }"),
	("struct s { int16_t x; }", "`i16`", "struct s { i16 x; }"),
	("struct s { s32 x; }", "`i32`", "struct s { i32 x; }"),
	("struct s { unsigned x; }", "`u32`", "struct s { u32 x; }"),
	("struct s { u16le x; }", "`u16 n [endian = little];`",
	 "struct s { u16 n [endian = little]; }"),
	("struct s { be32 x; }", "`endian big;`", "struct s { u32 x; }"),
	("struct s { double x; }", "`f64`", "struct s { f64 x; }"),
	("struct s { char name[16]; }", "`u8 name[16] [encoding = ascii];`",
	 "struct s { u8 name[16] [encoding = ascii]; }"),
	("struct s { string name; }", "`u8 name[n] [encoding = utf8];`",
	 "struct s { u8 n; u8 name[n] [encoding = utf8]; }"),
	("struct s { cstring name; }", "`u8 name[] until '\\0';`",
	 "struct s { u8 name[] until '\\0'; }"),
	("struct s { varint n; }",
	 "`varint_type number { encoding = leb128; max_bits = 64; }`",
	 "varint_type number { encoding = leb128; max_bits = 64; }"
	 " struct s { number n; }"),
	("struct s { u8[4] x; }", "`u8 name[4];`", "struct s { u8 name[4]; }"),
	("struct s { a: u8; }", "`u8 a;`", "struct s { u8 a; }"),
	("struct s { u8 x[]; }", "`[remaining]`", "struct s { u8 x[remaining]; }"),
	("struct s { u8 a, b; }", "`u8 a; u8 b;`", "struct s { u8 a; u8 b; }"),
	("struct s { u8 x = 7; }", "`[must_eq = 7]`",
	 "struct s { u8 x [must_eq = 7]; }"),
	("struct s { u8 x == 7; }", "`[must_eq = 7]`",
	 "struct s { u8 x [must_eq = 7]; }"),
	("struct s { u8 x[4] = \"RIFF\"; }", "`preamble u8[4] = \"RIFF\";`",
	 "struct s { preamble u8[4] = \"RIFF\"; }"),
	("struct s { u8 x [min 1]; }", "`[min = ...]`",
	 "struct s { u8 x [min = 1]; }"),
	("struct s { u32 off; u8 d[4] @ off; }", "`u8 name[4] at offset;`",
	 "struct s { u32 offset; u8 name[4] at offset; }"),
	("struct s { u8 flag; u8 x if (flag); }", "`variant x switch (flag)"
	 " { case 0: nothing none; default: u8 there; }`",
	 "struct nothing { } struct s { u8 flag; variant x switch (flag)"
	 " { case 0: nothing none; default: u8 there; } }"),
	("struct s { u8 flag; if (flag) { u8 x; } }", "an arm",
	 "struct s { u8 flag; }"),
	("struct s { u8 a; optional u8 x; }", "an arm", "struct s { u8 a; }"),
	("struct s { u8 kind; switch (kind) { case 1: u8 a; default: error; } }",
	 "`variant body switch (kind) { case 1: u8 a; default: error; }`",
	 "struct s { u8 kind; variant body switch (kind)"
	 " { case 1: u8 a; default: error; } }"),
	("struct s { u8 a; union { u8 x; u8 y; } both; }", "a `variant`",
	 "struct s { u8 a; }"),
	("struct s { struct { u8 x; } p; }", "`struct point { u8 x; }`",
	 "struct point { u8 x; } struct s { point p; }"),
	("struct s { u8 k; variant v switch (k) { case 1: { u8 a; u8 b; }"
	 " default: error; } }", "`struct pair { u8 a; u8 b; }`",
	 "struct pair { u8 a; u8 b; } struct s { u8 k; variant v switch (k)"
	 " { case 1: pair both; default: error; } }"),
	("struct s { u8 n; assert n > 3; }",
	 "`when s.n <= 3 refuse too_few \"at least four\";`",
	 "struct s { u8 n; } when s.n <= 3 refuse too_few \"at least four\";"),
	("struct s { u8 n; require n > 3; }", "`u8 n [min = 4];`",
	 "struct s { u8 n [min = 4]; }"),
	("struct s { u8 a; align(4); }", "`pad_to(4);`",
	 "struct s { u8 a; pad_to(4); }"),
	("struct s { u8 a; pad 3; }", "`reserved u8[3];`",
	 "struct s { u8 a; reserved u8[3]; }"),
	("struct s { u8 k; variant body (k) { } }", "`variant body switch (kind)",
	 "struct s { u8 kind; variant body switch (kind)"
	 " { case 1: u8 a; default: error; } }"),
	("struct s { u8 k; variant v switch (k) { 1 => u8 a; } }",
	 "`case 1: u8 a;`", "struct s { u8 k; variant v switch (k)"
	 " { case 1: u8 a; default: error; } }"),
	("const u8 limit = 3;", "`const limit = 3;`", "const limit = 3;"),
	("#define limit 3", "`const limit = 3;`", "const limit = 3;"),
	("packet header { u8 a; }", "`struct header { u8 a; }`",
	 "struct header { u8 a; }"),
	("rule s.n > 3;", "`when s.n > 3 refuse too_many \"at most three\";`",
	 "struct s { u8 n; } when s.n > 3 refuse too_many \"at most three\";"),
	("enum e : u8 { a = 1; b = 2; }", "`a = 1, b = 2`",
	 "enum e : u8 { a = 1, b = 2 }"),
	("struct s { u8 n; let m = n * 4; u8 d[m]; }", "`let u32 m = ...;`",
	 "struct s { u8 n; let u32 m = n * 4; u8 d[m]; }"),
	("struct e { u8 kind; } struct s { e each[] while kind != 0; }",
	 "`entry each[] while (kind != 0);`", "struct entry { u8 kind; }"
	 " struct s { entry each[] while (kind != 0); }"),
	("struct s { u8 d[] until eof; }", "`u8 rest[remaining];`",
	 "struct s { u8 rest[remaining]; }"),
	("struct s { u8 k; variant v switch (k) { case 1: u8 a; default: pass; } }",
	 "`nothing none;`, with `struct nothing { }`", "struct nothing { }"
	 " struct s { u8 k; variant v switch (k)"
	 " { case 1: u8 a; default: nothing none; } }"),
	("struct s { u8 a; u8; }", "`reserved u8;`",
	 "struct s { u8 a; reserved u8; }"),
	("struct s { u8 a : 4; u8 b : 4; }", "`u4 high; u4 low;`",
	 "struct s { u4 high; u4 low; }"),
	("struct t { parameter u8 n [stream]; u8 d[n]; }"
	 " struct s { u8 length; t m(length); }", "`t(n = length) m;`",
	 "struct t { parameter u8 n [stream]; u8 d[n]; }"
	 " struct s { u8 length; t(n = length) m; }"),
	("struct t { parameter u8 n [stream]; u8 d[n]; } struct s { u8 a; t m; }",
	 "`t(n = ...) m`", "struct t { parameter u8 n [stream]; u8 d[n]; }"
	 " struct s { u8 a; t(n = a) m; }"),
	("enum e : u8 { a = 1 } struct s { e k; variant v switch (k)"
	 " { case a: u8 x; default: error; } }", "`e.a`",
	 "enum e : u8 { a = 1 } struct s { e k; variant v switch (k)"
	 " { case e.a: u8 x; default: error; } }"),
	("struct s { u8 t[4] [encoding = utf-8]; }", "`utf8`",
	 "struct s { u8 t[4] [encoding = utf8]; }"),
	("struct s { u8 t[4] [ascii]; }", "`[encoding = ascii]`",
	 "struct s { u8 t[4] [encoding = ascii]; }"),
	("struct s { u8 n [one_of = 1]; }", "`enum kind : u8 { a = 1, b = 7 }`",
	 "enum kind : u8 { a = 1, b = 7 } struct s { kind n; }"),
	("struct s { u8 n [range = 4]; }", "`[min = 1, max = 4]`",
	 "struct s { u8 n [min = 1, max = 4]; }"),
	("struct s { u8 body[4]; u32 c [checksum = crc32]; }",
	 "`checksum u8 sum[4] covers(body) is crc32;`",
	 "codec crc32 { kernel = polynomial(width = 32, poly = 0x04C11DB7,"
	 " init = 0xFFFFFFFF, xorout = 0xFFFFFFFF, reflect); } impl crc32 derived;"
	 " struct s { authenticated body { u8 a[4]; }"
	 " checksum u8 sum[4] covers(body) is crc32; }"),
	*(("struct s { u8 n; } when " + told + ' refuse no "no";', said,
	   "struct s { u8 n; } when " + right + ' refuse no "no";')
	  for told, said, right in (
		("s.n = 3", "`when s.n == 3", "s.n == 3"),
		("s.n == 3 and s.n == 4", "`&&` and `||`", "s.n > 3 && s.n < 9"),
		("s.n in (1, 2)", "`s.n == 1 || s.n == 2`", "s.n == 1 || s.n == 2"),
		("not s.n", "`when !(s.n == 3)", "!(s.n == 3)"),
		("s.n > 3,", "right behind the condition", "s.n > 3"))),
	('struct s { u8 n; } if s.n > 3 refuse no "no";', "`when s.n > 3 refuse",
	 'struct s { u8 n; } when s.n > 3 refuse too_many "at most three";'),
	('struct k { u8 v; } struct s { u8 n; k each[n]; }'
	 ' when s.each.v == 3 refuse no "no";', "`all(e in s.each: e.v == 3)`",
	 'struct k { u8 v; } struct s { u8 n; k each[n]; }'
	 ' when all(e in s.each: e.v == 3) refuse no "no";'
	 ' when s.each[0].v == 4 refuse one "no";'),
	("struct s { u8 a; };", "no `;`", "struct s { u8 a; }"),
	("enum kind { a = 1 }", "`enum kind : u8 { a = 1 }`",
	 "enum kind : u8 { a = 1 }"),
	("enum kind : u8 { a, b }", "`a = 0, b = 1`",
	 "enum kind : u8 { a = 0, b = 1 }"),
	("struct s { u8 a; } [packed];", "struct header [endian = little]",
	 "struct header [endian = little] { u16 a; }"),
	("struct s { u8 a; } }", "has its `}` already", "struct s { u8 a; }"),
	("bit_order lsb; struct s { u1 a; u7 b; }", "`bit_order lsb_first;`",
	 "bit_order lsb_first; struct s { u1 a; u7 b; }"),
	("bit_order msb; struct s { u1 a; u7 b; }", "`bit_order msb_first;`",
	 "bit_order msb_first; struct s { u1 a; u7 b; }"),
	("namespace x; struct s { u8 a; }", "namespace wire { struct a",
	 "namespace wire { struct a { u8 b; } }"),
	("import <x.situ>;", 'import std \\"std/kernels.situ\\";'
	 .replace("\\", ""), 'import std "std/kernels.situ";'),
	("struct s { u8 a[1..4]; }", "u8 n [min = 1, max = 4]; u8 a[n];",
	 "struct s { u8 n [min = 1, max = 4]; u8 a[n]; }"),
	("struct s { u8 a [range = 1..3]; }", "`[min = 1, max = 4]`",
	 "struct s { u8 a [min = 1, max = 4]; }"),
	("struct s { u16 a [little]; }", "`[endian = little]`",
	 "struct s { u16 a [endian = little]; }"),
	("struct s { u8 n; u8 b[n] utf8; }", "`[encoding = utf8]`",
	 "struct s { u8 n; u8 b[n] [encoding = utf8]; }"),
	("struct s { u8 n; repeat n { u8 b; } }", "entry all[n];",
	 "struct entry { u8 key; } struct s { u8 n; entry all[n]; }"),
	("struct s { bytes a; }", "`u8 data[remaining];`",
	 "struct s { u8 data[remaining]; }"),
	("struct s { u8 body[4]; u8 crc[4] covers(body); }",
	 "checksum u8 sum[4] covers(body) is crc32;",
	 'import std "std/kernels.situ"; struct s { authenticated body { u8 b[4]; }'
	 " checksum u8 sum[4] covers(body) is crc32; }"),
	("struct s { u8 a; u8 m[sizeof(a)]; }", "`size(m)`",
	 "struct s { u8 a; } assert size(s.a) == 1;"),
	("struct s { i8 a; u8 m[abs(a)]; }", "`max(n, -n)`",
	 "struct s { i8 n [min = -9, max = 9]; u8 m[max(n, -n)]; }"),
]


@pytest.mark.parametrize("text, said, taken", WRITTEN)
def test_a_refusal_proposes_what_situ_takes(text: str, said: str,
		taken: str) -> None:
	with pytest.raises(SituError) as raised:
		solve(parse_text(HEAD + text))
	assert any(said in one for one in raised.value.diagnostic.notes), \
		raised.value.diagnostic
	solve(parse_text(HEAD + taken))


@pytest.mark.parametrize("name", sorted(guesses.IN_A_STRUCT))
def test_a_struct_may_have_such_a_name(name: str) -> None:
	"""None of these words is reserved, and a schema may have used one."""
	if name == "struct":
		return
	solve(parse_text(HEAD + f"""
struct {name} {{ parameter u8 n [stream]; u8 m[n]; }}
struct s {{ u8 a; {name}(n = a) first; {name}(n = 2) pair[2]; u8 z; }}
"""))
	solve(parse_text(HEAD + f"struct {name} {{ u8 x; }}\n"
	                 f"struct s {{ {name} one; {name} two[2]; }}"))


@pytest.mark.parametrize("name", ["u128", "crc32", "le65", "intent", "u0"])
def test_a_type_of_no_known_kind_gets_no_proposal(name: str) -> None:
	assert guesses.type_note(name) is None


def test_another_order_and_another_target_are_told_apart() -> None:
	"""The header every other case stands under has both."""
	for text, said in (("target network;", "`target buffer;`"),
	                   ("endian network;", "`endian big;`"),
	                   ("target device;", "`target mmio;`")):
		with pytest.raises(SituError) as raised:
			parse_text(text)
		assert any(said in one for one in raised.value.diagnostic.notes), text


def test_an_assert_of_a_field_is_told_of_the_rule() -> None:
	parsed = parse_text(HEAD + "struct s { u8 a; } assert s.a == 3;")
	with pytest.raises(SituError) as raised:
		discharge(parsed, resolve(parsed, solve(parsed)))
	assert any("when s.n != 3 refuse not_three" in one
	           for one in raised.value.diagnostic.notes)
	solve(parse_text(HEAD + "struct s { u8 n; } when s.n != 3 refuse "
	                 'not_three "three, always";'))


def test_a_field_named_as_an_attribute_is_told_nothing_of_it() -> None:
	"""`value` is a likely name for a field somebody forgot."""
	with pytest.raises(SituError) as raised:
		solve(parse_text(HEAD + "struct s { u8 a[value]; }"))
	assert not any("must_eq" in one for one in raised.value.diagnostic.notes)

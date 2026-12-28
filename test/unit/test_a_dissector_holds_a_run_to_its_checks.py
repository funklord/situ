"""A dissector says why `validate` refuses a run (26.1838).

26.1701 gave each value check an expert item, and a run kept its silence:
an enum's elements, packed decimal's digits past the first element, a text
with no NUL in its capacity, digits the message counts, a token's word, a
pad's bounds. So did a member's bound over another field and one past
2^53, and an encoding the message itself names.

Asked of tshark, the consumer, at a fixed offset and behind a member the
data sizes. Each frame's refusal is written here by hand, and the walker's
verdict is held to it too, member and check.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from test_a_dissector_holds_a_value_to_its_check import shown_by_tshark, \
	walker_says
from walker import report

TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

HEAD = """target buffer;
endian big;
bit_order msb_first;
enum kind : u8 { a = 1, b = 2 }
enum wide : u16 { p = 1, q = 0x102 }
enum signed_kind : i8 { m = -1, o = 1 }
tokens verb { get = "GET", put = "PUT" }
tokens fold [case_insensitive] { yes = "yes", no = "no" }
tokens open_verb { get = "GET", default = pass }
tokens charset { utf8 = "u", ascii = "c" }
"""

#: Each shape's members, over a `u8 n` before them, and its frames from
#: there on with the check each breaks: `(n, bytes, (member, check))`.
SHAPES: dict[str, tuple[str, list[tuple[int, str, tuple[str, str] | None]]]] \
	= {
	"enum_counted": ("kind x[n]; u8 z;", [
		(2, "0102 09", None), (0, "09", None),
		(2, "0103 09", ("x", "enum_each"))]),
	"enum_fixed": ("kind x[3]; u8 z;", [
		(0, "010201 09", None), (0, "010209 09", ("x", "enum_each"))]),
	"enum_rest": ("kind x[remaining];", [
		(0, "010201", None), (0, "010200", ("x", "enum_each"))]),
	"enum_wide": ("wide x[n]; u8 z;", [
		(2, "0001 0102 09", None), (2, "0001 0201 09", ("x", "enum_each"))]),
	"enum_signed": ("signed_kind x[n]; u8 z;", [
		(2, "0101 09", None), (2, "0102 09", ("x", "enum_each"))]),
	"bcd_counted": ("bcd2 x[n]; u8 z;", [
		(2, "1299 0f", None), (2, "129a 09", ("x", "digits")),
		(2, "a212 09", ("x", "digits"))]),
	"bcd_rest": ("bcd4 x[remaining];", [
		(0, "1234 5678", None), (0, "1234 567f", ("x", "digits"))]),
	"bcd_sixteen": ("bcd16 x; u8 z;", [
		(0, "1234567890123456 0a", None),
		(0, "12345678901234f6 09", ("x", "digits"))]),
	"digits": ("decimal u16 x[n]; u8 z;", [
		(3, "313233 09", None), (3, "313a33 09", ("x", "digits")),
		(5, "3635353335 09", None), (5, "3635353336 09", ("x", "digits")),
		(0, "09", ("x", "digits"))]),
	"digits_bound": ("decimal u16 x[n] [max = 20]; u8 z;", [
		(2, "3230 09", None), (2, "3231 09", ("x", "max"))]),
	"digits_signed": ("decimal i16 x until \"a\" [min = -5]; u8 z;", [
		(0, "2d35 61 09", None), (0, "2d36 61 09", ("x", "min"))]),
	"digits_rest": ("decimal u16 x[remaining] [max = 20];", [
		(0, "3230", None), (0, "3231", ("x", "max")),
		(0, "32", None), (0, "3a", ("x", "digits"))]),
	"digits_until": ("decimal u16 x until \"a\" [max = 20]; u8 z;", [
		(0, "3230 61 09", None), (0, "3231 61 09", ("x", "max"))]),
	"digits_more": ("decimal u16 x[n + 1]; u8 z;", [
		(1, "3233 09", None), (1, "323a 09", ("x", "digits"))]),
	"word_until": ("verb x until \"a\"; u8 z;", [
		(0, "474554 61 09", None), (0, "474555 61 09", ("x", "must_eq")),
		(0, "676574 61 09", ("x", "must_eq"))]),
	"word_folded": ("fold x[n]; u8 z;", [
		(3, "594573 09", None), (3, "594574 09", ("x", "must_eq"))]),
	"word_open": ("open_verb x[n]; u8 z;", [
		(3, "474555 09", None)]),
	"word_rest": ("verb x[remaining];", [
		(0, "505554", None), (0, "5055", ("x", "must_eq"))]),
	"pad": ("pad_random(1, 3) u8[remaining];", [
		(0, "07", None), (0, "070707", None),
		(0, "07070707", ("pad", "pad_max"))]),
	"reserved": ("reserved u8[remaining];", [
		(0, "0000", None), (0, "0001", ("reserved0", "must_be_zero"))]),
	"footprint": ("u8 x[n] [size = 3]; u8 z;", [
		(3, "010203 09", None), (4, "010203 09", ("x", "fits_frame"))]),
	"over_field": ("u8 x [max = n + 1]; u8 z;", [
		(4, "05 09", None), (4, "06 09", ("x", "max"))]),
	"least_field": ("i16 x [min = n]; u8 z;", [
		(4, "0004 09", None), (4, "ffff 09", ("x", "min"))]),
	"most_long": ("u64 x [max = 0x0100000000000001]; u8 z;", [
		(0, "0100000000000001 09", None),
		(0, "0100000000000002 09", ("x", "max")),
		(0, "ff00000000000000 09", ("x", "max"))]),
	"least_long": ("i64 x [min = -0x0100000000000001]; u8 z;", [
		(0, "feffffffffffffff 09", None), (0, "0000000000000000 09", None),
		(0, "fefffffffffffffe 09", ("x", "min"))]),
	"ones_long": ("reserved u56 [must_be_one]; u8 z;", [
		(0, "ffffffffffffff 09", None),
		(0, "fffffffffffffe 09", ("reserved0", "must_be_one"))]),
	"encoded": ("charset c until \"a\"; u8 x[] until \"b\""
	            " [encoding = from(c)];", [
		(0, "75 61 c3a9 62", None),
		(0, "63 61 c3a9 62", ("x", "encoding")),
		(0, "7a 61 c3a9 62", ("c", "must_eq"))]),
}

#: Where a NUL is asked is where the capacity stands at a fixed offset.
NUL = """struct at_named {
	u8 n;
	u8 x[3] [nul_terminated];
	u8 z;
}
"""

#: The walker's name for a check the expert names by its attribute.
WALKER = {"zero_run": "must_be_zero"}


def _schema() -> str:
	"""Each shape at a fixed offset, and behind a member the data sizes."""
	return HEAD + NUL + "".join(
		f"struct at_{name} {{ u8 n; {text} }}\n"
		f"struct moved_{name} {{ u8 n; u8 v; u8 s[v]; {text} }}\n"
		for name, (text, _) in SHAPES.items())


def _cases() -> list[tuple[str, str, tuple[str, str] | None]]:
	cases: list[tuple[str, str, tuple[str, str] | None]] = [
		("at_named", "00 610000 09", None),
		("at_named", "00 616200 09", None),
		("at_named", "00 616263 00", ("x", "nul_terminated"))]
	for name, (_, frames) in SHAPES.items():
		for count, rest, wanted in frames:
			cases.append((f"at_{name}", f"{count:02x} {rest}", wanted))
			cases.append((f"moved_{name}", f"{count:02x} 02 0707 {rest}",
			              wanted))
	return cases


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_what_validate_refuses_of_a_run_is_malformed(tmp_path: Path) -> None:
	cases = _cases()
	said, image = shown_by_tshark(tmp_path, _schema(), cases)
	wrong = []
	for (struct, frame, wanted), experts in zip(cases, said):
		want = set() if wanted is None \
			else {f"situ.{struct}.{wanted[0]}_{wanted[1]}"}
		if experts != want:
			wrong.append(f"{struct} {frame}: tshark says {sorted(experts)},"
			             f" wanted {sorted(want)}")
		walked = walker_says(image, struct, bytes.fromhex(frame))
		if isinstance(walked, tuple):
			walked = (walked[0].strip("<>"),
			          WALKER.get(walked[1], walked[1]))
			# Packed decimal's digits are its reading's, without a check's
			# name of their own.
			if "bcd" in struct and walked[1] == "bounds":
				walked = (walked[0], "digits")
		if walked != (report.CLEAN if wanted is None else wanted):
			wrong.append(f"{struct} {frame}: the walker says {walked}")
	assert not wrong, "\n".join(wrong)

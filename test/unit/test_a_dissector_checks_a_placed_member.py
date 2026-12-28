"""A dissector holds a member placed by `at` to its checks (26.1839).

`u8 x at o [max = 5];` was shown where the message puts it and held to
nothing, so what `validate` refuses of it was not said: its value, its
enum, its class, its grammar, its encoding, its digits, nor that the
message does not hold it. A class was even asked of no bytes, from where
the walk stood.

A placed member with no check is left to its accessor by every reader, so
one past the end is not refused (9.8). The walker is held to each verdict.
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
tokens verb { get = "GET", put = "PUT" }
grammar word = "[a-c]+(-[a-c]+)*";
struct pair { u8 l; u8 r [max = 9]; }
"""

#: A member over `u8 n` and `u8 o`, at `o`, and the frames after them.
PLACED: dict[str, tuple[str, list[tuple[int, int, str, str | None]]]] = {
	"value":   ("u8 x at o [max = 5];", [
		(0, 3, "ff05", None), (0, 3, "0006", "x_max"),
		(0, 9, "0000", "x_fits_frame")]),
	"over":    ("u8 x at o [max = n];", [
		(5, 3, "ff05", None), (5, 3, "0006", "x_max")]),
	"known":   ("kind x at o;", [
		(0, 3, "ff02", None), (0, 3, "0103", "x_enum_known")]),
	"packed":  ("bcd2 x[n] at o;", [
		(2, 3, "ff1299", None), (2, 3, "00129a", "x_digits"),
		(9, 3, "ff1299", None)]),
	"class":   ("u8 x[n] at o [chars = \"a-c\"];", [
		(2, 3, "ff6162", None), (2, 3, "616164", "x_chars"),
		(9, 3, "ff6162", "x_fits_frame"), (0, 9, "ffff", "x_fits_frame"),
		(0, 5, "ffff61", None)]),
	"ordered": ("u16 x[n] at o [ascending];", [
		(2, 3, "ff01020103", None), (2, 3, "ff01030102", "x_out_of_order"),
		(2, 3, "0001020103ff", None), (9, 3, "ff0102", "x_fits_frame")]),
	"rest":    ("u8 x[remaining] at o [chars = \"a-c\"];", [
		(0, 3, "ff6162", None), (0, 3, "ff6164", "x_chars"),
		(0, 5, "ffff61", None), (0, 6, "ffff61", "x_fits_frame")]),
	"grammar": ("u8 x[n] at o [matches = word];", [
		(3, 3, "ff612d62", None), (3, 3, "ff61622d", "x_matches")]),
	"encoded": ("u8 x[n] at o [encoding = utf8];", [
		(2, 3, "ffc3a9", None), (2, 3, "61c3c3", "x_encoding")]),
	"token":   ("verb x[n] at o;", [
		(3, 3, "ff474554", None), (3, 3, "ff474555", "x_must_eq")]),
	"stated":  ("u8 x[n] at o [size = 3, encoding = ascii];", [
		(2, 3, "ff6162ff", None), (2, 3, "ff61ff61", "x_encoding"),
		(4, 3, "ff61626364", "x_fits_frame")]),
	"bare":    ("u16 x[n] at o;", [
		(1, 3, "ff0102", None), (9, 3, "ff0102", None)]),
	"nested":  ("pair x at o;", [
		(0, 3, "ff0109", None), (0, 9, "ff0109", "x_fits_frame")]),
}


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_a_member_placed_by_at_is_held_to_its_checks(tmp_path: Path) -> None:
	schema = HEAD + "".join(
		f"struct {name} {{ u8 n; u8 o; {text} u8 z; }}\n"
		for name, (text, _) in PLACED.items())
	cases = [(name, f"{count:02x}{place:02x}{rest}", broken)
	         for name, (_, frames) in PLACED.items()
	         for count, place, rest, broken in frames]
	said, image = shown_by_tshark(tmp_path, schema, cases)
	wrong = []
	for (struct, frame, broken), experts in zip(cases, said):
		want = set() if broken is None else {f"situ.{struct}.{broken}"}
		if experts != want:
			wrong.append(f"{struct} {frame}: tshark says {sorted(experts)},"
			             f" wanted {sorted(want)}")
		walked = walker_says(image, struct, bytes.fromhex(frame))
		if (walked != report.CLEAN) != (broken is not None):
			wrong.append(f"{struct} {frame}: the walker says {walked}")
	assert not wrong, "\n".join(wrong)


INNER = HEAD + """struct inner {
	u8 n;
	u8 o;
	u8 x at o [max = n];
	u8 y[n] at o [chars = "a-c"];
}
struct outer {
	u8    lead;
	inner held;
	u8    z;
}
"""


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_a_place_in_a_nested_struct_is_the_messages(tmp_path: Path) -> None:
	"""`at` counts from the message's first byte (9.8), and the bound from
	the struct's own: `x` is read there and `n` here."""
	cases = [("outer", "00 00 05 07 ff 00", None),
	         ("outer", "00 01 04 61 ff 61", "situ.inner.x_max"),
	         ("outer", "00 61 09 ff ff 61", "situ.inner.x_fits_frame"),
	         ("outer", "00 62 04 61" + "61" * 98, None),
	         ("outer", "00 62 04 61" + "61" * 97 + "64",
	          "situ.inner.y_chars")]
	said, image = shown_by_tshark(tmp_path, INNER, cases)
	wrong = []
	for (struct, frame, broken), experts in zip(cases, said):
		if (broken is None) != (not experts) \
				or broken is not None and broken not in experts:
			wrong.append(f"{frame}: tshark says {sorted(experts)},"
			             f" wanted {broken}")
		walked = walker_says(image, struct, bytes.fromhex(frame))
		if (walked != report.CLEAN) != (broken is not None):
			wrong.append(f"{frame}: the walker says {walked}")
	assert not wrong, "\n".join(wrong)

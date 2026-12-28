"""A dissector holds the selected arm's member to its value (26.1839).

26.1734 checked an arm's bytes -- its class, grammar, encoding, delimiter
and digits -- and no value: an arm's number below its `[min]`, one its
enum does not name, a reserved one not zero, a word its token set does not
list were all shown as if they were well. And in a variant that states its
own size the arm was shown over the whole of it, a `u16` of five bytes,
and one cut short by it was not said.

The walker names the variant for a refusal inside an arm, with no check,
so each frame is held to its verdict alone, and tshark's experts to the
check the frame breaks. Where the walker cannot say, a bound over a field,
the frame's refusal is generated Python's.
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
"""

#: An arm's text, over a `u8 n`, and its frames: `(n, bytes, check)`.
ARMS: dict[str, tuple[str, list[tuple[int, str, str | None]]]] = {
	"least":    ("u8 x [min = 2];", [
		(0, "02", None), (0, "01", "x_min")]),
	"most":     ("i16 x [max = 5];", [
		(0, "fff0", None), (0, "0006", "x_max")]),
	"equal":    ("u16 x [must_eq = 0x0102];", [
		(0, "0102", None), (0, "0201", "x_must_eq")]),
	"known":    ("kind x;", [
		(0, "02", None), (0, "03", "x_enum_known")]),
	"zero":     ("reserved u8;", [
		(0, "00", None), (0, "01", "reserved0_must_be_zero")]),
	"bytes":    ("u8 x[2] [must_eq = \"ab\"];", [
		(0, "6162", None), (0, "6163", "x_must_eq")]),
	"word":     ("verb x until \"a\";", [
		(0, "505554 61", None), (0, "505555 61", "x_must_eq")]),
	"number":   ("decimal u32 x[n];", [
		(2, "3132", None), (2, "313a", "x_digits"), (0, "", "x_digits")]),
	"numbered": ("decimal u16 x[n] [max = 20];", [
		(2, "3230", None), (2, "3231", "x_max")]),
	"real":     ("f32 x [max = 5];", [
		(0, "40a00000", None), (0, "31320000", None),
		(0, "40b00000", "x_max")]),
	"double":   ("f64 x [min = 2];", [
		(0, "4000000000000000", None), (0, "3fffffffffffffff", "x_min")]),
	"run":      ("u8 x[n] [chars = \"a-c\"];", [
		(2, "6162", None), (2, "6164", "x_chars")]),
}


def _schema() -> str:
	arms = ""
	for name, (text, _) in ARMS.items():
		for kind, size in (("plain", ""), ("sized", "[w]")):
			arms += (f"struct {kind}_{name} {{ u8 n; u8 k; u8 w;"
			         f" variant q{size} switch (k) {{ case 1: {text}"
			         " default: u8 o; } u8 z; }\n")
	return HEAD + arms


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_an_arms_value_is_held_to_its_checks(tmp_path: Path) -> None:
	cases: list[tuple[str, str, str | None]] = []
	for name, (_, frames) in ARMS.items():
		for count, rest, wanted in frames:
			body = bytes.fromhex(rest)
			told = None if wanted is None else f"q.{wanted}"
			for kind in ("plain", "sized"):
				cases.append((f"{kind}_{name}", (
					bytes([count, 1, len(body)]) + body + b"\7").hex(), told))
	said, image = shown_by_tshark(tmp_path, _schema(), cases)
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


SIZED = HEAD + """struct held {
	u8 k;
	u8 n;
	u8 w;
	variant q[w] switch (k) {
		case 1:  u16  number;
		case 2:  u8   text[n] [encoding = ascii];
		case 3:  opaque rest[n];
		case 4:  u8   pinned[n] [size = 3];
		default: u8   other;
	}
	u8 z;
}
"""


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_an_arm_is_read_in_the_size_its_variant_states(
		tmp_path: Path) -> None:
	"""Bytes the arm leaves over are nobody's: shown as its own, five of
	them made a `u16` tshark could not read, and one not ASCII refused a
	text that is. An `opaque` arm no reader holds to the size."""
	cases = [
		("held", "01 00 05 0102 ffffff 07", None),
		("held", "01 00 01 01 07", "q_fits_frame"),
		("held", "01 00 00 07", "q_fits_frame"),
		("held", "02 02 04 6162 ffff 07", None),
		("held", "02 02 04 61ff 6161 07", "q.text_encoding"),
		("held", "02 03 02 6162 07", "q_fits_frame"),
		("held", "03 03 02 6162 07", None),
		("held", "04 02 03 6162ff 07", None)]
	said, image = shown_by_tshark(tmp_path, SIZED, cases)
	wrong = []
	for (struct, frame, broken), experts in zip(cases, said):
		want = set() if broken is None else {f"situ.{struct}.{broken}"}
		if experts != want:
			wrong.append(f"{frame}: tshark says {sorted(experts)},"
			             f" wanted {sorted(want)}")
		walked = walker_says(image, struct, bytes.fromhex(frame))
		if (walked != report.CLEAN) != (broken is not None):
			wrong.append(f"{frame}: the walker says {walked}")
	assert not wrong, "\n".join(wrong)


BOUND = HEAD + """struct bound {
	u8 n;
	u8 k;
	variant q switch (k) {
		case 1:  u8 x [max = n];
		default: u8 o;
	}
	u8 z;
}
"""


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_an_arms_bound_over_a_field_is_asked(tmp_path: Path) -> None:
	"""The image carries no row for one, so the walker cannot say, and the
	generated `validate` refuses it in every language."""
	cases = [("bound", "05 01 05 07", None),
	         ("bound", "05 01 06 07", None),
	         ("bound", "05 02 06 07", None)]
	said, image = shown_by_tshark(tmp_path, BOUND, cases)
	assert said == [set(), {"situ.bound.q.x_max"}, set()]
	assert walker_says(image, "bound", bytes.fromhex(cases[1][1])) \
		== report.CANNOT_SAY

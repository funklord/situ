"""A dissector says why `validate` refuses a value (26.1701).

26.1485 settled that the dissector checks what the readers check, with
MALFORMED expert info where a message fails. A tshark sweep found it
silent on every value check: a field below its `[min]` or above its
`[max]`, not its `[must_eq]`, a value no closed enum names, reserved bits
not holding their pattern. Each is an expert of its own now, named for the
check as the walker names it, and the value is still shown as it stands.

Asked of tshark, the consumer, over one frame per check, at a fixed offset
and at one the walk decides -- a bit field across two bytes, a run of bytes
a `[must_eq]` or a `preamble` states, a reserved run, a byte-order marker
-- and each frame's experts are held to the walker's own verdict and the
check it names.
"""
from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from pathlib import Path

import pytest

from situc import pack as packer
from situc.cli import analyse
from situc.dissector import generate
from situc.parser import parse
from walker import report
from walker.image import Image, load
from walker.walk import acquire

TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

SCHEMA = """target buffer;
endian big;
bit_order msb_first;
enum colour : u8 { red = 1, green = 2 }
enum loose : u8 { a = 1, b = 2, default = pass }
varint_type vl { encoding = leb128; max_bits = 32; }
struct fixed {
	u8 a [min = 2, max = 9];
	i16 s [min = -5, max = 5];
	u16 b [must_eq = 0x1234];
	colour c;
	loose d;
	u3 x [max = 5];
	reserved u5;
	reserved u4 [must_be_one];
	u4 y;
}
struct moved {
	u8 n;
	u8 skip[n];
	u8 a [min = 2, max = 9];
	i16 s [min = -5, max = 5];
	u16 b [must_eq = 0x1234];
	colour c;
	vl v [max = 300];
	u8 last;
}
endian_marker order : u16 {
	little = 0x4949,
	big    = 0x4D4D,
}
struct runs [allow_straddle] {
	u4 top;
	u12 wide [max = 100];
	preamble u8[2] = "\\xAB\\xCD";
	u8 tag[2] [must_eq = "ok"];
	reserved u8[2];
}
struct marked [endian = from(order)] {
	endian_marker order;
	u16 v [max = 9];
}
"""

#: (struct, frame, the expert each raises: the member and the check).
CASES: list[tuple[str, str, tuple[str, str] | None]] = [
	("fixed", "05 0000 1234 01 07 a0 f0", None),
	("fixed", "01 0000 1234 01 07 a0 f0", ("a", "min")),
	("fixed", "0a 0000 1234 01 07 a0 f0", ("a", "max")),
	("fixed", "05 fffa 1234 01 07 a0 f0", ("s", "min")),
	("fixed", "05 0006 1234 01 07 a0 f0", ("s", "max")),
	("fixed", "05 fffb 1234 01 07 a0 f0", None),
	("fixed", "05 0000 1235 01 07 a0 f0", ("b", "must_eq")),
	("fixed", "05 0000 1234 03 07 a0 f0", ("c", "enum_known")),
	("fixed", "05 0000 1234 01 07 e0 f0", ("x", "max")),
	("fixed", "05 0000 1234 01 07 a1 f0", ("reserved0", "must_be_zero")),
	("fixed", "05 0000 1234 01 07 a0 70", ("reserved1", "must_be_one")),
	("moved", "02 eeee 05 0000 1234 02 ac02 00", None),
	("moved", "02 eeee 01 0000 1234 02 ac02 00", ("a", "min")),
	("moved", "01 ee 0a 0000 1234 02 ac02 00", ("a", "max")),
	("moved", "00 05 fff0 1234 02 ac02 00", ("s", "min")),
	("moved", "00 05 7fff 1234 02 ac02 00", ("s", "max")),
	("moved", "03 eeeeee 05 0000 0034 02 ac02 00", ("b", "must_eq")),
	("moved", "00 05 0000 1234 00 ac02 00", ("c", "enum_known")),
	("moved", "00 05 0000 1234 02 ad02 00", ("v", "max")),
	("moved", "00 05 0000 1234 02 ffffffff0f 00", ("v", "max")),
	("runs", "0064 abcd 6f6b 0000", None),
	("runs", "f064 abcd 6f6b 0000", None),
	("runs", "0065 abcd 6f6b 0000", ("wide", "max")),
	("runs", "0064 abce 6f6b 0000", ("reserved0", "must_eq")),
	("runs", "0064 abcd 6f6c 0000", ("tag", "must_eq")),
	("runs", "0064 abcd 6f6b 0100", ("reserved1", "must_be_zero")),
	("marked", "4949 0900", None),
	("marked", "4d4d 0009", None),
	("marked", "4d4d 0900", ("v", "max")),
	("marked", "4d49 0000", ("order", "enum_known")),
]


#: The walker's name for a check the expert names by its attribute.
WALKER = {"zero_run": "must_be_zero"}


def _experts(pdml: str) -> list[set[str]]:
	"""Each frame's expert abbreviations, MALFORMED ones, from tshark's PDML."""
	frames = []
	for packet in ET.fromstring(pdml).iter("packet"):
		said = set()
		for expert in packet.iter("field"):
			if expert.get("name") != "_ws.expert":
				continue
			names = {one.get("name") or "": one.get("showname") or ""
			         for one in expert}
			if "Malformed" not in names.get("_ws.expert.group", ""):
				continue
			said |= {name for name in names
			         if not name.startswith("_ws.")}
		frames.append(said)
	return frames


def shown_by_tshark(tmp_path: Path, schema: str,
		cases: Sequence[tuple[str, str, object]]) \
		-> tuple[list[set[str]], Image]:
	"""Every case's frame through tshark, a capture and a script per
	struct, each frame's experts in the order of `cases`, and the image
	the walker reads."""
	source = tmp_path / "held.situ"
	source.write_text(schema, encoding="ascii")
	text, resolved, _ = analyse(source)
	parsed = parse(text)
	lua = generate(parsed, resolved, "held")
	said: dict[int, set[str]] = {}
	for struct in dict.fromkeys(one[0] for one in cases):
		mine = [at for at, one in enumerate(cases) if one[0] == struct]
		script = tmp_path / f"{struct}.lua"
		script.write_text(lua + 'DissectorTable.get("wtap_encap")'
		                  f":add(wtap.USER0, {struct})\n", encoding="ascii")
		dump = tmp_path / f"{struct}.hex"
		dump.write_text("".join(
			f"0000 {bytes.fromhex(cases[at][1]).hex(' ')}\n\n"
			for at in mine),
			encoding="ascii")
		capture = tmp_path / f"{struct}.pcap"
		subprocess.run([TEXT2PCAP or "text2pcap", "-q", "-l", "147",
		                str(dump), str(capture)],
		               check=True, capture_output=True, timeout=120)
		shown = subprocess.run([TSHARK or "tshark", "-r", str(capture),
		                        "-X", f"lua_script:{script}", "-T", "pdml"],
		                       capture_output=True, text=True, timeout=300)
		assert "Lua: Error" not in shown.stderr, shown.stderr
		frames = _experts(shown.stdout)
		assert len(frames) == len(mine), shown.stdout
		said.update(zip(mine, frames))
	return [said[at] for at in range(len(cases))], \
		load(packer.pack(parsed, resolved, metadata=True)[0])


def walker_says(image: Image, struct: str,
		frame: bytes) -> tuple[str, str] | str:
	"""The walker's first refusal, `(member, check)`, or `CLEAN`."""
	index = next(at for at in range(len(image.structs))
	             if image.struct_name(at) == struct)
	return report.failed_check(image, acquire(image, frame, index), index)


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_each_refused_value_is_malformed_to_tshark(tmp_path: Path) -> None:
	said, image = shown_by_tshark(tmp_path, SCHEMA, CASES)
	wrong = []
	for (struct, frame, wanted), experts in zip(CASES, said):
		want = set() if wanted is None \
			else {f"situ.{struct}.{wanted[0]}_{wanted[1]}"}
		if experts != want:
			wrong.append(f"{struct} {frame}: tshark says {sorted(experts)},"
			             f" wanted {sorted(want)}")
		walked = walker_says(image, struct, bytes.fromhex(frame))
		# A reserved member is `<reserved0>` to the walker, and a reserved
		# run not zero is its `zero_run`: `[must_be_zero]` of bytes.
		if isinstance(walked, tuple):
			walked = (walked[0].strip("<>"),
			          WALKER.get(walked[1], walked[1]))
		if walked != (report.CLEAN if wanted is None else wanted):
			wrong.append(f"{struct} {frame}: the walker says {walked}")
	assert not wrong, "\n".join(wrong)
	# Every kind met, at a fixed offset and at a walked one.
	kinds = {one[2][1] for one in CASES if one[2] is not None}
	assert kinds == {"min", "max", "must_eq", "enum_known",
	                 "must_be_zero", "must_be_one"}, kinds

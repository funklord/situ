"""A dissector says where no arm takes a discriminant (26.1735).

A discriminant no `case` names, under `default: error` or no default, is
VERSION to every reader: a message this build cannot read, not one that
breaks a rule (26.89). (Without a default only an enum may be switched
on, and a value it does not name is the enum's own refusal first.) The dissector showed nothing for it. It raises
`<variant>_arm_selected` now, as the walker names the check, in
Wireshark's UNDECODED group at WARN -- not MALFORMED, which stays the
rule breaks' -- over the discriminant's bytes where the struct places
them. A byte-run enum is compared as its word, as the readers compare
it; a permissive default takes every value; and a discriminant the frame does not hold is
BOUNDS, not this. A `case` that is `error` refuses its value as the default
does (26.1911).
"""
from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from test_a_dissector_holds_a_value_to_its_check import walker_says
from situc import pack as packer
from situc.cli import analyse
from situc.dissector import generate
from situc.parser import parse
from walker import report
from walker.image import load

TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

SCHEMA = """target buffer;
endian big;
enum label : u8[2] {
	aa = "AA",
	bb = "BB",
	default = pass,
}
struct picked {
	u8 pick;
	variant held switch (pick) {
		case 1:  u8 one;
		case 2:  u16 two;
		case 3:  error;
		default: error;
	}
}
struct worded {
	label kind;
	variant body switch (kind) {
		case label.aa: u8 a;
		case label.bb: u16 b;
		default:       error;
	}
}
struct walked {
	u8 n;
	u8 name[n];
	u8 pick;
	variant held switch (pick) {
		case 7:  u8 seven;
		default: error;
	}
}
struct open {
	u8 pick;
	variant held switch (pick) {
		case 1:  u8 one;
		default: opaque;
	}
}
"""

#: (struct, frame, the walker's verdict, the variant tshark names).
CASES: list[tuple[str, str, object, str | None]] = [
	("picked", "01 05", report.CLEAN, None),
	("picked", "02 0005", report.CLEAN, None),
	("picked", "03 05", ("held", "arm_selected"), "held"),
	("picked", "04 05", ("held", "arm_selected"), "held"),
	("picked", "00 05", ("held", "arm_selected"), "held"),
	("worded", "4141 05", report.CLEAN, None),
	("worded", "4242 0005", report.CLEAN, None),
	("worded", "4142 05", ("body", "arm_selected"), "body"),
	("walked", "03 616263", ("pick", "bounds"), None),
	("walked", "02 6162 07 09", report.CLEAN, None),
	("walked", "02 6162 08 09", ("held", "arm_selected"), "held"),
	# One byte whichever arm it is, so the frame is short before it is
	# wrong: the four languages say so, and the walker since 26.1832.
	("walked", "01 61 06", ("held", "bounds"), "held"),
	("open", "01 05", report.CLEAN, None),
	("open", "09 0506", report.CLEAN, None),
]


def _word(names: dict[str, str], field: str) -> str:
	"""`Group: Undecoded (0x05000000)` as `Undecoded`."""
	return names.get(field, "").partition(": ")[2].partition(" (")[0]


def _experts(pdml: str) -> list[set[tuple[str, str, str]]]:
	"""Each frame's situ experts, `(name, group, severity)`, from PDML."""
	frames = []
	for packet in ET.fromstring(pdml).iter("packet"):
		said = set()
		for expert in packet.iter("field"):
			if expert.get("name") != "_ws.expert":
				continue
			names = {one.get("name") or "": one.get("showname") or ""
			         for one in expert}
			for name in names:
				if name.startswith("situ."):
					said.add((name, _word(names, "_ws.expert.group"),
					          _word(names, "_ws.expert.severity")))
		frames.append(said)
	return frames


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_no_arm_taken_is_undecoded_to_tshark(tmp_path: Path) -> None:
	source = tmp_path / "held.situ"
	source.write_text(SCHEMA, encoding="ascii")
	text, resolved, _ = analyse(source)
	parsed = parse(text)
	lua = generate(parsed, resolved, "held")
	image = load(packer.pack(parsed, resolved, metadata=True)[0])
	wrong = []
	for struct in dict.fromkeys(one[0] for one in CASES):
		mine = [one for one in CASES if one[0] == struct]
		script = tmp_path / f"{struct}.lua"
		script.write_text(lua + 'DissectorTable.get("wtap_encap")'
		                  f":add(wtap.USER0, {struct})\n", encoding="ascii")
		dump = tmp_path / f"{struct}.hex"
		dump.write_text("".join(f"0000 {bytes.fromhex(one[1]).hex(' ')}\n\n"
		                        for one in mine), encoding="ascii")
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
		for (_, frame, verdict, variant), experts in zip(mine, frames):
			walked = walker_says(image, struct, bytes.fromhex(frame))
			if walked != verdict:
				wrong.append(f"{struct} {frame}: the walker says {walked}")
			name = f"situ.{struct}.{variant}_arm_selected"
			undecoded = {one for one in experts
			             if one[0].endswith("_arm_selected")}
			want = set() if variant is None \
				else {(name, "Undecoded", "Warning")}
			if undecoded != want:
				wrong.append(f"{struct} {frame}: tshark says"
				             f" {sorted(undecoded)}, wanted {sorted(want)}")
			# MALFORMED stays the rule breaks': nothing here is one where
			# the walker reads the frame or calls it VERSION.
			if variant is not None or verdict == report.CLEAN:
				broken = {one for one in experts if one[1] == "Malformed"}
				if broken:
					wrong.append(f"{struct} {frame}: malformed"
					             f" {sorted(broken)}")
	assert not wrong, "\n".join(wrong)

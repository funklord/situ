"""26.1835: an `opaque` run behind something variable, one that takes what is
left, and one in a variant's arm, in every reader.

No probe asked about one, so nothing saw that C's header did not compile
behind a member the data sizes, that `opaque o[remaining]` had a length in C
alone, that a run past the frame was handed out as if it were there, and that
an `opaque` arm had no accessor anywhere.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fourway								# noqa: E402

from situc.cli import analyse						# noqa: E402
from situc.diagnostics import SituError					# noqa: E402
from situc.dissector import generate					# noqa: E402
from situc.pack import pack						# noqa: E402
from situc.parser import parse						# noqa: E402
from walker import report						# noqa: E402
from walker.image import load						# noqa: E402

TSHARK    = shutil.which("tshark")
TEXT2PCAP = shutil.which("text2pcap")

every_reader = pytest.mark.skipif(not fourway.COMPLETE,
                                  reason="a backend is missing")

LEADS = ("", "u8 v[n]; ", 'u8 w[] until ";"; ')

CHOICE = ("variant q switch (n) { case 1: opaque o[2]; case 2: opaque p[n];"
          " default: opaque s[remaining]; }")


def _lines(tmp_path: Path, body: str,
		message: str) -> tuple[dict[str, list[str]], list[str]]:
	schema = tmp_path / "unit.situ"
	schema.write_text("target buffer;\nendian big;\nstruct r { u8 n; "
	                  + body + " }\n")
	source, resolved, _ = analyse(schema)
	image  = load(pack(parse(source), resolved, metadata=True)[0])
	packet = bytes.fromhex(message)

	def cut(text: str) -> list[str]:
		return text.split("-- r\n")[1].split("\n-- ")[0].splitlines()

	return ({name: cut(fourway.answers(argv, packet, tmp_path))
	         for name, argv in fourway.build(tmp_path, schema).items()},
	        cut(report.listing(image, packet)))


#: What stands after the lead, the message, and what every reader prints.
CASES = [
	("", "opaque o[2]; u8 z;", "01 a1a2 b1", ["o len=2 first=161", "z 177"]),
	("", "opaque o[n]; u8 z;", "01 a1 b1", ["o len=1 first=161", "z 177"]),
	("", "opaque o[remaining];", "01 a1a2a3", ["o len=3 first=161"]),
	("", "opaque o[remaining]; u16 z;", "01 a1a2 b1b2",
	 ["o len=2 first=161", "z 45490"]),
	("u8 v[n]; ", "opaque o[2]; u8 z;", "01 00 a1a2 b1",
	 ["o len=2 first=161", "z 177"]),
	("u8 v[n]; ", "opaque o[n + 1]; u8 z;", "01 00 a1a2 b1",
	 ["o len=2 first=161", "z 177"]),
	("u8 v[n]; ", "opaque o[remaining]; u16 z;", "01 00 a1 b1b2",
	 ["o len=1 first=161", "z 45490"]),
	# Cut short: what is there of a run the message sizes, and nothing of
	# one the schema does, as of a `u8` run.
	("u8 v[n]; ", "opaque o[4];", "03 000000 a1a2", ["o len=0 first=-1"]),
	("u8 v[n]; ", "opaque o[n + 3];", "01 00 a1a2", ["o len=2 first=161"]),
	("u8 v[n]; ", CHOICE, "01 00 a1a2",
	 ["q_o ok=1 len=2", "q_p ok=0 len=0",
	  "q_s ok=0 len=0"]),
	("u8 v[n]; ", CHOICE, "02 0000 a1a2",
	 ["q_o ok=0 len=0", "q_p ok=1 len=2"]),
	("u8 v[n]; ", CHOICE, "00 a1a2a3", ["q_s ok=1 len=3"]),
]


@every_reader
@pytest.mark.parametrize("lead,body,message,want", CASES,
                         ids=[f"{at}" for at in range(len(CASES))])
def test_five_readers_say_the_same(tmp_path: Path, lead: str, body: str,
		message: str, want: list[str]) -> None:
	said, walked = _lines(tmp_path, lead + body, message)
	for name, lines in said.items():
		assert lines == said["c"], name
		for line in want:
			assert line in lines, (name, lines)
	for line in want:
		assert line in walked, walked


@every_reader
@pytest.mark.parametrize("lead", LEADS)
def test_what_follows_an_opaque_arm_is_placed(tmp_path: Path,
		lead: str) -> None:
	"""C placed an `opaque` arm behind the members after its own variant."""
	body = ("variant q switch (n) { case 1: opaque o[2]; default: opaque p[n]; }"
	        " u8 m; u8 y[m];")
	said, _ = _lines(tmp_path, lead + body,
	                 "01" + {"": "", LEADS[1]: "00", LEADS[2]: "413b"}[lead]
	                 + "a1a2 02 c1c2")
	for name, lines in said.items():
		assert "q_o ok=1 len=2" in lines, (name, lines)
		assert "y len=2 first=193" in lines, (name, lines)
		assert "validate 0" in lines, (name, lines)


@pytest.mark.parametrize("body", [
	"opaque o[remaining]; u8 m; u8 y[m];",
	"variant q switch (n) { case 1: opaque o[remaining]; default: u8 g; } u8 z;",
])
def test_nothing_stands_behind_one_that_takes_the_rest(tmp_path: Path,
		body: str) -> None:
	schema = tmp_path / "unit.situ"
	schema.write_text("target buffer;\nendian big;\nstruct r { u8 n; "
	                  + body + " }\n")
	with pytest.raises(SituError, match="must be the last member of its frame"):
		analyse(schema)


@pytest.mark.skipif(TSHARK is None or TEXT2PCAP is None,
                    reason="needs tshark and text2pcap")
def test_wireshark_shows_an_opaque_arm(tmp_path: Path) -> None:
	"""One such arm declined its whole variant: no row, and no word where
	the frame cut it."""
	schema = tmp_path / "unit.situ"
	schema.write_text("target buffer;\nendian big;\nstruct r { u8 n; u8 v[n]; "
	                  + CHOICE + " }\n")
	source, resolved, _ = analyse(schema)
	script = tmp_path / "unit.lua"
	script.write_text(generate(parse(source), resolved, "unit")
	                  + 'DissectorTable.get("wtap_encap"):add(wtap.USER0, r)\n')
	frames = {"0100a1a2": ("situ.r.q.o", "2", "2"),
	          "020000a1a2": ("situ.r.q.p", "3", "2"),
	          "00a1a2a3": ("situ.r.q.s", "1", "3"),
	          "0100a1": ("situ.r.q_fits_frame", "0", "0"),
	          "020000a1": ("situ.r.q_fits_frame", "0", "0")}
	dump, capture = tmp_path / "hex", tmp_path / "pcap"
	dump.write_text("".join(f"0000 {bytes.fromhex(frame).hex(' ')}\n\n"
	                        for frame in frames))
	subprocess.run([TEXT2PCAP or "text2pcap", "-q", "-l", "147", str(dump),
	                str(capture)], check=True, capture_output=True, timeout=120)
	shown = subprocess.run([TSHARK or "tshark", "-r", str(capture), "-X",
	                        f"lua_script:{script}", "-T", "pdml"],
	                       capture_output=True, text=True, timeout=300)
	assert "Lua: Error" not in shown.stderr, shown.stderr
	packets = list(ET.fromstring(shown.stdout).iter("packet"))
	assert len(packets) == len(frames)
	for want, packet in zip(frames.values(), packets):
		assert [(field.get("name"), field.get("pos"), field.get("size"))
		        for field in packet.iter("field")
		        if (field.get("name") or "").startswith("situ.r.q")] == [want]

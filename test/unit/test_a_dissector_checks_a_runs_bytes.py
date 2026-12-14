"""A dissector checks a run's class and grammar (26.1485).

`[chars]` (26.1099) and `[matches]` (26.1473) were checked by six readers
and not by the dissector, so Wireshark showed a host name with a space in
it, or `a..b`, as fine. A run of the struct's own that is counted, sized
or to the end -- whose bytes are from where it starts to where the
dissection stands after it -- is now held to both, with MALFORMED expert
info where it fails. Asked of tshark, the consumer.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """target buffer;
endian big;
grammar label = "[a-z0-9]([a-z0-9-]*[a-z0-9])?";
grammar host  = "<label>(\\\\.<label>)*";
struct named {
	u8 n;
	u8 host[n] [matches = host];
	u8 tag[3]  [chars = "a-z"];
}
"""

#: (bytes, grammar refused, class refused).
CASES = [
	(bytes([7]) + b"a.b-c.d" + b"abc", False, False),
	(bytes([4]) + b"a..b" + b"abc", True, False),
	(bytes([3]) + b"a-." + b"aBc", True, True),
	(bytes([1]) + b"z" + b"a1c", False, True),
]


@pytest.mark.skipif(shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None,
                    reason="needs tshark and text2pcap")
def test_tshark_holds_a_run_to_its_class_and_grammar(tmp_path: Path) -> None:
	source = tmp_path / "named.situ"
	source.write_text(SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, "-m", "situc", "gen-dissector",
	                "--out", str(tmp_path), str(source)],
	               check=True, capture_output=True, cwd=ROOT)
	script = tmp_path / "unit.lua"
	script.write_text((tmp_path / "named.lua").read_text("ascii")
	                  + 'DissectorTable.get("wtap_encap")'
	                  ":add(wtap.USER0, named)\n", encoding="ascii")
	dump = tmp_path / "named.hex"
	dump.write_text("".join(f"0000 {raw.hex(' ')}\n\n" for raw, _, _ in CASES),
	                encoding="ascii")
	capture = tmp_path / "named.pcap"
	subprocess.run(["text2pcap", "-q", "-l", "147", str(dump), str(capture)],
	               check=True, capture_output=True)
	shown = subprocess.run(["tshark", "-r", str(capture),
	                        "-X", f"lua_script:{script}", "-V"],
	                       capture_output=True, text=True, timeout=120)
	assert "Lua: Error" not in shown.stderr, shown.stderr
	said = shown.stdout.split("\nFrame ")
	assert len(said) == len(CASES), shown.stdout
	for frame, (raw, grammar, chars) in zip(said, CASES):
		assert ("not a word of its grammar" in frame) == grammar, (raw, frame)
		assert ("outside its class" in frame) == chars, (raw, frame)

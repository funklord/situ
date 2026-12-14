"""A rule reads one element of a run by its position (26.1484).

Plan A's second step: PNG's "IHDR comes first" is `png_file.chunks[0].kind
== chunk_type.ihdr`, and `s.run[N].member` was refused as no field. A
comparison reading one element by position is lifted as a rule over the
run of kind `at`: its body asked of element N alone, and false where the
run is shorter -- so a rule about the third record says nothing of a file
with two. Six readers and tshark.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest							# noqa: E402

import fourway							# noqa: E402
from situc.diagnostics import SituError				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from test_walker_c import (c_verdict, packed_text,		# noqa: E402
                           python_verdict, shape_named_text)

SCHEMA = """target buffer;
endian big;
struct rec {
	u8 kind;
	u8 value;
}
struct log {
	rec recs[remaining];
}
when log.recs[0].kind != 1
	refuse first "a log opens with a kind-1 record";
when log.recs[2].value > 5
	refuse third "the third record's value is at most 5";
"""

#: (bytes, verdict): 0 ok, 2 refused.
CASES = [
	(b"", "0"),
	(bytes([1, 0]), "0"),
	(bytes([2, 0]), "2"),
	(bytes([1, 0, 1, 9]), "0"),
	(bytes([1, 0, 1, 0, 1, 9]), "2"),
	(bytes([1, 0, 1, 0, 1, 5, 7, 9]), "0"),
]


def _validate(said: str, struct: str) -> str:
	lines = said.splitlines()
	at = lines.index(f"-- {struct}")
	return next(line.split()[1] for line in lines[at + 1:]
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_ask_the_element_at_its_position(tmp_path: Path) -> None:
	schema = tmp_path / "log.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	for raw, want in CASES:
		for name, argv in command.items():
			got = _validate(fourway.answers(argv, raw, tmp_path), "log")
			assert got == want, (name, raw.hex(), got)


@pytest.mark.parametrize("raw, want", CASES)
def test_both_walkers_ask_the_element_at_its_position(tmp_path: Path,
		raw: bytes, want: str) -> None:
	blob  = packed_text(SCHEMA)
	shape = shape_named_text(SCHEMA, "log")
	assert python_verdict(blob, raw, shape) == want
	assert c_verdict(tmp_path, blob, raw, shape) == want


@pytest.mark.skipif(shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None,
                    reason="needs tshark and text2pcap")
def test_tshark_asks_the_element_at_its_position(tmp_path: Path) -> None:
	source = tmp_path / "log.situ"
	source.write_text(SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, "-m", "situc", "gen-dissector",
	                "--out", str(tmp_path), str(source)],
	               check=True, capture_output=True, cwd=ROOT)
	script = tmp_path / "unit.lua"
	script.write_text((tmp_path / "log.lua").read_text("ascii")
	                  + 'DissectorTable.get("wtap_encap")'
	                  ":add(wtap.USER0, log)\n", encoding="ascii")
	frames = [raw for raw, _ in CASES[1:]]
	dump = tmp_path / "log.hex"
	dump.write_text("".join(f"0000 {raw.hex(' ')}\n\n" for raw in frames),
	                encoding="ascii")
	capture = tmp_path / "log.pcap"
	subprocess.run(["text2pcap", "-q", "-l", "147", str(dump), str(capture)],
	               check=True, capture_output=True)
	shown = subprocess.run(["tshark", "-r", str(capture),
	                        "-X", f"lua_script:{script}", "-V"],
	                       capture_output=True, text=True, timeout=120)
	assert "Lua: Error" not in shown.stderr, shown.stderr
	said = shown.stdout.split("\nFrame ")
	assert len(said) == len(frames), shown.stdout
	refused = ["opens with a kind-1" in frame or "at most 5" in frame
	           for frame in said]
	assert refused == [want == "2" for _, want in CASES[1:]], shown.stdout


def test_a_position_on_what_is_no_run_of_structs_is_refused() -> None:
	text = ("endian big;\nstruct s { u8 n; u8 d[n]; }\n"
	        "when s.d[0].x == 1 refuse r \"r\";\n")
	with pytest.raises(SituError) as caught:
		solve(parse_text(text))
	assert "is no run of structs" in caught.value.diagnostic.render()

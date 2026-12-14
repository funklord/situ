"""A rule's body reads the struct its run is in (26.1487).

`all(r in log.recs: r.v <= log.limit)` was refused: "a comparison with
the enclosing struct is not built yet". Plan A's later steps -- the PLTE
rule reads IHDR's bit depth while asking each chunk -- all need a value
from outside the element. Each such read is lifted as `situ_outer<k>`,
read once over the enclosing view before the walk: a local in the four
backends, and a program in image section 41 the walkers evaluate and hand
the body as its second argument. Six readers and tshark.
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
	u8 limit;
	u8 floor;
	u8 n;
	rec recs[n];
}
when !all(r in log.recs: r.value <= log.limit && r.value >= log.floor)
	refuse outside "a value outside the log's own bounds";
when count(r in log.recs: r.kind == log.limit) > 1
	refuse twice "the limit's kind appears twice";
"""

#: (bytes, verdict): 0 ok, 2 refused.
CASES = [
	(bytes([5, 1, 0]), "0"),
	(bytes([5, 1, 2, 0, 5, 1, 1]), "0"),
	(bytes([5, 1, 2, 0, 6, 1, 1]), "2"),
	(bytes([5, 1, 2, 0, 0, 1, 1]), "2"),
	(bytes([5, 0, 2, 0, 0, 1, 1]), "0"),
	(bytes([5, 1, 2, 5, 2, 5, 3]), "2"),
	(bytes([9, 1, 2, 5, 2, 5, 3]), "0"),
]


def _validate(said: str, struct: str) -> str:
	lines = said.splitlines()
	at = lines.index(f"-- {struct}")
	return next(line.split()[1] for line in lines[at + 1:]
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_read_the_enclosing_struct(tmp_path: Path) -> None:
	schema = tmp_path / "log.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	for raw, want in CASES:
		for name, argv in command.items():
			got = _validate(fourway.answers(argv, raw, tmp_path), "log")
			assert got == want, (name, raw.hex(), got)


@pytest.mark.parametrize("raw, want", CASES)
def test_both_walkers_read_the_enclosing_struct(tmp_path: Path,
		raw: bytes, want: str) -> None:
	blob  = packed_text(SCHEMA)
	shape = shape_named_text(SCHEMA, "log")
	assert python_verdict(blob, raw, shape) == want
	assert c_verdict(tmp_path, blob, raw, shape) == want


@pytest.mark.skipif(shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None,
                    reason="needs tshark and text2pcap")
def test_tshark_reads_the_enclosing_struct(tmp_path: Path) -> None:
	source = tmp_path / "log.situ"
	source.write_text(SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, "-m", "situc", "gen-dissector",
	                "--out", str(tmp_path), str(source)],
	               check=True, capture_output=True, cwd=ROOT)
	script = tmp_path / "unit.lua"
	script.write_text((tmp_path / "log.lua").read_text("ascii")
	                  + 'DissectorTable.get("wtap_encap")'
	                  ":add(wtap.USER0, log)\n", encoding="ascii")
	dump = tmp_path / "log.hex"
	dump.write_text("".join(f"0000 {raw.hex(' ')}\n\n" for raw, _ in CASES),
	                encoding="ascii")
	capture = tmp_path / "log.pcap"
	subprocess.run(["text2pcap", "-q", "-l", "147", str(dump), str(capture)],
	               check=True, capture_output=True)
	shown = subprocess.run(["tshark", "-r", str(capture),
	                        "-X", f"lua_script:{script}", "-V"],
	                       capture_output=True, text=True, timeout=120)
	assert "Lua: Error" not in shown.stderr, shown.stderr
	said = shown.stdout.split("\nFrame ")
	assert len(said) == len(CASES), shown.stdout
	refused = ["own bounds" in frame or "appears twice" in frame
	           for frame in said]
	assert refused == [want == "2" for _, want in CASES], shown.stdout


def test_a_run_or_a_struct_of_the_enclosing_struct_is_refused() -> None:
	text = ("endian big;\nstruct r { u8 v; }\n"
	        "struct s { u8 n; r rs[n]; u8 d[2]; }\n"
	        "when all(x in s.rs: x.v == s.d) refuse q \"q\";\n")
	with pytest.raises(SituError) as caught:
		solve(parse_text(text))
	assert "which is not a member of `x`" in caught.value.diagnostic.render()

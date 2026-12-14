"""A `when` compares a byte-run enum's field with a member (26.1471).

`c.kind == chunk_type.ihdr` is the comparison a variant switching on
`kind` makes (26.1468), and every rule PNG states needs it: "an IHDR
chunk", "one IHDR", "IEND is empty". The four backends read the field as
the word a case is folded to; the walkers spell the run against the
member's bytes with the token test's op; the dissector reads the word.
Anywhere else a member of such an enum is still refused.

Little-endian on purpose, as in the variant's test: a reader folding the
run in the schema's byte order takes `" tmf"` for `"fmt "`.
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
endian little;
enum chunk_id : u8[4] {
	fmt  = "fmt ",
	data = "data",
	default = pass,
}
struct riff_chunk {
	chunk_id id;
	u32      size [max = 64];
	u8       body[size];
}
struct riff_file {
	riff_chunk chunks[remaining];
}
when riff_chunk.id == chunk_id.data && riff_chunk.size == 0
	refuse empty_data "a data chunk holds samples";
when riff_chunk.id != chunk_id.fmt && riff_chunk.size == 3
	note odd "three bytes in a chunk that is not fmt";
when !any(c in riff_file.chunks: c.id == chunk_id.fmt)
	refuse no_format "a RIFF wave has a fmt chunk";
"""


def chunk(fourcc: bytes, body: bytes) -> bytes:
	return fourcc + len(body).to_bytes(4, "little") + body


#: (struct, bytes, verdict): 0 ok, 2 a rule refused.
CASES = [
	("riff_chunk", chunk(b"data", b""), "2"),
	("riff_chunk", chunk(b"data", b"\x01"), "0"),
	# `"data"` reversed is no data chunk.
	("riff_chunk", chunk(b"atad", b""), "0"),
	("riff_chunk", chunk(b"fmt ", b"abc"), "0"),
	("riff_file", chunk(b"fmt ", b"ab") + chunk(b"data", b"\x01"), "0"),
	("riff_file", chunk(b"data", b"\x01"), "2"),
	("riff_file", chunk(b" tmf", b"ab") + chunk(b"data", b"\x01"), "2"),
]


def _validate(said: str, struct: str) -> str:
	lines = said.splitlines()
	at = lines.index(f"-- {struct}")
	return next(line.split()[1] for line in lines[at + 1:]
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_compare_the_run(tmp_path: Path) -> None:
	schema = tmp_path / "riff.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	for struct, raw, want in CASES:
		for name, argv in command.items():
			got = _validate(fourway.answers(argv, raw, tmp_path), struct)
			assert got == want, (name, struct, raw.hex(), got)


@pytest.mark.parametrize("struct, raw, want", CASES)
def test_both_walkers_compare_the_run(tmp_path: Path, struct: str,
		raw: bytes, want: str) -> None:
	blob  = packed_text(SCHEMA)
	shape = shape_named_text(SCHEMA, struct)
	assert python_verdict(blob, raw, shape) == want
	assert c_verdict(tmp_path, blob, raw, shape) == want


@pytest.mark.skipif(shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None,
                    reason="needs tshark and text2pcap")
def test_tshark_compares_the_run(tmp_path: Path) -> None:
	source = tmp_path / "riff.situ"
	source.write_text(SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, "-m", "situc", "gen-dissector",
	                "--out", str(tmp_path), str(source)],
	               check=True, capture_output=True, cwd=ROOT)
	script = tmp_path / "unit.lua"
	script.write_text((tmp_path / "riff.lua").read_text("ascii")
	                  + 'DissectorTable.get("wtap_encap")'
	                  ":add(wtap.USER0, riff_chunk)\n", encoding="ascii")
	frames = [raw for struct, raw, _ in CASES[:4]]
	dump = tmp_path / "chunks.hex"
	dump.write_text("".join(f"0000 {raw.hex(' ')}\n\n" for raw in frames),
	                encoding="ascii")
	capture = tmp_path / "chunks.pcap"
	subprocess.run(["text2pcap", "-q", "-l", "147", str(dump), str(capture)],
	               check=True, capture_output=True)
	shown = subprocess.run(["tshark", "-r", str(capture),
	                        "-X", f"lua_script:{script}", "-V"],
	                       capture_output=True, text=True, timeout=120)
	assert "Lua: Error" not in shown.stderr, shown.stderr
	said = shown.stdout.split("\nFrame ")
	assert len(said) == 4, shown.stdout
	refused = ["a data chunk holds samples" in frame for frame in said]
	assert refused == [True, False, False, False], shown.stdout
	noted = ["three bytes in a chunk" in frame for frame in said]
	assert noted == [False, False, False, False], shown.stdout


REFUSED = [
	"when riff_chunk.id == chunk_id.data + 1 refuse x \"x\";",
	"when riff_chunk.size == chunk_id.data refuse x \"x\";",
	"when riff_chunk.id > chunk_id.data refuse x \"x\";",
	"when chunk_id.data == 3 refuse x \"x\";",
]


@pytest.mark.parametrize("rule", REFUSED)
def test_a_member_anywhere_else_is_refused(rule: str) -> None:
	text = SCHEMA.split("when ")[0] + rule + "\n"
	with pytest.raises(SituError) as caught:
		solve(parse_text(text))
	shown = caught.value.diagnostic.render()
	assert "is an enum of bytes, and a `when` reads numbers" in shown, shown

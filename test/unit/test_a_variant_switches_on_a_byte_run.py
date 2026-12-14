"""A variant switches on a byte-run enum, a FourCC (26.1468).

PNG's chunk type, RIFF's chunk id and MP4's box type are four bytes a
reader switches on, and `switch (kind)` over a `u8[4]` enum was refused
as "not readable before variant" -- a run has no number (0052). Each
reader now compares the run as one word, first byte most significant,
which is how the solver folds each case.

The schema is little-endian on purpose: `" tmf"` is `"fmt "` reversed,
so a reader folding the run in the schema's byte order takes it for the
`fmt` arm and refuses its zero channel count, where every right reader
takes the default arm and accepts it.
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
from situc.parser import parse_text				# noqa: E402
from test_walker_c import (c_verdict, packed_text,		# noqa: E402
                           python_verdict, shape_named_text)

SCHEMA = """target buffer;
endian little;
enum chunk_id : u8[4] {
	fmt  = "fmt ",
	data = "data",
	list = "LIST",
	default = pass,
}
struct fmt_body {
	u16 format   [min = 1];
	u16 channels [min = 1, max = 8];
	u32 rate;
}
struct riff_chunk {
	chunk_id id;
	u32      size;
	variant body[size] switch (id) {
		case chunk_id.fmt: fmt_body fmt;
		case "LIST":       u8       list[size];
		default:           u8       other[size];
	}
}
struct strict_chunk {
	chunk_id id;
	variant body switch (id) {
		case chunk_id.fmt:  fmt_body fmt;
		case chunk_id.data: u32      samples;
		default: error;
	}
}
"""

FMT  = bytes.fromhex("0100" "0200" "44ac0000")		# PCM, 2, 44100
MUTE = bytes.fromhex("0100" "0000" "44ac0000")		# no channels

#: (struct, bytes, verdict): 0 ok, 2 a constraint, 3 no arm.
CASES = [
	("riff_chunk", b"fmt " + bytes([8, 0, 0, 0]) + FMT, "0"),
	("riff_chunk", b"fmt " + bytes([8, 0, 0, 0]) + MUTE, "2"),
	# `"fmt "` reversed: the default arm, whose bytes are anything.
	("riff_chunk", b" tmf" + bytes([8, 0, 0, 0]) + MUTE, "0"),
	("riff_chunk", b"data" + bytes([8, 0, 0, 0]) + MUTE, "0"),
	("strict_chunk", b"fmt " + FMT, "0"),
	("strict_chunk", b"fmt " + MUTE, "2"),
	("strict_chunk", b"data" + bytes(4), "0"),
	("strict_chunk", b"LIST" + bytes(8), "3"),
	("strict_chunk", b" tmf" + MUTE, "3"),
]


def _validate(said: str, struct: str) -> str:
	lines = said.splitlines()
	at = lines.index(f"-- {struct}")
	return next(line.split()[1] for line in lines[at + 1:]
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_select_by_the_run(tmp_path: Path) -> None:
	schema = tmp_path / "riff.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	for struct, raw, want in CASES:
		for name, argv in command.items():
			got = _validate(fourway.answers(argv, raw, tmp_path), struct)
			assert got == want, (name, struct, raw.hex(), got)


@pytest.mark.parametrize("struct, raw, want", CASES)
def test_both_walkers_select_by_the_run(tmp_path: Path, struct: str,
		raw: bytes, want: str) -> None:
	blob  = packed_text(SCHEMA)
	shape = shape_named_text(SCHEMA, struct)
	assert python_verdict(blob, raw, shape) == want
	assert c_verdict(tmp_path, blob, raw, shape) == want


@pytest.mark.skipif(shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None,
                    reason="needs tshark and text2pcap")
def test_tshark_shows_the_arm_the_run_selects(tmp_path: Path) -> None:
	"""The real consumer: the `fmt` subtree for `"fmt "`, and for its
	reversal the default arm's bytes."""
	source = tmp_path / "riff.situ"
	source.write_text(SCHEMA, encoding="ascii")
	subprocess.run([sys.executable, "-m", "situc", "gen-dissector",
	                "--out", str(tmp_path), str(source)],
	               check=True, capture_output=True, cwd=ROOT)
	script = tmp_path / "unit.lua"
	script.write_text((tmp_path / "riff.lua").read_text("ascii")
	                  + 'DissectorTable.get("wtap_encap")'
	                  ":add(wtap.USER0, riff_chunk)\n", encoding="ascii")
	frames = [raw for struct, raw, _ in CASES[:3]]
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
	assert len(said) == 3, shown.stdout
	assert "channels: 2" in said[0], said[0]
	assert "channels" in said[1] and "other" not in said[1], said[1]
	assert "channels" not in said[2] and "other" in said[2], said[2]


REFUSED = [
	("enum wide : u8[9] { a = \"abcdefghi\", }\n"
	 "struct s { wide k; variant v switch (k) { case wide.a: u8 x; "
	 "default: error; } }", "at most eight bytes"),
	("enum id : u8[4] { a = \"abcd\", }\n"
	 "struct s { id k; variant v switch (k) { case \"abc\": u8 x; "
	 "default: error; } }", "not one of its discriminant's 4-byte runs"),
	("enum id : u8[4] { a = \"abcd\", }\n"
	 "struct s { id k; variant v switch (k) { case 7: u8 x; "
	 "default: error; } }", "not one of its discriminant's 4-byte runs"),
	# A run that is no enum is still no discriminant.
	("struct s { u8 k[4]; variant v switch (k) { case 1: u8 x; "
	 "default: error; } }", "is not readable before variant"),
]


@pytest.mark.parametrize("text, label", REFUSED)
def test_what_a_run_cannot_select_is_refused(text: str, label: str) -> None:
	from situc.layout import solve
	with pytest.raises(SituError) as caught:
		solve(parse_text("endian big;\n" + text + "\n"))
	shown = caught.value.diagnostic.render()
	assert label in shown, shown

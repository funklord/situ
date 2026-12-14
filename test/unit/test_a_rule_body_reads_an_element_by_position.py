"""A rule's body reads one element's member by position (26.1488).

PNG's PLTE rule asks every chunk against IHDR's bit depth, which sits in
the FIRST chunk's IHDR arm: `png_file.chunks[0].body.ihdr.bit_depth` read
inside an `all` over the chunks. 26.1487 let a body read a scalar of the
enclosing struct; this reads one element's member, or a member of a
struct arm the element's variant chooses. Each reader walks to element N
once before the rule's own walk and takes the arm through its own checked
accessor. Where the run is shorter, the arm is another or it does not
hold one of its struct, the value is ABSENT, and the body is false for
every element -- never a read past anything. Four backends and both
walkers; the dissector declines such a rule (26.1488 records it).
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway							# noqa: E402
from situc.diagnostics import SituError				# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from test_walker_c import (c_verdict, packed_text,		# noqa: E402
                           python_verdict, shape_named_text)

SCHEMA = """target buffer;
endian big;
struct head { u8 depth; }
struct rec {
	u8 kind;
	u8 len;
	variant body[len] switch (kind) {
		case 1:  head h;
		default: u8   data[len];
	}
}
struct file { rec recs[remaining]; }
when file.recs[0].kind == 1
	&& !all(r in file.recs: r.kind != 2 || file.recs[0].body.h.depth >= 8
	        || r.len <= file.recs[0].body.h.depth)
	refuse too_long "a record longer than the head's depth";
when !all(r in file.recs: r.kind != 2 || r.len <= file.recs[0].body.h.depth)
	refuse unheaded "a record longer than the head's depth, or no head";
"""

#: (label, bytes, verdict): 0 ok, 1 malformed, 2 refused. A record is
#: kind, length, then a head (kind 1) or bytes.
CASES = [
	("a head of depth 3, a kind-2 record of 3",
	 bytes.fromhex("0101030203010203"), "0"),
	("a kind-2 record longer than the depth",
	 bytes.fromhex("010103020401020304"), "2"),
	("a deep head bounds nothing in the guarded rule, all in the other",
	 bytes.fromhex("01010902050102030405"), "0"),
	("no records", b"", "0"),
	("no head first: absent, so the unguarded rule refuses",
	 bytes.fromhex("0301030203010203"), "2"),
	("no head and no kind-2 record: still absent for every element",
	 bytes.fromhex("030103030102"), "2"),
	("the head second is not the first element's",
	 bytes.fromhex("020105010103"), "2"),
	("a head too short for its struct is malformed first",
	 bytes.fromhex("0100020301020301"), "1"),
]


def _validate(said: str, struct: str) -> str:
	lines = said.splitlines()
	at = lines.index(f"-- {struct}")
	return next(line.split()[1] for line in lines[at + 1:]
	            if line.startswith("validate "))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_read_an_element_by_position(tmp_path: Path) -> None:
	schema = tmp_path / "pos.situ"
	schema.write_text(SCHEMA, encoding="ascii")
	command = fourway.build(tmp_path, schema)
	assert set(command) == {"c", "cpp", "rust", "python"}, command
	for label, raw, want in CASES:
		for name, argv in command.items():
			got = _validate(fourway.answers(argv, raw, tmp_path), "file")
			assert got == want, (label, name, got)


@pytest.mark.parametrize("label, raw, want", CASES)
def test_both_walkers_read_an_element_by_position(tmp_path: Path,
		label: str, raw: bytes, want: str) -> None:
	blob  = packed_text(SCHEMA)
	shape = shape_named_text(SCHEMA, "file")
	assert python_verdict(blob, raw, shape) == want, label
	assert c_verdict(tmp_path, blob, raw, shape) == want, label


def test_an_arm_read_by_position_outside_a_rule_is_refused() -> None:
	"""At the top of a `when` an element's member is read as its own, with
	no arm check, so a read into an arm stays inside a rule: situc crashed
	on it with an unknown name before this said so."""
	text = SCHEMA + "when file.recs[0].body.h.depth > 7 refuse deep \"d\";\n"
	with pytest.raises(SituError) as caught:
		solve(parse_text(text))
	assert "reads into an arm of one element" \
		in caught.value.diagnostic.render()


@pytest.mark.parametrize("rule, said", [
	# A position on what is no run.
	("all(r in f.rs: r.v <= f.n[0].v)", "which is not a member of `r`"),
	# A path through no arm, and two arms deep.
	("all(r in f.rs: r.v <= f.rs[0].v.nope)", "which is not a member of `r`"),
	("all(r in f.rs: r.v <= f.rs[0].b.x.y.z)",
	 "which is not a member of `r`"),
])
def test_what_a_position_cannot_read_is_refused(rule: str, said: str
		) -> None:
	"""Each for its own reason: the header parses, and an enum's member
	read by position is admitted (PNG's colour type)."""
	text = ("target buffer;\nendian big;\nenum e : u8 { a = 1, }\n"
	        "struct h { u8 y; }\n"
	        "struct r { u8 v; e k; variant b switch (v) { case 1: h x; "
	        "default: error; } }\nstruct f { u8 n; r rs[n]; }\n")
	solve(parse_text(text + "when !all(r in f.rs: r.v <= f.rs[0].k) "
	                 "refuse q \"q\";\n"))
	with pytest.raises(SituError) as caught:
		solve(parse_text(text + f"when !{rule} refuse q \"q\";\n"))
	assert said in caught.value.diagnostic.render()


def _chunk(kind: bytes, body: bytes) -> bytes:
	import zlib
	return (len(body).to_bytes(4, "big") + kind + body
	        + zlib.crc32(kind + body).to_bytes(4, "big"))


def _png(depth: int, colour: int, entries: int | None) -> bytes:
	"""A PNG of one IHDR, a PLTE of `entries` or none at all, and IEND."""
	header = (1).to_bytes(4, "big") * 2 + bytes([depth, colour, 0, 0, 0])
	palette = (b"" if entries is None
	           else _chunk(b"PLTE", bytes(3 * entries)))
	return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", header) + palette
	        + _chunk(b"IEND", b""))


#: CVE-2015-8126's shape: a palette longer than the bit depth allows.
PNGS = [
	("1-bit, 2 entries", _png(1, 3, 2), "0"),
	("1-bit, 3 entries", _png(1, 3, 3), "2"),
	("2-bit, 4 entries", _png(2, 3, 4), "0"),
	("2-bit, 5 entries", _png(2, 3, 5), "2"),
	("4-bit, 16 entries", _png(4, 3, 16), "0"),
	("4-bit, 17 entries", _png(4, 3, 17), "2"),
	("8-bit, 256 entries", _png(8, 3, 256), "0"),
	("8-bit truecolour, a suggested palette", _png(8, 2, 200), "0"),
	# CVE-2013-6954's shapes: an empty palette, which a chunk's own rule
	# refuses, and an indexed image with none, which IHDR's colour type
	# read by position does -- an enum's member, read as its number.
	("an empty palette", _png(8, 3, 0), "2"),
	("indexed, no palette", _png(8, 3, None), "2"),
	("truecolour, no palette", _png(8, 2, None), "0"),
	("greyscale, no palette", _png(1, 0, None), "0"),
]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_six_readers_bound_a_png_palette_by_its_bit_depth(
		tmp_path: Path) -> None:
	schema = ROOT / "example" / "png" / "png.situ"
	command = fourway.build(tmp_path, schema)
	text  = schema.read_text(encoding="ascii")
	blob  = packed_text(text)
	shape = shape_named_text(text, "png_file")
	for label, raw, want in PNGS:
		for name, argv in command.items():
			got = _validate(fourway.answers(argv, raw, tmp_path), "png_file")
			assert got == want, (label, name, got)
		assert python_verdict(blob, raw, shape) == want, label
		assert c_verdict(tmp_path, blob, raw, shape) == want, label


def _tshark(tmp_path: Path, source: Path, proto: str,
		frames: list[bytes]) -> list[str]:
	"""Each frame as tshark shows it under the schema's dissector."""
	import shutil
	import subprocess
	if shutil.which("tshark") is None or shutil.which("text2pcap") is None:
		pytest.skip("needs tshark and text2pcap")
	subprocess.run([sys.executable, "-m", "situc", "gen-dissector",
	                "--out", str(tmp_path), str(source)],
	               check=True, capture_output=True, cwd=ROOT)
	script = tmp_path / "unit.lua"
	script.write_text((tmp_path / f"{source.stem}.lua").read_text("ascii")
	                  + 'DissectorTable.get("wtap_encap")'
	                  f":add(wtap.USER0, {proto})\n", encoding="ascii")
	dump = tmp_path / "frames.hex"
	dump.write_text("".join(f"0000 {raw.hex(' ')}\n\n" for raw in frames),
	                encoding="ascii")
	capture = tmp_path / "frames.pcap"
	subprocess.run(["text2pcap", "-q", "-l", "147", str(dump), str(capture)],
	               check=True, capture_output=True)
	shown = subprocess.run(["tshark", "-r", str(capture),
	                        "-X", f"lua_script:{script}", "-V"],
	                       capture_output=True, text=True, timeout=120)
	assert "Lua: Error" not in shown.stderr, shown.stderr
	said = shown.stdout.split("\nFrame ")
	assert len(said) == len(frames), shown.stdout
	return said


def test_tshark_reads_an_element_by_position(tmp_path: Path) -> None:
	"""The dissector walks to the element before the tally (26.1488)."""
	source = tmp_path / "pos.situ"
	source.write_text(SCHEMA, encoding="ascii")
	whole = [(raw, want) for _, raw, want in CASES if want != "1" and raw]
	said = _tshark(tmp_path, source, "file", [raw for raw, _ in whole])
	refused = ["head's depth" in frame for frame in said]
	assert refused == [want == "2" for _, want in whole]


def test_tshark_bounds_a_png_palette_by_its_bit_depth(tmp_path: Path) -> None:
	said = _tshark(tmp_path, ROOT / "example" / "png" / "png.situ",
	               "png_file", [raw for _, raw, _ in PNGS])
	refused = ["more entries than the bit depth" in frame
	           or "has a PLTE chunk" in frame
	           or "at least one entry" in frame for frame in said]
	assert refused == [want == "2" for _, _, want in PNGS], \
		[label for (label, _, _), one in zip(PNGS, refused) if one]


#: PngSuite's basic images, where a distribution ships them: every colour
#: type at every bit depth it allows, the indexed ones at 1, 2, 4 and 8
#: bits with the palette each depth holds -- the population the palette
#: rules above must accept, written by somebody else.
SUITE = Path("/usr/lib/python3/dist-packages/matplotlib/tests"
             "/baseline_images/pngsuite")


@pytest.mark.skipif(not fourway.COMPLETE or not SUITE.is_dir(),
                    reason="needs all four toolchains and PngSuite")
def test_six_readers_accept_pngsuites_basic_images(tmp_path: Path) -> None:
	files = sorted(SUITE.glob("basn*.png"))
	assert len(files) >= 15, files
	schema = ROOT / "example" / "png" / "png.situ"
	command = fourway.build(tmp_path, schema)
	text  = schema.read_text(encoding="ascii")
	blob  = packed_text(text)
	shape = shape_named_text(text, "png_file")
	for one in files:
		raw = one.read_bytes()
		for name, argv in command.items():
			got = _validate(fourway.answers(argv, raw, tmp_path), "png_file")
			assert got == "0", (one.name, name, got)
		assert python_verdict(blob, raw, shape) == "0", one.name
		assert c_verdict(tmp_path, blob, raw, shape) == "0", one.name

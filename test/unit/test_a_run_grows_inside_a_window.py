"""A run written at a new length inside a window opened from its parent
(26.1141).

26.1115 refused it: a window's parent has lengths that would go stale.
A window opened from its parent knows the chain, and each level is
measured as `_resize` measures one -- so a PNG `tEXt` chunk grown inside
the whole file moves the chunk's `length`, recomputes its CRC, and leaves
a file zlib agrees with; and a run of a run's elements is reachable, which
`open_nested` on `chunks` (the first chunk only) never made it.
"""
from __future__ import annotations

import json
import struct
import subprocess
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest							# noqa: E402

from editor.document import open_document			# noqa: E402
from situc.layout import solve					# noqa: E402
from situc.pack import pack					# noqa: E402
from situc.parser import parse_text				# noqa: E402
from situc.resolve import resolve				# noqa: E402
from walker.walk import Refused					# noqa: E402

SIGNATURE = bytes.fromhex("89504e470d0a1a0a")

#: PNG's chunk as example/png had it before its bodies were typed (26.1468):
#: a length, a type, the data and a CRC. These tests are about a window
#: whose run grows inside its parents, and a flat chunk is that shape; the
#: typed chunk's arm is not yet one the window chain resizes (26.1477).
FLAT_PNG = """target file append;
endian big;
codec crc32 {
	kernel = polynomial(width = 32, poly = 0x04C11DB7, init = 0xFFFFFFFF,
	                    xorout = 0xFFFFFFFF, reflect);
}
impl crc32 derived;
enum chunk_type : u8[4] { ihdr = "IHDR", iend = "IEND", default = pass, }
struct png_signature { preamble u8[8] = "\\x89PNG\\r\\n\\x1a\\n"; }
struct chunk {
	u32 length [max = 2147483647];
	authenticated summed {
		chunk_type kind;
		u8         data[length];
	}
	checksum u8 crc[4] covers(summed) is crc32;
}
struct png_file {
	png_signature signature;
	chunk         chunks[remaining];
}
"""


def _image(text: str) -> bytes:
	schema = parse_text(text)
	return pack(schema, resolve(schema, solve(schema)), metadata=True)[0]


def _chunk(kind: bytes, data: bytes) -> bytes:
	return struct.pack(">I", len(data)) + kind + data \
		+ struct.pack(">I", zlib.crc32(kind + data))


def _png(text: bytes) -> bytes:
	return SIGNATURE + _chunk(b"IHDR", bytes(13)) \
		+ _chunk(b"tEXt", text) + _chunk(b"IEND", b"")


def test_a_text_chunk_grows_inside_the_whole_file() -> None:
	image = _image(FLAT_PNG)
	document = open_document(image, bytearray(_png(b"Comment\x00hi")),
	                         "png_file")
	chunk = document.open_element(1, 1)
	assert {f.name: f.value for f in chunk.fields()}["kind"] == b"tEXt"
	notes = chunk.set("data", b"Comment\x00hello world")
	assert bytes(document.buffer) == _png(b"Comment\x00hello world")
	assert any("`chunk.length` moved by +9" in note for note in notes), notes
	assert document.verdict is not None and document.verdict[0] == "ok"
	# And back down, through the same window, whose frame followed it.
	chunk.set("data", b"Comment\x00x")
	assert bytes(document.buffer) == _png(b"Comment\x00x")


def test_the_real_png_grows_through_its_arms() -> None:
	"""`example/png` as it is, whose chunk body is a variant (26.1468). A
	chunk nobody typed is its default arm's bytes, grown in the chunk's
	window; a tEXt is a struct in a window of its own, its text grown there
	or its keyword ahead of it. Each moves `length`, and the CRC follows."""
	image = _image((ROOT / "example" / "png" / "png.situ")
	               .read_text(encoding="utf-8"))
	ihdr  = bytes.fromhex("00000001000000010800000000")

	def file(kind: bytes, data: bytes) -> bytes:
		return SIGNATURE + _chunk(b"IHDR", ihdr) + _chunk(kind, data) \
			+ _chunk(b"IDAT", bytes(4)) + _chunk(b"IEND", b"")

	document = open_document(image, bytearray(file(b"prVt", b"hi")),
	                         "png_file")
	chunk = document.open_element(1, 1)
	for data in (b"hello world", b"", b"x"):
		notes = chunk.set("data", data)
		assert bytes(document.buffer) == file(b"prVt", data), notes
	assert document.verdict is not None and document.verdict[0] == "ok"

	document = open_document(image, bytearray(file(b"tEXt", b"Title\x00hi")),
	                         "png_file")
	chunk = document.open_element(1, 1)
	body  = chunk.open_nested([f.name for f in chunk.fields()].index("body"))
	body.set("text", b"hello world")
	assert bytes(document.buffer) == file(b"tEXt", b"Title\x00hello world")
	body.set("text", b"")
	assert bytes(document.buffer) == file(b"tEXt", b"Title\x00")


NESTED = """target buffer;
endian big;
struct inner { u8 n; u8 name[n]; u8 flag; }
struct plain { u8 kind; inner body; u8 end; }
struct framed { u8 kind; u8 total; inner body; u8 end; }
invariant framed.total == size(framed.body);
"""


def test_a_nested_run_grows_and_its_sizer_follows() -> None:
	document = open_document(_image(NESTED),
	                         bytearray(bytes.fromhex("07026869" "01ee")),
	                         "plain")
	inner = document.open_nested(1)
	inner.set("name", b"hello")
	assert bytes(document.buffer) == bytes.fromhex("0705" "68656c6c6f" "01ee")


def test_a_derived_frame_that_cannot_follow_refuses_the_write() -> None:
	held = bytes.fromhex("0704026869" "01ee")
	document = open_document(_image(NESTED), bytearray(held), "framed")
	inner = document.open_nested(2)
	with pytest.raises(Refused, match="needs what frames it to move"):
		inner.set("name", b"hello")
	assert bytes(document.buffer) == held


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
	return subprocess.run([sys.executable, str(ROOT / "bin" / "situ-edit"),
	                       *args], capture_output=True, text=True, cwd=ROOT)


def test_the_command_line_follows_the_windows_it_is_given(
		tmp_path: Path) -> None:
	"""`--within` carries the chain a frontend opened one window per nested
	struct down; the JSON says where each window's frame is afterwards, so
	the frontend can follow."""
	before = _png(b"Comment\x00hi")
	(tmp_path / "f.png").write_bytes(before)
	at = len(SIGNATURE) + 12 + 13
	(tmp_path / "png.situ").write_text(FLAT_PNG, encoding="ascii")
	done = _cli(str(tmp_path / "png.situ"),
	            str(tmp_path / "f.png"), "--struct", "chunk",
	            "--offset", str(at), "--length", str(12 + 10),
	            "--within", "png_file:0:",
	            "--set-bytes", "data=" + b"Comment\x00hello world".hex(),
	            "--format", "json", "--out", str(tmp_path / "g.png"))
	assert done.returncode == 0, done.stderr
	assert (tmp_path / "g.png").read_bytes() == _png(b"Comment\x00hello world")
	said = json.loads(done.stdout)
	assert (said["at"], said["bytes"]) == (at, 12 + 19)
	assert said["within"] == [{"struct": "png_file", "at": 0,
	                           "bytes": len(_png(b"Comment\x00hello world"))}]


def test_without_the_chain_the_command_line_still_refuses(
		tmp_path: Path) -> None:
	(tmp_path / "f.png").write_bytes(_png(b"Comment\x00hi"))
	at = len(SIGNATURE) + 12 + 13
	(tmp_path / "png.situ").write_text(FLAT_PNG, encoding="ascii")
	done = _cli(str(tmp_path / "png.situ"),
	            str(tmp_path / "f.png"), "--struct", "chunk",
	            "--offset", str(at), "--length", str(22),
	            "--set-bytes", "data=" + b"Comment\x00hello".hex())
	assert done.returncode == 1
	assert "opened from its parent" in done.stderr


HELD = """target buffer;
endian big;
struct inner { u8 n; u8 name[n]; u8 flag; }
struct outer { u8 kind; u16 len; u8 body[len] [holds = inner]; u8 end; }
"""


def test_two_fields_move_a_run_inside_an_outer_length() -> None:
	"""26.1115's other refusal, "two fields at once": a run sized by one
	field inside a struct framed by another. A `[holds]` run opens as the
	struct it holds, and growing `name` moves `inner.n` and `outer.len`
	both."""
	document = open_document(_image(HELD),
	                         bytearray(bytes.fromhex("070004026869" "01ee")),
	                         "outer")
	assert {f.name: f.nested for f in document.fields()}["body"] \
		== ("inner", 3)
	inner = document.open_nested(2)
	notes = inner.set("name", b"hello")
	assert bytes(document.buffer) \
		== bytes.fromhex("070007" "05" "68656c6c6f" "01ee")
	assert any("`outer.len` moved by +3" in note for note in notes), notes
	assert document.verdict is not None and document.verdict[0] == "ok"


def test_a_run_of_structs_lists_where_each_element_is() -> None:
	"""The field and its JSON name each element by offset and length, so a
	frontend can open the one it wants (26.1144)."""
	from editor.text import as_json
	image = _image(FLAT_PNG)
	document = open_document(image, bytearray(_png(b"Comment\x00hi")),
	                         "png_file")
	chunks = {f.name: f for f in document.fields()}["chunks"]
	assert chunks.elements == ((8, 25), (33, 22), (55, 12))
	shown = {f["name"]: f for f in json.loads(as_json(document))["fields"]}
	assert shown["chunks"]["elements"][1] == {"offset": 33, "length": 22}
	assert shown["signature"]["elements"] is None


ARM = """target buffer;
endian big;
struct inner { u8 n; u8 name[n]; u8 flag; }
struct outer {
	u8  kind;
	u16 len;
	variant body[len] switch (kind) { case 7: inner one; default: error; }
	u8  end;
}
"""


def test_a_selected_arm_opens_and_its_variant_length_follows() -> None:
	"""A sized variant whose selected arm is one struct opens as that arm,
	framed by the variant -- the same shape as a `[holds]` run -- and a run
	grown in it moves the arm's own count and the variant's length."""
	document = open_document(_image(ARM),
	                         bytearray(bytes.fromhex("070004026869" "01ee")),
	                         "outer")
	names = [f.name for f in document.fields()]
	inner = document.open_nested(names.index("body"))
	assert (inner.name, inner.at, inner.limit) == ("inner", 3, 7)
	inner.set("name", b"hello")
	assert bytes(document.buffer) \
		== bytes.fromhex("070007" "05" "68656c6c6f" "01ee")

"""A PNG zTXt or iCCP chunk inflates under the bound its `[max]` states
(26.1503).

Nothing in either chunk says how much its zlib stream inflates to, which
is how libpng's decompression of them overflowed (CVE-2011-3026) and why
libpng caps it. `[size = remaining, max = 8000000]` places the stream to
the chunk's end and hands the bound decoder no more room than the cap:
the chunks here are written by CPython's zlib, never by situ, decoded by
zlib's own inflate bound as `png_inflate`, and a stream that inflates one
byte past the cap is the decoder's refusal. The four backends agree on
each chunk, CRC included, so what follows the region is where they read.
"""
from __future__ import annotations

import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import fourway							# noqa: E402

SCHEMA = ROOT / "example" / "png" / "png.situ"
CC     = shutil.which("gcc") or shutil.which("cc")
ZLIB   = Path("/usr/include/zlib.h").is_file()
CAP    = 8000000


def _chunk(kind: bytes, body: bytes) -> bytes:
	return (struct.pack(">I", len(body)) + kind + body
	        + struct.pack(">I", zlib.crc32(kind + body)))


TEXT    = "Comment\0".encode() + b"\0" \
	+ zlib.compress("situ reads PNG, \xe9t\xe9 1".encode("latin-1") * 40)
def _icc(tags: list[tuple[int, int, int]], data: bytes,
		size: int | None = None) -> bytes:
	"""An ICC profile's shape (ICC.1:2010 7.2, 7.3): a 128-byte header
	stating its length, "acsp" at 36, a tag table, the tags' data."""
	table = struct.pack(">I", len(tags)) + b"".join(
		struct.pack(">III", *tag) for tag in tags)
	whole = 128 + len(table) + len(data)
	header = (struct.pack(">I", whole if size is None else size) + bytes(32)
	          + b"acsp" + bytes(88))
	return header + table + data


#: A profile whose one tag is its 64 bytes of data, inside it.
ICC     = _icc([(0x64657363, 128 + 16, 64)], bytes(range(64)))
PROFILE = b"sRGB built-in\0" + b"\0" + zlib.compress(ICC)
#: iTXt: keyword, flag, method, language, translated keyword, then text --
#: compressed when the flag is 1.
UTF8    = "situ lit le PNG, \u00e9t\u00e9 \u2603 ".encode() * 30
ITXT_Z  = b"Description\0" + b"\1\0" + b"fr\0" + "Description".encode() \
	+ b"\0" + zlib.compress(UTF8)
ITXT    = b"Description\0" + b"\0\0" + b"fr\0" + b"\0" + UTF8
#: One byte past the cap, all zeros: about eight kilobytes of zlib.
BOMB    = "Comment\0".encode() + b"\0" + zlib.compress(bytes(CAP + 1), 9)

PROBE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#include "png.h"

situ_err_t png_inflate_decode(const uint8_t *in, uint32_t in_len,
		uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
	z_stream z;
	uint8_t  spare;
	int      got;

	memset(&z, 0, sizeof z);
	*out_len = 0;
	if (inflateInit(&z) != Z_OK) {
		return SITU_ERR_CONSTRAINT;
	}
	z.next_in   = (Bytef *)(uintptr_t)in;
	z.avail_in  = in_len;
	z.next_out  = out_cap ? out : &spare;
	z.avail_out = out_cap;
	got = inflate(&z, Z_FINISH);
	*out_len = out_cap - z.avail_out;
	inflateEnd(&z);
	if (got == Z_STREAM_END) {
		return SITU_OK;
	}
	if (got == Z_BUF_ERROR && z.avail_out == 0) {
		return SITU_ERR_BOUNDS;
	}
	return SITU_ERR_CONSTRAINT;
}

int main(int argc, char **argv)
{
	static uint8_t data[1 << 16];
	uint8_t     *out;
	situ_msg_t   msg;
	situ_view_t  view, arm;
	situ_err_t   err;
	uint32_t     len = 0, cap;
	size_t       have;
	FILE        *file;

	if (argc != 3) {
		return 2;
	}
	file = fopen(argv[1], "rb");
	if (file == NULL) {
		return 2;
	}
	have = fread(data, 1, sizeof data, file);
	fclose(file);
	cap = (uint32_t)strtoul(argv[2], NULL, 10);
	out = malloc(cap ? cap : 1);
	if (out == NULL) {
		return 2;
	}
	situ_msg_init(&msg, data, (uint32_t)have);
	if (situ_chunk_view(&msg, 0, (uint32_t)have, &view) != SITU_OK) {
		printf("view\n");
		return 0;
	}
	printf("validate %d\n", (int)situ_chunk_validate(view));
	if (situ_chunk_body_ztxt_view(view, &arm) == SITU_OK) {
		err = situ_ztxt_body_text_decode(arm, out, cap, &len);
	} else if (situ_chunk_body_iccp_view(view, &arm) == SITU_OK) {
		err = situ_iccp_body_profile_decode(arm, out, cap, &len);
	} else if (situ_chunk_body_itxt_view(view, &arm) == SITU_OK) {
		situ_view_t inner;
		if (situ_itxt_body_text_inflated_view(arm, &inner) != SITU_OK) {
			printf("plain\n");
			return 0;
		}
		err = situ_itxt_inflated_text_decode(inner, out, cap, &len);
	} else {
		printf("no arm\n");
		return 0;
	}
	printf("decode %d", (int)err);
	if (err == SITU_OK) {
		printf(" %u %08lx", len, crc32(0L, out, len));
	}
	printf("\n");
	free(out);
	return 0;
}
"""


@pytest.fixture(scope="module")
def probe(tmp_path_factory: pytest.TempPathFactory) -> Path:
	if CC is None or not ZLIB:
		pytest.skip("no C compiler or zlib headers")
	where = tmp_path_factory.mktemp("png_probe")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "c", str(SCHEMA), "--out", str(where)],
	               check=True, capture_output=True, timeout=300)
	(where / "probe.c").write_text(PROBE, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		[CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		 "-Wsign-conversion", f"-I{runtime}", f"-I{where}", "probe.c",
		 "png.c", str(runtime / "situ.c"), "-lz", "-o", "probe"],
		cwd=where, capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-3000:]
	return where / "probe"


def _ask(probe: Path, tmp_path: Path, chunk: bytes, cap: int) -> list[str]:
	(tmp_path / "chunk").write_bytes(chunk)
	ran = subprocess.run([str(probe), str(tmp_path / "chunk"), str(cap)],
	                     capture_output=True, text=True, timeout=120)
	assert ran.returncode == 0, ran.stderr
	return ran.stdout.split("\n")[:-1]


def _inflated(body: bytes) -> bytes:
	name_end = body.index(b"\0")
	if body is ITXT_Z:
		# Past the flag, the method, and two more NUL-ended strings.
		at = body.index(b"\0", body.index(b"\0", name_end + 3) + 1) + 1
		return zlib.decompress(body[at:])
	return zlib.decompress(body[name_end + 2:])


@pytest.mark.parametrize("kind, body", [(b"zTXt", TEXT), (b"iCCP", PROFILE),
                                        (b"iTXt", ITXT_Z)])
def test_a_chunk_inflates_to_what_zlib_reads(probe: Path, tmp_path: Path,
		kind: bytes, body: bytes) -> None:
	want = _inflated(body)
	said = _ask(probe, tmp_path, _chunk(kind, body), CAP)
	assert said == ["validate 0",
	                f"decode 0 {len(want)} {zlib.crc32(want):08x}"], said


def test_uncompressed_itxt_is_its_own_text(probe: Path,
		tmp_path: Path) -> None:
	"""The flag at 0: no stream, the arm that holds the text as it is."""
	assert _ask(probe, tmp_path, _chunk(b"iTXt", ITXT), CAP) \
		== ["validate 0", "plain"]


def test_a_stream_past_the_cap_is_the_decoders_refusal(
		probe: Path, tmp_path: Path) -> None:
	"""Eight kilobytes on the wire that inflate one byte past libpng's
	cap: the decoder is handed exactly the cap, and refuses."""
	assert len(BOMB) < 16384
	assert _ask(probe, tmp_path, _chunk(b"zTXt", BOMB), CAP) \
		== ["validate 0", "decode 1"]
	# Bounded by `[max]`, not by whatever room the caller offers.
	assert _ask(probe, tmp_path, _chunk(b"zTXt", BOMB), CAP + 16) \
		== ["validate 0", "decode 1"]


def test_a_buffer_short_of_the_cap_is_refused(probe: Path,
		tmp_path: Path) -> None:
	"""The caller sizes the buffer by the cap, as by DECODED_MAX: one
	shorter is refused before the decoder runs, so a refusal from the
	decoder always means the stream, never the caller's buffer."""
	assert _ask(probe, tmp_path, _chunk(b"zTXt", TEXT), CAP - 1) \
		== ["validate 0", "decode 1"]


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
def test_four_backends_read_the_chunks_alike(tmp_path: Path) -> None:
	"""The stream runs to the chunk's end, so the CRC after it is where
	the stated window ends -- in all four, and a CRC that breaks is
	refused by all four."""
	command = fourway.build(tmp_path, SCHEMA)
	for kind, body in [(b"zTXt", TEXT), (b"iCCP", PROFILE), (b"zTXt", BOMB),
	                   (b"iTXt", ITXT_Z), (b"iTXt", ITXT)]:
		good = _chunk(kind, body)
		bad  = good[:-1] + bytes([good[-1] ^ 1])
		for chunk in (good, bad):
			said = {name: fourway.answers(run, chunk, tmp_path)
			        for name, run in command.items()}
			assert len(set(said.values())) == 1, \
				{name: text[:400] for name, text in said.items()}
		# And what they agree on is the chunk: the body is the arm's
		# whole window, and the CRC covers the type and the body and sums
		# to what zlib computes -- so it is read after the stream.
		lines = said["c"].split("-- chunk")[1].splitlines()
		arm   = {b"zTXt": "body_ztxt", b"iCCP": "body_iccp",
		         b"iTXt": "body_itxt"}[kind]
		assert f"{arm} ok=1 extent={len(body)}" in lines, lines[:30]
		assert f"crc.covered 4+{4 + len(body)}" in lines, lines[:30]
		assert f"crc.sum {zlib.crc32(kind + body)}" in lines, lines[:30]


@pytest.mark.parametrize("profile, said", [
	(_icc([(0x64657363, 128 + 16, 65)], bytes(range(64))), "2"),
	(_icc([(0x64657363, 128 + 16, 64)], bytes(range(64)), size=999), "2"),
	# An offset that comes round past 2^32: C summed the two in `u32`, and
	# the tag at four thousand million lay inside (26.1490).
	(_icc([(0x64657363, 0xFFFFFFF0, 32)], bytes(range(64))), "2"),
])
def test_an_inflated_profile_is_checked_as_the_message_is(probe: Path,
		tmp_path: Path, profile: bytes, said: str) -> None:
	"""What inflating gives is the attacker's as much as the chunk was
	(26.1509): a tag reaching one byte past the profile, and a size field
	that is not the profile's length, are refused by the decode itself --
	CONSTRAINT, as `validate` refuses them."""
	body = b"sRGB built-in\0" + b"\0" + zlib.compress(profile)
	assert _ask(probe, tmp_path, _chunk(b"iCCP", body), CAP) \
		== ["validate 0", f"decode {said}"]


def test_real_profiles_pass_their_check(probe: Path, tmp_path: Path) -> None:
	"""Every iCCP on the build machine whose PNG is under /usr/share: each
	decodes and its profile passes, as lcms reads them."""
	checked = 0
	for path in sorted(Path("/usr/share").rglob("*.png"))[:6000]:
		try:
			data = path.read_bytes()
		except OSError:
			continue
		if b"iCCP" not in data:
			continue
		at = 8
		while at + 12 <= len(data):
			length = struct.unpack(">I", data[at:at + 4])[0]
			kind   = data[at + 4:at + 8]
			if kind == b"iCCP":
				chunk = data[at:at + 12 + length]
				said = _ask(probe, tmp_path, chunk, CAP)
				assert said[0] == "validate 0" and said[1].startswith(
					"decode 0 "), (path, said)
				checked += 1
			if kind == b"IEND":
				break
			at += 12 + length
		if checked >= 40:
			break
	if not checked:
		pytest.skip("no PNG with an iCCP chunk under /usr/share")


def test_python_checks_an_inflated_profile(tmp_path: Path) -> None:
	"""Python's decode, given zlib as the caller's decoder, checks the
	profile it inflated as C's does (26.1506, 26.1509)."""
	import importlib.util
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", str(SCHEMA), "--out", str(tmp_path)],
	               check=True, capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("png_icc", tmp_path / "png.py")
	assert spec is not None and spec.loader is not None
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)

	def inflate(data: bytes, room: int) -> bytes:
		return zlib.decompressobj().decompress(data, room)

	def decode(profile: bytes) -> str:
		body = b"sRGB built-in\0" + b"\0" + zlib.compress(profile)
		view = module.iccp_body.at(module.Message(bytearray(body)), 0,
		                           len(body))
		try:
			return f"ok {len(view.profile_decode(inflate))}"
		except module.ConstraintError as refusal:
			return f"refused: {refusal}"

	assert decode(ICC) == f"ok {len(ICC)}"
	assert "icc_tag_outside" in decode(
		_icc([(0x64657363, 128 + 16, 65)], bytes(range(64))))
	assert "icc_size" in decode(
		_icc([(0x64657363, 128 + 16, 64)], bytes(range(64)), size=999))

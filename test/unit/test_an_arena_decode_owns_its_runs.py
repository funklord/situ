"""An arena decode copies a message's runs into the caller's arena
(26.1510, plan H of 26.1464).

The owned form refuses a struct the data sizes; `--arena` gives it an owned
struct whose runs are copied into an arena the caller supplies and frees
whole. Asked here of a ZIP central directory entry Info-ZIP wrote -- its
name, extra field and comment are runs -- and of a struct with a run in the
middle and one to the end: after the decode the message's buffer is
overwritten, and what the owned struct holds must still be what CPython's
zipfile and the generated Python read. An arena one byte short of the runs
is refused, and a reset gives it all back.
"""
from __future__ import annotations

import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CC   = shutil.which("gcc") or shutil.which("cc")
ZIP  = shutil.which("zip")

ZIP_PROBE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "zip_arena.h"
static void show(const char *what, situ_arena_bytes_t run)
{
	printf("%s ", what);
	for (uint32_t i = 0; i < run.len; i++) printf("%02x", run.ptr[i]);
	printf("\n");
}
int main(int argc, char **argv)
{
	static uint8_t data[1 << 16], room[1 << 16];
	situ_arena_t arena;
	situ_cd_entry_arena_t out;
	FILE *file = fopen(argv[1], "rb");
	size_t have = fread(data, 1, sizeof data, file);
	uint32_t at = (uint32_t)strtoul(argv[2], NULL, 10);
	uint32_t cap = (uint32_t)strtoul(argv[3], NULL, 10);
	situ_err_t err;

	fclose(file);
	situ_arena_init(&arena, room, cap);
	err = situ_cd_entry_decode_arena(data + at, (uint32_t)have - at, &arena, &out);
	printf("err %d used %u\n", (int)err, arena.used);
	if (err != SITU_OK) {
		return 0;
	}
	memset(data, 0xAA, sizeof data);
	printf("compressed %u uncompressed %u crc %u\n", out.compressed,
		out.uncompressed, out.crc);
	show("name", out.name);
	show("extra", out.extra);
	show("comment", out.comment);
	situ_arena_reset(&arena);
	printf("reset %u\n", arena.used);
	(void)argc;
	return 0;
}
"""


def _build(tmp_path: Path, schema: Path, probe: str,
		link: tuple[str, ...] = ()) -> Path:
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "c", "--arena", str(schema), "--out",
	                str(tmp_path)], check=True, capture_output=True,
	               timeout=300)
	(tmp_path / "probe.c").write_text(probe, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		[CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		 "-Wsign-conversion", f"-I{runtime}", f"-I{tmp_path}", "probe.c",
		 f"{schema.stem}.c", str(runtime / "situ.c"), *link, "-o", "probe"],
		cwd=tmp_path, capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-3000:]
	return tmp_path / "probe"


@pytest.mark.skipif(CC is None or ZIP is None, reason="needs cc and Info-ZIP")
def test_a_zip_entry_is_owned_after_its_buffer_is_gone(tmp_path: Path) -> None:
	(tmp_path / "a name.txt").write_bytes(b"situ\n" * 30)
	subprocess.run([ZIP or "zip", "-q", "-z", "-r", "a.zip", "a name.txt"],
	               cwd=tmp_path, input=b"",
	               check=True, timeout=60)
	subprocess.run([ZIP or "zip", "-q", "-c", "a.zip", "a name.txt"],
	               cwd=tmp_path, input=b"an entry's comment\n.\n", check=True,
	               timeout=60)
	archive = tmp_path / "a.zip"
	data = archive.read_bytes()
	info = zipfile.ZipFile(archive).infolist()[0]
	at = data.index(b"PK\x01\x02")
	runs = len(info.filename.encode()) + len(info.extra) + len(info.comment)
	assert info.comment and info.extra, "all three runs, or the test asks less"
	probe = _build(tmp_path / "c", ROOT / "example" / "zip" / "zip.situ",
	               ZIP_PROBE)

	said = subprocess.run([str(probe), str(archive), str(at), "65536"],
	                      capture_output=True, text=True,
	                      timeout=60).stdout.split("\n")
	assert said[0] == f"err 0 used {runs}"
	assert said[1] == (f"compressed {info.compress_size} uncompressed"
	                   f" {info.file_size} crc {info.CRC}")
	assert said[2] == "name " + info.filename.encode().hex()
	assert said[3] == "extra " + info.extra.hex()
	assert said[4] == "comment " + info.comment.hex()
	assert said[5] == "reset 0"

	# One byte short of the runs: BOUNDS, and the owned struct is not
	# claimed whole.
	short = subprocess.run([str(probe), str(archive), str(at), str(runs - 1)],
	                       capture_output=True, text=True,
	                       timeout=60).stdout.split("\n")
	assert short[0].startswith("err 1 ")


MIDDLE = """target buffer;
endian big;
struct t { u16 id; u8 n; u8 name[n]; u32 value; u8 rest[remaining]; }
"""

MIDDLE_PROBE = r"""
#include <stdio.h>
#include <string.h>
#include "t_arena.h"
int main(void)
{
	uint8_t data[] = {0x01, 0x02, 3, 'a', 'b', 'c', 0, 0, 0, 9, 'x', 'y'};
	uint8_t room[16];
	situ_arena_t arena;
	situ_t_arena_t out;
	situ_err_t err;

	situ_arena_init(&arena, room, sizeof room);
	err = situ_t_decode_arena(data, sizeof data, &arena, &out);
	memset(data, 0, sizeof data);
	printf("%d %u %u %u %.*s %.*s %u\n", (int)err, out.id, out.n, out.value,
		(int)out.name.len, (const char *)out.name.ptr,
		(int)out.rest.len, (const char *)out.rest.ptr, arena.used);
	return 0;
}
"""


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_a_run_in_the_middle_and_one_to_the_end(tmp_path: Path) -> None:
	(tmp_path / "t.situ").write_text(MIDDLE, encoding="ascii")
	probe = _build(tmp_path, tmp_path / "t.situ", MIDDLE_PROBE)
	said = subprocess.run([str(probe)], capture_output=True, text=True,
	                      timeout=60).stdout.strip()
	assert said == "0 258 3 9 abc xy 5"


def test_a_struct_this_cannot_own_is_refused_by_name(tmp_path: Path) -> None:
	done = subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                       "--target", "c", "--arena",
	                       str(ROOT / "example" / "png" / "png.situ"), "--out",
	                       str(tmp_path)], capture_output=True, text=True,
	                      timeout=300)
	assert done.returncode == 0
	assert "situc: no arena form for `chunk`:" in done.stderr


NESTED = """target buffer;
endian big;
struct name { u8 n; u8 text[n]; }
struct head { u16 id; u8 flags; }
struct entry { head h; name label; u32 size; }
struct dir { u8 count; entry entries[count]; u8 tail[remaining]; }
"""

NESTED_PROBE = r"""
#include <stdio.h>
#include <string.h>
#include "n_arena.h"
int main(int argc, char **argv)
{
	uint8_t data[] = {2,
	                  0x01, 0x02, 0x80, 3, 'a', 'b', 'c', 0, 0, 0, 7,
	                  0x03, 0x04, 0x00, 0, 0, 0, 1, 0,
	                  'z'};
	static uint8_t room[256];
	situ_arena_t arena;
	situ_dir_arena_t out;
	uint32_t cap = argc > 1 ? (uint32_t)(argv[1][0] - '0') * 10u : 255u;
	situ_err_t err;

	situ_arena_init(&arena, room, cap);
	err = situ_dir_decode_arena(data, sizeof data, &arena, &out);
	if (err != SITU_OK) {
		printf("err %d\n", (int)err);
		return 0;
	}
	memset(data, 0xEE, sizeof data);
	printf("%u:", out.entries.count);
	for (uint32_t i = 0; i < out.entries.count; i++) {
		const situ_entry_arena_t *e = &out.entries.items[i];
		printf(" %u/%u/%.*s/%u", e->h.id, e->h.flags, (int)e->label.text.len,
		       (const char *)e->label.text.ptr, e->size);
	}
	printf(" tail=%.*s\n", (int)out.tail.len, (const char *)out.tail.ptr);
	return 0;
}
"""


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_nested_structs_and_a_run_of_them_are_owned(tmp_path: Path) -> None:
	"""A struct holding a run of structs, each holding two nested structs
	and a byte run: the run an array taken from the arena, walked with the
	run's cursor since its elements measure themselves, and all of it still
	there once the message is overwritten (26.1513). An arena too small
	for the array part way is BOUNDS."""
	(tmp_path / "n.situ").write_text(NESTED, encoding="ascii")
	probe = _build(tmp_path, tmp_path / "n.situ", NESTED_PROBE)
	whole = subprocess.run([str(probe)], capture_output=True, text=True,
	                       timeout=60).stdout.strip()
	assert whole == "2: 258/128/abc/7 772/0//256 tail=z", whole
	short = subprocess.run([str(probe), "2"], capture_output=True, text=True,
	                       timeout=60).stdout.strip()
	assert short == "err 1", short


PLTE_PROBE = r"""
#include <stdio.h>
#include <string.h>
#include "png_arena.h"
int main(void)
{
	uint8_t data[] = {255, 0, 0, 0, 255, 0, 0, 0, 255, 9, 8, 7};
	static uint8_t room[256];
	situ_arena_t arena;
	situ_plte_body_arena_t out;
	situ_err_t err;

	situ_arena_init(&arena, room, sizeof room);
	err = situ_plte_body_decode_arena(data, sizeof data, &arena, &out);
	memset(data, 0, sizeof data);
	printf("%d %u", (int)err, out.entries.count);
	for (uint32_t i = 0; i < out.entries.count; i++) {
		printf(" %u.%u.%u", out.entries.items[i].red,
		       out.entries.items[i].green, out.entries.items[i].blue);
	}
	printf("\n");
	return 0;
}
"""


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_a_png_palette_is_owned(tmp_path: Path) -> None:
	"""PNG's PLTE body, a run of palette entries: owned as an array."""
	probe = _build(tmp_path, ROOT / "example" / "png" / "png.situ",
	               PLTE_PROBE)
	said = subprocess.run([str(probe)], capture_output=True, text=True,
	                      timeout=60).stdout.strip()
	assert said == "0 4 255.0.0 0.255.0 0.0.255 9.8.7", said


DIRECTORY_PROBE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "zip_arena.h"
int main(int argc, char **argv)
{
	static uint8_t data[1 << 16], room[1 << 16];
	situ_arena_t arena;
	situ_central_directory_arena_t out;
	FILE *file = fopen(argv[1], "rb");
	size_t have = fread(data, 1, sizeof data, file);
	uint32_t at = (uint32_t)strtoul(argv[2], NULL, 10);
	uint32_t size = (uint32_t)strtoul(argv[3], NULL, 10);
	uint16_t count = (uint16_t)strtoul(argv[4], NULL, 10);
	situ_err_t err;

	fclose(file);
	(void)have;
	(void)argc;
	situ_arena_init(&arena, room, sizeof room);
	err = situ_central_directory_decode_arena(data + at, size, &arena, &out,
	                                          count);
	printf("err %d %u\n", (int)err, err == SITU_OK ? out.entries.count : 0u);
	if (err != SITU_OK) {
		return 0;
	}
	memset(data, 0, sizeof data);
	for (uint32_t i = 0; i < out.entries.count; i++) {
		printf("%.*s %u\n", (int)out.entries.items[i].name.len,
		       (const char *)out.entries.items[i].name.ptr,
		       out.entries.items[i].uncompressed);
	}
	return 0;
}
"""


@pytest.mark.skipif(CC is None or ZIP is None, reason="needs cc and Info-ZIP")
def test_a_zip_directory_is_owned_in_one_call(tmp_path: Path) -> None:
	"""ZIP's central directory takes its entry count as an argument, as
	its view does: every entry owned in one call, names and sizes as
	CPython's zipfile lists them after the archive's bytes are gone
	(26.1513)."""
	for number, name in enumerate(("one.txt", "two/b.bin", "three c.dat")):
		path = tmp_path / name
		path.parent.mkdir(parents=True, exist_ok=True)
		path.write_bytes(b"x" * (number * 37 + 1))
	subprocess.run([ZIP or "zip", "-q", "-r", "a.zip", "one.txt", "two",
	                "three c.dat"], cwd=tmp_path, check=True, timeout=60)
	archive = tmp_path / "a.zip"
	data = archive.read_bytes()
	end = data.rindex(b"PK\x05\x06")
	count, size, offset = struct.unpack("<HII", data[end + 10:end + 20])
	probe = _build(tmp_path / "c", ROOT / "example" / "zip" / "zip.situ",
	               DIRECTORY_PROBE)
	said = subprocess.run([str(probe), str(archive), str(offset), str(size),
	                       str(count)], capture_output=True, text=True,
	                      timeout=60).stdout.strip().split("\n")
	listed = zipfile.ZipFile(archive).infolist()
	assert said[0] == f"err 0 {len(listed)}", said
	assert said[1:] == [f"{info.filename} {info.file_size}" for info in listed]


#: The caller's inflate, zlib's, as `test_a_png_text_inflates_under_its_bound`
#: binds it.
INFLATE = r"""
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
"""

ZTXT_PROBE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#include "png_arena.h"
""" + INFLATE + r"""
int main(int argc, char **argv)
{
	static uint8_t data[1 << 16];
	static uint8_t room[8200000];
	situ_arena_t arena;
	situ_ztxt_body_arena_t body;
	situ_arena_bytes_t text;
	situ_msg_t msg;
	situ_view_t view;
	FILE *file = fopen(argv[1], "rb");
	uint32_t have = (uint32_t)fread(data, 1, sizeof data, file);
	uint32_t cap = (uint32_t)strtoul(argv[2], NULL, 10);
	uint32_t before;
	situ_err_t err;

	fclose(file);
	(void)argc;
	situ_arena_init(&arena, room, cap);
	situ_msg_init(&msg, data, have);
	if (situ_ztxt_body_view(&msg, 0u, have, &view) != SITU_OK
	    || situ_ztxt_body_validate(view) != SITU_OK
	    || situ_ztxt_body_fill_arena(view, &arena, &body) != SITU_OK) {
		printf("no body\n");
		return 0;
	}
	before = arena.used;
	err = situ_ztxt_body_text_decode_arena(view, &arena, &text);
	printf("%d %u", (int)err, arena.used - before);
	if (err == SITU_OK) {
		memset(data, 0, sizeof data);
		printf(" %.*s|%.*s", (int)body.keyword.len,
		       (const char *)body.keyword.ptr, (int)text.len,
		       (const char *)text.ptr);
	}
	printf("\n");
	return 0;
}
"""


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_a_coded_region_decodes_into_the_arena(tmp_path: Path) -> None:
	"""PNG's zTXt text inflated into the arena (26.1514): the arena's free
	room is the decode's buffer and only what it wrote is kept, so the
	arena grows by the text and no more. A room short of the region's
	`[max]` is the decode's own BOUNDS, and nothing is taken."""
	import zlib

	words = b"situ owns this text " * 40
	body = b"Comment\0" + b"\0" + zlib.compress(words)
	(tmp_path / "body.bin").write_bytes(body)
	out = tmp_path / "c"
	probe = _build(out, ROOT / "example" / "png" / "png.situ",
	               ZTXT_PROBE, ("-lz",))
	said = subprocess.run([str(probe), str(tmp_path / "body.bin"), "8200000"],
	                      capture_output=True, text=True,
	                      timeout=60).stdout.strip()
	assert said == f"0 {len(words)} Comment|{words.decode()}".strip(), \
		said[:200]
	short = subprocess.run([str(probe), str(tmp_path / "body.bin"), "4096"],
	                       capture_output=True, text=True,
	                       timeout=60).stdout.strip()
	assert short == "1 0", short

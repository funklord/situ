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


def _build(tmp_path: Path, schema: Path, probe: str) -> Path:
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "c", "--arena", str(schema), "--out",
	                str(tmp_path)], check=True, capture_output=True,
	               timeout=300)
	(tmp_path / "probe.c").write_text(probe, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		[CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		 "-Wsign-conversion", f"-I{runtime}", f"-I{tmp_path}", "probe.c",
		 f"{schema.stem}.c", str(runtime / "situ.c"), "-o", "probe"],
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

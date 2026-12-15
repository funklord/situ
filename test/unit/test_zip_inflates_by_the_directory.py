"""A ZIP entry's data is read where its header puts it and inflated to the
size its central entry states (26.1500).

The plan C step 1 contract (26.1498) on a real format and a real
decoder. Archives are written by Info-ZIP's zip and by CPython's zipfile,
never by situ, and read back by zipfile, which says where each local
header is, what its sizes are and what it holds. `example/zip`'s
`local_file` is read at that offset, handed the central entry's sizes as
its arguments; the generated C decodes method 8 through zlib's raw
inflate bound as the tier-1 decoder, and must give zipfile's bytes. The
bomb (an entry that inflates past the size the directory states) is the
decoder's refusal, a short one the wrapper's, and a local header stating
other sizes than the directory is refused by C and Python alike.
"""
from __future__ import annotations

import importlib.util
import io
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

SCHEMA = ROOT / "example" / "zip" / "zip.situ"
CC     = shutil.which("gcc") or shutil.which("cc")
ZIP    = shutil.which("zip")
ZLIB   = Path("/usr/include/zlib.h").is_file()

#: Raw inflate (RFC 1951, no zlib header) bound as `zip_inflate` under
#: 13.2a: room for exactly `out_cap` bytes, and a stream wanting more is
#: refused, which is what makes the wrapper's capacity a bomb's bound.
DECODER = r"""
#include <zlib.h>
situ_err_t zip_inflate_decode(const uint8_t *in, uint32_t in_len,
		uint8_t *out, uint32_t out_cap, uint32_t *out_len)
{
	z_stream z;
	uint8_t  spare;
	int      got;

	memset(&z, 0, sizeof z);
	*out_len = 0;
	if (inflateInit2(&z, -15) != Z_OK) {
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
	/* Out of room with output still to come: more than the directory
	 * says, the bomb. */
	if (got == Z_BUF_ERROR && z.avail_out == 0) {
		return SITU_ERR_BOUNDS;
	}
	return SITU_ERR_CONSTRAINT;
}
"""

PROBE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "zip.h"
""" + DECODER + r"""
int main(int argc, char **argv)
{
	static uint8_t data[1 << 16];
	static uint8_t out[1 << 16];
	situ_msg_t  msg;
	situ_view_t view, arm;
	uint32_t    offset, packed, unpacked, method, len = 0;
	situ_err_t  err;
	size_t      have;
	FILE       *file;

	if (argc != 6) {
		return 2;
	}
	file = fopen(argv[1], "rb");
	if (file == NULL) {
		return 2;
	}
	have = fread(data, 1, sizeof data, file);
	fclose(file);
	offset   = (uint32_t)strtoul(argv[2], NULL, 10);
	packed   = (uint32_t)strtoul(argv[3], NULL, 10);
	unpacked = (uint32_t)strtoul(argv[4], NULL, 10);
	method   = (uint32_t)strtoul(argv[5], NULL, 10);
	situ_msg_init(&msg, data, (uint32_t)have);
	err = situ_local_file_view(&msg, offset, (uint32_t)have - offset, &view);
	if (err != SITU_OK) {
		printf("view %d\n", (int)err);
		return 0;
	}
	printf("validate %d\n", (int)situ_local_file_validate(view, packed, unpacked));
	if (method != 8) {
		return 0;
	}
	err = situ_local_file_data_deflated_view(view, &arm, packed, unpacked);
	if (err != SITU_OK) {
		printf("arm %d\n", (int)err);
		return 0;
	}
	err = situ_deflated_body_decode(arm, out, sizeof out, &len, packed, unpacked);
	printf("decode %d", (int)err);
	if (err == SITU_OK) {
		printf(" ");
		for (uint32_t at = 0; at < len; at++) {
			printf("%02x", out[at]);
		}
	}
	printf("\n");
	return 0;
}
"""


def _archives(tmp_path: Path) -> list[Path]:
	"""Three writers' layouts: Info-ZIP deflating one entry and storing
	another, and zipfile streaming, so its local headers say nothing and a
	descriptor follows each entry's data (flag bit 3)."""
	text = b"".join(b"situ reads zip, line %d\n" % one for one in range(60))
	(tmp_path / "text.txt").write_bytes(text)
	(tmp_path / "one.txt").write_bytes(b"x")
	for name in ("text.txt", "one.txt"):
		os.utime(tmp_path / name, (1767225600, 1767225600))
	subprocess.run([ZIP or "zip", "-q", "-X", "info.zip", "text.txt", "one.txt"],
	               cwd=tmp_path, check=True, timeout=60)

	class Unseekable(io.RawIOBase):
		def __init__(self) -> None:
			self.held = bytearray()

		def writable(self) -> bool:
			return True

		def write(self, chunk: object) -> int:
			view = memoryview(chunk)  # type: ignore[arg-type]
			self.held += view
			return len(view)

	sink = Unseekable()
	with zipfile.ZipFile(sink, "w", zipfile.ZIP_DEFLATED) as archive:
		archive.writestr(zipfile.ZipInfo("streamed.txt", (2026, 1, 1, 0, 0, 0)),
		                 text, zipfile.ZIP_DEFLATED)
	(tmp_path / "streamed.zip").write_bytes(bytes(sink.held))
	return [tmp_path / "info.zip", tmp_path / "streamed.zip"]


def _entries(path: Path) -> list[zipfile.ZipInfo]:
	with zipfile.ZipFile(path) as archive:
		return archive.infolist()


def _content(path: Path, entry: zipfile.ZipInfo) -> bytes:
	with zipfile.ZipFile(path) as archive:
		return archive.read(entry)


@pytest.fixture(scope="module")
def probe(tmp_path_factory: pytest.TempPathFactory) -> Path:
	if CC is None or not ZLIB:
		pytest.skip("no C compiler or zlib headers")
	where = tmp_path_factory.mktemp("zip_probe")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "c", str(SCHEMA), "--out", str(where)],
	               check=True, capture_output=True, timeout=300)
	(where / "probe.c").write_text(PROBE, encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	built = subprocess.run(
		[CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
		 "-Wsign-conversion", f"-I{runtime}", f"-I{where}", "probe.c",
		 "zip.c", str(runtime / "situ.c"), "-lz", "-o", "probe"],
		cwd=where, capture_output=True, text=True, timeout=300)
	assert built.returncode == 0, built.stderr[-3000:]
	return where / "probe"


def _ask(probe: Path, archive: Path, entry: zipfile.ZipInfo,
		packed: int | None = None, unpacked: int | None = None) -> list[str]:
	ran = subprocess.run(
		[str(probe), str(archive), str(entry.header_offset),
		 str(entry.compress_size if packed is None else packed),
		 str(entry.file_size if unpacked is None else unpacked),
		 str(entry.compress_type)],
		capture_output=True, text=True, timeout=60)
	assert ran.returncode == 0, ran.stderr
	return ran.stdout.split("\n")[:-1]


@pytest.mark.skipif(ZIP is None, reason="no Info-ZIP zip")
def test_every_entry_inflates_to_what_zipfile_reads(
		probe: Path, tmp_path: Path) -> None:
	seen = set()
	for archive in _archives(tmp_path):
		for entry in _entries(archive):
			said = _ask(probe, archive, entry)
			assert said[0] == "validate 0", (archive.name, entry.filename, said)
			seen.add((entry.compress_type, bool(entry.flag_bits & 8)))
			if entry.compress_type == zipfile.ZIP_DEFLATED:
				assert said[1] == "decode 0 " + _content(archive, entry).hex(), \
					(archive.name, entry.filename)
	# Deflated with sizes in the header, stored, and deflated behind a
	# descriptor: each layout reached, or the test proved less.
	assert seen == {(8, False), (0, False), (8, True)}, seen


@pytest.mark.skipif(ZIP is None, reason="no Info-ZIP zip")
def test_a_size_the_directory_does_not_state_is_refused(
		probe: Path, tmp_path: Path) -> None:
	"""The streamed entry's header states no sizes, so only the decoder
	and the wrapper stand between a wrong `unpacked` and the caller."""
	archive = _archives(tmp_path)[1]
	entry   = _entries(archive)[0]
	# Two bytes fewer than it inflates to: the decoder runs out of room.
	assert _ask(probe, archive, entry, unpacked=entry.file_size - 2)[1] \
		== "decode 1"
	# Two more: it ends short of what the directory promised.
	assert _ask(probe, archive, entry, unpacked=entry.file_size + 2)[1] \
		== "decode 2"


@pytest.mark.skipif(ZIP is None, reason="no Info-ZIP zip")
def test_a_header_disagreeing_with_the_directory_is_refused(
		probe: Path, tmp_path: Path) -> None:
	"""Info-ZIP's headers state their sizes; one that differs from the
	directory's is two readings of one archive, and C and the generated
	Python both refuse it."""
	archive = _archives(tmp_path)[0]
	entry   = next(one for one in _entries(archive)
	               if one.compress_type == zipfile.ZIP_DEFLATED)
	assert _ask(probe, archive, entry,
	            unpacked=entry.file_size + 1)[0] == "validate 2"
	assert _ask(probe, archive, entry,
	            packed=entry.compress_size - 1)[0] == "validate 2"

	where = tmp_path / "py"
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", "python", str(SCHEMA), "--out", str(where)],
	               check=True, capture_output=True, timeout=300)
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	spec = importlib.util.spec_from_file_location("zip_generated",
	                                              where / "zip.py")
	assert spec is not None and spec.loader is not None
	generated = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(generated)
	data = archive.read_bytes()
	msg  = generated.Message(bytearray(data))

	def verdict(packed: int, unpacked: int) -> str:
		view = generated.local_file.at(
			msg, entry.header_offset, len(data) - entry.header_offset,
			arg_packed=packed, arg_unpacked=unpacked)
		try:
			view.validate()
		except Exception as refusal:			# noqa: BLE001
			return type(refusal).__name__
		return "ok"

	assert verdict(entry.compress_size, entry.file_size) == "ok"
	assert verdict(entry.compress_size, entry.file_size + 1) != "ok"
	assert verdict(entry.compress_size - 1, entry.file_size) != "ok"

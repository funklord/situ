"""A builder writes an offset table from offsets the caller states (26.1195).

`indexed` is one of section 1's three paradigms, and the only one no builder
wrote: an index table's entries are the offsets of elements after it, so no
forward writer can compute them, and every struct holding one was refused.
SQLite fills a b-tree page from its end, in an order the key does not
follow, so the offsets are the sender's choice anyway: the caller states
them with the cells, the writer puts the table down, places each cell where
its entry says, zeros between, and asks the reader afterwards for each.

Checked against sqlite3 itself: a page it wrote is rebuilt byte for byte
from its own offsets and cells, split here by a varint reader of this
file's rather than by situ; and a page laid out differently -- the cells
packed from the end in reverse -- passes `PRAGMA integrity_check` and reads
back as the same rows. Four refusals: a cell on the table, two cells over
each other, a byte more than the count holds, an offset past the buffer.
"""

from __future__ import annotations

import shutil
import sqlite3
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT    = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime"
SCHEMA  = ROOT / "example" / "sqlite" / "sqlite.situ"
HOST_CC = shutil.which("gcc") or shutil.which("cc")
PAGE    = 512


def _database(path: Path) -> bytes:
	"""A database sqlite3 wrote: page 2 is the table's one leaf page."""
	db = sqlite3.connect(path)
	db.execute(f"PRAGMA page_size={PAGE}")
	db.execute("CREATE TABLE t(a, b)")
	for i in range(5):
		db.execute("INSERT INTO t VALUES (?, ?)", (i * 7, "x" * (i + 3)))
	db.commit()
	db.close()
	return path.read_bytes()


def _varint(data: bytes, at: int) -> tuple[int, int]:
	"""SQLite's varint, read independently of situ's reader."""
	value = 0
	for k in range(9):
		byte = data[at + k]
		if k == 8:
			return (value << 8) | byte, at + 9
		value = (value << 7) | (byte & 0x7F)
		if not byte & 0x80:
			return value, at + k + 1
	raise AssertionError("unreachable")


def _cells(page: bytes) -> tuple[list[int], list[bytes]]:
	count = struct.unpack_from(">H", page, 3)[0]
	offsets = [struct.unpack_from(">H", page, 8 + 2 * i)[0]
	           for i in range(count)]
	cells = []
	for at in offsets:
		size, after = _varint(page, at)
		_, after = _varint(page, after)
		cells.append(page[at:after + size])
	return offsets, cells


C_MAIN = """#include <stdio.h>
#include "sqlite_build.h"
static uint8_t out[%d];
static const uint8_t cells[] = {%s};
static void go(uint16_t start, const uint64_t *offsets, uint32_t n,
		uint32_t len, uint32_t cap)
{
	uint32_t wrote = 0;
	situ_err_t e = situ_btree_leaf_page_build(out, cap, 13, 0, start, 0,
	                                          offsets, n, cells, len,
	                                          &wrote);
	printf("%%d", (int)e);
	for (uint32_t i = 0; e == SITU_OK && i < wrote; i++)
		printf(" %%02x", out[i]);
	puts("");
}
int main(void)
{
	static const uint64_t theirs[] = {%s};
	static const uint64_t mine[] = {%s};
	static const uint64_t on_table[] = {%s};
	static const uint64_t twice[] = {%s};
	go(%d, theirs, %d, sizeof cells, sizeof out);
	go(%d, mine, %d, sizeof cells, sizeof out);
	go(%d, on_table, %d, sizeof cells, sizeof out);
	go(%d, twice, %d, sizeof cells, sizeof out);
	go(%d, theirs, %d, sizeof cells - 1, sizeof out);
	go(%d, theirs, %d, sizeof cells, %d);
	return 0;
}
"""


def _list(values: list[int] | bytes) -> str:
	return ", ".join(str(one) for one in values)


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_c_writes_sqlite_s_cell_pointer_array(tmp_path: Path) -> None:
	original = _database(tmp_path / "theirs.db")
	page = original[PAGE:2 * PAGE]
	offsets, cells = _cells(page)
	n = len(cells)
	# The same cells packed from the page's end in the other order -- the
	# last cell last, where sqlite3 put the first: a layout it did not
	# choose, and one it must still read.
	mine = [PAGE - sum(len(one) for one in cells[i:]) for i in range(n)]
	on_table = [9, *offsets[1:]]
	# The second cell a byte late, so it runs into the first and both
	# still fit the page: each is down, and one reads back otherwise.
	twice = [offsets[0], offsets[1] + 1, *offsets[2:]]
	start = min(offsets)
	done = subprocess.run([sys.executable, "-m", "situc", "build", "--target",
	                       "c", "--layer", "edit", str(SCHEMA), "--out",
	                       str(tmp_path)], cwd=ROOT, capture_output=True,
	                      text=True, timeout=300)
	assert done.returncode == 0, done.stderr[-2000:]
	assert "no builder for `btree_leaf_page`" not in done.stderr, done.stderr
	(tmp_path / "main.c").write_text(C_MAIN % (
		PAGE, _list(b"".join(cells)), _list(offsets), _list(mine),
		_list(on_table), _list(twice),
		start, n, min(mine), n, start, n, start, n, start, n, start, n, PAGE - 1))
	assert HOST_CC is not None
	made = subprocess.run([HOST_CC, "-std=c11", "-O1", "-Wall", "-Wextra",
	                       "-Werror", f"-I{RUNTIME / 'c'}", "-I.", "main.c",
	                       "sqlite.c", str(RUNTIME / "c" / "situ.c"), "-o", "t"],
	                      cwd=tmp_path, capture_output=True, text=True,
	                      timeout=300)
	assert made.returncode == 0, made.stderr[-2000:]
	ran = subprocess.run(["./t"], cwd=tmp_path, capture_output=True,
	                     text=True, timeout=60)
	lines = [line.split() for line in ran.stdout.splitlines()]
	ok, bounds, constraint = "0", "1", "2"
	assert [line[0] for line in lines] == [ok, ok, constraint, constraint,
	                                       constraint, bounds], lines

	rebuilt = bytes(int(one, 16) for one in lines[0][1:])
	assert rebuilt == page

	laid = bytes(int(one, 16) for one in lines[1][1:])
	assert len(laid) == PAGE and laid != page
	ours = tmp_path / "ours.db"
	ours.write_bytes(original[:PAGE] + laid + original[2 * PAGE:])
	db = sqlite3.connect(ours)
	try:
		assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
		assert db.execute("SELECT a, b FROM t ORDER BY rowid").fetchall() \
			== [(i * 7, "x" * (i + 3)) for i in range(5)]
	finally:
		db.close()


def _cases(page: bytes) -> tuple[bytes, list[tuple[int, list[int], int, int]]]:
	"""The cells, and each case: content_start, offsets, how many bytes of
	the cells to hand, and the buffer's size."""
	offsets, cells = _cells(page)
	n = len(cells)
	joined = b"".join(cells)
	mine = [PAGE - sum(len(one) for one in cells[i:]) for i in range(n)]
	start = min(offsets)
	return joined, [
		(start, offsets, len(joined), PAGE),
		(min(mine), mine, len(joined), PAGE),
		(start, [9, *offsets[1:]], len(joined), PAGE),
		(start, [offsets[0], offsets[1] + 1, *offsets[2:]], len(joined), PAGE),
		(start, offsets, len(joined) - 1, PAGE),
		(start, offsets, len(joined), PAGE - 1),
	]


def _drivers(joined: bytes,
		cases: list[tuple[int, list[int], int, int]]) -> dict[str, str]:
	cells = _list(joined)
	dump = ("static void dump(int e, const uint8_t *b, uint32_t n)\n{\n"
	        '\tprintf("%d", e);\n'
	        '\tfor (uint32_t i = 0; e == 0 && i < n; i++) printf(" %02x", b[i]);\n'
	        '\tputs("");\n}\n')
	c_calls, cpp_calls, rust_calls = [], [], []
	for k, (start, offsets, length, cap) in enumerate(cases):
		c_calls.append(
			f"\t{{ static const uint64_t o[] = {{{_list(offsets)}}};"
			" uint32_t w = 0; situ_err_t e = situ_btree_leaf_page_build("
			f"out, {cap}, 13, 0, {start}, 0, o, {len(offsets)}, cells, "
			f"{length}, &w); dump((int)e, out, w); }}")
		cpp_calls.append(
			f"\t{{ static const std::uint64_t o[] = {{{_list(offsets)}}};"
			" std::uint32_t w = 0; int e = static_cast<int>("
			f"situ_build::btree_leaf_page(out, {cap}, 13, 0, {start}, 0, o,"
			f" {len(offsets)}, cells, {length}, w)); dump(e, out, w); }}")
		rust_calls.append(
			f"\tlet r = sqlite_build::build_btree_leaf_page(&mut out[..{cap}],"
			f" 13, 0, {start}, 0, &[{', '.join(f'{one}u64' for one in offsets)}],"
			f" &CELLS[..{length}]);\n\tshow(r, &out);")
	c = ('#include <stdio.h>\n#include "sqlite_build.h"\n'
	     f"static uint8_t out[{PAGE}];\nstatic const uint8_t cells[] = "
	     f"{{{cells}}};\n{dump}int main(void)\n{{\n" + "\n".join(c_calls)
	     + "\n\treturn 0;\n}\n")
	cpp = ('#include <cstdio>\n#include "sqlite_build.hpp"\n'
	       f"static std::uint8_t out[{PAGE}];\nstatic const std::uint8_t "
	       f"cells[] = {{{cells}}};\n{dump}int main()\n{{\n"
	       + "\n".join(cpp_calls) + "\n\treturn 0;\n}\n")
	rust = ("mod situ_rt;\n#[allow(dead_code)] mod sqlite;\n"
	        "#[allow(dead_code)] mod sqlite_build;\n"
	        f"const CELLS: [u8; {len(joined)}] = [{cells}];\n"
	        "fn show(r: Result<usize, situ_rt::Error>, out: &[u8]) {\n"
	        "\tmatch r {\n"
	        "\t\tOk(n) => { print!(\"0\"); for b in &out[..n] "
	        "{ print!(\" {:02x}\", b); } println!(); }\n"
	        "\t\tErr(situ_rt::Error::Bounds) => println!(\"1\"),\n"
	        "\t\tErr(situ_rt::Error::Constraint) => println!(\"2\"),\n"
	        "\t\tErr(_) => println!(\"99\"),\n\t}\n}\n"
	        f"fn main() {{\n\tlet mut out = [0u8; {PAGE}];\n"
	        + "\n".join(rust_calls) + "\n}\n")
	return {"c": c, "cpp": cpp, "rust": rust}


def _python_says(directory: Path, joined: bytes,
		cases: list[tuple[int, list[int], int, int]]) -> str:
	before = set(sys.modules)
	sys.path[:0] = [str(directory), str(RUNTIME / "python")]
	try:
		import importlib
		built = importlib.import_module("sqlite_build")
		runtime = importlib.import_module("situ_runtime")
	finally:
		del sys.path[:2]
		# Out of the import cache, held here by reference: another test
		# imports a module of the same name from its own directory, and
		# would be handed this one with another runtime's exceptions.
		for name in set(sys.modules) - before:
			del sys.modules[name]
	codes = {runtime.BoundsError: 1, runtime.ConstraintError: 2}
	lines = []
	for start, offsets, length, cap in cases:
		out = bytearray(cap)
		try:
			n = built.build_btree_leaf_page(out, 13, 0, start, 0, offsets,
			                                joined[:length])
			lines.append("0" + "".join(f" {one:02x}" for one in out[:n]))
		except runtime.SituError as refused:
			lines.append(str(codes.get(type(refused), 99)))
	return "\n".join(lines) + "\n"


@pytest.mark.skipif(HOST_CC is None, reason="no host C compiler")
def test_four_builders_write_the_page_alike(tmp_path: Path) -> None:
	sys.path.insert(0, str(ROOT / "test" / "unit"))
	import fourway
	if not fourway.COMPLETE:
		pytest.skip("needs gcc, g++ and rustc")
	page = _database(tmp_path / "theirs.db")[PAGE:2 * PAGE]
	joined, cases = _cases(page)
	for target in ("c", "cpp", "rust", "python"):
		out = tmp_path / target
		out.mkdir()
		done = subprocess.run([sys.executable, "-m", "situc", "build",
		                       "--target", target, "--layer", "edit",
		                       str(SCHEMA), "--out", str(out)], cwd=ROOT,
		                      capture_output=True, text=True, timeout=300)
		assert done.returncode == 0, done.stderr[-2000:]
		assert "no builder for `btree_leaf_page`" not in done.stderr
	said = {"python": _python_says(tmp_path / "python", joined, cases)}
	drivers = _drivers(joined, cases)
	c, cpp, rust = (tmp_path / one for one in ("c", "cpp", "rust"))
	(c / "main.c").write_text(drivers["c"])
	(cpp / "main.cpp").write_text(drivers["cpp"])
	shutil.copy(RUNTIME / "rust" / "situ_rt.rs", rust)
	rt = rust / "situ_rt.rs"
	rt.write_text(rt.read_text().replace("#![no_std]\n", ""))
	(rust / "main.rs").write_text(drivers["rust"])
	for argv, where in (
			([fourway.HOST_CC or "cc", "-std=c11", "-Wall", "-Wextra",
			  "-Werror", f"-I{RUNTIME / 'c'}", "-I.", "main.c", "sqlite.c",
			  str(RUNTIME / "c" / "situ.c"), "-o", "probe"], c),
			([fourway.HOST_CXX or "c++", "-std=c++17", "-Wall", "-Wextra",
			  "-Werror", f"-I{RUNTIME / 'c'}", f"-I{RUNTIME / 'cpp'}", "-I.",
			  "main.cpp", str(RUNTIME / "c" / "situ.c"), "-o", "probe"], cpp),
			([fourway.RUSTC or "rustc", "--edition", "2021", "-D", "warnings",
			  "-A", "dead_code", "main.rs", "-o", "probe"], rust)):
		made = subprocess.run(argv, cwd=where, capture_output=True,
		                      text=True, timeout=300)
		assert made.returncode == 0, made.stderr[-3000:]
		ran = subprocess.run(["./probe"], cwd=where, capture_output=True,
		                     text=True, timeout=60)
		assert ran.returncode == 0, ran.stderr
		said[where.name] = ran.stdout
	assert len(set(said.values())) == 1, said
	lines = said["python"].splitlines()
	assert [line.split()[0] for line in lines] == ["0", "0", "2", "2", "2",
	                                               "1"], lines
	assert bytes(int(one, 16) for one in lines[0].split()[1:]) == page

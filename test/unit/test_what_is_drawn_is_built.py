"""The builders and owned forms of drawn schemas compile, and agree (26.2057).

`test_every_schema_edit_layer_compiles` asks this of what is committed, and
`test_drawn_schemas_are_read_alike` asks the readers of what is drawn. No test
asked the builders of it. Of 800 drawn schemas, 24 gave one that did
not compile, or named in Python what the runtime does not have: FOUND is each
in small.

`SITU_DRAWN=0:400` draws those seeds instead of the first twelve.
"""

from __future__ import annotations

import random
import subprocess
import sys
from pathlib import Path

import pytest

import fourway
from every_schema import ROOT
from situc.cli import analyse
from situc.diagnostics import SituError
from test_drawn_schemas_are_read_alike import HEAD, _rules, _schema, _seeds
from test_every_schema_edit_layer_compiles import CC, C_FLAGS, TARGETS, _run, \
	test_the_edit_layer_compiles as compiles
from test_the_four_builders_agree import \
	test_four_builders_write_one_message as builds_one_message

FOUND = """target buffer;
endian big;
bit_order msb_first;
varint_type uvar { encoding = leb128; max_bits = 64; }
const few = { 1, 0, 3, 2, 5, 1, 4, 300 };
struct none   { }
struct row    { u8 off; i16 low; u3 hi; u5 lo; }
struct brief  { u8 n; u8 b[n & 3]; }
struct rows   { row t[2]; }
/* No byte to write, and no room asked about. */
struct bare   { parameter u8 k [stream]; }
/* Twelve bits, which no reader is emitted for, and an owned form was. */
struct odd    { bcd1 m[3]; }
/* An owned form held a member of a type nobody declares. */
struct holds  { u8 a; none b; none c[2]; }
/* `<= 255` and `<= 65535` of two bits. */
struct masked { u8 k; variant v switch (k & 3) {
                case 0 .. 127: u8 x; case 128 .. 255: u16 y; } }
struct most   { parameter u8 k [stream]; variant v switch (k & 3) {
                case 0 .. 2: u8 x; case 3 .. 65535: u16 y; } }
/* The arm is chosen by a table, which Python's builder asked for under the
 * name the reader imports it by. */
struct looked { u8 k; variant v switch (few[k]) {
                case 200: error; case 0, 4 .. 63: i16 x[2];
                case 1 .. 3: u8 y; default: u8 z; } u8 rest[remaining]; }
/* rustc's `unused_parens`, in an arm's run, a rule and a length. */
struct sized  { parameter u8 k [stream]; u8 n;
                variant v[few[k & 7]] switch (k & 0x3) {
                case 200: error; case 0, 4 .. 63: brief x[n & 0x3];
                case 1 .. 3: u8 y; default: error; } u8 rest[remaining]; }
struct ended  { u8 m0[] until ";" | end; i32 m1; }
struct rule   { ended m; ended rest[remaining]; }
struct given  { parameter u8 k [stream]; u8 n; u8 z; }
struct by     { given(k = 2) m; u8 x[m.n] at m.n from by; }
struct byrow  { parameter u8 k [stream]; rows r; u8 x[r.t[k & 1].hi % 5]; }
/* A getter of 64 bits is the table's index, which is signed. */
struct wide   { uvar n; variant v switch (few[n]) {
                case 1: u8 x; default: u16 y; } }
/* An edit form held what an older message is without. */
struct dated [version = v] { u8 v; u8 m[] until ";"; u16 late [since = 2]; }
/* Two arms that select no member: C had one name for their builders. */
struct twice  { parameter u8 k [stream]; u8 n; variant v switch (k) {
                case 200: opaque; case 1: u8 x; default: opaque; } }
/* gcc asks for the parentheses of `a || (b && c)` (26.2088). */
struct mixed  { parameter u8 k [stream]; u8 j; variant v
                switch (!k || (j + 1 > 3) && k) {
                case 1: u8 x; case 0: u16 y; default: u32 z; } i32 m; }
/* What is left is measured from a member of varying size. */
struct left   { parameter u8 k [stream]; brief b; variant v switch (remaining) {
                case 0: none x; case 2: u16 y; default: u8 z[remaining]; } }
/* The arm is chosen by a field behind one of varying size that is handed its
 * argument: C++ and Rust made the view in words of the reader's class. */
struct gives  { parameter u8 k [stream]; u8 m[k]; u8 n; }
struct picks  { gives(k = 3) m; variant v switch (m.n) {
                case 1: u8 x; case 2: u16 y; default: error; } }
struct tells  { parameter u8 k [stream]; variant o switch (k) {
                case 1: row x; default: u64 y; } u8 n; }
struct choose { tells(k = 3) m; variant v switch (m.n) {
                case 1: u8 x; case 2: u16 y; default: error; } }
struct chosen { choose c; u8 z; choose d; }
/* A run in an arm ends at a token nothing follows. */
struct after  { parameter u8 k [stream]; variant v switch (k) {
                case 1: row x[] until ";"; default: u8 y; } }
/* What is between has to be zero, and its length is a varint. */
struct zeros  { uvar n; reserved u8[n] [must_be_zero]; u8 z; }
when rule.m.m1 > 1 refuse one "one";
"""


#: Nothing of it is written, so nothing can be short: no `Error` is named.
EMPTY = """target buffer;
endian big;
struct bare { parameter u8 k [stream]; }
"""


def _refused(schema: Path, target: str) -> str:
	"""What a backend says of a schema it does not build, by name."""
	ran = subprocess.run([sys.executable, "-m", "situc.cli", "build",
	                      str(schema), "--target", target, "--out",
	                      str(schema.parent / "refused")], cwd=ROOT,
	                     capture_output=True, text=True)
	if not ran.returncode:
		return ""
	assert ran.stderr.startswith("error: "), ran.stderr
	return ran.stderr


def _held(schema: Path, where: Path) -> None:
	for target in TARGETS:
		out = where / target
		out.mkdir()
		compiles(schema, target, out)
	for option in ("--arena", "--owned", "--materialize"):
		out = where / option[2:]
		out.mkdir()
		_run([sys.executable, "-m", "situc.cli", "build",
		      str(schema), "--target", "c", option, "--layer", "edit", "--out",
		      str(out)], ROOT)
		for held in sorted(out.glob("*.c")):
			_run([str(CC), *C_FLAGS, "-Iruntime/c", f"-I{out}", "-c", str(held),
			      "-o", str(out / "held.o")], ROOT)
	out = where / "four"
	out.mkdir()
	builds_one_message(schema, out)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("text", [FOUND, EMPTY], ids=["found", "empty"])
def test_what_was_found_is_built(text: str, tmp_path: Path) -> None:
	schema = tmp_path / "found.situ"
	schema.write_text(text, encoding="ascii")
	_held(schema, tmp_path)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("seed", _seeds() if len(_seeds()) != 40 else range(12))
def test_what_is_drawn_is_built(seed: int, tmp_path: Path) -> None:
	choose = random.Random(seed)
	text   = _schema(choose)
	schema = tmp_path / "drawn.situ"
	schema.write_text(HEAD + text, encoding="ascii")
	try:
		analyse(schema)
		schema.write_text(HEAD + _rules(text, choose), encoding="ascii")
		analyse(schema)
	except SituError:
		pytest.skip("not a schema: most of what is drawn says so by name")
	said = {_refused(schema, target) for target in TARGETS}
	assert len(said) == 1, said
	if said != {""}:
		pytest.skip("no backend reads it, and each says so by name")
	_held(schema, tmp_path)

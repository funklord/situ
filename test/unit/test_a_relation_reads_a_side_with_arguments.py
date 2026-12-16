"""A relation whose messages take `parameter`s (26.1522).

C refused one, its predicate being handed bare views that could not carry
the arguments; they hold them now. And `rel_<name>_bytes`, which has bytes
and no arguments, is left out for such a relation: C++, Rust and Python
generated it calling a view without them, which did not compile. The same
verdicts, worked by hand, in the four languages: an item found behind two
skipped bytes, one not there, and a list longer than was asked for.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT  = Path(__file__).resolve().parents[2]
SITUC = [sys.executable, str(ROOT / "bin" / "situc")]
CC    = shutil.which("gcc") or shutil.which("cc")
CXX   = shutil.which("g++") or shutil.which("c++")
RUSTC = shutil.which("rustc")

SCHEMA = """target buffer;
endian big;
struct item { parameter u8 wide [stream]; u8 skipped[wide]; u16 id; }
struct ask { parameter u8 lead [stream]; u8 pad[lead]; u16 id; u8 most; }
struct list { u8 wide; u8 n; item(wide = wide) all[n]; }
relation answers(q: ask, r: list) {
	must any(i in r.all: i.id == q.id);
	must r.n <= q.most;
}
"""

#: lead 3, then id 258 and at most two; id 9; id 258 and at most one.
ASKS = [[7, 7, 7, 1, 2, 2], [7, 7, 7, 0, 9, 2], [7, 7, 7, 1, 2, 1]]
#: Items behind two bytes each: 5, then 258.
LIST = [2, 2, 1, 2, 0, 5, 1, 2, 1, 2]
WANT = "100"


def _build(tmp_path: Path, target: str) -> Path:
	schema, out = tmp_path / "a.situ", tmp_path / target
	schema.write_text(SCHEMA, encoding="ascii")
	done = subprocess.run([*SITUC, "build", "--target", target, "--layer",
	                       "relate", str(schema), "--out", str(out)],
	                      capture_output=True, text=True, timeout=600)
	assert done.returncode == 0, done.stderr
	assert "no predicate" not in done.stderr, done.stderr
	return out


def _run(argv: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
	ran = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
	                     timeout=600, env=env)
	assert ran.returncode == 0, ran.stderr[-3000:]
	return ran.stdout.strip()


def _row(values: list[int]) -> str:
	return "{" + ", ".join(str(one) for one in values) + "}"


ROWS = ", ".join(_row(one) for one in ASKS)


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_c(tmp_path: Path) -> None:
	out, runtime = _build(tmp_path, "c"), ROOT / "runtime" / "c"
	(out / "probe.c").write_text(f"""
#include <stdio.h>
#include "a_relate.h"
int main(void)
{{
	static uint8_t q[][6] = {{{ROWS}}}, r[] = {_row(LIST)};
	situ_msg_t qm, rm;
	situ_ask_view_t qv;
	situ_view_t rv;
	situ_msg_init(&rm, r, sizeof r);
	if (situ_list_view(&rm, 0u, sizeof r, &rv) != SITU_OK) return 1;
	for (int i = 0; i < 3; i++) {{
		situ_msg_init(&qm, q[i], 6u);
		if (situ_ask_view(&qm, 0u, 6u, 3u, &qv) != SITU_OK) return 2;
		printf("%d", situ_rel_answers(qv, rv) == SITU_OK);
	}}
	return 0;
}}
""", encoding="ascii")
	_run([CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
	      "-Wsign-conversion", f"-I{runtime}", "-I.", "probe.c", "a.c",
	      "a_relate.c", str(runtime / "situ.c"), "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == WANT


@pytest.mark.skipif(CXX is None, reason="needs c++")
def test_cpp(tmp_path: Path) -> None:
	out = _build(tmp_path, "cpp")
	(out / "probe.cpp").write_text(f"""
#include <cstdio>
#include "a_relate.hpp"
int main()
{{
	using ::situ::rt::err;
	static std::uint8_t q[][6] = {{{ROWS}}}, r[] = {_row(LIST)};
	::situ::rt::message rm(r, sizeof r);
	::situ::list rv;
	if (::situ::list::at(rm, 0u, sizeof r, rv) != err::ok) return 1;
	for (auto &row : q) {{
		::situ::rt::message qm(row, 6u);
		::situ::ask qv;
		if (::situ::ask::at(qm, 0u, 6u, 3u, qv) != err::ok) return 2;
		std::printf("%d", ::situ::rel_answers(qv, rv) == err::ok);
	}}
	return 0;
}}
""", encoding="ascii")
	_run([CXX or "c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I.",
	      f"-I{ROOT / 'runtime' / 'cpp'}", f"-I{ROOT / 'runtime' / 'c'}",
	      "probe.cpp", str(ROOT / "runtime" / "c" / "situ.c"), "-o", "probe"],
	     out)
	assert _run([str(out / "probe")], out) == WANT


@pytest.mark.skipif(RUSTC is None, reason="needs rustc")
def test_rust(tmp_path: Path) -> None:
	out = _build(tmp_path, "rust")
	(out / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	(out / "main.rs").write_text(f"""pub mod situ_rt;
pub mod a;
pub mod a_relate;
fn main() {{
	let asks: [[u8; 6]; 3] = {ASKS};
	let list: [u8; {len(LIST)}] = {LIST};
	let r = a::List::new(&list).expect("a list");
	for one in asks.iter() {{
		let q = a::Ask::new(one, 3).expect("an ask");
		print!("{{}}", u8::from(a_relate::rel_answers(&q, &r).is_ok()));
	}}
}}
""", encoding="ascii")
	_run([RUSTC or "rustc", "--edition", "2021", "-A", "dead_code", "main.rs",
	      "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == WANT


def test_python(tmp_path: Path) -> None:
	out = _build(tmp_path, "python")
	(out / "probe.py").write_text(f"""
import a, a_relate
from situ_runtime import ConstraintError
r = a.list_.at(a.Message(bytearray({LIST})), 0, {len(LIST)}) \\
	if hasattr(a, "list_") else a.list.at(a.Message(bytearray({LIST})), 0,
	                                      {len(LIST)})
said = ""
for one in {ASKS}:
	q = a.ask.at(a.Message(bytearray(one)), 0, 6, arg_lead=3)
	try:
		a_relate.rel_answers(q, r)
		said += "1"
	except ConstraintError:
		said += "0"
assert not hasattr(a_relate, "rel_answers_bytes")
print(said)
""", encoding="ascii")
	env = {**os.environ, "PYTHONPATH": f"{ROOT / 'runtime' / 'python'}"}
	assert _run([sys.executable, "probe.py"], out, env) == WANT


KEYED = SCHEMA.replace("\tmust any(i in r.all: i.id == q.id);",
                       "\tmust r.ref == q.id;").replace(
	"struct list { u8 wide; u8 n;",
	"struct list { parameter u8 lead [stream]; u8 pad[lead]; u16 ref; "
	"u8 wide; u8 n;")


@pytest.mark.skipif(CC is None, reason="needs cc")
def test_cs_table_matches_two_such_messages(tmp_path: Path) -> None:
	"""C's conversation table reads both keys through the views that hold
	the arguments: the request's behind three bytes and the reply's behind
	one, the wrong reply refused and the right one answering once."""
	schema, out = tmp_path / "k.situ", tmp_path / "k"
	schema.write_text(KEYED, encoding="ascii")
	done = subprocess.run([*SITUC, "build", "--target", "c", "--layer",
	                       "converse", str(schema), "--out", str(out)],
	                      capture_output=True, text=True, timeout=600)
	assert done.returncode == 0, done.stderr
	(out / "probe.c").write_text("""
#include <stdio.h>
#include "k_converse.h"
int main(void)
{
	static uint8_t q[] = {7, 7, 7, 1, 2, 2};
	static uint8_t r[][5] = {{9, 1, 3, 0, 0}, {9, 1, 2, 0, 0}, {9, 1, 2, 0, 0}};
	situ_conv_answers_slot_t slots[2];
	situ_conv_answers_t table;
	situ_msg_t m;
	situ_ask_view_t qv;
	situ_list_view_t rv;
	uint32_t id = 0u;

	situ_conv_answers_init(&table, slots, 2u);
	situ_msg_init(&m, q, sizeof q);
	if (situ_ask_view(&m, 0u, sizeof q, 3u, &qv) != SITU_OK) return 1;
	if (situ_conv_answers_record(&table, qv, 5u) != SITU_OK) return 2;
	for (int i = 0; i < 3; i++) {
		situ_msg_init(&m, r[i], 5u);
		if (situ_list_view(&m, 0u, 5u, 1u, &rv) != SITU_OK) return 3;
		printf("%d", situ_conv_answers_match(&table, rv, &id) == SITU_OK);
	}
	printf(" %u", id);
	return 0;
}
""", encoding="ascii")
	runtime = ROOT / "runtime" / "c"
	_run([CC or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wconversion",
	      "-Wsign-conversion", f"-I{runtime}", "-I.", "probe.c", "k.c",
	      str(runtime / "situ.c"), "-o", "probe"], out)
	assert _run([str(out / "probe")], out) == "010 5"

"""Schemas nobody wrote, structs three to five deep, compile in every language
and are read alike (26.1413).

The corpus and the shape sweeps put one construct inside one other. Drawn at
random and held in each other, 38 schemas in 283 gave C that did not compile,
and C++ and Rust with them: a run whose element takes the rest of the frame
with a member behind it, a helper written for a check that was then dropped,
and a method lifted twice under one name.

The seeds are fixed, so a failure is one schema to look at and not a chance.
"""

from __future__ import annotations

import os
import random
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest

import fourway
from situc.cli import main
from situc.codegen.python import generate as generate_python
from situc.diagnostics import SituError
from situc.layout import solve
from situc.parser import parse_text
from situc.resolve import resolve
from situc.verify import runtime_source

RUNTIME = fourway.RUNTIME
HEAD = ("target buffer;\nendian big;\nbit_order msb_first;\n"
        "varint_type vint { encoding = quic; max_bits = 62; }\n")

#: The three faults' own seeds first, then the ones after them.
SEEDS = (33, 144, 203, 247, 19, 56, 117, 174, 308, 313, 74, 164, 137, *range(12))


def _scalar(choose: random.Random, name: str, counts: bool = False) -> str:
	"""A value under `name`; one a length can be read from, where asked."""
	every = (f"u8 {name};", f"u16 {name};", f"u4 {name}h; u4 {name};",
	         f"u8 {name} [max = 9];", f"vint {name};",
	         f'decimal u16 {name} until ",";', f"hex u8 {name}[2];",
	         f"bit {name}f; u7 {name};", f"i16 {name};", f"u24 {name};",
	         f"u32 {name};", f"i8 {name};")
	return choose.choice(every[:8] if counts else every)


def _member(choose: random.Random, name: str, held: list[str]) -> str:
	count = _scalar(choose, name, counts=True)
	plain = [_scalar(choose, name), f"{count} u8 {name}d[{name}];",
	         f'u8 {name}[] until "\\n";', f"{count} u16 {name}d[{name}];",
	         f"u8 {name}[{choose.randint(2, 3)}];"]
	if not held or choose.random() < 0.35:
		return choose.choice(plain)
	to, other = choose.choice(held), choose.choice(held)
	return choose.choice((
		f"{to} {name};", f"{count} {to} {name}r[{name}];",
		f"u8 {name}; variant {name}v switch ({name}) {{ case 1: {to} {name}a;"
		f" case 2: u16 {name}b; default: "
		+ choose.choice((f"{other} {name}c", f"u8 {name}c", "error")) + "; }",
		f"{to} {name}[{choose.randint(2, 3)}];", f'{to} {name}[] until "\\0";',
		f"u8 {name}; {to} {name}x[{name} + 1];",
		f"u8 {name}; pad_to({choose.choice((2, 4))}); u8 {name}z;"))


def _drawn(seed: int) -> str:
	"""A schema, drawn again until situc takes it: a bit field behind a
	member of no fixed size is refused, and most of the draws have one."""
	choose = random.Random(seed)
	while True:
		out: list[str] = []
		for at in range(choose.randint(3, 5)):
			held = [f"t{one}" for one in range(at)]
			members = [_member(choose, f"f{at}{one}", held)
			           for one in range(choose.randint(1, 4))]
			if choose.random() < 0.3:
				members.append(f"{choose.choice(['u8', *held])}"
				               f" r{at}[remaining];")
			out.append(f"struct t{at} {{ {' '.join(members)} }}")
		text = HEAD + "\n".join(out) + "\n"
		try:
			schema = parse_text(text, "drawn.situ")
			resolve(schema, solve(schema))
		except SituError:
			continue
		return text


#: The smallest of each, which the draws may stop holding.
FOUND = {
	"a terminator behind an element that takes the rest":
		'struct t0 { u8 k; u8 r[remaining]; }\n'
		'struct t1 { t0 p[] until "\\0"; u8 x [max = 9]; u8 y[x]; }\n'
		'struct t2 { t0 p[] while (k != 0); u8 x [max = 9]; u8 y[x]; }\n'
		'struct t3 { t0 p[] until "\\0"; t0 q[remaining]; }\n'
		'struct t4 { u8 n [max = 3]; t0 p[n]; u8 x [max = 9]; }\n'
		'struct t5 { t4 q; u8 x [max = 9]; u8 y[] until "\\n"; }\n'
		'struct t6 { u8 k; variant v switch (k) { case 1: t4 a;'
		' default: u16 b; } u8 x [max = 9]; }\n',
	"a count solved from its run's length":
		"struct t0 { u8 a [max = 9]; }\n"
		"struct t1 { u8 n; t0 x[n + 1]; }\n",
	"a helper for a check that is dropped":
		"struct t0 { vint a; }\n"
		"struct t1 { t0 b; hex u8 n[2]; t0 r[n]; }\n",
	"a pad the data sizes, and what stands behind it":
		"struct t0 { u16 n; reserved u8[align_up(n, 4) - n]; u16 a[2];"
		" u8 b; }\n"
		"struct t1 { u8 n; reserved u8[align_up(n, 4) - n]; u8 k [max = 9];"
		" u8 d[k]; }\n",
	"a number in digits up to a delimiter, copied":
		'struct t0 { hex u8 n until ";"; u8 d[n]; }\n',
	"a negative case, built":
		"struct t0 { u8 n; }\n"
		"struct t1 { i8 k; variant v switch (k) { case -1: t0 a;"
		" default: u16 b; } }\n"
		"struct t2 { i8 k; variant v switch (k) { case -2: t0 a;"
		" case 3: u8 c; default: opaque; } }\n",
	"behind a region with no length":
		"codec apart { expansion = ratio_bounded(2, 1); }\n"
		'impl apart extern "my_apart";\n'
		"struct t0 { u8 k; coded body(apart) { u8 q[k]; } }\n"
		"struct t1 { t0 a[1]; u8 x [max = 9]; u8 d[x]; let u16 y = x + 1;"
		" variant v switch (x) { case 1: u8 p; default: u16 q; } }\n"
		"struct t2 { t0 a; u8 x [max = 9]; u8 d[x]; }\n",
	"what a fuzz harness holds a value in":
		"struct t0 { u8 k; variant v switch (k) { case 1: i24 a; case 2: f32 b;"
		" case 3: f64 c; default: error; } vint two[2]; }\n",
	"a member placed by at, ahead of what is summed":
		"struct t0 { u8 n; u8 d[n]; }\n"
		"struct t1 { u8 w [max = 12]; t0 far at w; u8 k; u8 d[k]; u16 e; }\n",
	"a checksum at a moving place, in an arm":
		"codec ones { kernel = ones_complement(width = 16, complement); }\n"
		"impl ones derived;\n" + (SUMMED := (
			"struct t0 { u8 n; u8 d[n]; authenticated a { u8 b; }"
			" checksum u8 s[2] covers(a) is ones; }\n"
			"struct t1 { u8 k; variant v switch (k) { case 1: t0 p;"
			" default: u16 q; } }\n")),
	"a size that is also the discriminant":
		"struct t0 { u8 a; u8 b; }\n"
		"struct t1 { vint n; variant v[n] switch (n) {"
		" case 2: u8 q[remaining]; default: t0 p; } }\n",
	"a covered write behind digits that size a run":
		"codec ones { kernel = ones_complement(width = 16, complement); }\n"
		"impl ones derived;\n"
		"struct t0 { authenticated a { u16 x; } checksum u8 s[2] covers(a)"
		" is ones; }\n"
		"struct t1 { u8 k; variant v switch (k) { case 1: t0 p;"
		" default: u16 b; } bcd2 n; u8 d[n]; t0 z; }\n",
	"a method lifted at two depths":
		"struct t0 { u16 n; u8 d[n]; }\n"
		'struct t1 { u8 a[] until "\\n"; u8 k; variant v switch (k) {'
		' case 1: t0 b; case 2: u16 c; default: error; }'
		' decimal u16 e until ","; }\n'
		"struct t2 { u8 n [max = 9]; t1 r[n]; }\n",
}


def _compiles(text: str, where: Path) -> None:
	schema = where / "unit.situ"
	schema.write_text(text, encoding="ascii")
	for target in ("c", "cpp", "rust"):
		assert main(["build", str(schema), "--target", target, "--layer",
		             "edit", "--out", str(where)]) == 0
	assert main(["gen-fuzz", str(schema), "--out", str(where)]) == 0
	table = where / "table"
	assert main(["build", str(schema), "--materialize", "--out",
	             str(table)]) == 0
	layers = [f"unit{one}" for one in ("", "_edit", "_build")]
	parsed = parse_text(text, "unit.situ")
	runtime = types.ModuleType("situ_runtime")
	exec(runtime_source(), runtime.__dict__)
	with pytest.MonkeyPatch.context() as patch:
		patch.setitem(sys.modules, "situ_runtime", runtime)
		exec(generate_python(parsed, resolve(parsed, solve(parsed)),
		                     "unit").module, {"__name__": "unit"})
	(where / "all.cpp").write_text("".join(
		f'#include "{one}.hpp"\n' for one in layers
		if (where / f"{one}.hpp").exists()))
	(where / "all.c").write_text("".join(
		f'#include "{one}.h"\n' for one in layers
		if (where / f"{one}.h").exists()) + "int unit_used;\n")
	(where / "lib.rs").write_text("mod situ_rt;\n" + "".join(
		f"pub mod {one};\n" for one in layers
		if (where / f"{one}.rs").exists()))
	shutil.copy(RUNTIME / "rust" / "situ_rt.rs", where)
	strict = ["-Wall", "-Wextra", "-Werror", "-fsyntax-only",
	          f"-I{RUNTIME / 'c'}", f"-I{RUNTIME / 'cpp'}"]
	for command in (
			[str(fourway.HOST_CC), "-std=c11", *strict, "unit.c", "all.c",
			 "unit_fuzz.c", "table/unit.c"],
			[str(fourway.HOST_CXX), "-std=c++17", *strict, "all.cpp"],
			[str(fourway.RUSTC), "--edition", "2021", "-A", "warnings",
			 "--crate-type", "lib", "--emit", "metadata", "lib.rs"]):
		done = subprocess.run(command, cwd=where, capture_output=True,
		                      text=True, timeout=300)
		assert done.returncode == 0, f"{text}\n{done.stderr[:3000]}"


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("what", FOUND)
def test_what_was_found_compiles(what: str, tmp_path: Path) -> None:
	_compiles(HEAD + FOUND[what], tmp_path)


#: What generated code calls its own locals, a member may be called too: `e`
#: is RSA's exponent, and its `e_offset` was taken for the fast check's.
#: What a generated class has for itself -- `at`, `extent`, `validate` --
#: which renames the member in the language that has it (26.1448, 26.1451).
#: And the languages' own words: DNS and TLS have a `type`.
LOCALS = ("e", "o", "marks", "view", "depth", "term", "arm", "ok",
          "offset", "parsed", "raw", "value", "n", "need", "which",
          "span", "narrow", "inner", "rest", "sel", "total", "self_", "count",
          "type", "match", "struct", "class", "int", "property", "into",
          "classmethod", "bytes", "list", "self", "from", "async",
          "at", "extent", "validate", "required", "size_bytes", "new")


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("name", LOCALS)
def test_a_member_named_like_a_local_compiles(name: str,
		tmp_path: Path) -> None:
	switched = (f"variant vv switch ({name}) {{ case 1: t0 bb; case 2: u16 cc;"
	            " default: error; }")
	_compiles(HEAD + "\n".join((
		"struct t0 { u16 n; u8 d[n]; }",
		f'struct t1 {{ u8 aa[] until "\\n"; u8 {name}; {switched}'
		' decimal u16 dd until ","; t0 ee; }',
		f'struct t2 {{ u8 aa[] until "\\n"; t0 {name}; u8 kk [max = 9];'
		" t1 rr[kk]; t0 ss; u16 tt; }",
		f'struct t3 {{ t0 aa; decimal u16 {name} until ","; t1 ee; }}', "")),
		tmp_path)


def test_a_checksum_in_an_arm_is_the_arms_own(tmp_path: Path) -> None:
	"""C's `compute` for it summed no bytes and answered OK. By hand: 0x12
	alone is the word 0x1200, whose complement is 0xEDFF."""
	if fourway.HOST_CC is None:
		pytest.skip("no C compiler")
	(tmp_path / "unit.situ").write_text(
		HEAD + "codec ones { kernel = ones_complement(width = 16, complement);"
		" }\nimpl ones derived;\n" + SUMMED, encoding="ascii")
	assert main(["build", str(tmp_path / "unit.situ"), "--out",
	             str(tmp_path)]) == 0
	assert main(["gen-derived", str(tmp_path / "unit.situ"), "--out",
	             str(tmp_path)]) == 0
	(tmp_path / "probe.c").write_text("""#include <stdio.h>
#include "unit.h"
static int said(uint8_t *raw, uint32_t n)
{
	situ_msg_t msg; situ_view_t view;
	situ_msg_init(&msg, raw, n);
	if (situ_t1_view(&msg, 0u, n, &view) != SITU_OK) return -1;
	return (int)situ_t1_v_p_s_check(view);
}
int main(void)
{
	uint8_t right[] = {1, 0, 0x12, 0xED, 0xFF};
	uint8_t wrong[] = {1, 0, 0x13, 0xED, 0xFF};
	uint8_t other[] = {2, 0, 0x12, 0xED, 0xFF};
	printf("%d %d %d\\n", said(right, 5u) == SITU_OK,
	       said(wrong, 5u) == SITU_ERR_CHECKSUM, said(other, 5u) != SITU_OK);
	return 0;
}
""", encoding="ascii")
	built = subprocess.run(
		[fourway.HOST_CC, "-std=c11", f"-I{RUNTIME / 'c'}", f"-I{tmp_path}",
		 "probe.c", *(one.name for one in tmp_path.glob("unit*.c")),
		 str(RUNTIME / "c" / "situ.c"), "-o", "probe"],
		cwd=tmp_path, capture_output=True, text=True)
	assert built.returncode == 0, built.stderr[-2000:]
	assert subprocess.run([str(tmp_path / "probe")], capture_output=True,
	                      text=True).stdout == "1 1 1\n"


def test_a_builder_is_not_measured_by_what_it_chooses(tmp_path: Path,
		capsys: pytest.CaptureFixture[str]) -> None:
	"""`q` handed five bytes wrote n = 5, which is the other arm, or n = 2 and
	three bytes of nothing. No reader states an extent to hold it to."""
	(tmp_path / "unit.situ").write_text(
		HEAD + FOUND["a size that is also the discriminant"], encoding="ascii")
	assert main(["build", str(tmp_path / "unit.situ"), "--layer", "edit",
	             "--out", str(tmp_path)]) == 0
	said = capsys.readouterr().err
	assert "no builder for `t1.q`" in said and "no builder for `t1.p`" in said


@pytest.mark.skipif(fourway.RUSTC is None, reason="needs rustc")
def test_a_cut_element_does_not_stop_the_program(tmp_path: Path) -> None:
	"""Six bytes panicked in `validate`: the digits of an element's length
	were sliced from past the end of what the frame had left for it."""
	(tmp_path / "unit.situ").write_text(
		HEAD + 'struct i { u16 a; decimal u16 n until ","; u8 d[n]; }\n'
		"struct r { u8 c; i e[c]; u8 z; }\n"
		'struct s { u8 c; i e[] until ";"; u8 z; }\n'
		"struct x { i e; i f; }\n", encoding="ascii")
	assert main(["build", str(tmp_path / "unit.situ"), "--target", "rust",
	             "--out", str(tmp_path)]) == 0
	shutil.copy(RUNTIME / "rust" / "situ_rt.rs", tmp_path)
	(tmp_path / "main.rs").write_text("""mod situ_rt;
mod unit;
fn main() {
	let found: [&[u8]; 4] = [&[255, 49, 0, 59, 44, 2],
		&[1, 255, 2, 255, 44, 0], &[0, 0, 44, 1], &[2, 0, 0, 44, 7]];
	for whole in found {
		for end in 0..=whole.len() {
			let cut = &whole[..end];
			if let Ok(v) = unit::R::new(cut) { let _ = v.validate(); }
			if let Ok(v) = unit::S::new(cut) { let _ = v.validate(); }
			if let Ok(v) = unit::X::new(cut) { let _ = v.validate(); }
		}
	}
}
""", encoding="ascii")
	for command in ([str(fourway.RUSTC), "--edition", "2021", "-A",
	                 "warnings", "main.rs", "-o", "run"], ["./run"]):
		done = subprocess.run(command, cwd=tmp_path, capture_output=True,
		                      text=True, timeout=300)
		assert done.returncode == 0, done.stderr[-2000:]


def test_what_takes_the_rest_is_last() -> None:
	"""`default: opaque` is `u8 rest[remaining]` without a name. With a
	member behind it both walkers read that out of the arm's own bytes."""
	for arm, behind in (("opaque", "u8 x;"), ("u8 r[remaining]", "u8 x;")):
		schema = parse_text(HEAD + "struct t0 { u8 k; variant v switch (k)"
		                    f" {{ case 1: u8 a; default: {arm}; }} {behind} }}\n",
		                    "unit.situ")
		with pytest.raises(SituError, match="must be the last member"):
			solve(schema)
	for text in ("struct t0 { u8 k; variant v switch (k) { case 1: u8 a;"
	             " default: opaque; } }\n",
	             "struct t0 { u8 k; u8 n; variant v[n] switch (k) {"
	             " case 1: u8 a; default: opaque; } u8 x; }\n"):
		solve(parse_text(HEAD + text, "unit.situ"))


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("seed", SEEDS)
def test_a_drawn_schema_compiles(seed: int, tmp_path: Path) -> None:
	_compiles(_drawn(seed), tmp_path)


#: Each was a check that failed over correct code, or did not compile
#: (26.1414): what zeros measure, what a run counts, and what has a setter.
#: The last three are 26.1420's, an arm with no room and a covered line with
#: no end, and 26.1421's, floats: no schema in the tree had a plain one.
CHECKED = (
	'struct t0 { u8 a[] until "\\n"; u8 b[2]; }\nstruct t1 { t0 c; }\n'
	"struct t2 { t0 d[3]; }\n",
	"struct t0 { u8 a[remaining]; }\nstruct t1 { t0 b; t0 c[remaining]; }\n",
	"struct t0 { u8 n; u8 d[n]; }\n"
	"struct t1 { u8 n; t0 r[n + 1]; u8 m; u16 d[m]; }\n",
	'struct t0 { u8 a[] until "\\n"; hex u8 n[2]; u8 d[n]; }\n',
	"struct t0 { u16 a; u8 d[a]; }\nstruct t1 { u8 k; variant v switch (k)"
	" { case 1: t0 b; case 2: u16 c; default: error; }"
	' t0 r[] until "\\0"; t0 e; }\n',
	"struct t0 { u8 n; u16 d[n]; u8 a; pad_to(4); u8 b; u8 r[remaining]; }\n",
	'struct t0 { u8 a[] until "\\n"; }\n'
	"struct t1 { u8 a; pad_to(2); u8 b; u8 n; t0 r[n + 1]; }\n",
	"struct t0 { hex u8 n[2]; u16 d[n]; }\nstruct t1 { u8 n; t0 r[n + 1]; }\n"
	'struct t2 { u8 a; pad_to(4); u8 b; t1 r[] until "\\0"; }\n',
	"enum kind : u8 { a = 1, b = 2, }\n"
	"struct t0 { hex u8 n[2]; u8 d[n]; u32 e; }\n"
	"struct t1 { kind k; variant v switch (k) { case kind.a: t0 p;"
	" default: u16 b; } }\n",
	"codec ones { kernel = ones_complement(width = 16, complement); }\n"
	'impl ones derived;\nstruct t0 { u8 a[] until ","; u8 b; }\n'
	"struct t1 { authenticated w { t0 c; } checksum u8 s[2] covers(w) is ones;"
	" }\n",
	"codec ones { kernel = ones_complement(width = 16, complement); }\n"
	"impl ones derived;\nstruct t0 { f64 a; f32 b; f16 c; u8 d; }\n"
	"struct t1 { u8 n; f32 a [endian = little]; f32 r[3]; f64 s[2]; }\n"
	"struct t2 { authenticated w { f32 a; f64 b; } checksum u8 s[2] covers(w)"
	" is ones; }\nstruct t3 { u8 n; f32 d[n]; f64 z; }\n",
	# 26.1453: a zero discriminant picks a default arm bigger than the
	# smallest, and a pad zeros measured as nothing; and zero meaning
	# `error`, whose replacement arm no zero buffer holds.
	'struct t1 { u8 a; pad_to(2); u8 b; u8 s[] until "\\0"; }\n'
	"struct t2 { t1 f20; u8 k; variant v switch (k) { case 1: u8 x;"
	" default: t1 c; } }\n",
	'struct t2 { u8 c[] until "\\0"; u8 a[12]; }\n'
	"struct t3 { u8 f; pad_to(4); u8 g; u8 k; variant v switch (k) {"
	" case 1: t2 x; case 2: u16 y; default: error; } }\n",
	# 26.1458: a `[remaining]` run of the message's own, empty at zero;
	# halves of a byte, a run `m + 1` of a struct with no fixed size, and
	# zero's `error` replaced by the first case; and a default arm that
	# takes the rest of the frame before a member, which no zeros satisfy.
	"struct t0 { u16 a; u16 d[a]; }\n"
	"struct t2 { u8 a; pad_to(2); u8 b; u16 c; u8 d[c];"
	' t0 e[] until "\\0"; u8 f; pad_to(4); u8 g; u8 r[remaining]; }\n',
	"struct t0 { u8 a[2]; u4 h; u4 n; u16 d[n]; }\n"
	"struct t1 { u8 a; pad_to(4); u8 b; }\n"
	"struct t3 { u8 k; variant v switch (k) { case 1: t1 a; case 2: u16 b;"
	" default: error; } u8 m; t0 x[m + 1]; u8 r[remaining]; }\n",
	"struct t0 { u8 a[3]; }\nstruct t2 { u8 b; t0 r[remaining]; }\n"
	"struct t4 { u8 a; pad_to(4); u8 b; u8 k; variant v switch (k) {"
	" case 2: u16 c; default: t2 d; } t0 f; }\n",
	# And an element zeros hold whatever `m` is, with digits in it.
	"struct t0 { hex u8 a[2]; u8 d[a]; }\n"
	"struct t2 { u8 f; pad_to(4); u8 g; u8 m; t0 x[m + 1]; }\n",
	# 26.1460: digits in a struct whose start is not known; a nested
	# variant whose zero is `error`; and such an element one level down.
	"struct t0 { hex u8 a[2]; u8 n; u8 d[n]; }\n"
	"struct t1 { u8 f; pad_to(2); u8 g; t0 b; t0 c; }\n",
	"struct t0 { u8 a; u8 n; u8 d[n]; }\n"
	"struct t1 { t0 a; u8 k; variant v switch (k) { case 1: t0 b;"
	" case 2: u16 c; default: error; } }\n"
	"struct t2 { u8 f; pad_to(4); u8 g; u8 k; variant v switch (k) {"
	" case 1: t1 a; case 2: u16 b; default: error; } }\n",
	'struct t0 { u8 a; u8 b[] until "\\n"; }\n'
	"struct t1 { u8 f; pad_to(2); u8 g; u8 m; t0 x[m + 1]; }\n"
	"struct t3 { t1 a; }\n",
	# And a struct the message ends in, its own run empty there too.
	"struct t0 { u8 a; u8 b[2]; }\nstruct t1 { u8 a; u16 b; }\n"
	"struct t2 { u8 k; variant v switch (k) { case 1: t0 a; case 2: u16 b;"
	" default: t1 c; } t0 r[remaining]; }\n"
	"struct t3 { u8 f; pad_to(4); u8 g; u8 m; t2 x[m + 1]; }\n",
	# 26.2112: a count of 1 or more, which zeros are not; a line that may
	# end with the frame, as a member and an arm; an older version.
	"struct t0 { u8 n [min = 1]; u8 d[n]; }\nstruct t1 { t0 a; u8 z; }\n"
	'struct t2 { u8 a[] until ";" | end; u16 b; }\n'
	"struct t3 { t2 a; u8 r[remaining]; }\n"
	'struct t4 { u8 k; variant v switch (k) { case 1: u16 b; default: u8 a[]'
	' until ";"; } }\nstruct t5 { t4 a; u8 b; u8 r[remaining]; }\n',
	"struct t0 [version = v] { u8 v; u8 a[3]; u8 late[3] [since = 2]; }\n"
	"struct t1 { t0 a; t0 b; t0 r[remaining]; }\n",
	# A length an argument decides, an arm that is opaque, an arm's run
	# sized by what sizes nothing else, and a driver of one bit.
	"struct t0 { parameter u8 k [stream]; u8 h; u8 b[k & 7]; }\n"
	"struct t1 { u8 n[3]; t0(k = min(n[2] + 5, 7)) a; u8 z; }\n"
	"struct t2 { t1 a; u8 r[remaining]; }\n",
	"struct t0 { u8 k; variant v switch (k) { case 1: u8 a; default: opaque;"
	" } }\nstruct t1 { t0 a; }\n"
	"struct t2 { u8 k; u8 p[k & 1]; u8 n; variant v switch (k) {"
	" case 0: t3 x; default: u8 d[n]; } }\n"
	'struct t3 { u8 v; u8 d[] until ";"; }\n',
	"struct t0 { bit m; u7 l; u8 e; }\n"
	"struct t1 { t0 a; t0 b[a.m]; u8 c[a.m]; u8 r[remaining]; }\n"
	"struct t2 { bool m; bit l; u6 x; u8 c[m * 3]; t0 d[l + 1]; u8 e[l];"
	" u8 r[remaining]; }\n",
)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("text", CHECKED, ids=range(len(CHECKED)))
def test_the_generated_checks_hold(text: str, tmp_path: Path) -> None:
	"""In all four languages, built and run."""
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + text, encoding="ascii")
	for target in ("c", "cpp", "rust", "python"):
		for layer in ("view", "frame"):
			assert main(["build", str(schema), "--target", target, "--layer",
			             layer, "--out", str(tmp_path)]) == 0
		assert main(["gen-checks", str(schema), "--target", target, "--out",
		             str(tmp_path)]) == 0
	shutil.copy(RUNTIME / "rust" / "situ_rt.rs", tmp_path)
	strict = ["-Wall", "-Wextra", "-Werror", f"-I{RUNTIME / 'c'}"]
	for command in (
			[str(fourway.HOST_CC), "-std=c11", *strict, "unit_checks.c",
			 "unit.c", str(RUNTIME / "c/situ.c"), "-o", "run"], ["./run"],
			[str(fourway.HOST_CXX), "-std=c++17", *strict,
			 f"-I{RUNTIME / 'cpp'}", "unit_checks.cpp",
			 str(RUNTIME / "c/situ.c"), "-o", "run_cpp"], ["./run_cpp"],
			[str(fourway.RUSTC), "--edition", "2021", "-A", "warnings",
			 "--test", "unit_checks.rs", "-o", "run_rs"], ["./run_rs"],
			[sys.executable, "-m", "unittest", "unit_checks"]):
		done = subprocess.run(command, cwd=tmp_path, capture_output=True,
		                      text=True, timeout=300,
		                      env={**os.environ, "PYTHONPATH":
		                           f"{RUNTIME / 'python'}:."})
		assert done.returncode == 0, \
			f"{text}\n{done.stdout[-1500:]}{done.stderr[-1500:]}"


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
def test_behind_a_run_whose_element_takes_the_rest(tmp_path: Path) -> None:
	"""The run is empty and what is behind it is read, or its one element
	takes everything and the terminator never comes: the four agree."""
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + FOUND["a terminator behind an element that takes"
	                               " the rest"], encoding="ascii")
	commands = fourway.build(tmp_path, schema)
	accepted = 0
	for message in (b"\0\x02ab", b"\0\x02a", b"\x05\0\x02ab", b"", b"\0",
	                b"\0\x0a", b"\0\x09123456789", b"abc\0"):
		said = {language: fourway.answers(command, message, tmp_path)
		        for language, command in commands.items()}
		assert len(set(said.values())) == 1, (message, said)
		accepted += "validate 0" in said["c"]
	assert accepted

"""Every accessor C and C++ generate, called over frames of every length.

A getter is asked of messages nobody validated, and each of these read past
the end of a short one, or through no address at all (26.2013 to 26.2017).
The header is read for what it declares rather than a list kept here, so a
new accessor is asked as soon as it is generated.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from situc.cli import main

ROOT    = Path(__file__).resolve().parents[2]
SAN     = ["-g", "-O1", "-w", "-fsanitize=address,undefined",
           "-fno-sanitize-recover=all"]
#: Messages each struct is asked over.
ROUNDS  = 1500

SHAPES  = """
target buffer;
endian big;
bit_order msb_first;

struct header { u8 t; u32 n [max = 9]; u8 r[n]; }
struct fixed_header { u8 t; u32 n [max = 9]; }

// A terminator looked for behind a run that took the whole frame.
struct text_behind { u8 m[] until ","; u8 t[3] [nul_terminated]; }
struct text_since [version = v] { u8 v; u8 t[3] [nul_terminated, since = 2]; }
struct text_arm { u8 n; variant m[n] switch (n) { case 2: words w; default: opaque; } }
struct words { u8 a; u8 t[3] [nul_terminated]; }
struct digits_behind { u8 m[] until ","; decimal u16 d[4]; }
// Digits of a later version, in a message of an older one.
struct later_digits [version = v] {
	u8 v; decimal u16 t until ";" [since = 2]; hex u8 q[2] [since = 2];
}
// A length read through a nested header, of an element cut short.
struct by_header { header one; u8 d[one.n]; }
struct by_fixed { fixed_header one; u8 d[one.n]; }
struct by_both { parameter u8 k [stream]; header one; u8 d[one.n + k]; }
struct elements { u8 n; by_header as[n]; }
struct elements_fixed { u8 n; by_fixed as[n]; }
struct elements_handed { u8 n; by_both(k = 1) as[n]; }
struct tree [depth = 4] { header one; tree in[one.n]; u8 d[one.n]; }
struct trees { u8 n; tree as[n]; }
// An argument and a version alone say how long it is.
struct versioned [version = v] {
	u8 v; parameter u8 k [stream]; u8 d[k]; u64 late [since = 2];
}
struct holds_versioned { u8 m[] until ","; versioned(k = 2) one; }
// A struct whose only child is placed by `at`, in the arm of another.
struct link [depth = 3] { u16 kind; u32 place; chosen(kind = kind) to at place; }
struct chosen [depth = 3] {
	parameter u16 kind [stream];
	variant body switch (kind) { case 7: link more; default: u8 other; }
}
// Two runs compared, neither of which is there.
struct compared { u8 n; u8 p[n]; u8 a[3]; u8 b[3]; }
when compared.a == compared.b warn same "the two are one";
when count(compared.a) > 1 warn several "more than one";
"""
#: C makes no view of a struct that is not whole bytes, and says so.
NIBBLED = "struct nibbled { u16 a; bcd1 b[1]; }\n"

#: What writes, or is called by generated code alone with an index it knows.
NOT_READS = re.compile(r"_(set|walked|put|write|init|begin|finish|add|clear"
                       r"|resize|insert|append|builder)(_|$)")


def _random_messages(calls: str) -> str:
	return """
int main(void) {
	uint8_t m[96];
	for (int i = 0; i < %d; i++) {
		const uint32_t len = next() %% (i %% 3 ? 64u : 16u), mode = next() %% 3u;
		for (uint32_t k = 0; k < len; k++)
			m[k] = (uint8_t)(mode == 0u ? next() : mode == 1u ? next() %% 5u
			                 : next() %% 3u ? next() %% 8u : next());
		%s
	}
	return 0;
}
""" % (ROUNDS, calls)


PRELUDE = """
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static volatile uint64_t sink;
static uint32_t seed = 1;
static uint32_t next(void) { seed = seed * 1103515245u + 12345u; return seed >> 8; }
"""


def _number(kind: str, name: str, refuses: bool) -> str:
	"""An argument for one number parameter: what generated code could hand."""
	if name.startswith("arg_"):
		return f"({kind})arg"
	if name in ("at", "offset", "start"):
		return f"({kind})(next() % (len + 1u))"
	if name == "index" and not refuses:
		return "0u"		# past a count the schema states is the caller's fault
	if name == "depth":
		return "0u"
	if re.search(r"len|limit|have|goal", name):
		return f"({kind})len"
	return f"({kind})(next() % 5u)"


def _c_driver(header: str) -> tuple[str, int]:
	found = [(kind.strip(), name, [" ".join(one.split())
	                               for one in taken.split(",")])
	         for kind, name, taken in
	         re.findall(r"static inline ([\w ]+?[ *]+)(\w+)\(([^)]*)\)\s*\{", header)
	         + re.findall(r"(?m)^((?:const )?\w+[ *]+)(\w+)\(([^)]*)\);", header)]
	views = {name[:-len("_view")]: taken for _, name, taken in found
	         if name.endswith("_view") and taken[0].startswith("const situ_msg_t")
	         and taken[1:2] == ["uint32_t offset"]}
	body: dict[str, list[str]] = {one: [] for one in views}
	asked = 0
	for kind, name, taken in found:
		owners = [one for one in views if name.startswith(f"{one}_")]
		if NOT_READS.search(name) or not owners:
			continue
		owner  = max(owners, key=len)
		handle = views[owner][-1].split(" ")[0]
		if taken[0] not in ("situ_view_t view", f"{handle} view"):
			continue
		given  = ["v.view" if taken[0].startswith("situ_view_t")
		          and handle != "situ_view_t" else "v"]
		before = ""
		for at, one in enumerate(taken[1:]):
			parts = re.fullmatch(r"(const )?(\w+) (\*?)(\w+)", one)
			if parts is None:
				break
			const, of, star, called = parts.groups()
			if not star and re.fullmatch(r"u?int\d+_t|size_t|int", of):
				given.append(_number(of, called, kind == "situ_err_t"))
			elif star and const and of == "uint8_t":
				given.append('(const uint8_t *)"abcdefgh"')
			elif star and not const and of not in ("uint8_t", "char", "void"):
				before += f"{of} o{at}[64]; memset(o{at}, 0, sizeof o{at}); "
				given.append(f"o{at}")
			else:
				break
		else:
			asked += 1
			call   = f"{name}({', '.join(given)})"
			body[owner].append(f"{{ {before}(void){call}; }}")
	lines = [PRELUDE]
	for owner, taken in views.items():
		handle = taken[-1].split(" ")[0]
		given  = ["&msg", "0u"]
		for one in taken[2:-1]:
			of, called = one.rsplit(" ", 1)
			given.append("len" if called == "length" else f"({of})arg")
		lines += [f"static void ask_{owner}(const uint8_t *m, uint32_t len) {{",
		          "uint8_t *held = malloc(len ? len : 1u);",
		          "uint8_t *base = len ? held : held + 1; situ_msg_t msg;",
		          f"const uint32_t arg = next() % 9u; {handle} v;",
		          "(void)arg; memset(&v, 0, sizeof v); memcpy(base, m, len);",
		          "situ_msg_init(&msg, base, len);",
		          f"if ({owner}_view({', '.join(given)}, &v) == SITU_OK) {{",
		          *body[owner], "}", "free(held); }"]
	lines.append(_random_messages(
		" ".join(f"ask_{owner}(m, len);" for owner in views)))
	return "\n".join(lines), asked


def _cpp_driver(header: str) -> tuple[str, int]:
	lines = [PRELUDE, """
template <class T> auto eat(const T &t, int) -> decltype(t.data(), t.size(), void()) {
	for (std::size_t i = 0; i < t.size(); i++) sink = sink + t.data()[i]; }
template <class T> void eat(const T &, long) {}
"""]
	asked = 0
	names = []
	for found in re.finditer(r"(?ms)^class (\w+) (?:final )?: public "
	                         r"::situ::rt::view \{\n(.*?)^\};", header):
		name, body = found.groups()
		body  = re.split(r"(?m)^private:|^protected:", body)[0]
		maker = re.search(rf"explicit constexpr {name}\(([^)]*)\)", body)
		least = re.search(r"size_(?:bytes|min) = (\d+)", body)
		if maker is None:
			continue
		extra = "".join(f", ({one.strip().rsplit(' ', 1)[0]})arg"
		                for one in maker[1].split(",")[1:])
		calls = []
		for kind, called, taken in re.findall(
				r"\[\[nodiscard\]\] ([\w:<>, ]+?[ &*]+)(\w+)\(([^)]*)\)"
				r" const noexcept", body):
			if NOT_READS.search(called):
				continue
			given, before, after = [], "", ""
			for at, one in enumerate(taken.split(", ") if taken else []):
				number = re.fullmatch(r"(std::\w+|bool) (\w+)", one)
				out    = re.fullmatch(r"(std::\w+|::situ::rt::(?:const_)?bytes)"
				                      r" &(\w+)", one)
				many   = re.fullmatch(r"(std::\w+) \*(\w+)", one)
				if number:
					given.append(_number(number[1], number[2], "::err" in kind))
				elif out:
					before += f"{out[1]} o{at}{{}}; "
					after  += f"eat(o{at}, 0); "
					given.append(f"o{at}")
				elif many:
					before += f"{many[1]} o{at}[64] = {{}}; "
					given.append(f"o{at}")
				else:
					break
			else:
				asked += 1
				calls.append(f"{{ {before}eat(v.{called}({', '.join(given)}), 0);"
				             f" {after}}}")
		lines += [f"static void ask_{name}(const uint8_t *m, uint32_t len) {{",
		          f"if (len < {least[1] if least else 0}u) return;",
		          "auto *held = static_cast<uint8_t *>(malloc(len ? len : 1u));",
		          "uint8_t *base = len ? held : held + 1; situ_msg_t msg;",
		          "const uint32_t arg = next() % 9u; (void)arg;",
		          "memcpy(base, m, len); situ_msg_init(&msg, base, len);",
		          f"{{ const ::situ::{name} v(situ_view_t{{ base, len,"
		          f" msg.generation, &msg }}{extra});", *calls, "}",
		          "free(held); }"]
		names.append(name)
	lines.append(_random_messages(
		" ".join(f"ask_{name}(m, len);" for name in names)))
	return "\n".join(lines), asked


@pytest.mark.parametrize("target, compiler, standard, suffix", [
	("c", "gcc", "-std=c11", "h"), ("cpp", "g++", "-std=c++20", "hpp")])
def test_every_accessor_stays_in_a_short_frame(target: str, compiler: str,
		standard: str, suffix: str, tmp_path: Path) -> None:
	if shutil.which(compiler) is None:
		pytest.skip(f"needs {compiler}")
	schema = tmp_path / "shape.situ"
	schema.write_text(SHAPES + (NIBBLED if target == "cpp" else ""),
	                  encoding="ascii")
	assert main(["build", str(schema), "--target", target,
	             "--out", str(tmp_path)]) == 0
	header = (tmp_path / f"shape.{suffix}").read_text(encoding="ascii")
	driver, asked = _c_driver(header) if target == "c" else _cpp_driver(header)
	assert asked > 150, asked
	source = tmp_path / ("ask.c" if target == "c" else "ask.cpp")
	source.write_text(f'#include "shape.{suffix}"\n{driver}', encoding="ascii")
	includes = [f"-I{ROOT / 'runtime' / 'c'}", f"-I{ROOT / 'runtime' / 'cpp'}",
	            f"-I{tmp_path}"]
	runtime  = tmp_path / "runtime.o"
	subprocess.run(["gcc", "-std=c11", *SAN, *includes, "-c",
	                str(ROOT / "runtime" / "c" / "situ.c"), "-o", str(runtime)],
	               check=True)
	built = subprocess.run(
		[compiler, standard, *SAN, *includes, str(source), str(runtime),
		 *([str(tmp_path / "shape.c")] if target == "c" else []),
		 "-o", str(tmp_path / "ask")], capture_output=True, text=True)
	assert built.returncode == 0, built.stderr[:2000]
	ran = subprocess.run([str(tmp_path / "ask")], capture_output=True,
	                     text=True, timeout=120,
	                     env={"ASAN_OPTIONS": "detect_leaks=0"})
	assert ran.returncode == 0, ran.stderr[:3000]

"""Schemas drawn with the constructs the corpus seldom puts together, read
alike by the four languages and both walkers (26.1598).

`test_random_schemas_compile.py` holds that what is drawn compiles; this holds
that it is read the same: parameters, open arms, every kind of run, members
placed by `at`, in each other. On 2026-12-21 some two thousand of them found
a hang, a read past the message and a validator that accepted too much, none
of which the corpus could reach. The schemas that found them are in FOUND.

A new construct goes into `_schema` the day it lands. Set SITU_DRAWN to
`FROM:TO` for other seeds than the ones here, before a release say.
"""

from __future__ import annotations

import os
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "test" / "unit"))

import pytest						# noqa: E402

import fourway						# noqa: E402
from situc import traverse				# noqa: E402
from situc.codegen import differ			# noqa: E402
from situc.cli import analyse				# noqa: E402
from situc.diagnostics import SituError			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.pack import pack				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import resolve			# noqa: E402
from situc.versions import described			# noqa: E402
from test_a_message_older_than_a_run import _sections	# noqa: E402
from test_walker_c import (VERDICT, _build_driver, c_verdict,	# noqa: E402
                           image_for, python_verdict)
from walker import report				# noqa: E402
from walker.image import Image, _string_at, load			# noqa: E402
from walker.vm import VmError				# noqa: E402
from walker.walk import (Refused, Unplaceable, _evaluate,	# noqa: E402
                         acquire, struct_extent)

HEAD = "target buffer;\nendian big;\nbit_order msb_first;\n"

#: What only a backend knows it has no reader for, and says.
BUILD_REFUSES = ("compares a 64-bit unsigned value",
                 "is at an offset the message decides")

#: And what an image says it has no program for, wherever it is met.
NO_RUNS_COMPARED = "compares two byte runs, and an image compares numbers"

#: And what it says of a number below a struct that takes an argument, which
#: `test_what_is_read_through_an_argument...` asks of by name (26.1863).
THROUGH_ONE = r"no placement for `\w+\.\w+"

#: What the drawn members of newer constructs name.
KINDS = ("enum kind : u8 { none = 0, one = 1, two = 2, nine = 9 }\n"
         "enum step : i8 { back = -1, stay = 0, on = 1 }\n"
         "enum wide : u16 { low = 1, high = 0x0102 }\n"
         "varint_type uvar { encoding = leb128; max_bits = 32; }\n"
         "const few = { 1, 0, 3, 2, 5, 1, 4, 300 };\n")

#: What an element is read of, beside the numbers (26.1895).
ROW = "struct row { u8 off; i16 low; u3 hi; u5 lo; u16 len; }"

#: What each found first, and the message that showed it.
FOUND = {
	"a truth handed as a number (26.2063)": (
		"struct s0 { parameter u8 k [stream]; u8 b[k & 7]; }\n"
		"struct s1 { u32 m0; s0(k = m0 && m0) m1; s0(k = (m0 || m0) + 2) m2;"
		" u8 t; }\n", "0000000501020304050607"),
	"a floor of nothing under an arm (26.1595)": (
		"struct s0 { parameter u8 k [stream]; i16 m0; }\n"
		"struct s1 { s0(k = 1) m0; s0(k = 1) m1; bit a; u7 b; }\n"
		"struct s3 { u8 m0; variant m1[m0] switch (m0) { case 1: s1 am1;"
		" case 2: u32 bm1; default: opaque; } s1 rest[remaining]; }\n",
		"012c7a2c013b09ff"),
	"a member past the frame's end (26.1596)": (
		"struct s0 { u8 rest[remaining]; }\n"
		"struct s1 { u64 m0[2]; s0 m1; }\n"
		"struct s4 { u8 m0; s1 rest[remaining]; }\n", "000009013bfffa"),
	"the check behind a run (26.1597)": (
		'struct s0 { u8 m0; u8 m3[] until ","; }\n'
		'struct s2 { s0 m0[] until ";" | end; u8 rest[remaining]; }\n'
		'struct s4 { u8 n; s0 m1[] until ";"; s2 m3; }\n', "003b0003043b0204"),
	"a run placed past what a u32 of bits holds (26.1591)": (
		"struct s0 { u24 m0 [min = 1]; u64 m1; u16 m2; u8 m3[2] at m1; }\n",
		"0102ff3b00db05012c09402c2c"),
	"an open arm behind a length (26.1594)": (
		"struct s1 { parameter u8 k [stream]; u8 m0; u8 m1[m0]; variant m3"
		" switch (k) { case 1: u64 a; case 2: i32 b; default: opaque; } }\n"
		"struct s2 { u8 n; s1(k = n) one[2]; }\n", "0301ff0200"),
	"a place read from a parameter after a run (26.1616)": (
		'struct s0 { u8 m0; }\n'
		'struct s2 { u8 x[] until ";" | end; parameter u8 k [stream];'
		' u8 m0[remaining] at k; }\n', "01ff02"),
	"a holder's start, an address to Rust (26.1616)": (
		"struct s0 { u8 rest[remaining]; }\n"
		"struct s1 { bit m0a; u7 m0b; s0 m1 at 2 from s2; s0 m2; }\n"
		"struct s2 { u16 m0; s1 hs1; u8 rest[remaining]; }\n",
		"ff2c01010301052c00093b00050503"),
	"records a version brings, cut short (26.1853)": (
		"struct s0 { i32 m1[1]; }\n"
		"struct s1 [version = v] { u8 v; u8 w; s0 late[2] [since = 2]; }\n"
		"struct s2 { u8 a; s1 one; }\n", "02000001"),
	"a label a switch reads, behind two runs (26.2019)": (
		'enum mark : u8[2] { ab = "\\x01\\x01", cd = "\\x00\\x01",'
		" default = pass }\n"
		"struct s0 { parameter u8 k [stream]; u8 w[k]; }\n"
		"struct s1 { u8 n; u8 b[n]; u16 t[3]; s0(k = min(t[index], 5)) c[3];"
		" mark m; variant q switch (m) { case mark.cd: u32 qa;"
		" default: u8 qb; } u8 late[n]; }\n", "010200000001000007000109080706"),
	"a number at a parameter, below another struct (26.1852)": (
		"struct s0 { parameter u8 k [stream]; u8 m0; u16 m1 at k [min = 1]; }\n"
		"struct s1 { s0(k = 3) m0; s0(k = 2) m1; }\n", "0101020304"),
	"digits a field counts, in a struct placed by `at` (26.2034)": (
		"struct s0 { u8 v; u8 m0; decimal u16 m3[m0]; }\n"
		"struct s1 { u8 k; s0 m0 at k; u8 m2; }\n", "0207000233333131"),
	"a length through a struct handed where its holder starts (26.2035)": (
		"struct s0 { u8 m2; u8 m3[2] at m2 from s1; }\n"
		"struct s1 { u8 v; s0 m2; }\n"
		"struct s2 { u8 z; u8 q[z]; s1 m1; u8 m2[m1.m2.m2]; u8 t; }\n",
		"0105070207080909"),
	"a place read in a struct the frame cuts short (26.2036)": (
		"struct row { u8 off; u3 hi; u5 lo; }\n"
		"struct nest { u8 n; u8 gap[n & 3]; row t[(n & 1) + 1]; u8 l[n & 3]; }\n"
		"struct nests { u8 f; nest i; }\n"
		"struct s2 { u8 w; u8 m1[w]; nests h;"
		" u8 m2[2] at h.i.t[h.i.n].hi from s2; u8 m3[1] at h.i.n from s2; }\n",
		"0041010120"),
	"a run of structs with no bytes, by an expression (26.2043)": (
		"struct none { }\nstruct s0 { }\n"
		"struct s1 { u8 n; s0 m1[n + 1]; u8 t; }\n", "0501"),
	"an arm of several values, switched on through two structs (26.2043)": (
		"varint_type uvar { encoding = leb128; max_bits = 32; }\n"
		"struct s0 [version = v] { u8 v; }\nstruct s1 { uvar m2; }\n"
		"struct s2 { parameter u8 k [stream]; variant m0 switch (k & 0x7f) {"
		" case 1, 3: s0 am0; case 0: u16 bm0; default: u8 cm0[k & 0x1f]; }"
		" s1 m1; }\n"
		"struct s3 { s2(k = 1) m1; variant m3 switch (m1.m1.m2) {"
		" case 1, 3: s0 am3[2]; case 0: u8 bm3; default: opaque; } }\n",
		"01030001"),
	"an element cut before its least (26.2043)": (
		"struct none { }\nstruct s0 { parameter u8 k [stream]; u16 m1 [max = 9];"
		" variant r switch (remaining) { case 0: none a;"
		" default: u8 b[remaining]; } }\n"
		'struct s1 { s0(k = 1) m0; s0(k = m0.m1) m1[] until ";" | end; }\n'
		"struct s2 { u8 v; parameter u8 k [stream]; u8 f; s1 m2; }\n"
		'struct s3 { s2(k = 3) m0[] until ";" | end; }\n', "0100ff"),
	"a run that goes on by a struct that is not there (26.2043)": (
		"struct s0 { u8 a; u8 b; }\nstruct s1 { u8 n; u8 t[n]; s0 m3; }\n"
		"struct s2 { s1 m0[] while (m3.a < 3); }\n"
		"struct s3 { s1 m0[] while (m3.a == 1) max 3; u8 z; }\n", "0501"),
	"what elements are read by behind their own lengths (26.2045)": (
		"varint_type uvar { encoding = leb128; max_bits = 32; }\n"
		"struct s0 { uvar m2; }\nstruct s1 { u8 n; u8 t[n]; s0 more; }\n"
		"struct s2 { u8 h; s1 m[] while (more.m2 != 0) max 9; u8 z; }\n"
		"struct s3 { u8 h; s1 m[2]; u8 z; }\n"
		'when !all(e in s3.m: e.more.m2 > 3) refuse r0 "0";\n'
		'when !all(e in s3.m: size(e.t) > 1) refuse r1 "1";\n',
		"07010001020000010055"),
	"a length through a struct that is not there (26.2043)": (
		"varint_type uvar { encoding = leb128; max_bits = 32; }\n"
		"struct s0 { uvar m2; }\n"
		'struct s1 { u8 m0[] until ";"; s0 m1; u8 m2[m1.m2]; }\n'
		"struct s2 { s1 h; }\n", "0100ff"),
	"numbers asked as truths, and the truth as a number (26.2059)": (
		"struct none { }\nstruct in { u8 f; u8 g; }\n"
		"struct ar { parameter u8 n [stream]; u8 h [max = n * 100]; }\n"
		"struct s0 { u1 b; u7 c; u8 k; variant v switch (b && k < 2)"
		" { case 0: none x; default: u8 y; } u8 z; }\n"
		"struct s1 { u1 b; u7 c; u8 k; variant v switch (b && c)"
		" { case 0, 1: none x; default: u8 y; } u8 z; }\n"
		"struct s2 { u1 b; u7 c; u8 k; variant v switch ((k < 2) + (c > 3))"
		" { case 0, 2: none x; default: u8 y; } u8 z; }\n"
		"struct s3 { u1 b; u7 c; u8 k; variant v switch (c && k)"
		" { case 1: none x; default: u8 y; } u8 z [max = 9]; }\n"
		"struct s4 { u1 b; u7 c; u8 k; u8 q[(b && c) * 2]; u8 z; }\n"
		"struct s5 { u1 b; u7 c; u8 k; in q at b && c; u8 z; }\n"
		"struct s6 { u1 b; u7 c; u8 k; ar(n = b && k) r;"
		" let u8 w = (k || c) + 1; u8 t[w]; u8 z; }\n",
		"8303070203040506"),
}

#: What a run hands each of its elements a number of their own: one that may
#: have no bytes, one that has a byte ahead, and one of a fixed size.
LACE = (" struct lace { parameter u8 k [stream]; u8 b[k]; }"
        " struct knot { parameter u8 k [stream]; u8 h; u8 b[k & 7]; }"
        " struct tick { parameter u8 k [stream]; u16 v; let u16 w = v + k; }")


#: Runs and an arm a struct holds behind bytes of its own, for a holder to
#: read (26.1939).
NEST = (" struct nest { u8 n; u8 gap[n & 3]; row t[(n & 1) + 1]; u8 l[n & 3];"
        " variant o switch (n & 1) { case 1: row x; default: none y; } }"
        " struct nests { u8 f; nest i; }")


#: A label of bytes, alone and in structs that end a run by it (26.1970).
SIGN = (' enum mark : u8[2] { ab = "\\x01\\x01", cd = "\\x00\\x01",'
        " default = pass }"
        " struct sign { u8 g; mark w; }"
        " struct chip { u8 n; mark w; u8 b[n & 3]; }"
        " struct slab { u8 n; u8 b[n & 1]; sign h; }")


def _seeds() -> range:
	low, _, high = os.environ.get("SITU_DRAWN", "0:40").partition(":")
	return range(int(low), int(high))


def _schema(choose: random.Random) -> str:
	"""Two to five structs, each of members that may hold the ones before."""
	lines: list[str] = []
	#: The structs beside them that something drawn names.
	beside: set[str] = set()
	names: list[str] = []
	argued: set[str] = set()
	fields: dict[str, list[str]] = {}

	def scalar() -> str:
		return choose.choice(
			["u8", "u8", "u8", "u16", "u24", "i16", "u32", "i32", "u64"])

	#: The structs one drawn later is to hold, as a member counted from
	#: it asked (26.1601).
	holding: dict[str, list[str]] = {}
	drawn = choose.randrange(2, 6)
	for at in range(drawn):
		name = f"s{at}"
		members: list[str] = []
		held: list[str] = []
		if choose.random() < .35 and at < 4:
			members.append("parameter u8 k [stream];")
			held.append("k")
			argued.add(name)

		def number() -> str:
			read = choose.choice(held) if held else str(choose.randrange(1, 4))
			# And what a table has there, by it or by a sum (26.2038).
			return read if choose.random() < .88 else choose.choice([
				f"few[{read}]", f"few[{read} + 1]", f"few[{read} & 7]"])

		def use(struct: str) -> str:
			if struct not in argued:
				return struct
			handed = number()
			return f"{struct}(k = {handed})" if choose.random() < .9 else \
				f"{struct}(k = {handed} && {number()})"

		def counted() -> str:
			"""Where `at` counts from: the message, this struct, or the
			next one drawn, which then holds it (26.1601)."""
			base = choose.choice(["", "", f" from {name}", "holder"])
			if base != "holder":
				return base
			if at + 1 >= drawn:
				return ""
			holding.setdefault(f"s{at + 1}", []).append(name)
			return f" from s{at + 1}"

		def by_name(read: str, bare: str, field: str) -> str:
			"""What reads further off, or a value that names it (26.1948)."""
			if choose.random() < .75:
				return read
			members.append(choose.choice([
				f"let u16 l{field} = {read};",
				f"let u8 l{field} = ({read} & 3) + 1;",
				f"let u64 l{field} = {read} >> 1;",
				f"let i32 w{field} = {bare} - 2; let u32 l{field} = {read} % 6;",
				f"let u8 l{field} = {bare} > 1;",
				f"let u8 l{field} = ({bare} && {read}) + 1;"]))
			held.append(f"l{field}")
			return f"l{field}"

		for one in range(choose.randrange(1, 5)):
			field = f"m{one}"
			kind  = choose.randrange(52)
			if kind < 4:
				rule = choose.choice(["", "", "", " [max = 9]", " [min = 1]"])
				members.append(f"{scalar()} {field}{rule};")
				held.append(field)
			elif kind == 4:
				members.append(
					f"{choose.choice(['u8', scalar()])} {field}[{number()}];")
			elif kind == 5:
				end  = choose.choice([",", ";"])
				more = choose.choice(["", " | end", " max 5"])
				members.append(f'u8 {field}[] until "{end}"{more};')
			elif kind == 6:
				members.append(f"bit {field}a; u7 {field}b;")
			elif kind == 7 and held:
				size = choose.choice(["1", "2", "remaining", number()])
				members.append(f"u8 {field}[{size}] at {number()}{counted()};")
			elif kind in (8, 9) and held and names:
				last = choose.choice([
					"error", "opaque", "opaque", f"u8 c{field}",
					f"u8 c{field}[remaining]",
					f"{use(choose.choice(names))} c{field}"])
				size = choose.choice(["", "", f"[{number()}]"])
				step = choose.choice(
					["", "", "", " & 3", " >> 1", " % 4", " > 1", " + 1 == 2"])
				chosen, truth = number() + step, step[-3:] in ("> 1", "= 2")
				if choose.random() < .3:
					# A comparison computed with (26.1966).
					left, right = number(), number()
					chosen, truth = choose.choice([
						(f"({left} > 1) + ({right} == 1)", False),
						(f"({left} >= 2 != 0) * 2 + ({right} & 1)", False),
						(f"({left} != 0) * ({right} < 9) == 1", True),
						(f"{left} > 1 == {right} > 1", True),
						(f"({left} & 3) + ({right} > {left})", False),
						# Numbers asked as truths (26.2059).
						(f"{left} && {right} < 9", True),
						(f"({left} && {right}) + ({right} || {left})", False),
						(f"!{left} || {right} && {left}", True)])
				# A run of records in an arm, and what follows it (26.1877).
				run = choose.choice(["", "", "", "[2]", f"[{number()}]",
				                     '[] until ";"'])
				members.append(
					f"variant {field}{size} switch ({chosen}) {{ case 1: "
					f"{use(choose.choice(names))} a{field}{run}; case "
					f"{0 if truth else 2}: "
					f"{scalar()} b{field}; default: {last}; }}")
			elif kind == 17:
				run = choose.choice(["", "", "[2]", f"[{number()}]"])
				members.append(
					f"{choose.choice(['kind', 'step', 'wide'])} {field}{run};")
			elif kind == 18:
				members.append(choose.choice([
					f"u4 {field}[2];", f"u4 {field}[{number()}];",
					f"i2 {field}[4];", f"u1 {field}[{number()} * 8];",
					f"bcd1 {field}[{number()}];"]))
			elif kind == 19:
				members.append(f"opaque {field}[{number()}];")
			elif kind == 20:
				members.append(choose.choice([
					f"u8 {field}[3] [nul_terminated];",
					f"u8 {field}[{number()}] [ascending];",
					f"u8 {field}[{number()}] [encoding = utf8];",
					f"bcd2 {field}[{number()}];",
					f"f32 {field} [min = -1, max = 9];",
					f"reserved u8[{number()}];",
					# A u64 is compared with no other field: `invariant.bound_widening`.
					f"{scalar().replace('u64', 'u16')} {field}"
					f" [max = {number()}];"]))
			elif kind == 21:
				members.append(choose.choice([
					f"decimal u16 {field}[{number()}];",
					f'decimal i16 {field} until ",";',
					f"hex u8 {field}[2] [max = {number()}];"]))
			elif kind == 22 and held:
				rule = choose.choice(["nul_terminated", "ascending",
				                      "encoding = utf8", "min = 1"])
				size = "" if rule == "min = 1" else f"[{number()}]"
				members.append(f"{'u16' if not size else 'u8'} {field}{size}"
				               f" at {number()}{counted()} [{rule}];")
			elif kind == 26:
				run = choose.choice(["", "", "[2]", f"[{number()}]",
				                     f"[({number()} & 1) + 1]"])
				members.append(f"uvar {field}{run};")
				if not run:
					held.append(field)
			elif kind == 27:
				members.append(choose.choice([
					f"u8 {field}[{number()} + 1];",
					f"u8 {field}[align_up({number()}, 4)];",
					f"u16 {field}[({number()} & 3) * 2];",
					f"u8 {field}[{number()}] [min = 1];",
					f"u8 {field} [max = ({number()} & 7) + 2];",
					"pad_to(4);"]))
			elif kind == 28:
				members.append(
					f"authenticated {field} {{ u8 {field}a; u8 {field}b"
					f"[{number()}]; }} tag u8[2] covers({field});")
			elif kind == 29 and held:
				named = choose.choice(held)
				members.append(f"let u8 {field} = " + choose.choice(
					[f"{named} & 3", f"{named} >> 1", f"3 - ({named} & 1)"]) + ";")
				held.append(field)
			elif kind in (33, 34):
				of   = choose.choice(["row", "row", scalar()])
				path = "" if of != "row" else choose.choice(
					[".off", ".low", ".hi", ".lo", ".len"])
				which = choose.choice([number(), "1", f"{number()} - 1",
				                       f"{number()} & 1",
				                       f"r{field}[0]{path}"])
				bare = read = f"r{field}[{which}]{path}"
				if path == ".low" or of[0] == "i":
					read = f"max({read}, 0)"
				members.append(f"{of} r{field}[{choose.choice(['2', number()])}];")
				read = by_name(read, bare, field)
				members.append(choose.choice([
					f"u8 {field}[{read}];", f"u16 {field}[{read} & 3];",
					f"u8 {field}[{read}] at {number()}{counted()};",
					f"u8 {field}[2] at {bare}{counted()};",
					f"row {field}[{read} + 1];",
					f"opaque {field}[{read} % 5];",
					*([f"{one}(k = {read}) {field};"
					   for one in [choose.choice(sorted(argued - {name}))]]
					  if argued - {name} else [])]))
				beside.add(ROW)
			elif kind in (35, 36) and held:
				# A member of an arm, by its variant (26.1896).
				of     = choose.choice(["row", "row", "kind", scalar()])
				path   = "" if of != "row" else choose.choice(
					[".off", ".low", ".hi", ".lo", ".len"])
				signed = path == ".low" or of[0] == "i"
				size   = choose.choice(["", f"[{number()}]"]) \
					if of == "row" else ""
				step   = choose.choice(["", " & 1", " & 3", " > 1"])
				other  = "row" if size else choose.choice(["row", "none"])
				members.append(
					f"variant v{field}{size} switch ({number()}{step}) "
					+ choose.choice([
						f"{{ case 1: {of} a{field}; default: {other} b{field}; }}",
						f"{{ case 0: {other} b{field}; default: {of} a{field}; }}",
						f"{{ case 1: {of} a{field}; case 0: {other} b{field};"
						f" default: error; }}"]))
				bare = read = f"v{field}.a{field}{path}"
				if signed:
					read = f"max({read}, 0)"
				elif other == "row":
					read = choose.choice([read, f"({read} + v{field}.b{field}.off)"])
				read = by_name(read, bare, field)
				members.append(choose.choice([
					f"u8 {field}[{read}];", f"u16 {field}[{read} & 3];",
					f"u8 {field}[{read}] at {number()}{counted()};",
					f"u8 {field}[2] at {bare}{counted()};",
					f"row {field}[{read} + 1];",
					f"opaque {field}[{read} % 5];",
					f"row r{field}[2]; u8 {field}[r{field}[{read}].off];",
					*([f"{one}(k = {read}) {field};"
					   for one in [choose.choice(sorted(argued - {name}))]]
					  if argued - {name} else [])]))
				beside.update((ROW, " struct none { }"))
			elif kind in (37, 38):
				# What each element of a run is handed by its own index
				# (26.1897).
				table  = choose.choice(["u8", "u8", "u16"])
				of     = f"t{field}[index]"
				handed = choose.choice([
					"index", of, of, f"{of} + index", f"max(0, {of} -"
					f" t{field}[index - 1])", f"t{field}[2 - index]"])
				if table == "u16" or "+" in handed:
					handed = f"min({handed}, 5)"
				elif handed == "index":
					handed = choose.choice(["index & 3", "min(index, 2)"])
				taking = choose.choice(["lace", "lace", "knot", "tick",
				                        *sorted(argued - {name})])
				count  = choose.choice([number(), "3", f"({number()} & 3) + 1"])
				members.append(f"{table} t{field}[{choose.choice([count, '3'])}];")
				run = f"{taking}(k = {handed}) {field}[{count}];"
				members.append(run if choose.random() < .8 else
				               f"variant v{field} switch ({number()} & 1)"
				               f" {{ case 1: {run} default: u8 o{field}; }}")
				beside.add(LACE)
			elif kind in (39, 40):
				# A run or an arm of a struct this one holds (26.1939).
				of, below = choose.choice([("nest", ""), ("nests", ".i")])
				which = choose.choice([number(), "0", "1", f"{number()} & 1",
				                       f"n{field}{below}.n"])
				path  = choose.choice([".off", ".low", ".hi", ".lo", ".len"])
				read  = f"n{field}{below}" + choose.choice(
					[f".t[{which}]{path}", f".t[{which}]{path}",
					 f".l[{which}]", f".o.x{path}"])
				bare  = read
				if read.endswith(".low"):
					read = f"max({read}, 0)"
				members.append(f"{of} n{field};")
				read = by_name(read, bare, field)
				members.append(choose.choice([
					f"u8 {field}[{read}];", f"u16 {field}[{read} & 3];",
					f"u8 {field}[{read}] at {number()}{counted()};",
					f"u8 {field}[2] at {bare}{counted()};",
					f"row {field}[{read} + 1];",
					f"opaque {field}[{read} % 5];",
					*([f"{one}(k = {read}) {field};"
					   for one in [choose.choice(sorted(argued - {name}))]]
					  if argued - {name} else [])]))
				beside.update((ROW, " struct none { }", NEST))
			elif kind in (41, 42):
				# A label of bytes chooses an arm or ends a run (26.1970).
				of, path = choose.choice([
					("mark", ""), ("sign", ".w"), ("slab", ".h.w")])
				arms = (f"case mark.{choose.choice(['ab', 'cd'])}: "
				        f"{scalar()} a{field}; default: "
				        + choose.choice(["opaque", f"u8 b{field}", "error"]))
				test = choose.choice(["!= mark.ab", "== mark.cd"])
				cap  = choose.choice(["", " max 4"])
				members.append(choose.choice([
					f"{of} {field}; variant v{field} switch ({field}{path})"
					f" {{ {arms}; }}",
					f"{of} {field}; variant v{field} switch ({field}{path})"
					f" {{ {arms}; }}",
					f"{choose.choice(['chip', 'sign'])} {field}[]"
					f" while (w {test}){cap};",
					f"slab {field}[] while (h.w {test}){cap};"]))
				beside.add(SIGN)
			elif kind in (43, 44, 45) and held:
				# An arm for several values (26.2029), masked in hex (26.2030).
				first, second = choose.choice([
					("0 .. 1", "2, 5 .. 9"), ("1, 3", "0"), ("0, 4 .. 63", "1 .. 3"),
					("2 .. 0x7f", "0x80 .. 0xff"), ("1 .. 2, 9", "59, 44")])
				step = choose.choice(["", "", " & 0x3", " & 0x7f", " + 1"])
				of   = use(choose.choice(names)) if names else scalar()
				run  = choose.choice(["", "", "[2]", f"[{number()} & 0x3]"])
				last = choose.choice(["error", "opaque", f"u8 c{field}",
				                      f"u8 c{field}[{number()} & 0x1f]"])
				size = choose.choice(["", "", f"[{number()}]"])
				# An arm of one value that is no member (26.2040).
				bare = choose.choice(["", "", "", " case 200: error;",
				                      " case 200: opaque;", " case 3: opaque;"])
				if bare[-8:] == ": opaque;" and "3" in first + second:
					bare = ""
				members.append(
					f"variant {field}{size} switch ({number()}{step}) "
					f"{{{bare} case {first}: {of} a{field}{run}; "
					f"case {second}: {scalar()} b{field}; default: {last}; }}")
			elif kind == 46:
				# A comparison of a field with a sign picks the arm (26.2091).
				asked = f"n{field} " + choose.choice(
					["< 0", ">= 0", "== -1", "!= -1", "> -3", "<= 100"])
				if choose.random() < .3:
					asked = f"{asked} && {number()} > 1"
				arm, without = choose.sample(
					[scalar(), choose.choice(["u8", "u16", "row", "none"])], 2)
				members.append(
					f"{choose.choice(['i8', 'i16', 'i32', 'i64'])} n{field};"
					f" variant v{field} switch ({asked}) {{ case 1:"
					f" {arm} a{field}; default: {without} b{field}; }}"
					f" u8 {field};")
				held.append(field)
				beside.update((ROW, " struct none { }"))
			elif kind == 47:
				# A flag is a number, and what it negates (26.2100).
				members.append(f"bit {field}a; u7 {field}b;")
				held.extend((f"{field}a", f"{field}b"))
				if choose.random() < .6:
					members.append(f"let u8 f{field} = " + choose.choice([
						f"{field}a * {number()} + !{field}a * 2",
						f"!{field}a * ({field}b >> 2)",
						f"{field}a + ({field}b == {number()})"]) + ";")
					held.append(f"f{field}")
			elif kind == 48 and held:
				# An enum's names beside a number computed (26.2102).
				left, right = number(), number()
				asked = choose.choice([
					left, f"!{left} * {right}", f"({left} > 1) * {right}",
					f"{left} & 3", f"({left} && {right}) + {left}"])
				of   = use(choose.choice(names)) if names else scalar()
				size = choose.choice(["", "", f"[{number()}]"])
				members.append(
					f"variant {field}{size} switch ({asked}) {{ "
					+ choose.choice([
						f"case kind.one, kind.nine: {of} a{field};"
						f" case kind.two: {scalar()} b{field};",
						f"case kind.one: {of} a{field}; case kind.none,"
						f" kind.two: {scalar()} b{field};"])
					+ f" default: {choose.choice(['opaque', 'u8 c' + field])}; }}")
			elif kind == 49 and names:
				# Bytes that hold a struct end it (26.898).
				struct = choose.choice(names)
				if struct not in argued:
					members.append(f"u8 {field}[{number()}] [holds = {struct}];")
				else:
					members.append(f"u8 {field}[{number()} & 3];")
			elif kind == 30:
				members.append(choose.choice([
					f"positional {{ u16 {field}a; {scalar()} {field}b; }}",
					f"tlv {field} (tag_type = u8, tag_decode = {{ kind = tag"
					f" & 7, more = tag >> 3 }}, tag_identity = kind,"
					f" value_size = switch (kind) {{ case 1: 1, case 2: more,"
					f" default: prefixed(u8) }}, );",
					*([f"indexed(offset_type = u8, count = {number()}"
					   f"{choose.choice(['', ' + 1'])}) {{"
					   f" {use(choose.choice(names))} {field}[]; }}"]
					  if names else [])]))
			elif kind in (31, 32) and held and names:
				# What the message sizes behind a run of records in an arm,
				# which no backend placed (26.1877).
				run = choose.choice(["[2]", f"[{number()}]", '[] until ";"',
				                     f"[({number()} & 1) + 1]"])
				members.append(
					f"variant {field} switch ({number()}) {{ case 1: "
					f"{use(choose.choice(names))} a{field}{run}; "
					f"default: {choose.choice(['u8', scalar()])} b{field}; }}"
					f" u8 n{field}; u8 t{field}[n{field}];")
				held.append(f"n{field}")
			elif kind == 50:
				# An arm that runs to a delimiter, which `required` took for
				# whole while it was still arriving (26.2107).
				ends = choose.choice(
					['until ";"', 'until ";"', 'until ",;"', 'before ";"',
					 'until ";" max 3', 'until ";" | end'])
				runs = choose.choice([f"u8 a{field}[] {ends}",
				                      f"u8 a{field}[] {ends}",
				                      f'decimal u16 a{field} until ";"'])
				beside_it = choose.choice(
					[scalar(), "row", use(choose.choice(names))
					 if names else "u8"])
				if choose.random() < .5:
					arms = f"case 1: {runs}; default: {beside_it} b{field};"
				else:
					arms = f"case 1: {beside_it} b{field}; default: {runs};"
				members.append(f"variant {field} switch ({number()} & 1)"
				               f" {{ {arms} }}")
				beside.add(ROW)
			elif kind == 51:
				# What a struct names, of an arm, an element and one further
				# down (26.2109).
				said = choose.choice([
					f"told a{field}; u8 {field}[a{field}.x & 3];",
					f"told a{field}[2]; u8 {field}[a{field}[{number()} & 1]"
					".of.w & 7];",
					f"variant v{field} switch ({number()} & 1) {{ case 1:"
					f" told a{field}; default: u8 b{field}; }}"
					f" u8 {field}[v{field}.a{field}.x & 3];",
					f"variant v{field} switch ({number()} & 1) {{ case 0:"
					f" u8 b{field}; default: tell a{field}; }} let u16"
					f" {field} = v{field}.a{field}.w * 2 + 1;"])
				members.append(said)
				beside.add(" struct tell { u8 g; i8 l; let i16 w = l + 1; }"
				           " struct told { u8 f; tell of;"
				           " let i32 x = of.w * f; }")
			elif names:
				struct = choose.choice(names)
				of     = use(struct)
				reads  = [read for read in fields[struct] if read != "k"]
				more   = choose.choice(["", " | end"])
				cap    = choose.choice(["", " max 4"])
				asks   = choose.choice(["== 1", "!= 0", "< 3"])
				members.append({
					11: f"{of} {field}[{number()}];",
					12: f'{of} {field}[] until ";"{more}'
					    f"{' max 6' if cap else ''};",
					13: f"{of} {field}[] while ({choose.choice(reads)} {asks})"
					    f"{cap};" if reads else f"{of} {field};",
					14: f"{of} {field} at {number()}{counted()};",
					15: f"{of} {field}[2];",
					16: f"{of} {field}[{number()}];",
				}.get(kind, f"{of} {field};"))
				if members[-1] == f"{of} {field};" and reads:
					held.append(f"{field}.{choose.choice(reads)}")
		for carried in dict.fromkeys(holding.get(name, [])):
			members.insert(choose.randrange(len(members) + 1),
			               f"{use(carried)} h{carried};")
		says: list[str] = []
		if choose.random() < .15:
			says.append("endian = little")
		if choose.random() < .2:
			# A tail that arrived in the second version (26.1792).
			says.append("version = v")
			members.insert(0, "u8 v;")
			members.append(choose.choice([
				f"{scalar()} late [since = 2];",
				f"u8 late[{number()}] [since = 2];",
				'u8 late[] until ";" [since = 2];',
				*([f"{choose.choice(names)} late[2] [since = 2];"]
				  if names else [])]))
		elif choose.random() < .3:
			of = use(choose.choice(names)) if names and choose.random() < .5 \
				else "u8"
			if choose.random() < .6:
				members.append(f"{of} rest[remaining];")
			else:
				# An arm by what is left, in a struct others hold (26.2040).
				last = choose.choice(["error", "error", "u8 tc[remaining]"])
				nine = choose.choice(["", " case 9: error;",
				                      " case 9: opaque;"]) \
					if last == "error" else ""
				members.append(
					f"variant tail switch (remaining) {{ case 0: none tn;"
					f" case 2: u16 ta; case 6: row tb;{nine}"
					f" default: {last}; }}")
				beside.update((ROW, " struct none { }"))
		about = f" [{', '.join(says)}]" if says else ""
		lines.append(f"struct {name}{about} {{ {' '.join(members)} }}")
		names.append(name)
		fields[name] = held
	return "\n".join([KINDS + "".join(sorted(beside)), *lines]) + "\n"


def _rules(text: str, choose: random.Random) -> str:
	"""`when`s over what was drawn, most of them over the elements of a run
	(26.2045): those that are rules, of six tried."""
	parsed  = parse_text(HEAD + text)
	structs = resolve(parsed, solve(parsed)).structs
	whole   = [one for name, one in structs.items() if re.fullmatch(r"s\d", name)
	           and not any(held.parameter for held in one.layout.placements)]
	drawn: list[str] = []
	for at in range(6 if whole else 0):
		struct = choose.choice(whole)
		plain  = sorted(traverse.readable_by_name(struct))
		runs   = [(traverse.local_name(struct, held), structs[held.type_name])
		          for held in struct.layout.placements
		          if held.type_name in structs and (
			          held.array_count is not None or held.size_expr is not None
			          or held.delimiters or held.repeat_while is not None)]
		asks   = choose.choice(["== 1", "!= 0", "< 3", "> 1", "== 2"])
		if runs and choose.random() < .8:
			run, element = choose.choice(runs)
			reads = sorted(traverse.readable_by_name(element))
			sizes = [traverse.local_name(element, held)
			         for held in element.layout.placements]
			path  = f"{struct.name}.{run}"
			told  = f"e.{choose.choice(reads)}" if reads \
				and choose.random() < .7 else f"size(e.{choose.choice(sizes)})" \
				if sizes else "1"
			rule  = choose.choice([
				f"any(e in {path}: {told} {asks})",
				f"!all(e in {path}: {told} {asks})",
				f"!all(e in {path}: {told} {asks})",
				f"count(e in {path}: {told} {asks}) > 1",
				f"!unique(e in {path}: {told})",
				f"!all(a, b in {path}: b{told[1:]} >= a{told[1:]})",
				f"count({path}) {asks}"])
		elif plain:
			rule = f"{struct.name}.{choose.choice(plain)} {asks}"
		else:
			continue
		more = f'when {rule} refuse r{at} "{at}";\n'
		try:
			held = parse_text(HEAD + text + "".join(drawn) + more)
			differ.generate(*described(held, resolve(held, solve(held))),
			                "python")
		except SituError:
			continue
		drawn.append(more)
	# And a number the message works out (26.2126), of a draw of its own: a
	# seed stays the schema and the messages it was.
	apart = random.Random(text)
	for _ in range(6 if whole and apart.random() < .5 else 0):
		struct  = apart.choice(whole)
		members = [traverse.local_name(struct, held)
		           for held in traverse.own_members(struct)]
		derived = [traverse.local_name(struct, held)
		           for held in traverse.own_members(struct)
		           if held.kind == "field" and held.scalar is not None
		           and held.array_count is None]
		if not derived:
			continue
		one  = f"{struct.name}.{apart.choice(members)}"
		more = (f"invariant {struct.name}.{apart.choice(derived)} == " + apart.choice([
			f"size({struct.name})", f"size({struct.name})",
			f"size({struct.name}) + 2", f"size({one})", f"count({one})",
			f"offset({one})", f"size({one}) * 2 + 1"]) + ";\n")
		try:
			held = parse_text(HEAD + text + "".join(drawn) + more)
			differ.generate(*described(held, resolve(held, solve(held))),
			                "python")
		except SituError:
			continue
		return text + "".join(drawn) + more
	return text + "".join(drawn)


def _message(choose: random.Random) -> bytes:
	return bytes(
		choose.choice((0, 0, 1, 1, 2, 3, 5, 9, 44, 59, 59, 255,
		               choose.randrange(256)))
		for _ in range(choose.randrange(0, 22)))


def messages_held(image: Image, message: bytes, index: int,
		names: list[str]) -> tuple[list[str], list[str]]:
	"""Which of struct `index`'s `when`s hold by the walker, and which it can
	judge, each by its place among `names`. One the image does not carry it
	cannot, a comparison of two byte runs for one; and one reading what is
	not there it refuses, where a backend reads zero, as no verdict turns on
	either (26.2010)."""
	view  = acquire(image, message, index)
	held: list[str]    = []
	judged: list[str]  = []
	for one in image.messages:
		if one.owner != index:
			continue
		at = str(names.index(
			_string_at(image.strings, one.name)))
		try:
			if _evaluate(view, one.code):
				held.append(at)
		except (Refused, VmError):
			continue
		judged.append(at)
	return held, judged


def _read_alike(text: str, messages: list[bytes], where: Path,
		unsaid: tuple[str, ...] = (), through: bool = False) -> int:
	"""How many verdicts six readers were asked for, all of them agreeing.
	Every question of the driver is compared among the four."""
	schema = where / "unit.situ"
	schema.write_text(HEAD + text, encoding="ascii")
	parsed = parse_text(HEAD + text)
	solved = resolve(parsed, solve(parsed))
	shapes = list(solved.structs)
	promised = described(parsed, solved)[1]
	try:
		four = fourway.build(where, schema)
	except (SituError, fourway.BuildFailed) as error:
		if "every struct this harness could compare" in str(error):
			pytest.skip("each struct takes an argument")
		if isinstance(error, SituError) and any(
				known in str(error) for known in BUILD_REFUSES):
			pytest.skip("a backend says by name why it does not read this")
		raise
	if len(four) < 4:
		pytest.skip("nothing here to ask")
	image  = image_for(schema)
	# A walker that cannot say agrees with everybody, so what the image has no
	# program for is named by whoever knows of it (26.2027).
	left   = pack(parsed, resolve(parsed, solve(parsed)))[1].unencodable
	assert {what for what, why in left.items() if why != NO_RUNS_COMPARED
	        and not (through and re.match(THROUGH_ONE, why))} == set(unsaid), \
		(text, left)
	loaded = load(image)
	walker = _build_driver(where, image, VERDICT)
	asked  = 0
	for at, message in enumerate(messages):
		said = {name: fourway.answers(command, message, where)
		        for name, command in four.items()}
		assert len(set(said.values())) == 1, (text, message.hex(), next(
			dict(zip(said, row)) for row in zip(
				*(one.splitlines() for one in said.values()))
			if len(set(row)) > 1))
		for index, struct in enumerate(shapes):
			part = said["c"].split(f"-- {struct}\n")
			if len(part) < 2:
				continue
			# What is whole is so by the same number, whatever follows it
			# (26.2107): four that agreed on too little said three numbers.
			whole = {word for line in part[1].split("\n-- ")[0].splitlines()
			         if line.startswith("required() ")
			         for word in line.split() if word[0] == "*"}
			assert len(whole) < 2, (text, message.hex(), struct, whole)
			verdict = next((
				line.split()[1]
				for line in part[1].split("\n-- ")[0].splitlines()
				if line.startswith("validate ")), None)
			if verdict is None:
				continue
			walked = {python_verdict(image, message, index)}
			if at < 4:
				walked.add(c_verdict(where, image, message, index, walker))
			asked += 1
			assert walked <= {verdict, "cannot-say"}, \
				(text, message.hex(), struct, verdict, walked)
			stated = next((
				line.split()[1:]
				for line in part[1].split("\n-- ")[0].splitlines()
				if line.startswith("messages")), None)
			if stated is not None:
				held, judged = messages_held(
					loaded, message, index,
					[one.name for one in traverse.messages(parsed, struct)])
				assert held == [one for one in stated if one in judged], \
					(text, message.hex(), struct, held, stated)
			if verdict == "0":
				# What the map promises of its size, which the readers agreed
				# to break: `row r[] until ";" max 3` was as long as it liked
				# (26.2048).
				layout = promised.structs[struct].layout
				try:
					taken = struct_extent(acquire(loaded, message, index)) * 8
				except Unplaceable:
					# The image alone does not say: an argument was handed.
					taken = layout.size_bits
				assert layout.size_bits <= taken and (
					layout.size_max_bits is None
					or taken < layout.size_max_bits + 8), \
					(text, message.hex(), struct, taken // 8)
			own = _sections(said["python"]).get(struct)
			if at >= 4 or own is None:
				continue
			for line in report.listing_of(loaded, message, index):
				local = line.split(" ")[0]
				assert own.get(local, line) == line, \
					(text, message.hex(), struct, own[local], line)
	return asked


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("what", FOUND)
def test_what_was_found_is_read_alike(what: str, tmp_path: Path) -> None:
	text, message = FOUND[what]
	choose = random.Random(1)
	assert _read_alike(text, [bytes.fromhex(message)]
	                   + [_message(choose) for _ in range(12)], tmp_path,
	                   through="parameter" in text)


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs gcc, g++ and rustc")
@pytest.mark.parametrize("seed", _seeds())
def test_a_drawn_schema_is_read_alike(seed: int, tmp_path: Path) -> None:
	choose = random.Random(seed)
	text   = _schema(choose)
	schema = tmp_path / "drawn.situ"
	schema.write_text(HEAD + text, encoding="ascii")
	try:
		analyse(schema)
	except SituError:
		pytest.skip("not a schema: most of what is drawn says so by name")
	messages = [_message(choose) for _ in range(10)]
	_read_alike(_rules(text, choose), messages, tmp_path,
	            through="parameter" in text)


#: Fields read through a struct that takes an argument: a length, an `at`, a
#: `while` and a bound. C named a reader nobody wrote, and C++ had no name for
#: the `while`'s. The walkers cannot say, a program having no way to hand a
#: view its arguments; and they counted `y`, which is elsewhere, in the extent
#: of what holds it (26.1863, 26.1864).
THROUGH_AN_ARGUMENT = """\
varint_type num { encoding = leb128; max_bits = 32; }
struct i { u8 v; num n; }
struct a { parameter u8 k [stream]; num e; u8 q[k]; i in; u8 f; }
struct s { a(k = 2) one; u8 x[one.e]; u8 z[one.in.n]; }
struct t { u8 w; a(k = w & 3) one; u16 y at one.f [min = 1]; u8 x[one.in.v]; }
struct d { parameter u8 k [stream]; a(k = k) one; u16 y at one.f; }
struct u { u8 v; d(k = 1) one; u8 z; }
struct b { parameter u8 k [stream]; i16 m; }
struct c { u8 v; b(k = 1) m; }
struct r { c m[] while (m.m == 1) max 4; u8 z; }
struct f { parameter u8 k [stream]; u8 q[k]; i16 m; }
struct g { f(k = 2) x; i16 b [max = x.m]; }
"""

#: Struct, message, and lines worked out by hand.
SAID_THROUGH = (
	("s", "01aabb00020709080a", ("one ok=1 extent=6", "x len=1 first=9",
	                             "z len=2 first=8", "validate 0")),
	("t", "00000100000001",     ("x len=1 first=0", "validate 2")),
	("u", "0101aa0000000a",     ("one ok=1 extent=5", "z 10", "validate 0")),
	("r", "00000100000205",     ("z 5", "validate 0")),
	("g", "aabb00050005",       ("b 5", "validate 0")),
	("g", "aabb00050006",       ("b 6", "validate 2")),
)


@pytest.mark.skipif(shutil.which("cc") is None, reason="needs a C compiler")
def test_a_field_is_read_through_a_struct_with_an_argument(
		tmp_path: Path) -> None:
	messages = [bytes.fromhex(told) for _name, told, _lines in SAID_THROUGH]
	short    = [whole[:-1] for whole in messages]
	# No program of an image reads through a struct it hands a value to.
	_read_alike(THROUGH_AN_ARGUMENT, [*messages, *short], tmp_path,
	            unsaid=("s.z", "t.x"))
	schema = tmp_path / "told.situ"
	schema.write_text(HEAD + THROUGH_AN_ARGUMENT, encoding="ascii")
	apart = tmp_path / "told"
	apart.mkdir()
	four  = fourway.build(apart, schema)
	assert four
	for (name, _told, lines), message in zip(SAID_THROUGH, messages):
		for language, command in four.items():
			said = fourway.answers(command, message, apart)
			mine = said.split(f"-- {name}\n")[1].split("\n-- ")[0].split("\n")
			assert set(lines) <= set(mine), (language, name, mine)


def test_enough_is_drawn_that_is_a_schema() -> None:
	"""A generator whose schemas are all refused asks nothing and passes."""
	taken = 0
	for seed in range(40):
		try:
			parsed = parse_text(HEAD + _schema(random.Random(seed)))
			resolve(parsed, solve(parsed))
			taken += 1
		except SituError:
			pass
	assert taken >= 12, taken


@pytest.mark.skipif(shutil.which("cc") is None, reason="needs a C compiler")
def test_the_build_says_what_validate_does_not_look_into(
		tmp_path: Path) -> None:
	"""An element whose codec states no length: `validate` answers OK over a
	run of them it has not read, and the build has to say so. And `--out`
	naming a file is a sentence, not a traceback."""
	schema = tmp_path / "apart.situ"
	schema.write_text(
		"target buffer;\nendian big;\n"
		"codec apart { expansion = ratio_bounded(2, 1); }\n"
		'impl apart extern "my_apart";\n'
		"struct e { u8 n; coded body(apart) { u8 q[n]; } }\n"
		"struct s { u8 n; e items[n]; }\n")

	def build(out: Path) -> "subprocess.CompletedProcess[str]":
		return subprocess.run(
			[sys.executable, str(ROOT / "bin/situc"), "build", "--target", "c",
			 str(schema), "--out", str(out)], capture_output=True, text=True)

	said = build(tmp_path / "out")
	assert said.returncode == 0 \
		and "`validate` does not look into `s.items`" in said.stderr
	said = build(schema)
	assert said.returncode == 1 and "Traceback" not in said.stderr \
		and "File exists" in said.stderr, said.stderr

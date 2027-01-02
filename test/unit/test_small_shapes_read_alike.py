"""Shapes too small for the corpus, each of which split the readers once: the
four backends and both walkers over the same messages, cut short and whole.
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fourway						# noqa: E402
from situc.codegen.python.emit import generate	# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.pack import pack				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import resolve			# noqa: E402
from test_a_message_older_than_a_run import _sections	# noqa: E402
from test_walker_c import (COMPILER, VERDICT, _build_driver, c_verdict,	# noqa: E402
                           python_verdict)
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402

HEAD = "target buffer;\nendian big;\nbit_order msb_first;\n"

#: Each schema; what it once split; and what must be said of one message.
SHAPES: dict[str, tuple[str, str, str, tuple[str, ...]]] = {
	# None of the four built it, for the same (26.2110).
	"an arm to a delimiter at a stated place, and two lengths": (
		"struct s { u8 t; variant m switch (t & 1) { case 1: u8 a[] until "
		"\";\"; default: decimal u8 b until \",\"; } u8 n; u8 d[n & 3]; "
		"u8 k; u8 e[k & 3]; u8 z; }",
		"s", "01" "41423b" "01" "07" "02" "0505" "09",
		("d len=1 first=7", "e len=2 first=5", "z 9")),
	# C++ and Rust called a measure of it that is not there (26.2110).
	"an arm to a delimiter beside one that is a struct": (
		"struct i { u8 n; u8 d[n]; u8 e[] until \",\"; } struct s { i m; "
		"variant v switch (m.n & 1) { case 1: decimal u16 a until \";\"; "
		"default: i b; } i r[2]; u8 z; }",
		"s", "01002c" "31323b" "002c" "002c" "09", ("z 9",)),
	# What an arm's struct names was a member it does not have (26.2109).
	"a named value of an arm": (
		"struct g { u8 k; u8 l; let u8 w = l + 1; } struct s { u8 t; variant v"
		" switch (t & 1) { case 1: g a; default: u8 b; } u8 d[v.a.w]; u8 z; }",
		"s", "01" "0501" "0707" "09", ("d len=2 first=7", "z 9")),
	"a named value of an arm not chosen": (
		"struct g { u8 k; u8 l; let u8 w = l + 1; } struct s { u8 t; variant v"
		" switch (t & 1) { case 1: g a; default: u8 b; } u8 d[v.a.w]; u8 z; }",
		"s", "00" "07" "09", ("d len=0 first=-1", "z 9")),
	"a named value over one, two structs down": (
		"struct g { u8 k; u8 l; let u8 w = l + 1; } struct b { g m; "
		"let u8 y = m.w + 1; } struct s { b n; g r[2]; u8 d[n.y]; "
		"u8 e[r[1].w]; u8 z; }",
		"s", "0501" "0000" "0000" "070707" "08" "09",
		("d len=3 first=7", "e len=1 first=8", "z 9")),
	# Whole at its first byte past the head, in all four (26.2107).
	"a run to a delimiter in an arm": (
		"struct l { u8 v; u8 d[] until \";\"; } struct s { u8 a; u8 b; "
		"variant m switch (a) { case 0: l x; default: u8 d[] until \";\"; } }",
		"s", "01032c2c3b", ("required() 2 3 3 4 5 *5",)),
	# Whole at three bytes of five, its arm read before it was here (26.2107).
	"an arm behind a length": (
		"struct l { u8 v; u8 d[] until \";\"; } struct s { u8 a; u8 p[a & 1]; "
		"u8 b; variant m switch (a) { case 0: l x; default: u8 d[b]; } }",
		"s", "00032c2c3b", ("required() 2 2 3 4 5 *5",)),
	# No C or C++ compiled it, and Python raised (26.2106).
	"a stated length that holds a struct": (
		"struct i { u8 n; u8 d[n]; } struct f { u8 a; u8 b; } "
		"struct s { u8 h; u8 p[h & 3]; u8 m[3] [holds = i]; "
		"u8 k[2] [holds = f]; u8 z; }",
		"s", "0109024142070805", ("z 5",)),
	# Its records were owed once the bytes before them had come (26.1796).
	"records counted ahead": (
		"struct row { u8 a; u16 b; } struct s { u8 n; u8 b[n]; row rows[n]; }"
		" struct t { s one; u8 z; }",
		"s", "02", ("required() 1 9",)),
	# The walkers counted two elements where one was here (26.1797).
	"a fixed run in an arm": (
		"struct s { u8 k; variant v switch (k) { case 1: u16 f[2]; "
		"case 2: f32 g[2]; case 3: u32 h[1]; default: u8 z; } }",
		"s", "01000102", ("v_f ok=1 count=1 [0]=1",)),
	# C called a length of the outer struct nobody emits (26.1798).
	"digits counted in a nested struct": (
		"struct pd { u8 n; decimal u32 d[n] [minimal]; }"
		" struct s { pd one; u8 after; } struct deep { u8 k; s two; u8 x[k]; }"
		" struct pe { u8 n [max = 3]; u8 m; hex u16 d[n * 2 + 1]; }"
		" struct sums { u8 z; pe one; u8 after; }"
		" struct pa { parameter u8 by [stream]; decimal u32 d[by] [minimal]; }"
		" struct told { u8 n; pa(by = n) one; u8 after; }",
		"s", "0231320907", ("after 9",)),
	# C asked a struct that takes arguments for a view without them
	# (26.1799).
	"a tag below an argument": (
		"struct ck { authenticated w { u8 l [max = 5]; u8 b[l]; u16 c; }"
		" checksum u8 t[2] covers(w); }"
		" struct i { parameter u8 by [stream]; u8 e[by]; ck d; }"
		" struct j { parameter u8 to [stream]; u8 f; i(by = to) g; }"
		" struct s { u8 v; i(by = v) one; u8 z; }"
		" struct r { u8 v; j(to = v) one; u8 z; }"
		# One whose view asks nothing of the argument is handed nothing.
		" struct k { parameter u8 by [stream]; ck d; u8 e[by]; }"
		" struct ahead { u8 v; u8 b[v]; k(by = v) one; u8 z; }",
		"r", "01000001ff0000aabb07", ()),
	# C asserted: the digits stand behind a run of their own struct
	# (26.1844).
	"a number in digits behind a run, in a nested struct": (
		"struct i { u8 n; u8 b[n]; u8 c; decimal u16 d[c]; }"
		" struct e { u8 c; u8 b[] until \";\"; decimal u16 d[c]; }"
		" struct s { u8 a; i one; u8 z; }"
		" struct t { e one; i two; u8 z; }",
		"s", "09017702313207", ("z 7",)),
	# Rust's `required` made the struct to read its version from without the
	# argument, and did not compile, in 1.22 too (26.1857).
	"a version's tail in a struct with a parameter": (
		"struct i [version = v]"
		" { u8 v; parameter u8 k [stream]; u16 m; u8 late [since = 2]; }"
		" struct s { i(k = 3) one; u8 z; }",
		"s", "0100020700", ("one ok=1 extent=3", "z 7", "validate 0")),
	# Of a run of an enum or of floats nothing was asked, and of another run
	# its first value: 65535 is no name of `wide`, which Rust's getter says
	# `None` of and handed out nowhere (26.1856).
	"the last value of a run": (
		"enum wide : u16 { low = 1, high = 0x0102 }"
		" struct s { u8 n; wide w[n]; f32 f[2]; wide x[2]; i16 y[n]; bcd4 c[2]; }"
		" struct t { u8 n; }",
		"s", "02" "0001ffff" "3f80000040000000" "00010102" "0001fffe" "00120034",
		("w[last] 65535", "f[last] 1073741824", "x[last] 258", "y[last] -2",
		 "c[last] 34", "validate 2")),
	# With a run of records beside it, an arm ending at a mark that had not
	# come was whole in C, C++ and Rust (26.1790).
	"an arm to a mark beside a run of records": (
		"struct row { u8 a; u16 b; }"
		' struct m { u8 name[] until ":"; u8 value[] until ";"; }'
		" struct s { u8 k; u8 n; variant h switch (k)"
		" { case 1: row rows[n]; case 2: m one; default: error; } }",
		"s", "020341424344", ("required() 2 2 3 4 5 6 7",)),
	# C read no entry of a table counted by a number, C++ did not build, and
	# none but C placed what follows it (26.1862).
	"an offset table of a stated count": (
		"struct r { u8 a; u8 b [max = 9]; } struct s { indexed(offset_type"
		" = u8, count = 2) { r m[]; } u8 z; }",
		"s", "02040a0b0c0d", ("validate 2", "z 10")),
	"an offset table counted by arithmetic": (
		"struct r { u8 a; u8 b [max = 9]; } struct h { u8 a; u8 n; }"
		" struct s { u8 n; indexed(offset_type = u8, count = n + 1) { r m[]; }"
		" } struct t { u8 l; u8 q[l]; h head; indexed(offset_type = u8,"
		" count = head.n * 2) { r m[]; } }",
		"s", "010202030a", ("validate 2",)),
	# What follows the run was placed as though each were one byte, and a
	# frame cut inside it was valid (26.1866).
	"varints counted by arithmetic": (
		"varint_type num { encoding = leb128; max_bits = 32; }"
		" struct s { u8 n; num a[n & 3]; u24 m; }"
		" struct t { s one; u8 z; } struct lt { u8 k; let u8 n = k & 3;"
		" num a[n]; u8 z; }",
		"s", "0301ff00ff2c09", ("validate 1",)),
	# The struct's own `t` was compared, and without one there was no bound
	# to be had (26.1864).
	"a bound that names a nested struct's field": (
		"varint_type num { encoding = leb128; max_bits = 32; }"
		" struct h { u8 t; u16 m; }"
		" struct g { u8 n; u8 q[n]; u16 m; num e; }"
		" struct s { h one; u8 t; u16 b [max = one.t]; u8 c [max = s.t]; }"
		" struct d { g one; u16 b [max = one.m, min = one.e]; }"
		" struct e { s x; u16 b [max = x.one.m + 1]; }",
		"s", "05000009000705", ("validate 2",)),
	# No backend had a reader for a varint in a bound, and a `[since]` field's
	# was one that takes an out-parameter (26.1860).
	"a bound that names a varint": (
		"varint_type num { encoding = leb128; max_bits = 32; }"
		" struct s { u8 k; u8 r[k]; num n; num b [max = n];"
		" u16 c [min = n - 1]; u8 z; }",
		"s", "0105050300040a", ("validate 0", "z 10")),
	"a bound that names a field a version brings": (
		"struct s [version = v] { u8 v; u8 n [since = 2];"
		" u8 b [since = 2, max = n]; u8 c [since = 3, min = n]; }"
		" struct t { s one; u8 z; }",
		"s", "03050403", ("validate 2",)),
	# The image named `one`'s region where `x` is sized by the field `m`
	# (26.1859).
	"a field with the name of a held struct's region": (
		"struct i { u8 n; authenticated m { u8 a; u8 b[n]; } tag u8[2]"
		" covers(m); } struct s { i one; u8 m; u8 x[m]; u8 z; }",
		"s", "01aabbccdd0201020903", ("validate 0", "z 9")),
	# The C walker wanted a byte of the frame for the parameter itself
	# (26.1858).
	"a parameter behind a member that ends the frame": (
		'struct i { u8 a[] until ";" | end; parameter u8 k [stream];'
		' u8 b[] until ","; } struct s { i(k = 3) one; u8 z; }'
		' struct j { u8 n; u8 a[n]; parameter u8 k [stream]; }'
		' struct t { j(k = 3) one; }',
		"t", "020102", ("validate 0",)),
	# The inner struct's own late field kept the outer's from being asked its
	# version, and the outer was a byte longer in every message (26.1855).
	"a version's tail behind a struct with one": (
		"struct i [version = v] { u8 v; u8 deep [since = 2]; }"
		" struct o [version = v] { u8 v; i one; u8 late [since = 2]; }"
		" struct r [version = v] { u8 v; i many[2]; u16 late [since = 3]; }"
		" struct s { o one; u8 z; } struct t { r one; u8 z; }",
		"s", "010107", ("one ok=1 extent=2", "z 7", "validate 0")),
	# C owed 2^31 and nine bytes of it where the others, and C of a `u8` run,
	# owe all 32 bits hold (26.1835).
	"an opaque run longer than 32 bits": (
		"struct s { u64 n; opaque b[n]; u8 z; } struct t { u8 n; opaque b[n]; }",
		"s", "0000000100000000aa",
		("required() 9 9 9 9 9 9 9 9 4294967295 4294967295",)),
	# C's check handed the element and the argument to the getter in each
	# other's place, and read element `k` of `i` (26.1854).
	"a run of an enum counted by an argument": (
		"enum wide : u16 { low = 1, high = 0x0102 }"
		" struct i { parameter u8 k [stream]; wide w[k]; }"
		" struct j { parameter u8 k [stream]; bcd1 d[k * 2]; }"
		" struct s { i(k = 3) one; u8 z; } struct t { j(k = 3) one; u8 z; }"
		" struct u { u8 n; u8 z; }",
		"s", "00010102000907", ("validate 2",)),
	# C had no `m1_value` where the place is an argument's (26.1852).
	"a number placed by an argument": (
		"struct s0 { parameter u8 k [stream]; u8 a; u16 m1 at k [min = 1]; }"
		" struct s1 { s0(k = 3) m0; } struct s2 { u8 n; s0(k = 2) m0[2]; }",
		"s1", "0101020304", ("validate 0",)),
	# C++, Rust and Python named a reader nobody wrote, C one behind a
	# variable member, and Python's took the struct `one` for a view
	# (26.1844).
	"a length in digits a field counts, in a nested struct": (
		"struct one { u8 k; decimal u16 d[k]; }"
		" struct mid { u8 a; u8 b[a]; one o; }"
		" struct r { mid m; u8 x[m.o.d]; u8 z; }"
		" struct plain { one o; u8 x[o.d]; u8 z; }"
		" struct behind { u8 q; u8 w[q]; one o; u8 x[o.d]; u8 z; }"
		" struct handed { parameter u8 by [stream]; decimal u16 d[by]; }"
		" struct told { u8 n; handed(by = n) o; u8 x[o.d]; u8 z; }"
		" struct ended { u8 k; decimal u16 d[] until \"A\"; }"
		" struct far { u8 a; u8 b[a]; ended o; }"
		" struct s { far m; u8 x[m.o.d]; u8 z; }",
		"r", "0109023032aabb07", ("x len=2 first=170", "z 7")),
	# C and Python read an element of -56 as 200, which no member is, and
	# Rust did not compile (26.1845).
	"a run of a signed enum": (
		"enum e : i8 { low = -56, none = 0, one = 1 }"
		" struct r { u8 n; e x[n]; e y[2]; variant v switch (n) {"
		" case 1: e a[2]; case 2: e b[n]; case 3: e c; default: u8 g; } u8 z; }"
		" struct s { u8 n; e x[remaining]; }",
		"r", "01c801c8010007", ("x len=1 first=200", "validate 0")),
	# Both walkers declined a struct with either (26.1845).
	"a run of ones, and an arm's bound over a field": (
		"struct r { u8 n; reserved u8[n] [must_be_one]; variant v switch (n) {"
		" case 1: u8 x [max = n]; case 2: decimal u16 y[2] [min = n];"
		" case 3: reserved u8[n] [must_be_one]; default: i16 q [must_eq = n]; }"
		" u8 z; }"
		" struct s { u8 n; u8 k; variant v switch (k) { case 0: u8 x [max = n];"
		" case 1: i16 q [min = n * 40]; case 2: decimal u16 y[2] [max = n * 5];"
		" default: f32 f [min = n]; } u8 z; }",
		"r", "01ff0107", ("validate 0",)),
	# A type named by a word of the language, or of the generated code itself,
	# and members named as Python's view names its own (26.1846).
	"names the generated code has": (
		"enum break : u8 { red = 1, green = 2 }"
		" enum bytearray : u8 { one = 1 } enum as_enum : u8 { two = 2 }"
		" struct case { u8 _at; u8 body[_at]; decimal u8 d[2]; }"
		" struct check_fast { u8 _len; case in1; break e; u8 x[in1._at]; }"
		" struct e_kept { u8 _read; check_fast in2; bytearray b; as_enum a; }"
		" struct s { u8 const_cast; e_kept m; case rows[const_cast];"
		" u8 _msg; variant v switch (_msg) { case 1: case c; case 2: break k;"
		" default: u8 g; } u8 z; }",
		"s", "01010101aa303101cc010201aa31320101bb313207", ("z 7",)),
	# At the message's end an extent is 0, and the four handed out a `node` of
	# no bytes there (26.1868).
	"a struct of no one size placed past the end": (
		"struct s { u8 k; node one at 1; }"
		" struct node [depth = 8] { u8 n; node of[n]; }"
		" struct t { u8 k; node one at k; }",
		"s", "00", ("one ok=0 extent=0", "validate 1")),
	# `size(s)` over a run in an arm stopped the compiler (26.1869).
	"a run in an arm of a struct that fills its frame": (
		"struct lv { u8 n; u8 b[n]; }"
		" struct s [fills_frame] { u8 k; variant v switch (k) {"
		" case 1: lv x[2]; case 2: lv y[remaining]; default: u8 z; } }"
		" struct t [fills_frame] { u8 k; variant v switch (k) {"
		" case 1: lv x[2]; default: u8 z; } u8 last; }"
		' when size(t.v) > 5 refuse t_long "t is long";',
		"s", "01016102000007", ("k 1", "validate 2")),
	# A record that ends in its frame, cut inside its fixed bytes: C and C++
	# counted none (26.1871).
	"a cut record that takes the rest": (
		"varint_type len { encoding = websocket; max_bits = 64; } struct none {}"
		" struct f { u8 k; bit m; len n; variant v switch (m) {"
		" case 1: u32 key; default: none z; } u8 rest[remaining]; }"
		" struct s { f of[remaining]; } struct t { u8 a; f one; }",
		"s", "81", ("of count=1", "validate 1")),
	# C compiled neither of these: a getter of a run's one value, which no
	# run has (26.1872), and a struct's argument passed twice (26.1873).
	"two structs of one name, one with a run": (
		"varint_type num { encoding = leb128; max_bits = 32; }"
		" struct a { num m; u8 b[m]; } struct s { a one; u8 x[one.m]; }"
		" struct c { u8 n; u8 m[n]; } struct t { c one; }",
		"s", "02aabb0506", ("x len=2 first=5", "validate 0")),
	"a bound by a varint under an argument": (
		"varint_type num { encoding = leb128; max_bits = 32; }"
		" struct a { parameter u8 k [stream]; u8 q[k]; num m;"
		" u8 d [max = m]; u8 z; } struct s { u8 n; a(k = n) one; }",
		"s", "01aa050407", ("one ok=1 extent=4", "validate 0")),
	# No image carried `k = one.m` behind a run, and the Python walker's
	# listing raised (26.1874).
	"an argument read through a struct with one": (
		"struct a { parameter u8 k [stream]; u8 m; u8 q[k]; }"
		" struct b { parameter u8 k [stream]; u8 x[k]; u8 y; }"
		" struct s { u8 n; u8 o[n]; a(k = n) one; b(k = one.m) two; u8 z; }",
		"s", "02aabb01ccdd090706", ("two ok=1 extent=2", "z 6", "validate 0")),
	# Held to 2^31 - 1 before it was divided (26.1875).
	"a remainder of a number past 2^31": (
		"struct s { u32 n; u8 x[n % 3]; u8 y; }"
		" struct t { u32 n; u8 x[n / 0x20000000]; u8 y; }",
		"s", "800000010102", ("x len=0 first=-1", "y 1", "validate 0")),
	"a remainder of a number past 2^63": (
		"struct s { u64 n; u8 x[(8 - n % 8) % 8]; u8 y; }"
		" struct t { u64 n; u8 x[n >> 62]; u8 y; }"
		" struct a { u32 q; } struct u { a h; u8 x[h.q & 3]; u8 y; }",
		"s", "fffffffffffffffb010203040506",
		("x len=5 first=1", "y 6", "validate 0")),
	# A value of a nested struct was not in scope for a size, and was a
	# traceback in a placement (26.1880). `w` is 258, held to a byte.
	"a size by a nested struct's value": (
		"struct a { u8 k; let u8 m = k & 3; let u8 w = k * 86; }"
		" struct g { a h; } struct e { u8 q; }"
		" struct s { g i; u8 x[i.h.m]; u8 y[i.h.w]; u8 z; }"
		" struct t { a h; e r[h.m]; u8 z; }",
		"s", "03a1a2a3b1b207",
		("x len=3 first=161", "y len=2 first=177", "z 7", "validate 0")),
	# C asked the region `s.m1.m2` for a value, `a.m1.m2` being a number that a
	# size reads, and did not compile (26.1881).
	# A variant switched on a field and nothing else (26.1882).
	"a switch on some bits of a field": (
		"struct s { u8 k; variant v switch ((k >> 2) & 3) {"
		" case 1: u8 q; case 2: u32 w; default: u16 r; } u8 z; }",
		"s", "f5aa07", ("v_q ok=1 value=170", "z 7", "validate 0")),
	"a switch on a named value, and no arm for it": (
		"struct s { u8 k; let u8 m = k & 7; variant v switch (m) {"
		" case 1: u8 q; case 2: u32 w; default: error; } u8 z; }",
		"s", "0a0102030407", ("v_w ok=1 value=16909060", "z 7", "validate 0")),
	"a switch on arithmetic behind a run": (
		"struct h { u8 n; u8 o; } struct s { h a; u8 p[a.n];"
		" variant v switch (a.n + a.o) { case 3: u8 b[a.n]; case 4: h c;"
		" default: u16 r; } u8 z; }",
		"s", "0201aabbccdd07", ("v_b ok=1 len=2", "z 7", "validate 0")),
	"a switch on a comparison": (
		"struct s { u8 a; u8 b; variant v switch (a + 1 > b) {"
		" case 1: u8 q; default: u16 r; } u8 z; }",
		"s", "0505aa07", ("v_q ok=1 value=170", "z 7", "validate 0")),
	"a switch on a quotient, and on a shift": (
		"struct s { u8 a; u4 b; u4 c; variant v switch (a / (b + 1)) {"
		" case 5: u8 q; default: u16 r; } variant w switch (1 << c) {"
		" case 1: u8 x; default: u16 y; } u8 z; }",
		"s", "0500aabb07", ("v_q ok=1 value=170", "w_x ok=1 value=187",
		                    "z 7", "validate 0")),
	"a switch on what binds looser than its comparison": (
		"struct s { u4 a; u4 b; variant v switch (a << 1 | b & 1) {"
		" case 1: u8 q; case 2: u16 r; default: u8 o; }"
		" variant w switch (a > 1 && !(b == 2)) { case 1: u8 x;"
		" default: u16 y; } u8 z; }",
		"s", "20aabb07", ("v_o ok=1 value=170", "w_x ok=1 value=187", "z 7",
		                  "validate 0")),
	"a region whose path is a number elsewhere": (
		"struct h [version = v] { u8 v; u8 m2; u8 late[m2] [since = 2]; }"
		" struct a { h m1; authenticated m2 { u8 b; u8 c[m1.m2]; }"
		" tag u8 t[2] covers(m2); } struct s { a m1; u8 rest[remaining]; }",
		"s", "0102aab1b2c1c2dd", ("rest len=1 first=221", "validate 0")),
	"a quotient of a field a struct with an argument holds": (
		"struct r { parameter u8 k [stream]; u8 w; u8 zz[k]; u8 n; }"
		" struct s { r(k = 2) a; r(k = a.n >> 1) b; u8 c[a.n / 2]; u8 z; }",
		"s", "0102030405aa06bbccddee", ("z 238", "validate 0")),
	"a varint in a placed struct, one struct down": (
		"varint_type num { encoding = leb128; max_bits = 32; }"
		" struct b { u8 a; num m; u8 n; } struct a { u8 k; b held at k; }"
		" struct s { a h; u8 z; }",
		"s", "01aa0307", ("z 170", "validate 0")),
	# One element of a run, in a size, a count, a place and an argument
	# (26.1895): here, one past the run, and far past it.
	"a size and a place read from an element": (
		"struct entry { u32 offset; u32 length; }"
		" struct s { u8 which; u8 n; entry table[n]; u16 lens[4];"
		" u8 a[lens[which]]; u8 b[table[which].length]"
		" at table[which].offset; u8 c[lens[2]]; }",
		"s", "0001" "0000000200000003" "0002000000010009" "a1a2" "c1",
		("a len=2 first=161", "b ok=1 len=3 first=0", "c len=1 first=193",
		 "validate 0")),
	"an element of a run behind a run, little first": (
		"endian little; struct pt { i8 a; u3 hi; u5 lo; }"
		" struct inner { u8 k; pt p; } struct entry { u8 at; u16 length; }"
		" struct s { u8 which; u8 n; u8 pad[n & 1]; entry table[n];"
		" u16 lens[2]; inner ins[2]; u8 d[max(ins[1].p.a, 0)];"
		" u8 e[ins[which - 1].p.lo * 2]; u8 b[table[lens[0]].length];"
		" u8 z at table[which].at; }",
		"s", "0101" "00" "030200" "00000000" "010202" "010304" "d1d2d3"
		"e1e2e3e4" "b1b2",
		("d len=3 first=209", "e len=4 first=225", "b len=2 first=177",
		 "z_value ok=1 value=1", "validate 0")),
	"an element that counts, and one handed on": (
		"struct row { u8 a; u16 b; } struct rec { u8 n; u8 m; }"
		" struct i { parameter u8 k [stream]; u8 q[k]; }"
		" struct s { u8 n; u8 k; rec recs[n]; row rows[recs[k].n];"
		" i(k = recs[k].m) one; variant v[recs[n - 1].m] switch (k)"
		" { case 0: u8 x[remaining]; default: opaque; } u8 z; }",
		"s", "0100" "0102" "010002" "a1a2" "b1b2" "07",
		("one ok=1 extent=2", "z 7", "validate 0")),
	"elements of every width, signed and by bits": (
		"struct e { i24 a; u64 b; i64 c; i5 d; u3 g; u8 f; }"
		" struct s { u8 k; e t[2]; u8 x[t[k].b]; u8 y[max(t[1].c, 0)];"
		" u8 z[max(t[k].d, 0)]; u8 w[t[1].f & 3]; u8 v[max(t[k].a, 0)];"
		" u8 end; }",
		"s", "00" "000001" "0000000000000001" "0000000000000000" "f801"
		"000001" "0000000000000001" "ffffffffffffffff" "0002"
		"01020304050607",
		("x len=1 first=1", "w len=2 first=2", "v len=1 first=4", "end 5",
		 "validate 0")),
	"elements of 64 bits worked out": (
		"struct e { u64 a; u32 b; } struct s { u8 k; u64 w[2]; e t[2];"
		" u8 lens[2]; u8 x[t[k].a % 3]; u8 y[w[1] >> 62];"
		" u8 z[(w[k] & 7) + (t[1].b | 1) % 4]; u8 v[lens[w[0] % 2]];"
		" u8 end; }",
		"s", "00" "fffffffffffffffa" "8000000000000000"
		"fffffffffffffffa" "ffffffff" "0000000000000001" "80000002"
		"0102" "0a" "0b0c" "0d0e0f1011" "12" "13",
		("x len=1 first=10", "y len=2 first=11", "z len=5 first=13",
		 "v len=1 first=18", "end 19", "validate 0")),
	"an element whose index is worked out from another": (
		"struct e { u32 a; u8 b; } struct s { u8 k; e t[3];"
		" u16 x[(t[k >> 1].b & 3) + t[t[0].b].b % 3];"
		" u8 y[t[0].a / max(t[1].b, 1)]; u8 z; }",
		"s", "03" "0000000401" "0000000102" "0000000202"
		"0001000200030004" "01020304" "07", ("validate 0",)),
	"an element of a run an element counts": (
		"struct e { u8 a; u8 b; } struct s { u8 n; u8 pad[n]; e t[n];"
		" e r[t[0].a]; opaque o[t[r[0].b].b]; u8 q[t[n - 1].b] at t[0].b + 1;"
		" u8 rest[remaining]; } struct w { u8 a; s one; }",
		"s", "01" "ff" "0102" "0100" "aabb" "cc", ("validate 0",)),
	# A member of an arm, by its variant (26.1896).
	"an arm's length, its flag set": (
		"struct nil { } struct s { u8 flags; variant opt switch (flags & 1)"
		" { case 1: u16 len; default: nil none; } u8 body[opt.len]; u8 z; }",
		"s", "01" "0002" "b1b2" "07",
		("body len=2 first=177", "z 7", "validate 0")),
	"an arm's length, its flag clear": (
		"struct nil { } struct s { u8 flags; variant opt switch (flags & 1)"
		" { case 1: u16 len; default: nil none; } u8 body[opt.len]; u8 z; }",
		"s", "02" "07", ("body len=0 first=-1", "z 7", "validate 0")),
	"an arm's bits, in a variant that says its size": (
		"struct few { u8 len; } struct head { u8 a; u16 len; u4 hi; u4 lo; }"
		" struct s { u8 k; u8 n; variant v[n] switch (k) { case 1: head h;"
		" case 2: few b; default: opaque; } u8 y[v.h.lo + v.b.len];"
		" u8 z at v.h.len; }",
		"s", "01" "05" "11" "0001" "23" "ee" "b1b2b3",
		("y len=3 first=177", "z_value ok=1 value=5", "validate 0")),
	# Three bytes of the four `head` takes: no arm the variant holds.
	"an arm longer than its variant says": (
		"struct few { u8 len; } struct head { u8 a; u16 len; u4 hi; u4 lo; }"
		" struct s { u8 k; u8 n; variant v[n] switch (k) { case 1: head h;"
		" case 2: few b; default: opaque; } u8 y[v.h.lo + v.b.len]; }",
		"s", "02" "00" "02" "b1b2", ("y len=0 first=-1",)),
	"an arm behind a run, signed, an enum and the default": (
		"enum e : u8 { a = 0, b = 2 } struct i { parameter u8 k [stream];"
		" u8 q[k]; } struct s { u8 n; u8 pad[n]; variant v switch (n)"
		" { case 0: i8 a; case 1: e kind; default: u32 wide; }"
		" u8 b[max(v.a, 0)]; i(k = v.kind) one;"
		" u8 w[(v.wide & 3) + v.wide % 5]; u8 z; }",
		"s", "02" "ffff" "00000006" "d1d2d3" "07",
		("b len=0 first=-1", "one ok=1 extent=0", "w len=3 first=209", "z 7",
		 "validate 0")),
	"an arm that sizes the next variant's": (
		"endian little; struct pt { u3 hi; u5 lo; u16 w; }"
		" struct inr { u8 k; pt p; } struct s { u8 k; variant v switch (k)"
		" { case 7: inr one; default: u16 m; } variant u switch (k > 5)"
		" { case 1: u8 x; default: u16 y; } u8 a[v.one.p.lo + v.one.p.w];"
		" u8 b[u.x + (v.m & 1)]; u8 rest[remaining]; }",
		"s", "01" "0300" "0000" "b1" "c1",
		("a len=0 first=-1", "b len=1 first=177", "validate 0")),
	"an arm's 64 bits by a discriminant of 64": (
		"struct nil { } struct s { u64 k; variant v switch (k)"
		" { case 0x7fffffffffffffff: u64 x; case 1: i64 y; default: nil no; }"
		" u8 b[v.x & 7]; u8 c[max(v.y, 0)]; u8 z; }",
		"s", "7fffffffffffffff" "0000000000000002" "b1b2" "07",
		("b len=2 first=177", "c len=0 first=-1", "z 7", "validate 0")),
	"an arm chosen by a nested struct's field, in a run's element": (
		"struct nil { } struct h { u8 a; u4 b; u4 c; } struct inr { h hd;"
		" variant v switch (hd.c) { case 1: h o; default: nil no; }"
		" h rest[v.o.a]; } struct s { u8 c; inr many[c]; u8 z; }",
		"s", "02" "0011" "0123" "aabb" "0002" "07", ("z 7", "validate 0")),
	# A constant is its number, not a member held to 2^31 - 1 (26.1918).
	"a size by named constants": (
		"const TOP = 0xC0000000; const SH = 30; const FIVE = 5;"
		" enum by : u8 { three = 3, } struct s { u32 w; u8 a[(w & TOP) >> SH];"
		" u8 b[w / TOP]; u8 c[w % by.three]; u8 d[w % FIVE]; u8 z; }",
		"s", "c0000001" "010203040506070809",
		("a len=3 first=1", "b len=1 first=4", "c len=1 first=5",
		 "d len=3 first=6", "z 9", "validate 0")),
	# An arm longer than its variant has no accessor's yes (26.1929).
	"a counted arm longer than its variant": (
		"struct s { u8 v; u8 n [min = 1]; variant b[2] switch (v)"
		" { case 0: u8 c[n]; case 1: u16 r[n]; default: u8 z[2]; } u8 e; }",
		"s", "000a" "0220" "0504",
		("b_c ok=0 len=0", "b_r ok=0 count=0 [0]=0", "e 5", "validate 1")),
	"a counted arm as long as its variant": (
		"struct s { u8 v; u8 n [min = 1]; variant b[2] switch (v)"
		" { case 0: u8 c[n]; case 1: u16 r[n]; default: u8 z[2]; } u8 e; }",
		"s", "0101" "0022" "ff99",
		("b_c ok=0 len=0", "b_r ok=1 count=1 [0]=34", "e 255", "validate 0")),
	# The C walker handed 2^63 - 1 on for any argument past it (26.1931).
	"an argument past 2^63, compared in a run": (
		"struct e { u64 v; } struct seg { parameter u64 n; u8 c; e es[c]; }"
		" struct s { u64 k; seg(n = k) g; u8 z; }"
		' when any(e in seg.es: e.v > seg.n) refuse one "past the bound";',
		"s", "fffffffffffffff1" "01" "fffffffffffffff1" "07",
		("z 7", "validate 0")),
	"an argument past 2^63, exceeded in a run": (
		"struct e { u64 v; } struct seg { parameter u64 n; u8 c; e es[c]; }"
		" struct s { u64 k; seg(n = k) g; u8 z; }"
		' when any(e in seg.es: e.v > seg.n) refuse one "past the bound";',
		"s", "fffffffffffffff1" "01" "fffffffffffffff2" "07",
		("z 7", "validate 2")),
	# An arm that its own bytes, or an argument, measure (26.1937).
	"a number of an arm of any length": (
		"struct nil { } struct h { u8 a; u8 k; u8 d[a]; }"
		" struct s { u8 q; variant o switch (q) { case 1: h x; default: nil n; }"
		" u8 b[o.x.k]; u8 z; }",
		"s", "01" "010255" "00aa" "09", ("b len=2 first=0", "z 9", "validate 0")),
	"a number of an arm of any length in a variant of four bytes": (
		"struct nil { } struct h { u8 a; u8 k; u8 d[a]; }"
		" struct s { u8 q; variant o[4] switch (q) { case 1: h x; default: nil n; }"
		" u8 b[o.x.k]; u8 z; }",
		"s", "01" "010255ff" "00aa" "09", ("b len=2 first=0", "z 9", "validate 0")),
	"a number of an arm handed an argument": (
		"struct nil { } struct h { parameter u8 w [stream]; u8 k; u8 x[w]; }"
		" struct s { u8 q; u8 e; variant o switch (q) { case 1: h(w = q) x;"
		" default: nil n; } u8 b[o.x.k]; u8 d; variant y switch (d) {"
		" case 1: h(w = d) i; default: nil m; } u8 z; }",
		"s", "0100" "0207" "aabb" "01" "0405" "09",
		("b len=2 first=170", "z 9", "validate 0")),
	# Both walkers refused it (26.1938).
	"an offset to an element of no bytes at the frame's end": (
		'struct e { u8 m[] until "," | end; }'
		" struct s { indexed(offset_type = u8, count = 2) { e t[]; } u8 z; }",
		"s", "0004" "2c3b", ("t count=2", "z 44", "validate 0")),
	"records longer than the variant they are an arm of": (
		"struct r { u8 q; u16 w [max = 9]; }"
		" struct s { u8 k; u8 n; variant v[n] switch (k) { case 1: r two[2];"
		" case 2: r some[n / 2]; default: r rest[remaining]; } u8 z; }",
		"s", "0106" "010002" "030004" "07", ("z 7", "validate 0")),
	# What a run hands each of its elements by its own index (26.1897):
	# sizes that differ, one of nothing among them.
	"a table of lengths, one for each element": (
		"struct seg { parameter u8 n [stream]; u8 b[n]; }"
		" struct s { u8 c; u8 l[c]; seg(n = l[index]) segs[c]; u8 z; }",
		"s", "04" "02000301" "a1a2" "b1b2b3" "c1" "07",
		("segs count=4", "z 7", "validate 0")),
	"a table of ends, one for each element": (
		"endian little; struct seg { parameter u16 n [stream]; u8 b[n]; }"
		" struct s { u8 c; u16 e[c]; seg(n = max(0, e[index] - e[index - 1]))"
		" segs[c]; u8 z; }",
		"s", "03" "020002000500" "a1a2" "b1b2b3" "07",
		("segs count=3", "z 7", "validate 0")),
	"the index itself, to the frame's end": (
		"struct seg { parameter u8 n [stream]; u8 h; u8 b[n]; }"
		" struct s { seg(n = min(index, 9)) segs[remaining]; }",
		"s", "a1" "b1b2" "c1c2c3", ("segs count=3", "validate 0")),
	"a number for each element of one size": (
		"struct seg { parameter u8 n [stream]; u16 v; let u16 w = v + n; }"
		" struct s { u8 c; u8 t[c]; seg(n = t[index]) segs[c]; u8 z; }"
		" when any(e in s.segs: e.v == 2) refuse no \"no\";",
		"s", "03" "010203" "000100020003" "07",
		("segs count=3", "z 7", "validate 2")),
	"a run to its end and to a mark, by the index": (
		"struct seg { parameter u8 n [stream]; u8 h; u8 b[n]; }"
		" struct s { u8 t[3]; seg(n = t[index]) segs[] while (h != 0);"
		" seg(n = t[2 - index]) more[] until \"\\0\"; u8 z; }",
		"s", "020001" "a1a2a3" "b1" "00c2" "d1d2" "d3" "d4d5d6" "00" "07",
		("z 7", "validate 0")),
	"a run in an arm, by the index": (
		"struct seg { parameter u8 n [stream]; u8 b[n]; }"
		" struct s { u8 k; u8 c; u8 l[c]; variant v switch (k)"
		" { case 1: seg(n = l[index]) segs[c]; default: u8 q; } u8 z; }",
		"s", "01" "04" "02000300" "a1a2" "b1b2b3" "07",
		("z 7", "validate 0")),
	"runs in a run's element, each by its own index": (
		"struct cell { parameter u8 w [stream]; u8 d[w]; }"
		" struct row { parameter u8 k [stream]; u8 t[k];"
		" cell(w = t[index]) cells[k]; }"
		" struct s { u8 c; u8 ks[c]; row(k = ks[index]) rows[c]; u8 z; }",
		"s", "03" "020003" "0201" "aabb" "cc" "010002" "dd" "1122" "07",
		("rows count=3", "z 7", "validate 0")),
	"a run of a fixed count and size, by the index": (
		"struct seg { parameter u8 n [stream]; u8 h; let u8 w = h + n; }"
		" struct s { u8 t[3]; seg(n = t[index]) segs[3]; u8 z; }",
		"s", "010203" "a1a2a3" "07", ("z 7", "validate 0")),
	"a run of its own kind, each by its own index": (
		"struct node [depth = 3] { parameter u8 n [stream]; u8 h; u8 b[n];"
		" u8 c; u8 t[c]; node(n = t[index]) kids[c]; }"
		" struct s { node(n = 1) top; u8 z; }",
		"s", "a1b1" "02" "0002" "a200" "a3b1b200" "07",
		("z 7", "validate 0")),
	"a place by a nested struct's value": (
		"struct a { u8 k; let u8 m = k & 3; }"
		" struct s { a h; u8 p[3]; u8 x at h.m; }",
		"s", "02a1a2a3", ("x_value ok=1 value=162", "validate 0")),
	"a case past 2^63": (
		"struct s { u64 k; variant v switch (k) { case 1: u8 one;"
		" case 0xfffffffffffffffe: u16 top; default: u32 other; } u8 z; }",
		"s", "fffffffffffffffe" "aabb" "07",
		("v_top ok=1 value=43707", "v_other ok=0 value=0", "z 7",
		 "validate 0")),
	"a number wider than the variant it is an arm of": (
		"struct s { u8 k; u8 n; variant v[n] switch (k) { case 1: u16 one;"
		" default: opaque; } u8 z; }",
		"s", "0102" "aabb" "07", ("v_one ok=1 value=43707", "validate 0")),
	# Whichever stood first was measured with the other's size unknown: C read
	# `z` at byte 1, and the C++ asked for an extent nobody wrote (26.1890).
	"a cycle through a placed member, its arm first": (
		"struct nothing { }"
		" struct node [depth = 3] { u8 kind; variant body switch (kind) {"
		" case 1: u8 one; case 7: link more; default: nothing none; } }"
		" struct link [depth = 3] { u8 place; node table at place; }"
		" struct wrap { node a; u8 z; }",
		"wrap", "0701aa55", ("a ok=1 extent=2", "z 170")),
	"a cycle through a placed member, its place first": (
		"struct nothing { }"
		" struct link [depth = 3] { u8 place; node table at place; }"
		" struct node [depth = 3] { u8 kind; variant body switch (kind) {"
		" case 1: u8 one; case 7: link more; default: nothing none; } }"
		" struct wrap { node a; u8 z; }",
		"wrap", "0701aa55", ("a ok=1 extent=2", "z 170")),
	# Python looked for `n` by the pass that steps over the run (26.1940).
	"an argument behind a sized struct, two sizes after": (
		"struct vs { u8 n; u8 b[n]; }"
		" struct lace { parameter u8 k [stream]; u8 b[k]; }"
		" struct s { vs a; u8 n; lace(k = min(n, 5)) d[2]; vs c;"
		" u8 e[c.n]; u8 z; u8 y[z]; }",
		"s", "01aa" "02" "b1b2" "b3b4" "01c1" "e1" "01" "77",
		("n 2", "c ok=1 extent=2", "e len=1 first=225", "z 1",
		 "y len=1 first=119", "validate 0")),
	"an argument by index behind a sized struct, two sizes after": (
		"struct vs { u8 n; u8 b[n]; }"
		" struct lace { parameter u8 k [stream]; u8 b[k]; }"
		" struct s { vs a; u16 t[2]; lace(k = min(t[index], 5)) d[2]; vs c;"
		" u8 e[c.n]; u8 z; u8 y[z]; }",
		"s", "00" "00010002" "b1" "b3b4" "00" "01" "77",
		("c ok=1 extent=1", "z 1", "y len=1 first=119", "validate 0")),
	# C handed the read from a place already known the argument it lies
	# behind, which that takes none of (26.1941).
	"a varint behind an argued run chooses an arm of records": (
		"varint_type uvar { encoding = leb128; max_bits = 32; }"
		" struct b { u8 v; } struct lace { parameter u8 k [stream]; u8 b[k]; }"
		" struct p { parameter u8 k [stream]; lace(k = k) m[k]; uvar w;"
		' variant o switch (w) { case 1: b many[] until ";"; default: u8 x; }'
		' u8 n; u8 t[n]; u8 y[] until ";"; }'
		" struct s { p(k = 1) one; u8 z; }",
		"s", "aa" "01" "01023b" "01" "77" "61623b" "55",
		("one ok=1 extent=10", "z 85", "validate 0")),
	# A number two structs down, each handed an argument (26.1942).
	"an argument from two structs down": (
		"struct s0 { u8 v; } struct lace { parameter u8 k [stream]; u8 b[k]; }"
		" struct s1 { parameter u8 k [stream]; variant m0 switch (k) {"
		" case 1: s0 am0[k]; default: u8 bm0; } u8 nm0; }"
		" struct s2 { u8 p; s1(k = p) m0; u8 q; }"
		" struct s { s2 m1; lace(k = m1.m0.nm0) rest[2]; u8 z; }",
		"s", "01770209" "a1a2" "b1b2" "55",
		("m1 ok=1 extent=4", "z 85", "validate 0")),
	"a size and a place from two structs down": (
		"struct s0 { u8 v; } struct lace { parameter u8 k [stream]; u8 b[k]; }"
		" struct s1 { parameter u8 k [stream]; variant m0 switch (k) {"
		" case 1: s0 am0[k]; default: u8 bm0; } u8 nm0; }"
		" struct s2 { parameter u8 j [stream]; u8 p; s1(k = min(p + j, 9)) m0;"
		" u8 q; }"
		" struct s { u8 e; s2(j = e) m1; u8 a[m1.m0.nm0 + 1]; u8 z;"
		" u8 c at m1.m0.nm0; }",
		"s", "01" "00770209" "a1a2a3" "55",
		("a len=3 first=161", "z 85", "c_value ok=1 value=119", "validate 0")),
	"a size and a place from two structs down, behind a run": (
		"struct s0 { u8 v; } struct lace { parameter u8 k [stream]; u8 b[k]; }"
		" struct s1 { parameter u8 k [stream]; variant m0 switch (k) {"
		" case 1: s0 am0[k]; default: u8 bm0; } u8 nm0; }"
		" struct s2 { parameter u8 j [stream]; u8 p; s1(k = min(p + j, 9)) m0;"
		" u8 q; }"
		" struct s { u8 e; u8 pad[e]; s2(j = e) m1; u8 a[m1.m0.nm0 + 1];"
		" lace(k = m1.m0.nm0) o; u8 z; u8 c at m1.m0.nm0; }",
		"s", "01aa" "00770309" "a1a2a3a4" "b1b2b3" "55",
		("a len=4 first=161", "o ok=1 extent=3", "z 85",
		 "c_value ok=1 value=119", "validate 0")),
	# A run and an arm of a struct held, not of this one (26.1939).
	"a size out of a table a nested struct holds": (
		"struct nil { } struct e { u8 a; u16 len; }"
		" struct h { u8 n; u8 k; u8 f; e t[n]; u8 l[3];"
		" variant o switch (f & 1) { case 1: u8 len; default: nil no; } }"
		" struct s { u8 c; u8 pad[c]; h m; u8 which;"
		" u8 b[m.t[which].len]; u8 z; }",
		"s", "01aa" "020103" "050001" "060002" "010203" "04" "01" "b1b2" "55",
		("b len=2 first=177", "z 85", "validate 0")),
	"a size out of a table two structs down": (
		"struct nil { } struct e { u8 a; u16 len; }"
		" struct h { u8 n; u8 k; u8 f; e t[n]; u8 l[3];"
		" variant o switch (f & 1) { case 1: u8 len; default: nil no; } }"
		" struct g { u8 x; h y; }"
		" struct s { u8 c; u8 pad[c]; g m; u8 b[m.y.l[m.y.k]];"
		" u8 d[m.y.o.len]; u8 z; }",
		"s", "00" "09" "020103" "050001" "060002" "010203" "04" "b1b2"
		"d1d2d3d4" "55",
		("b len=2 first=177", "d len=4 first=209", "z 85", "validate 0")),
	"a place and an argument out of a table a nested struct holds": (
		"struct h { u8 n; u8 l[2]; u16 w[n]; }"
		" struct p { parameter u8 v [stream]; u8 q; u8 r[v]; }"
		" struct s { u8 c; u8 pad[c]; h m; p(v = m.w[1] & 0xFF) x;"
		" u8 d[2] at m.w[c - 1]; u8 z; }",
		"s", "01aa" "020102" "0003" "0002" "07a1a2" "55",
		("d ok=1 len=2 first=1", "z 85", "validate 0")),
	# Named values of what sizes read (26.1948).
	"a named value of an element and of an arm": (
		"struct nil { } struct rec { u8 a; u3 hi; u5 lo; u8 fill; i16 d; u64 w;"
		" } struct s { u8 k; u8 pad[k]; u8 n; rec t[n]; let u16 x = t[k].lo; let"
		" i32 d = t[k].d * 2 + t[0].d; let u64 w = t[n - 1].w + 1; let u8 e ="
		" t[k].hi == 5; let u8 f = x + 1; u8 q[x & 3]; variant v switch (k) {"
		" case 1: u8 one; case 2: i16 two; default: nil no; } let i32 len ="
		" v.one + v.two; let u16 half = v.one / 2; let u8 r = t[k].lo > 100; }",
		"s", "01aa02" "01a00500018000000000000001"
		"02a0650002fffffffffffffffe" "77",
		("x 0", "d 5", "w 18446744073709551615", "e 1", "f 1", "len 119",
		 "half 59", "r 0", "validate 0")),
	"a named value of a signed element, ordered and divided": (
		"struct nil { } struct rec { i8 a; u8 b; } struct s { u8 k; rec t[k];"
		" u8 l[2]; variant v switch (k) { case 1: i8 one; case 2: i16 two;"
		" default: nil no; } let u8 neg = v.two < 3; let i32 q = t[1].a / 2; let"
		" i16 r = v.one >> 1; let u8 z = t[0].a > t[1].a; let i32 m = v.two % 7;"
		" }",
		"s", "02" "f901" "fa02" "0000" "fff0",
		("neg 1", "q -3", "r 0", "z 0", "m -2", "validate 0")),
	"a named value of what a nested struct holds": (
		"struct nil { } struct h { u8 k; u8 l[3]; variant v switch (k) { case"
		" 1: u8 one; case 2: u16 two; default: nil no; } let u16 len = v.one +"
		" v.two; let u8 at = l[k]; } struct s { u8 c; u8 pad[c]; h m; u8 b[m.len"
		" & 7]; u8 e[m.at]; let u16 twice = m.l[c] * 2 + m.v.two + m.k; let"
		" u16 again = m.len + 1; u8 z; }"
		" when h.len > 3 refuse long_one \"long\";",
		"s", "00" "02040102" "0002" "b1b2" "e1e2" "55",
		("b len=2 first=177", "e len=2 first=225", "z 85", "twice 12",
		 "again 3", "validate 0")),
	"a named value of every number a nested struct has": (
		"varint_type uvar { encoding = leb128; max_bits = 32; } struct in2 { u3"
		" hi; u5 lo; u8 n; u8 pad[n]; i16 far; u64 wide; } struct mid { uvar v;"
		" in2 d; decimal u16 dec[3]; i8 neg; } struct s { mid m; let i32 a ="
		" m.d.far - 1; let u64 b = m.d.wide / 3; let u32 c = m.v * 2; let u16 d"
		" = m.d.hi * 256 + m.d.lo; let u16 e = m.dec + 1; let u8 f = m.neg < 0;"
		" let i16 g = m.neg / 2; let u8 h = m.d.n; u8 z; }",
		"s", "05a702aabb" "fff0" "fffffffffffffff0"
		"303132" "fb" "55",
		("a -17", "b 6148914691236517200", "c 10", "d 1287", "e 13", "f 1",
		 "g -2", "h 2", "validate 0")),
	# Refused for an argument the read does not go through (26.1944).
	"a table beside what is handed an argument": (
		"struct nil { } struct lace { parameter u8 k [stream]; u8 b[k]; }"
		" struct dt { u8 n; lace(k = n) p; u8 l[2];"
		" variant i switch (n) { case 1: u8 one; default: nil no; } }"
		" struct s { u8 c; u8 pad[c]; dt m; u8 a[m.l[m.n]]; u8 b[m.i.one];"
		" u8 z; }",
		"s", "00" "01aa000201" "a1a2" "b1" "55",
		("a len=2 first=161", "b len=1 first=177", "z 85", "validate 0")),
	"an arm of a struct whose own member is handed one": (
		"struct nil { } struct lace { parameter u8 k [stream]; u8 b[k]; }"
		" struct e { u8 n; u8 len; }"
		" struct g { u8 n; u8 len; lace(k = n) d; }"
		" struct h { u8 k; variant o switch (k) { case 1: g y;"
		" default: nil no; } e t[2]; }"
		" struct s { u8 c; h m; u8 b[m.o.y.len]; u8 d[m.t[m.k].len]; u8 z; }",
		"s", "07" "01" "0201aabb" "0903" "0402" "b1" "d1d2" "55",
		("b len=1 first=177", "d len=2 first=209", "z 85", "validate 0")),
	# Three languages and C asked room for a first element (26.1947).
	"a place out of an empty table at the frame's end": (
		"struct nil { } struct s { u8 c; u8 pad[c]; u8 n; u16 w[n];"
		" variant v switch (c) { case 9: u8 o; default: nil no; }"
		" u8 d[1] at w[0]; u8 e[1] at v.o; }",
		"s", "01aa00", ("d ok=1 len=1 first=1", "e ok=1 len=1 first=1",
		                "validate 0")),
	# Its count was asked by name, which the pass finds by the pass, without
	# end (26.1946).
	"varints counted between two walks": (
		"varint_type uv { encoding = leb128; max_bits = 32; }"
		" struct rec { u8 n; u8 b[n]; }"
		" struct s { rec am[2]; u8 n; uv m[(n & 1) + 1]; rec e; u8 c[e.n];"
		" u8 z; }",
		"s", "00" "01aa" "01" "8001" "05" "02b1b2" "c1c2" "55",
		("n 1", "e ok=1 extent=3", "c len=2 first=193", "z 85",
		 "validate 0")),
	# What follows an arm was counted as nested in it (26.1945).
	"children behind each other in a sized arm": (
		"struct s [depth = 6] { u8 t; u8 n; variant b[n] switch (t) {"
		" case 1: kids k; default: opaque; } }"
		" struct kids [depth = 6] { s e[remaining]; }",
		"s", "010c" "0100" "0100" "0100" "0100" "0100" "0100",
		("n 12", "validate 0")),
	"a nesting that is there in a sized arm": (
		"struct s [depth = 6] { u8 t; u8 n; variant b[n] switch (t) {"
		" case 1: kids k; default: opaque; } }"
		" struct kids [depth = 6] { s e[remaining]; }",
		"s", "0106" "0104" "0102" "0200", ("n 6", "validate 0")),
	# Rust did not compile: the sizes that place `t.b` were taken for part
	# of the mask over it (26.1949).
	"a masked number behind the variable part of a nested struct": (
		"struct two { u8 a; u8 b; }"
		" struct one { u8 n; u16 m[n + 1]; two t; }"
		" struct s { one h; u8 d[(h.t.a & 1) + 1]; u8 z; }",
		"s", "01" "01020304" "0500" "0a0b" "55",
		("h ok=1 extent=7", "d len=2 first=10", "z 85", "validate 0")),
	"a masked choice behind a masked size": (
		"struct row { u8 off; i16 low; }"
		" struct one { parameter u8 k [stream]; u8 v; u8 m; u24 w[k]; }"
		" struct s { u16 r[2]; u8 a[r[1] & 3]; one(k = 1) h;"
		" variant v switch (h.m & 3) { case 0: row b; default: row c; }"
		" u8 z; }",
		"s", "0000" "0001" "aa" "0905010203" "0a000b" "55",
		("a len=1 first=170", "h ok=1 extent=5", "z 85", "validate 0")),
	# C refused every message and the others found room for `late`
	# (26.1950).
	"a later version's member behind a run to the frame's end": (
		"struct tl { tlv m (tag_type = u8, tag_decode = { kind = tag & 7,"
		" more = tag >> 3 }, tag_identity = kind,"
		" value_size = switch (kind) { case 1: 1, default: more }, ); }"
		" struct s3 [version = v] { u8 v; tl m0; u16 late [since = 2]; }"
		" struct s { u8 a; s3 rest[remaining]; }",
		"s", "00" "01" "0105" "0106", ("rest count=1", "validate 0")),
	"a struct of a later version around such a one": (
		"struct tl { tlv m (tag_type = u8, tag_decode = { kind = tag & 7,"
		" more = tag >> 3 }, tag_identity = kind,"
		" value_size = switch (kind) { case 1: 1, default: more }, ); }"
		" struct s1 [version = v] { u8 v; tl m0; u8 n [since = 2]; }"
		" struct s3 [version = v] { u8 v; s1 m0; u64 late [since = 2]; }"
		" struct s { u8 a; s3 rest[remaining]; }",
		"s", "00" "01" "01" "0105" "0106", ("rest count=1", "validate 0")),
	# C handed the number the place of `s` too, and did not compile
	# (26.1951).
	"a number handed its width beside a place counted from its holder": (
		"struct one { parameter u8 k [stream]; decimal u16 m[k]; u8 r;"
		" u8 p[r] at k from s; }"
		" struct s { one(k = 1) h; u8 z[1]; }",
		"s", "35" "01" "0a", ("h ok=1 extent=2", "validate 0")),
	# A switch refused a comparison it had to compute with, and so a `let`
	# that joins some, where a size took both (26.1966).
	"a switch computing with a comparison": (
		"struct none { } struct s { u8 a; u8 b;"
		" let u64 one = a == 1; let u64 two = (b & 3) == 3;"
		" let u64 either = (one != 0) + (two != 0) != 0;"
		" variant v switch (either) { case 0: none n; default: u16 x; }"
		" variant w switch ((a > 1) * 2 + (b > 1)) { case 0: none m;"
		" case 1: u8 c; case 2: u16 d; default: u8 e[3]; }"
		" variant y switch ((a + (b == 2)) == 3) { case 0: none o;"
		" default: u8 f; } u8 z; }",
		"s", "0202" "0a0b0c" "0d" "0e", ("w_e ok=1 len=3", "z 14")),
	"a switch computing with a wide field's bits": (
		"struct none { } struct s { u64 a; u8 b;"
		" variant v switch ((a & 3) * 2 + (b == 1)) { case 0: none n;"
		" case 3: u16 x; default: u8 y; } u8 z; }",
		"s", "ffffffffffffff01" "01" "0a0b" "0c", ("v_x ok=1 value=2571", "z 12")),
	"a run ending at an enum's member": (
		"enum k16 : u16 { more = 7, end = 0x102, default = pass }"
		" struct row { u8 a; k16 kind; }"
		" struct s { row rs[] while (kind != k16.end); u8 z; }",
		"s", "01" "0700" "02" "0201" "0c", ("rs count=2", "z 12")),
	"a run ending at a byte enum's member": (
		"enum fourcc : u8[4] { iend = \"IEND\", plte = \"PLTE\","
		" default = pass }"
		" struct chunk { u8 n; fourcc kind; u8 body[n]; }"
		" struct s { chunk cs[] while (kind != fourcc.iend); u8 z; }",
		"s", "01" "504c5445" "aa" "00" "49454e44" "0c",
		("cs count=2", "z 12")),
	"a run ending at a byte enum's member one struct down": (
		"enum fourcc : u8[4] { iend = \"IEND\", plte = \"PLTE\","
		" default = pass }"
		" struct head { u8 n; fourcc kind; } struct chunk { head h; u8 b[h.n]; }"
		" struct s { chunk cs[] while (h.kind != fourcc.iend); u8 z; }",
		"s", "01" "504c5445" "aa" "00" "49454e44" "0c",
		("cs count=2", "z 12")),
	"a switch over a byte enum's member one struct down": (
		"enum fourcc : u8[4] { iend = \"IEND\", plte = \"PLTE\","
		" default = pass } struct head { u8 n; fourcc kind; }"
		" struct one { head h; variant v switch (h.kind) {"
		" case fourcc.iend: u8 a; case fourcc.plte: u16 b;"
		" default: u32 c; } }"
		" struct s { one o[2]; u8 z; }",
		"s", "01" "504c5445" "aabb" "00" "49454e44" "0c0d",
		("z 13",)),
	"a switch over a byte enum's member behind a length": (
		"enum fourcc : u8[4] { iend = \"IEND\", plte = \"PLTE\","
		" default = pass } struct head { u8 n; fourcc kind; }"
		" struct s { u8 k; u8 pad[k]; head h; variant v switch (h.kind) {"
		" case fourcc.iend: u8 a; case fourcc.plte: u16 b;"
		" default: u32 c; } u8 z; }",
		"s", "01" "ff" "01" "504c5445" "aabb" "0d", ("z 13",)),
	"a run ending at eight bytes of a struct that starts elsewhere": (
		"enum sig : u8[8] { png = \"\\x89PNG\\r\\n\\x1a\\n\","
		" default = pass } struct head { u8 n; sig kind; }"
		" struct a { u8 k; u8 pad[k]; head h; } struct b { u8 k; head h; }"
		" struct s { a rs[] while (h.kind != sig.png);"
		" b qs[] while (sig.png != h.kind); u8 z; }",
		"s", "00" "05" + "41" * 8 + "0141" "05" "89504e470d0a1a0a"
		+ "0005" + "41" * 8 + "0005" "89504e470d0a1a0a" + "0c",
		("rs count=2", "qs count=2", "z 12")),
	"a rule over a byte enum's member structs down, kept": (
		"enum fourcc : u8[4] { iend = \"IEND\", plte = \"PLTE\","
		" default = pass } struct head { u8 n; fourcc kind; }"
		" struct chunk { u8 p; head h; }"
		" struct s { u8 k; u8 pad[k]; chunk one; chunk cs[2]; }"
		" when s.one.h.kind == fourcc.iend refuse a \"first ends\";"
		" when any(o in s.cs: o.h.kind == fourcc.plte)"
		" refuse b \"a palette\";",
		"s", "00" "7005" "49585858" "7005" "49454e44" "7005" "50585858",
		("validate 0",)),
	"a rule over a byte enum's member structs down, broken": (
		"enum fourcc : u8[4] { iend = \"IEND\", plte = \"PLTE\","
		" default = pass } struct head { u8 n; fourcc kind; }"
		" struct chunk { u8 p; head h; }"
		" struct s { u8 k; u8 pad[k]; chunk one; chunk cs[2]; }"
		" when s.one.h.kind == fourcc.iend refuse a \"first ends\";"
		" when any(o in s.cs: o.h.kind == fourcc.plte)"
		" refuse b \"a palette\";",
		"s", "0178" "7005" "49454e44" "7005" "49454e44" "7005" "50585858",
		("validate 2",)),
	"a run ending at a member past 63 bits": (
		"enum sig : u8[8] { png = \"\\x89PNG\\r\\n\\x1a\\n\","
		" default = pass }"
		" enum big : u64 { top = 0xfffffffffffffff0, default = pass }"
		" struct a { sig kind; } struct b { big kind; }"
		" struct s { a rs[] while (kind != sig.png);"
		" b qs[] while (kind != big.top); u8 z; }",
		"s", "41" * 8 + "89504e470d0a1a0a" "0300000000000000"
		"f0ffffffffffffff" "0c", ("rs count=2", "qs count=2", "z 12")),
	"a switch comparing a number past 63 bits": (
		"struct none { } struct s { u8 a; u64 b;"
		" variant v switch ((a <= b) * (b > 0)) { case 1: u8 x; default: none n; }"
		" u8 z; }",
		"s", "02" "00000000000000ff" "0b" "0c", ("v_x ok=1 value=11", "z 12")),
	"a switch comparing a comparison": (
		"struct none { } struct s { u8 a; u8 b;"
		" variant v switch ((a >= 2 != 0) + (b == 1 == 0)) { case 0: none n;"
		" case 1: u16 x; default: u8 y; }"
		" variant w switch (a > 1 == b > 1) { case 0: none m; default: u8 f; }"
		" u8 z; }",
		"s", "02" "03" "0a" "0b" "0c", ("v_y ok=1 value=10", "z 12")),
	# C's walk to where the lengths are asked where the arm is, whose function
	# asked the walk: every message ran out of stack (26.2096).
	"a length in an arm, and another behind it": (
		"struct row { u8 x; u8 y; } struct s { u8 n; u8 a[n]; u8 p; u8 b[p];"
		" variant v switch (p & 1) { case 1: row o; default: u8 e; }"
		" u8 c[v.o.y]; u8 q; u8 d[q]; u8 z; }",
		"s", "01" "09" "01" "09" "0102" "0707" "01" "05" "08", ("z 8",)),
	# A `bool` was a number to a named value, and a `bit` was none (26.2100).
	"a flag in a named value": (
		"struct s { bit f; bool g; u2 t; u4 k; let u8 w = f * (k + 1) + !g;"
		" let i16 i = f - g * 3; u8 d[w]; u8 z; } struct o { u8 n; u8 m[n];"
		" s a; u8 e[a.w]; let u8 v = a.f + a.w; u8 z; }",
		"s", "81" "0101" "01" "09", ("w 3", "i 1", "z 9")),
	# Rust compared it with `kind.b` as the schema writes it (26.2102).
	"an enum's names beside a number that negates": (
		"enum kind : u8 { a = 1, b = 2, c = 5, default = pass }"
		" struct none { } struct s { u8 m; u8 t; u8 n;"
		" variant v[n] switch (!m * (t >> 2)) { case kind.a: none x;"
		" case kind.b, kind.c: u16 y; default: opaque; } u8 z; }",
		"s", "00" "14" "02" "0102" "09", ("v_y ok=1 value=258", "z 9")),
	"the same, padded, of an argument and over runs": (
		"struct row { u8 x; u8 y; } struct s { parameter u8 k [stream]; u8 n;"
		" u8 a[n & 3]; u8 p; u8 b[p & 3]; pad_to(4);"
		" variant v switch (p & 1) { case 1: row o; default: u8 e; }"
		" u8 c[v.o.y & k]; row w[2]; u8 g[(w[1].y + v.o.x) & 3]; row x[1];"
		" u8 i[x[0].x & 1]; u8 q; u8 h[q & 3]; u8 z; }"
		" struct t { s(k = 3) m; u8 z; }",
		"t", "00" "00" "0000" "01" "00000000" "0000" "00" "08" "09",
		("z 9",)),
}


#: What the image says it cannot carry, so that no walker judges it; what one
#: does list has still to be right (26.1943).
UNCARRIED = {
	"an argument from two structs down",
	"a size and a place from two structs down",
	"a size and a place from two structs down, behind a run",
}


def test_python_holds_a_table_s_count_as_the_others_do() -> None:
	"""Read in place in a nested struct, it was the one leaf not held to
	2^31 - 1 (26.1875)."""
	schema = parse_text(HEAD + "struct a { u32 n; } struct e { u8 q; }"
	                    " struct s { a h;"
	                    " indexed(offset_type = u8, count = h.n) { e m[]; } }\n")
	text = generate(schema, resolve(schema, solve(schema)), "unit").module
	count = text.split("def m_count")[1].split("return ")[1].split("\n")[0]
	assert count.startswith("nonneg(leaf(")


def _messages(told: str) -> list[bytes]:
	draw  = random.Random(told)
	found = {bytes.fromhex(told): None}
	for _ in range(50):
		whole = bytes([draw.choice([0, 1, 1, 2, 3, 4])]) + bytes(
			draw.choice([0, 0, 1, 1, 2, 3, 48, 49, 50, 65, 200])
			for _ in range(draw.randrange(16)))
		for one in (whole, whole[:len(whole) // 2], whole[:-1]):
			found[one] = None
	return list(found)


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs a C, a C++ and a Rust compiler")
@pytest.mark.parametrize("shape", SHAPES)
def test_every_reader_says_the_same(shape: str, tmp_path: Path) -> None:
	text, struct, told, wanted = SHAPES[shape]
	schema = tmp_path / "unit.situ"
	schema.write_text(HEAD + text + "\n", encoding="ascii")
	command = fourway.build(tmp_path, schema)
	parsed  = parse_text(HEAD + text)
	raw, said_of = pack(parsed, resolve(parsed, solve(parsed)), metadata=True)
	assert bool(said_of.unencodable) == (shape in UNCARRIED)
	image   = load(raw)
	drive   = _build_driver(tmp_path, b"", VERDICT)
	(tmp_path / "img").write_bytes(raw)

	wrong: list[str] = []
	taken = 0
	for message in _messages(told):
		said = {name: _sections(fourway.answers(argv, message, tmp_path))
		        for name, argv in command.items()}
		for index in range(len(image.structs)):
			name = image.struct_name(index)
			own  = said["python"].get(name)
			if own is None:
				continue		# takes an argument, and is read where it is handed one
			wrong += [f"{name} {message.hex()} {other}: {said[other][name]},"
			          f" python: {own}" for other in ("c", "cpp", "rust")
			          if said[other][name] != own]
			fine   = own.get("validate") == "validate 0"
			taken += fine
			for walker, verdict in (
					("walker", python_verdict(raw, message, index)),
					("C walker", c_verdict(tmp_path, raw, message, index,
					                       drive=drive))):
				if verdict == "cannot-say" and shape in UNCARRIED:
					continue
				if (verdict == "0") != fine:
					wrong.append(f"{name} {message.hex()} {walker}: {verdict},"
					             f" python: {own}")
			for line in report.listing_of(image, message, index):
				local = line.split(" ")[0]
				if local in own and own[local] != line:
					wrong.append(f"{name} {message.hex()} walker: {line},"
					             f" python: {own[local]}")
		if message == bytes.fromhex(told):
			lines = said["python"][struct].values()
			wrong += [f"{line} is not among {list(lines)}"
			          for line in wanted if line not in lines]
	assert not wrong, "\n".join(wrong[:20])
	assert taken

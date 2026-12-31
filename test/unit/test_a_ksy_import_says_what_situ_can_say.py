"""What Kaitai says and `import-ksy` once left out, where situ has the words.

Measured over Kaitai's public format library: 515 structs were cut short
and 61 of 195 specs came through with none cut. The commonest causes were
not situ's: a condition or a switch that is an expression, a place counted
from the enclosing stream, a value read through a member struct, a byte
order of bits (26.1781 to 26.1784). Every message here is laid out by hand,
and the numbers held are Kaitai's by its own rules.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from situc.ksy import translate

ROOT = Path(__file__).resolve().parents[2]


def _run(*argv: str) -> subprocess.CompletedProcess[str]:
	return subprocess.run(argv, capture_output=True, text=True, cwd=ROOT,
	                      timeout=120)


def _holds(spec: str, vectors: str, tmp_path: Path,
		lost: tuple[str, ...] = ()) -> str:
	"""The import, reading `vectors`, compiled in C, losing only `lost`."""
	schema, lossy = translate(spec, "one.ksy")
	assert len(lossy) == len(lost) and all(
		want in said for want, said in zip(lost, lossy)), "\n".join(lossy)
	source, held = tmp_path / "one.situ", tmp_path / "one.vectors"
	source.write_text(schema, encoding="utf-8")
	held.write_text(vectors, encoding="ascii")
	checked = _run(sys.executable, "-m", "situc", "verify", str(source),
	               str(held))
	assert checked.returncode == 0, schema + checked.stdout + checked.stderr
	built = _run(sys.executable, "-m", "situc", "build", "--target", "c",
	             "--out", str(tmp_path), str(source))
	assert built.returncode == 0, schema + built.stderr
	compiler = shutil.which("gcc") or shutil.which("cc")
	if compiler is not None:
		compiled = _run(compiler, "-Wall", "-Wextra", "-Werror", "-c",
		                f"-I{ROOT / 'runtime' / 'c'}", f"-I{tmp_path}",
		                str(tmp_path / "one.c"), "-o", str(tmp_path / "one.o"))
		assert compiled.returncode == 0, schema + compiled.stderr
	return schema


HEAD = "meta: {id: top, endian: le, encoding: ASCII}\nseq:\n"


def _summed(first: str, asked: str, there: str, terms: int = 8) -> str:
	"""A `value` as Kaitai's library sums one, over `terms` groups."""
	return f"(groups[{first}].value" + "".join(
		f" + ({asked} >= {n if first == 'last' else n + 1} ? "
		f"(groups[{there.format(n)}].value << {7 * n}) : 0)"
		for n in range(1, terms)) + ").as<u8>"


#: `vlq_base128_be`, `vlq_base128_le` as it was, and as it is since 2024.
GROUP = "{seq: [{id: has_next, type: b1}, {id: value, type: b7}]"
RUN = "repeat: until, repeat-until: not _.has_next}]\n"
HIGH_FIRST = (
	"  num:\n    seq: [{id: groups, type: group, " + RUN
	+ "    types: {group: " + GROUP + "}}\n    instances:\n"
	"      last: {value: groups.size - 1}\n      value:\n"
	f"        value: '{_summed('last', 'last', 'last - {}')}'\n")
LOW_FIRST = (
	"  num:\n    seq: [{id: groups, type: group, " + RUN
	+ "    types: {group: " + GROUP + "}}\n    instances:\n"
	"      len: {value: groups.size}\n      value:\n"
	f"        value: '{_summed('0', 'len', '{}')}'\n")
HANDED_ON = (
	"  num:\n    seq:\n      - id: groups\n        type: 'group(_index, "
	"_index != 0 ? groups[_index - 1].interm_value : 0, _index != 0 ? "
	"(_index == 9 ? 0x8000_0000_0000_0000 : groups[_index - 1].multiplier"
	" * 128) : 1)'\n        repeat: until\n"
	"        repeat-until: not _.has_next\n    types:\n      group:\n"
	"        params: [{id: idx, type: s4}, {id: prev_interm_value, type: u8},"
	" {id: multiplier, type: u8}]\n"
	"        seq: [{id: has_next, type: b1}, {id: value, type: b7}]\n"
	"        instances: {interm_value: {value: '(prev_interm_value + "
	"value * multiplier).as<u8>'}}\n"
	"    instances: {value: {value: groups.last.interm_value}}\n")
SIZED = "  - {id: n, type: num}\n  - {id: x, size: n.value - 128}\n" \
	"  - {id: z, type: u1}\ntypes:\n"


#: A name, a spec, its vectors, and what its report has to say in order.
CASES: list[tuple[str, str, str, tuple[str, ...]]] = [
	# -- where `pos` counts from (26.1781) ----------------------------------
	("a place in a sized type is counted from its start", HEAD +
	 "  - {id: k, type: u1}\n  - {id: body, type: body, size: 5}\n"
	 "types:\n  body:\n    seq: [{id: ofs, type: u1}]\n    instances:\n"
	 "      near: {pos: ofs, type: u2}\n"
	 "      there: {io: _root._io, pos: ofs, type: u2}\n",
	 "top  one  07 03 11 22 33 44\n\tbody_frame.body.near = 0x4433\n"
	 "\tbody_frame.body.there = 0x3322\n", ()),
	("a string at a place", HEAD + "  - {id: ofs, type: u1}\n"
	 "instances:\n  name: {pos: ofs, type: strz}\n",
	 "top  one  02 ff 61 62 00 63\n\tname = 616200\n", ()),
	("the grandparent's member", HEAD + "  - {id: n, type: u1}\n"
	 "  - {id: mid, type: mid}\ntypes:\n  mid: {seq: [{id: low, type: low}]}\n"
	 "  low: {seq: [{id: data, size: _parent._parent.n}]}\n",
	 "top  one  02 aa bb\n\tmid.low.data = aabb\n", ()),
	# -- a member in a struct of its own (26.1782) --------------------------
	("a condition that is an expression", HEAD + "  - {id: a, type: u1}\n"
	 "  - {id: b, type: u1}\n  - {id: x, type: u2, if: a + 1 > b}\n"
	 "  - {id: z, type: u1}\n",
	 "top  there   02 02 34 12 09\n\tx.x_if.x = 0x1234\n\tz = 9\n"
	 "top  absent  02 03 09\n\tz = 9\n", ()),
	("a switch on an expression", HEAD + "  - {id: a, type: u1}\n"
	 "  - {id: y, type: {switch-on: a * 2, cases: {4: u1, 6: u2}}}\n"
	 "  - {id: z, type: u1}\n",
	 "top  four  02 11 09\n\ty.y.y_4 = 0x11\n\tz = 9\n"
	 "top  six   03 11 22 09\n\ty.y.y_6 = 0x2211\n\tz = 9\n", ()),
	("a member where the stream has one", HEAD + "  - {id: a, type: u1}\n"
	 "  - {id: w, type: u2, if: not _io.eof}\n",
	 "top  there   01 34 12\n\tw_if.w = 0x1234\ntop  absent  01\n\ta = 1\n",
	 ()),
	# -- bits, sizes and runs (26.1783) -------------------------------------
	("a conditional size", HEAD + "  - {id: a, type: u1}\n"
	 "  - {id: x, size: 'a > 3 ? a - 3 : 1'}\n  - {id: z, type: u1}\n",
	 "top  yes  05 aa bb 09\n\tx = aabb\n\tz = 9\n"
	 "top  no   02 aa 09\n\tx = aa\n\tz = 9\n",
	 ("may be negative",)),
	("a divided size", HEAD + "  - {id: a, type: u1}\n  - {id: b, type: u1}\n"
	 "  - {id: x, size: a / b}\n  - {id: z, type: u1}\n",
	 "top  one  05 02 aa bb 09\n\tx = aabb\n\tz = 9\n",
	 ("divides by `b`, held at one, where Kaitai fails at zero",)),
	("a shifted size", HEAD + "  - {id: a, type: u1}\n"
	 "  - {id: x, size: 1 << a}\n  - {id: z, type: u1}\n",
	 "top  one  01 aa bb 09\n\tx = aabb\n\tz = 9\n",
	 ("shifts by `a`, taken under 64",)),
	("a run ended by an enum's label", HEAD +
	 "  - {id: run, type: one, repeat: until, repeat-until: "
	 "'_.what == what::last'}\n  - {id: z, type: u1}\n"
	 "types:\n  one: {seq: [{id: what, type: u1, enum: what}]}\n"
	 "enums:\n  what: {1: some, 9: last}\n",
	 "top  one  01 01 09 07\n\tz = 7\n", ()),
	("a string the stream's end cuts", HEAD +
	 "  - {id: a, type: u1}\n  - {id: s, type: strz, eos-error: false}\n",
	 "top  cut    01 61 62\n\ts = 6162\ntop  whole  01 61 00\n\ts = 61\n", ()),
	# -- padding worked out from the stream (26.1903) -----------------------
	("records each padded at its end", HEAD
	 + "  - {id: rows, type: row, repeat: expr, repeat-expr: 2}\n"
	 "  - {id: z, type: u1}\ntypes:\n  row:\n    seq:\n"
	 "      - {id: n, type: u1}\n      - {id: x, size: n}\n"
	 "      - {id: gap, size: (- _io.pos) % 4}\n",
	 "top  one  01 aa ee ee 04 b1 b2 b3 b4 ee ee ee 07\n\tz = 7\n"
	 "top  exact  03 aa ab ac 03 b1 b2 b3 07\n\tz = 7\n", ()),
	("a type that is padding alone, behind a head of four", HEAD
	 + "  - {id: head, contents: [1, 2, 3, 4]}\n  - {id: row, type: row}\n"
	 "types:\n  gap: {seq: [{id: gap, size: (8 - _io.pos % 4) % 4}]}\n"
	 "  row:\n    seq:\n      - {id: n, type: u1}\n      - {id: x, size: n}\n"
	 "      - {id: gap, type: gap}\n      - {id: z, type: u1}\n",
	 "top  one  01 02 03 04 01 aa ee ee 07\n\trow.z = 7\n", ()),
	("padding in a stream of its own", HEAD
	 + "  - {id: k, type: u1}\n  - {id: row, type: row, size: 5}\n"
	 "types:\n  row:\n    seq:\n      - {id: n, type: u1}\n"
	 "      - {id: x, size: n}\n      - {id: gap, size: (4 - _io.pos) % 4}\n"
	 "      - {id: z, type: u1}\n",
	 "top  one  ff 01 aa ee ee 07\n\trow_frame.row.z = 7\n", ()),
	# -- a number of varying length (26.1904) -------------------------------
	("a size of base-128 groups, high first", HEAD + SIZED + HIGH_FIRST,
	 "top  one  81 02 aa bb 07\n\tn.value = 130\n\tx = aabb\n\tz = 7\n",
	 ("may be negative", "past 64 bits")),
	("a size of base-128 groups, low first", HEAD + SIZED + LOW_FIRST,
	 "top  one  82 01 aa bb 07\n\tn.value = 130\n\tx = aabb\n\tz = 7\n",
	 ("may be negative", "one number, without `len`")),
	("a sum handed from group to group", HEAD + SIZED + HANDED_ON,
	 "top  one  82 01 aa bb 07\n\tn.value = 130\n\tx = aabb\n\tz = 7\n",
	 ("may be negative",)),
	("such a number one struct up, and what is worked out from it", HEAD
	 + "  - {id: key, type: num}\n  - {id: low, type: low}\n"
	 "  - {id: y, type: {switch-on: kind, cases: {2: num, 1: u1}}}\n"
	 "  - {id: z, type: u1}\n"
	 "instances:\n  kind: {value: key.value & 7}\ntypes:\n"
	 "  low: {seq: [{id: x, size: _parent.key.value >> 3}]}\n" + LOW_FIRST,
	 "top  two  12 aa bb 81 01 07\n\tz = 7\n"
	 "top  one  09 aa 81 07\n\tz = 7\n", ("one number, without",)),
	# -- a member called what Kaitai has a method by (26.1910) ---------------
	("a member called `length`, up the tree and beside", HEAD
	 + "  - {id: h, type: head}\n  - {id: o, type: one}\n"
	 "  - {id: y, size: h.size}\n  - {id: z, type: u1}\ntypes:\n"
	 "  head: {seq: [{id: length, type: u1}, {id: size, type: u1}]}\n"
	 "  one: {seq: [{id: b, size: _parent.h.length - 1}]}\n",
	 "top  one  03 01 aa bb cc 07\n\ty = cc\n\tz = 7\n",
	 ("may be negative",)),
	# -- a member wrapped twice (26.1908) -----------------------------------
	("bytes placed under a condition, sized beside it", HEAD
	 + "  - {id: r, type: rec}\n  - {id: z, type: u1}\ntypes:\n  rec:\n"
	 "    seq:\n      - {id: ofs, type: u1}\n      - {id: n, type: u1}\n"
	 "    instances:\n      body: {pos: ofs, size: n, if: n != 0}\n",
	 "top  there  04 02 07 00 aa bb\n\tr.n = 2\n\tz = 7\n"
	 "top  absent  04 00 07\n\tz = 7\n", ()),
	("a struct in both wrappers, that reads two structs up", HEAD
	 + "  - {id: m, type: u1}\n  - {id: r, type: rec}\n"
	 "  - {id: z, type: u1}\ntypes:\n  rec:\n    seq:\n"
	 "      - {id: n, type: u1}\n"
	 "      - {id: body, size: n, type: kid, if: n != 0}\n"
	 "  kid:\n    seq:\n"
	 "      - {id: a, size: _parent._parent.m}\n"
	 "      - {id: b, size: _parent.n - _parent._parent.m}\n",
	 "top  there  01 03 aa bb cc 07\n\tz = 7\n"
	 "top  absent  01 00 07\n\tz = 7\n", ("may be negative",)),
	# -- a number written as text (26.1906) ---------------------------------
	("a size and a count in digits", HEAD
	 + "  - {id: n, type: str, size: 3}\n"
	 "  - {id: m, type: str, terminator: 0x3b}\n"
	 "  - {id: x, size: n.to_i}\n"
	 "  - {id: y, type: u1, repeat: expr, repeat-expr: m.to_i}\n"
	 "  - {id: z, type: u1}\n",
	 "top  one  30 30 32 31 3b aa bb cc 07\n\tn = 2\n\tx = aabb\n\tz = 7\n",
	 ("read as a decimal number alone", "read as a decimal number alone")),
	("a number in digits through a member, and one below zero", HEAD
	 + "  - {id: head, type: head}\n  - {id: x, size: head.n.to_i}\n"
	 "  - {id: z, type: u1}\ntypes:\n  head:\n    seq:\n"
	 "      - {id: n, type: str, size: 2}\n"
	 "      - {id: v, type: strz}\n"
	 "    instances: {value: {value: v.to_i}}\n",
	 "top  one  30 32 2d 35 00 aa bb 07\n\thead.v = -5\n\tx = aabb\n"
	 "\tz = 7\n",
	 ("read as a decimal number alone", "read as a decimal number alone")),
	("the number of a label, a flag and a number", HEAD
	 + "  - {id: k, type: u1, enum: kind}\n  - {id: f, type: b1}\n"
	 "  - {id: g, type: b7}\n"
	 "  - {id: x, size: 'k.to_i == kind::two.to_i ? 1 : f.to_i + g.to_i'}\n"
	 "  - {id: z, type: u1}\nenums: {kind: {2: two}}\n",
	 "top  two  02 00 aa 07\n\tz = 7\ntop  sum  01 82 aa bb cc 07\n"
	 "\tz = 7\n", ()),
	# -- a member under a condition, read behind it (26.1896) ---------------
	("a size that is there under a flag", HEAD + "  - {id: flags, type: u1}\n"
	 "  - {id: len, type: u2, if: 'flags == 1'}\n"
	 "  - {id: x, size: len}\n  - {id: z, type: u1}\n",
	 "top  one  01 02 00 aa bb 07\n\tx = aabb\n\tz = 7\n",
	 ("reads `len`, 0 where the message has none, where Kaitai fails",)),
	("a flag that is an expression", HEAD + "  - {id: flags, type: u1}\n"
	 "  - {id: len, type: u2, if: 'flags & 4 != 0'}\n"
	 "  - {id: x, size: len}\n  - {id: z, type: u1}\n",
	 "top  none  03 07\n\tz = 7\n",
	 ("reads `len`, 0 where the message has none",)),
	("a struct under a flag, its field a place", HEAD
	 + "  - {id: flags, type: u1}\n  - {id: at, type: row, if: 'flags != 0'}\n"
	 "instances:\n  body: {pos: at.ofs, size: at.len}\n"
	 "types:\n  row: {seq: [{id: ofs, type: u2}, {id: len, type: u1}]}\n",
	 "top  one  01 04 00 02 aa bb\n\tbody = aabb\n",
	 ("reads `at`, 0 where the message has none",)),
	("a size switched on", HEAD + "  - {id: wide, type: u1}\n"
	 "  - id: len\n    type: {switch-on: wide, cases: {0: u1, 1: u2}}\n"
	 "  - {id: x, size: len}\n  - {id: z, type: u1}\n",
	 "top  one  01 02 00 aa bb 07\n\tx = aabb\n\tz = 7\n"
	 "top  two  00 01 aa 07\n\tx = aa\n\tz = 7\n",
	 ("reads `len`, 0 where the message has none",)),
	("a size in a struct of a stated size", HEAD + "  - {id: n, type: u1}\n"
	 "  - {id: head, type: row, size: n}\n  - {id: x, size: head.len}\n"
	 "  - {id: z, type: u1}\n"
	 "types:\n  row: {seq: [{id: ofs, type: u2}, {id: len, type: u1}]}\n",
	 "top  one  04 00 00 02 ee aa bb 07\n\tx = aabb\n\tz = 7\n",
	 ("reads `head`, 0 where the message has none",)),
	("a condition on what is under one", HEAD + "  - {id: a, type: u1}\n"
	 "  - {id: b, type: u1, if: 'a == 1'}\n"
	 "  - {id: c, type: u1, if: 'b == 2'}\n  - {id: z, type: u1}\n",
	 "top  one  01 02 03 07\n\tz = 7\ntop  none  00 07\n\tz = 7\n",
	 ("reads `b`, 0 where the message has none",)),
	# -- the same of a struct held (26.1944) --------------------------------
	("a length that is a value of what is under a condition", HEAD
	 + "  - {id: len, type: der}\n  - {id: x, size: len.result}\n"
	 "  - {id: z, type: u1}\n"
	 "types:\n  der:\n    seq:\n      - {id: b1, type: u1}\n"
	 "      - {id: two, type: u2be, if: 'b1 == 0x82'}\n"
	 "      - {id: one, type: u1, if: 'b1 == 0x81'}\n"
	 "    instances:\n      result: {value: "
	 "'(b1 == 0x81) ? one : ((b1 == 0x82) ? two : b1)'}\n",
	 "top  short  01 aa 07\n\tx = aa\n\tz = 7\n"
	 "top  one  81 02 aa bb 07\n\tx = aabb\n\tz = 7\n"
	 "top  two  82 00 03 aa bb cc 07\n\tx = aabbcc\n\tz = 7\n",
	 ("top.x: reads `one` of `len_`, 0 where the message has none",
	  "top.x: reads `two` of `len_`, 0 where the message has none",
	  "der.result: reads `one`, 0 where the message has none",
	  "der.result: reads `two`, 0 where the message has none")),
	("a field of a struct held under a condition", HEAD
	 + "  - {id: h, type: head}\n  - {id: x, size: h.more.len}\n"
	 "  - {id: z, type: u1}\n"
	 "types:\n  head:\n    seq:\n      - {id: f, type: u1}\n"
	 "      - {id: more, type: row, if: 'f != 0'}\n"
	 "  row: {seq: [{id: ofs, type: u2}, {id: len, type: u1}]}\n",
	 "top  one  01 09 00 02 aa bb 07\n\tx = aabb\n\tz = 7\n"
	 "top  none  00 07\n\tz = 7\n",
	 ("reads `more` of `h`, 0 where the message has none",)),
	("an element of a table a struct holds", HEAD
	 + "  - {id: h, type: head}\n  - {id: x, size: 'h.rows[h.k].len'}\n"
	 "  - {id: y, size: 'h.lens[1]'}\n  - {id: z, type: u1}\n"
	 "types:\n  head:\n    seq:\n      - {id: k, type: u1}\n"
	 "      - {id: rows, type: row, repeat: expr, repeat-expr: 2}\n"
	 "      - {id: lens, type: u1, repeat: expr, repeat-expr: 2}\n"
	 "  row: {seq: [{id: ofs, type: u2}, {id: len, type: u1}]}\n",
	 "top  one  01 00 00 05 00 00 02 09 01 aa bb cc 07\n"
	 "\tx = aabb\n\ty = cc\n\tz = 7\n",
	 ("reads element `h.k` of `h.rows`, 0 where there is none",
	  "reads element `1` of `h.lens`, 0 where there is none")),
	("a condition on a value, and its member read by the holder", HEAD
	 + "  - {id: h, type: head}\n  - {id: x, size: h.len}\n"
	 "  - {id: z, type: u1}\n"
	 "types:\n  head:\n    seq:\n      - {id: w, type: u2}\n"
	 "      - {id: big, type: u4, if: small == 0x3f}\n"
	 "    instances:\n      small: {value: 'w & 0x3f'}\n"
	 "      len: {value: 'small == 0x3f ? big : small'}\n",
	 "top  one  7f 00 02 00 00 00 aa bb 07\n\tx = aabb\n\tz = 7\n"
	 "top  none  41 00 aa 07\n\tx = aa\n\tz = 7\n",
	 ("top.x: reads `big` of `h`, 0 where the message has none",
	  "head.len: reads `big`, 0 where the message has none")),
	# -- one element of a run (26.1895) -------------------------------------
	("a size that is an element", HEAD + "  - {id: k, type: u1}\n"
	 "  - {id: lens, type: u2, repeat: expr, repeat-expr: 2}\n"
	 "  - {id: x, size: 'lens[k]'}\n  - {id: z, type: u1}\n",
	 "top  one  01 09 00 02 00 aa bb 07\n\tx = aabb\n\tz = 7\n",
	 ("reads element `k` of `lens`, 0 where there is none",)),
	("a place and a size in a table", HEAD + "  - {id: n, type: u1}\n"
	 "  - {id: rows, type: row, repeat: expr, repeat-expr: n}\n"
	 "instances:\n  body: {pos: 'rows[n - 1].ofs', size: 'rows[n - 1].len'}\n"
	 "types:\n  row: {seq: [{id: ofs, type: u2}, {id: len, type: u1}]}\n",
	 "top  one  02 00 00 00 07 00 02 aa bb\n\tbody = aabb\n",
	 ("reads element `n - 1` of `rows`",)),
	("a count of a signed element, and one by a value", HEAD
	 + "  - {id: lens, type: s1, repeat: expr, repeat-expr: 2}\n"
	 "  - {id: x, size: 'lens[0]'}\n  - {id: y, size: 'two + 1'}\n"
	 "  - {id: z, type: u1}\ninstances:\n  two: {value: 'lens[1]'}\n",
	 "top  one  01 02 aa b1 b2 b3 07\n\tx = aa\n\ty = b1b2b3\n\tz = 7\n",
	 ("reads element `0` of `lens`", "may be negative",
	  "reads element `1`", "may be negative")),
	("elements of differing sizes", HEAD + "  - {id: n, type: u1}\n"
	 "  - {id: rows, type: row, repeat: expr, repeat-expr: n}\n"
	 "  - {id: x, size: 'rows[0].n'}\n"
	 "types:\n  row: {seq: [{id: n, type: u1}, {id: b, size: n}]}\n",
	 "top  one  01 01 aa\n\tn = 1\n",
	 ("situ refuses it: `rows[0].n` reads an element of `rows`",)),
	# -- what `_index` picks (26.1897) ---------------------------------------
	("bytes of a size a table gives each", HEAD + "  - {id: n, type: u1}\n"
	 "  - {id: lens, type: u1, repeat: expr, repeat-expr: n}\n"
	 "  - {id: x, size: 'lens[_index]', repeat: expr, repeat-expr: n}\n"
	 "  - {id: z, type: u1}\n",
	 "top  one  03 02 00 03 a1 a2 c1 c2 c3 07\n\tz = 7\n",
	 ("reads element `index` of `lens`, 0 where there is none",)),
	("a struct of a size a table gives each", HEAD + "  - {id: n, type: u1}\n"
	 "  - {id: lens, type: u1, repeat: expr, repeat-expr: n}\n"
	 "  - {id: x, type: one, size: 'lens[_index]', repeat: expr,"
	 " repeat-expr: n}\n  - {id: z, type: u1}\n"
	 "types:\n  one: {seq: [{id: a, type: u1}]}\n",
	 "top  one  03 02 01 03 a1 a2 b1 c1 c2 c3 07\n\tz = 7\n",
	 ("reads element `index` of `lens`, 0 where there is none",)),
	("a struct handed its number and an entry", HEAD + "  - {id: n, type: u1}\n"
	 "  - {id: lens, type: u1, repeat: expr, repeat-expr: n}\n"
	 "  - {id: x, type: 'one(_index, lens[_index])', repeat: expr,"
	 " repeat-expr: n}\n  - {id: z, type: u1}\n"
	 "types:\n  one:\n    params: [{id: k, type: u1}, {id: l, type: u1}]\n"
	 "    seq: [{id: a, size: l}, {id: b, size: k}]\n",
	 "top  one  03 02 00 01 a1 a2 b2 c1 c2 c3 07\n\tz = 7\n",
	 ("reads element `index` of `lens`, 0 where there is none",)),
	("a run placed by a number, each handed its own", HEAD
	 + "  - {id: at_, type: u1}\n  - {id: z, type: u1}\ninstances:\n"
	 "  x: {pos: at_, type: 'one(_index)', repeat: expr, repeat-expr: 3}\n"
	 "types:\n  one:\n    params: [{id: k, type: u1}]\n"
	 "    seq: [{id: a, type: u1}, {id: b, size: k}]\n",
	 "top  one  02 07 01 02 b1 03 c1 c2\n\tz = 7\n", ()),
	("a size of what was read of the run itself", HEAD
	 + "  - {id: n, type: u1}\n  - {id: x, type: 'one(x[_index - 1].a)',"
	 " repeat: expr, repeat-expr: n}\n"
	 "types:\n  one:\n    params: [{id: k, type: u1}]\n"
	 "    seq: [{id: a, type: u1}, {id: b, size: k}]\n",
	 "top  one  03\n\tn = 3\n",
	 ("`x` is not read before here; the struct is cut short here",)),
	("a member called index", HEAD + "  - {id: n, type: u1}\n"
	 "  - {id: index, type: u1}\n  - {id: x, type: 'one(_index)',"
	 " repeat: expr, repeat-expr: n}\n"
	 "types:\n  one:\n    params: [{id: k, type: u1}]\n"
	 "    seq: [{id: a, type: u1}, {id: b, size: k}]\n",
	 "top  one  03 02\n\tn = 3\n",
	 ("`_index` beside a member called `index`",)),
	("a number for each up to the end, which has an end", HEAD
	 + "  - {id: n, type: u1}\n  - {id: x, size: '_index', repeat: eos}\n",
	 "top  one  03\n\tn = 3\n",
	 ("an element of it may have none",)),
]


@pytest.mark.parametrize(("spec", "vectors", "lost"),
                         [case[1:] for case in CASES],
                         ids=[case[0] for case in CASES])
def test_it_is_said(spec: str, vectors: str, lost: tuple[str, ...],
                    tmp_path: Path) -> None:
	_holds(spec, vectors, tmp_path, lost)


#: What a vector has no name for, asked of the generated reader: a spec, a
#: message, and what each expression over its view gives.
READ: list[tuple[str, str, str, dict[str, object]]] = [
	("a place under a condition", HEAD + "  - {id: ofs, type: u1}\n"
	 "  - {id: last, type: u1}\n"
	 "instances:\n  there: {pos: ofs, type: u2, if: last > ofs}\n",
	 "02033412", {"view.there_view.there_if_there_view.there": 0x1234}),
	("a value of logic", HEAD + "  - {id: a, type: u1}\n"
	 "  - {id: b, type: u1}\ninstances:\n"
	 "  both: {value: a > 3 and b == 2}\n  one_of: {value: a > 3 or b == 2}\n",
	 "0403", {"view.both": 0, "view.one_of": 1}),
	("a value read through a member", HEAD + "  - {id: h, type: h}\n"
	 "instances:\n  more: {value: h.n + 1}\n"
	 "types:\n  h: {seq: [{id: n, type: u1}]}\n",
	 "04", {"view.more": 5}),
]


@pytest.mark.parametrize(("spec", "message", "values"),
                         [case[1:] for case in READ],
                         ids=[case[0] for case in READ])
def test_the_reader_gives_it(spec: str, message: str,
                             values: dict[str, object],
                             tmp_path: Path) -> None:
	schema, lossy = translate(spec, "one.ksy")
	assert lossy == [], lossy
	(tmp_path / "one.situ").write_text(schema, encoding="utf-8")
	built = _run(sys.executable, "-m", "situc", "build", "--target",
	             "python", "--single-file", "--out", str(tmp_path),
	             str(tmp_path / "one.situ"))
	assert built.returncode == 0, schema + built.stderr
	probe = tmp_path / "probe.py"
	probe.write_text(
		"import one\n"
		f"message = one.Message(bytearray.fromhex('{message}'))\n"
		"try: view = one.top.at(message, 0, len(message.buffer))\n"
		"except TypeError: view = one.top.at(message, 0)\n"
		f"print([{', '.join(values)}])\n", encoding="ascii")
	read = _run(sys.executable, str(probe))
	assert read.stdout.strip() == repr(list(values.values())), \
		schema + read.stdout + read.stderr


def test_a_place_in_a_type_held_unsized_counts_from_its_holder() -> None:
	"""It was read from the message, and nothing said so; then left out
	(26.1781), until the importer said `from` (26.1965)."""
	spec = HEAD + (
		"  - {id: k, type: u1}\n  - {id: outer, type: outer, size: 8}\n"
		"types:\n  outer: {seq: [{id: s, type: u1}, {id: held, type: held}]}\n"
		"  held:\n    seq: [{id: ofs, type: u1}]\n    instances:\n"
		"      here: {pos: ofs, type: u2}\n")
	schema, lossy = translate(spec, "one.ksy")
	assert " here_ at ofs from outer" in schema and not lossy, schema


@pytest.mark.parametrize("use", [
	"  - {id: k, type: u1}\n  - {id: row, type: row}\n",
	"  - {id: rows, type: row, repeat: eos}\n",		# the second, by `z`
	"  - {id: k, type: u2}\n  - {id: ks, type: u1, repeat: expr, "
	"repeat-expr: k}\n  - {id: row, type: row}\n",
	"  - {id: k, type: u1}\ninstances: {row: {pos: k, type: row}}\n",
	"  - {id: k, type: u4, if: 1 == 1}\n  - {id: j, type: u1, if: k == 1}\n"
	"  - {id: row, type: row}\n",
])
def test_padding_counted_from_elsewhere_is_said(use: str) -> None:
	"""situ pads from the struct's start, so a struct that may start off a
	multiple is cut at its padding rather than read wrong (26.1903)."""
	schema, lossy = translate(HEAD + use +
		"types:\n  row:\n    seq:\n      - {id: n, type: u1}\n"
		"      - {id: x, size: n}\n      - {id: gap, size: (- _io.pos) % 4}\n"
		"      - {id: z, type: u1}\n", "one.ksy")
	assert "pad_to" not in schema
	assert any("pads the stream to a multiple of 4" in said for said in lossy)


@pytest.mark.parametrize("text", [
	HIGH_FIRST.replace("last - 1]", "last - 2]"),		# groups swapped
	HIGH_FIRST.replace("not _.has_next", "_.has_next"),	# the flag reversed
	HIGH_FIRST.replace("type: b7", "type: b6"),
	HIGH_FIRST.replace(_summed("last", "last", "last - {}"),
	                   _summed("last", "last", "last - {}", 4)),
	HANDED_ON.replace("multiplier * 128", "multiplier * 64"),
])
def test_what_only_resembles_a_number_is_no_number(text: str) -> None:
	"""A run of flagged groups that adds up to something else keeps its
	groups, and what is sized by it is said (26.1904)."""
	assert text not in (HIGH_FIRST, HANDED_ON)
	schema, lossy = translate(HEAD + SIZED + text, "one.ksy")
	assert "varint_type" not in schema and lossy


#: A name, the members one `valid` is on, and what it takes and refuses.
CHECKS: list[tuple[str, str, tuple[str, ...], tuple[str, ...]]] = [
	("one of a list", "  - {id: v, type: u1, valid: {any-of: [4, 9]}}\n",
	 ("04", "09"), ("05", "00")),
	("one of an enum's labels", "  - {id: v, type: u1, enum: kind, "
	 "valid: {in-enum: true}}\nenums: {kind: {1: a, 2: b, 3: c, 7: d}}\n",
	 ("01", "03", "07"), ("00", "04", "08")),
	("one of an enum's labels, by name", "  - {id: v, type: u1, enum: kind, "
	 "valid: {any-of: ['kind::a', 'kind::d']}}\n"
	 "enums: {kind: {1: a, 2: b, 7: d}}\n", ("01", "07"), ("02",)),
	("an expression", "  - {id: v, type: u2, valid: {expr: _ % 4 == 0 or "
	 "_ == 7}}\n", ("0000", "0700", "0801"), ("0100", "0601")),
	("an expression over what is read after it", "  - {id: v, type: u1, "
	 "valid: {expr: _ < w}}\n  - {id: w, type: u1}\n", ("0102",),
	 ("0202", "0100")),
	("bit fields", "  - {id: f, type: b1, valid: true}\n"
	 "  - {id: g, type: b7, valid: {max: 5}}\n", ("85", "80"),
	 ("05", "86")),
	("a number inside a struct", "  - {id: v, type: one, valid: {expr: "
	 "'_.q >= 2 and _.q <= 4'}}\ntypes: {one: {seq: [{id: q, type: u1}]}}\n",
	 ("02", "04"), ("01", "05")),
	("a bound that is a conditional", "  - {id: a, type: u1}\n"
	 "  - {id: v, type: u1, valid: {max: 'a == 1 ? 3 : 7'}}\n",
	 ("0103", "0007"), ("0104", "0008")),
	("a 64-bit number held to another field", "  - {id: a, type: u8}\n"
	 "  - {id: v, type: u8, valid: {min: a.as<u8>}}\n",
	 ("ffffffffffffff7f" "0000000000000080", "00" * 16),
	 ("0000000000000080" "ffffffffffffff7f",)),
	("a bound over the struct's size", "  - {id: v, type: u2, valid: {min: "
	 "_sizeof}}\n  - {id: w, type: u2}\n", ("04000000",), ("03000000",)),
	("a conditional truth", "  - {id: a, type: u1}\n  - {id: v, type: u1, "
	 "valid: {expr: 'a == 1 ? _ < 3 : _ > 7'}}\n", ("0102", "0208"),
	 ("0103", "0207")),
	("what another struct holds", "  - {id: a, type: u1}\n"
	 "  - {id: v, type: one}\ntypes: {one: {seq: [{id: q, type: u1, "
	 "valid: {max: _parent.a}}]}}\n", ("0303", "0300"), ("0304",)),
	("a check that has no member", "  - {id: a, type: u1}\n  - {id: b, "
	 "type: u1}\n  - {size: 0, if: a > 2, valid: {expr: b == 1}}\n",
	 ("0201", "0200", "0301"), ("0300",)),
]


@pytest.mark.parametrize("what, members, taken, refused", CHECKS)
def test_a_check_no_bound_says_is_a_rule(what: str, members: str,
		taken: tuple[str, ...], refused: tuple[str, ...], tmp_path: Path
		) -> None:
	"""What Kaitai refuses is refused, and nothing it takes (26.1905)."""
	schema, lossy = translate(HEAD + members, "one.ksy")
	assert not lossy and ("\nwhen !(" in schema or "[max = parent_a]" in schema
	                      ), f"{what}: {lossy}\n{schema}"
	source = tmp_path / "one.situ"
	source.write_text(schema, encoding="utf-8")
	for target in ("python", "c"):
		built = _run(sys.executable, "-m", "situc", "build", "--target",
		             target, "--out", str(tmp_path), str(source))
		assert built.returncode == 0, schema + built.stderr
	if (compiler := shutil.which("gcc") or shutil.which("cc")) is not None:
		compiled = _run(compiler, "-Wall", "-Wextra", "-Werror", "-c",
		                f"-I{ROOT / 'runtime' / 'c'}", f"-I{tmp_path}",
		                str(tmp_path / "one.c"), "-o", str(tmp_path / "one.o"))
		assert compiled.returncode == 0, schema + compiled.stderr
	(tmp_path / "ask.py").write_text(
		"import sys\nfrom one import top\nfrom situ_runtime import *\n"
		"import inspect\nfor said in sys.argv[1:]:\n"
		"\tdata = bytearray.fromhex(said)\n"
		"\tsize = [len(data)] * ('length' in "
		"inspect.signature(top.at).parameters)\n"
		"\ttry:\n\t\ttop.at(Message(data), 0, *size).validate()\n"
		"\t\tprint('takes')\n\texcept SituError:\n\t\tprint('refuses')\n",
		encoding="utf-8")
	asked = subprocess.run(
		[sys.executable, str(tmp_path / "ask.py"), *taken, *refused],
		capture_output=True, text=True, timeout=60,
		env={"PYTHONPATH": f"{ROOT / 'runtime' / 'python'}"})
	assert asked.stdout.split() == ["takes"] * len(taken) \
		+ ["refuses"] * len(refused), f"{what}: {asked.stderr}\n{schema}"


def test_a_check_situ_has_no_words_for_is_said() -> None:
	"""On a struct held to a number, and a member read only at times."""
	schema, lossy = translate(HEAD + (
		"  - {id: n, type: u1}\n"
		"  - {id: v, type: u1, if: n == 1, valid: {any-of: [1, 3]}}\n"
		"  - {id: s, type: one, valid: 3}\n  - {id: z, type: u1}\n"
		"types:\n  one: {seq: [{id: q, type: u1}]}\n"), "one.ksy")
	assert " z;" in schema, schema
	assert [one for one in lossy if "`valid` is not kept" in one] == lossy \
		and len(lossy) == 2, lossy


def test_what_a_value_s_expression_costs_is_said_of_the_value() -> None:
	"""Values are written after the members, where nothing took notes."""
	schema, lossy = translate(HEAD + (
		"  - {id: a, type: u1}\n  - {id: b, type: u1}\ninstances:\n"
		"  ratio: {value: a / b}\n  power: {value: 1 << b}\n"), "one.ksy")
	assert " ratio at 0" in schema and " power = " in schema, schema
	assert lossy == [
		"top.ratio: divides by `b`, held at one, where Kaitai fails at zero",
		"top.power: shifts by `b`, taken under 64"], lossy


def test_a_type_named_by_the_spec_s_own_id_is_the_spec() -> None:
	schema, lossy = translate(HEAD + (
		"  - {id: n, type: u1}\n  - {id: more, type: top, if: n == 1}\n"),
		"one.ksy")
	assert "not declared" not in "\n".join(lossy), lossy
	assert "case 1: " in schema, schema


def test_what_situ_refuses_is_a_loss_and_not_a_schema_that_fails(
		monkeypatch: pytest.MonkeyPatch) -> None:
	"""The importer cannot know every rule of the language: what is left
	is asked of situ, member by member."""
	import situc.ksy as ksy
	asked: list[Any] = []
	found = getattr(ksy, "_refusal")

	def refuse(schema: str) -> Any:
		if " odd" in schema:
			asked.append(schema)
			line = next(at for at, text in enumerate(schema.split("\n"), 1)
			            if " odd" in text)
			return line, "it is odd"
		return found(schema)

	monkeypatch.setattr(ksy, "_refusal", refuse)
	schema, lossy = translate(HEAD + (
		"  - {id: n, type: u1}\n  - {id: odd, type: u2}\n"
		"  - {id: z, type: u1}\n"), "one.ksy")
	assert asked and "it is odd" in "\n".join(lossy), lossy
	assert " n;" in schema, schema


#: iNES: `size: 16` of a header of 16 bytes made it an arm, which a
#: condition reads nothing out of, so the file was cut short at its trainer.
#: A shorter struct's rest is bytes: `flags` is one byte of its two.
OWN_SIZE = HEAD + (
	"  - {id: header, size: 4, type: header}\n"
	"  - {id: trainer, size: 2, if: header.f6.trainer}\n"
	"  - {id: body, size: header.len}\n"
	"types:\n"
	"  header:\n"
	"    seq:\n"
	"      - {id: len, type: u1}\n"
	"      - {id: f6, size: 1, type: f6}\n"
	"      - {id: flags, size: 2, type: flags}\n"
	"  f6:\n"
	"    seq: [{id: mapper, type: b4}, {id: four, type: b1},\n"
	"          {id: trainer, type: b1}]\n"
	"  flags:\n"
	"    seq: [{id: low, type: u1}]\n")


@pytest.mark.parametrize("message, body_at", [
	("01040700aabb63", 6), ("0100070063", 4)])
def test_a_size_that_is_the_structs_own_is_no_frame(message: str,
		body_at: int, tmp_path: Path) -> None:
	schema, _ = translate(OWN_SIZE, "one.ksy")
	assert "header header;" in schema and "_frame" not in schema, schema
	test_the_reader_gives_it(OWN_SIZE, message, {
		"view.body_offset": body_at, "bytes(view.body)": b"c",
		"view.header.flags.low": 7}, tmp_path)


@pytest.mark.parametrize("inside, kept", [
	("{id: a, type: u1}, {id: b, type: u1, if: a == 1}", "varies"),
	("{id: a, type: u1}, {id: b, size-eos: true}", "to the end"),
	("{id: a, type: u1}, {id: b, type: u1, valid: _root.n}", "asks up"),
	("{id: a, type: u4}, {id: b, type: u4}", "longer than its size"),
])
def test_a_size_that_says_more_keeps_its_frame(inside: str, kept: str) -> None:
	schema, _ = translate(HEAD + (
		"  - {id: n, type: u1}\n  - {id: h, size: 4, type: held}\n"
		f"types: {{held: {{seq: [{inside}]}}}}\n"), "one.ksy")
	assert "h_frame" in schema, (kept, schema)


def _by_the_byte(last: int = 10) -> str:
	"""Mach-O's `uleb128`: a member to each byte of the number."""
	said = "  uleb:\n    seq:\n      - {id: b1, type: u1}\n" + "".join(
		f"      - {{id: b{at}, type: u1, if: 'b{at - 1} & 0x80 != 0'}}\n"
		for at in range(2, last + 1))
	parts = " + ".join(
		f"((b{at} % 128) << {7 * at - 7})"
		+ (f" + ((b{at} & 0x80 == 0) ? 0 : 0" if at < last else "")
		for at in range(1, last + 1)).replace("? 0 : 0 + ", "? 0 : ")
	return said + ("    instances:\n      value:\n"
	               f"        value: {parts}{')' * (last - 1)}\n")


WRITTEN_OUT = HEAD + ("  - {id: n, type: uleb}\n"
	"  - {id: body, size: n.value}\n  - {id: z, type: u1}\ntypes:\n")


@pytest.mark.parametrize("message, value, after", [
	("026162 07", 2, 7),
	("8200 6162 07", 2, 7),
	("80828000" + "00" * 256 + "09", 256, 9),
	("82808080808080808000 6162 07", 2, 7),
])
def test_a_number_with_a_member_to_each_byte(message: str, value: int,
		after: int, tmp_path: Path) -> None:
	schema, lossy = translate(WRITTEN_OUT + _by_the_byte(), "one.ksy")
	assert len(lossy) == 1 and "one number, without `b1`" in lossy[0], lossy
	(tmp_path / "one.situ").write_text(schema, encoding="utf-8")
	built = _run(sys.executable, "-m", "situc", "build", "--target",
	             "python", "--single-file", "--out", str(tmp_path),
	             str(tmp_path / "one.situ"))
	assert built.returncode == 0, schema + built.stderr
	probe = tmp_path / "probe.py"
	probe.write_text(
		f"import one\nraw = bytearray.fromhex('{message}')\n"
		"view = one.top.at(one.Message(raw), 0, len(raw))\n"
		"print(view.n.value, view.z)\n", encoding="ascii")
	read = _run(sys.executable, str(probe))
	assert read.stdout.split() == [str(value), str(after)], \
		schema + read.stdout + read.stderr


def test_a_shorter_sum_is_another_number() -> None:
	"""One of four bytes is not refused at the fifth: it is left as it is."""
	_, lossy = translate(WRITTEN_OUT + _by_the_byte(4), "one.ksy")
	assert not any("one number" in one for one in lossy), lossy


#: A file held in another, whose places all count from where it begins: a
#: command of it, of its own size, places a table by the file, and what the
#: table holds is read in the file's stream and not the command's.
CARRIED = HEAD + (
	"  - {id: skip, type: u2}\n"
	"  - {id: inner, size: 14, type: inner}\n"
	"types:\n"
	"  inner:\n"
	"    seq:\n"
	"      - {id: magic, type: u1}\n"
	"      - {id: command, size: 3, type: command}\n"
	"  command:\n"
	"    seq:\n"
	"      - {id: at, type: u1}\n"
	"      - {id: num, type: u1}\n"
	"      - {id: own, type: u1}\n"
	"    instances:\n"
	"      mine: {pos: 2, type: u1}\n"
	"      table: {io: _parent._io, pos: at, type: row, repeat: expr,\n"
	"              repeat-expr: num}\n"
	"  row:\n"
	"    seq: [{id: ofs, type: u1}, {id: b, type: u1}]\n"
	"    instances:\n"
	"      name: {pos: ofs, type: name}\n"
	"  name:\n"
	"    seq: [{id: c, type: u1}]\n")


def test_a_place_counts_from_a_struct_further_up(tmp_path: Path) -> None:
	"""`at E from s`, `s` one the member is carried in (26.1601)."""
	schema, lossy = translate(CARRIED, "one.ksy")
	assert " mine at 2 from command;" in schema, schema
	assert " table at at_ from inner;" in schema \
		or " table at at from inner;" in schema, schema
	assert " name at ofs from inner;" in schema, schema
	test_the_reader_gives_it(
		CARRIED, "eeee" "51" "050233" "00" "0a010b02" "0071720000", {
			"bytes(view.inner_frame_inner.command_frame_command.mine)": b"3",
			"[view.inner_frame_inner.command_frame_command.table_view"
			".items(at).name_view.c for at in (0, 1)]":
				[0x71, 0x72]}, tmp_path)


@pytest.mark.parametrize("held, said", [
	# The struct is held by the message and by a frame: two streams.
	("  - {id: one, type: row}\n  - {id: two, size: 4, type: box}\n"
	 "types:\n  box: {seq: [{id: r, type: row}]}\n", "one of several"),
	# A frame's struct holding itself, the second of which starts further in.
	("  - {id: two, size: 4, type: box}\n"
	 "types:\n  box:\n    seq: [{id: n, type: u1}, {id: r, type: row},\n"
	 "          {id: more, type: box, if: n == 1}]\n", "one of several"),
])
def test_a_place_in_more_than_one_stream_is_said(held: str, said: str) -> None:
	schema, lossy = translate(HEAD + held + (
		"  row:\n    seq: [{id: ofs, type: u1}]\n"
		"    instances: {name: {pos: ofs, type: u1}}\n"), "one.ksy")
	assert said in "\n".join(lossy) and " name at" not in schema, schema


def test_a_named_value_is_a_let() -> None:
	"""One that read an arm or a nested number was a struct of no bytes
	handed it, which no condition could name: msgpack's length of a string,
	in one of three members, cut the format short at the string."""
	spec = HEAD + (
		"  - {id: k, type: u1}\n"
		"  - {id: short, type: u1, if: is_short}\n"
		"  - {id: long, type: u2, if: k == 9}\n"
		"  - {id: text, size: len, if: is_short or k == 9}\n"
		"  - {id: z, type: u1}\n"
		"instances:\n"
		"  is_short: {value: k == 8 or k == 7}\n"
		"  len: {value: 'is_short ? short : long'}\n")
	schema, _ = translate(spec, "one.ksy")
	assert "let u64 len_ = " in schema and "computed" not in schema, schema
	assert " z;" in schema, schema


TRAILER = ("types:\n  tail:\n    seq: [{id: a, type: u1}, {id: b, type: u2}]\n"
           "    instances: {more: {value: a + 1}}\n")


def test_a_trailer_is_the_end_of_the_struct(tmp_path: Path) -> None:
	"""One found from the file's end was left out, `_io`: the tag of an MP3,
	the footer of a TGA (26.1967)."""
	schema, lossy = translate(HEAD + (
		"  - {id: k, type: u1}\ninstances:\n"
		"  foot: {pos: _io.size - 4, type: tail}\n" + TRAILER), "one.ksy")
	assert len(lossy) == 1 and "from the file's end" in lossy[0], lossy
	assert "before_foot[remaining];\n\ttail foot;\n\tu8 foot_rest[1];" in schema
	(tmp_path / "one.situ").write_text(schema, encoding="utf-8")
	built = _run(sys.executable, "-m", "situc", "build", "--target",
	             "python", "--single-file", "--out", str(tmp_path),
	             str(tmp_path / "one.situ"))
	assert built.returncode == 0, schema + built.stderr
	probe = tmp_path / "probe.py"
	probe.write_text(
		"import one\nraw = bytearray.fromhex('01aabb0203000c')\n"
		"view = one.top.at(one.Message(raw), 0, len(raw))\n"
		"print(view.foot.a, view.foot.b, view.foot.more)\n",
		encoding="ascii")
	read = _run(sys.executable, str(probe))
	assert read.stdout.split() == ["2", "3", "3"], read.stdout + read.stderr


@pytest.mark.parametrize("spec", [
	# Bytes that already run to the end, where the two overlap.
	"  - {id: k, type: u1}\n  - {id: rest, size-eos: true}\ninstances:\n"
	"  foot: {pos: _io.size - 3, type: tail}\n",
	"  - {id: ks, type: u1, repeat: eos}\ninstances:\n"
	"  foot: {pos: _io.size - 3, type: tail}\n",
	# Two, of which neither is behind the other.
	"  - {id: k, type: u1}\ninstances:\n"
	"  foot: {pos: _io.size - 3, type: tail}\n"
	"  low: {pos: _io.size - 9, type: u1}\n",
	# Past the end, and only sometimes there.
	"  - {id: k, type: u1}\ninstances:\n"
	"  foot: {pos: _io.size - 2, type: tail}\n",
	"  - {id: k, type: u1}\ninstances:\n"
	"  foot: {pos: _io.size - 3, type: tail, if: k == 1}\n",
])
def test_a_trailer_that_is_not_the_end_alone_is_said(spec: str) -> None:
	schema, lossy = translate(HEAD + spec + TRAILER, "one.ksy")
	assert " foot;" not in schema, schema
	assert any("foot" in one for one in lossy), lossy


@pytest.mark.parametrize("said, message, values", [
	# As many bytes, of bytes and of text, and not.
	("  - {id: m, size: 2}\n  - {id: t, type: str, size: 2}\ninstances:\n"
	 "  one: {value: 'm == [0x54, 82]'}\n  two: {value: 't == \"RT\"'}\n"
	 "  three: {value: 'm != [0x54, 82] or t == \"RS\"'}\n",
	 "54525254", {"view.one": 1, "view.two": 1, "view.three": 0}),
	# Another length is another value, whatever the bytes.
	("  - {id: m, size: 2}\ninstances:\n  one: {value: 'm == [1, 2, 3]'}\n"
	 "  two: {value: 'm != [1]'}\n", "0102", {"view.one": 0, "view.two": 1}),
	# A length a field says is compared with the rest.
	("  - {id: n, type: u1}\n  - {id: m, size: n}\n"
	 "  - {id: z, type: u1, if: 'm == [1, 2]'}\n  - {id: y, type: u1}\n"
	 "instances: {one: {value: 'm == [1, 2]'}}\n",
	 "0301020305", {"view.one": 0, "view.y": 5}),
	("  - {id: n, type: u1}\n  - {id: m, size: n}\n"
	 "  - {id: z, type: u1, if: 'm == [1, 2]'}\n  - {id: y, type: u1}\n"
	 "instances: {one: {value: 'm == [1, 2]'}}\n",
	 "0201020405", {"view.one": 1, "view.y": 5}),
	# Through a struct held.
	("  - {id: h, type: held}\ninstances: {one: {value: 'h.m == [7, 8]'}}\n"
	 "types: {held: {seq: [{id: k, type: u1}, {id: m, size: 2}]}}\n",
	 "010708", {"view.one": 1}),
])
def test_bytes_compared_with_bytes_written_out(
		said: str, message: str, values: dict[str, object],
		tmp_path: Path) -> None:
	"""`magic == [0x54, 0x52]` was left out, "`[` in an expression", and
	`== 'MM'` with it (26.1968)."""
	schema, lossy = translate(HEAD + said, "one.ksy")
	assert not any("in an expression" in one for one in lossy), lossy
	(tmp_path / "one.situ").write_text(schema, encoding="utf-8")
	built = _run(sys.executable, "-m", "situc", "build", "--target",
	             "python", "--single-file", "--out", str(tmp_path),
	             str(tmp_path / "one.situ"))
	assert built.returncode == 0, schema + built.stderr
	probe = tmp_path / "probe.py"
	probe.write_text(
		f"import one\nraw = bytearray.fromhex('{message}')\n"
		"try: view = one.top.at(one.Message(raw), 0, len(raw))\n"
		"except TypeError: view = one.top.at(one.Message(raw), 0)\n"
		f"print([{', '.join(values)}])\n", encoding="ascii")
	read = _run(sys.executable, str(probe))
	assert read.stdout.strip() == repr(list(values.values())), \
		schema + read.stdout + read.stderr


def test_a_switch_over_strings(tmp_path: Path) -> None:
	"""PNG's chunks were bytes, their bodies chosen by `type`, which is
	`type_raw.to_s('ASCII')`; and OpenSSH's keys nothing (26.1969)."""
	schema, lossy = translate(HEAD + (
		"  - {id: rows, type: row, repeat: expr, repeat-expr: 4}\n"
		"types:\n  row:\n    seq:\n      - {id: raw, size: 2}\n"
		"      - {id: name, type: named}\n"
		"      - {id: body, size: 2, type: {switch-on: kind, cases: "
		"{'\"AB\"': one, \"'CD'\": two}}}\n"
		"      - {id: more, type: {switch-on: name.text, cases: "
		"{'\"xyz\"': one, '\"\"': two, _: named}}}\n"
		"    instances: {kind: {value: raw.to_s('ASCII')}}\n"
		"  named: {seq: [{id: n, type: u1}, "
		"{id: text, type: str, size: n, encoding: ASCII}]}\n"
		"  one: {seq: [{id: a, type: u2}]}\n"
		"  two: {seq: [{id: b, type: u1}, {id: c, type: u1}]}\n"), "one.ksy")
	assert "body_ab;\t// \"AB\"" in schema, schema
	assert not any("body" in one or "more" in one for one in lossy), lossy
	(tmp_path / "one.situ").write_text(schema, encoding="utf-8")
	built = _run(sys.executable, "-m", "situc", "build", "--target",
	             "python", "--single-file", "--out", str(tmp_path),
	             str(tmp_path / "one.situ"))
	assert built.returncode == 0, schema + built.stderr
	raw = (b"AB\x03xyz\x01\x02\x03\x04" b"CD\x00\x05\x06\x07\x08"
	       b"CD\x03xyw\x05\x06\x01q" b"EF\x02xy\x05\x06\x00")
	probe = tmp_path / "probe.py"
	probe.write_text(
		f"import one\nraw = bytearray({raw!r})\n"
		"view = one.top.at(one.Message(raw), 0, len(raw))\nview.validate()\n"
		"a, b, c, d = [view.rows(at) for at in range(4)]\n"
		"print(a.body.body_body_ab.a, a.more.more_more_xyz.a, "
		"b.body.body_body_cd.b, b.more.more_more_2.c, "
		"c.body.body_body_cd.c, bytes(c.more.more_more_other.text), "
		"d.more.more_more_other.n)\n", encoding="ascii")
	read = _run(sys.executable, str(probe))
	assert read.stdout.split() == ["513", "1027", "5", "8", "6", "b'q'", "0"], \
		schema + read.stdout + read.stderr

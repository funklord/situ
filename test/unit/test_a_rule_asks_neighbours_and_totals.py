"""`all(a, b in s.run: ...)` and `sum(r in s.run: ...)` in a `when` (26.1571).

Records in order of a key, extents that do not overlap, a total the header
states: what a format says of neighbours and of all of them, which a rule
asked of one element alone cannot. Each case is judged by hand, and every
reader held to it.
"""
from __future__ import annotations

import random
from pathlib import Path
from typing import Any

import pytest

import fourway
from every_schema import load_schema
from situc.diagnostics import SituError, Source
from situc.layout import solve
from situc.parser import parse
from situc.resolve import resolve
from situc.unparse import expr_to_source
from situc.wellformed import check
from test_a_generated_inflate import _module, _situc
from test_a_rule_body_reads_an_element_by_position import _tshark
from test_walker_c import COMPILER, VERDICT, _build_driver, c_verdict, image_for, python_verdict

HEAD = """target buffer;
endian big;
bit_order msb_first;
enum kind : u8 { low = 0, mid = 1, high = 2, top = 9 }
struct extent {
	u8  at;
	u8  size;
	i8  shift;
	u4  flags;
	u4  rank;
	kind class;
	u8  length;
	u8  data[length];
}
struct file { u8 total; extent extents[remaining]; }
when """


def _file(total: int, *rows: "tuple[int, ...]") -> bytes:
	"""Rows of at, size, shift, rank, class; the data a byte each or none."""
	made = bytes([total])
	for at, size, shift, rank, kind, *data in rows:
		made += bytes([at, size, shift & 0xFF, 0xA0 | rank, kind, len(data),
		               *data])
	return made


def _row(at: int = 0, size: int = 0, shift: int = 0, rank: int = 0,
		kind: int = 0, *data: int) -> "tuple[int, ...]":
	return (at, size, shift, rank, kind, *data)


#: name -> (the rule, (a message, what `file` says)...).
RULES: dict[str, tuple[Any, ...]] = {
	"ascending": ("!all(a, b in file.extents: a.at < b.at)",
		(_file(0), "0"), (_file(0, _row(5)), "0"),
		(_file(0, _row(5), _row(6, 0, 0, 0, 0, 1, 2), _row(9)), "0"),
		(_file(0, _row(5), _row(5)), "2"),
		(_file(0, _row(5), _row(9), _row(8)), "2")),
	"overlap": ("any(a, b in file.extents: a.at + a.size > b.at)",
		(_file(0, _row(0, 200), _row(200, 100), _row(255, 9)), "2"),
		(_file(0, _row(0, 200), _row(200, 55), _row(255, 255)), "0"),
		(_file(0, _row(250, 255)), "0")),
	"falls": ("count(a, b in file.extents: b.at < a.at) > 1",
		(_file(0, _row(3), _row(2), _row(1)), "2"),
		(_file(0, _row(3), _row(2), _row(4)), "0")),
	"signed": ("!all(a, b in file.extents: b.shift - a.shift == 1)",
		(_file(0, _row(0, 0, -2), _row(0, 0, -1), _row(0, 0, 0)), "0"),
		(_file(0, _row(0, 0, 127), _row(0, 0, -128)), "2")),
	"bits": ("any(a, b in file.extents: a.rank == b.rank && a.at != 7)",
		(_file(0, _row(1, 0, 0, 3), _row(1, 0, 0, 3)), "2"),
		(_file(0, _row(7, 0, 0, 3), _row(1, 0, 0, 3)), "0"),
		(_file(0, _row(1, 0, 0, 3), _row(1, 0, 0, 4)), "0")),
	"classes": ("any(a, b in file.extents: a.class > b.class)",
		(_file(0, _row(0, 0, 0, 0, 0), _row(0, 0, 0, 0, 9)), "0"),
		(_file(0, _row(0, 0, 0, 0, 9), _row(0, 0, 0, 0, 2)), "2")),
	"of_the_file": ("any(a, b in file.extents: a.at + file.total == b.at)",
		(_file(3, _row(1), _row(4)), "2"), (_file(3, _row(4), _row(1)), "0")),
	"sum": ("sum(e in file.extents: e.size) != file.total",
		(_file(0), "0"), (_file(1), "2"),
		(_file(255, _row(0, 200), _row(0, 55, 0, 0, 0, 1)), "0"),
		(_file(44, _row(0, 200), _row(0, 100)), "2")),
	"products": ("sum(e in file.extents: e.at * e.size + 1) > 65000",
		(_file(0, _row(255, 255)), "2"),
		(_file(0, _row(255, 127), _row(255, 127)), "0"),
		(_file(0, _row(255, 127), _row(255, 128)), "2")),
	"sum_of_truths": ("sum(e in file.extents: e.at > e.size) == 2",
		(_file(0, _row(2, 1), _row(1, 2), _row(9, 1)), "2"),
		(_file(0, _row(2, 1), _row(1, 2)), "0")),
	"together": ("""sum(e in file.extents: e.size) == file.total
	&& all(a, b in file.extents: a.at <= b.at)
	&& count(e in file.extents: e.length > 0) == 1""",
		(_file(5, _row(1, 2), _row(1, 3, 0, 0, 0, 7)), "2"),
		(_file(5, _row(2, 2), _row(1, 3, 0, 0, 0, 7)), "0"),
		(_file(4, _row(1, 2), _row(1, 3, 0, 0, 0, 7)), "0")),
}


def _schema(tmp_path: Path, name: str) -> Path:
	path = tmp_path / "unit.situ"
	path.write_text(f'{HEAD}{RULES[name][0]}\n\trefuse rule "no";\n',
	                encoding="ascii")
	return path


@pytest.mark.skipif(not fourway.COMPLETE, reason="needs all four toolchains")
@pytest.mark.parametrize("name", sorted(RULES))
def test_four_backends_ask_it(name: str, tmp_path: Path) -> None:
	command = fourway.build(tmp_path, _schema(tmp_path, name))
	for data, want in RULES[name][1:]:
		for one, argv in command.items():
			said = fourway.answers(argv, data, tmp_path) \
				.split("-- file\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {want}" in said, (one, data.hex())


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("name", sorted(RULES))
def test_both_walkers_ask_it(name: str, tmp_path: Path) -> None:
	path   = _schema(tmp_path, name)
	parsed = load_schema(path)
	shape  = list(resolve(parsed, solve(parsed)).structs).index("file")
	blob   = image_for(path)
	drive = _build_driver(tmp_path, blob, VERDICT)
	for data, want in RULES[name][1:]:
		assert python_verdict(blob, data, shape) == want, data.hex()
		assert c_verdict(tmp_path, blob, data, shape, drive) == want, data.hex()


@pytest.mark.parametrize("name", sorted(RULES))
def test_the_dissector_asks_it(name: str, tmp_path: Path) -> None:
	cases = RULES[name][1:]
	said  = _tshark(tmp_path, _schema(tmp_path, name), "file",
	                [data for data, _ in cases])
	assert ["Expert Info" in frame for frame in said] \
		== [want == "2" for _, want in cases]


def test_a_total_of_wide_numbers(tmp_path: Path) -> None:
	"""Past 32 bits, where C's tally of any other rule ends."""
	path = tmp_path / "unit.situ"
	path.write_text("""target buffer;
endian big;
bit_order msb_first;
struct part { u32 size; }
struct file { u64 total; part parts[remaining]; }
when sum(p in file.parts: p.size) != file.total
	refuse total "the parts are the file";
when any(p in file.parts: p.size == 0) refuse empty "a part holds something";
""", encoding="ascii")
	parsed = load_schema(path)
	shape  = list(resolve(parsed, solve(parsed)).structs).index("file")
	blob   = image_for(path)
	drive = _build_driver(tmp_path, blob, VERDICT)
	draw   = random.Random(1571)
	cases  = []
	for count in (0, 1, 2, 3, 40):
		sizes = [draw.randrange(1 << 31, 1 << 32) for _ in range(count)]
		for off in (0, 1, -1, 1 << 32):
			total = sum(sizes) + off
			if total >= 0:
				cases.append((total.to_bytes(8, "big") + b"".join(
					one.to_bytes(4, "big") for one in sizes),
					"2" if off else "0"))
	if fourway.COMPLETE and COMPILER is not None:
		command = fourway.build(tmp_path, path)
		for data, want in cases:
			assert c_verdict(tmp_path, blob, data, shape, drive) == want, data.hex()
			for one, argv in command.items():
				said = fourway.answers(argv, data, tmp_path) \
					.split("-- file\n")[1].split("\n-- ")[0].splitlines()
				assert f"validate {want}" in said, (one, data.hex())
	_situc(tmp_path, "build", "--target", "python", str(path))
	module = _module(tmp_path / "unit.py")
	for data, want in cases:
		assert python_verdict(blob, data, shape) == want, data.hex()
		view = module.file.at(module.Message(bytearray(data)), 0, len(data))
		assert bool(view.messages()) == (want == "2"), data.hex()


def _checked(rule: str) -> Any:
	parsed = parse(Source("t", f'{HEAD}{rule}\n\trefuse rule "no";\n'))
	check(parsed)
	resolve(parsed, solve(parsed))
	return next(iter(parsed.whens())).expr


@pytest.mark.parametrize("name", sorted(RULES))
def test_it_is_written_as_it_is_read(name: str) -> None:
	text = expr_to_source(_checked(RULES[name][0]))
	assert expr_to_source(_checked(text)) == text


@pytest.mark.parametrize("rule, why", [
	("all(a, b in file.extents: b.at > 3)", "asks nothing of it"),
	("all(a, a in file.extents: a.at > 3)", "both elements are called"),
	("sum(a, b in file.extents: a.at) > 3", "asks one element at a time"),
	("unique(a, b in file.extents: a.at)", "asks one element at a time"),
	("after(a, b in file.extents: a.at > 1, b.at > 1)",
	 "asks one element at a time"),
	("any(a, b in file.extents: a.data == b.data)",
	 "not a number of the element before"),
	("sum(e in file.extents: e.shift) > 3", "may be negative"),
	("sum(e in file.extents: e.at << 56) > 3", "may pass 63 bits"),
	("any(a, b in file.extents: c.at > a.at)", "not a member of `b`"),
])
def test_what_it_does_not_take(rule: str, why: str) -> None:
	with pytest.raises(SituError) as refused:
		_checked(rule)
	told = refused.value.diagnostic
	assert why in told.message + " " + " ".join(told.notes), told


def _archive(overlapped: bool) -> "tuple[bytes, int, int, int]":
	"""Two files `zipfile` wrote, or the directory made to name one's bytes
	twice, as an overlapping bomb's does: bytes, entries, offset, size."""
	import io
	import struct
	import zipfile
	held = io.BytesIO()
	with zipfile.ZipFile(held, "w", zipfile.ZIP_DEFLATED) as made:
		made.writestr("a", bytes(4000))
		made.writestr("b", random.Random(1).randbytes(300))
	data = held.getvalue()
	end  = data.rindex(b"PK\5\6")
	size, at = struct.unpack_from("<II", data, end + 12)
	count = 2
	if overlapped:
		entries = data[at:at + size]
		last    = entries[entries.rindex(b"PK\1\2"):]
		count   = 3
		data    = data[:at] + entries + last + struct.pack(
			"<4sHHHHIIH", b"PK\5\6", 0, 0, 3, 3, size + len(last), at, 0)
		size   += len(last)
	return data, count, at, size


@pytest.mark.parametrize("overlapped, want", [(False, "0"), (True, "2")])
def test_a_zip_states_no_bytes_twice(overlapped: bool, want: str,
		tmp_path: Path) -> None:
	from every_schema import ROOT
	path = ROOT / "example" / "zip" / "zip.situ"
	data, count, at, size = _archive(overlapped)
	_situc(tmp_path, "build", "--target", "python", "--layer", "edit", str(path))
	module = _module(tmp_path / "zip.py")
	whole  = module.archive.at(module.Message(bytearray(data)), 0, len(data))
	assert whole.end.total_entries == count and whole.end.cd_size == size
	try:
		whole.directory_view.validate()
		said = "0"
	except module.ConstraintError as why:
		assert "entries_overlap" in str(why)
		said = "2"
	assert said == want
	parsed = load_schema(path)
	shape  = list(resolve(parsed, solve(parsed)).structs).index("archive")
	assert python_verdict(image_for(path), data, shape) == want


ARGUED = """target buffer;
endian little;
struct item { u8 kind; u8 size; u8 data[size]; }
struct flat { u16 tag; }
struct list {
	parameter u16 count [stream];
	parameter u8  most  [stream];
	item items[count];
}
when any(i in list.items: i.kind == 0) refuse zero "z";
when count(i in list.items: i.kind == 1) > 1 refuse twice "t";
when any(i in list.items: i.size > list.most) refuse big "b";
when sum(i in list.items: i.size) > 4 refuse full "f";
when !all(a, b in list.items: a.kind <= b.kind) refuse order "o";
struct fixed_list {
	parameter u16 count [stream];
	flat items[count];
}
when any(i in fixed_list.items: i.tag == 0) refuse zero2 "z";
when !all(a, b in fixed_list.items: a.tag < b.tag) refuse order2 "o";
struct file {
	u16 n;
	u8  most;
	list(count = n, most = most) inner;
	u16 m;
	fixed_list(count = m) tags;
}
"""


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs all four toolchains")
def test_a_shared_walk_is_handed_its_structs_arguments(tmp_path: Path) -> None:
	"""A run counted by an argument, and a rule reading one."""
	path = tmp_path / "unit.situ"
	path.write_text(ARGUED, encoding="ascii")
	parsed  = load_schema(path)
	shape   = list(resolve(parsed, solve(parsed)).structs).index("file")
	blob    = image_for(path)
	drive = _build_driver(tmp_path, blob, VERDICT)
	command = fourway.build(tmp_path, path)
	tags    = " 0200 0100 0200"
	for text, want in (("0300 09 0100 02 01 09 0300" + tags, "0"),
	                   ("0300 09 0100 0100 0300" + tags, "2"),
	                   ("0100 00 0101 07" + tags, "2"),
	                   ("0200 09 0103 070707 0202 0707" + tags, "2"),
	                   ("0200 09 0200 0100" + tags, "2"),
	                   ("0000 00 0200 0500 0500", "2"),
	                   ("0000 00 0200 0500 0600", "0"),
	                   ("0000 00 0100 0000", "2")):
		data = bytes.fromhex(text)
		assert python_verdict(blob, data, shape) == want, text
		assert c_verdict(tmp_path, blob, data, shape, drive) == want, text
		for one, argv in command.items():
			said = fourway.answers(argv, data, tmp_path) \
				.split("-- file\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {want}" in said, (one, text)


#: What the first version got wrong, each found by asking the rules in every
#: context rather than one (26.1571): the schema, and messages with verdicts.
CONTEXTS: dict[str, tuple[Any, ...]] = {
	# An arm's member is added where that arm is, and is not a truth. Two
	# rules through one arm, in one walk.
	"through_an_arm": ("""struct p { u8 x; u8 y; }
struct el {
	u8 k;
	variant v switch (k) { case 1: p p; case 2: u8 one; default: error; }
}
struct file { el items[remaining]; }
when sum(e in file.items: e.v.p.x) > 9 refuse total "t";
when sum(e in file.items: e.v.p.x * 2 + 1) == 8 refuse eight "t";
when sum(e in file.items: e.v.p.y > 3) == 2 refuse two "t";
when any(a, b in file.items: a.k == b.v.p.x) refuse before "t";
""", ("010400 0263 010500", "0"), ("010400 0263 010600", "2"),
		("0263 010300", "2"), ("010304 010405", "2"), ("010304 010403", "0"),
		("010300 010100", "2"), ("0263 010200", "2"), ("0263", "0")),
	"in_a_namespace": ("""namespace ns {
struct file { u8 items_n; item items[items_n]; }
struct item { u8 k; }
when !all(a, b in file.items: a.k <= b.k) refuse order "o";
when sum(e in file.items: e.k) > 5 refuse total "t";
}
""", ("020203", "0"), ("020302", "2"), ("020204", "2")),
	"of_argued_elements": ("""struct el { parameter u8 w [stream]; u8 d[w]; u8 k; }
struct file { u8 w; el(w = w) items[remaining]; }
when !all(a, b in file.items: a.k <= b.k) refuse order "o";
when sum(e in file.items: e.k) > 9 refuse total "t";
when any(e in file.items: e.k == file.items[1].k && e.k == 4) refuse four "f";
""", ("01 0902 0903", "0"), ("01 0903 0102", "2"), ("02 090904 090906", "2"),
		("00 0204", "2"), ("00 020305", "2"), ("00 0203", "0")),
	"of_argued_keys": ("""struct el { parameter u8 w [stream, max = 3]; u8 d[w]; u8 k; }
struct file { u8 w [max = 3]; u8 n; el(w = w) items[n]; }
when !unique(e in file.items: e.k) refuse twice "t";
""", ("01 02 0902 0903", "0"), ("01 02 0902 0802", "2")),
	"beside_a_constant": ("""const lim = 4;
struct item { u8 k; }
struct file { u8 z; item items[remaining]; }
when file.z > lim refuse big "b";
when any(a, b in file.items: a.k + lim < b.k) refuse jump "j";
when sum(e in file.items: e.k + lim) > 20 refuse total "t";
""", ("04 0105", "0"), ("05 0105", "2"), ("04 0106", "2"),
		("04 01020304", "2")),
	# A run of a stated number has no count to ask, and every rule over one
	# did not compile in any reader: GPT's MBR has four partitions (26.1576).
	"of_a_stated_number": ("""struct item { u8 k; }
struct file { u8 z; item items[3]; u8 tail; }
when !all(a, b in file.items: a.k <= b.k) refuse order "o";
when sum(e in file.items: e.k) > 9 refuse total "t";
when count(e in file.items: e.k == 0) == 3 refuse empty "e";
when !unique(e in file.items: e.k) refuse twice "w";
when any(e in file.items: e.k + 2 == file.items[2].k) refuse step "s";
""", ("00 010205 00", "0"), ("00 010502 00", "2"), ("00 030406 00", "2"),
		("00 000000 00", "2"), ("00 010105 00", "2"), ("00 010203 00", "2")),
	# An element by its position in arithmetic, beside a member, a nested
	# one and another position: each crashed four generators, a bare
	# comparison with a constant alone being lifted (26.1587). An element
	# not there makes its comparison false, so `!` of it is true.
	"by_position": ("""struct head { u8 w; }
struct item { u8 k; u8 v; }
struct file { u8 n; head h; item r[n]; u8 tail[remaining]; }
when file.r[0].v + 1 > 9 refuse high "h";
when file.r[0].k == file.r[1].k refuse same "s";
when file.r[1].v > file.h.w && file.n < 3 refuse wide "w";
when file.r[2].k & 1 refuse odd "o";
when file.n == 4 && !(file.r[4].k < 9) refuse absent "a";
""", ("00 00", "0"), ("01 00 0108", "0"), ("01 00 0109", "2"),
		("02 05 0100 0205", "0"), ("02 05 0100 0206", "2"),
		("02 05 0100 0100", "2"), ("03 00 0100 0200 0400", "0"),
		("03 00 0100 0207 0400", "0"), ("03 00 0100 0200 0500", "2"),
		("04 00 0100 0200 0400 0400", "2")),
	# A run of a stated number the data moves: its rule asked `_offset`,
	# which C++, Rust and Python do not write for one (26.1587).
	"stated_and_moved": ("""struct item { u8 k; }
struct file { u8 n; u8 pad[n]; item r[2]; u8 tail; }
when any(a, b in file.r: a.k > b.k) refuse order "o";
when !unique(e in file.r: e.k) refuse twice "t";
""", ("00 0102 00", "0"), ("02 0909 0102 00", "0"), ("02 0102 0201 00", "2"),
		("01 09 0303 00", "2")),
	# A scalar of a nested struct, read before the walk, over a `while` run
	# the data places: GIF's screen width and its blocks (26.1577).
	"outer_through_a_nested_struct": ("""struct head { u8 w; u8 h; }
struct item { u8 k; }
struct file { head hd; u8 n; u8 pad[n]; item items[] while (k != 0); }
when any(e in file.items: e.k > file.hd.w) refuse big "b";
when count(e in file.items: e.k == file.hd.h) > 1 refuse twice "t";
""", ("0502 01 aa 030200", "0"), ("0502 00 0600", "2"),
		("0502 02 aabb 020200", "2"), ("0502 00 01020300", "0"),
		("0902 03 aabbcc 0900", "0")),
	# A member of an arm handed arguments, where nothing the arguments size
	# stands before it: DHCP's option length behind its code (26.1575).
	"through_an_argued_arm": ("""struct nothing { }
struct data { parameter u8 code [stream]; u8 length; u8 d[length]; }
struct el {
	u8 k;
	variant v switch (k) { case 0: nothing none; default: data(code = k) data; }
}
struct file { el items[remaining]; }
when any(e in file.items: e.k == 61 && e.v.data.length < 2) refuse short "s";
when sum(e in file.items: e.v.data.length) > 6 refuse long "l";
""", ("00 3d020102 00", "0"), ("3d0101", "2"), ("0101ff 3d020102", "0"),
		("0104ffffffff 0103ffffff", "2"), ("00", "0")),
}


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs all four toolchains")
@pytest.mark.parametrize("name", sorted(CONTEXTS))
def test_it_is_asked_in_every_context(name: str, tmp_path: Path) -> None:
	text, *cases = CONTEXTS[name]
	path = tmp_path / "unit.situ"
	path.write_text(f"target buffer;\nendian big;\n{text}", encoding="ascii")
	parsed = load_schema(path)
	shapes = list(resolve(parsed, solve(parsed)).structs)
	top    = next(one for one in shapes if one.split("::")[-1] == "file")
	blob   = image_for(path)
	drive  = _build_driver(tmp_path, blob, VERDICT)
	command = fourway.build(tmp_path, path)
	for told, want in cases:
		data  = bytes.fromhex(told)
		shape = shapes.index(top)
		assert python_verdict(blob, data, shape) == want, told
		assert c_verdict(tmp_path, blob, data, shape, drive) == want, told
		for one, argv in command.items():
			said = fourway.answers(argv, data, tmp_path) \
				.split(f"-- {top}\n")[1].split("\n-- ")[0].splitlines()
			assert f"validate {want}" in said, (one, told)


def test_a_member_its_arguments_place_is_not_read(tmp_path: Path) -> None:
	"""Where the arm's argument sizes a run before the member, no rule
	reads it: its place is the argument's, which the rule does not have
	(26.1575)."""
	path = tmp_path / "unit.situ"
	path.write_text("""target buffer;
struct nothing { }
struct data { parameter u8 code [stream]; u8 d[code]; u8 length; }
struct el {
	u8 k;
	variant v switch (k) { case 0: nothing none; default: data(code = k) data; }
}
struct file { el items[remaining]; }
when any(e in file.items: e.v.data.length < 2) refuse short "s";
""", encoding="ascii")
	with pytest.raises(SituError, match = "is not one nested struct"):
		check(parse(Source(str(path), path.read_text())))


def test_the_dissector_reads_a_nested_header(tmp_path: Path) -> None:
	"""The dissector reads `file.hd.w` before the walk too (26.1577)."""
	text, *cases = CONTEXTS["outer_through_a_nested_struct"]
	path = tmp_path / "unit.situ"
	path.write_text(f"target buffer;\nendian big;\n{text}", encoding="ascii")
	said = _tshark(tmp_path, path, "file",
	               [bytes.fromhex(told) for told, _ in cases])
	assert ["Expert Info" in frame for frame in said] \
		== [want == "2" for _, want in cases]


def test_a_position_beside_a_total_is_refused(tmp_path: Path) -> None:
	"""Two walks in one comparison, neither holding the other's answer: it
	crashed `situc build` (26.1587)."""
	path = tmp_path / "unit.situ"
	path.write_text(HEAD + "sum(e in file.extents: e.size) > "
	                "file.extents[0].size refuse rule \"no\";\n",
	                encoding="ascii")
	with pytest.raises(SituError, match = "compared with a total over a run"):
		check(parse(Source(str(path), path.read_text())))


def test_the_dissector_asks_by_position(tmp_path: Path) -> None:
	"""All but the bits of a member in a rule's body, which it declines and
	says so where the rule would be."""
	text, *cases = CONTEXTS["by_position"]
	text  = text.replace('when file.r[2].k & 1 refuse odd "o";\n', "")
	cases = [(told, want) for told, want in cases if told != "03 00 0100 0200 0500"]
	path = tmp_path / "unit.situ"
	path.write_text(f"target buffer;\nendian big;\n{text}", encoding="ascii")
	said = _tshark(tmp_path, path, "file",
	               [bytes.fromhex(told) for told, _ in cases])
	assert ["Expert Info" in frame for frame in said] \
		== [want == "2" for _, want in cases]

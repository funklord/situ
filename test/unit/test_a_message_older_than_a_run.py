"""`[since = N]` on a member that is not one scalar (section 19.4, 26.1792).

A run, a nested struct, a run of them, a varint, a number in text: each is in
a message from version N on and no part of an older one. Shapes by versions by
messages cut short, asked of the four backends and both walkers.

The oracle is written by hand: a message of version `k` is the plain struct of
the members `since <= k` names, so the same bytes are asked of both, in every
reader. That the readers agree with each other says less, since the four share
the layout and one arithmetic.
"""

from __future__ import annotations

import difflib
import os
import random
import re
import subprocess
import sys
from collections.abc import Iterator
from functools import cache
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import fourway						# noqa: E402
from situc.diagnostics import SituError			# noqa: E402
from situc.layout import solve				# noqa: E402
from situc.pack import pack				# noqa: E402
from situc.parser import parse_text			# noqa: E402
from situc.resolve import resolve			# noqa: E402
from situc.traverse import invalidating_members		# noqa: E402
from test_walker_c import (COMPILER, VERDICT, _build_driver,	# noqa: E402
                           c_verdict, python_verdict)
from walker import report				# noqa: E402
from walker.image import load				# noqa: E402

PREAMBLE = """target buffer;
endian big;
bit_order msb_first;
varint_type leb { encoding = leb128; max_bits = 32; }
varint_type tight { encoding = leb128; max_bits = 32; minimal; }
enum col : u8 { red = 1, blue = 2, default = error, }
enum wide : u16 { red = 258, blue = 515, default = error, }
struct r { u8 a [max = 200]; u16 b [max = 40000]; }
struct vs { u8 k [max = 9]; u8 e[k]; }
struct told { parameter u8 by [stream]; u8 k; u8 e[by]; }
struct deep { r q; vs w[q.a & 1]; }
"""

LAST = 4

#: Each shape's members after `u8 ver`, `N:` before the version one arrives in.
SHAPES = {
	# runs of numbers
	"bytes":      "u8 n; 2: u8 d[n]; 3: u8 z",
	"words":      "u8 n; 2: u16 d[n]; 3: r one",
	"signed":     "u8 n; 2: i16 d[n]; 2: u8 z",
	"floats":     "u8 n; 2: f32 d[n]; 2: u8 z",
	"secret":     "u8 n; 2: u8 d[n] [secret]; 2: u8 z",
	"told":       "u8 n; 2: told(by = n) d; 2: u8 z",
	"tolds":      "u8 n; 2: told(by = n) d[2]; 2: u8 z",
	"n tolds":    "u8 n; 2: told(by = n) d[n]; 2: u8 z",
	"little":     "u8 n; 2: u16 d[n] [endian = little]; 2: u16 z [endian = little]",
	"sums":       "u8 n; 2: u8 d[n * 2 + 1]; 2: u8 z",
	"four":       "u8 n; 2: u8 d[4]; 3: u8 z",
	"two words":  "u8 n; 2: u16 d[2]; 2: u16 z",
	"two longs":  "u8 n; 2: u64 d[2]; 2: u8 z",
	"the rest":   "u8 n; 2: u8 d[remaining]",
	"rest words": "u8 n; 2: u16 d[remaining]",
	"rest less":  "u8 n; 2: u8 d[max(remaining, 1) - 1]; 2: u8 z",
	"until":      'u8 n; 2: u8 d[] until ";"; 3: u8 z',
	"before":     'u8 n; 2: u8 d[] before ";"; 3: u8 z',
	"at most":    'u8 n; 2: u8 d[] until ";" max 3; 2: u8 z',
	"by version": "2: u8 d[ver]; 2: u8 z",
	# structs and runs of them
	"struct":     "u8 n; 2: r d; 2: u8 z",
	"sized":      "u8 n; 2: vs d; 3: u8 z",
	"nested":     "u8 n; 2: deep d; 2: u8 z",
	"structs":    "u8 n; 2: r d[n]; 3: u8 z",
	"two of":     "u8 n; 2: r d[2]; 2: u8 z",
	"sizeds":     "u8 n; 2: vs d[n]; 3: u8 z",
	"two sizeds": "u8 n; 2: vs d[2]; 2: u8 z",
	"nesteds":    "u8 n; 2: deep d[n]; 2: u8 z",
	"rest of":    "u8 n; 2: r d[remaining]",
	"rest sized": "u8 n; 2: vs d[remaining]",
	"while":      "u8 n; 2: r d[] while (a == 1); 3: u8 z",
	"records":    'u8 n; 2: vs d[] until "\\0"; 3: u8 z',
	"ascending":  "u8 n; 2: r d[n] [ascending = a]; 2: u8 z",
	# varints and numbers in text
	"varint":     "u8 n; 2: leb d [max = 300]; 2: u8 z",
	"least":      "u8 n; 2: tight d [min = 3]; 2: u8 z",
	"varints":    "u8 n; 2: leb d[n]; 3: u8 z",
	"digits":     'u8 n; 2: decimal u32 d until ":"; 3: u8 z',
	"hex":        'u8 n; 2: hex u32 d until ";" max 8 '
	              "[minimal, hex_case = upper]; 2: u8 z",
	"three":      "u8 n; 2: decimal u32 d[3] [max = 900]; 3: u8 z",
	"octal":      "u8 n; 2: octal u32 d[4] [padded]; 2: u8 z",
	"n digits":   "u8 n; 2: decimal u32 d[n] [minimal]; 2: u8 z",
	"scaled":     'u8 n; 2: scaled i64 d until ";"; 2: u8 z',
	"past n":     "u8 n; u8 e[n]; 2: decimal u16 d[2]; 2: u8 z",
	# what a member's bytes are held to
	"enums":      "u8 n; 2: col d[n]; 2: u8 z",
	"two enums":  "u8 n; 2: col d[2]; 2: u8 z",
	"wide enums": "u8 n; 2: wide d[n]; 2: u8 z",
	"wide apart": "u8 n; u8 e[n]; 2: wide d[2]; 2: u8 z",
	"octal apart": "u8 n; u8 e[n]; 2: octal u32 d[4] [padded]; 2: u8 z",
	"packed":     "u8 n; 2: bcd8 d[2]; 2: u8 z",
	"class":      'u8 n; 2: u8 d[n] [chars = "0-9"]; 2: u8 z',
	"magic":      'u8 n; 2: u8 d[3] [must_eq = "121"]; 2: u8 z',
	"name":       "u8 n; 2: u8 d[6] [nul_terminated]; 2: u8 z",
	"utf8":       "u8 n; 2: u8 d[n] [encoding = utf8]; 2: u8 z",
	"utf8 four":  "u8 n; 2: u8 d[4] [encoding = utf8]; 2: u8 z",
	"ascii":      'u8 n; 2: u8 d[] until ";" [encoding = ascii]; 2: u8 z',
	"or the end": 'u8 n; 2: u8 d[] until ";" | end',
	"records end": 'u8 n; 2: vs d[] until "\\0" | end',
	"digits either": 'u8 n; 2: decimal u32 d until ":" | ";"; 3: u8 z',
	"reserved":   "u8 n; 2: reserved u8[3]; 2: u8 z",
	# several, and what stands behind them
	"counted":    "u8 m; 2: u8 n; 2: u8 d[n]; 3: u16 y",
	"counted by": "u8 m; 2: u8 n; 2: u8 d[n]; 3: u8 e[n]",
	"apart":      'u8 n; 2: u16 y; 2: u8 d[n]; 3: u8 e[] until ";"',
	"later":      "u8 n; 2: u8 d[n]; 3: u8 m; 3: r p[m]; 4: u8 z",
	"behind":     "u8 n; u8 e[n]; 2: u8 d[n]; 2: u16 z",
	"both":       'u8 n; 2: u8 d[n]; 2: vs q; 3: u8 e[] until ";"; 3: u8 z',
	"each":       "u8 n; 2: u8 d[n + 1]; 3: u8 e[n]; 4: u16 z",
}

GROUPS = 7

#: Whole messages drawn; 70 was the run this was written by (26.1792).
DRAWS = 24


def _members(shape: str) -> list[tuple[int, str]]:
	return _parts(SHAPES[shape])


def _parts(text: str) -> list[tuple[int, str]]:
	found = []
	for one in re.split(r"; (?=\d: |[a-z])", text):
		since, _, decl = one.rpartition(": ") if re.match(r"\d: ", one) \
			else ("1", "", one)
		found.append((int(one[0]), one[3:]) if since != "1" else (1, decl))
	return found


def _tagged(since: int, decl: str) -> str:
	if since == 1:
		return f"{decl};"
	if re.search(r" \[[a-z_]+( = |,|\])[^\]]*\]?$", decl):
		return f"{decl[:-1]}, since = {since}];"
	return f"{decl} [since = {since}];"


def _slug(shape: str) -> str:
	return shape.replace(" ", "_")


def _declared(shape: str) -> str:
	members = _members(shape)
	text = (f"struct s_{_slug(shape)} [version = ver] {{ u8 ver; "
	        + " ".join(_tagged(since, decl) for since, decl in members)
	        + " }\n")
	for version in range(1, LAST + 1):
		text += (f"struct p{version}_{_slug(shape)} {{ u8 ver; "
		         + " ".join(f"{decl};" for since, decl in members
		                    if since <= version) + " }\n")
	# And read from outside, which is where it has to be measured whole: not
	# by a member that takes all there is.
	if "remaining]" in text or "| end" in text:
		return text
	for name in ("s", *(f"p{version}" for version in range(1, LAST + 1))):
		text += (f"struct {name}in_{_slug(shape)} {{ {name}_{_slug(shape)} one;"
		         " u8 after; }\n"
		         f"struct {name}of_{_slug(shape)} {{ {name}_{_slug(shape)}"
		         " some[2]; u8 after; }\n")
	return text


#: What a number in text, a sorted run or a magic needs to be accepted.
PIECES = (b"1;", b"12:", b"A;", b"1.5;", b"121", b"2121", b"\1\0\2", b"\2\1\2",
          b"\2\3", b"\1\1", b"\0", b"\x80\1", b"ab\0", b"\3\1\2", b"0012", b"aa;", b"\x11\x22\x33",
          b"\1\2\3\0\1\2\3\0", b"\0\0\0\0")


@cache
def _messages() -> list[bytes]:
	"""Drawn from the few bytes these schemas tell apart, each whole, halved
	and one byte short."""
	draw  = random.Random(1792)
	bytes_ = bytes([0, 1, 2, 3, 59, 58, 49, 50, 200, 255, 0x80, 65])
	found: dict[bytes, None] = {b"\1": None, b"\2": None, b"\3": None}
	# What no draw finds soon: two numbers of eight bytes, two digits and a
	# spelling right behind the count.
	found |= {b"\2" + bytes(20): None, b"\2\0" + b"12\0\0": None,
	          b"\2\0" + b"121\0\0": None, b"\2\0\1\2\2\3\0\0": None}
	for turn in range(DRAWS):
		whole = bytes([draw.choice([0, 1, 1, 2, 2, 3, 3, 4, 9]),
		               draw.choice([0, 1, 2, 3])])
		if turn % 2:
			whole += bytes(draw.choice(bytes_)
			               for _ in range(draw.randrange(22)))
		else:
			whole += b"".join(draw.choice(PIECES)
			                  for _ in range(draw.randrange(1, 4)))
		for one in (whole, whole[:len(whole) // 2], whole[:-1]):
			found[one] = None
	return list(found)


def _sections(text: str) -> dict[str, dict[str, str]]:
	"""One driver's answer, by struct and then by what it was asked."""
	found: dict[str, dict[str, str]] = {}
	held: dict[str, str] = {}
	for line in text.splitlines():
		if line.startswith("-- "):
			held = found.setdefault(line[3:], {})
		else:
			held[line.split(" ")[0]] = line
	return found


def _framed_otherwise(own: dict[str, str],
		plain: dict[str, str]) -> Iterator[str]:
	"""Where `required` differs from the plain struct's by more than when it
	learns what is owed."""
	if "required()" in own and "required()" in plain:
		whole = int(plain["required()"].split()[-1].strip("*"))
		for one, other in zip(own["required()"].split()[1:],
		                      plain["required()"].split()[1:]):
			# Alike where a whole one is here, and before that never more
			# than one takes: the plain struct may owe its fixed members
			# sooner, whose version it need not read.
			if one.startswith("*") != other.startswith("*") \
					or one.startswith("*") and one != other \
					or not one.startswith("*") \
					and int(one) > max(whole, int(other)):
				yield f"{own['required()']}, the plain {plain['required()']}"
				break


def _alike(shape: str, own: dict[str, str], plain: dict[str, str],
		message: bytes, version: int) -> Iterator[str]:
	"""Where a message of `version` is read otherwise than the plain struct
	of what that version has."""
	mine, theirs = (one.get("validate", "validate 1") for one in (own, plain))
	if (mine == "validate 0") != (theirs == "validate 0"):
		yield f"{mine}, and the plain struct says {theirs}"
	yield from _framed_otherwise(own, plain)
	# The first differs only in the words: `ok=1 value=5` for `5`.
	for since, decl in _members(shape):
		name = re.split(r"[\[ ]", re.sub(r"^((le|be|decimal|hex|octal|scaled)"
		                                 r" )?\w+ ", "", decl))[0]
		said = own.get(name)
		if said is None or since == 1:
			continue
		if since > version and " ok=0" not in said:
			yield f"{said}, of a member version {since} brings"
		if since <= version and mine == "validate 0" and " ok=1" not in said:
			yield f"{said}, of a member the message has"


@pytest.fixture(scope="module")
def drive(tmp_path_factory: pytest.TempPathFactory) -> Path:
	where = tmp_path_factory.mktemp("walk")
	return _build_driver(where, b"", VERDICT)


@pytest.mark.skipif(not fourway.COMPLETE or COMPILER is None,
                    reason="needs a C, a C++ and a Rust compiler")
@pytest.mark.parametrize("group", range(GROUPS))
def test_a_message_is_the_plain_struct_of_its_version(
		group: int, tmp_path: Path, drive: Path) -> None:
	shapes = list(SHAPES)[group::GROUPS]
	text   = PREAMBLE + "".join(_declared(shape) for shape in shapes)
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	command = fourway.build(tmp_path, schema)

	parsed = parse_text(text)
	raw    = pack(parsed, resolve(parsed, solve(parsed)), metadata=True)[0]
	image  = load(raw)
	at     = {image.struct_name(index): index
	          for index in range(len(image.structs))}
	(tmp_path / "img").write_bytes(raw)

	wrong: list[str] = []
	accepted: set[tuple[str, int]] = set()
	for message in _messages():
		said = {name: _sections(fourway.answers(argv, message, tmp_path))
		        for name, argv in command.items()}
		for shape, struct in ((shape, f"{one}_{_slug(shape)}")
		                      for shape in shapes for one in ("s", "sin", "sof")
		                      if f"{one}_{_slug(shape)}" in at):
			own     = said["python"][struct]
			version = min(max(message[0] if message else 0, 1), LAST)
			alone   = struct.startswith("s_")
			for name in ("c", "cpp", "rust"):
				if said[name][struct] != own:
					wrong.append(f"{struct} {message.hex()} {name}:"
					             f" {said[name][struct]}, python: {own}")
			if alone:
				wrong += [f"{shape} {message.hex()}: {one}" for one in _alike(
					shape, own, said["python"][f"p{version}_{_slug(shape)}"],
					message, version)]
			fine = own.get("validate") == "validate 0"
			if fine and alone:
				accepted.add((shape, version))
			for walker, verdict in (
					("walker", python_verdict(raw, message, at[struct])),
					("C walker", c_verdict(tmp_path, raw, message,
					                       at[struct], drive=drive))):
				if (verdict == "0") != fine:
					wrong.append(f"{struct} {message.hex()} {walker}:"
					             f" {verdict}, python: {own}")
			for line in report.listing_of(image, message, at[struct]):
				name = line.split(" ")[0]
				if fine and name in own and own[name] != line:
					wrong.append(f"{struct} {message.hex()} walker: {line},"
					             f" python: {own[name]}")
	assert not wrong, "\n".join(wrong[:20])
	# An oracle that refused everything would agree with a reader that did.
	assert {shape for shape, version in accepted if version == 1} \
		>= {shape for shape in shapes}
	assert {shape for shape, version in accepted if version > 1} \
		>= {shape for shape in shapes}


#: What is written, and what the refusal says of it: never accepted with the
#: attribute or the version dropped.
REFUSED = {
	"coded c(masking) { u8 a; u8 d[2] [since = 2]; }": "in a region of its own",
	"u8 d[2] at n [since = 2];":                       "placed by `at`",
	"u16 d at n [since = 2];":                         "placed by `at`",
	'u8 d[] skip " " until ";" [since = 2];': "read past what it skips",
	'u8 d[] until ";" | ":" [since = 2];':
		"ended by either of several delimiters",
	'u8 d[] until ";" [quoted = "1", since = 2];':
		"ended by a delimiter that may stand in it",
	"u4 d[n] [since = 2];":                            "a run of 4-bit elements",
	'u8 d[] until ";" [trim, since = 2];':             "`[trim]`",
	'u8 d[] until ";" [case_insensitive, since = 2];': "`[case_insensitive]`",
	"variant v switch (n) { case 1: r d[n] [since = 2]; default: error; }":
		"an arm of a variant of your own",
	"leb d [since = 2]; u8 e[d] [since = 2];":
		"`e` is measured by `d`, of a member that is not in every version",
	"u8 d[n] [since = 2]; u8 z;":
		"`z` is in every version, after a member that arrives in 2",
	# A version may be 0, and its message had to reach `z` (26.2103).
	"u8 m [since = 1]; u8 z;":
		"`z` is in every version, after a member that arrives in 1",
	"reserved u8[n] [since = 2];":
		"a reserved run the message measures",
	"u8 d[n] [since = 2]; reserved u8[n];":
		"`a reserved member` is in every version, after a member that",
	"u8 m [since = 3]; u8 d[m] [since = 2];":
		"`d` arrives in version 2, after a member that arrives in 3",
}

#: A version that cannot be asked before what it decides is found.
UNREAD = {
	"u8 n; u8 k[n]; u8 ver;":     "stands behind a member of no fixed size",
	'decimal u8 ver until ";"; u8 n;': "is a number written in text",
}

#: One that is no count of versions, whatever is `[since]` it (26.1841): C and
#: C++ took a version of -1 for the newest there is, Rust and Python the oldest.
NO_VERSION = {"i8": "is signed", "decimal i8": "is signed",
              "f32": "has a fraction"}

MASKING = ("codec masking { granularity = byte; length_preserving; seekable;"
           " invertible; deterministic; }\nimpl masking extern \"my_mask\";\n")


@pytest.mark.parametrize("member", REFUSED)
def test_what_no_reader_keeps_a_version_for_is_refused(member: str) -> None:
	text = (PREAMBLE + MASKING + "struct s [version = ver] { u8 ver; u8 n; "
	        + member + " }\n")
	with pytest.raises(SituError) as raised:
		parsed = parse_text(text)
		resolve(parsed, solve(parsed))
	assert REFUSED[member] in raised.value.diagnostic.message
	# The same without the version, so that it is the version refused.
	if "arrives" not in REFUSED[member]:
		parsed = parse_text(re.sub(r", since = \d| \[since = \d\]", "", text)
		                    .replace(" [version = ver]", ""))
		resolve(parsed, solve(parsed))


@pytest.mark.parametrize("ahead", UNREAD)
def test_a_version_out_of_reach_is_refused(ahead: str) -> None:
	parsed = parse_text(PREAMBLE + f"struct s [version = ver] {{ {ahead}"
	                    " u8 d[n] [since = 2]; }\n")
	with pytest.raises(SituError) as raised:
		resolve(parsed, solve(parsed))
	assert UNREAD[ahead] in raised.value.diagnostic.message


@pytest.mark.parametrize("late", ["", "u8 d [since = 2];",
                                  "u8 d[n] [since = 2];"])
@pytest.mark.parametrize("kind", NO_VERSION)
def test_a_version_that_counts_nothing_is_refused(kind: str, late: str) -> None:
	digits = ' until ";"' if "decimal" in kind else ""
	with pytest.raises(SituError) as raised:
		parsed = parse_text(PREAMBLE + f"struct s [version = ver] {{ {kind}"
		                    f" ver{digits}; u8 n; {late} }}\n")
		resolve(parsed, solve(parsed))
	assert NO_VERSION[kind] in raised.value.diagnostic.message


def _generated(tmp_path: Path, text: str, target: str, *more: str) -> str:
	"""One backend's file over a schema, `more` being the command's."""
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	subprocess.run([sys.executable, str(ROOT / "bin" / "situc"), "build",
	                "--target", target, *more, str(schema),
	                "--out", str(tmp_path)],
	               check=True, capture_output=True, text=True, timeout=300)
	suffix = {"c": "h", "cpp": "hpp", "rust": "rs", "python": "py"}[target]
	name   = "unit_build" if more else "unit"
	return (tmp_path / f"{name}.{suffix}").read_text(encoding="utf-8")


OLDER = ("target buffer;\nendian big;\nstruct s [version = ver] { u8 ver; u8 n;"
         " u8 d[n] [since = 2]; u16 z [since = 3]; }\n")


@pytest.mark.parametrize("target", ("c", "cpp", "rust", "python"))
def test_nothing_generated_names_what_carries_it(
		target: str, tmp_path: Path) -> None:
	"""The variant is situc's own: what a person reads says `s.d`, and asks
	no condition that is always true."""
	shapes = "".join(f"struct s{at} [version = ver] {{ u8 ver; u8 n; {one} "
	                 "[since = 2]; }\n" for at, one in enumerate(
		                 ("u8 d[n]", "u16 d[n]", "r d", "r d[n]", "leb d",
		                  'u8 d[] until ";"', "u8 d[4]", "vs d")))
	text = _generated(tmp_path, PREAMBLE + shapes, target)
	assert "since:" not in text
	assert not re.search(r"\(0 \|\||false \|\||if False|if True|\((False|True)\)|true &&"
	                     r"|selects\W+`default`", text)


@pytest.mark.parametrize("target", ("c", "cpp", "rust", "python"))
def test_a_builder_writes_the_newest_version(
		target: str, tmp_path: Path) -> None:
	"""The plain struct's builder, and a refusal of every version without
	what it writes."""
	newest = OLDER.replace(" [version = ver]", "")
	newest = re.sub(r" \[since = \d\]", "", newest)
	mine   = _generated(tmp_path, OLDER, target, "--layer", "edit")
	plain  = _generated(tmp_path, newest, target, "--layer", "edit")
	added  = [line for line in difflib.ndiff(plain.splitlines(),
	                                         mine.splitlines())
	          if line[:2] in ("+ ", "- ")]
	assert added and all(line.startswith("+ ") for line in added), added
	assert len(added) <= 4 and "2" in "".join(added), added


def test_a_built_message_is_read_back(tmp_path: Path) -> None:
	_generated(tmp_path, OLDER, "python", "--layer", "edit")
	said = subprocess.run(
		[sys.executable, "-c",
		 "import unit, unit_build\n"
		 "held = bytearray(9)\n"
		 "size = unit_build.build_s(held, 3, b'abc', 513)\n"
		 "view = unit.s.at(unit.Message(held), 0, size)\n"
		 "print(size, bytes(held[:size]).hex(), bytes(view.d), view.z)\n"
		 "try:\n\tunit_build.build_s(held, 2, b'abc', 513)\n"
		 "except unit.ConstraintError:\n\tprint('refused')\n"],
		cwd=tmp_path, capture_output=True, text=True, timeout=60,
		env={**os.environ,
		     "PYTHONPATH": str(ROOT / "runtime" / "python")})
	assert said.stdout.split("\n")[:2] \
		== ["7 03036162630201 b'abc' 513", "refused"], said.stderr


#: Erasing, and writing the version, of a message without the secret.
ERASED = ("target buffer;\nendian big;\n"
          "struct s [version = ver] { u8 ver; u32 k [secret, since = 2];"
          " u8 d[4] [secret, since = 3]; }\n"
          "struct u { u8 k; variant v switch (k) {"
          " case 1: u8 d[4] [secret]; default: error; } }\n"
          "struct o { s one; u8 after; }\n")


def test_an_eraser_leaves_an_older_message_alone(tmp_path: Path) -> None:
	"""It wrote four bytes at the member's place, past the end of a message
	of one byte in all four: Python's slice grew the buffer."""
	_generated(tmp_path, ERASED, "python")
	said = subprocess.run(
		[sys.executable, "-c",
		 "import unit\n"
		 "for text in ('01', '01ffff', '02aabb', '02aabbccdd', "
		 "'03aabbccddeeff'):\n"
		 "\theld = bytearray.fromhex(text)\n"
		 "\tview = unit.s.at(unit.Message(held), 0, len(held))\n"
		 "\tview.k_zeroize(); view.d_zeroize()\n"
		 "\tprint(held.hex())\n"],
		cwd=tmp_path, capture_output=True, text=True, timeout=60,
		env={**os.environ,
		     "PYTHONPATH": str(ROOT / "runtime" / "python")})
	assert said.stdout.split() == ["01", "01ffff", "020000", "0200000000",
	                               "03000000000000"], said.stderr


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
def test_the_c_eraser_stays_inside_the_message(tmp_path: Path) -> None:
	"""The same of C, each message in an allocation of its own size."""
	_generated(tmp_path, ERASED, "c")
	driver = tmp_path / "drive.c"
	driver.write_text("""#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "unit.h"
static void one(const uint8_t *from, uint32_t n, int arm)
{
	uint8_t *held = malloc(n);
	situ_msg_t msg;
	situ_view_t view;
	memcpy(held, from, n);
	situ_msg_init(&msg, held, n);
	if (arm) {
		if (situ_u_view(&msg, 0u, &view) == SITU_OK) {
			situ_u_v_d_zeroize(view);
		}
	} else if (situ_s_view(&msg, 0u, n, &view) == SITU_OK) {
		situ_s_k_zeroize(view);
		situ_s_d_zeroize(view);
	}
	for (uint32_t i = 0u; i < n; i++) {
		printf("%02x", held[i]);
	}
	printf(" ");
	free(held);
}
int main(void)
{
	one((const uint8_t *)"\\1", 1u, 0);
	one((const uint8_t *)"\\1\\377\\377", 3u, 0);
	one((const uint8_t *)"\\2\\252\\273", 3u, 0);
	one((const uint8_t *)"\\3abcdefgh", 9u, 0);
	one((const uint8_t *)"\\1abcd", 5u, 1);
	one((const uint8_t *)"\\2abcd", 5u, 1);
	return 0;
}
""", encoding="ascii")
	subprocess.run([COMPILER or "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
	                "-fsanitize=address,undefined", "-g",
	                f"-I{ROOT / 'runtime' / 'c'}", f"-I{tmp_path}",
	                str(driver), str(tmp_path / "unit.c"),
	                *map(str, sorted((ROOT / "runtime" / "c").glob("*.c"))),
	                "-o", str(tmp_path / "drive")],
	               check=True, capture_output=True, text=True, timeout=300)
	said = subprocess.run([str(tmp_path / "drive")], capture_output=True,
	                      text=True, timeout=60)
	assert said.stdout.split() == ["01", "01ffff", "020000",
	                               "030000000000000000", "0100000000",
	                               "0261626364"], said.stderr


def test_writing_the_version_of_a_struct_held_by_another_invalidates(
		) -> None:
	"""What stands behind it moves, though nothing in it does (26.1747)."""
	parsed   = parse_text(ERASED)
	resolved = resolve(parsed, solve(parsed))
	assert "ver" in invalidating_members(resolved.structs)["s"]
	alone    = parse_text(ERASED.replace("struct o { s one; u8 after; }\n", "")
	                      .replace(" u8 d[4] [secret, since = 3];", ""))
	resolved = resolve(alone, solve(alone))
	assert "ver" not in invalidating_members(resolved.structs)["s"]

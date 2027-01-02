"""`situc gen-dissector` -- a Wireshark dissector, in Lua (section 20.3).

Two kinds of test. The structural ones read the emitted text and check that the
numbers in it are the numbers the layout says. The rest *run* it: a Lua
interpreter parses every dissector this repository can generate, and four of
them are executed over real packet bytes through the Wireshark stub in
`test/lua/dissect.lua`.

And every one of them is now run over *random* bytes with its answers compared
against the walker's, which is a third kind: `walker/report.listing` computes
what the schema says about any buffer, so the chosen packets are no longer the
only ones with a right answer.

What is still not checked is that Wireshark accepts the plugin -- there is no
Wireshark here, and the stub is a stand-in for its API rather than a copy of
it. What is checked now is the dissection itself, which is the half that
produces wrong answers rather than an error message: a dissector that loads and
shows the wrong bytes is worse than one that fails to load.
"""

from __future__ import annotations

import random
import re
import shutil
import subprocess
import sys
import tempfile
from functools import lru_cache
from pathlib import Path
from struct import pack as pack_bytes
from typing import AbstractSet, NamedTuple

import pytest

from every_schema import SCHEMAS, ids, load_schema
from situc import ast
from situc import pack as packer
from situc import traverse
from situc.cli import analyse
from situc.dissector import _local, generate
from situc.layout import solve
from situc.parser import parse, parse_text
from situc.resolve import ResolvedStruct, resolve
from situc.versions import described
from walker import report
from walker.image import Image, load

from every_schema import ROOT, SCHEMAS
EXAMPLES = SCHEMAS

PREAMBLE = "target buffer;\nendian big;\nbit_order msb_first;\n"

LUA     = shutil.which("lua5.4") or shutil.which("lua")
LUAC    = shutil.which("luac5.4") or shutil.which("luac")
HARNESS = ROOT / "test" / "lua" / "dissect.lua"

#: Lua's own words, which may not be used as an identifier. A schema is free to
#: name a field `end` or `function`; Lua is not. Imported from the generator
#: rather than copied: the list that decides what to rename and the list that
#: checks nothing was missed are one list, or they drift (invariant 34).
from situc.dissector import LUA_KEYWORDS


def emit(body: str, preamble: str = PREAMBLE) -> str:
	"""The dissector for `body`, under `preamble`'s directives.

	The preamble is a parameter because `bit_order` is one of them and is
	the only way to reach `_bitmask`'s lsb-first arm from a test: the tree's
	one `lsb_first` schema is a register, which gets no `Proto`.
	"""
	schema   = parse_text(preamble + body)
	resolved = resolve(schema, solve(schema))
	return generate(schema, resolved, "unit")


def code(text: str) -> str:
	"""The Lua with comments stripped, which is what has to parse."""
	return "\n".join(line.split("--")[0] for line in text.splitlines())


#: Operators Lua 5.3 introduced. None of them parses in 5.2 at all -- they are
#: syntax errors rather than different meanings -- so any occurrence outside a
#: comment or a string is a dissector older Wireshark cannot load.
#:
#: `~=` is excluded because it is 5.2's "not equal"; only a lone `~` is the
#: 5.3 bitwise operator. A bare `/` is excluded deliberately: it is float
#: division in every Lua and the emitter uses it inside `math.floor`, which is
#: exactly the spelling decision 0021 asks for.
_LUA_53_ONLY = re.compile(r"//|<<|>>|&|\||~(?!=)")


def _without_strings_or_comments(text: str) -> str:
	"""Lua source with string literals and comments blanked out.

	Blanked rather than deleted, so reported line and column numbers still
	line up with the file a reader will open.

	Strings go first and comments second, because a `--` inside a string
	starts no comment -- and stripping comments first would truncate the line
	and hide anything after it, which is a false negative in a check whose
	whole job is to notice something. Neither case occurs in the emitted Lua
	today; the order costs nothing and stops that being load-bearing.
	"""
	out, i, n = [], 0, len(text)
	while i < n:
		ch = text[i]
		if ch in "\"'":
			quote = ch
			out.append(" ")
			i += 1
			while i < n and text[i] != quote:
				if text[i] == "\\":
					out.append("  ")
					i += 2
					continue
				out.append("\n" if text[i] == "\n" else " ")
				i += 1
			out.append(" ")
			i += 1
			continue
		if text.startswith("--", i):
			while i < n and text[i] != "\n":
				out.append(" ")
				i += 1
			continue
		out.append(ch)
		i += 1
	return "".join(out)


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.stem)
def test_no_dissector_uses_an_operator_lua_52_lacks(path: Path) -> None:
	"""Decision 0021's constraint, which nothing was checking.

	0021 targets the Lua 5.2 that older Wireshark bundles, and it is why
	`align_up` is spelled with `math.floor` rather than `//`: a dissector
	that fails to load is worse than one that divides in floating point.

	`_UNSPELLABLE` in the generator guards *schema expressions* before they
	are translated, and guards them well. It says nothing about the Lua the
	emitter writes around them, so a hand-edit spelling `//` or `<<` in the
	boilerplate would pass every test here: `test_every_dissector_parses`
	runs `luac`, and the `luac` on this machine is 5.4, where all of these
	are perfectly legal. A check that cannot fail for the thing it exists to
	catch is worse than none, because it gets quoted afterwards as though it
	had.

	The measurement that scoped this: across 33 generated dissectors and
	7610 lines, every occurrence of these operators is inside a comment
	quoting a schema expression the emitter declined -- so the check is
	comment-aware because it has to be, not defensively.
	"""
	source, resolved, _ = analyse(path)
	lua  = generate(parse(source), resolved, path.stem)
	bare = _without_strings_or_comments(lua)

	found = sorted({match.group(0) for match in _LUA_53_ONLY.finditer(bare)})
	assert found == [], (
		f"{path.stem}.lua uses {found}, which Lua 5.2 cannot parse "
		f"(decision 0021)")


@pytest.mark.skipif(LUAC is None, reason="no Lua compiler")
@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.stem)
def test_every_dissector_parses(path: Path, tmp_path: Path) -> None:
	"""A Lua parser, over every dissector this repository can generate.

	`test_blocks_balance` counted `function`/`if`/`for`/`while` against `end`
	and said in its own docstring that it was not a Lua parser -- the cheapest
	guard available when nothing here could parse Lua. Something can now, so
	the proxy is retired: `luac -p` accepts or rejects the file the way the
	interpreter loading it will.
	"""
	source, resolved, _ = analyse(path)
	lua = tmp_path / f"{path.stem}.lua"
	lua.write_text(generate(parse(source), resolved, path.stem), encoding="ascii")

	assert LUAC is not None
	result = subprocess.run([LUAC, "-p", str(lua)],
	                        capture_output=True, text=True)
	assert result.returncode == 0, result.stderr


def dissect(tmp_path: Path, path: Path, proto: str,
		packet: bytes) -> tuple[int, list[tuple[str, int, int, str]]]:
	"""Run a generated dissector over real bytes, and read back what it showed.

	Rows are `(field, offset, length, value)`, offsets absolute in the packet
	even where a nested dissector was handed a sub-range -- which is what makes
	them comparable with the layout the accessors come from.
	"""
	source, resolved, _ = analyse(path)
	lua = tmp_path / f"{path.stem}.lua"
	lua.write_text(generate(parse(source), resolved, path.stem), encoding="ascii")

	return read_back(lua, proto, packet)


def read_back(lua: Path, proto: str,
		packet: bytes) -> tuple[int, list[tuple[str, int, int, str]]]:
	"""The same, for a dissector already written out.

	Split off so that a sweep over many packets writes the Lua once. `analyse`
	and `generate` are the expensive half and neither depends on the bytes.
	"""
	consumed, rows, _ = _read_all(lua, proto, packet)
	return consumed, rows


def read_back_experts(lua: Path, proto: str,
		packet: bytes) -> list[tuple[str, str, str]]:
	"""What the dissector SAID about the packet, rather than showed (0051).

	`(abbrev, severity, text)` per expert info added, in the order added.
	Separate from the rows because the two are different things: a row is a
	field at an offset, and this is a remark about the whole message -- and
	the differential against the walker compares rows.
	"""
	return _read_all(lua, proto, packet)[2]


def _read_all(lua: Path, proto: str, packet: bytes,
		pref: str = "") -> tuple[
		int, list[tuple[str, int, int, str]], list[tuple[str, str, str]]]:
	"""One run of the harness, read into its three parts.

	`pref` is `name=value`, which is how a `[stream]` argument reaches a
	dissector (0050): a preference rather than anything in the capture.
	"""
	assert LUA is not None
	result = subprocess.run(
		[LUA, str(HARNESS), str(lua), proto, packet.hex(),
		 *( [pref] if pref else [] )],
		# A label may carry the message's own bytes -- a `[padded]`
		# number shows its digits as the field's text, and a draw's
		# digits are any bytes -- which Wireshark escapes for display
		# and a strict UTF-8 decode raised on (26.960).
		capture_output=True, text=True, errors="backslashreplace")
	assert result.returncode == 0, result.stderr

	lines    = result.stdout.splitlines()
	consumed = int(lines[0].split("\t")[1])
	rows     = []
	experts  = []
	for line in lines[1:]:
		first, second, third, fourth = line.split("\t")
		# Every field abbreviation is `struct.member` and carries a dot, so a
		# bare `expert` in the first column cannot be one.
		if first == "expert":
			# Registered under `situ.` (26.1583); what fired is the rest.
			experts.append((second.removeprefix("situ."), third, fourth))
			continue
		rows.append((first, int(second), int(third), fourth))
	return consumed, rows, experts


def test_the_blocks_balance() -> None:
	"""Kept as the cheap one, and it runs where no Lua is installed."""
	for path in EXAMPLES:
		source, resolved, _ = analyse(path)
		body = code(generate(parse(source), resolved, path.stem))

		# String literals go too. This counts keywords, and a schema is free
		# to name a field `function` -- Modbus does, section 4.1 -- which
		# reaches the output as a `ProtoField` abbrev and display name, both
		# of them strings. The generator renames the *identifier* and must
		# not touch what Wireshark shows, so the two `function`s on that line
		# are correct and are not blocks.
		plain = re.sub(r'"[^"]*"', '""', body)

		# `do` is counted only alone on its line: `for ... do` is one block
		# with two keywords, and a bare `do ... end` reads a member placed
		# by `at` in the message (26.1610).
		opens = len(re.findall(r"\b(function|if|for|while)\b", plain)) \
			+ len(re.findall(r"^\s*do\s*$", plain, re.M))
		ends  = len(re.findall(r"\bend\b", plain))

		assert opens == ends, f"{path.name}: {opens} blocks opened, {ends} closed"


def test_locals_are_valid_lua_identifiers() -> None:
	for path in EXAMPLES:
		source, resolved, _ = analyse(path)
		body = code(generate(parse(source), resolved, path.stem))

		# `local function f()` is a declaration too, and its name is the
		# second word. Reading only the first found `function`, which is a
		# keyword and is not the thing being named.
		for name in re.findall(r"\blocal (?:function )?(\w+)", body):
			assert name.isidentifier(), f"{path.name}: `{name}` is not an identifier"
			assert name not in LUA_KEYWORDS, f"{path.name}: `{name}` is a Lua keyword"


def test_a_bit_packed_field_gets_its_byte_span_and_mask() -> None:
	"""The bug the first version had: a four-bit field is zero bytes wide if you
	divide, so every bit-packed field was silently dropped from the tree. They
	are read through the bytes they live in and masked."""
	text = emit("struct s { u4 version; u4 ihl; u8 tos; }\n")

	assert 'ProtoField.uint8("situ.s.version", "version", base.DEC, nil, 0xf0)' in text
	assert 'ProtoField.uint8("situ.s.ihl", "ihl", base.DEC, nil, 0xf)' in text
	assert "subtree:add(s.fields.version, tvb(0, 1))" in text
	assert "subtree:add(s.fields.ihl, tvb(0, 1))" in text


def test_a_straddling_field_is_read_through_both_bytes() -> None:
	"""IPv4's fragment offset: 13 bits starting three bits into a byte, so it
	is a 16-bit read with a 13-bit mask at the bottom."""
	text = emit("""struct s [allow_straddle] {
		bit a; bit b; bit c; u13 fragment_offset;
	}
	""")

	assert 'ProtoField.uint16("situ.s.fragment_offset"' in text
	assert "0x1fff)" in text
	assert "subtree:add(s.fields.fragment_offset, tvb(0, 2))" in text


def test_little_endian_fields_use_add_le() -> None:
	"""Wireshark reads big endian by default; the other way needs saying."""
	assert "subtree:add(s.fields.a, tvb(0, 2))" in emit("struct s { u16 a; }\n")

	schema   = parse_text("target buffer;\nendian little;\nbit_order lsb_first;\n"
	                      "struct s { u16 a; }\n")
	resolved = resolve(schema, solve(schema))

	assert "subtree:add_le(s.fields.a, tvb(0, 2))" in generate(schema, resolved, "unit")


def test_an_enum_becomes_a_value_string() -> None:
	"""So Wireshark shows `tcp`, not `6`, which is the whole reason to bother."""
	text = emit("""enum protocol : u8 { icmp = 1, tcp = 6, udp = 17 }
	struct s { protocol proto; }
	""")

	assert 'local protocol_values = { [1] = "icmp", [6] = "tcp", [17] = "udp" }' in text
	assert "protocol_values)" in text


def test_a_struct_array_is_dissected_element_by_element() -> None:
	"""A repeated record shown as a run of bytes tells a reader nothing the hex
	pane would not."""
	text = emit("""struct r { u32 id; u16 kind; }
	struct s { u8 n; r recs[4]; }
	""")

	assert "for i = 0, recs_n - 1 do" in text
	assert 'situ_into.r(tvb(at, 6):tvb(), pinfo, subtree)' in text
	assert "at = at + 6" in text


def test_a_dynamic_count_is_read_from_the_field_that_drives_it() -> None:
	"""The same arithmetic the generated C offset functions do.

	Through `situ_uint` rather than a bare `tvb(1, 2):uint()`, which is what
	this asserted until the count read was delegated to `_read` (26.268).
	The two answer the same number on a whole packet and differ on a short
	one: `situ_uint` bounds-checks and returns 0, and the bare form raises
	out of Wireshark. So the hand-rolled copy this replaced was not only
	less capable than `_read` -- it refused a bit-packed driver `_read`
	spells -- but also unguarded, on a dissector's whole job of reading
	packets that may be truncated.
	"""
	text = emit("""struct h { u8 v; u16 n; }
	struct r { u32 id; }
	struct s { h hdr; r recs[hdr.n]; }
	""")

	# Clamped to one past the frame, so no product overflows (26.1442).
	assert ("local recs_n = math.max(0, math.min(situ_uint(tvb, 1, 2, false),"
	        " tvb:len() + 1))") in text
	assert "tvb(1, 2):uint()" not in text
	assert "for i = 0, recs_n - 1 do" in text


def test_remaining_runs_to_the_end_of_the_frame() -> None:
	text = emit("struct s { u8 head; u8 rest[remaining]; }\n")

	assert "subtree:add(s.fields.rest, tvb(at))" in text
	assert "at = tvb:len()" in text


def test_a_reserved_field_loses_its_synthetic_brackets() -> None:
	"""`<reserved0>` is the compiler's own name for it, and not one Wireshark
	will take in an abbrev."""
	text = emit("struct s { u4 a; reserved u4 [must_be_zero]; }\n")

	# `<` on its own is Lua's less-than, which the bounds check uses.
	assert "<reserved" not in text
	assert 'ProtoField.uint8("situ.s.reserved0", "reserved0"' in text


def test_registers_are_not_dissected() -> None:
	"""A register is a bus transaction. It does not appear on a wire, so a
	dissector for one would be describing something that never arrives.

	EVERY register the schema declares, derived from the schema rather than
	pinned: the list read `ctrl_reg, irq_reg, status_reg` and went stale the
	first time one was added -- a `register_block` arriving with two more
	(26.587). A declined register missing from the note is the failure worth
	catching, and a count that has to be edited whenever the example grows
	catches an edit instead.
	"""
	source, resolved, _ = analyse(ROOT / "example" / "register" / "register.situ")
	parsed = parse(source)
	text   = generate(parsed, resolved, "registers")

	# A register lowers to a `StructDecl` carrying a `register` -- there is
	# no declaration class of its own -- and that is the SCHEMA's fact.
	# Asking the dissector's own predicate instead would compare it against
	# itself, which is agreement rather than evidence.
	declared = sorted(decl.name for decl in parsed.decls
	                  if isinstance(decl, ast.StructDecl)
	                  and decl.register is not None)
	assert declared, "the example declares no registers at all"

	assert f"Not dissected: {', '.join(declared)}." in text, (
		f"the note does not name every declined register; the schema "
		f"declares {declared}")
	assert "Proto(" not in text


def test_the_registration_hint_names_the_outermost_struct() -> None:
	"""`record` is not the protocol; `message` is. Pointing a reader at an inner
	struct sends them to bind a dissector for something that only ever appears
	inside another."""
	source, resolved, _ = analyse(ROOT / "example" / "message" / "message.situ")
	text = generate(parse(source), resolved, "message")

	assert text.rstrip().endswith(":add(9999, message)")


def test_offsets_match_the_layout() -> None:
	"""The claim worth checking: every `tvb(first, count)` in the file is a span
	some member actually occupies. A dissector that loads and shows the wrong
	bytes is worse than one that fails to load."""
	for path in EXAMPLES:
		source, resolved, _ = analyse(path)
		text = generate(parse(source), resolved, path.stem)

		spans = set()
		for struct in resolved.structs.values():
			for entry in struct.entries:
				placement = entry.placement
				if placement.offset_bits is None or not placement.size_bits:
					continue
				first = placement.offset_bits // 8
				last  = (placement.offset_bits + placement.size_bits - 1) // 8
				spans.add((first, last - first + 1))

		for first, count in re.findall(r"tvb\((\d+), (\d+)\)", text):
			assert (int(first), int(count)) in spans, \
				f"{path.name}: tvb({first}, {count}) is not any member's span"


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.stem)
def test_every_example_generates(path: Path) -> None:
	source, resolved, _ = analyse(path)
	text = generate(parse(source), resolved, path.stem)

	assert text.endswith("\n")
	assert text.startswith("-- Generated by situc")


# -- run it (26.14, and what section 22 said it did not do) -----------------


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_dissector_shows_the_fields_a_real_packet_holds(tmp_path: Path) -> None:
	"""The first generated Lua in this repository ever executed.

	A UDP header off the wire: source 1234, destination 80, length 24. Every
	row is a field the dissector *showed*, at the offset it showed it at, so
	this is the layout arriving in the one artifact nothing had run."""
	consumed, rows = dissect(
		tmp_path, ROOT / "example" / "udp" / "udp.situ", "udp_header",
		bytes.fromhex("04d2005000180000"))

	assert consumed == 8
	assert rows == [
		("udp_header.source_port",      0, 2, "1234"),
		("udp_header.destination_port", 2, 2, "80"),
		("udp_header.length",           4, 2, "24"),
		# Two bytes rather than the number `0`: the field is a `checksum`
		# now and not a plain `u16` (14.2a), and a checksum carries a length
		# by construction -- situ says which bytes it covers and never what
		# they mean as an integer, so the dissector shows the bytes.
		("udp_header.checksum",         6, 2, "0000"),
	]


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_member_sized_by_arithmetic_is_walked(tmp_path: Path) -> None:
	"""`payload[length - 8]`. `sized_by` holds a path and holds nothing for
	arithmetic over one, and both places this file asked the question asked it
	that way -- so UDP's payload was declared as a field, never shown, and the
	member was reported as "sized by `None`, which this dissector cannot
	locate". Its driver is `length`, four bytes back.

	The same packet as above with the payload actually present: length 24 is
	eight of header and sixteen of payload."""
	packet = bytes.fromhex("04d2005000180000") + bytes(range(16))
	consumed, rows = dissect(
		tmp_path, ROOT / "example" / "udp" / "udp.situ", "udp_header", packet)

	assert consumed == 24
	assert rows[-1][:3] == ("udp_header.payload", 8, 16)


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_dissector_consumes_no_more_than_the_frame(tmp_path: Path) -> None:
	"""A length is the message's claim, not the frame's. The `if` above the
	advance already declined to show bytes that are not there and the advance
	counted them anyway, so an eight-byte header declaring 24 reported having
	consumed 24 -- past the end of what it was handed."""
	consumed, _ = dissect(
		tmp_path, ROOT / "example" / "udp" / "udp.situ", "udp_header",
		bytes.fromhex("04d2005000180000"))

	assert consumed == 8


def test_an_operator_lua_spells_differently_is_declined() -> None:
	"""Lua's `/` is floating point and its `^` is exponentiation, and `<<`,
	`>>`, `&` and `|` arrived in 5.3 -- which decision 0021 says this backend
	cannot assume. Nothing reached any of them while every member sized by
	arithmetic was declined for a different reason; the first packet through
	the fixed version died on `tvb(at, 2.5)`.

	`^` is the one that would not have died: `(units ^ 1) + 1` is a number Lua
	computes happily and nobody meant.

	`/` is spelled since 26.940, from the expression's tree: floored, which
	is the backends' truncation because both sides are unsigned bits, and
	truncating toward zero where they may not be (26.1435). `^` is still
	declined."""
	text = emit("struct s { u8 n [min = 1, max = 4];"
	            " u8 half[n / 2 + 1]; u8 flip[(n ^ 1) + 1];"
	            " u8 sum[n + 1]; u16 tail; }\n")

	assert "math.floor(situ_uint(tvb, 0, 1, false) / 2)" in text
	assert "sized by `n / 2 + 1`" not in text
	assert "sized by `(n ^ 1) + 1`" in text
	assert ("local sum_n = math.max(0, math.min(situ_uint(tvb, 0, 1, false)"
	        " + 1, tvb:len() + 1))") in text	# and the rest still walks



@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_size_may_name_an_enum_member(tmp_path: Path) -> None:
	"""`u8 body[span_base.narrow + n]`: every other description folds the
	enumerator as the 4 it is, and the dissector declined the size as one it
	could not read and showed the rest of the frame raw. Two and
	four is six bytes of body, then the u16 tail."""
	_, rows = dissect(tmp_path, ROOT / "test" / "schema" / "edges.situ",
	                  "enum_sized", bytes([2]) + bytes(range(10, 16)) + b"\x01\x02")
	assert rows == [("enum_sized.n", 0, 1, "2"),
	                ("enum_sized.body", 1, 6, "0a0b0c0d0e0f"),
	                ("enum_sized.tail", 7, 2, "258")]

#: The first entry of the archive `example/cpio/cpio.vectors` records, which
#: GNU cpio wrote. 110 bytes of header, a 13-byte name, one byte of padding,
#: six bytes of file and two more of padding.
CPIO_ENTRY = bytes.fromhex(
	"30373037303130303142313132393030303038314234303030303033453830303030303345383030303030303031364137304241424230303030303030363030303030303030303030303030324230303030303030303030303030303030303030303030304430303030303030306772656574696e672e747874000068656c6c6f0a0000")


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_dissector_walks_a_format_written_in_digits(tmp_path: Path) -> None:
	"""Every number in a cpio header is ASCII, and three things went wrong.

	The bracket of `hex u32 ino[8]` is a width and was read as a count, so
	every header field was declared four times too wide and overlapped the
	ones after it. The name length was read with `uint()` over eight
	characters -- a number nobody wrote, and one Wireshark refuses outright
	above four bytes. And the padding between the name and the data was
	reported as "no bytes of its own", so the walk finished three bytes short
	of the entry it had just read (26.42).

	The offsets below are GNU cpio's, and the last of them is the one that
	only comes out right if all three are fixed.
	"""
	consumed, rows = dissect(
		tmp_path, ROOT / "example" / "cpio" / "cpio.situ", "cpio_entry",
		CPIO_ENTRY)

	assert consumed == len(CPIO_ENTRY)

	shown = {name: (offset, length) for name, offset, length, _ in rows}
	assert shown["cpio_entry.name"]      == (110, 13)
	assert shown["cpio_entry.reserved0"] == (123, 1)
	assert shown["cpio_entry.data"]      == (124, 6)
	assert shown["cpio_entry.reserved1"] == (130, 2)

	# ...and the header's own fields are eight bytes each, not thirty-two.
	assert shown["cpio_header.ino"]      == (6, 8)
	assert shown["cpio_header.namesize"] == (94, 8)


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_bit_packed_fields_come_out_masked_and_shifted(tmp_path: Path) -> None:
	"""`45 00 ...` is version 4 and IHL 5 in one byte, which is the read a
	dissector gets wrong by showing 0x45 twice.

	The mask is in the `ProtoField`, so this is Wireshark's arithmetic rather
	than the generator's -- and checking it means doing what Wireshark does,
	which the stub does and the text tests could not."""
	consumed, rows = dissect(
		tmp_path, ROOT / "example" / "ipv4" / "ipv4.situ", "ipv4_header",
		bytes.fromhex("450000280001000040110000c0a80001c0a80002"))

	assert consumed == 20
	assert ("ipv4_header.version", 0, 1, "4") in rows
	assert ("ipv4_header.ihl",     0, 1, "5") in rows
	assert ("ipv4_header.time_to_live", 8, 1, "64") in rows
	assert ("ipv4_header.protocol",     9, 1, "17") in rows

	# The nested struct is dissected twice, at both addresses.
	assert ("ipv4_address.octets", 12, 4, "c0a80001") in rows
	assert ("ipv4_address.octets", 16, 4, "c0a80002") in rows


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_condition_keeps_its_logical_operators() -> None:
	"""`&&` and `||` are not operators Lua spells differently -- they are
	rendered as `and` and `or`. Declining them declined every `while` run in
	the repository, which is what the first version of the guard above did."""
	text = emit(DNS_LABEL)

	# Anchored on the operators rather than on the bracketing: the emitted
	# condition is parenthesised at every operator, because the same text
	# reaches four host compilers whose precedence tables are not all
	# situ's, and counting brackets here would test the renderer instead.
	assert "(situ_uint(tvb, last, 1, false) % 64)" in code(text)
	assert " and " in code(text) and "&&" not in code(text)


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_dns_name_is_walked_label_by_label(tmp_path: Path) -> None:
	"""`www.example.com`, then qtype and qclass.

	Three constructs at once, and each of them was only ever read as text
	before: a run walked by a computed extent, a variant whose arm the
	discriminant selects, and a nested dissector called over a sub-range.

	The root label is the point. It is `form = 0, rest = 0`, so its extent
	runs through `a and b or c` with `b` zero -- the idiom section 22 named as
	the one semantic dependency riding on Lua's truthiness. Executed, it
	advances by one byte and the question's fields land at 17 and 19, which is
	where the layout puts them."""
	consumed, rows = dissect(
		tmp_path, ROOT / "example" / "dnsname" / "dnsname.situ", "question",
		bytes.fromhex("03777777076578616d706c6503636f6d0000010001"))

	assert consumed == 21
	assert rows == [
		("label.form",      0, 1, "0"),
		("label.rest",      0, 1, "3"),
		("label.body.text", 1, 3, "777777"),
		("label.form",      4, 1, "0"),
		("label.rest",      4, 1, "7"),
		("label.body.text", 5, 7, "6578616d706c65"),
		("label.form",     12, 1, "0"),
		("label.rest",     12, 1, "3"),
		("label.body.text", 13, 3, "636f6d"),
		("label.form",     16, 1, "0"),
		("label.rest",     16, 1, "0"),
		("question.qtype",  17, 2, "1"),
		("question.qclass", 19, 2, "1"),
	]


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_delimited_member_is_scanned_at_run_time(tmp_path: Path) -> None:
	"""The scan helper, executed: an HTTP request line is three members whose
	offsets no constant can give, and the dissector finds them by looking."""
	consumed, rows = dissect(
		tmp_path, ROOT / "example" / "http" / "http.situ", "request_line",
		b"GET /index.html HTTP/1.1\r\n")

	assert consumed == 26
	assert rows == [
		("request_line.method",  0,  3, "474554"),
		("request_line.target",  4, 11, "2f696e6465782e68746d6c"),
		("request_line.version", 16, 8, "485454502f312e31"),
	]


# -- delimited and versioned members (sections 8.6, 19.4) -------------------


def test_a_delimited_member_is_scanned_not_counted() -> None:
	"""It carries `array_count = 1`, so the count branch dissected it as one
	byte and misaligned every field after it. A dissector shows those bytes to
	somebody debugging a live capture, with the confidence of a decode."""
	lua = emit('struct s { u8 name[] until ": "; u8 rest[remaining]; }')

	assert "name_n = 1" not in lua
	# The alternatives are a list now, and the scan carries the quote and
	# escape rules it used to ignore -- so the call is spelled with all of
	# them even where a schema states none.
	assert "situ_scan(tvb, at, {{58, 32}}, tvb:len(), nil, nil)" in lua


def test_the_scan_helper_appears_only_where_something_scans() -> None:
	"""A helper nobody calls is dead Lua in a file a user is expected to read
	before trusting it."""
	assert "situ_scan" not in emit("struct s { u8 a; u16 b; }")
	assert "situ_scan" in emit('struct s { u8 a[] until ","; u8 r[remaining]; }')


def test_a_capped_scan_stops_at_its_cap() -> None:
	lua = emit('struct s { u8 a[] until "," max 8; u8 r[remaining]; }')

	assert "math.min(at + 8, tvb:len())" in lua


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_run_of_records_is_walked_to_its_terminator(tmp_path: Path) -> None:
	"""It said "Not unrolled" and stopped the cursor, so nothing after a
	run of header lines was shown (26.931). Each element is dissected, the
	blank line is stepped over, and `rest` lands where the walker reads it:
	two headers of five and seven bytes, the two-byte terminator, then 14.
	A colon inside a value is the element's own byte -- the terminator
	only ends the run where an element would start."""
	schema = tmp_path / "kv.situ"
	schema.write_text(
		"target buffer;\nendian big;\n"
		'struct kv { u8 k[] until ":"; u8 v[] until "\\r\\n"; }\n'
		'struct s { kv items[] until "\\r\\n"; u8 rest[remaining]; }\n',
		encoding="ascii")

	consumed, rows = dissect(tmp_path, schema, "s",
	                         b"a:1\r\nbb:2:\r\n\r\nREST")

	assert consumed == 18
	assert rows == [
		("kv.k",   0, 1, "61"),
		("kv.v",   2, 1, "31"),
		("kv.k",   5, 2, "6262"),
		("kv.v",   8, 2, "323a"),
		("s.rest", 14, 4, "52455354"),
	]


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_run_ends_before_a_terminator_it_does_not_own(
		tmp_path: Path) -> None:
	"""`before` leaves the terminator to the member after the run, and with
	several the longest standing there ends it, as a byte scan takes it."""
	schema = tmp_path / "kv.situ"
	schema.write_text(
		"target buffer;\nendian big;\n"
		'struct kv { u8 k; u8 v; }\n'
		'struct s { kv items[] before "\\xff" | "\\xff\\xfe";'
		' u8 rest[remaining]; }\n', encoding="ascii")

	consumed, rows = dissect(tmp_path, schema, "s",
	                         bytes.fromhex("0102 0304 fffe 09"))

	assert consumed == 7
	assert rows[-1] == ("s.rest", 4, 3, "fffe09")
	assert [row[:2] for row in rows[:-1]] == [
		("kv.k", 0), ("kv.v", 1), ("kv.k", 2), ("kv.v", 3)]


def test_a_versioned_member_is_guarded() -> None:
	"""Without the guard it read `tvb(3, 4)` on a three-byte v1 message and
	Wireshark showed the packet as malformed -- blaming the capture for the
	schema.

	Two questions, and this asked one of them for a long time: a *v3* message
	that stops after three bytes passes the version test and reads past the
	end just the same. Executing every dissector over pseudo-random packets is
	what found the second, on a draw that happened to put 0x20 in the version
	byte (26.37)."""
	lua = emit("struct s [version = v] { u8 v; u16 a; u32 b [since = 2]; }")

	assert "if tvb:len() >= 7 and tvb(0, 1):uint() >= 2 then" in lua
	assert "-- present from version 2" in lua


def test_an_unversioned_member_is_not_guarded() -> None:
	lua = emit("struct s { u8 v; u16 a; u32 b; }")

	assert "present from version" not in lua


def test_a_delimited_member_is_a_bytes_field() -> None:
	"""Not a uint. Its width is not the delimiter's, and declaring it one made
	Wireshark render a variable-length header name as a single decimal
	number."""
	lua = emit('struct s { u8 name[] until ":"; u8 rest[remaining]; }')

	assert 'ProtoField.bytes("situ.s.name", "name")' in lua
	assert "ProtoField.uint8(\"situ.s.name\"" not in lua


# -- a variant, and a run of them -------------------------------------------

DNS_LABEL = """
struct label {
	u2 form;
	u6 rest;
	variant body switch (form) {
		case 0:  u8 text[rest];
		case 3:  u8 pointer_low;
		default: error;
	}
}
struct name { label labels[] while (form == 0 && rest != 0) max 128; }
struct question { name qname; u16 qtype; u16 qclass; }
"""


def test_a_variant_shows_the_arm_the_discriminant_selects() -> None:
	"""It showed `no bytes of its own`, so a reader saw the discriminant and
	not the bytes it discriminates -- the half that matters. Every arm gets a
	`ProtoField`, because which arms exist is a compile-time question even
	though which one is present is not."""
	text = emit(DNS_LABEL)

	assert 'label.fields.body_text = ProtoField.bytes("situ.label.body.text"' in text
	assert "label.fields.body_pointer_low = ProtoField.uint8(" in text
	assert "if arm == 0 then" in text
	assert "elseif arm == 3 then" in text


def test_the_discriminant_is_read_from_the_struct_not_from_the_cursor() -> None:
	"""`at` has already walked past the fields a length is read from, so the
	reads are based at 0 -- the tvb the dissector was handed starts at the
	struct. Based at `at` it read the discriminant from the byte after
	itself."""
	body = emit(DNS_LABEL)
	arm  = next(line for line in body.splitlines() if "local arm =" in line)

	assert "situ_uint(tvb, 0, 1, false)" in arm
	# A word boundary: `at` is a substring of `math.floor`, and the crude
	# check passed for the wrong reason before the fix as well as after.
	assert not re.search(r"\bat\b", arm.split("=", 1)[1])


def test_a_run_of_variants_is_walked_by_extent() -> None:
	"""`elements of no fixed size` -- which is true, and is a different thing
	from having no size. Each element is measured and handed to its own
	dissector."""
	text = emit(DNS_LABEL)

	assert "local size = label_extent(tvb, at)" in text
	assert 'situ_into.label(tvb(at, size):tvb()' in text
	assert "elements of no fixed size" not in text


def test_the_extent_is_lua_rather_than_c() -> None:
	"""The schema's operators are C's. Lua spells four of them differently,
	and `!=` has to be replaced before `!` or the result is `not =`."""
	text = emit(DNS_LABEL)
	walk = next(line for line in text.splitlines() if "if not (" in line)

	# In the code. The comment above the walk quotes the schema, operators and
	# all, which is the point of quoting it.
	code = [line for line in text.splitlines() if not line.strip().startswith("--")]

	assert not any("&&" in line or "||" in line for line in code)
	assert " and " in walk and " ~= " in walk


def test_a_member_after_a_variable_one_is_placed_and_typed() -> None:
	"""`byte_span` is None for a dynamic offset, and *where* it sits is the
	only thing unknown -- how wide it is was never in doubt. Both were
	reported as `no bytes of its own`, which is a strange thing to say about
	a u16, and declared `ProtoField.bytes`."""
	text = emit(DNS_LABEL)

	assert 'question.fields.qtype = ProtoField.uint16(' in text
	assert "subtree:add(question.fields.qtype, tvb(at, 2))" in text
	assert "no bytes of its own" not in text


def test_a_variable_nested_struct_is_dissected_over_its_extent() -> None:
	"""It was handed `size_bytes`, which is the *minimum*: a whole DNS name
	was dissected as its first byte, and every member after it placed on top
	of the rest."""
	text = emit(DNS_LABEL)

	assert "local size = name_extent(tvb, at)" in text
	assert 'situ_into.name(tvb(at, size):tvb()' in text


def test_helpers_are_defined_before_they_are_called() -> None:
	"""`local function` binds where it is written, so a caller that comes
	first names a nil. Containment is acyclic, so the order exists."""
	text  = emit(DNS_LABEL)
	where = {name: text.index(f"local function {name}")
	         for name in ("label_extent", "name_labels_span", "name_extent",
	                      "question_extent")}

	assert where["label_extent"] < where["name_labels_span"]
	assert where["name_labels_span"] < where["name_extent"]
	assert where["name_extent"] < where["question_extent"]



# -- every dissector, executed (26.35) --------------------------------------

#: Alphabets, for the same reason the differential drivers have them: a
#: dissector for a text protocol reaches its scans only over text-shaped
#: bytes, and one for a binary format reaches its arithmetic over anything.
DISSECT_ALPHABETS = (
	None,
	bytes(range(0x20, 0x7f)) + b"\r\n",
	b"0123456789 \r\n:.-",
)


def dissect_bytes(rng: random.Random) -> bytes:
	alphabet = DISSECT_ALPHABETS[rng.randrange(len(DISSECT_ALPHABETS))]
	length   = rng.randrange(0, 96)

	if alphabet is None:
		return bytes(rng.randrange(256) for _ in range(length))
	return bytes(alphabet[rng.randrange(len(alphabet))] for _ in range(length))


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_pad_lands_the_member_after_it_on_the_multiple(tmp_path: Path) -> None:
	"""`pad_to(n)` shows nothing and moves the cursor, and it did neither.

	`byte_run` is `u8 n; u8 data[n]; pad_to(4); u16 trailer;`. With `n = 14`
	the run ends at 15 and the trailer sits at 16; the generated C says so in
	as many words -- `situ_align_up_u32(offset, 4u, view.limit)` -- and the
	walker reads 16. The dissector stepped over the run and straight past the
	padding, and showed a trailer straddling the pad.

	Chosen bytes rather than the sweep, because the sweep cannot see this:
	an unhandled pad now reaches the "extent this dissector cannot compute"
	branch, which declines every member after it, so the differential sees a
	*missing* row rather than a wrong one -- correct behaviour, and one
	answer of coverage, which no floor can be tight enough to catch.
	"""
	packet = bytes([14]) + bytes(range(0x20, 0x2e)) + b"\x00" + b"\xab\xcd"
	assert len(packet) == 18

	consumed, rows = dissect(tmp_path, ROOT / "test" / "schema" / "padded.situ",
	                         "byte_run", packet)
	trailer = [row for row in rows if row[0].endswith(".trailer")]

	assert len(trailer) == 1, "the trailer is shown exactly once"
	assert trailer[0][1] == 16, "the trailer sits on the multiple of four"
	assert trailer[0][3] == "43981"		# 0xabcd, and not 0x00ab at 15
	assert consumed == 18


def test_a_pad_is_aligned_rather_than_stepped_over() -> None:
	"""The arithmetic itself, so the structural half says it too.

	Relative to the current tvb, which is what the generated C aligns
	relative to -- its own view base, not the whole capture.
	"""
	source, resolved, _ = analyse(ROOT / "test" / "schema" / "padded.situ")
	lua = generate(parse(source), resolved, "padded")

	assert "at = at + ((4 - at % 4) % 4)" in lua


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_nothing_is_placed_after_a_member_with_no_computable_extent(
		tmp_path: Path) -> None:
	"""A wrong line is worse than a missing one, which this file already says
	about a located member.

	Four branches declined a member by returning a comment and leaving `at`
	where it was, and the walk carried on placing every member after it at a
	cursor that was now wrong. `stuffed_opaque_tail`'s body is byte-stuffed
	and has no length this can render: it still declines, and nothing after
	it is placed. `coded_run`'s coded region declined too until 26.965 --
	`coded body(doubling) { u8 content[n]; }` is `2 * n` bytes by the
	backends' rule -- and is placed now, its `trailer` with it.

	`segments` was the first of those until 26.932: `segment parts[count];
	u16 after;` over records each saying its own length is walked now, and
	is the second control. `varint_run`, a run of varints, followed it in
	26.935.

	`beats` was the third and is now the control, which is the half worth
	keeping. `beat pulse[] while (kind == 0x33) max 6; u16 after;` was
	declined because `traverse.extent_parts` answers None for a fixed struct
	-- there being nothing to compute -- and the dissector read that as
	nothing computable, so a run of two-byte elements dissected as `elements
	of no size this dissector can compute`, which was false. A fixed element
	is walked with a constant stride now.

	Both halves are asserted because either alone admits the other's bug: an
	abstention test passes when everything abstains, and a placement test
	passes when nothing does. Two states, one piece of evidence, told apart
	(invariant 154).
	"""
	source, resolved, _ = analyse(ROOT / "test" / "schema" / "edges.situ")
	lua = generate(parse(source), resolved, "edges")

	assert "stuffed_opaque_tail.after: not shown" in lua
	assert "coded_run.trailer: not shown" not in lua

	body = lua[lua.index("function coded_run.dissector"):]
	assert "subtree:add(coded_run.fields.trailer" in body[:body.index("\nend")]

	body = lua[lua.index("function stuffed_opaque_tail.dissector"):]
	assert "subtree:add(stuffed_opaque_tail.fields.after" \
		not in body[:body.index("\nend")]

	body = lua[lua.index("function segments.dissector"):]
	assert "subtree:add(segments.fields.after" in body[:body.index("\nend")]

	beats = lua[lua.index("function beats.dissector"):]
	beats = beats[:beats.index("\nend")]
	assert "local size = 2" in beats, "a fixed element walks by its constant"
	assert "subtree:add(beats.fields.after" in beats


@pytest.mark.skipif(LUA is None, reason="no Lua")
@pytest.mark.parametrize("schema", SCHEMAS, ids=ids(SCHEMAS))
def test_every_dissector_runs(schema: Path, tmp_path: Path) -> None:
	"""`luac -p` has parsed every dissector for months, which proves a file is
	syntax. Four were executed over chosen packets (26.14); the other
	twenty-one had never run a line.

	Running them found three schemas whose dissector died on the first packet
	-- `subtree:add(nil, ...)`, because the loop that declares `ProtoField`s
	and the loop that adds them disagreed about varints and coded regions --
	and two more that the *stub* could not run, because it implemented only
	the two-argument `tvb(offset, length)` and a `[remaining]` member writes
	`tvb(at)`.

	This asks only that the dissector survives the packet, and that is still
	worth asking on its own: nothing a dissector shows matters until it
	finishes showing it.

	What it used to say next was that a random buffer has no right answer to
	compare against, so what a dissector *shows* was the business of the
	chosen-byte tests above. That was false, and the machinery to disprove it
	was already in the tree: `walker/report.listing` computes what the schema
	says about *any* buffer, out of the packed image, so a random buffer has a
	right answer and always had one.
	`test_the_dissector_agrees_with_the_walker` below asks both descriptions
	the same question over these same bytes.
	"""
	source, resolved, _ = analyse(schema)
	lua = tmp_path / f"{schema.stem}.lua"
	lua.write_text(generate(parse(source), resolved, schema.stem),
	               encoding="ascii")

	rng = random.Random(20260803)
	for name, struct in sorted(resolved.structs.items()):
		# A register map is a bus transaction rather than bytes on a wire, so
		# no `Proto` is emitted for one and there is nothing to run.
		if struct.layout.register is not None:
			continue

		for _ in range(8):
			packet = dissect_bytes(rng)
			assert LUA is not None
			result = subprocess.run(
				[LUA, str(HARNESS), str(lua), name, packet.hex()],
				capture_output=True, text=True)

			assert result.returncode == 0, (
				f"{schema.name}/{name} died on {len(packet)} bytes:\n"
				f"  {packet.hex()}\n{result.stderr}")


# -- and both descriptions of the same bytes, compared (26.185) -------------

#: Lines the walker's listing carries that are not a member at all: a verdict
#: about the whole struct, and the note for a struct no view can be taken of.
#: The same two `test_walker.py` holds out, for the same reason.
NOT_A_MEMBER = frozenset({"validate", "no-view"})

#: Where the dissector says what it thinks a member *is*. Read out of the
#: emitted text rather than off a row, because `dissect.lua` prints the value
#: and not the kind it printed it as -- and the kind is what decides whether
#: the row is an integer at all.
#: A member the dissector said it could not size, from the comment it emits
#: above the row: `-- <path>: <why>;` then `-- the rest of the frame is shown
#: raw`. The pair is the marker, because the first line alone is how every
#: member is introduced.
DECLINED = re.compile(
	r"^\t-- (\S+):[^\n]*;\n\t-- the rest of the frame is shown raw$",
	re.M)

PROTOFIELD = re.compile(
	r'ProtoField\.(\w+)\("(?:situ\.)?([^"]+)",\s*"[^"]*"(?:,\s*(base\.\w+))?')


class Comparison(NamedTuple):
	"""One schema's two descriptions of the same bytes, counted.

	`shown` and `walked` are one side each and `compared` is the overlap,
	which is the number that matters: 26.185's finding was that a one-sided
	coverage number can look healthy while the overlap is small, and that
	nothing counted the intersection.
	"""

	shown:    int
	walked:   int
	compared: int
	differ:   tuple[str, ...]


def _shown(rows: list[tuple[str, int, int, str]], proto: str,
		kinds: dict[str, tuple[str, str]],
		declined: set[str] | None = None,
		itemized: AbstractSet[str] = frozenset()) -> tuple[int, dict[str, int]]:
	"""What the dissector showed about `proto` itself: how much, and which of
	it is an integer a walker's reading can be held against.

	Rows a *nested* dissector added are not `proto`'s and are dropped before
	either count. They carry the nested struct's own abbreviation and sit
	wherever the sub-range began, while the walker's section for that struct
	is read at offset 0 of the whole buffer -- two answers about different
	bytes, which is a difference in what was asked.

	Of what is left, two `ProtoField` kinds are counted and not compared,
	each because the two sides are making different claims rather than
	disagreeing:

	- `bytes` -- a run or a delimited member, shown as its raw bytes. The
	  walker answers `len=` and a first byte about the same member. Neither
	  is wrong and neither is the other.
	- `string` -- the same, for a member shown as text.

	`int` was a third, on the ground that `dissect.lua` read every range with
	`uint()` and Wireshark is what applies the sign. That was true of the
	stub and not of the dissector, and the stub is ours: it applies the sign
	now, from the mask's width where there is a mask, so the fifteen signed
	members in the corpus are compared like any other (26.210).

	The old reason noted that the exclusion could not hide a signed member
	*declared* unsigned, because that one gets a `uint` kind and disagrees.
	The other direction it could hide, and no longer does: an unsigned member
	declared signed is compared too, and reads negative where the walker does
	not.
	"""
	total  = 0
	values: dict[str, int] = {}
	seen:   set[str] = set()
	# A run shown element by element, each a row of one member: the sum of
	# its rows is the run's span, which the walker lists as `span=`. Only
	# where the rows abut -- one member's rows apart from each other are
	# two runs, or one member shown twice, and neither has one span.
	spans: dict[str, tuple[int, int]] = {}
	broken: set[str] = set()
	counts: dict[str, int] = {}
	for abbrev, offset, length, value in rows:
		if not abbrev.startswith(proto + "."):
			continue
		kind, base = kinds.get(abbrev, ("", ""))
		# A run's elements after its first are one answer with it, as the
		# walker gives one line for the run: counted per row, a run of
		# varints diluted the share below by every element it held.
		local = abbrev.split(".")[-1]
		if not (kind in ("bytes", "string") and local in spans
		        and spans[local][1] == offset):
			total += 1
		# A byte run's LENGTH, under a key of its own. The exclusion below
		# was right about the value and was applied to the whole row: "the
		# walker answers `len=` and a first byte about the same member,
		# neither is wrong and neither is the other" is true of the bytes
		# and false of the count, and throwing the row away threw both out.
		#
		# What that cost: a wrong delimited frame was visible only when a
		# SCALAR followed it in the same struct, and three of the corpus's
		# delimited members have none. `[escape]`, `[quoted]`, a second
		# delimiter alternative and `before` were all ignored by the
		# generated Lua, on schemas this differential runs over every time.
		# A checksum's status row, where it says what the tag should be:
		# the dissector's own sum of the covered bytes, held to the walker's
		# `crc.sum` line, which is every backend's `_compute` (26.1058).
		# `Good` says only that the sum equals the stored bytes, which the
		# walker does not print as a number, so it is not compared.
		if abbrev.endswith(".status") and value.startswith("Bad, should be 0x"):
			member = abbrev[len(proto) + 1:-len(".status")]
			values[f"{member}.sum"] = int(value.rsplit("0x", 1)[1], 16)
		# And that it gave a verdict at all, held to whether the walker
		# summed or refused: the two numbers alone compared only where both
		# printed one, so a dissector summing a span whose declared length
		# overran the frame -- which the walker refuses -- went unseen.
		if abbrev.endswith(".status"):
			member = abbrev[len(proto) + 1:-len(".status")]
			values[f"{member}.sum#shown"] = 1
			continue
		if kind in ("bytes", "string"):
			if declined is not None and abbrev in declined:
				continue	# "the rest of the frame is shown raw"
			local = abbrev.split(".")[-1]
			if f"{local}#len" in seen:
				values.pop(f"{local}#len", None)
			else:
				seen.add(f"{local}#len")
				values[f"{local}#len"] = length
			start, end = spans.get(local, (offset, offset))
			if end != offset:
				broken.add(local)
			spans[local] = (start, offset + length)
			if abbrev in itemized:
				counts[local] = counts.get(local, 0) + 1
			continue
		if not kind.startswith(("uint", "int")):
			continue
		# A packed-decimal member, which `gen-dissector` declares `base.HEX`
		# deliberately: "the nibbles of a packed decimal field read as the
		# digits they spell, so 0x12345678 is the number a reader wants to
		# see". So the dissector shows the *digits* and the walker shows the
		# *number* they spell -- 0x45 against 45 -- and neither is wrong.
		# That is the same difference-in-what-was-asked `bytes` and `string`
		# are held out for, and it is the only thing `base.HEX` marks, since
		# every other field is `base.DEC` (26.222).
		if base == "base.HEX":
			continue
		local = abbrev.split(".")[-1]
		# The same member shown twice in one packet. The walker has one
		# answer and nothing says which row it is about, so neither row is
		# compared -- an invented pairing would be a disagreement the
		# comparison made up.
		if local in seen:
			values.pop(local, None)
			continue
		seen.add(local)
		# Lua's integer is signed and Wireshark's `uint64` is not: real
		# tshark shows 0xA214D4F29F17AF0E as 11679193872194842382, so a
		# negative here is the stand-in's and not the dissector's.
		values[local] = int(value) % (1 << 64) if kind == "uint64" \
			else int(value)
		# An arm's member, under the name the walker lists it by:
		# `tsft_field.mactime` is `tsft_field_mactime ok=1 value=N`. Modulo
		# 2^64 on both sides, the listing printing a signed arm unsigned.
		path = abbrev[len(proto) + 1:]
		if "." in path:
			values[f"{path.replace('.', '_')}@arm"] = int(value) % (1 << 64)
	for local, (start, end) in spans.items():
		if local not in broken:
			values[f"{local}#span"] = end - start
			# And how many, where it was shown item by item: a tlv
			# region's items or a run of varints, which the walker lists
			# as `count=`. Only those: a run of records to the frame's end
			# shows what is left over raw under its own name, and two such
			# rows can abut, which counted as two items (26.937).
			if local in counts:
				values[f"{local}#count"] = counts[local]
	return total, values


def _walked(image: Image, proto: str, packet: bytes,
		argued: dict[str, list[int]] | None = None,
		) -> tuple[int, dict[str, int]]:
	"""What the walker says about `proto` over the same bytes.

	The count is every member line in that struct's section of the listing;
	the values are the subset that is a plain integer, which is what
	`report._members` prints for a scalar it read: `name value`.

	Every other line answers a different question and is left out rather than
	translated into one. `present=` is a tag's presence and not its bytes --
	the difference the probe for this comparison ran into first. `little=` is
	what a marker says about byte order. `ok=` and `extent=` are whether a
	nested struct fits, and `count=`, `len=`, `term=` and `[0]=` are a run's
	shape. A gate answers `refused=1 opened=1`, which is a claim about
	permission and about no bytes at all.
	"""
	total  = 0
	values: dict[str, int] = {}
	where  = ""
	for line in report.listing(image, packet, argued=argued).split("\n"):
		if line.startswith("-- "):
			where = line[3:]
			continue
		if where != proto or not line.strip():
			continue
		parts = line.split()
		if parts[0] in NOT_A_MEMBER:
			continue
		# `crc.covered 0+5`: the range a tag covers, which no dissector row
		# shows -- the walker's answer to the backends, not to this (26.1071).
		if parts[0].endswith(".covered"):
			continue
		total += 1
		# `crc.sum refused`: no number, and no verdict the dissector may
		# show either -- `#shown` is held to the dissector's status row.
		if parts[0].endswith(".sum") and len(parts) == 2:
			values[f"{parts[0]}#shown"] = int(parts[1] != "refused")
		if len(parts) == 2 and parts[1] == "refused":
			continue
		if len(parts) == 2 and "=" not in parts[1]:
			values[parts[0]] = int(parts[1])
			continue
		# `name len=N` for a delimited or counted run: the same question
		# the dissector's row length answers, under the key `_shown` gives
		# it. The value beside it stays uncompared -- raw bytes against a
		# first byte really are two questions, which is what the exclusion
		# this replaces was about.
		for part in parts[1:]:
			if part.startswith("len="):
				values[f"{parts[0]}#len"] = int(part[4:])
			# A run's whole span, `v count=3 span=4`, against the rows
			# its elements were shown as (26.935).
			if part.startswith("span="):
				values[f"{parts[0]}#span"] = int(part[5:])
			# Not beside `span=`: there the count is the run's DECLARED
			# one, which the frame may not hold, and the span is what was
			# walked. Alone, it is a tlv region's items found.
			if part.startswith("count=") \
					and not any(one.startswith("span=") for one in parts):
				values[f"{parts[0]}#count"] = int(part[6:])
		# A varint, `name len=2 value=300`: the number it spells, which the
		# dissector shows now rather than its bytes (26.941).
		if len(parts) == 3 and parts[1].startswith("len=") \
				and parts[2].startswith("value="):
			values[parts[0]] = int(parts[2][6:])
		# A selected arm's member, `name ok=1 value=N`, which was dropped
		# whole: no member of any variant arm was ever compared, and
		# radiotap's arms read byte-reversed with this test green (26.933).
		if parts[1:] and parts[1] == "ok=1" and len(parts) == 3 \
				and parts[2].startswith("value="):
			values[f"{parts[0]}@arm"] = int(parts[2][6:]) % (1 << 64)
	return total, values


def _with_marker_literals(struct: ResolvedStruct,
		packets: list[bytes]) -> list[bytes]:
	"""`packets`, and each again with the struct's marker at each literal."""
	markers = [entry.placement for entry in struct.entries
	           if entry.placement.kind == "marker"
	           and entry.placement.offset_bits is not None
	           and entry.placement.offset_bits % 8 == 0
	           and "." not in entry.placement.path[len(struct.name) + 1:]]
	out = list(packets)
	for marker in markers:
		decl = _MARKER_DECLS.get(marker.type_name or "")
		if decl is None:
			continue
		at    = (marker.offset_bits or 0) // 8
		width = marker.size_bits // 8
		for literal in (decl.little, decl.big):
			value = getattr(literal, "value", None)
			if value is None:
				continue
			spelled = int(value).to_bytes(width, "big")
			out.extend(packet[:at] + spelled + packet[at + width:]
			           for packet in packets if len(packet) >= at + width)
	return out


#: Every marker declaration of the schema `compare` is reading.
_MARKER_DECLS: dict[str, ast.EndianMarkerDecl] = {}


@lru_cache(maxsize=None)
def compare(schema: Path) -> Comparison:
	"""Run one schema's dissector and its walker over the same buffers.

	The bytes are `test_every_dissector_runs`' bytes -- the same seed, the
	same order, the same eight packets per struct -- so the claim that a
	dissector survives a packet and the claim that it agrees about one are
	made about the one buffer rather than about two draws that happen to
	rhyme.

	Cached because the corpus-wide floor below asks the same question of the
	same 37 schemas, and the answer is a pure function of the tree.
	"""
	source, resolved, _ = analyse(schema)
	parsed  = parse(source)
	_MARKER_DECLS.clear()
	_MARKER_DECLS.update({decl.name: decl for decl in parsed.markers()})
	text    = generate(parsed, resolved, schema.stem)
	blob, _ = packer.pack(parsed, resolved, metadata=True)
	image   = load(blob)
	kinds   = {abbrev: (kind, base)
	           for kind, abbrev, base in PROTOFIELD.findall(text)}
	# Members the dissector DECLINED to size, which it says in the emitted
	# comment and then shows the rest of the frame raw for -- a deliberate
	# display choice for somebody reading a capture, and not a claim about
	# how long the member is. Read from the generator's own output rather
	# than guessed at from a row that happens to reach the end of the
	# buffer, which is not the same thing.
	declined = set(DECLINED.findall(text))
	# A run holding its own struct: a row from inside it carries the same
	# abbrev as the run, and where the outer run is cut short and shows no row
	# the inner one would be read as its answer (26.898).
	declined |= {f"{struct.name}.{entry.placement.name}"
	             for struct in resolved.structs.values()
	             for entry in struct.entries
	             if traverse.holds_of(entry.placement)
	             in traverse.recursion_cycle(resolved.structs, struct.name)}

	# Members shown item by item, whose rows are counted (26.937).
	itemized = {f"{struct.name}.{entry.placement.name}"
	            for struct in resolved.structs.values()
	            for entry in struct.entries
	            if entry.placement.kind == "tlv"
	            or (entry.placement.varint is not None
	                and (entry.placement.array_count is not None
	                     or entry.placement.sized_by is not None
	                     or entry.placement.size_expr is not None))}

	# A struct's parameters as the dissector has them from nobody: a
	# preference, and zero until somebody sets it. The walker handed nothing
	# says nothing of what is behind one, and every row of such a struct went
	# uncompared: half of `example/dex` (26.2000).
	argued = {name: [0] * len([held for held in traverse.own_members(struct)
	                           if held.parameter])
	          for name, struct in resolved.structs.items()}
	argued = {name: held for name, held in argued.items() if held}

	shown = walked = compared = 0
	differ: list[str] = []

	with tempfile.TemporaryDirectory() as held:
		lua = Path(held) / f"{schema.stem}.lua"
		lua.write_text(text, encoding="ascii")

		rng = random.Random(20260803)
		for name, struct in sorted(resolved.structs.items()):
			# A register map is a bus transaction rather than bytes on a
			# wire, so no `Proto` is emitted for one and there is nothing to
			# run -- the exclusion above, for the reason it gives.
			if struct.layout.register is not None:
				continue

			# Each draw, and the same draw with the struct's byte-order
			# marker set to each of its literals: random bytes almost never
			# hold one, so every marker-governed member was compared in big-
			# endian only, and a dissector that ignored the marker agreed
			# with the walker on every draw (26.963, 26.974).
			for packet in _with_marker_literals(
					struct, [dissect_bytes(rng) for _ in range(8)]):
				_, rows = read_back(lua, name, packet)

				rows_total, said = _shown(rows, name, kinds, declined,
				                          itemized)
				line_total, read = _walked(image, name, packet, argued)
				shown  += rows_total
				walked += line_total

				for member in said.keys() & read.keys():
					compared += 1
					if said[member] != read[member]:
						differ.append(
							f"{name}.{member}: the dissector shows "
							f"{said[member]} and the walker reads "
							f"{read[member]}\n    buffer: {packet.hex()}")

	return Comparison(shown, walked, compared, tuple(differ))


@pytest.mark.skipif(LUA is None, reason="no Lua")
@pytest.mark.parametrize("schema", SCHEMAS, ids=ids(SCHEMAS))
def test_the_dissector_agrees_with_the_walker(schema: Path) -> None:
	"""Two descriptions of one layout, asked the same question.

	The dissector walks a buffer in Lua from the placements the generator
	read; `walker/report.listing` walks the same buffer from the packed
	image. Neither is derived from the other at run time, so where both speak
	about a member they are a differential -- the move 26.185 records for the
	walker against C, one column over.

	Only where both speak. A member the dissector shows and the walker never
	renders is a difference in what was asked and not in the answer, and
	forcing either side to answer something it does not is how a comparison
	invents disagreements. `_shown` and `_walked` say which shapes are held
	out and why.
	"""
	result = compare(schema)

	assert result.differ == (), (
		f"{schema.parent.name}/{schema.name}: the dissector and the walker "
		f"disagree about bytes they were both handed:\n  "
		+ "\n  ".join(result.differ))


@pytest.mark.skipif(LUA is None, reason="no Lua")
def test_the_comparison_covers_enough_to_be_a_differential() -> None:
	"""The intersection, counted, because nothing else counts it.

	A gate over an empty file list reports success exactly as loudly as a
	real pass, and the test above is a gate over `said.keys() & read.keys()`.
	It would go green over a corpus where the two sides never once speak
	about the same member -- and each side has its own reasons to shrink,
	none of which is visible from the other.

	Two floors, for 26.185's reason: either alone can be met while the other
	rots. The count, so the overlap cannot quietly shrink; and its share of
	what the dissector shows, so adding schemas the walker says nothing about
	cannot dilute it.

	Measured 2026-10-08 over the 45 committed schemas: 4795 rows shown,
	5810 member lines walked, 3837 member-answers compared -- 80% of what
	the dissector shows and 66% of what the walker renders.

	**AND THE FLOOR HAD GONE SLACK, which is what this check exists to
	stop.** It was measured over 37 schemas and pinned at 2285, about 1%
	under the 2305 then compared. Eight schemas arrived -- id3 among them --
	and nobody re-pinned: the true figure reached 3837 while the floor
	stayed at 2285, so *the guard against coverage quietly shrinking
	permitted a loss of 1552 answers, 40% of the total.* A price has two
	halves and both age; the numerator was re-measured by nobody because
	nothing failed.

	So the schema COUNT is asserted below as well. A new schema moves all
	three numbers, and failing here is the point: it is the only moment
	anybody re-measures, and a floor nobody re-pins is a floor that decays
	by exactly as much as the corpus grows.

	It was 2361 until `rtc`'s seven packed-decimal members were held out.
	That is coverage *withdrawn* rather than lost, and the distinction is
	the one this file keeps making: the dissector declares them `base.HEX`
	on purpose, so it shows the digits and the walker shows the number they
	spell -- 0x45 against 45 -- and comparing those would report a
	disagreement that is not there (26.222).

	Seventy-nine of those answers arrived when the stub learned to apply the
	sign: the same rows, counted all along, moved from the held-out column
	into the compared one. They cover all four widths and both readings --
	`edges.trim` is `i5` behind a mask, `image`'s four `i64` members come
	through `add_le` -- and negatives are drawn at every one of them.

	The dissector shows 37 fewer rows than when this was first measured, and
	that is the differential's first two findings being fixed rather than
	coverage lost: a member after one whose extent the dissector cannot
	compute used to be placed at the un-advanced cursor and shown with full
	confidence. It is declined by name now.
	"""
	shown = walked = compared = 0
	for schema in SCHEMAS:
		result    = compare(schema)
		shown    += result.shown
		walked   += result.walked
		compared += result.compared

	# THE POPULATION, so the floors cannot decay as the corpus grows. A
	# new schema fails here, and the message says to re-measure -- which is
	# the only moment anybody does.
	assert len(SCHEMAS) == 109, (
		f"the corpus holds {len(SCHEMAS)} schemas and the floors below were "
		f"measured over 109. Re-measure and re-pin all three: a floor left "
		f"at an older total goes slack by exactly what the new schemas "
		f"contribute, which is how this one came to permit a 40% loss")

	# RE-MEASURED 2026-11-07 over 60, `example/wasm`, `example/matroska`,
	# `example/flac`, `example/git` and `example/riff` having joined: 6036
	# compared of 7444 shown, and 10062 walked. The share is 81%. A schema
	# whose options the walker counts and the dissector shows row by row
	# moves the two sides by different amounts, which is the reason there
	# are three floors and not one.
	#
	# RE-MEASURED 2026-11-08 over the same 60: 6693 compared of 8181 shown,
	# 10129 walked, 82%. The dissector walks record runs, varints, runs of
	# them and counts of records now (26.931, 26.932, 26.935), an arm's
	# members are compared at all, which none had been (26.933), and a run
	# shown element by element is one answer, compared by its span.
	#
	# RE-MEASURED 2026-11-10 over 61, `example/ustar` having joined (26.948):
	# 6725 compared of 8256 shown, 10145 walked, 81%.
	#
	# RE-MEASURED 2026-11-12 over 62, `example/pcap` having joined (26.961):
	# 6725 compared of 8314 shown, 10169 walked, 80%. pcap adds rows and
	# walked lines and no compared answer over these draws.
	#
	# RE-MEASURED 2026-11-13 over 63, `example/gitidx` having joined
	# (26.985): 6980 compared of 8660 shown, 10679 walked, 80%. Some of the
	# rise is not gitidx: an arm that runs to the frame's end is shown now
	# (26.981), and MQTT's packet body with it.
	#
	# RE-MEASURED 2026-11-27 over 65, `example/elf` and `example/zip` having
	# joined (26.1177): 8105 compared of 9842 shown, 12747 walked, 82%. Most
	# of the rise since 63 is the dissector and the walker growing between
	# re-measures, which is the slack a floor gains when nobody re-pins it.
	# `example/isobmff` (26.1180) made 66: 8129 of 9873, 12803 walked;
	# `example/websocket` (26.1181) 67: 8168 of 9931, 12866 walked;
	# `example/http2` (26.1182) 68: 8294 of 10135, 13074 walked;
	# `example/gzip` (26.1183) 69: 8378 of 10226, 13219 walked;
	# `example/pcapng` (26.1184) 70: 8404 of 10285, 13281 walked;
	# `example/mpegts` (26.1186) 71: 8473 of 10362, 13375 walked;
	# `example/ogg` (26.1187) 72: 8522 of 10418, 13453 walked;
	# `std/grammars.situ` (26.1474) 73, measured 2026-12-14 with the
	# variants on byte runs (26.1468) and PNG's typed bodies: 9037 of
	# 10842, 14513 walked, 83%;
	# `example/pe` (26.1516) 74, measured 2026-12-16 with PNG's ICC tags
	# and TLS's suite list typed since: 9274 of 11152, 15144 walked, 83%.
	# `example/ssh` and `example/mqtt5` (26.1533, 26.1535) 76, measured
	# 2026-12-17 with PNG's chunks and DTLS's handshake typed since: 10287
	# of 12276, 17229 walked, 83%.
	# `example/dhcp`, `example/gpt` and `example/gif` (26.1575-26.1577) 79,
	# measured 2026-12-20: 10772 of 12869, 18325 walked, 83%. GIF brings 293
	# compared of 323 shown and GPT 68 of 68; DHCP 15 of 30, its options
	# being a `while` run of arms that take arguments.
	# `example/icmpv6` (26.1578) 80, measured the same day: 10962 of 13155,
	# 18678 walked, 83%; `example/jpeg` (26.1580) 81: 11111 of 13328, 18938
	# walked, 83%; `example/ext4` (26.1582) 82: 11111 of 13393, 18954
	# walked, 83%; `example/fat` (26.1703) 83, measured 2026-12-25: 11249 of
	# 13627, 19197 walked, 82%. FAT brings 144 compared of 168 shown, and
	# 233 walked; `example/bgp` (26.1772) 84, measured 2026-12-27: 11441 of
	# 14011, 19660 walked, 81%. BGP brings 192 compared of 395 shown: seven
	# of its structs take a parameter, which the walker lists nothing of
	# where one stands alone, and its lists are shown as spans;
	# `example/zstd` (26.1773) 85, the same day: 11800 of 14415, 20326
	# walked, 81%. Zstandard brings 359 compared of 404 shown;
	# `bit_runs` (26.1837) 86, measured 2026-12-28: 11903 of 14557, 20528
	# walked, 81%. It brings 103 compared of 146 shown;
	# `example/opentype`, `example/tzif` and `example/gettext` (26.1923)
	# 89, measured 2026-12-30: 13421 of 16726, 23985 walked, 80%. OpenType
	# brings 1230 compared of 1700 shown and gettext 90 of 232: most of what
	# is not compared stands in structs that take a parameter, as BGP's do.
	#
	# RE-MEASURED 2026-12-31 over 90, `example/classfile` having joined
	# (26.1979): 13688 compared of 17080 shown, 24542 walked, 80%.
	# `example/cff` (26.1984) and `example/xz` (26.1994) 92, measured
	# 2027-01-01: 14109 of 17594, 25399 walked, 80%. CFF brings 167 compared
	# of 223 shown and xz 173 of 227.
	#
	# RE-MEASURED 2027-01-01 over 93 with `example/dex` (26.2000), whose
	# share was under half: a struct that takes an argument is listed by the
	# walker only with one, and `compare` hands it the preference's zero now.
	# 16066 compared of 18212 shown, 30125 walked, 88%. `example/kafka`
	# (26.2007) 94, the same day: 16129 of 18305, 30379 walked;
	# `example/stun` (26.2021) 95, the same day: 16368 of 18612, 30963 walked;
	# `example/squashfs` (26.2022) 96, the same day: 16813 of 19103, 31796 walked;
	# `example/tga` (26.2026) 97, the same day: 16967 of 19257, 32067 walked;
	# `example/gitdelta` (26.2028) 98, the same day: 17031 of 19329, 32199 walked;
	# `example/msgpack` (26.2031) 99, the same day: 17156 of 19519, 32687 walked;
	# `example/mpa` (26.2042) 100, the same day: 17422 of 19836, 33022 walked;
	# `example/pci` (26.2060) 101, the same day: 18025 of 20708, 33965 walked.
	# The share is 87.0%: MessagePack brings 125 of 190 shown, mpa 266 of 317
	# and pci 603 of 872, a value of a struct that takes arguments, a computed
	# one and reserved bits being shown by the one and not listed by the other.
	# `example/sctp` (26.2062) 102, the same day: 18264 of 20978, 34481 walked;
	# `example/ubx` (26.2067) 103, the same day: 19146 of 21864, 35565 walked;
	# `example/smbios` (26.2071) 104, the same day: 19890 of 22620, 37127
	# walked; `example/postgres` (26.2094) 105, 2027-01-02: 20116 of 22862,
	# 37673 walked; `example/openpgp` (26.2104) 106, the same day: 20362 of
	# 23138, 38332 walked; `example/h264` (26.2117) 107, the same day: 20499
	# of 23304, 38586 walked; `example/lz4` (26.2118) and `example/dbus`
	# (26.2119) 109, the same day: 20882 of 23768, 39454 walked.
	assert compared >= 20752, (
		f"the two descriptions are compared over {compared} member-answers, "
		f"down from 20882; the dissector shows {shown} rows and the walker "
		f"renders {walked} member lines")
	assert compared * 100 >= shown * 86, (
		f"{compared} of the dissector's {shown} rows are compared against "
		f"the walker, down from 87.0%")
	assert walked >= 39224, (
		f"the walker renders {walked} member lines, down from 39454; the "
		"share above can be met by the dissector showing less")


def test_a_bit_field_is_masked_from_the_end_the_schema_says(
		tmp_path: Path) -> None:
	"""`bit_order lsb_first`, which no committed schema can show here.

	`_bitmask` shifts by `skip` for lsb-first and by `span - skip - size` for
	msb-first, and it is right -- checked because the *walker* had the same
	choice to make and never made it, reading every bit field msb-first
	whatever the image said (26.224). One schema in the tree declares
	`lsb_first` and it is `example/register`, which gets no `Proto` at all,
	so this path is reachable only from a schema written for it.

	`0xAB` is `0b10101011`. Read from the low end, `u3 low` is `0b011` and
	`u5 high` is `0b10101`: 3 and 21, which is what the generated C answers
	and what the walker answers now. Read from the high end they would be 5
	and 11, which is what a mask built the other way would show.
	"""
	source = emit("struct s {\n\tu3 low;\n\tu5 high;\n\tu16 tail;\n}\n",
	              preamble="target buffer;\nendian big;\n"
	                       "bit_order lsb_first;\n")

	# The masks say it before anything runs: the low three bits and the top
	# five, rather than the other way round.
	assert 'ProtoField.uint8("situ.s.low", "low", base.DEC, nil, 0x7)' in source
	assert 'ProtoField.uint8("situ.s.high", "high", base.DEC, nil, 0xf8)' in source

	if LUA is None:
		return
	lua = tmp_path / "unit.lua"
	lua.write_text(source, encoding="ascii")
	_, rows = read_back(lua, "s", bytes([0xAB, 0x00, 0x00]))

	assert [(a, v) for a, _o, _l, v in rows][:2] == [
		("s.low", "3"), ("s.high", "21")]


def test_every_value_a_condition_reads_is_unsigned() -> None:
	"""What keeps `%` off `_UNSPELLABLE`, stated as a check.

	`_UNSPELLABLE` lists the operators whose Lua spelling parts from the
	compiled backends -- `/`, `^`, `<<`, `>>`, `&`, `|` -- and `%` is not on
	it. That is correct, and only for a reason nothing said: Lua's `%` floors
	where C truncates, and the two agree exactly while both operands are
	non-negative. Every value `_read` emits is a `situ_uint`, so they are.

	The coupling is worth a guard rather than a sentence, because the other
	half of it is already half-true elsewhere: `situc gen-dissector` declares
	`ProtoField.int64` for a signed member (26.210), so "the dissector never
	reads a signed value" holds for *conditions* and not for the file. A
	later change teaching `_read` the sign would be an improvement everywhere
	except here, and would make `%` wrong silently.

	Sabotaged by hand: with `situ_uint` swapped for a signed spelling in
	`_read`, this fails and nothing else in the file does.
	"""
	from situc.dissector import _read

	seen = 0
	for path in SCHEMAS:
		_source, resolved, _ = analyse(path)
		for struct in resolved.structs.values():
			for entry in struct.entries:
				one = _read(entry.placement, "at")
				if one is None:
					continue
				seen += 1
				assert "situ_int" not in one, (
					f"{entry.placement.path} reads as a signed value; `%` is "
					"absent from `_UNSPELLABLE` on the ground that every "
					"operand is non-negative")

	# The population, so an empty sweep cannot pass as a clean one.
	assert seen >= 500, f"only {seen} reads examined"


@pytest.mark.skipif(LUA is None, reason="no Lua")
def test_a_signed_member_is_shown_with_its_sign(tmp_path: Path) -> None:
	"""Chosen bytes for the sign, because the differential can be met without
	it.

	The corpus comparison catches both ways of getting this wrong -- dropping
	the sign, and extending it from the container rather than from the field
	-- and it catches them as *disagreements with the walker*, which is the
	right evidence and is also evidence about the walker. These are the two
	numbers on their own, so the stub can be held to them where nothing else
	is running.

	Three widths and both readings. `trim` is `i5` behind the mask `0xf8`, so
	the byte `0xf8` is 31 in five bits and -1 as one of them; `scale` is the
	three bits below it and stays unsigned. `epoch` is `i64` and comes through
	`add_le`, where the extension is the one Lua's integer has already done --
	`0x8000000000000000` little-endian is the most negative value there is,
	and no arithmetic in `display` may disturb it.
	"""
	lua = tmp_path / "unit.lua"
	lua.write_text(emit("struct s { i5 trim; u3 scale; i16 drift; }\n"),
	               encoding="ascii")

	_, rows = read_back(lua, "s", bytes([0xf8, 0xff, 0xff]))
	assert rows == [("s.trim", 0, 1, "-1"), ("s.scale", 0, 1, "0"),
	                ("s.drift", 1, 2, "-1")]

	schema   = parse_text("target buffer;\nendian little;\n"
	                      "bit_order msb_first;\nstruct t { i64 epoch; }\n")
	resolved = resolve(schema, solve(schema))
	little   = tmp_path / "little.lua"
	little.write_text(generate(schema, resolved, "little"), encoding="ascii")

	assert read_back(little, "t", bytes([0xff] * 8))[1] == [
		("t.epoch", 0, 8, "-1")]
	assert read_back(little, "t", bytes(7) + bytes([0x80]))[1] == [
		("t.epoch", 0, 8, "-9223372036854775808")]


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_number_in_digits_is_never_negative(tmp_path: Path) -> None:
	"""`tonumber` reads a leading minus and situ has no sign to read (8.6.2).

	Four bytes of "-26" drove a length of -26, an offset of -48, and
	`tvb(-48, 2)` -- which is an error out of the harness rather than a short
	field. The compiled backends parse digits and have no such case.

	Found by the random-packet sweep over `test/schema/edges.situ`, which
	drew a different packet once the schema grew, and the first fix for it
	hit invariant 53: `math.max` in an expression the builtin expansion then
	rewrote into `math.math.max`.
	"""
	source = emit("struct s { decimal u32 n[4]; u16 d[n]; u16 tail; }\n")

	assert "situ_digits(" in source
	assert "math.math" not in code(source)

	# And it holds: "-26" in four bytes is zero here, not a negative length.
	lua = tmp_path / "unit.lua"
	lua.write_text(source, encoding="ascii")
	assert LUA is not None
	result = subprocess.run(
		[LUA, str(HARNESS), str(lua), "s", b"-26 \x00\x00\x00\x00".hex()],
		capture_output=True, text=True)
	assert result.returncode == 0, result.stderr


def test_a_located_member_is_read_where_the_data_says() -> None:
	"""`at expr` places a member where a field says, and the dissector read it
	at the running cursor instead.

	Section 9.8 is explicit: a located member "joins no offset chain: it
	contributes nothing to the enclosing struct's extent, and the member
	declared after it sits where it would if the located member were not
	there". `offset_bits` is `None` for one, so it fell through to `at` and
	was dissected wherever the walk had reached -- while the file printed
	"the dissector cannot drift from the parser" at the top.

	For a typical BMP the two agree: the headers end at 54 and
	`file.pixel_offset` is also 54. That is why nothing noticed, and it is
	the case the construct does not exist for. A file with a colour table or
	a gap between the headers and the pixels is the one it does.
	"""
	schema = load_schema(ROOT / "example/bmp/bmp.situ")
	lua    = generate(schema, resolve(schema, solve(schema)), "bmp")

	# `file.pixel_offset` is at 0x0A, four bytes, little endian.
	assert "local pixels_at = situ_uint(tvb, 10, 4, true)" in lua
	assert "subtree:add(bitmap_file.fields.pixels, tvb(pixels_at, pixels_n))" in lua

	# And the cursor is not advanced past it: nothing in its block touches
	# `at`, because the member after it sits where it would without it.
	block = lua[lua.index("-- bitmap_file.pixels"):]
	block = block[:block.index("\n\n")]
	assert "at = at +" not in block, block


#: Chosen bytes for the delimiter rules, because the sweep cannot see them.
#:
#: Each is a member whose framing depends on an attribute the generated Lua
#: ignored, and each was measured against the walker before and after. The
#: sweep draws from a fixed seed over generic alphabets, so `\"` before a
#: bare `"` never arises in it: breaking the escape rule leaves the whole
#: corpus differential green, which is the shape of a check with nothing in
#: its population. Verified by sabotage rather than assumed.
DELIMITER_VECTORS = (
	# `[escape = "\\"]`: the byte after the escape is content, whatever it
	# is, so the string ends at its own closing quote and not two bytes in.
	#
	# The packet OPENS with the quote since 0057: `text` is a variant arm
	# and a peeked discriminant hands the arm the byte it was chosen by, so
	# `text.open` is a member now and the string no longer begins after it.
	# Re-measured against the C backend rather than adjusted by one --
	# `situ_text_chars_len` still reads 10, which is the check that the
	# escape rule survived the conversion rather than merely re-agreeing.
	("example/json/json.situ", "text", b'"say \\"hi\\"",rest',
	 {"text.open": 1, "text.chars": 10}),
	# `before ',' | ']' | '}'`: three alternatives, and the delimiter
	# belongs to the member that FOLLOWS -- so it is found whichever it is,
	# and not consumed. `number.value` was `number.rest` and a byte run;
	# it is a `scaled i64` now (0056), and the FRAMING is unchanged, which
	# is what these three say.
	("example/json/json.situ", "number", b"12,x", {"number.value": 2}),
	("example/json/json.situ", "number", b"12]x", {"number.value": 2}),
	("example/json/json.situ", "number", b"12}x", {"number.value": 2}),
	# `[trim]` against the file's own declared whitespace, which for JSON is
	# four bytes rather than HTTP's two.
	("example/json/json.situ", "number", b"1 \n,x", {"number.value": 1}),
	# `until "\r\n" | '\n'`: a header line ending in a bare newline, which
	# scanning only the first alternative ran straight through.
	("example/http/http.situ", "header_field", b"X: v\nnext: w\r\n",
	 {"header_field.name": 1, "header_field.value": 1}),
	# A delimited text number driving a run. Its width is its digits, and
	# reading a fixed two-byte window showed a 123-byte body as 12.
	("test/schema/edges.situ", "texty", b"123\r\n" + b"y" * 123,
	 {"texty.body": 123}),
)


@pytest.mark.skipif(LUA is None, reason="no Lua")
@pytest.mark.parametrize(
	"path,proto,packet,want", DELIMITER_VECTORS,
	ids=[f"{Path(p).stem}.{s}.{i}"
	     for i, (p, s, _, _) in enumerate(DELIMITER_VECTORS)])
def test_the_delimiter_rules_are_dissected(tmp_path: Path, path: str,
		proto: str, packet: bytes, want: dict[str, int]) -> None:
	"""The lengths the sweep cannot reach, pinned to the walker's.

	Held against `want` rather than only against the walker, so that a
	change moving BOTH readers the same way still fails. The numbers came
	from the compiled C backend, which is the arbiter whenever the two
	descriptions here disagree: `situ_text_chars_len` reads 10 for the
	escaped string and `situ_text_chars_span` reads 11.
	"""
	rows = dissect(tmp_path, ROOT / path, proto, packet)[1]
	said = {field: length for field, _, length, _ in rows}

	for member, expected in want.items():
		assert said.get(member) == expected, (
			f"{member} on {packet!r}: the dissector shows "
			f"{said.get(member)}, expected {expected}\n  all rows: {rows}")

	# And the walker agrees, which is what makes `want` a fact about the
	# layout rather than a number this test made up.
	source, resolved, _ = analyse(ROOT / path)
	image = load(packer.pack(parse(source), resolved, metadata=True)[0])
	where, read = "", {}
	for line in report.listing(image, packet).splitlines():
		if line.startswith("-- "):
			where = line[3:]
		elif where == proto and "len=" in line:
			parts = line.split()
			for part in parts[1:]:
				if part.startswith("len="):
					read[f"{proto}.{parts[0]}"] = int(part[4:])
	for member, expected in want.items():
		if member in read:
			assert read[member] == expected, (
				f"{member} on {packet!r}: the walker reads {read[member]}, "
				f"expected {expected}")


@pytest.mark.skipif(LUA is None, reason="no Lua")
def test_a_peeked_discriminant_is_shown_and_not_spent(tmp_path: Path) -> None:
	"""`peek` shows the byte and leaves it for the arm (0057).

	A dissector steps `at` over each member, and a peeked one contributes
	nothing to the struct's span -- its lead is spent and its own byte is
	not, because the arm the variant selects begins on it. Stepping anyway
	put every member after it a byte late.

	`example/json`'s `value` is where that shows and `test/schema/edges`'s
	`kinded` is where it does not, which is the whole reason this test
	exists. A variant assigns `at` outright, so `kinded` overwrote the extra
	byte and looked correct; json's discriminant is one the dissector cannot
	read, so the step was all that remained.

	Three bytes of whitespace and then `{`: the lead is the member's own and
	IS spent, so the peek leaves the cursor at 3 and 4 was the bug. That was
	asserted through `consumed` while the discriminant could not be read and
	the dissector stopped there; it is read now and the whole value walked
	(26.938), so the object's own `{` opening at 3 is what says it.
	"""
	consumed, rows = dissect(
		tmp_path, ROOT / "example/json/json.situ", "value", b'   {"a":1}')

	shown = [(field, at, length, value)
	         for field, at, length, value in rows]
	assert ("value.kind", 3, 1, "123") in shown
	assert ("object.open", 3, 1, "123") in shown
	assert consumed == 10


PEEKED_FIXED = """target buffer;
endian big;

struct wide { u8  a; u8  b; u8  c; }

struct chosen {
	peek u8  kind;
	variant held switch (kind) {
		case 0x01: wide  as_wide;
		default:   wide  as_other;
	}
	u8  after;
}
"""


@pytest.mark.skipif(LUA is None, reason="no Lua")
def test_a_member_after_a_peeked_one_is_placed_on_the_arm_s_bytes(
		tmp_path: Path) -> None:
	"""A peeked discriminant costs the struct nothing, so `after` sits at 3
	-- one past a three-byte arm that begins ON the discriminant, not after
	it. Spending the byte would put it at 4.

	**What this does NOT cover, deliberately recorded.** The emitter has two
	branches and this reaches neither's `at` assignment: `chosen.after` is
	drawn at a STATIC span the layout computed, and the peeked member's own
	`at = first` is overwritten a line later by the variant, which assigns
	`at` outright. Sabotaging that assignment leaves this green.

	That branch appears to be unobservable rather than untested. A peeked
	member is always a discriminant, and a variant either follows it and
	overwrites `at`, or cannot read it -- and a discriminant at a static
	offset is always readable. So the reachable case is the dynamic one,
	which `test_a_peeked_discriminant_is_shown_and_not_spent` holds through
	`consumed`. Both branches carry the rule because they should agree; only
	one of them can be watched failing.
	"""
	schema = tmp_path / "chosen.situ"
	schema.write_text(PEEKED_FIXED, encoding="ascii")

	_, rows = dissect(tmp_path, schema, "chosen", b"\x01\x02\x03\x04")
	where = {field: at for field, at, _, _ in rows}

	assert where.get("chosen.kind") == 0
	assert where.get("chosen.after") == 3


def test_a_value_spelled_in_characters_is_shown_as_one() -> None:
	"""Which members get `ProtoField.string`, asserted as a PARTITION rather
	than by example.

	The rule is the schema's own say-so: a text number (`decimal`, `hex` or
	`scaled` -- its bytes are digits by 8.6.2) and a token set (its arms are
	keywords, 0055). Everything else is bytes, because nothing in the schema
	says otherwise -- `slip.frame.datagram` is delimited and carries an IP
	datagram, so `delimiters` is not a licence to call a span text.

	Both directions, over every declaration in the corpus, because one
	direction is what let the bug in. The branch was arrived at twice as a
	special case -- once for `hex u32 ino[8]`, once for a token set -- and
	the first carried `and not placement.delimiters`, which was a leftover
	of the array fix rather than a claim about text. So HTTP's status code
	was declared `ProtoField.bytes` and shown as `323030`.

	A test by example would not have caught it: every example anybody wrote
	was a FIXED-width number, which was the half that worked.

	And it has to assert the declaration rather than the rendering, because
	`test/lua/dissect.lua` prints a string field's bytes as hex on purpose
	-- that column is evidence a test compares, not a display, and rendering
	the text broke its own output parsing on the first byte over 0x7f. The
	harness therefore cannot tell `bytes` from `string` at all, which is
	exactly why this looks at the generated Lua.
	"""
	checked = 0
	for path in EXAMPLES:
		source, resolved, _ = analyse(path)
		# What it declares fields of: a member a version brings is itself
		# there, not the arm the layout holds it in (26.1792).
		schema, resolved = described(parse(source), resolved)
		text = generate(schema, resolved, path.stem)
		declared = {found[1]: found[0] for found in re.findall(
			r'^\w+\.fields\.\w+ = ProtoField\.(\w+)\("(?:situ\.)?([\w.]+)"',
			text, re.M)}

		for struct in resolved.structs.values():
			for entry in struct.entries:
				placement = entry.placement
				abbrev    = f"{struct.name}.{_local(struct, placement)}"
				if abbrev not in declared:
					continue	# a nested struct, dissected by its own Proto
				checked += 1
				spelled = (placement.radix is not None
				           and not placement.is_bytes
				           or placement.type_name
				           in resolved.layout.env.token_sets)
				assert (declared[abbrev] == "string") == spelled, (
					f"{path.name}: {abbrev} is declared "
					f"ProtoField.{declared[abbrev]} and is "
					f"{'' if spelled else 'not '}spelled in characters")

	# The denominator, so a corpus that stopped declaring fields could not
	# pass this by having nothing to check.
	assert checked > 500, f"only {checked} declarations were examined"


# ---------------------------------------------------------------------------
# What a schema says about a message, as expert info (0051)
# ---------------------------------------------------------------------------

SAYS = """struct frame {
	u8  ver;
	u16 length;
}

when frame.ver == 0
	refuse zero_version
	"version 0 was never shipped";

when frame.length > 4096
	warn oversized
	"longer than any early reader was written to hold";

when frame.ver == 1
	note legacy_framing
	"v1 counts the header in `length`";
"""


@pytest.mark.skipif(LUA is None, reason="no lua")
def test_a_message_becomes_expert_info(tmp_path: Path) -> None:
	"""0051's dissector consumer: a severity and a sentence attached to the
	packet, filterable, which `situc gen-dissector` emitted none of.

	The last case is the one that makes the others mean something. ver 2 with
	a short length satisfies no predicate, so a dissector that reported
	everything it had registered fails there rather than passing three times.
	"""
	lua = tmp_path / "says.lua"
	lua.write_text(emit(SAYS), encoding="ascii")

	for packet, expected in (
			(b"\x00\x00\x0a", [("frame.zero_version", "ERROR")]),
			(b"\x01\x00\x0a", [("frame.legacy_framing", "NOTE")]),
			(b"\x02\x23\x28", [("frame.oversized", "WARN")]),
			(b"\x02\x00\x0a", [])):
		said = [(abbrev, severity) for abbrev, severity, _
		        in read_back_experts(lua, "frame", packet)]
		assert said == expected, packet.hex()


@pytest.mark.skipif(LUA is None, reason="no lua")
def test_the_dissector_reports_every_message_that_holds(tmp_path: Path) -> None:
	"""No short circuit, for the reason 0051 puts the reporting sibling beside
	`validate` rather than inside it: a reader wants everything the schema has
	to say about the packet, not the first thing."""
	lua = tmp_path / "says.lua"
	lua.write_text(emit(SAYS), encoding="ascii")

	said = read_back_experts(lua, "frame", b"\x00\x23\x28")
	assert [abbrev for abbrev, _, _ in said] == [
		"frame.zero_version", "frame.oversized"]


@pytest.mark.skipif(LUA is None, reason="no lua")
def test_the_expert_carries_the_text_the_schema_wrote(tmp_path: Path) -> None:
	"""The identity is what a filter keys on and the text is what a person
	reads. A registration that dropped either leaves one of the two with
	nothing, which is the split 0051 takes."""
	lua = tmp_path / "says.lua"
	lua.write_text(emit(SAYS), encoding="ascii")

	assert read_back_experts(lua, "frame", b"\x01\x00\x0a") == [
		("frame.legacy_framing", "NOTE", "v1 counts the header in `length`")]


def test_every_severity_maps_onto_one_of_wireshark_s(tmp_path: Path) -> None:
	"""Three, and no fourth. Wireshark has four levels and situ has three, so
	`chat` is the one nothing maps onto -- which is the right way round, and
	is why 0051 refuses a fourth severity to match a consumer.

	Read off the emitted text rather than from a run, because this is about
	what was REGISTERED: an expert whose predicate never holds is still a
	filter a person may type, and a name that does not exist is an error in
	their filter rather than an honest silence.
	"""
	text = emit(SAYS)
	declared = dict(re.findall(
		r'ProtoExpert\.new\("([\w.]+)", "[^"]*", expert\.group\.\w+, '
		r"expert\.severity\.(\w+)\)", text))
	# Under `situ.`, as every field is: ICMPv6's `code` was Wireshark's
	# own `icmpv6.code`, and no dissector of the file loaded (26.1583).
	# And the struct's own least, which is no message of the schema's
	# (26.1760).
	assert declared == {"situ.frame.frame_size_min": "ERROR",
	                    "situ.frame.zero_version":   "ERROR",
	                    "situ.frame.oversized":      "WARN",
	                    "situ.frame.legacy_framing": "NOTE"}


def test_a_refusal_is_malformed_and_a_remark_is_not(tmp_path: Path) -> None:
	"""`refuse` means the message does not conform, which is what Wireshark's
	MALFORMED group says; `warn` and `note` are remarks about one that
	does."""
	text = emit(SAYS)
	groups = dict(re.findall(
		r'ProtoExpert\.new\("([\w.]+)", "[^"]*", expert\.group\.(\w+)', text))
	assert groups == {"situ.frame.frame_size_min": "MALFORMED",
	                  "situ.frame.zero_version":   "MALFORMED",
	                  "situ.frame.oversized":      "PROTOCOL",
	                  "situ.frame.legacy_framing": "PROTOCOL"}


def test_a_message_text_carrying_a_quote_still_parses(tmp_path: Path) -> None:
	"""A message is prose a person wrote, so it may carry anything. A text
	with a quote in it produced Lua that does not parse, and a dissector that
	fails to load is worse than one that divides."""
	source = SAYS.replace('"version 0 was never shipped"',
	                      r'"a \"v0\" message was never shipped"')
	lua = tmp_path / "quoted.lua"
	lua.write_text(emit(source), encoding="ascii")

	assert LUAC is not None
	result = subprocess.run([LUAC, "-p", str(lua)],
	                        capture_output=True, text=True)
	assert result.returncode == 0, result.stderr


# ---------------------------------------------------------------------------
# An argument the capture does not carry (0050)
# ---------------------------------------------------------------------------

TAKES = """struct frame {
	parameter u8 n [stream];
	u8        body[n];
	u8        tail;
}
"""


def test_a_stream_parameter_becomes_a_preference() -> None:
	"""The first preference this generator has ever emitted, and the case
	0050 says would justify one: a preference is per-dissector rather than
	per-packet, which is the shape of a fact negotiated once and then
	fixed."""
	text = emit(TAKES)

	assert 'frame.prefs.n = Pref.uint("n", 0,' in text
	# And no ProtoField for it: a parameter is not bytes in the packet, so
	# a row in the tree would show a byte belonging to the member after it.
	assert "frame.fields.n" not in text


@pytest.mark.skipif(LUA is None, reason="no lua")
def test_the_layout_follows_the_preference(tmp_path: Path) -> None:
	"""Run, and the assertion is that the SAME bytes dissect differently
	when the argument changes -- which is the whole claim.

	Three values rather than two: the default of zero is a case in its own
	right, because a dissector cannot know the argument and must not guess
	one, so a capture opened before anybody sets it describes a zero-length
	member rather than some other capture's length.
	"""
	lua = tmp_path / "takes.lua"
	lua.write_text(emit(TAKES), encoding="ascii")

	packet = bytes([1, 2, 3, 4, 5])
	for pref, wide in (("", 0), ("n=2", 2), ("n=4", 4)):
		_, rows, _ = _read_all(lua, "frame", packet, pref)
		shown = {one[0]: one for one in rows}
		assert shown["frame.body"][2] == wide, pref
		# And the member after it moves with the argument, which is the
		# half a dissector reading the capture got wrong.
		assert shown["frame.tail"][1] == wide, pref


@pytest.mark.skipif(LUA is None, reason="no lua")
def test_the_parameter_is_not_a_row(tmp_path: Path) -> None:
	"""It occupies no bytes, so a row for it would show a byte the member
	after it owns -- which is what the dissector did before it refused."""
	lua = tmp_path / "takes.lua"
	lua.write_text(emit(TAKES), encoding="ascii")

	_, rows, _ = _read_all(lua, "frame", bytes([1, 2, 3, 4, 5]), "n=2")
	assert not any(one[0] == "frame.n" for one in rows)


def test_a_per_message_parameter_is_a_preference_its_parent_overrides() -> None:
	"""This was refused, on 0050's ground that nothing in a capture carries
	a per-message argument. A parent does: it reads the value out of the
	bytes and hands it (0068), so the refusal went (26.994). Alone -- by
	Decode As -- the struct reads a preference, zero by default, and says
	so; `test_an_argument_may_read_remaining` has the handed case."""
	source = emit("struct frame { parameter u8 mode; u8 a [max = 3]; }")

	assert 'frame.prefs.mode = Pref.uint("mode", 0,' in source
	assert "only where it is dissected alone" in source


VERSIONED = """target buffer;
endian big;
struct fixed [version = ver] {
	u8   ver;
	u16  x [since = 2];
}
struct varv [version = ver] {
	u8   ver;
	u8   n;
	u8   d[n];
	u16  x [since = 2];
	u8   y [since = 3];
}
struct outer {
	fixed  f;
	varv   v;
	u8     after;
}
"""


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
@pytest.mark.parametrize(("packet", "after"), [
	("01" "01020506" "07", 5),
	("02aaaa" "02020506bbbb" "07", 9),
	("01" "0300cccc0d" "07", 6),
], ids=["v1", "v2", "v3-after-v1"])
def test_a_nested_struct_is_as_long_as_its_version(packet: str, after: int,
		tmp_path: Path) -> None:
	"""26.766 and 26.768 in the dissector: a nested versioned struct's
	extent was its newest version's, `fixed` three bytes and `varv` three
	more than its count, so a version-1 one overran a whole packet and
	nothing was shown. Now the version it carries, for a struct whose
	members sit at static offsets and for one ending behind `d[n]`."""
	schema = tmp_path / "versioned.situ"
	schema.write_text(VERSIONED, encoding="ascii")
	consumed, rows = dissect(tmp_path, schema, "outer", bytes.fromhex(packet))

	assert consumed == after + 1
	assert rows[-1] == ("outer.after", after, 1, "7")


@pytest.mark.skipif(shutil.which("tshark") is None, reason="needs tshark")
@pytest.mark.parametrize("schema", SCHEMAS, ids=lambda path: path.stem)
def test_wireshark_loads_every_dissector(schema: Path, tmp_path: Path) -> None:
	"""`luac` parses and the harness below stands in for Wireshark, and neither
	knows what Wireshark refuses at load: a `Proto` name it already holds, or
	a `<` in an abbrev. Six of the corpus's dissectors failed here while every
	test in this file passed (26.900)."""
	subprocess.run([sys.executable, "-m", "situc", "gen-dissector",
	                str(schema), "--out", str(tmp_path)],
	               check=True, capture_output=True,
	               cwd=Path(__file__).resolve().parents[2])
	script = tmp_path / f"{schema.stem}.lua"
	loaded = subprocess.run(["tshark", "-X", f"lua_script:{script}",
	                         "-G", "protocols"],
	                        capture_output=True, text=True, timeout=120)
	assert "Lua: Error" not in loaded.stderr, loaded.stderr


@pytest.mark.skipif(shutil.which("tshark") is None
                    or shutil.which("text2pcap") is None,
                    reason="needs tshark and text2pcap")
def test_wireshark_runs_a_dissector_down_through_what_it_holds(
		tmp_path: Path) -> None:
	"""In tshark and not the harness: a stand-in cannot say what Wireshark
	makes of one dissector reaching another. It went wrong in exactly that
	way while the harness passed (26.900), when they were found by name."""
	root = Path(__file__).resolve().parents[2]
	subprocess.run([sys.executable, "-m", "situc", "gen-dissector",
	                str(root / "example/tls/tls.situ"), "--out", str(tmp_path)],
	               check=True, capture_output=True, cwd=root)
	script = tmp_path / "tls.lua"
	with script.open("a", encoding="ascii") as lua:
		lua.write('DissectorTable.get("wtap_encap"):add(wtap.USER0, record)\n')
	vector = next(line.split()[2] for line in
	              (root / "example/tls/tls.vectors").read_text().splitlines()
	              if line.startswith("record tls12_only"))
	data = bytes.fromhex(vector)
	dump = tmp_path / "hello.hex"
	dump.write_text("0000 " + " ".join(f"{one:02x}" for one in data) + "\n",
	                encoding="ascii")
	capture = tmp_path / "hello.pcap"
	subprocess.run(["text2pcap", "-q", "-l", "147", str(dump), str(capture)],
	               check=True, capture_output=True)
	shown = subprocess.run(["tshark", "-r", str(capture),
	                        "-X", f"lua_script:{script}",
	                        "-T", "fields", "-e", "situ.extension.kind"],
	                       capture_output=True, text=True, timeout=120)
	assert shown.stdout.strip().split(",") == [
		str(kind) for kind in (65281, 0, 11, 10, 35, 22, 23, 13)], shown.stderr



@pytest.mark.skipif(shutil.which("tshark") is None, reason="no tshark")
def test_the_dissector_steps_over_what_a_table_sums(tmp_path: Path) -> None:
	"""In Wireshark: it showed the rest of the frame raw, tail included."""
	root   = Path(__file__).resolve().parents[2]
	schema = tmp_path / "laced.situ"
	schema.write_text("target buffer;\nendian big;\nstruct laced {\n"
	                  "\tu8 n; u8 lace[n]; u8 body[sum(lace)]; u8 tail[2];\n}\n",
	                  encoding="ascii")
	subprocess.run([sys.executable, "-m", "situc", "gen-dissector",
	                str(schema), "--out", str(tmp_path)],
	               check=True, cwd=root, capture_output=True)
	packet  = bytes.fromhex("02" "0201" "aabbcc" "eeff")
	capture = pack_bytes("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147) \
		+ pack_bytes("<IIII", 0, 0, len(packet), len(packet)) + packet
	(tmp_path / "laced.pcap").write_bytes(capture)
	ran = subprocess.run(
		["tshark", "-X", f"lua_script:{tmp_path / 'laced.lua'}", "-o",
		 'uat:user_dlts:"User 0 (DLT=147)","situ_laced_laced","0","","0",""',
		 "-r", str(tmp_path / "laced.pcap"), "-T", "fields",
		 "-e", "situ.laced.body", "-e", "situ.laced.tail"],
		check=True, capture_output=True, text=True, timeout=60)
	assert ran.stdout.replace(":", "").split() == ["aabbcc", "eeff"]


@pytest.mark.skipif(shutil.which("tshark") is None, reason="no tshark")
def test_wireshark_masks_a_wide_field_over_its_own_bytes(
		tmp_path: Path) -> None:
	"""A 36-bit field four bits in is a `uint64` added over five bytes.

	Wireshark masks the forty-bit value those bytes hold, and the mask was
	shifted for sixty-four, so flac's `total_samples` showed a fragment.
	`19 ab cd ef 01` holds 1 and then 0x9abcdef01, worked by hand.
	"""
	root   = Path(__file__).resolve().parents[2]
	schema = tmp_path / "wide.situ"
	schema.write_text("target buffer;\nendian big;\nbit_order msb_first;\n"
	                  "struct wide [allow_straddle] { u4 a; u36 b; }\n",
	                  encoding="ascii")
	subprocess.run([sys.executable, "-m", "situc", "gen-dissector",
	                str(schema), "--out", str(tmp_path)],
	               check=True, cwd=root, capture_output=True)
	packet  = bytes.fromhex("19abcdef01")
	capture = pack_bytes("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147) \
		+ pack_bytes("<IIII", 0, 0, len(packet), len(packet)) + packet
	(tmp_path / "wide.pcap").write_bytes(capture)
	ran = subprocess.run(
		["tshark", "-X", f"lua_script:{tmp_path / 'wide.lua'}", "-o",
		 'uat:user_dlts:"User 0 (DLT=147)","situ_wide_wide","0","","0",""',
		 "-r", str(tmp_path / "wide.pcap"), "-T", "fields",
		 "-e", "situ.wide.a", "-e", "situ.wide.b"],
		check=True, capture_output=True, text=True, timeout=60)
	assert ran.stdout.split() == ["1", str(0x9ABCDEF01)]


@pytest.mark.skipif(shutil.which("tshark") is None, reason="no tshark")
def test_wireshark_shows_every_header_of_a_request(tmp_path: Path) -> None:
	"""In Wireshark: the headers are a run of records to a blank line, and
	the dissector said "Not unrolled" and showed none of them (26.931). The
	request line is a struct of delimited members, which had no extent here
	either, so it was not shown at all."""
	root = Path(__file__).resolve().parents[2]
	subprocess.run([sys.executable, "-m", "situc", "gen-dissector",
	                str(root / "example/http/http.situ"), "--out",
	                str(tmp_path)], check=True, cwd=root, capture_output=True)
	packet  = b"GET /x HTTP/1.1\r\nHost: a.b\r\nAccept: */*\r\n\r\n"
	capture = pack_bytes("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147) \
		+ pack_bytes("<IIII", 0, 0, len(packet), len(packet)) + packet
	(tmp_path / "get.pcap").write_bytes(capture)
	ran = subprocess.run(
		["tshark", "-X", f"lua_script:{tmp_path / 'http.lua'}", "-o",
		 'uat:user_dlts:"User 0 (DLT=147)","situ_http_request_head","0",'
		 '"","0",""',
		 "-r", str(tmp_path / "get.pcap"), "-T", "fields",
		 "-e", "situ.request_line.method", "-e", "situ.request_line.target",
		 "-e", "situ.header_field.name", "-e", "situ.header_field.value"],
		check=True, capture_output=True, text=True, timeout=60)
	method, target, names, values = ran.stdout.strip().split("\t")
	assert method == "GET"
	assert bytes.fromhex(target) == b"/x"
	assert [bytes.fromhex(one) for one in names.split(",")] \
		== [b"Host", b"Accept"]
	assert [bytes.fromhex(one) for one in values.split(",")] \
		== [b"a.b", b"*/*"]


#: A run held directly in an arm, each way a run ends, and an arm whose struct
#: sorts after its parent. Reading own members only, the first two called a
#: span nothing defined and the third an extent not yet bound (26.913).
RUN_IN_AN_ARM = """target buffer;
endian big;
struct rec { u8 len; u8 data[len]; }
struct s {
	u8 kind;
	u8 n;
	variant v switch (kind) {
		case 1: rec counted[n];
		case 2: rec walked[] while (len != 0) max 8;
		default: z_last one;
	}
	u8 after;
}
struct z_last { u8 len; u8 data[len]; }
"""


@pytest.mark.skipif(LUA is None, reason="needs a Lua interpreter")
@pytest.mark.parametrize("packet, at", [
	("01 02 0141 0142 07", 6),		# two records, counted
	("02 00 0141 00 07",   5),		# one, and the terminator
	("03 00 0141 07",      4),		# the arm's own struct
], ids=["counted", "while", "struct"])
def test_a_member_after_an_arm_is_found(packet: str, at: int,
		tmp_path: Path) -> None:
	"""`after` is where the arm's own length says, and nothing is nil."""
	path = tmp_path / "unit.situ"
	path.write_text(RUN_IN_AN_ARM, encoding="ascii")
	_, rows = dissect(tmp_path, path, "s", bytes.fromhex(packet))
	assert [row[1] for row in rows if row[0] == "s.after"] == [at], rows


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_length_in_packed_decimal_is_the_number_its_digits_state(
		tmp_path: Path) -> None:
	"""`bcd2 n; u8 d[n]` over 0x12 is twelve bytes (26.1428).

	26.1396 made C++, Rust and Python read such a length as its digits,
	as C and both walkers did; the dissector took the byte's eighteen, so
	the run swallowed what followed it. The row for `n` still shows the
	byte in hex, which reads as the digits (26.222). Worked by hand: `d`
	is bytes 1 to 12, `m` 0x6102 at 13, `tail` 0xEE at 15."""
	schema = tmp_path / "packed.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct packed { bcd2 n; u8 d[n]; bcd4 m; u8 tail; }\n",
	                  encoding="ascii")
	packet = bytes([0x12]) + bytes(12) + bytes([0x61, 0x02, 0xEE])
	consumed, rows = dissect(tmp_path, schema, "packed", packet)
	spans = {field: (offset, length) for field, offset, length, _ in rows}
	assert spans["packed.d"] == (1, 12), rows
	assert spans["packed.m"] == (13, 2), rows
	assert spans["packed.tail"] == (15, 1), rows
	assert consumed == len(packet)


SIGNED_WIDE = """target buffer;
endian little;

struct signed_wide {
	i40 k;
	variant v switch (k) {
		case -3: u8 neg;
		case 3:  u16 pos;
		default: u8 other;
	}
	u8 tail;
}
"""

#: k = -3 in five little-endian bytes, then `neg` 7 and `tail` 0xEE.
SIGNED_WIDE_PACKET = bytes.fromhex("fdffffffff07ee")


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_switch_on_a_signed_wide_field_takes_its_negative_case(
		tmp_path: Path) -> None:
	"""`i40 k` switched on: -3 is `neg` (26.1429).

	A signed field of five to eight bytes was not read at all, so the
	variant and everything after it went undissected. Worked by hand: k
	is 0xFFFFFFFFFD, -3; `neg` is byte 5 and `tail` byte 6."""
	schema = tmp_path / "signed_wide.situ"
	schema.write_text(SIGNED_WIDE, encoding="ascii")
	consumed, rows = dissect(tmp_path, schema, "signed_wide",
	                         SIGNED_WIDE_PACKET)
	assert rows == [("signed_wide.k", 0, 5, "-3"),
	                ("signed_wide.v.neg", 5, 1, "7"),
	                ("signed_wide.tail", 6, 1, "238")]
	assert consumed == len(SIGNED_WIDE_PACKET)


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_size_over_remaining_shows_the_trailer_after_it(
		tmp_path: Path) -> None:
	"""gzip's `u8 deflated[max(remaining, 8) - 8]` and the trailer behind it
	(26.1434).

	A size naming `remaining` was declined as a driver this dissector
	"cannot locate", so the deflated stream ran raw to the frame's end and
	`crc32` and `isize` were never shown. `remaining` is what the frame
	holds from the member on. `gzip -n -9` of "hello, world\\n" by GNU gzip
	1.13: ten header bytes, the stream, then 0x1AC712D3 and 12, read
	little-endian."""
	packet = bytes.fromhex("1f8b0800000000000203cb48cdc9c9d75128ce2c29e50200"
	                       "d312c71a0c000000")
	_, rows = dissect(tmp_path, ROOT / "example" / "gzip" / "gzip.situ",
	                  "member", packet)
	spans = {field: (offset, length, value)
	         for field, offset, length, value in rows}
	assert spans["member.deflated"][:2] == (10, len(packet) - 18), rows
	assert spans["member.crc32"] == (len(packet) - 8, 4, str(0x1AC712D3))
	assert spans["member.isize"] == (len(packet) - 4, 4, "12")


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_pcapng_block_reads_its_body_trailer_and_rule(tmp_path: Path) -> None:
	"""pcapng's block body, its trailing length, and the rule comparing the
	two lengths (26.1435).

	The enhanced packet's options are `max(body_length - 20 - ((captured_
	length + 3) / 4) * 4, 0)`: a `/` over a sum and a `max` around it, and
	the dissector spelled neither, so every block's body and trailer went
	undissected and `length_echo` was declined. The interface block from
	`pcapng.vectors`: its trailer at 16, 20 as at 4, and no expert; with the
	trailer changed to 24, `length_echo`."""
	schema = ROOT / "example" / "pcapng" / "pcapng.situ"
	block = bytes.fromhex("01000000 14000000 01000000 ffff0000 14000000")
	source, resolved, _ = analyse(schema)
	lua = tmp_path / "pcapng.lua"
	lua.write_text(generate(parse(source), resolved, "pcapng"),
	               encoding="ascii")
	_, rows = read_back(lua, "block", block)
	spans = {field: (offset, length, value)
	         for field, offset, length, value in rows}
	assert spans["block.trailing_length"] == (16, 4, "20"), rows
	assert read_back_experts(lua, "block", block) == []
	broken = block[:16] + bytes.fromhex("18000000")
	assert [abbrev for abbrev, _, _ in read_back_experts(
		lua, "block", broken)] == ["block.length_echo"]


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_field_of_a_measured_struct_is_read_where_it_starts(
		tmp_path: Path) -> None:
	"""zip's `end.cd_offset` is read from where `end` starts (26.1436).

	`end` follows a run, so its fields' offsets are from its own start, and
	the dissector read them from the archive's: `directory at end.cd_offset`
	took byte 16 of the archive for the offset, and the rule comparing the
	end record's two entry counts was declined. `archive stored` from the
	vectors: 210 bytes, the end record at 188 says the directory is at 86,
	and its two entries are at 86 and 137; no expert, and with the end
	record's `disk_entries` made 3, `entry_counts`."""
	line = next(one for one in (ROOT / "example" / "zip" /
	                            "zip.vectors").read_text().splitlines()
	            if one.startswith("archive stored "))
	packet = bytes.fromhex("".join(line.split()[2:]))
	source, resolved, _ = analyse(ROOT / "example" / "zip" / "zip.situ")
	lua = tmp_path / "zip.lua"
	lua.write_text(generate(parse(source), resolved, "zip"), encoding="ascii")
	_, rows = read_back(lua, "archive", packet)
	assert [offset for field, offset, _, _ in rows
	        if field == "cd_entry.signature"] == [86, 137], rows
	assert read_back_experts(lua, "archive", packet) == []
	broken = packet[:196] + bytes([3, 0]) + packet[198:]
	assert [abbrev for abbrev, _, _ in read_back_experts(
		lua, "archive", broken)] == ["archive.entry_counts"]


NESTED_BEHIND = """target buffer;
endian big;
struct hdr { u8 kind; u8 n; }
struct nested_behind {
	u8 k;
	u8 r[k];
	hdr h;
	u8 d[h.n];
	variant v switch (h.kind) {
		case 1: u8 one;
		default: u16 other;
	}
	u8 tail;
}
"""


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_run_and_a_switch_read_a_nested_field_behind_a_run(
		tmp_path: Path) -> None:
	"""`u8 d[h.n]` and `switch (h.kind)` with `h` after a run (26.1437).

	26.916 declined a field of a struct the message places, since it was
	read as a place in the frame; with the struct's start recorded (26.1436)
	it is read from there. k 2, r `aabb`, h kind 1 and n 3: `d` is 5 to 7,
	`one` at 8 and `tail` at 9, worked by hand; and the walker agrees over
	the shared buffers."""
	schema = tmp_path / "nested_behind.situ"
	schema.write_text(NESTED_BEHIND, encoding="ascii")
	_, rows = dissect(tmp_path, schema, "nested_behind",
	                  bytes.fromhex("02aabb0103112233" "77" "ee"))
	spans = {field: (offset, length) for field, offset, length, _ in rows}
	assert spans["nested_behind.d"] == (5, 3), rows
	assert spans["nested_behind.v.one"] == (8, 1), rows
	assert spans["nested_behind.tail"] == (9, 1), rows
	result = compare(schema)
	assert not result.differ, result.differ
	assert result.compared > 0


def test_a_conversation_key_under_a_moving_struct_is_declined(
		tmp_path: Path) -> None:
	"""`reply.h.id`, with `h` after a run, is no key a capture can read
	before the walk (26.1438).

	Its offset is from `h`, and the key was read as a place in the frame,
	so every frame was keyed on its first two bytes -- `k` and the run --
	and replies matched requests they did not answer. Declined, as a key
	at a moving offset already was."""
	schema = tmp_path / "keyed.situ"
	schema.write_text(
		"target buffer;\nendian big;\nstruct hdr { u16 id; u8 op; }\n"
		"struct frame { u8 k; u8 r[k]; hdr h; }\n"
		"relation reply_to(query: frame, reply: frame) "
		"[timeout_ms = 5000, retries = 2] {\n"
		"\tmust reply.h.id == query.h.id;\n}\n", encoding="ascii")
	source, resolved, _ = analyse(schema)
	text = generate(parse(source), resolved, "keyed")
	assert "relation reply_to: a key field has no constant" in text
	assert "situ_conv_reply_to_record" not in text


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_an_opaque_member_has_a_field(tmp_path: Path) -> None:
	"""`opaque u [4]` is declared a `ProtoField` before its row is added
	(26.1441).

	It has no scalar, so no field was declared, and the body's
	`subtree:add(s.fields.u, ...)` was a Lua error on the first packet:
	openmlx4's `fs2` and `mfa` could not be dissected at all. No corpus
	schema has an opaque member, which is why nothing here failed."""
	schema = tmp_path / "opaque.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct s { opaque u [4]; u8 y; }\n", encoding="ascii")
	_, rows = dissect(tmp_path, schema, "s", bytes.fromhex("0102030405"))
	assert rows == [("s.u", 0, 4, "01020304"), ("s.y", 4, 1, "5")], rows


@pytest.mark.skipif(LUA is None, reason="no Lua interpreter")
def test_a_huge_count_does_not_overflow_the_cursor(tmp_path: Path) -> None:
	"""`u32 d[count]` with a `u64` count of 0x7200000000000000 (26.1442).

	Four bytes an element made a length past 2^63, which Lua 5.4's integers
	wrapped negative, and the cursor went to minus four quintillion, where
	the run after it was shown -- fuzznet's `leaf_len[count]` and `payload`.
	Clamped, `d` overruns the frame and `rest` starts no earlier than where
	`d` began."""
	schema = tmp_path / "huge.situ"
	schema.write_text("target buffer;\nendian big;\n"
	                  "struct huge { u64 count; u32 d[count]; "
	                  "u8 rest[remaining]; }\n", encoding="ascii")
	packet = bytes.fromhex("7200000000000000" "aabbccdd")
	_, rows = dissect(tmp_path, schema, "huge", packet)
	assert all(offset >= 0 and offset + length <= len(packet)
	           for _, offset, length, _ in rows), rows
	result = compare(schema)
	assert not result.differ, result.differ


@pytest.mark.skipif(LUA is None, reason="no lua")
@pytest.mark.parametrize("name", ["arm", "size", "count", "row", "took", "n",
                                  "text", "first", "situ_into"])
def test_a_struct_may_have_a_name_the_dissector_uses(name: str,
		tmp_path: Path) -> None:
	"""`local arm = situ_uint(...)` hid `local arm = Proto(...)`, and the next
	row was added to a number (26.2051)."""
	text = (f"target buffer;\nendian big;\nstruct held {{ u8 n; u8 b[n]; }}\n"
	        f"struct {name} {{ u8 k; variant v switch (k) {{ case 1: held r[]"
	        f" until \";\"; default: u8 z; }} held h[] while (n != 0); u8 t; }}\n")
	schema = tmp_path / "unit.situ"
	schema.write_text(text, encoding="ascii")
	_, resolved, _ = analyse(schema)
	lua = tmp_path / "unit.lua"
	lua.write_text(generate(parse_text(text), resolved, "unit"),
	               encoding="ascii")
	_, rows, experts = _read_all(lua, name, bytes.fromhex("01" "01ff" "3b" "00"
	                                                      "07"))
	assert not experts
	assert (f"{name}.t", 5, 1, "7") in rows
	# A script of the user's own goes behind the file and names it as the
	# schema does (26.2051).
	with lua.open("a", encoding="ascii") as more:
		more.write(f'assert({name}.fields, "{name} is no protocol")\n')
	assert _read_all(lua, name, bytes.fromhex("0101ff3b0007"))[1] == rows

"""One TLV item, written from its parts, reads back as written (holder, 2026-12-05).

The writer's tag encoder is derived from `tag_decode` (`situc.tlv_write`),
so nothing in the schema states it and nothing but a read-back can say it
is right. Every region in the corpus that gets a writer is asked, for each
rule of its value dispatch, to write an item and have the region's own
`_read` give back the parts handed over, the value's length, its bytes and
an item exactly as long as the writer said; a rule that is `error`, and a
part handed more bits than it has, are refused instead.
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from every_schema import ROOT, SCHEMAS, load_schema
from situc import ast
from situc.codegen.c import generate as generate_c
from situc.codegen.cpp import generate as generate_cpp
from situc.codegen.python import generate as generate_py
from situc.codegen.rust import generate as generate_rs
from situc.codegen.rust.emit import _pascal
from situc.codegen.python.emit import py_name
from situc.codegen.c.names import c_name
from situc.diagnostics import Source
from situc.layout import Placement, TlvGrammar, ValueRule, solve
from situc.parser import parse
from situc.resolve import resolve
from situc.traverse import local_name
from situc.tlv_write import (components, extensions, named, tag_bits,
                              writer_refusal)

COMPILER = shutil.which("gcc") or shutil.which("cc")
RUNTIME  = ROOT / "runtime" / "c"
FLAGS    = ["-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", "-Wconversion",
            "-Wsign-conversion", "-Wshadow"]

#: The regions that get no writer, and why each cannot: two read their tag's
#: byte order from the message, which a writer is not handed.
REFUSED = {
	("edges.situ", "marked_tag.opts"),
	("edges.situ", "marked_prefix.framed"),
}


@dataclass(frozen=True)
class Case:
	"""One call of a writer, and what it must answer."""

	region: str
	parts: tuple[tuple[str, int], ...]
	value: bytes
	refused: bool		# SITU_ERR_CONSTRAINT expected rather than an item
	#: A `known` item's own writer, `_write_<named>`, handed no parts.
	named: str | None	= None


@dataclass(frozen=True)
class Region:
	stem: str		# `<prefix>_<struct>_<local>`
	struct: str
	local: str
	running: int		# carried values `_read` takes
	cases: tuple[Case, ...]


def _regions(path: Path) -> tuple[list[Region], set[tuple[str, str]]]:
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	found: list[Region] = []
	refused: set[tuple[str, str]] = set()
	for struct in resolved.structs.values():
		for entry in struct.entries:
			placement = entry.placement
			if placement.kind != "tlv" or placement.tlv_grammar is None:
				continue
			grammar = placement.tlv_grammar
			declared = next((one for one in schema.varints()
			                 if one.name == placement.tlv_tag_varint), None)
			if not grammar.walkable:
				continue
			if writer_refusal(placement, grammar, declared) is not None:
				refused.add((path.name, placement.path))
				continue
			stem = f"situ_{struct.name}_{c_name(local_name(struct, placement))}"
			found.append(Region(stem, struct.name,
			                    local_name(struct, placement),
			                    len(grammar.tag_running),
			                    tuple(_cases(placement, grammar, declared,
			                                 stem))))
	return found, refused


def _value(rule: ValueRule | None) -> bytes:
	"""A value the rule accepts: its size, one varint, or three bytes."""
	if rule is not None and rule.kind == "fixed":
		assert rule.size is not None
		return bytes(range(1, rule.size + 1))
	if rule is not None and rule.kind == "self_delimiting":
		return b"\x05"
	return b"\x01\x02\x03"


def _cases(placement: Placement, grammar: TlvGrammar,
		declared: ast.VarintDecl | None, stem: str) -> list[Case]:
	width = tag_bits(placement, declared)
	found, _ = components(grammar, width)
	base = {one.name: 1 for one in found}
	cases: list[Case] = []
	rules: list[ValueRule | None] = list(grammar.rules) or [None]
	handed = {one.name for one in found}
	for rule in rules:
		parts = dict(base)
		if rule is not None and grammar.selector in handed:
			if rule.label is None:
				taken = {one.label for one in grammar.rules}
				label = next(n for n in range(64) if n not in taken)
			else:
				label = rule.label
			parts[grammar.selector] = label
		kind = "prefixed" if rule is None else rule.kind
		value = _value(rule)
		if kind == "computed":
			assert rule is not None and rule.source is not None
			if rule.source not in handed:
				continue
			parts[rule.source] = len(value)
		cases.append(Case(stem, tuple(parts.items()), value, kind == "error"))
	# Each `known` item a writer is named for, through that writer.
	# The parts are read off the `known` entry here, not taken from what
	# `named` hands the backends -- a test agreeing with the function it
	# tests passed with every value off by one.
	entries = {tag.name: tag for tag in grammar.known}
	for item, _ in named(grammar, found):
		entry = entries[item]
		parts = {}
		for one in found:
			if one.name == grammar.selector and one.name != grammar.identity:
				assert entry.wire is not None
				parts[one.name] = entry.wire
			else:
				parts[one.name] = entry.tag
		rule = (grammar.rule_for(parts[grammar.selector])
		        if grammar.selector in parts else None)
		kind = "prefixed" if rule is None else rule.kind
		cases.append(Case(stem, tuple(parts.items()), _value(rule),
		                  kind == "error", item))
	# Each extended part (26.1262) at the low end of each extension's range
	# and a little above it, written as that extension; and past every
	# range, refused. A part a computed size names takes a value as long.
	sized = {rule.source for rule in grammar.rules if rule.kind == "computed"}
	model = next((case for case in cases if not case.refused), None)
	for plan in extensions(grammar, found, width):
		if model is None:
			break
		for _, wide, bias in plan.cases:
			for held in (bias, bias + 17):
				parts = dict(model.parts)
				parts[plan.part] = held
				value = (bytes(i % 251 for i in range(held))
				         if plan.part in sized else model.value)
				cases.append(Case(stem, tuple(parts.items()), value, False))
		top = max(bias + (1 << 8 * wide) for _, wide, bias in plan.cases)
		if top < 1 << 32:
			parts = dict(model.parts)
			parts[plan.part] = top
			cases.append(Case(stem, tuple(parts.items()), model.value,
			                  True))
	# A part handed one bit more than it has comes back different from
	# the tag, so it is refused rather than spilt into its neighbour.
	#
	# With the model's value, so the part is the ONE thing wrong: handed an
	# empty value, a region whose size is computed from a part refused the
	# length instead, and these cases passed for a reason that was not
	# theirs -- which the extensions below, making 16 a writable delta,
	# showed (26.1264). Not a part an extension carries past its bits.
	extended = {plan.part for plan in extensions(grammar, found, width)}
	for one in found:
		reach = one.bits if one.bits is not None else width - one.shift
		if reach < 32 and one.name not in extended:
			parts = dict(model.parts) if model else dict(base)
			parts[one.name] = 1 << reach
			cases.append(Case(stem, tuple(parts.items()),
			                  model.value if model else b"", True))
	return cases


def _driver(name: str, regions: list[Region]) -> str:
	lines = [f'#include "{name}.h"', "#include <stdio.h>", "",
	         "static int failed;", ""]
	body: list[str] = []
	for region in regions:
		item = f"{region.stem}_item_t"
		for number, case in enumerate(region.cases):
			label = f"{region.stem} {number}"
			value = ", ".join(str(b) for b in case.value) or "0"
			args = ", ".join(f"{v}u" for _, v in case.parts)
			carried = "0u, " * region.running
			suffix = f"_{c_name(case.named)}" if case.named else ""
			handed = "" if case.named else f"{args}, "
			checks = " || ".join(f"item.{c_name(k)} != {v}u"
			                     for k, v in case.parts)
			body += [
				"\t{",
				f"\t\tstatic const uint8_t value[] = {{{value}}};",
				"\t\tuint8_t out[1024];",
				"\t\tuint32_t written = 0u;",
				f"\t\tconst situ_err_t got = {region.stem}_write{suffix}(out,"
				f" (uint32_t)sizeof out, {handed}value,"
				f" {len(case.value)}u, &written);",
			]
			if case.refused:
				body += [
					"\t\tif (got != SITU_ERR_CONSTRAINT) {",
					f'\t\t\tprintf("{label}: not refused, %d\\n", (int)got);',
					"\t\t\tfailed = 1;",
					"\t\t}",
					f'\t\tprintf("= {label} refused\\n");',
					"\t}",
				]
				continue
			body += [
				"\t\tsitu_msg_t msg;",
				"\t\tsitu_view_t view;",
				f"\t\t{item} item;",
				"",
				"\t\tif (got != SITU_OK) {",
				f'\t\t\tprintf("{label}: refused %d\\n", (int)got);',
				"\t\t\tfailed = 1;",
				"\t\t} else {",
				"\t\t\tsitu_msg_init(&msg, out, written);",
				"\t\t\tif (situ_view_at(&msg, 0u, written, &view) != SITU_OK",
				f"\t\t\t    || {region.stem}_read(view, 0u, {carried}&item)"
				" != SITU_OK",
				f"\t\t\t    || item.next != written"
				f" || item.value_len != {len(case.value)}u"
				+ (f" || {checks}" if checks else ""),
				f"\t\t\t    || {region.stem}_write{suffix}(out, written - 1u,"
				f" {handed}value, {len(case.value)}u, &written)"
				" != SITU_ERR_BOUNDS) {",
				f'\t\t\t\tprintf("{label}: does not read back\\n");',
				"\t\t\t\tfailed = 1;",
				"\t\t\t} else {",
				f'\t\t\t\tprintf("= {label} ");',
				"\t\t\t\tfor (uint32_t i = 0u; i < item.next; i++) {",
				'\t\t\t\t\tprintf("%02x", out[i]);',
				"\t\t\t\t}",
				'\t\t\t\tprintf("\\n");',
				f"\t\t\t\tfor (uint32_t i = 0u; i < {len(case.value)}u; i++) {{",
				"\t\t\t\t\tif (out[item.value_at + i] != value[i]) {",
				f'\t\t\t\t\t\tprintf("{label}: value byte %u\\n", i);',
				"\t\t\t\t\t\tfailed = 1;",
				"\t\t\t\t\t}",
				"\t\t\t\t}",
				"\t\t\t}",
				"\t\t}",
				"\t}",
			]
	return "\n".join([*lines, "int main(void)", "{", *body,
	                  "\treturn failed;", "}", ""])


WRITTEN = [path for path in SCHEMAS
           if "tlv" in path.read_text(encoding="ascii")
           and "STATUS: needs phase" not in path.read_text(encoding="ascii")]


def test_the_refused_regions_are_the_ones_named() -> None:
	"""Every region refused a writer is one this file names and explains,
	so a new refusal arrives as a failure rather than as a missing writer."""
	refused: set[tuple[str, str]] = set()
	written = 0
	for path in WRITTEN:
		regions, held = _regions(path)
		refused |= held
		written += len(regions)
	assert refused == REFUSED
	assert written >= 7, f"only {written} regions get a writer"


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("path", WRITTEN, ids=[p.name for p in WRITTEN])
def _c_answers(path: Path, regions: list[Region],
		tmp_path: Path) -> dict[str, str]:
	"""Each case's item as C writes it, in hex, or `refused`; and the
	read-back held, or the test fails here."""
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	built = generate_c(schema, resolved, path.stem)
	(tmp_path / f"{path.stem}.h").write_text(built.header, encoding="ascii")
	(tmp_path / f"{path.stem}.c").write_text(built.source, encoding="ascii")
	(tmp_path / "main.c").write_text(_driver(path.stem, regions),
	                                 encoding="ascii")
	binary = tmp_path / "main"
	compiled = subprocess.run(
		[COMPILER or "cc", *FLAGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "main.c"), str(tmp_path / f"{path.stem}.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True, timeout=300)
	assert compiled.returncode == 0, compiled.stderr[-3000:]
	ran = subprocess.run([str(binary)], capture_output=True, text=True,
	                     timeout=60)
	assert ran.returncode == 0, ran.stdout
	answers = {}
	for line in ran.stdout.splitlines():
		if line.startswith("= "):
			label, _, said = line[2:].rpartition(" ")
			answers[label] = said
	expected = sum(len(region.cases) for region in regions)
	assert len(answers) == expected, (len(answers), expected)
	return answers


def _with_writers(path: Path) -> list[Region]:
	regions, _ = _regions(path)
	if not regions:
		pytest.skip("no region gets a writer")
	assert any(case for region in regions for case in region.cases
	           if not case.refused), "no case writes an item"
	return regions


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("path", WRITTEN, ids=[p.name for p in WRITTEN])
def test_an_item_written_in_c_reads_back(path: Path, tmp_path: Path) -> None:
	_c_answers(path, _with_writers(path), tmp_path)


@pytest.mark.skipif(COMPILER is None, reason="no C compiler")
@pytest.mark.parametrize("path", WRITTEN, ids=[p.name for p in WRITTEN])
def test_python_writes_the_item_c_writes(path: Path, tmp_path: Path) -> None:
	"""The same bytes, or the same refusal, case by case: C read its own
	items back above, so agreeing with it is agreeing with a reader."""
	regions = _with_writers(path)
	answers = _c_answers(path, regions, tmp_path)
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	module_path = tmp_path / f"{path.stem}_py.py"
	module_path.write_text(generate_py(schema, resolved, path.stem).module,
	                       encoding="ascii")
	sys.path.insert(0, str(ROOT / "runtime" / "python"))
	try:
		spec = importlib.util.spec_from_file_location(module_path.stem,
		                                              module_path)
		assert spec is not None and spec.loader is not None
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
	finally:
		sys.path.remove(str(ROOT / "runtime" / "python"))
	for region in regions:
		holder = getattr(module, py_name(region.struct))
		write = getattr(holder, f"{py_name(region.local)}_write")
		for number, case in enumerate(region.cases):
			label = f"{region.stem} {number}"
			try:
				if case.named:
					said = getattr(holder, f"{py_name(region.local)}_write_"
					               f"{py_name(case.named)}")(case.value).hex()
				else:
					said = write(*(v for _, v in case.parts),
					             case.value).hex()
			except module.ConstraintError:
				said = "refused"
			assert said == answers[label], (label, said, answers[label])


RUSTC = shutil.which("rustc")


@pytest.mark.skipif(COMPILER is None or RUSTC is None, reason="no rustc")
@pytest.mark.parametrize("path", WRITTEN, ids=[p.name for p in WRITTEN])
def test_rust_writes_the_item_c_writes(path: Path, tmp_path: Path) -> None:
	"""As Python's, into a caller's slice: Rust does not allocate."""
	regions = _with_writers(path)
	answers = _c_answers(path, regions, tmp_path)
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	src = tmp_path / "src"
	src.mkdir()
	(src / "situ_rt.rs").write_text(
		(ROOT / "runtime" / "rust" / "situ_rt.rs").read_text(encoding="ascii")
		.replace("#![no_std]\n", ""), encoding="ascii")
	module = f"{path.stem}_rs"
	(src / f"{module}.rs").write_text(
		generate_rs(schema, resolved, path.stem).module, encoding="ascii")
	body = []
	for region in regions:
		holder = f"{module}::{_pascal(region.struct)}"
		for number, case in enumerate(region.cases):
			label = f"{region.stem} {number}"
			args = "".join(f"{v}, " for _, v in case.parts)
			suffix = ""
			if case.named:
				args, suffix = "", f"_{c_name(case.named)}"
			value = ", ".join(str(b) for b in case.value)
			body += [
				"\t{",
				f"\t\tlet value: [u8; {len(case.value)}] = [{value}];",
				"\t\tlet mut out = [0u8; 1024];",
				f"\t\tmatch {holder}::{c_name(region.local)}_write{suffix}("
				f"&mut out, {args}&value) {{",
				f'\t\t\tOk(n) => println!("= {label} {{}}", hex(&out[..n])),',
				f'\t\t\tErr(_) => println!("= {label} refused"),',
				"\t\t}",
				"\t}",
			]
	(src / "main.rs").write_text("\n".join([
		"#![allow(dead_code)]",
		"mod situ_rt;",
		f"mod {module};",
		"fn hex(bytes: &[u8]) -> String {",
		"\tbytes.iter().map(|b| format!(\"{:02x}\", b)).collect()",
		"}",
		"fn main() {", *body, "}", ""]), encoding="ascii")
	assert RUSTC is not None
	compiled = subprocess.run(
		[RUSTC, "--edition", "2021", "-D", "warnings", "-A", "dead_code",
		 str(src / "main.rs"), "-o", str(tmp_path / "rs")],
		capture_output=True, text=True, timeout=600, cwd=tmp_path)
	assert compiled.returncode == 0, compiled.stderr[-4000:]
	ran = subprocess.run([str(tmp_path / "rs")], capture_output=True,
	                     text=True, timeout=60)
	said = {line[2:].rpartition(" ")[0]: line.rpartition(" ")[2]
	        for line in ran.stdout.splitlines() if line.startswith("= ")}
	assert said == answers


CXX = shutil.which("g++") or shutil.which("clang++")


@pytest.mark.skipif(COMPILER is None or CXX is None, reason="no C++ compiler")
@pytest.mark.parametrize("path", WRITTEN, ids=[p.name for p in WRITTEN])
def test_cpp_writes_the_item_c_writes(path: Path, tmp_path: Path) -> None:
	"""As Python's, under the warnings the C++ accessors are held to."""
	regions = _with_writers(path)
	answers = _c_answers(path, regions, tmp_path)
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	(tmp_path / f"{path.stem}.hpp").write_text(
		generate_cpp(schema, resolved, path.stem).header, encoding="ascii")
	body = []
	for region in regions:
		for number, case in enumerate(region.cases):
			label = f"{region.stem} {number}"
			args = ", ".join(f"{v}u" for _, v in case.parts)
			suffix = f"_{c_name(case.named)}" if case.named else ""
			handed = "" if case.named else f"{args}, "
			value = ", ".join(str(b) for b in case.value) or "0"
			body += [
				"\t{",
				f"\t\tstatic const std::uint8_t value[] = {{{value}}};",
				"\t\tstd::uint8_t out[1024] = {};",
				"\t\tstd::uint32_t written = 0u;",
				f"\t\tif (situ::{region.struct}::{c_name(region.local)}_write"
				f"{suffix}(out, 1024u, {handed}value, {len(case.value)}u,"
				" written)"
				" == ::situ::rt::err::ok) {",
				f'\t\t\tstd::printf("= {label} ");',
				"\t\t\tfor (std::uint32_t i = 0u; i < written; i++) {",
				'\t\t\t\tstd::printf("%02x", out[i]);',
				"\t\t\t}",
				'\t\t\tstd::printf("\\n");',
				"\t\t} else {",
				f'\t\t\tstd::printf("= {label} refused\\n");',
				"\t\t}",
				"\t}",
			]
	(tmp_path / "main.cpp").write_text("\n".join([
		f'#include "{path.stem}.hpp"', "#include <cstdio>",
		"int main()", "{", *body, "\treturn 0;", "}", ""]), encoding="ascii")
	assert CXX is not None
	compiled = subprocess.run(
		[CXX, "-std=c++17", "-O1", "-Wall", "-Wextra", "-Werror",
		 "-Wconversion", "-Wsign-conversion", "-Wold-style-cast", "-Wshadow",
		 f"-I{RUNTIME}", f"-I{ROOT / 'runtime' / 'cpp'}", f"-I{tmp_path}",
		 str(tmp_path / "main.cpp"), "-o", str(tmp_path / "cpp")],
		capture_output=True, text=True, timeout=600)
	assert compiled.returncode == 0, compiled.stderr[-4000:]
	ran = subprocess.run([str(tmp_path / "cpp")], capture_output=True,
	                     text=True, timeout=60)
	said = {line[2:].rpartition(" ")[0]: line.rpartition(" ")[2]
	        for line in ran.stdout.splitlines() if line.startswith("= ")}
	assert said == answers


def test_protobuf_writes_the_textbook_item(tmp_path: Path) -> None:
	"""Field 1, varint 150: `08 96 01`, the encoding protobuf's own
	documentation spells out -- a fixed point the read-back cannot give,
	since a writer and reader wrong the same way agree."""
	if COMPILER is None:
		pytest.skip("no C compiler")
	path = ROOT / "example" / "protobuf" / "protobuf.situ"
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	built = generate_c(schema, resolved, "protobuf")
	(tmp_path / "protobuf.h").write_text(built.header, encoding="ascii")
	(tmp_path / "protobuf.c").write_text(built.source, encoding="ascii")
	(tmp_path / "main.c").write_text("\n".join([
		'#include "protobuf.h"',
		"#include <stdio.h>",
		"int main(void)",
		"{",
		"\tstatic const uint8_t value[] = {0x96, 0x01};",
		"\tuint8_t out[8];",
		"\tuint32_t written = 0u;",
		"\tif (situ_proto_message_fields_write(out, 8u, 1u, 0u, value, 2u,"
		" &written) != SITU_OK) {",
		"\t\treturn 1;",
		"\t}",
		"\tfor (uint32_t i = 0u; i < written; i++) {",
		'\t\tprintf("%02x", out[i]);',
		"\t}",
		"\treturn 0;",
		"}", ""]), encoding="ascii")
	binary = tmp_path / "main"
	compiled = subprocess.run(
		[COMPILER, *FLAGS, f"-I{RUNTIME}", f"-I{tmp_path}",
		 str(tmp_path / "main.c"), str(tmp_path / "protobuf.c"),
		 str(RUNTIME / "situ.c"), "-o", str(binary)],
		capture_output=True, text=True, timeout=300)
	assert compiled.returncode == 0, compiled.stderr[-3000:]
	assert subprocess.run([str(binary)], capture_output=True, text=True,
	                      timeout=60).stdout == "089601"


def _grammar(decode: str) -> tuple[Placement, TlvGrammar]:
	source = ("endian big;\nstruct s {\n\ttlv items (\n\t\ttag_type = u8,\n"
	          f"\t\ttag_decode = {{ {decode} }},\n"
	          "\t\tvalue_size = switch (a) { default: 2 },\n\t);\n}\n")
	schema   = parse(Source("inline.situ", source))
	resolved = resolve(schema, solve(schema))
	placement = next(entry.placement
	                 for entry in resolved.structs["s"].entries
	                 if entry.placement.kind == "tlv")
	assert placement.tlv_grammar is not None
	return placement, placement.tlv_grammar


@pytest.mark.parametrize("decode, why", [
	("a = tag >> 2, b = tag & 0x7", "reads bits another part reads"),
	("a = (tag >> 1) + 1", "nothing to write a tag from"),
])
def test_a_decode_that_does_not_invert_gets_no_writer(decode: str,
		why: str) -> None:
	"""Two parts reading one bit, or none reading a run of them, cannot be
	written, and the C header says why in place of the function."""
	placement, grammar = _grammar(decode)
	refused = writer_refusal(placement, grammar, None)
	assert refused is not None and why in refused
	schema = parse(Source("inline.situ", "endian big;\nstruct s {\n"
	               "\ttlv items (\n\t\ttag_type = u8,\n"
	               f"\t\ttag_decode = {{ {decode} }},\n"
	               "\t\tvalue_size = switch (a) { default: 2 },\n\t);\n}\n"))
	header = generate_c(schema, resolve(schema, solve(schema)), "inline").header
	assert "situ_s_items_write(" not in header
	assert "No `situ_s_items_write`: " in header


def test_bits_no_part_reads_get_no_writer() -> None:
	"""`a = tag >> 4, b = tag & 0x3` leaves bits 2 and 3 to nobody.

	A reader ignores them, so every value there reads back the same, and
	a writer would have to choose one -- the one place writing needs more
	than `tag_decode` states. Zero was chosen until 2026-12-05; nothing in
	the schema said so, so the writer is refused instead. Covering them
	with a part makes it whole again."""
	placement, grammar = _grammar("a = tag >> 4, b = tag & 0x3")
	refused = writer_refusal(placement, grammar, None)
	assert refused is not None and "bit 2 of the tag is read by no part" \
		in refused
	placement, grammar = _grammar("a = tag >> 4, b = tag & 0xF")
	assert writer_refusal(placement, grammar, None) is None
	found, _ = components(grammar, 8)
	assert [(one.name, one.shift, one.bits) for one in found] \
		== [("a", 4, None), ("b", 0, 4)]


def test_nothing_follows_a_region_that_reaches_the_frame_end(
		tmp_path: Path) -> None:
	"""`payload` after `opts` was placed one byte in, on top of the items:
	the region counted as no bytes in every backend's offset chain, and the
	schema was accepted (26.1260)."""
	from situc.cli import analyse
	from situc.diagnostics import SituError
	path = tmp_path / "after.situ"
	path.write_text("endian big;\nstruct m {\n\tu8 kind;\n"
	                "\ttlv opts ( tag_type = u8, length_type = u8,"
	                " unknown = skip );\n\tu8 payload[remaining];\n}\n",
	                encoding="ascii")
	with pytest.raises(SituError) as refused:
		analyse(path)
	assert "`payload` follows the `tlv` region `opts`" \
		in refused.value.diagnostic.message


def test_an_end_tag_must_fit_the_tag(tmp_path: Path) -> None:
	"""`end = 0x100` on a `u8` tag ends nothing (26.1261)."""
	from situc.cli import analyse
	from situc.diagnostics import SituError
	path = tmp_path / "wide.situ"
	path.write_text("endian big;\nstruct m {\n\ttlv opts ( tag_type = u8,"
	                " length_type = u8, unknown = skip, end = 0x100 );\n}\n",
	                encoding="ascii")
	with pytest.raises(SituError) as refused:
		analyse(path)
	assert "does not fit the 8-bit tag" in refused.value.diagnostic.message


def test_the_image_carries_the_end_tag() -> None:
	"""Both walkers read it from the region's row (26.1261)."""
	from situc.pack import pack
	from walker.image import load
	path = ROOT / "example" / "coap" / "coap.situ"
	schema   = load_schema(path)
	resolved = resolve(schema, solve(schema))
	image = load(pack(schema, resolved, metadata=True)[0])
	ends = [grammar[5] for grammar in image.tlvs.values()]
	assert ends == [0xFF]

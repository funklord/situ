"""The Rust backend (section 26.18).

Ordered last of the four because adoption is furthest out, not because it
matters least: Rust expresses the capability system more naturally than any
other target situ has, and most of that costs nothing to emit because the
language already does it.

  * **Invalidation (12.3) is the borrow checker.** A view holds a slice. A
    write through `&mut` while a read view is outstanding does not compile, so
    the generation counter the C runtime carries is not needed here -- the
    check happens before the program runs.
  * **An error cannot be dropped**, because `Result` is `#[must_use]`.
  * **A gate cannot be constructed.** Its field is private to the module, so
    nothing outside can make one and the only thing that does is the open that
    checks the tag.

Two types per struct rather than one generic over mutability: `Foo` reads and
`FooMut` reads and writes. That is what the ecosystem does, it keeps the
generated code obvious, and a reader who wants only to parse never has to hold
a `&mut` they do not need.
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

from situc.timespec import timed_members
from situc import ast, element as elements, exact, interior
from situc.kernels import zero_means_none
from situc.capability import Axis
from situc.codegen import (
	uses_local, arm_offset, byte_set, measuring, record_open, record_simple,
	arm_label, register_action, reserved_policy as reserved_stated,
	reserved_want, sized_shown, WALKS_HERE, walks_called, with_walks)
from situc.codegen.c.names import c_name
from situc.codegen.varint import (varint_limits, varint_measure,
                                  varint_put_tail, varint_stem)
from situc import tlv_read, tlv_write
from situc.tlv_read import TypedRead
from situc.diagnostics import Diagnostic, error
from situc.expr import evaluate
from situc.layout import (
	BITS_PER_BYTE, Arm, IndexTable, Placement, TagPart, TlvGrammar, ValueRule,
)
from situc.names import (
	constants_written,
	EACH_TOKEN, asked_as_truths, counts_a_truth, element_value, filled, is_truth, parsed, with_elements, with_index, with_sums, sheltered, UnknownName, expand_calls, guard_divisions, over_fields,
	render_delimiter, rust_spelling, unwrap_parens,
)
from situc.propagate import Resolved
from situc.invariant import derived as derived_by
from situc.invariant import expression as invariant_expression
from situc.invariant import most_it_holds, never_stored
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc import tally as tallies, traverse
from situc.versions import HELD
from situc.unparse import expr_to_source
from situc.traverse import (arm_remaining_strides, chain_link, invalidating_members,
	LetSpelling,
	let_source, skipped_lead,
	let_ranges, let_split, read_lets,
	let_tokens,
	located_value, summed_width, version_readable_from,
	offset_unresolvable, unplaced, behind_a_length, behind_a_sized_pad, plain_steps, read_through_its_struct,
	bytes_of_a_read,
	has_a_versioned_arm,
	is_behind_a_length,
	Check,
	Member,
	RESERVED_STATED,
	arm_members,
	fixed_tail_bytes,
	arguments,
	arm_of, encoding_source, in_a_region, version_steps, versioned_region,
	versioned_tail,
	not_the_gates_to_read,
	only_the_gate_reads,
	bit_addressed_tag,
	bound_cannot_fail,
	byte_span,
	classify,
	classify_check,
	codec_entry_point,
	coded_spans,
	covered_bit_span,
	covered_run,
	data_sized,
	declared_depth,
	declared_value_bounds,
	declares_its_own_length,
	decode_bound,
	decode_counts_bits,
	decode_ratio,
	decodes_here,
	depth_limit,
	format_allows,
	dynamic_frame_owner,
	enforceable_max,
	extent_parts,
	decoder_symbol,
	decodes_in_room,
	extern_symbol,
	fixed_span_bits,
	frame_cap,
	frameable,
	framing_floor,
	a_run_of_fixed_structs,
	nests_one_struct,
	never_empty,
	peek_floor,
	framing_gaps,
	has_computable_extent,
	before_the_rest, ends_in_the_frame,
	steps_over,
	index_entry_bytes,
	indexed_elements,
	is_counted_run,
	is_own_member,
	carries_framing_depth,
	descends,
	enters_a_cycle,
	handed_range,
	is_recursive,
	is_struct_run, own_variant_of,
	is_unmeasured_run,
	is_run,
	is_varint_run,
	length_is_transform_output,
	local_name,
	matched_values,
	must_be_terminated,
	must_end,
	asks_its_end,
	dirty_mask,
	obligation,
	obligations,
	CursorStep,
	cursor_walk,
	offset_plan,
	offset_walk,
	parts_after,
	read_behind_recursion,
	own_entries,
	own_members,
	arm_alignments,
	leading_bytes,
	pad_alignment,
	pinned_bytes,
	pinned_runs,
	preceding_parts,
	readable_by_name,
	recursion_cycle,
	region_decodes,
	region_extent,
	remaining_stride,
	tlv_admitted_tags,
	tlv_single_tags,
	tlv_wide_parts,
	tlv_typed_tags,
	TypedTag,
	spelling_check,
	held_here,
	holds_of,
	walks_to_the_frame_end, varints_the_schema_counts,
	not_written_from_here,
)
from situc.types import ScalarKind, ScalarType, lookup, pinned_shown
from situc.versions import worded
from situc.unparse import expr_to_source as unparse_expr
from situc import __version__

if TYPE_CHECKING:
	from situc.codegen.rust.one_pass import OnePass, _Fast

	#: `_flat_derive`'s: the order, each struct derived, the deriving pass.
	_FlatSet = tuple[list[str], dict[str, _Fast], OnePass]

#: The id `check` reports when nothing refused. Distinguished from any real
#: id, because "nothing refused" and "something refused with no name" are two
#: different states.
_NO_CHECK_RS = "0xFFFF_FFFF"

#: A line that leaves `validate` with a refusal, so `*which` is written on
#: the line above it.
#:
#: Two spellings, and the second is the one C and C++ each had to learn
#: late. A nested member propagates rather than naming a variant -- there
#: `return err;`, here `self.flags()?.validate()?;` -- and a pattern that
#: matched only the explicit returns grouped such a member as having no id,
#: so `check_which` returned refused with `*which` still at the sentinel its
#: own doc comment calls "nothing refused". In Rust the `?` IS the return,
#: which is why the propagating form has no `return` to match on.
_REFUSES = re.compile(r"\s*(?:return Err\(.*\);|.*\?;)\s*$")

WORD_WIDTHS = (8, 16, 32, 64)



def _is(held: str, value: int | None) -> str:
	"""That the discriminant is this case, as its arm is asked (26.2029)."""
	return traverse.selects(held, value)


def _is_not(held: str, value: int | None) -> str:
	return traverse.selects(held, value, deny="!")


def _uint_parser(placement: Placement) -> str:
	"""The runtime's digit parse for this text number (26.948).

	`[padded]` lets the digits stop at a NUL or a space inside the width; the
	function has `parse_uint`'s signature, so only the name differs.
	"""
	if placement.is_bytes:
		return ("parse_signed_bytes" if placement.scalar is not None
		        and placement.scalar.signed else "parse_bytes")
	return ("parse_uint_padded" if placement.radix_padded
	        else "parse_uint_plus" if placement.radix_signs & 1
	        else "parse_uint")


def _is_run(placement: Placement) -> bool:
	"""A member whose bytes are a run rather than one value.

	Three spellings, and the sealed-gate emitters knew two: a counted array,
	a member sized by a named field, and a member sized by *arithmetic over*
	one. The third has neither `array_count` nor `sized_by`, so
	`fragment[length - 24]` -- DTLS's whole encrypted payload -- fell through
	to the scalar branch and came back as a single byte in three backends
	while C read it correctly (26.188).

	`data_sized` alone is not the predicate: it is false for a *fixed* array,
	which is a run all the same, and substituting it dropped `[secret]`
	byte arrays out of the gate's own list. The union is what "is a run"
	means here.
	"""
	return (placement.array_count is not None
	        or placement.sized_by is not None
	        or data_sized(placement))


@dataclass
class Generated:
	"""One module per schema."""

	module: str
	basename: str
	warnings: list[Diagnostic] = field(default_factory=list)

	def files(self) -> dict[str, str]:
		return {f"{self.basename}.rs": self.module}


def generate(schema: ast.Schema, resolved: ResolvedSchema, basename: str,
		prefix: str = "situ", materialize: bool = False,
		messages: bool = False, one_pass: bool = True) -> Generated:
	# A `parameter` is an argument the caller supplies (0050). The view
	# carries it as a field, `new` and `required` take it, and every
	# expression that reads it renders `self.<name>` rather than a read
	# at its offset -- which is the offset of the member AFTER it, a
	# parameter occupying none.
	#
	# What this cost, because the refusal that stood here hid it: the
	# accessor loop and the setter loop both had to learn to skip one,
	# and until they did, `fn n()` sat beside the field `n` reading the
	# payload's first byte, and `set_n` wrote over that byte while
	# leaving the argument alone. A field and a method of one name is
	# not a spelling a caller can disambiguate by reading.

	schema, resolved = interior.expand(schema, resolved)
	_refuse_type_collisions(schema)
	# An accessor asks a repeated measure once (26.1211), after the one-pass
	# checks, which read the methods as written.
	from situc.codegen.rust.offset_once import rewrite
	# A member named like an accessor its type already has takes a trailing
	# `_`, found by reading the emission back (`mangle`).
	from situc.codegen import mangle
	module = mangle.generated(
		schema, resolved, "rust",
		lambda: bind_unused_arguments(rewrite(Emitter(
			schema, resolved, basename, materialize, messages,
			one_pass).module())),
		lambda done: done)
	# `probe` is a value and the methods take a reference, so a member named
	# for the prelude's conversions lost to them: `Into::into` (26.1413).
	for name in ("into", "try_into"):
		module = module.replace(f"probe.{name}()", f"(&probe).{name}()")
	return Generated(module=_loosened(worded(module)), basename=basename)


def _loosened(module: str) -> str:
	"""The module without the parentheses rustc calls unused: a whole `if`
	condition's and a whole assigned value's. Each arrives wrapped where the
	expression was made for the middle of another (26.2057). A condition with
	a brace keeps them, which a struct literal there needs."""
	def bare(line: re.Match[str]) -> str:
		head, held, tail = line.groups()
		if not _balanced(held) or head.endswith("if ") and "{" in held:
			return line.group()
		depth = 0
		for char in held:
			depth += {"(": 1, ")": -1}.get(char, 0)
			if char == "," and depth == 1:
				return line.group()		# a tuple
		return f"{head}{_unwrapped(held)}{tail}"

	return re.sub(r"^(\t*(?:\} else )?if |\t*let (?:mut )?\w+ = )(\(.*\))( \{|;)$",
	              bare, module, flags=re.M)


def _unwrapped(text: str) -> str:
	while _balanced(text):
		text = text[1:-1]
	return text



#: A function as this backend writes one: its signature on one line,
#: ending in the brace that opens its body.
_SIGNATURE = re.compile(r"^(\t*)(?:pub(?:\(crate\))? )?fn \w+(?:<[^>]*>)?\((.*)\)[^{;]*\{$")


def bind_unused_arguments(text: str) -> str:
	"""`let _ = arg;` for each argument a function takes and never reads.

	C's `void_unused_arguments` for the same reason (26.1337): a function
	takes its struct's argument tail where it reads any of it, and
	`required` over a struct whose arguments only an arm reads took them
	all and read none -- `unused variable` under `-D warnings`, five
	schemas imported from Kaitai's gallery (26.1338). Only the `arg_`
	names this backend gives a struct's arguments are bound; a parameter
	of its own it reads or names `_`.
	"""
	lines = text.split("\n")
	out: list[str] = []
	index = 0
	while index < len(lines):
		line = lines[index]
		out.append(line)
		found = _SIGNATURE.match(line)
		index += 1
		if found is None:
			continue
		indent = found.group(1)
		end = next((at for at in range(index, len(lines))
		            if lines[at] == f"{indent}}}"), None)
		if end is None:
			continue
		body = "\n".join(lines[index:end])
		names = re.findall(r"\b(arg_\w+)\s*:", found.group(2))
		out.extend(f"{indent}\tlet _ = {name};" for name in names
		           if not re.search(rf"\b{name}\b", body))
	return "\n".join(out)


def _refuse_type_collisions(schema: ast.Schema) -> None:
	"""Refuse two declarations Rust would name alike.

	`_pascal` drops a trailing `_` and the underscores between words, so
	`tv_system` and `tv_system_` are both `TvSystem`, and rustc said
	"defined multiple times" about code situ had said nothing about --
	four schemas imported from Kaitai's gallery (26.1331). Decision 0013
	makes a collision the compiler's to report, and `_pascal` said so;
	this is where it is reported, as C reports its own.
	"""
	from situc.diagnostics import (Diagnostic, Label, Severity, SituError,
	                               Span)

	declared: list[tuple[str, ast.StructDecl | ast.EnumDecl]] = [
		*(("struct", one) for one in schema.structs()),
		*(("enum", one) for one in schema.enums())]
	seen: dict[str, tuple[str, Span]] = {}
	for kind, decl in declared:
		named = _pascal(decl.name)
		if named in seen:
			first, span = seen[named]
			raise SituError(Diagnostic(
				severity = Severity.ERROR,
				message  = f"{kind} `{decl.name}` and {first} generate the "
				           f"same Rust type, `{named}`",
				primary  = Label(decl.span, f"generates `{named}`"),
				labels   = [Label(span, "and so does this")],
				notes    = ["Rust's type names are PascalCase, which drops "
				            "underscores (0013)",
				            "rename either one"]))
		seen[named] = (f"{kind} `{decl.name}`", decl.span)
	# And two labels of one enum, which become one enum's variants:
	# WAV's `gsm610` and `gsm_610` are both `Gsm610` (26.1341).
	for enum in schema.enums():
		labels: dict[str, str] = {}
		for member in enum.members:
			variant = _pascal_part(member.name)
			if variant in labels:
				raise SituError(Diagnostic(
					severity = Severity.ERROR,
					message  = f"`{enum.name}.{member.name}` and "
					           f"`{enum.name}.{labels[variant]}` generate the "
					           f"same Rust variant, `{variant}`",
					primary  = Label(member.span, f"generates `{variant}`"),
					labels   = [Label(enum.span, "in this enum")],
					notes    = ["Rust's variant names are PascalCase, which "
					            "drops underscores (0013)",
					            "rename either label"]))
			labels[variant] = member.name


#: Rust's reserved words. A schema is free to name a field `type` or `match`;
#: Rust is not. Raw identifiers take all of these except the four below, which
#: cannot be raw and have to be renamed instead.
KEYWORDS = frozenset({
	"as", "break", "const", "continue", "dyn", "else", "enum", "extern",
	"false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod",
	"move", "mut", "pub", "ref", "return", "static", "struct", "trait", "true",
	"type", "unsafe", "use", "where", "while", "async", "await", "abstract",
	"become", "box", "do", "final", "macro", "override", "priv", "try",
	"typeof", "unsized", "virtual", "yield",
})

#: The ones `r#` cannot rescue.
UNESCAPABLE = frozenset({"crate", "self", "Self", "super"})


#: One definition, in `traverse`, because this file held one of four
#: byte-identical copies (26.579).
_self_as = traverse.self_as


def _reader(endian: ast.Endian | None) -> str:
	"""Which runtime read a scalar goes through.

	Three answers rather than two, and this backend gave two -- in two
	different ways. A field asked `endian is not LITTLE` and so read `native`
	big-endian; an indexed table's entry asked `endian is BIG` and so read the
	same schema's `native` little-endian. One backend disagreeing with itself
	about what a schema means is the shape invariant 21 is about, one level
	below "which of two errors fires".
	"""
	if endian is ast.Endian.NATIVE:
		return "read_ne"
	return "read_le" if endian is ast.Endian.LITTLE else "read_be"


def _part_value(grammar: TlvGrammar, part: TagPart) -> str:
	"""A decoded part where an item is read: its local where the region
	extends any part (`_tlv_extensions`), its expression over the tag
	otherwise, as every region read before 26.1262 had it."""
	return f"part_{part.name}" if grammar.extend else f"({part.source})"


def _writer(endian: ast.Endian | None) -> str:
	if endian is ast.Endian.NATIVE:
		return "write_ne"
	return "write_le" if endian is ast.Endian.LITTLE else "write_be"


def _part_argument(name: str) -> str:
	"""A part of a tag as an argument of the region's writer, which has two
	of its own (26.1962)."""
	return f"{name}_" if name in ("out", "value") else _ident(name)


def _ident(name: str) -> str:
	"""A schema name as a Rust identifier.

	Raw identifiers carry the keywords, which is the whole reason they exist:
	`r#type` is a field called `type`, and decision 0013 says the casing and
	the naming are the author's rather than the backend's to negotiate.
	"""
	safe = c_name(name)
	if safe in UNESCAPABLE:
		return f"{safe}_"
	if safe in KEYWORDS:
		return f"r#{safe}"
	from situc.codegen import mangle
	return f"{safe}_" if mangle.mangled(safe, "rust") else safe


def _module(name: str) -> str:
	"""The module a byte-string enum or a token set is, `zz::format` in a
	namespace being `zz_format` as every other Rust name of it (26.1558)."""
	return c_name(name)


def _composed(name: str) -> str:
	"""`_ident` for a name this backend composed from a member's: `x_count`
	built from `x`, which is not the member `x_count` and keeps its spelling
	when that member's moves (`mangle`)."""
	safe = c_name(name)
	if safe in UNESCAPABLE:
		return f"{safe}_"
	return f"r#{safe}" if safe in KEYWORDS else safe


def numeric_accessor(resolved: ResolvedSchema, struct: str, member: str) -> str:
	"""The accessor that answers a member's *number*, for a key or a compare.

	An enum-typed field's getter hands back `Option<T>` -- right for a reader,
	who has to be told that section 8.7 admits a value no member names, and
	wrong for anybody who wants the value as a number: `Option<T> as u64` is
	not a cast Rust has. So the key builders and the relation predicates ask
	for `_bits`, which `Emitter._enum_bits` emits beside the getter for enum
	fields alone.

	Every other backend keys on the raw bits already, and the semantics are
	the point rather than the spelling: a conversation key has to correlate a
	message whose enum field holds an unnamed value, and mapping one to a
	named member's number would make every unnamed value collide with it.

	A member this cannot resolve keeps the plain getter. That is the shape
	that compiled before this existed, so an unknown path is left exactly as
	it was rather than sent to an accessor that may not be there.
	"""
	entry = resolved.find(f"{struct}.{member}")
	if entry is None:
		return _ident(member)
	if entry.placement.type_name in resolved.layout.env.enums:
		return f"{_composed(member)}_bits"
	return _ident(member)



def _spell(placement: Placement) -> str:
	"""The runtime's spelling check for a text number (26.1166)."""
	check = spelling_check(placement)
	assert check is not None
	return check[0]


def _rules(placement: Placement) -> str:
	"""`digits_spelled`'s rules argument, or nothing for `digits_minimal`."""
	check = spelling_check(placement)
	return "" if check is None or check[1] is None else f", {check[1]}"

def _typed_check(typed: TypedTag, keyed: str,
		selector: str | None) -> list[str]:
	"""A known value held to its `type` (26.1167): a whole number of
	elements, each holding its struct's own checks -- or one struct over
	the whole of it (26.1956)."""
	width = typed.element_bytes
	if typed.fills:
		assert typed.struct is not None
		wired = (f" && item.{_ident(selector)} == {typed.wire}"
		         if selector and typed.wire is not None else "")
		asked = ("validate()" if typed.bound is None
		         else "validate_within(situ_deep + 1)")
		return [
			f"\t\t\t\t\tif u64::from({keyed}) == {typed.tag}{wired} {{",
			*([f"\t\t\t\t\t\tif situ_deep >= {typed.bound} {{",
			   "\t\t\t\t\t\t\treturn Err(Error::"
			   + ("Constraint);" if typed.malformed else "Depth);"),
			   "\t\t\t\t\t\t}"] if typed.bound is not None else []),
			f"\t\t\t\t\t\t{_pascal(typed.struct)}::new(&self.bytes[item.value_at"
			f"..item.value_at + item.value_len])?.{asked}?;",
			"\t\t\t\t\t}"]
	if typed.most is not None:
		return [f"\t\t\t\t\tif u64::from({keyed}) == {typed.tag}"
		        f" && item.value_len > {typed.most} {{",
		        "\t\t\t\t\t\treturn Err(Error::Constraint);",
		        "\t\t\t\t\t}"]
	lines = [f"\t\t\t\t\tif u64::from({keyed}) == {typed.tag} {{",
	         f"\t\t\t\t\t\tif item.value_len % {width} != 0 {{",
	         "\t\t\t\t\t\t\treturn Err(Error::Constraint);",
	         "\t\t\t\t\t\t}"]
	if typed.struct is not None:
		lines += [
			f"\t\t\t\t\t\tfor situ_k in (0..item.value_len).step_by({width}) {{",
			"\t\t\t\t\t\t\tlet situ_at = item.value_at + situ_k;",
			f"\t\t\t\t\t\t\t{_pascal(typed.struct)}::new(&self.bytes"
			f"[situ_at..situ_at + {width}])?.validate()?;",
			"\t\t\t\t\t\t}"]
	return lines + ["\t\t\t\t\t}"]


#: What every generated Rust module allows of clippy: the `style` and
#: `complexity` groups, which ask how generated code reads (26.1240, and
#: the rung modules beside it in 26.1242). And rustc's `non_snake_case`,
#: since the names are the schema's: a member ending in `_` -- how both
#: importers escape a word situ keeps, `type_` -- and a suffix of this
#: backend's make `type__bits`, which the lint refuses under `-D
#: warnings`, and 50 schemas imported from Kaitai's gallery did not
#: compile (26.1331). `schema_module` allows it on a module's name for
#: the same reason.
CLIPPY_ALLOWED = ("#![allow(non_snake_case, clippy::style, "
                  "clippy::complexity)]")


def clippy_allowed(text: str) -> str:
	"""A generated module with `CLIPPY_ALLOWED` after its opening comment,
	before any item, where an inner attribute has to stand."""
	lines = text.split("\n")
	at = next((index for index, line in enumerate(lines)
	           if not line.startswith("//")), len(lines))
	if at < len(lines) and lines[at] == "":
		lines[at + 1:at + 1] = [CLIPPY_ALLOWED, ""]
	else:
		lines[at:at] = ["", CLIPPY_ALLOWED, ""]
	return "\n".join(lines)


def schema_module(basename: str) -> list[str]:
	"""The crate root's `mod` line for the generated module (26.1283).

	The module is named by the schema's file, and a device's SVD names
	it in capitals -- `STM32F103xx.situ` -- which rustc's
	`non_snake_case` lint refuses under `-D warnings`: the checks for
	the whole STM32F103 did not compile. The name is the caller's, so
	the lint is allowed on that one line rather than the file renamed."""
	if basename == basename.lower():
		return [f"mod {basename};"]
	return ["#[allow(non_snake_case)]", f"mod {basename};"]


def _balanced(text: str) -> bool:
	"""Whether `text` is one parenthesised term, its first parenthesis
	closing at its last character, so an operator after it applies to the
	whole of it: `(a | b) & 7` is masked, `(a) | (b) & 7` is not."""
	if not text.startswith("(") or not text.endswith(")"):
		return False
	depth = 0
	for at, char in enumerate(text):
		depth += {"(": 1, ")": -1}.get(char, 0)
		if depth == 0 and at != len(text) - 1:
			return False
	return depth == 0


def _bare(text: str) -> str:
	"""`text` without the parentheses around the whole of it, where rustc
	calls them unused; a block, `{ let one = ...; }`, keeps its braces, which
	make it an expression (26.2012)."""
	return text[1:-1] if _balanced(text) else text


def _literals_closed(text: str) -> str:
	"""`text` with each struct literal a call follows in parentheses, as an
	`if`'s condition ends at a bare one's brace. Each is followed to its own:
	one with an argument ends in that, not in its bytes, and was joined to
	the literal after it (26.2043)."""
	made = ""
	while (found := re.search(r"\w+ \{ bytes: ", text)) is not None:
		depth, at = 1, found.end()
		while depth:
			depth += {"{": 1, "}": -1}.get(text[at], 0)
			at    += 1
		held = found[0] + _literals_closed(text[found.end():at])
		made += text[:found.start()] + (
			f"({held})" if text[at:at + 1] == "." else held)
		text = text[at:]
	return made + text


#: What every generated module imports by one word, `use crate::situ_rt::
#: {self, Error, Result}`: a struct of either name collided with the import
#: and never compiled (26.1575). Not `Option`, which pcapng's 1.0 API is
#: named and which shadows the prelude's harmlessly unless the module also
#: returns one -- an enum's getter does -- an open case (26.1575).
RUST_TYPES = frozenset({"Error", "Result"})


def names_option(resolved: ResolvedSchema) -> bool:
	"""Whether the schema has a type Rust spells `Option`, which hides the
	prelude's in the module that defines it and in every one that takes it
	with a glob (26.1579)."""
	return any(_pascal(name) == "Option"
	           for name in (*resolved.structs, *resolved.layout.env.enums))


def std_option(resolved: ResolvedSchema) -> str:
	"""The prelude's `Option`, by its path where the schema has its own."""
	return "core::option::Option" if names_option(resolved) else "Option"


def _run_total(run: Placement, name: str) -> str:
	"""How many elements a rule walks: a constant has no `_count()`, and
	every rule over a run of a stated number did not compile (26.1576)."""
	if run.array_count is not None:
		return f"{run.array_count}usize"
	return f"self.{name}_count()"


def _framed_by_arm(line: str) -> str:
	"""A walk's line with a sized variant's end, `arm_end`, for the
	frame's: the bound it is held to, and the bytes each element is
	measured over. Measured over the rest of the message, a `sentence`
	whose words run out at the variant's end read on past it and was
	BOUNDS where the other five validate it whole (26.1688)."""
	return (line.replace("self.bytes.len()", "arm_end")
	        .replace("&self.bytes[at..]", "&self.bytes[at..arm_end]"))


def _pascal(name: str) -> str:
	"""A type's name: a struct `result` is `Result0`, as `self` is `Self0`."""
	pascal = _pascal_part(name)
	return f"{pascal}0" if pascal in RUST_TYPES else pascal


def _pascal_part(name: str) -> str:
	"""Rust type names are PascalCase, and a schema's are the author's.

	Decision 0013 says casing is the author's and collisions are the
	compiler's; this converts rather than demanding, so a snake_case schema
	does not produce a module full of warnings nobody asked for.
	"""
	# Trailing underscores dropped: a struct called `signed_` was `Signed_`,
	# which is legal alone and became `Signed_Mut` with the suffix every
	# struct gets -- an underscore between letters, refused under
	# `-D warnings` (26.1002). A collision with a `signed` is the
	# compiler's to report, as 0013 says of collisions.
	stem = c_name(name)
	stem = stem.rstrip("_") or stem
	pascal = "".join(part.capitalize() or "_" for part in stem.split("_"))
	# `self` comes out `Self`, the one keyword the casing can produce and
	# `r#` cannot rescue: fuzznet's `op` enum has a `self` member, and its
	# Rust did not compile (26.1443). `Self0` rather than `Self_`: a type
	# takes suffixes, and `Self_Mut` is refused as `Signed_Mut` was.
	return "Self0" if pascal == "Self" else pascal


def _byte_string(run: bytes) -> str:
	"""One token as a Rust byte-string literal.

	Escaped rather than rendered: a token may hold a quote, a backslash or
	a byte with no printable spelling, and `b"..."` has to survive all
	three. Non-ASCII is not reachable through a `b"..."` literal at all,
	so those bytes go out as `\\xNN`.
	"""
	out = ['b"']
	for byte in run:
		if byte == 0x22:		# "
			out.append('\\"')
		elif byte == 0x5C:		# backslash
			out.append("\\\\")
		elif 0x20 <= byte < 0x7F:
			out.append(chr(byte))
		else:
			out.append(f"\\x{byte:02X}")
	out.append('"')
	return "".join(out)


class _SignedTerms:
	"""The emitter's terms, with a layout fact as the `i64` a bound compares.

	`size`, `count` and `offset` answer `usize`, which an invariant stores
	and a bound cannot compare against: `[max = size(v)]` over a member the
	data sizes did not compile (26.983). A literal and a sibling's value are
	already the bound's type, so only these three are wrapped.
	"""

	def __init__(self, inner: "Emitter") -> None:
		self._inner = inner

	def literal(self, value: int) -> str:
		return self._inner.literal(value)

	def binary(self, op: str, left: str, right: str) -> str:
		return self._inner.binary(op, left, right)

	def bound_literal(self, value: int) -> str:
		return self._inner.bound_literal(value)

	def value(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		return self._inner.value(struct, placement)

	def element_value(self, struct: ResolvedStruct, run: Placement,
			index: int, member: Placement) -> str | None:
		return self._inner.element_value(struct, run, index, member)

	def _signed(self, text: str | None) -> str | None:
		return None if text is None else f"({text} as i64)"

	def size(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		return self._signed(self._inner.size(struct, placement))

	def count(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		return self._signed(self._inner.count(struct, placement))

	def offset(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		return self._signed(self._inner.offset(struct, placement))


def _through_the_reader(text: str) -> str:
	"""Through `as_ref()`: an offset is a read -- a scan or a sum of
	lengths -- and those helpers live on the immutable view. `bytes` is
	the one thing both types have.

	Past what somebody else already wrote, which is invariant 53 in its
	other form: `_store` puts an `as_ref()` on a marker predicate itself,
	because every other setter site needs one, and this rewrote that into
	`self.as_ref().as_ref()`. A marker-governed member behind a
	variable-length one is the only shape that reaches both, and no
	schema here has one -- `example/tiff` is a header of constant
	offsets.
	And `bytes` means the DATA FIELD, not a member of that name. The
	field is `self.bytes.len()` and an accessor is `self.bytes()`, so
	the paren is what tells them apart -- without it the exception
	swallowed a member's own getter and the setter called a method
	`SMut` does not have, *"no method named `bytes` found for mutable
	reference"*. A member named `as_ref` cannot be separated this way
	and is recorded rather than fixed: there the guard and the
	collision are the same string (26.698)."""
	return re.sub(r"self\.(?!as_ref\(\))(?!bytes\b(?!\s*\())",
	              "self.as_ref().", text)


class Emitter:
	def __init__(self, schema: ast.Schema, resolved: ResolvedSchema,
			basename: str, materialize: bool = False,
			messages: bool = False, one_pass: bool = True) -> None:
		self._refuses_memo: dict[str, bool] = {}
		#: The runs whose count asks the version, in the struct being
		#: written (`_versioned_member`).
		self._versioned_counts: list[str] = []
		#: The sealed region whose open check is being written (26.1465).
		self._opening: str | None = None
		#: Leave the one-pass checks out (`--no-one-pass`, 26.1201): they make
		#: a recursive struct's check O(n) and cost code, and which of the two
		#: matters is the deployment's choice, not the schema's.
		self.one_pass = one_pass
		#: The walks over an arm's run that nothing in a struct's class calls,
		#: by struct and name: its one-pass check may (26.1877).
		self._uncalled: dict[str, dict[str, list[str]]] = {}
		#: Which helpers of each struct have a copy taking the marks, and how
		#: each struct measures itself, asked for every field (26.909).
		self._marked: dict[str, list[str]] = {}
		self._cursors: dict[str, list[CursorStep] | None] = {}
		self._walks: dict[str, tuple[list[CursorStep],
		                             list[Placement]] | None] = {}
		self._measures: dict[str, list[str]] = {}
		self.schema   = schema
		self.resolved = resolved
		#: Structs whose `required` is being rendered. `_frames_itself`
		#: renders it to see whether it emits, `_required` asks whether
		#: each arm frames, and an arm that IS the recursion asks about
		#: the struct already in flight -- a RecursionError the gate
		#: found on `test_recursion`'s `arm` shape. The C emitter's
		#: `_in_extent` is the same guard one function over (26.684).
		self._in_required: set[str] = set()
		self.basename = basename
		self.enums    = {decl.name: decl for decl in schema.enums()}
		self.tokens   = {decl.name: decl for decl in schema.token_sets()}
		self.codecs   = {decl.name: decl for decl in schema.codecs()}
		self.markers  = {decl.name: decl for decl in schema.markers()}
		self.structs  = set(resolved.structs)
		#: Emit the second accessor family (decision 0022): the consumer's
		#: choice rather than the schema's, and off unless asked for.
		self.materialize = materialize
		#: Emit the default rendering of each message beside its id (0051).
		#: C's copy carries the reasoning: the identity is the contract and
		#: the text needs a locale situ cannot choose.
		self.messages = messages

	def module(self) -> str:
		body: list[str] = list(self._codec_externs())
		body.extend(self._derived_codecs())
		for decl in self.schema.enums():
			body.extend(self._enum(decl))

		for token_set in self.schema.token_sets():
			body.extend(self._tokens(token_set))

		for name in sorted(self.structs):
			body.extend(self._counts_apart(self.resolved.structs[name]))
		body.extend(self._one_pass(body))

		# Registries last: each reads the struct views above (0070).
		from situc.codegen.rust.registry import (policy_constants,
		                                         registry_items)
		body.extend(policy_constants(self.schema))
		for registry in self.schema.registries():
			body.extend(registry_items(self.schema, registry,
			                           self.resolved.structs, _pascal))

		# The body first, so the imports can follow what it uses. An unused
		# import is a warning, and a generated file that warns on sight
		# teaches a reader to ignore warnings from generated files -- which
		# was the reasoning for guarding `Dirty` and stopped there. A schema
		# of nothing but registers uses none of the four, and the module did
		# not build under `-D warnings`.
		# Comments stripped first: `Dirty` appears in a doc comment on every
		# struct that explains what a dirty bit is, so a bare substring
		# search imported it for schemas that never touch one -- and
		# `unused_imports` is an error under `-D warnings`.
		text = "\n".join(line for line in body
		                 if not line.lstrip().startswith(("//", "///", "//!")))
		# WORD BOUNDARIES, not substrings. Three of these tokens carry
		# punctuation that no identifier can -- `situ_rt::`, `Error::`,
		# `Result<` -- and `Dirty` carried none, so a generated type whose
		# PascalCase name merely BEGINS with it matched: `struct dirty_bits`
		# emits `DirtyBits` and the import was added for a schema that
		# touches no dirty bit, which `-D warnings` calls an unused import
		# and refuses. Legitimate uses are `&Dirty` and `&mut Dirty`, where
		# the name ends at a boundary; `DirtyBits` does not (26.703).
		#
		# A struct named `dirty` exactly is NOT this site's problem and is
		# deliberately still caught: it emits `pub struct Dirty`, which
		# collides with the runtime's own name, and that is 0062's class
		# rather than a substring accident.
		used = [name for name, token in (
			("self", r"situ_rt::"),
			("Dirty", r"\bDirty\b"),
			("Error", r"Error::"),
			("Result", r"Result<"),
		) if re.search(token, text)]

		lines = [
			f"//! Generated by situc {__version__} from {self.basename}.situ -- do not edit.",
			"//!",
			"//! The operations below are the ones this schema's capability",
			"//! vectors support. Where one is missing, a comment says why.",
			"",
			"#![allow(dead_code)]",
			# How generated code reads is the generator's to answer for, and
			# clippy's `style` and `complexity` groups ask exactly that:
			# about 6500 warnings in 67 of the corpus's 72 schemas -- an
			# `else { if }` kept the shape of the schema, a cast spelt out a
			# width that happens to match -- each failing a consumer's
			# `cargo clippy -D warnings`. `correctness`, `suspicious` and
			# `perf` stay on and are clean (26.1240).
			CLIPPY_ALLOWED,
			"",
		]
		if used:
			lines.append("use crate::situ_rt::{" + ", ".join(used) + "};")
			lines.append("")

		return "\n".join([*lines, *body]) + "\n"

	# -- enums ---------------------------------------------------------

	def _tokens(self, decl: ast.TokensDecl) -> list[str]:
		"""A token set: named spans of differing length, and a lookup (0055).

		A slice of slices rather than `_byte_enum`'s array of equal-width
		arrays, because the lengths differ -- which is the whole construct.
		`which` reports the arm rather than a bool: a caller that has to
		compare the span itself to find out is the caller this replaces.
		"""
		arms = self.resolved.layout.env.token_sets[decl.name]
		how  = "ignoring case" if decl.case_insensitive else "byte for byte"
		lines = [
			f"/// tokens {decl.name} -- compared {how}; unknown spellings"
			f" are {decl.effective_default.value}.",
			f"pub mod {_module(decl.name)} {{",
			"\tpub const UNKNOWN: u32 = 0xFFFF_FFFF;",
		]
		for index, arm in enumerate(arms):
			lines.append(f"\tpub const {arm.upper()}: u32 = {index};")
		# The bytes go straight into `ARMS` as byte-string literals rather
		# than through a `{ARM}_RUN` constant each. It is the idiomatic
		# spelling, and it removes a collision the suffix would create: an
		# arm named `helo` beside one named `helo_run` would declare
		# `HELO_RUN` twice, in a construct whose whole job is to hold a set
		# of names.
		rows = ", ".join(_byte_string(run) for run in arms.values())
		lines.extend([
			"",
			f"\tpub const ARMS: [&[u8]; {len(arms)}] = [{rows}];",
			"",
			f"\t/// Which member of `{decl.name}` these bytes spell,"
			" or `UNKNOWN`.",
			"\t///",
			"\t/// The length is compared first, so a prefix is not a"
			" match.",
			"\t#[must_use]",
			"\tpub fn which(bytes: &[u8]) -> u32 {",
		])
		if decl.case_insensitive:
			# `eq_ignore_ascii_case` rather than a locale-aware fold: a wire
			# vocabulary must not move with the reader's environment.
			lines.append("\t\tmatch ARMS.iter().position(|arm|"
			             " arm.eq_ignore_ascii_case(bytes)) {")
		else:
			lines.append("\t\tmatch ARMS.iter().position(|arm|"
			             " *arm == bytes) {")
		lines.extend([
			"\t\t\tSome(at) => at as u32,",
			"\t\t\tNone => UNKNOWN,",
			"\t\t}",
			"\t}",
			"}",
			"",
		])
		return lines

	def _byte_enum(self, decl: ast.EnumDecl) -> list[str]:
		"""A byte-run enum: named spans rather than a `#[repr]` enum (0052).

		There is no integer to enumerate, and giving it one would give the
		arm a byte order the literal does not have.
		"""
		arms  = self.resolved.layout.env.byte_enums[decl.name]
		width = decl.width or 0
		lines = [
			f"/// enum {decl.name} : {decl.backing.name}[{width}] --"
			f" unknown values are {decl.effective_default.value}.",
			f"pub mod {_module(decl.name)} {{",
		]
		for arm, run in arms.items():
			body = ", ".join(f"0x{byte:02X}" for byte in run)
			lines.append(f"\tpub const {arm.upper()}: [u8; {width}]"
			             f" = [{body}];")
		rows = ", ".join(arm.upper() for arm in arms)
		lines.extend([
			"",
			f"\tpub const KNOWN: [[u8; {width}]; {len(arms)}] = [{rows}];",
			"",
			f"\t/// Whether {width} bytes name a member of `{decl.name}`.",
			"\t#[must_use]",
			"\tpub fn is_known(bytes: &[u8]) -> bool {",
			"\t\tKNOWN.iter().any(|arm| arm == bytes)",
			"\t}",
			"}",
		])
		return lines

	def _enum(self, decl: ast.EnumDecl) -> list[str]:
		if decl.width is not None:
			return self._byte_enum(decl)
		values  = self.resolved.layout.env.enums[decl.name]
		backing = decl.backing.scalar
		assert backing is not None

		name = _pascal(decl.name)
		lines = [
			f"/// enum {decl.name} : {decl.backing.name} --"
			f" unknown values are {decl.effective_default.value}.",
			"#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
			f"#[repr({self._rust_type(backing)})]",
			f"pub enum {name} {{",
		]
		lines.extend(f"\t{_pascal_part(member.name)} = {values[member.name]},"
		             for member in decl.members)
		lines.extend([
			"}",
			"",
			f"impl {name} {{",
			"\t/// Whether a value names a member (section 8.7).",
			f"\tpub fn is_known(raw: {self._rust_type(backing)}) -> bool {{",
			"\t\tmatches!(raw, "
			+ " | ".join(str(values[member.name]) for member in decl.members)
			+ ")",
			"\t}",
			"}",
			"",
		])
		return lines

	# -- structs -------------------------------------------------------

	def _time_constants(self, struct: ResolvedStruct) -> list[str]:
		"""What each timed member counts in, and from when (26.1165)."""
		lines: list[str] = []
		for placement, spec in timed_members(self.schema, struct):
			upper = c_name(placement.name).upper()
			scale = "month" if spec.calendar else "second"
			lines += [f"\t/// `{placement.name}` counts this fraction of a {scale}.",
			          f"\tpub const {upper}_UNIT: (u64, u64) = "
			          f"({spec.numerator}, {spec.denominator});"]
			if spec.epoch is not None:
				lines += [f"\t/// `{placement.name}` counts from this epoch.",
				          f"\tpub const {upper}_EPOCH: &'static str = "
				          f"\"{spec.epoch}\";"]
		return lines

	def _counts_apart(self, struct: ResolvedStruct) -> list[str]:
		"""A struct's text, each versioned run's own count named apart from
		the one a caller asks (`traverse.counts_apart`)."""
		self._versioned_counts = []
		lines = self._struct(struct)
		if not self._versioned_counts:
			return lines
		return [traverse.counts_apart(line, self._versioned_counts)
		        for line in lines]

	def _struct(self, struct: ResolvedStruct) -> list[str]:
		layout = struct.layout

		if layout.register is not None:
			return self._register(struct)

		# The index types first, at module scope: Rust has no struct
		# declaration inside an `impl`, so they cannot live beside the methods
		# that use them.
		types: list[str] = []
		for held in own_members(struct):
			if held.repeat_while is not None or held.delimiters:
				types.extend(self._run_index_type(struct, held))
			if held.kind == "tlv" and held.tlv_grammar is not None \
					and held.tlv_grammar.walkable:
				types.extend(self._tlv_item_type(struct, held,
				                                 held.tlv_grammar))

		name  = _pascal(struct.name)
		# `fixed` decides `SIZE` against `SIZE_MIN` below, and the doc line
		# above it said "fixed" whatever it held -- so 80 of the tree's 167
		# structs were documented as fixed while being variable, with
		# `size_bytes` (their MINIMUM) presented as their size.
		# `ble.le_advertising_report` read "4 bytes, fixed" and spans 4 to
		# 10459. The value was right there and the sentence beside it did
		# not consult it; C++ and Python both do, and say "and up", which is
		# their wording (26.269).
		fixed  = layout.is_fixed_size
		extent = (f"{layout.size_bytes} bytes, fixed" if fixed
		          else f"{layout.size_bytes} bytes and up")
		lines = [
			f"/// struct {struct.name}: {extent}.",
			"///",
			"/// The lifetime is the buffer's. Section 12.3's invalidation rule",
			# An f-string: this was a plain one, so `{name}Mut` reached all
			# 145 struct docs with the braces still in it.
			f"/// is the borrow checker here: a write through `{name}Mut` while",
			"/// this is outstanding does not compile.",
			# A shared borrow and its arguments: copying one is copying a
			# reference, and a driver keeps the request's (26.1518).
			"#[derive(Clone, Copy)]",
			"pub struct " + name + "<'a> {",
			"\tbytes: &'a [u8],",
			# The arguments this format's shape follows, which the message
			# does not carry (0050). `pub` because they ARE the value a
			# caller supplied -- there is nothing to read them out of, and
			# a getter would read the member after it. It used to say "a
			# second name for one field" as well; the prefix retired that
			# half (26.706) and left this one.
			*(f"\tpub {self._argument_ident(one)}: {self._rust_type(one.scalar)},"
			  for one in self._arguments(struct) if one.scalar is not None),
			"}",
			"",
			f"pub struct {name}Mut<'a> {{",
			"\tbytes: &'a mut [u8],",
			*(f"\tpub {self._argument_ident(one)}: {self._rust_type(one.scalar)},"
			  for one in self._arguments(struct) if one.scalar is not None),
			"}",
			"",
			f"impl<'a> {name}<'a> {{",
			(f"\tpub const SIZE: usize = {layout.size_bytes};" if fixed
			 else f"\tpub const SIZE_MIN: usize = {layout.size_bytes};"),
			*self._time_constants(struct),
			"",
			"\t/// The one bounds check. Everything below trusts it.",
			"\t///",
			("\t/// A slice carries its own length, so a variable-length struct"
			 if not fixed else "\t/// The extent is the struct's own."),
			("\t/// needs no second parameter saying where the frame ends."
			 if not fixed else "\t///"),
			f"\tpub fn new(bytes: &'a [u8]{self._argument_signature(struct)})"
			f" -> Result<Self> {{",
			# Nothing to ask of a struct whose minimum is zero bytes: a
			# `usize` below zero is clippy's deny-by-default
			# `absurd_extreme_comparisons` (26.1240).
			*([] if layout.size_bytes == 0 else [
				f"\t\tif bytes.len() < Self::{'SIZE' if fixed else 'SIZE_MIN'} {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}"]),
			f"\t\tOk(Self {{ bytes{self._argument_fields(struct)} }})",
			"\t}",
		]

		for entry in own_entries(struct):
			# A parameter is the caller's argument, carried as a field
			# (0050). It occupies no bytes, so the offset an accessor
			# would read is the offset of the member AFTER it: the field
			# would be right and the method would read the payload. The
			# struct field IS the accessor.
			#
			# That is the whole reason now. It used to have a second --
			# `Frame { n }` beside `fn n()` being a field and a method
			# of one name -- and 26.706 retired it by spelling the field
			# `arg_n`. The names no longer collide and the getter is
			# still wrong, which is the half that was load-bearing.
			if entry.placement.parameter:
				lines.extend(self._no_parameter_accessor(struct, entry))
				continue
			got = self._getter(struct, entry)
			lines.extend([*got, *self._pad_ends_at(struct, entry.placement, got)])
			lines.extend(self._holds_view(struct, entry.placement))

		lines.extend(self._region_runs(struct))
		lines.extend(self._arm_measures(struct))
		lines.extend(self._nested_text_values(struct))
		lines.extend(self._arm_accessors(struct))
		# Written before what calls one, which has to know its copies.
		walks = self._arm_spans(struct)
		lines.extend(self._lets(struct))
		lines.extend(self._walked(struct))
		lines.append(WALKS_HERE)
		lines.extend(self._extent_method(struct))
		lines.extend(self._required(struct))
		lines.extend(self._counts_depth(struct, self._validate(struct)))
		lines.extend(self._follow_copy(struct))
		lines.extend(self._joins(struct))
		lines.extend(self._rule_methods(struct))
		lines.extend(self._matches_methods(struct))
		lines.extend(self._messages(struct))
		lines.extend(self._gate_opens(struct))
		lines.extend(["}", ""])
		lines.extend(self._gates(struct))
		lines.extend(self._offsets(struct))

		lines.extend([
			f"impl<'a> {name}Mut<'a> {{",
			(f"\tpub const SIZE: usize = {layout.size_bytes};" if fixed
			 else f"\tpub const SIZE_MIN: usize = {layout.size_bytes};"),
			"",
			f"\tpub fn new(bytes: &'a mut [u8]"
			f"{self._argument_signature(struct)}) -> Result<Self> {{",
			# Nothing to ask of a struct whose minimum is zero bytes: a
			# `usize` below zero is clippy's deny-by-default
			# `absurd_extreme_comparisons` (26.1240).
			*([] if layout.size_bytes == 0 else [
				f"\t\tif bytes.len() < Self::{'SIZE' if fixed else 'SIZE_MIN'} {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}"]),
			f"\t\tOk(Self {{ bytes{self._argument_fields(struct)} }})",
			"\t}",
			"",
			"\t/// A read-only view of the same bytes.",
			f"\tpub fn as_ref(&self) -> {name}<'_> {{",
			f"\t\t{name} {{ bytes: self.bytes"
			f"{self._argument_copies(struct)} }}",
			"\t}",
		])
		lines.extend(self._let_setters(struct))

		lines.extend(self._dirty_constants(struct))

		for entry in own_entries(struct):
			# No setter for a parameter (0050). It is the worse half of
			# the accessor: `set_n(4)` would write 4 at the offset of the
			# member the argument sizes, leave the argument itself
			# unchanged, and so corrupt the payload while the very next
			# read still used the old value -- under a name saying it had
			# set the argument. A caller changes an argument by making a
			# new view with it.
			if entry.placement.parameter:
				name = _ident(c_name(local_name(struct, entry.placement)))
				lines.extend([
					"",
					f"\t// No set_{name}(): `{entry.placement.path}` is a"
					" parameter.",
					"\t// Make a new view with the argument you want; there"
					" are no",
					"\t// bytes here to store it in.",
				])
				continue
			# Where a caller puts a computed sub-byte checksum. A byte-string
			# tag is written through its slice; a five-bit one has no slice,
			# so `compute` would hand back a value with nowhere to put it and
			# a message could be read and never assembled. It does NOT mark
			# the tag dirty: writing the tag is what discharges the
			# obligation rather than incurring it (26.374).
			if bit_addressed_tag(entry.placement) \
					and entry.placement.offset_bits is not None \
					and entry.placement.scalar is not None:
				tag_local = c_name(local_name(struct, entry.placement))
				lines.extend([
					"",
					f"\t/// Store a computed"
					f" {entry.placement.tag_codec or 'checksum'} into"
					f" `{entry.placement.name}`.",
					"\t///",
					"\t/// Writing the tag does not mark it dirty -- that is",
					f"\t/// what `{tag_local}_finalize` says it no longer"
					" is.",
					f"\tpub fn {tag_local}_store(&mut self, value:"
					f" {self._rust_type(entry.placement.scalar)}) {{",
					"\t\tsitu_rt::write_bits(self.bytes,"
					f" {entry.placement.offset_bits},"
					f" {entry.placement.size_bits},"
					f" {'false' if entry.placement.bit_order is ast.BitOrder.LSB_FIRST else 'true'},"
					" u64::from(value))",
					"\t}",
				])
			lines.extend(self._setter(struct, entry))
			# Here rather than beside the getter: erasing is a WRITE, and
			# the read-only view's `bytes` is a `&[u8]`. Putting it on the
			# mutable type is also what makes the borrow checker refuse a
			# live reader of the bytes being erased, which is a guarantee
			# the other three targets cannot offer.
			lines.extend(self._secret_erase(struct, entry))
			late = traverse.carried_arm(struct, entry.placement)
			if late is not None:
				lines.extend(self._secret_erase(struct, next(
					held for held in struct.entries
					if held.placement.path == late.path)))

		lines.extend(self._covered_nested_setters(struct))
		lines.extend(self._invariants(struct))
		lines.extend(self._scattered_transforms(struct))
		lines.extend(["}", ""])
		kept, self._uncalled[struct.name] = with_walks(lines, walks)
		return [*types, *kept]

	def _covered_nested_setters(self, struct: ResolvedStruct) -> list[str]:
		"""A covered write for a field of a *nested* struct, on the parent.

		`own_entries` drops a dotted path and a nested struct's fields have
		one, so a covered field inside one never reached the branch that marks
		the bit -- and the only way to write it was the nested type's own
		setter, which marks nothing. The map says `auth = Covered(t)` about
		that field and 14.2 says a covered write leaves `t` stale (26.35).

		The nested type keeps its plain setter, which is right: the type may
		be used where nothing covers it, and it cannot know.
		"""
		lines: list[str] = []

		for entry in struct.entries:
			placement = entry.placement
			scalar    = placement.scalar

			if "." not in local_name(struct, placement):
				continue
			if not placement.covered_by or scalar is None:
				continue
			if placement.kind != "field" or placement.array_count is not None:
				continue
			if placement.sized_by is not None:
				continue
			if entry.vector.get(Axis.MUTATE).base not in ("InPlaceFixed",
			                                             "InPlaceSlack"):
				continue
			# Not a `parameter`: it occupies no bytes and the caller
			# supplies it, so there is nothing to write. It arrives with
			# `offset_bits` 0 like anything at the start of its struct,
			# so this emitted `set_k_b` storing at the nested member's
			# base -- the first byte of the member after it (26.818 in C,
			# 26.821 here).
			if placement.parameter:
				continue
			# Nor a nested member's interior at a dynamic offset: this
			# struct emits offsets for ITS members, not for the interior
			# of one of them, so what was summed here was the parent's
			# chain. `set_k_mark` came out `advance(16, k_extent())`,
			# where 16 is the TAG's width, against an answer of `k`'s
			# offset plus `mark`'s offset inside `kid` -- and the bounds
			# check then refused every write, silently.
			if not_written_from_here(struct, self.resolved.structs,
					placement):
				continue
			# Nor an arm of a variant in a sealed region: the write landed
			# where the arm sits whatever the discriminant chose, past the
			# frame where a shorter arm was chosen. A plain arm has no
			# setter either (26.760).
			found = arm_of(struct, placement)
			if (found is not None and in_a_region(struct, found[0])) \
					or not_the_gates_to_read(struct, placement):
				continue

			# A sealed member is not written from out here: the interior is
			# behind the gate of 14.3, and this wrote it at its plaintext
			# offset from the outer view. C has demanded the gate since the
			# machinery landed; this backend's gate holds a shared slice, so
			# there is no write path through it to offer instead.
			#
			# Unless the region waived the gate, in which case there is no
			# gate for the write to go through and the outer view is the
			# only view there is -- which is what the map already says about
			# the member, and what the C backend has always emitted.
			if placement.sealed_by is not None and not placement.unverified_ok:
				lines.extend([
					"",
					f"\t// No setter for `{placement.path}`: it is sealed, so"
					" the write",
					"\t// goes through the gate (14.3) -- and `Gate` borrows the"
					" bytes",
					"\t// immutably, so this backend has no gated setter to"
					" offer.",
				])
				continue

			name  = _composed(f"set_{c_name(local_name(struct, placement))}")
			what  = ", ".join(placement.covered_by)
			rtype = self._field_type(placement, writing=True)

			# The offset may be the message's, and a field of a nested struct
			# behind a variable-length member has a *frame-relative* one --
			# measured from the nested struct rather than from these bytes.
			owner = dynamic_frame_owner(struct, placement)
			start = self._offset_expression(struct, owner or placement)
			if placement.offset_bits is None or owner is not None:
				if start is None:
					lines.extend([
						"",
						f"\t// No {name}(): this backend cannot resolve where",
						f"\t// `{placement.path}` starts.",
					])
					continue
				start = _through_the_reader(self._unparen(start))
				at: str | None = (f"{start} + {placement.offset_bytes}"
				                  if owner is not None else start)
			else:
				at = None

			# ...and the offset is the message's, so the frame is not known
			# to hold it. `write_be` indexes the slice, so this is a *panic*
			# rather than a wrong write -- which is the safe end of that
			# spectrum and is still a generated setter killing the caller's
			# process over bytes the caller did not choose.
			width = max(1, scalar.bits // BITS_PER_BYTE)
			guard = ([] if at is None else [
				f"\t\tif self.bytes.len().saturating_sub({at}) < {width} {{",
				"\t\t\treturn;",
				"\t\t}",
			])
			# A constant place inside an arm may still be past a frame that
			# chose a shorter one: nothing was written there, and the tag was
			# marked stale (26.1816).
			if at is None and placement.offset_bits is not None:
				ends = -(-(placement.offset_bits + scalar.bits) // BITS_PER_BYTE)
				if ends > struct.layout.size_bytes:
					guard = [f"\t\tif self.bytes.len() < {ends} {{",
					         "\t\t\treturn;", "\t\t}"]
			# Why the write belongs on the parent rather than somewhere else,
			# which is a different answer for the two members that get here.
			# A nested struct has a type of its own and that type's setter
			# marks nothing; a waived region's interior has no type at all,
			# so a sentence about one would be describing something absent.
			because = ([
				"\t/// marks the bit. The gate of 14.3 is waived here, so the",
				"\t/// write is an ordinary one -- and nothing has",
				"\t/// authenticated the bytes it lands in.",
			] if placement.unverified_ok else [
				"\t/// marks the bit. Its own type's setter cannot: the type may",
				"\t/// sit where nothing covers it.",
			])
			lines.extend([
				"",
				f"\t/// `{placement.path}` is under {what}, so writing it here",
				*because,
				f"\tpub fn {name}(&mut self, dirty: &mut Dirty,"
				f" value: {rtype}) {{",
				*guard,
				f"\t\t{self._store(placement, scalar, at)}",
				f"\t\tdirty.mark({self._dirty_bits(struct, placement)});",
				"\t}",
			])

		return lines

	# -- reads ---------------------------------------------------------

	def _indexed_region(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""An offset table, then the elements it reaches (section 9.3).

		The region answered `REGION` in the shared classifier and this backend
		emitted "not in the static subset yet" -- the fallthrough note, for the
		last construct no backend reached into.
		"""
		table = placement.index_table
		if table is None:
			return []

		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t// {placement.path}: this backend cannot resolve"
			        " where the region starts."]

		name    = c_name(local_name(struct, placement))
		width   = table.entry_bits // BITS_PER_BYTE
		element = self.resolved.structs.get(table.element or "")
		reader  = _reader(placement.endian)
		# 26.833: a region inside `[endian = from(marker)]` has no static
		# order, and reading an entry statically gave this backend a
		# different wire format from Python's.
		entry_read = (
			f"(if {self._marker_predicate(placement)} {{"
			f" situ_rt::read_le(self.bytes, at, {width}) }}"
			f" else {{ situ_rt::read_be(self.bytes, at, {width}) }})"
			if placement.marker is not None
			else f"situ_rt::{reader}(self.bytes, at, {width})")

		# A literal count needs no read; a field-driven one is the driver's own
		# accessor, which already lands in `usize`.
		count = self._count_expression(struct, placement)
		if count is None:
			fixed = table.count_fixed
			if fixed is None:
				return ["", f"\t// {placement.path}: this backend cannot resolve"
				        " how many entries",
				        "\t// the table holds, so nothing below could be"
				        " bounded."]
			count = str(fixed)

		lines = [
			"",
			f"\t/// `{placement.path}` is an offset table of {width}-byte"
			f" entries, then",
			"\t/// the elements it reaches. Element N is one read of entry N"
			" plus a",
			"\t/// base, whatever the elements weigh -- which is why `access`"
			" stays",
			"\t/// Random through a region whose elements need not be the same"
			" size.",
			"\t///",
			"\t/// Insertion is not an operation here: every offset after the",
			"\t/// insertion point would have to move.",
			f"\tpub fn {_composed(f'{name}_count')}(&self) -> usize {{",
			f"\t\t{count}",
			"\t}",
			"",
			"\t/// The offset held in entry `index`, as written -- measured"
			" from",
			f"\t/// {self._index_base_noun(table)}.",
			f"\tpub fn {_composed(f'{name}_offset')}(&self, index: usize)"
			f" -> Result<usize> {{",
			f"\t\tlet at = {start} + index * {width};",
			"",
			f"\t\tif index >= self.{_composed(f'{name}_count')}() {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			f"\t\tif at + {width} > self.bytes.len() {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			"",
			f"\t\tOk({entry_read} as usize)",
			"\t}",
		]
		lines.extend(self._index_element(struct, placement, table, name,
		                                 element, start))
		return lines

	def _index_base_noun(self, table: IndexTable) -> str:
		if table.base == "message":
			return "the start of the *message*"
		if table.base == "member":
			return f"the start of `{table.base_member}`"
		return "the start of this region"

	def _index_element(self, struct: ResolvedStruct, placement: Placement,
			table: IndexTable, name: str, element: ResolvedStruct | None,
			start: str) -> list[str]:
		"""`at`: the element an entry reaches, as a borrowed view over it."""
		if element is None or (not element.layout.is_fixed_size
		                       and self._no_element_extent(element)):
			held = table.element or placement.type_name
			return ["", f"\t// No `{name}_at`: one `{held}` has no extent this"
			        " backend can",
			        "\t// compute, so an entry gives a position and not a view."
			        " The offsets",
			        "\t// are still readable above."]

		inner  = _pascal(element.name)
		# A struct here borrows its own frame, so the message is handed in, as
		# to a member placed by `at` (26.1917).
		if table.base == "message":
			fields = self._child_fields(struct, placement)
			return [
				"",
				"\t/// Element `index`, whose offset is measured from",
				"\t/// the start of the *message*, which is `msg`.",
				f"\tpub fn {_composed(f'{name}_at')}<'m>(&self, msg: &'m [u8],"
				f" index: usize) -> Result<{inner}<'m>> {{",
				f"\t\tlet start = self.{_composed(f'{name}_offset')}(index)?;",
				"",
				"\t\tif start > msg.len() {",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				(f"\t\tlet size  = {inner}::SIZE;"
				 if element.layout.is_fixed_size else
				 f"\t\tlet size  = {inner} {{ bytes: &msg[start..]{fields} }}"
				 ".extent();"),
				"\t\tif size > msg.len() - start {",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				f"\t\tOk({inner} {{ bytes: &msg[start..start + size]"
				f"{fields} }})",
				"\t}",
			]

		origin = (self._index_member_base(struct, table)
		          if table.base == "member" else start)

		return [
			"",
			"\t/// Element `index`, whose offset is measured from",
			f"\t/// {self._index_base_noun(table)}.",
			f"\tpub fn {_composed(f'{name}_at')}(&self, index: usize)"
			f" -> Result<{inner}<'_>> {{",
			f"\t\tlet start = {origin} + self.{_composed(f'{name}_offset')}(index)?;",
			"",
			"\t\tif start > self.bytes.len() {",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			*self._index_element_extent(
				element, inner, self._child_fields(struct, placement)),
			"\t}",
		]

	def _index_member_base(self, struct: ResolvedStruct,
			table: IndexTable) -> str:
		found = self.resolved.find(f"{struct.name}.{table.base_member}")
		if found is None:
			return "0"
		return self._offset_expression(struct, found.placement) or "0"

	def _index_element_extent(self, element: ResolvedStruct,
			inner: str, fields: str = "") -> list[str]:
		"""Narrow to one element, measuring it first where it varies."""
		if element.layout.is_fixed_size:
			return [
				f"\t\tif start + {inner}::SIZE > self.bytes.len() {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				f"\t\tOk({inner} {{ bytes: &self.bytes[start..start"
				f" + {inner}::SIZE]{fields} }})",
			]

		return [
			"",
			"\t\t// The extent is in the element's own bytes, so it takes a"
			" view to",
			"\t\t// read and a view is what it decides. Measure over the rest"
			" of the",
			"\t\t// region, then narrow.",
			f"\t\tlet probe = {inner} {{ bytes: &self.bytes[start..]{fields} }};",
			"\t\tlet size  = probe.extent();",
			"\t\tif start + size > self.bytes.len() {",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			f"\t\tOk({inner} {{ bytes: &self.bytes[start..start + size]{fields} }})",
		]

	def _tlv_region(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A run of tag-length-value items, walked as the schema describes them.

		The region answered `REGION` in the shared classifier and this backend
		emitted "not in the static subset yet", which reads as a missing
		feature rather than the fallthrough it was.

		The accessors return the item rather than filling one out: a cursor is
		a value here, and an out-parameter would be C's shape wearing Rust's
		syntax.
		"""
		grammar = placement.tlv_grammar
		if grammar is None or not grammar.walkable:
			return ["", f"\t// No accessors for {placement.path}: the region"
			        " says how its items are",
			        "\t// tagged and not how long their values are, so a walk"
			        " has nowhere to",
			        "\t// put the second item."]

		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t// {placement.path}: this backend cannot resolve"
			        " where the region starts."]

		name = c_name(local_name(struct, placement))
		item = _pascal_part(struct.name) + _pascal_part(name) + "Item"

		lines = list(self._tlv_read(struct, placement, grammar, item, name))
		lines.extend(self._tlv_cursor(grammar, item, name, start,
		                              tlv_admitted_tags(placement),
		                              tlv_single_tags(placement),
		                              placement.tlv_ordered,
		                              tlv_typed_tags(self.schema, placement,
		                                             self.resolved.structs)))
		lines.extend(self._tlv_by_name(grammar, item, name))
		lines.extend(self._tlv_typed(placement, grammar, item, name))
		lines.extend(self._tlv_write(struct, placement, grammar, name))
		return lines

	def _tlv_write(self, struct: ResolvedStruct, placement: Placement,
			grammar: TlvGrammar, name: str) -> list[str]:
		"""One item, written from its parts into the caller's buffer.

		C's `_write`, whose copy carries the reasoning: the tag's encoder is
		derived from `tag_decode` and held to the reader's own expressions.
		Into a slice and returning the length, because this backend does not
		allocate (invariant 4).
		"""
		tag_varint = self._tlv_tag_varint(placement)
		refused = tlv_write.writer_refusal(placement, grammar, tag_varint)
		if refused is not None:
			return ["", f"\t// No `{name}_write`: {refused}."]

		width = tlv_write.tag_bits(placement, tag_varint)
		found, _ = tlv_write.components(grammar, width)
		simple = not grammar.tag_decode
		handed = {one.name for one in found}
		params = ("tag: u64" if simple else
		          ", ".join(f"{_part_argument(one.name)}: u32" for one in found))
		lines = [
			"",
			f"\t/// Write one item of `{placement.path}` at the start of",
			"\t/// `out`: the tag composed from its parts, the value's extent",
			"\t/// where its rule writes one, and the value; the item's length.",
			"\t/// `Error::Bounds` where `out` cannot hold it,",
			"\t/// `Error::Constraint` where a part does not fit its bits or the",
			"\t/// value is not one its rule accepts. Parts carried from item to",
			"\t/// item are the caller's to compute.",
			f"\tpub fn {name}_write(out: &mut [u8], {params}, value: &[u8])"
			" -> Result<usize> {",
		]
		# An extended part (26.1262), as C's writer puts one.
		plans = tlv_write.extensions(grammar, found, width)
		inner = {one.name: _part_argument(one.name) for one in found}
		for plan in plans:
			value = _part_argument(plan.part)
			inner[plan.part] = f"tag_{plan.part}"
			reserved = [f"{value} >= {plan.direct}"] + [
				f"{value} == {label}" for label in plan.labels]
			arms = []
			for index, (label, wide, bias) in enumerate(plan.cases):
				arms.append(
					f"{'if' if index == 0 else 'else if'} u64::from({value})"
					f" >= {bias} && u64::from({value}) - {bias} <="
					f" {(1 << 8 * wide) - 1} {{ ({label}, u64::from({value})"
					f" - {bias}, {wide}) }}")
			lines += [
				f"\t\tlet (tag_{plan.part}, ext_{plan.part}, wide_{plan.part}):"
				" (u32, u64, usize) =",
				f"\t\t\tif {' || '.join(reserved)} {{",
				*[f"\t\t\t\t{arm}" for arm in arms],
				"\t\t\t\telse { return Err(Error::Constraint); }",
				f"\t\t\t}} else {{ ({value}, 0, 0) }};",
			]
		if not simple:
			composed = " | ".join(
				f"(({inner[one.name]} as u64) << {one.shift})" if one.shift
				else f"({inner[one.name]} as u64)" for one in found)
			if len(found) == 1 and not found[0].shift:
				# One part, the tag whole: parentheses around the whole
				# assigned value are `unused_parens` under `-D warnings`.
				composed = f"{inner[found[0].name]} as u64"
			lines.append(f"\t\tlet tag: u64 = {composed};")
		if width < 64:
			lines += [f"\t\tif tag > {(1 << width) - 1} {{",
			          "\t\t\treturn Err(Error::Constraint);", "\t\t}"]
		back = [f"({part.source}) as u32 != {inner[part.name]}"
		        for part in grammar.tag_decode if part.name in handed]
		if back:
			lines += [f"\t\tif {' || '.join(back)} {{",
			          "\t\t\treturn Err(Error::Constraint);", "\t\t}"]
		wanted = set()
		if grammar.selector is not None:
			wanted.add(grammar.selector)
		for rule in grammar.rules:
			if rule.kind == "computed" and rule.source is not None:
				wanted |= {part.name for part in grammar.tag_decode
				           if re.search(rf"\b{re.escape(part.name)}\b",
				                        rule.source)}
		lines += [f"\t\tlet {_part_argument(part.name)} = ({part.source}) as u32;"
		          for part in grammar.tag_decode
		          if part.name in wanted and part.name not in handed]

		# `at` moves past the tag only where a length follows it; `mut`
		# regardless is an unused-mut warning under `-D warnings`.
		moves = (grammar.selector is None or bool(plans)
		         or any(rule.kind == "prefixed" for rule in grammar.rules))
		binding = "let mut at" if moves else "let at"
		if placement.tlv_tag_bits is not None:
			wide = (width + 7) // BITS_PER_BYTE
			short = "out.is_empty()" if wide == 1 else f"out.len() < {wide}"
			lines += [f"\t\tif {short} {{",
			          "\t\t\treturn Err(Error::Bounds);", "\t\t}",
			          f"\t\tsitu_rt::{_writer(placement.endian)}(out, 0,"
			          f" {wide}, tag);",
			          f"\t\t{binding} = {wide};"]
		else:
			tail = varint_put_tail(tag_varint) if tag_varint else ""
			lines += [f"\t\t{binding} = situ_rt::{varint_stem(tag_varint)}_put("
			          f"&mut out[..], tag{tail});",
			          "\t\tif at == 0 {",
			          "\t\t\treturn Err(Error::Bounds);", "\t\t}"]
		little = placement.endian is ast.Endian.LITTLE
		for plan in plans:
			part = plan.part
			lines += [
				f"\t\tif situ_rt::remaining(out.len(), at) < wide_{part} {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				f"\t\tfor (i, slot) in out[at..at + wide_{part}].iter_mut()"
				".enumerate() {",
				f"\t\t\t*slot = (ext_{part} >> (8 * "
				+ ("i" if little else f"(wide_{part} - 1 - i)") + ")) as u8;",
				"\t\t}",
				f"\t\tat += wide_{part};",
			]
		if grammar.selector is None:
			lines += self._tlv_put_length(grammar.length_type or "u8", "\t\t",
			                              placement)
		else:
			lines.append(f"\t\tmatch {_part_argument(grammar.selector)} {{")
			for rule in grammar.rules:
				if rule.label is None:
					continue
				lines.append(f"\t\t\t{rule.label} => {{")
				lines += self._tlv_put_rule(struct, grammar, rule, tag_varint,
				                            placement)
				lines.append("\t\t\t}")
			default = next((rule for rule in grammar.rules
			                if rule.label is None), None)
			lines.append("\t\t\t_ => {")
			if default is None:
				lines.append("\t\t\t\treturn Err(Error::Constraint);")
			else:
				lines += self._tlv_put_rule(struct, grammar, default,
				                            tag_varint, placement)
			lines += ["\t\t\t}", "\t\t}"]
		lines += [
			"\t\tif value.len() > situ_rt::remaining(out.len(), at) {",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			"\t\tout[at..at + value.len()].copy_from_slice(value);",
			"\t\tOk(at + value.len())",
			"\t}",
		]
		for item, values in tlv_write.named(grammar, found):
			args = ", ".join(str(value) for value in values)
			lines += [
				"",
				f"\t/// Write one `{item}` item: `{name}_write` with the parts",
				"\t/// the schema's `known` entry states.",
				f"\tpub fn {name}_write_{c_name(item)}(out: &mut [u8],"
				" value: &[u8]) -> Result<usize> {",
				f"\t\tSelf::{name}_write(out, {args}, value)",
				"\t}",
			]
		lines += self._tlv_put_typed(placement, name)
		return lines

	def _tlv_put_typed(self, placement: Placement, name: str) -> list[str]:
		"""C's `_tlv_put_typed`: a `known` item written from its value."""
		tag_varint = self._tlv_tag_varint(placement)
		lines: list[str] = []
		for one in tlv_write.typed(placement, self.schema,
		                           self.resolved.structs, tag_varint):
			held   = one.held
			known  = held.known
			called = f"{name}_put_{c_name(known.name)}"
			rtype  = (_pascal(held.enum) if held.enum is not None
			          else self._typed_rtype(held))
			if not held.run:
				lines += [
					"",
					f"\t/// Write one `{known.name}` item holding `value`, one",
					f"\t/// `{known.type_name}`: `Error::Constraint` where the"
					" type",
					"\t/// has no spelling for it.",
					f"\tpub fn {called}(out: &mut [u8], value: {rtype})"
					" -> Result<usize> {",
					*self._typed_put(held, placement),
					f"\t\tSelf::{name}_write_{c_name(known.name)}(out,"
					" &situ_held[..situ_used])",
					"\t}",
				]
				continue
			bits = tlv_write.tag_bits(placement, tag_varint)
			wide = (bits + 7) // BITS_PER_BYTE
			lines += [
				"",
				f"\t/// Write one `{known.name}` item holding `values`, one"
				" after",
				"\t/// another.",
				f"\tpub fn {called}(out: &mut [u8], values: &[{rtype}])"
				" -> Result<usize> {",
				*([f"\t\tlet value_len = values.len() * {held.width};"]
				  if held.element == "scalar" else [
				   "\t\tlet mut value_len = 0usize;",
				   "\t\tfor &value in values {",
				   *("\t" + line for line in self._typed_put(held, placement)),
				   "\t\t\tvalue_len += situ_held[..situ_used].len();",
				   "\t\t}"]),
				*([f"\t\tif out.len() < {wide} {{",
				   "\t\t\treturn Err(Error::Bounds);", "\t\t}",
				   f"\t\tsitu_rt::{_writer(placement.endian)}(out, 0,"
				   f" {wide}, {one.tag});",
				   f"\t\tlet mut at = {wide};"]
				  if placement.tlv_tag_bits is not None else
				  [f"\t\tlet mut at = situ_rt::{varint_stem(tag_varint)}_put("
				   f"&mut out[..], {one.tag}"
				   f"{varint_put_tail(tag_varint) if tag_varint else ''});",
				   "\t\tif at == 0 {",
				   "\t\t\treturn Err(Error::Bounds);", "\t\t}"]),
				*(line.replace("value.len()", "value_len") for line in
				  self._tlv_put_length(one.length_type, "\t\t", placement)),
				"\t\tif value_len > situ_rt::remaining(out.len(), at) {",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				"\t\tfor &value in values {",
				*("\t" + line for line in self._typed_put(held, placement)),
				"\t\t\tout[at..at + situ_used]"
				".copy_from_slice(&situ_held[..situ_used]);",
				"\t\t\tat += situ_used;",
				"\t\t}",
				"\t\tOk(at)",
				"\t}",
			]
		return lines

	def _typed_put(self, held: TypedRead, placement: Placement) -> list[str]:
		"""`value` spelled in `situ_held`, `situ_used` bytes of it."""
		refuse = ["\t\t\treturn Err(Error::Constraint);", "\t\t}"]
		if held.element == "varint":
			assert held.varint is not None
			if held.varint.transform is ast.VarintTransform.ZIGZAG:
				raw = "situ_rt::zigzag_encode(value)"
			elif held.scalar is None or held.scalar.bits == 64 \
					and not held.scalar.signed and held.enum is None:
				raw = "value"
			elif held.enum is not None:
				raw = f"value as {self._rust_type(held.scalar)} as u64"
			else:
				raw = "value as u64"
			return [
				"\t\tlet mut situ_held = [0u8; 16];",
				f"\t\tlet situ_raw: u64 = {raw};",
				*([f"\t\tif situ_raw > {(1 << held.varint.max_bits) - 1} {{",
				   *refuse] if held.varint.max_bits < 64 else []),
				f"\t\tlet situ_used = situ_rt::{varint_stem(held.varint)}_put("
				f"&mut situ_held, situ_raw{varint_put_tail(held.varint)});",
				"\t\tif situ_used == 0 {", *refuse,
			]
		assert held.scalar is not None
		stored = self._store(tlv_read.element_placement(placement, held),
		                     held.scalar, "0")
		if held.element == "number":
			# Its bytes at full width, and the zeros ahead left out.
			raw = (f"value as {self._rust_type(held.scalar)} as u64"
			       if held.enum is not None else "u64::from(value)"
			       if held.scalar.bits < 64 else "value")
			return [
				f"\t\tlet mut situ_held = [0u8; {held.width}];",
				f"\t\tlet situ_raw: u64 = {raw};",
				"\t\tlet situ_used = (71 - situ_raw.leading_zeros() as usize)"
				" / 8;",
				f"\t\tsitu_rt::{_writer(placement.endian)}(&mut situ_held, 0,"
				" situ_used, situ_raw);",
			]
		return [
			f"\t\tlet mut situ_held = [0u8; {held.width}];",
			f"\t\tlet situ_used = {held.width};",
			f"\t\t{stored.replace('self.bytes', '&mut situ_held')}",
		]

	def _tlv_put_length(self, length_type: str, indent: str,
			placement: Placement) -> list[str]:
		"""`prefixed(T)`: the value's length in T, ahead of it."""
		declared = next((decl for decl in self.schema.varints()
		                 if decl.name == length_type), None)
		if declared is not None:
			bound = ([f"{indent}if value.len() as u64 >"
			          f" {(1 << declared.max_bits) - 1} {{",
			          f"{indent}\treturn Err(Error::Constraint);",
			          f"{indent}}}"] if declared.max_bits < 32 else [])
			return [
				*bound,
				f"{indent}let used = situ_rt::{varint_stem(declared)}_put("
				f"&mut out[at..], value.len() as u64"
				f"{varint_put_tail(declared)});",
				f"{indent}if used == 0 {{",
				f"{indent}\treturn Err(Error::Bounds);",
				f"{indent}}}",
				f"{indent}at += used;",
			]
		scalar = lookup(length_type)
		width  = (scalar.bits + 7) // 8 if scalar is not None else 1
		bound  = ([f"{indent}if value.len() > {(1 << (8 * width)) - 1} {{",
		           f"{indent}\treturn Err(Error::Constraint);",
		           f"{indent}}}"] if width < 4 else [])
		return [
			*bound,
			f"{indent}if situ_rt::remaining(out.len(), at) < {width} {{",
			f"{indent}\treturn Err(Error::Bounds);",
			f"{indent}}}",
			f"{indent}situ_rt::{_writer(placement.endian)}(out, at, {width},"
			" value.len() as u64);",
			f"{indent}at += {width};",
		]

	def _tlv_put_rule(self, struct: ResolvedStruct, grammar: TlvGrammar,
			rule: ValueRule, tag_varint: ast.VarintDecl | None,
			placement: Placement) -> list[str]:
		"""One arm of the writer's dispatch: the value held to its rule."""
		refuse = ["\t\t\t\t\treturn Err(Error::Constraint);", "\t\t\t\t}"]
		if rule.kind == "fixed":
			return [f"\t\t\t\tif value.len() != {rule.size} {{", *refuse]
		if rule.kind == "computed":
			assert rule.source is not None
			rendered = self._over_fields(
				struct, rule.source, "self", cast="i64", bounded=True,
				extra = {part.name: _part_argument(part.name)
				         for part in grammar.tag_decode})
			return [f"\t\t\t\tif situ_rt::nonneg({rendered}) as usize"
			        " != value.len() {", *refuse]
		if rule.kind == "self_delimiting":
			return [
				f"\t\t\t\tif situ_rt::{varint_stem(tag_varint)}_get(value, 0,"
				f" {varint_limits(tag_varint)}).map(|(_, used)| used)"
				" != Some(value.len()) || value.is_empty() {",
				*refuse,
			]
		if rule.kind == "error":
			return ["\t\t\t\treturn Err(Error::Constraint);"]
		return self._tlv_put_length(rule.length_type or "u8", "\t\t\t\t",
		                            placement)

	def _tlv_item_type(self, struct: ResolvedStruct, placement: Placement,
			grammar: TlvGrammar) -> list[str]:
		"""The item struct, at module scope: Rust has no nested types.

		Emitted beside the struct's own types rather than inside the `impl`,
		which is where the rest of this backend puts a type it needs.
		"""
		name  = c_name(local_name(struct, placement))
		item  = _pascal_part(struct.name) + _pascal_part(name) + "Item"
		parts = [f"\tpub {_ident(part.name)}: u32,\t// {part.source}"
		         for part in grammar.tag_decode]
		parts += [f"\tpub {_ident(part.name)}: u32,"
		          f"\t// carried: {part.source}"
		          for part in grammar.tag_running]

		return [
			"",
			f"/// One item of `{placement.path}`, and where the next one starts.",
			"///",
			"/// The decoded parts are named by the schema; a backend inventing",
			"/// its own would be describing protobuf rather than this region.",
			"#[derive(Clone, Copy, Debug, Default)]",
			f"pub struct {item} {{",
			"\tpub at: usize,",
			"\tpub next: usize,",
			"\tpub tag: u64,",
			*parts,
			"\tpub value_at: usize,",
			"\tpub value_len: usize,",
			"}",
		]

	def _tlv_tag_varint(self, placement: Placement) -> ast.VarintDecl | None:
		return next((decl for decl in self.schema.varints()
		             if decl.name == placement.tlv_tag_varint), None)

	def _tlv_tag_read(self, placement: Placement, tag_varint: ast.VarintDecl | None) -> list[str]:
		"""The tag, read as the type the schema named (26.664).

		A declared varint by its own encoding; a scalar as that scalar, in
		the region's byte order. C's copy carries the reasoning.
		"""
		bits = placement.tlv_tag_bits
		if bits is None:
			return [
				f"\t\tlet (tag, used) = situ_rt::{varint_stem(tag_varint)}_get("
				f"self.bytes, at, {varint_limits(tag_varint)})",
				"\t\t\t.ok_or(Error::Bounds)?;",
				*self._tlv_spelled(tag_varint, "tag", "\t\t"),
			]

		width  = (bits + 7) // 8
		reader = _reader(placement.endian)
		if placement.marker is not None:
			# 26.833, as in the field reads: no static answer here.
			#
			# **No parentheses.** This is the whole assigned value of a
			# `let`, where `unused_parens` is an error under the gate's
			# `-D warnings` -- which a hand-compile with `-A warnings` does
			# not show. The sibling sites keep theirs because an `as` cast
			# needs them around an `if` expression.
			predicate = self._marker_predicate(placement)
			read = (f"if {predicate} {{"
			        f" situ_rt::read_le(self.bytes, at, {width}) }}"
			        f" else {{ situ_rt::read_be(self.bytes, at, {width}) }}")
		else:
			read = f"situ_rt::{reader}(self.bytes, at, {width})"
		return [
			f"\t\tif situ_rt::remaining(self.bytes.len(), at) < {width} {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			f"\t\tlet tag = {read};",
			f"\t\tlet used = {width};",
		]

	def _tlv_carried(self, struct: ResolvedStruct, grammar: TlvGrammar,
			part: TagPart) -> str:
		"""One carried value, over `previous` and this item's own parts.

		Bounded leaves, signed arithmetic, one clamp (14.2b), matching the
		other three: a sum over a region's worth of deltas is where a
		32-bit accumulator would wrap.
		"""
		leaves = {one.name: _part_value(grammar, one)
		          for one in grammar.tag_decode}
		leaves["previous"] = f"{_composed(part.name)}_in"
		return "situ_rt::nonneg(" + self._over_fields(
			struct, part.source, "self", cast="i64", bounded=True,
			extra=leaves) + ")"

	def _tlv_extensions(self, grammar: TlvGrammar,
			placement: Placement) -> list[str]:
		"""The parts as locals, those `tag_extend` names read on from after
		the tag; `ext` is how many bytes that took (C's copy, 26.1262).
		Nothing where a region has no extension, whose parts stay
		expressions over the tag."""
		if not grammar.extend:
			return []
		extended = {part for part, _ in grammar.extend}
		wide_parts = tlv_wide_parts(grammar, self._tlv_tag_varint(placement),
		                            placement.tlv_tag_bits)
		lines = [f"\t\tlet {'mut ' if part.name in extended else ''}"
		         f"part_{part.name} = ({part.source})"
		         f"{'.min(0xFFFF_FFFF)' if part.name in wide_parts else ''}"
		         f" as u32;"
		         for part in grammar.tag_decode]
		lines.append("\t\tlet mut ext = 0usize;")
		reader = _reader(placement.endian)
		for part, cases in grammar.extend:
			for index, (label, wide, bias) in enumerate(cases):
				lines += [
					f"\t\t{'if' if index == 0 else '} else if'} part_{part} == {label} {{",
					f"\t\t\tif situ_rt::remaining(self.bytes.len(), at + used + ext)"
					f" < {wide} {{",
					"\t\t\t\treturn Err(Error::Bounds);",
					"\t\t\t}",
					f"\t\t\tpart_{part} = situ_rt::{reader}(self.bytes,"
					f" at + used + ext, {wide})"
					f"{f'.min(0x{0xFFFFFFFF - bias:X})' if wide >= 4 else ''}"
					f" as u32 + {bias};",
					f"\t\t\text += {wide};",
				]
			if cases:
				lines.append("\t\t}")
		return lines

	def _tlv_read(self, struct: ResolvedStruct, placement: Placement,
			grammar: TlvGrammar, item: str, name: str) -> list[str]:
		"""Read the item at `at`: its tag, its parts, and where its value ends."""
		tag_varint = self._tlv_tag_varint(placement)
		# A part past the 32 bits an item has for it is the largest of them,
		# which is no field `known` names (26.1955).
		wide    = tlv_wide_parts(grammar, tag_varint, placement.tlv_tag_bits)
		decoded = [f"\t\t\t{_ident(part.name)}: {_part_value(grammar, part)}"
		           f"{'' if grammar.extend or part.name not in wide else '.min(0xFFFF_FFFF)'}"
		           f"{'' if grammar.extend else ' as u32'},"
		           for part in grammar.tag_decode]
		carried = "".join(f", {_composed(part.name)}_in: u32"
		                  for part in grammar.tag_running)
		decoded += [f"\t\t\t{_ident(part.name)}: "
		            f"{self._tlv_carried(struct, grammar, part)} as u32,"
		            for part in grammar.tag_running]

		# `at` only moves a second time where a length prefix sits between the
		# tag and the value. Declaring it `mut` regardless is an unused-mut
		# warning, and this backend builds under `-D warnings`.
		moves = (grammar.selector is None
		         or any(rule.kind == "prefixed" for rule in grammar.rules))
		binding = "let mut at" if moves else "let at"

		lines = [
			"",
			f"\t/// Read the item at `at`. `Error::Bounds` where the region",
			"\t/// ends or an item runs past it; `Error::Constraint` for a wire",
			"\t/// type this schema does not describe.",
			f"\tpub fn {name}_read(&self, at: usize{carried})"
			f" -> Result<{item}> {{",
			"\t\tif at >= self.bytes.len() {",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			"",
			*self._tlv_tag_read(placement, tag_varint),
			# The tag `end` names closes the region (26.1261).
			*([f"\t\tif tag == {grammar.end} {{",
			   "\t\t\treturn Err(Error::Bounds);",
			   "\t\t}"] if grammar.end is not None else []),
			*self._tlv_extensions(grammar, placement),
			"\t\tlet start = at;",
			f"\t\t{binding} = at + used{' + ext' if grammar.extend else ''};",
			"\t\tlet size;",
			"",
		]

		lines.extend(self._tlv_value_extent(struct, grammar, tag_varint,
		                                    placement))
		lines.extend([
			"",
			"\t\tif size > situ_rt::remaining(self.bytes.len(), at) {",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			"",
			f"\t\tOk({item} {{",
			"\t\t\tat: start,",
			*decoded,
			"\t\t\ttag,",
			"\t\t\tvalue_at: at,",
			"\t\t\tvalue_len: size,",
			"\t\t\tnext: at + size,",
			"\t\t})",
			"\t}",
		])
		if grammar.end is not None:
			reading = [line.replace("return Err(Error::Bounds);", "return 0;")
			                .replace(".ok_or(Error::Bounds)?;",
			                         ".unwrap_or((0, 0));")
			           for line in self._tlv_tag_read(placement, tag_varint)]
			lines += [
				"",
				f"\t/// The length of `{placement.name}`'s end tag at `at`, or 0",
				"\t/// where the bytes there are not it.",
				f"\tpub fn {name}_end_len(&self, at: usize) -> usize {{",
				*reading,
				f"\t\tif tag == {grammar.end} {{ used }} else {{ 0 }}",
				"\t}",
			]
		return lines

	def _tlv_value_extent(self, struct: ResolvedStruct, grammar: TlvGrammar,
			tag_varint: ast.VarintDecl | None, placement: Placement) -> list[str]:
		"""Where the value ends, dispatched as the schema dispatches it."""
		if grammar.selector is None:
			return self._tlv_prefixed_size(grammar.length_type or "u8",
			                               "\t\t", placement)

		selector = next((part for part in grammar.tag_decode
		                 if part.name == grammar.selector), None)
		chosen = _part_value(grammar, selector) if selector else "(tag)"
		lines  = [f"\t\tmatch {chosen} as u32 {{"]
		for rule in grammar.rules:
			if rule.label is None:
				continue
			lines.append(f"\t\t\t{rule.label} => {{")
			lines.extend(self._tlv_one_rule(struct, grammar, rule, tag_varint,
			                                placement))
			lines.append("\t\t\t}")

		default = next((rule for rule in grammar.rules if rule.label is None),
		               None)
		lines.append("\t\t\t_ => {")
		if default is None or default.kind == "error":
			lines.extend([
				"\t\t\t\t// `default: error`: a wire type this schema does not",
				"\t\t\t\t// describe, so where the value ends is not knowable.",
				"\t\t\t\treturn Err(Error::Constraint);",
			])
		else:
			lines.extend(self._tlv_one_rule(struct, grammar, default,
			                                tag_varint, placement))
		lines.extend(["\t\t\t}", "\t\t}"])
		return lines

	def _tlv_one_rule(self, struct: ResolvedStruct, grammar: TlvGrammar,
			rule: ValueRule, tag_varint: ast.VarintDecl | None,
			placement: Placement) -> list[str]:
		if rule.kind == "fixed":
			return [f"\t\t\t\tsize = {rule.size};"]

		if rule.kind == "computed":
			# The tag's own parts are the leaves, recomputed here as the
			# dispatch above recomputes the selector. Bounded leaves, signed
			# arithmetic, one clamp (14.2b): a part is whatever the tag said.
			assert rule.source is not None
			rendered = self._over_fields(
				struct, rule.source, "self", cast="i64", bounded=True,
				extra = {part.name: _part_value(grammar, part)
				         for part in grammar.tag_decode})
			return [f"\t\t\t\tsize = situ_rt::nonneg({rendered}) as usize;"]
		if rule.kind == "error":
			return ["\t\t\t\treturn Err(Error::Constraint);"]
		if rule.kind == "self_delimiting":
			# The value carries its own extent, so reading it is measuring it.
			minimal = tag_varint is not None and tag_varint.minimal
			return [
				f"\t\t\t\tlet ({'carried' if minimal else '_'}, used) ="
				f" situ_rt::{varint_stem(tag_varint)}_get("
				f"self.bytes, at, {varint_limits(tag_varint)})",
				"\t\t\t\t\t.ok_or(Error::Bounds)?;",
				*self._tlv_spelled(tag_varint, "carried", "\t\t\t\t"),
				"\t\t\t\tsize = used;",
			]
		return self._tlv_prefixed_size(rule.length_type or "u8", "\t\t\t\t",
		                               placement)

	@staticmethod
	def _tlv_spelled(declared: "ast.VarintDecl | None", held: str,
			indent: str) -> list[str]:
		"""A `minimal` tag or length in its one spelling (26.1572): `30 81 01
		05` is no DER, whose schema says `minimal`, and every reader took
		it for `30 01 05`. Asked once the bytes it counts are there."""
		if declared is None or not declared.minimal:
			return []
		return [
			f"{indent}if used != situ_rt::{varint_stem(declared)}_len("
			f"{varint_measure(declared, held)}) {{",
			f"{indent}\treturn Err(Error::Constraint);",
			f"{indent}}}",
		]

	def _tlv_prefixed_size(self, length_type: str, indent: str,
			placement: Placement) -> list[str]:
		"""`prefixed(T)`: a length in T, then that many bytes."""
		declared = next((decl for decl in self.schema.varints()
		                 if decl.name == length_type), None)

		if declared is not None:
			return [
				f"{indent}let (length, used) = situ_rt::{varint_stem(declared)}_get("
				f"self.bytes, at, {varint_limits(declared)})",
				f"{indent}\t.ok_or(Error::Bounds)?;",
				f"{indent}at += used;",
				f"{indent}if length > (self.bytes.len() - at) as u64 {{",
				f"{indent}\treturn Err(Error::Bounds);",
				f"{indent}}}",
				*self._tlv_spelled(declared, "length", indent),
				f"{indent}size = length as usize;",
			]

		scalar = lookup(length_type)
		width  = (scalar.bits + 7) // 8 if scalar is not None else 1
		reader = _reader(placement.endian)
		# 26.833: the length prefix is in the region's order, which may be
		# in the data.
		size_read = (
			f"(if {self._marker_predicate(placement)} {{"
			f" situ_rt::read_le(self.bytes, at, {width}) }}"
			f" else {{ situ_rt::read_be(self.bytes, at, {width}) }})"
			if placement.marker is not None
			else f"situ_rt::{reader}(self.bytes, at, {width})")
		return [
			f"{indent}if situ_rt::remaining(self.bytes.len(), at) < {width} {{",
			f"{indent}\treturn Err(Error::Bounds);",
			f"{indent}}}",
			f"{indent}size = {size_read}"
			f" as usize;",
			f"{indent}at += {width};",
		]

	def _tlv_cursor(self, grammar: TlvGrammar, item: str, name: str,
			start: str, admitted: tuple[int, ...] | None = None,
			single: tuple[int, ...] = (), ordered: bool = False,
			typed: tuple[TypedTag, ...] = ()) -> list[str]:
		"""`first`, `next`, `count`, and the value's bytes."""
		deep = any(one.bound is not None for one in typed)
		# The tag `find` matches on, decision 0023's part or the raw tag,
		# held against every tag `known` names (26.738).
		keyed   = (f"item.{_ident(grammar.identity)}" if grammar.identity
		           else "item.tag")
		unknown = " && ".join(f"{keyed} != {tag}" for tag in admitted or ())
		seeds  = "".join(", 0" for _ in grammar.tag_running)
		onward = "".join(f", item.{_ident(part.name)}"
		                 for part in grammar.tag_running)
		return [
			"",
			"\t/// The first item, or `Error::Bounds` if the region is empty.",
			*(["\t///",
			   "\t/// The carried values start at zero, which is what makes"
			   " the first",
			   "\t/// item's own delta its first number."]
			  if grammar.tag_running else []),
			f"\tpub fn {name}_first(&self) -> Result<{item}> {{",
			f"\t\tself.{name}_read({start}{seeds})",
			"\t}",
			"",
			"\t/// The item after this one.",
			f"\tpub fn {name}_next(&self, item: &{item}) -> Result<{item}> {{",
			f"\t\tself.{name}_read(item.next{onward})",
			"\t}",
			"",
			"\t/// This item's value. A slice rather than an offset pair, which",
			"\t/// is the borrow the other three backends cannot express.",
			f"\tpub fn {name}_value(&self, item: &{item}) -> &[u8] {{",
			"\t\t&self.bytes[item.value_at..item.value_at + item.value_len]",
			"\t}",
			"",
			"\t/// How many items are present. A walk: nothing in the region",
			"\t/// records a count.",
			f"\tpub fn {name}_count(&self) -> usize {{",
			"\t\tlet mut n = 0usize;",
			f"\t\tlet mut held = self.{name}_first();",
			"",
			"\t\twhile let Ok(item) = held {",
			"\t\t\tn += 1;",
			f"\t\t\theld = self.{name}_next(&item);",
			"\t\t}",
			"\t\tn",
			"\t}",
			"",
			# What `check` asks and the count cannot say: the walk stops at
			# the first item it cannot read, so a cut item and a `default:
			# error` arm both read as the region ending there (26.737).
			"\t/// Whether the items fill the region exactly: `Ok` where the",
			"\t/// walk ends at the region's end, and otherwise the error that",
			"\t/// stopped it -- `Bounds` for an item the frame cuts short,",
			"\t/// `Constraint` for one the schema says is an error"
			+ (", or" if admitted or single or ordered else "."),
			*(["\t/// for a tag outside `known`, which `unknown = error`"
			   + (" refuses, or" if single or ordered else " refuses.")]
			  if admitted else []),
			*(["\t/// for a second item with a tag `duplicate_tags = error`"
			   + (" admits once, or" if ordered else " admits once.")]
			  if single else []),
			*(["\t/// for an item out of `ordering = ascending` order."]
			  if ordered else []),
			f"\tpub fn {name}_whole(&self) -> Result<()> {{",
			*([f"\t\tself.{name}_whole_within(0)", "\t}", "",
			   f"\tfn {name}_whole_within(&self, situ_deep: u32)"
			   " -> Result<()> {"] if deep else []),
			f"\t\tlet mut end  = {start};",
			f"\t\tlet mut held = self.{name}_first();",
			*[f"\t\tlet mut seen_{tag} = 0u32;" for tag in single],
			*(["\t\tlet mut last: u64 = 0;"] if ordered else []),
			"",
			"\t\tloop {",
			"\t\t\tmatch held {",
			"\t\t\t\tOk(item) => {",
			*([f"\t\t\t\t\tif {unknown} {{",
			   "\t\t\t\t\t\treturn Err(Error::Constraint);",
			   "\t\t\t\t\t}"] if admitted else []),
			*[line for tag in single for line in (
				f"\t\t\t\t\tif {keyed} == {tag} {{",
				f"\t\t\t\t\t\tseen_{tag} += 1;",
				f"\t\t\t\t\t\tif seen_{tag} > 1 {{",
				"\t\t\t\t\t\t\treturn Err(Error::Constraint);",
				"\t\t\t\t\t\t}",
				"\t\t\t\t\t}")],
			*([f"\t\t\t\t\tif u64::from({keyed}) < last {{",
			   "\t\t\t\t\t\treturn Err(Error::Constraint);",
			   "\t\t\t\t\t}",
			   f"\t\t\t\t\tlast = u64::from({keyed});"] if ordered else []),
			*[line for one in typed for line in _typed_check(one, keyed, grammar.selector)],
			"\t\t\t\t\tend  = item.next;",
			f"\t\t\t\t\theld = self.{name}_next(&item);",
			"\t\t\t\t}",
			"\t\t\t\tErr(_) if end >= self.bytes.len() => return Ok(()),",
			*([f"\t\t\t\tErr(_) if self.{name}_end_len(end) != 0 =>"
			   " return Ok(()),"] if grammar.end is not None else []),
			"\t\t\t\tErr(e) => return Err(e),",
			"\t\t\t}",
			"\t\t}",
			"\t}",
			*([
			"",
			f"\t/// How many bytes `{name}` occupies, its end tag included:",
			"\t/// what places a member after it (26.1261).",
			f"\tpub fn {name}_len(&self) -> usize {{",
			f"\t\tlet begin = {start};",
			"\t\tlet mut end = begin;",
			f"\t\tlet mut held = self.{name}_first();",
			"\t\twhile let Ok(item) = held {",
			"\t\t\tend  = item.next;",
			f"\t\t\theld = self.{name}_next(&item);",
			"\t\t}",
			"\t\tif begin > self.bytes.len() {",
			"\t\t\treturn 0;",
			"\t\t}",
			f"\t\tlet marker = self.{name}_end_len(end);",
			"\t\tif end < self.bytes.len() && marker != 0 {",
			"\t\t\treturn end + marker - begin;",
			"\t\t}",
			"\t\tsitu_rt::remaining(self.bytes.len(), begin)",
			"\t}",
			] if grammar.end is not None else []),
		]

	def _tlv_by_name(self, grammar: TlvGrammar, item: str,
			name: str) -> list[str]:
		"""`find`, and one accessor per tag the schema names."""
		if not grammar.known:
			return []

		keyed = (f"item.{_ident(grammar.identity)}" if grammar.identity
		         else "item.tag as u32")
		named = (f"the part `{grammar.identity}` decodes to" if grammar.identity
		         else "the raw tag")

		lines = [
			"",
			f"\t/// The first item whose tag is `tag`, matched against {named}",
			"\t/// (decision 0023). O(n): the region is walked from the start,",
			"\t/// which is what `access = Sequential` costs.",
			f"\tpub fn {name}_find(&self, tag: u32) -> Result<{item}> {{",
			f"\t\tlet mut held = self.{name}_first();",
			"",
			"\t\twhile let Ok(item) = held {",
			f"\t\t\tif {keyed} == tag {{",
			"\t\t\t\treturn Ok(item);",
			"\t\t\t}",
			f"\t\t\theld = self.{name}_next(&item);",
			"\t\t}",
			"\t\tErr(held.unwrap_err())",
			"\t}",
		]

		for known in grammar.known:
			described = f"tag {known.tag}"
			if known.wire is not None:
				described += f", wire type {known.wire}"
			if known.type_name is not None:
				described += f", carrying {known.type_name}"
				described += "[]" if known.repeated else ""
			lines.extend([
				"",
				f"\t/// `{known.name}`: {described}.",
				f"\tpub fn {_ident(known.name)}(&self) -> Result<{item}> {{",
				f"\t\tself.{name}_find({known.tag})",
				"\t}",
			])

		return lines

	def _tlv_typed(self, placement: Placement, grammar: TlvGrammar, item: str,
			name: str) -> list[str]:
		"""A `known` item's value, read as its `type` (`situc.tlv_read`)."""
		keyed = (f"item.{_ident(grammar.identity)}" if grammar.identity
		         else "item.tag")
		lines: list[str] = []
		for held in tlv_read.typed_reads(
				placement, self.schema, self.resolved.structs,
				self._tlv_tag_varint(placement)):
			known  = held.known
			called = f"{name}_{'next' if held.run else 'value'}_{c_name(known.name)}"
			said   = known.type_name
			unlike = [f"{keyed} != {known.tag}"]
			if held.wires is not None:
				labels = " | ".join(str(label) for label in held.wires)
				chosen = f"item.{_ident(grammar.selector or '')}"
				unlike.append(f"!matches!({chosen}, {labels})"
				              if len(held.wires) > 1
				              else f"{chosen} != {labels}")
			lines += [
				"",
				*([f"\t/// The next `{said}` in the value of a `{known.name}`",
				   "\t/// item: the first for a new cursor, `Bounds` once the value",
				   "\t/// is over. `Constraint` where the item is not one of these,",
				   "\t/// or its value ends inside an element."] if held.run else
				  [f"\t/// The value of a `{known.name}` item, one `{said}`.",
				   "\t/// `Constraint` where the item is not one of these, or its",
				   "\t/// value is not exactly one."]),
				f"\tpub fn {called}(&self, item: &{item}"
				+ (", cursor: &mut situ_rt::Cursor" if held.run else "")
				+ f") -> Result<{self._typed_rtype(held)}> {{",
				f"\t\tif {' || '.join(unlike)} {{",
				"\t\t\treturn Err(Error::Constraint);",
				"\t\t}",
				*(["\t\tif cursor.at >= item.value_len {",
				   "\t\t\treturn Err(Error::Bounds);",
				   "\t\t}",
				   "\t\tlet at = item.value_at + cursor.at;",
				   "\t\tlet room = item.value_len - cursor.at;"] if held.run else
				  ["\t\tlet at = item.value_at;"]),
				*self._typed_value(held, placement),
				"\t}",
			]
		return lines

	def _typed_rtype(self, held: TypedRead) -> str:
		"""What a typed read hands back."""
		if held.element == "struct":
			return f"{_pascal(held.known.type_name or '')}<'_>"
		if held.enum is not None:
			return f"{std_option(self.resolved)}<{_pascal(held.enum)}>"
		if held.scalar is not None:
			return self._rust_type(held.scalar)
		assert held.varint is not None
		return ("i64" if held.varint.transform is ast.VarintTransform.ZIGZAG
		        else "u64")

	def _typed_value(self, held: TypedRead,
			placement: Placement) -> list[str]:
		"""The body: the value held to its extent, and read."""
		wrong = ["\t\t\treturn Err(Error::Constraint);", "\t\t}"]

		def on(width: str) -> list[str]:
			return ([f"\t\tcursor.at += {width};", "\t\tcursor.n += 1;"]
			        if held.run else [])

		def number(raw: str) -> str:
			"""`raw`, a number of 64 bits, as what is handed back."""
			assert held.scalar is not None
			narrow = f"{raw} as {self._rust_type(held.scalar)}"
			return (self._enum_match(held.enum, narrow)
			        if held.enum is not None else narrow)

		if held.element == "varint":
			assert held.varint is not None
			value = ("situ_rt::zigzag_decode(raw)" if held.varint.transform
			         is ast.VarintTransform.ZIGZAG else "raw")
			end = "at + room" if held.run else "at + item.value_len"
			return [
				f"\t\tlet (raw, used) = situ_rt::{varint_stem(held.varint)}_get("
				f"&self.bytes[..{end}], at, {varint_limits(held.varint)})",
				"\t\t\t.ok_or(Error::Constraint)?;",
				*([] if held.run else
				  ["\t\tif used != item.value_len {", *wrong]),
				*self._tlv_spelled(held.varint, "raw", "\t\t"),
				*on("used"),
				f"\t\tOk({value if held.scalar is None else number(value)})"]

		if held.element == "struct":
			made = _pascal(held.known.type_name or "")
			size = str(held.width) if held.run else "item.value_len"
			short = (f"room < {held.width}" if held.run else
			         f"item.value_len {'<' if held.fills else '!='} {held.width}")
			return [
				*([f"\t\tif {short} {{", *wrong] if held.width else []),
				*on(size),
				f"\t\t{made}::new(&self.bytes[at..at + {size}])"]

		assert held.scalar is not None
		one = tlv_read.element_placement(placement, held)
		if held.element == "number":
			raw = (f"situ_rt::{_reader(one.endian)}(self.bytes, at,"
			       " item.value_len)")
			if held.scalar.signed:
				raw = f"situ_rt::sign_extend({raw}, item.value_len * 8)"
			return [
				f"\t\tif item.value_len > {held.width} {{", *wrong,
				"\t\tif item.value_len == 0 {",
				f"\t\t\treturn Ok({number('0')});", "\t\t}",
				f"\t\tOk({number(raw)})"]
		return [
			(f"\t\tif room < {held.width} {{" if held.run
			 else f"\t\tif item.value_len != {held.width} {{"), *wrong,
			*on(str(held.width)),
			f"\t\tOk({self._load(one, held.scalar, 'at')})"]

	def _reads_varint(self, placement: Placement) -> bool:
		"""Whether this backend can read the varint this member is.

		A member sized by one it cannot has no length either, so the refusal
		reaches the offset chain rather than naming an accessor nobody wrote.
		Both encodings are read now; the check stays because the next one to
		arrive should reach the same place rather than find it removed.
		"""
		return any(decl.name == placement.varint
		           for decl in self.schema.varints())

	def _offsets(self, struct: ResolvedStruct) -> list[str]:
		"""Every dynamic offset in this struct, resolved in one pass.

		A scan makes reaching member N a rescan of the N-1 before it, and the
		per-member offset does that on every call. This is that sum once. The
		memory is the caller's, which is why it is behind `--materialize`.
		"""
		if not self.materialize:
			return []

		members = [entry.placement for entry in own_entries(struct)]
		dynamic = [held for held in members
		           if held.offset_bits is None and held.located is None]
		if not dynamic:
			return []

		plan = offset_plan(struct, members,
		                   lambda held: self._length_expression(struct, held)
		                   is not None or held.is_fixed_size)
		if plan is None:
			return ["",
			        f"\t// No offset cache for {struct.name}: a member has no",
			        "\t// length this can compute, so the offsets after it",
			        "\t// cannot be resolved in one pass any more than one at",
			        "\t// a time."]

		steps: list[str] = []
		for step in plan:
			if step.kind == "record":
				assert step.placement is not None
				steps.append(f"\t\t\t{_ident(c_name(local_name(struct, step.placement)))}"
				             ": at,")
			elif step.kind == "align":
				steps.append(f"\t\tat = situ_rt::align_up(at, {step.size}, "
				             "self.bytes.len());")
			elif step.placement is None:
				# The sum is the hazard, not the term: clamping keeps
				# `at <= len` as an invariant, and a bare add breaks it
				# where the term before it saturated (26.675).
				steps.append(f"\t\tat = situ_rt::advance(at, {step.size}, "
				             "self.bytes.len());")
			else:
				# `unwrap_parens`: the length renderer wraps every read,
				# and as a whole function argument that pair is what
				# `-D warnings` calls unnecessary (26.697).
				# `_length_expression` answers None for a run whose length
				# is the codec's output and for such a run inside an arm,
				# and the f-string below would have formatted that None
				# into generated Rust -- 26.485's class, in a mode no
				# committed schema materializes. Unreached: 42 corpus
				# schemas and six shapes written against both of those
				# conditions, including a delimited coded region with a
				# member after it. So it asserts rather than branches,
				# because what the length SHOULD be here is not obvious
				# and inventing one is worse than stopping (26.697).
				held = self._length_expression(struct, step.placement,
				                               running="at")
				assert held is not None, (
					f"no length for {step.placement.path} in the offset "
					f"cache; see 26.697")
				length = unwrap_parens(held)
				steps.append(f"\t\tat = situ_rt::advance(at, {length}, "
				             "self.bytes.len());")

		# The record steps become struct fields at the end rather than
		# assignments as they are reached: a Rust struct is built whole, so the
		# running total is captured into a local at each point instead.
		body: list[str] = []
		captured: list[str] = []
		for step in plan:
			if step.kind == "record":
				assert step.placement is not None
				local = _ident(c_name(local_name(struct, step.placement)))
				if step.placement.skip:
					# Past the lead: `at` is where the whitespace starts and
					# the member starts after it. The stride below re-reads
					# the lead rather than consuming it here, so `at` stays
					# the value every other term is measured from.
					lead = _composed(c_name(local_name(struct, step.placement))
					              + "_lead")
					body.append(f"\t\tlet {local} = at"
					            f" + self.{lead}(at);")
				else:
					body.append(f"\t\tlet {local} = at;")
				captured.append(local)
			elif step.kind == "align":
				body.append(f"\t\tat = situ_rt::align_up(at, {step.size}, "
				            "self.bytes.len());")
			elif step.placement is None:
				# Clamped, for the reason the sibling above gives: the sum
				# is the hazard rather than the term (26.675).
				body.append(f"\t\tat = situ_rt::advance(at, {step.size}, "
				            "self.bytes.len());")
			else:
				# `unwrap_parens`: the length renderer wraps every read,
				# and as a whole function argument that pair is what
				# `-D warnings` calls unnecessary (26.697).
				# `_length_expression` answers None for a run whose length
				# is the codec's output and for such a run inside an arm,
				# and the f-string below would have formatted that None
				# into generated Rust -- 26.485's class, in a mode no
				# committed schema materializes. Unreached: 42 corpus
				# schemas and six shapes written against both of those
				# conditions, including a delimited coded region with a
				# member after it. So it asserts rather than branches,
				# because what the length SHOULD be here is not obvious
				# and inventing one is worse than stopping (26.697).
				held = self._length_expression(struct, step.placement,
				                               running="at")
				assert held is not None, (
					f"no length for {step.placement.path} in the offset "
					f"cache; see 26.697")
				length = unwrap_parens(held)
				body.append(f"\t\tat = situ_rt::advance(at, {length}, "
				            "self.bytes.len());")

		# EVERY STEP AFTER THE LAST CAPTURE IS A DEAD STORE, and this
		# backend is the only one whose compiler says so: `-D warnings`
		# makes `unused_assignments` an error. `at` is read by a capture
		# (`let pad = at;`) or by a later advance, so once the last
		# capture is behind us nothing can read it again.
		#
		# It had no instance until `padded.trailing_pad` arrived -- the
		# first struct in the tree whose LAST member is a pad, so the
		# first whose plan ends with an `align` step after the final
		# capture. `at = situ_rt::align_up(at, 4, ...)` then sat at the
		# end of `resolve_offsets` with nothing below it, and the crate
		# would not build. The other three backends accept the same dead
		# store in silence, which is why this is trimmed here and is not
		# a bug in them (26.731).
		while body and body[-1].lstrip().startswith("at = "):
			body.pop()

		name   = _pascal(struct.name) + "Offsets"
		fields = [f"\tpub {_ident(c_name(local_name(struct, held)))}: usize,"
		          for held in dynamic]

		return [
			"",
			f"/// Where each dynamically-placed member of `{struct.name}`"
			" starts.",
			"///",
			"/// The per-member offset resolves one by summing what precedes",
			"/// it, so it rescans every delimited member ahead of the one",
			"/// asked for, on every call. This is that sum once, for all of",
			"/// them.",
			"#[derive(Clone, Copy, Debug, Default)]",
			f"pub struct {name} {{",
			*fields,
			"}",
			"",
			f"impl<'a> {_pascal(struct.name)}<'a> {{",
			f"\tpub fn resolve_offsets(&self) -> {name} {{",
			"\t\t#[allow(unused_mut)]",
			"\t\tlet mut at = 0usize;",
			"",
			*body,
			"",
			f"\t\t{name} {{ " + ", ".join(captured) + " }",
			"\t}",
			"}",
		]

	def _let_setters(self, struct: ResolvedStruct) -> list[str]:
		"""A setter per named value that splits back into its fields
		(26.1061): `traverse.let_split` decides which, once for all four. A
		value with a bit none of the fields holds is refused, not cut."""
		decl = next((one for one in self.schema.structs()
		             if one.name == struct.name), None)
		if decl is None or not decl.lets:
			return []
		lines: list[str] = []
		for let in decl.lets:
			split = let_split(decl, let, struct, invalidating_members(
			                  self.resolved.structs).get(struct.name, set()))
			if split is None:
				continue
			scalar = let.type_ref.scalar
			assert scalar is not None
			mask = 0
			for _, shift, bits in split:
				mask |= ((1 << bits) - 1) << shift
			names = ", ".join(name for name, _, _ in split)
			lines += [
				"",
				f"\t/// `{let.name}` split back into {names} (26.1061).",
				f"\tpub fn set_{_ident(let.name)}(&mut self,"
				f" value: u{scalar.bits}) -> Result<()> {{",
				f"\t\tif (value as u64) & !{mask:#x}u64 != 0 {{",
				"\t\t\treturn Err(Error::Constraint);",
				"\t\t}",
			]
			for name, shift, bits in split:
				width = next(w for w in (8, 16, 32, 64) if w >= bits)
				lines.append(
					f"\t\tself.set_{_ident(name)}((((value as u64) >> {shift})"
					f" & {(1 << bits) - 1:#x}u64) as u{width});")
			lines += ["\t\tOk(())", "\t}"]
		return lines

	def _lets(self, struct: ResolvedStruct) -> list[str]:
		"""A getter per named value (26.1056): wrapping arithmetic on `u64`,
		which is C's modulo 2^64, and the guards that keep a division by
		zero or a shift by 64 from panicking where C would be undefined."""
		decl = next((one for one in self.schema.structs()
		             if one.name == struct.name), None)
		if decl is None or not decl.lets:
			return []
		fields = {getattr(member, "name", None): member
		          for member in decl.members}

		def read(name: str) -> str:
			# A nested struct's number or a varint, as a size reads it.
			if name in struct.layout.let_elements:
				got = self._over_fields(struct, name, "self")
				return (f"((({got}) as i64) as u64)"
				        if traverse.reads_signed(struct, name)
				        else f"(({got}) as u64)")
			held = fields[name]
			assert isinstance(held, ast.Field) \
				and held.type_ref.scalar is not None
			if held.parameter:
				given = self._argument_ident(
					traverse.argument_named(struct, name))
				return (f"((self.{given} as i64) as u64)"
				        if held.type_ref.scalar.signed
				        else f"(self.{given} as u64)")
			if held.radix is not None:
				# Through the checked getter, 0 where it refuses (26.1079).
				if held.type_ref.scalar.signed:
					return f"self.{_ident(name)}().map_or(0u64, |v| (v as i64) as u64)"
				return f"self.{_ident(name)}().map_or(0u64, |v| v as u64)"
			got = f"self.{_ident(name)}()"
			if held.type_ref.scalar.signed:
				return f"(({got} as i64) as u64)"
			return f"({got} as u64)"

		def binary(op: str, left: str, right: str) -> str:
			wrapping = {"+": "wrapping_add", "-": "wrapping_sub",
			            "*": "wrapping_mul"}
			if op in wrapping:
				# A method argument in parentheses is `unused_parens`,
				# which `-D warnings` refuses.
				return f"{left}.{wrapping[op]}({self._unparen(right)})"
			if op in ("/", "%"):
				return (f"(if {right} == 0 {{ 0u64 }} else"
				        f" {{ {left} {op} {right} }})")
			if op in ("<<", ">>"):
				held = re.fullmatch(r"(\d+)u64", right)
				if held is not None and int(held.group(1)) < 64:
					return f"({left} {op} {held.group(1)})"
				# An amount masked below 64 needs no guard: clippy's
				# deny-by-default `bad_bit_mask` refused `x & 7 >= 64`
				# (26.1240).
				masked = re.fullmatch(r"\((.+) & (\d+)u64\)", right)
				if masked is not None and int(masked.group(2)) < 64 \
						and _balanced(masked.group(1)):
					return f"({left} {op} {right})"
				return (f"(if {right} >= 64 {{ 0u64 }} else"
				        f" {{ {left} {op} {right} }})")
			return f"({left} {op} {right})"

		held_tokens = let_tokens(self.schema, decl)

		def token(name: str, index: int) -> str:
			set_name = held_tokens[name][0]
			return (f"(({_module(set_name)}::which(self.{_ident(c_name(name))}())"
			        f" == {index}) as u64)")

		def element(source: str, index: str) -> str:
			text, signed = self._element(struct, source, index, "self")
			return f"(({text}) as u64)" if signed else f"({text})"

		spell = LetSpelling(
			read = read,
			literal = lambda value: f"{value}u64",
			binary = binary,
			negate = lambda inner: f"{inner}.wrapping_neg()",
			invert = lambda inner: f"(!{inner})",
			compare = lambda op, left, right: f"(({left} {op} {right}) as u64)",
			compare_signed = lambda op, left, right:
				f"(((({left}) as i64) {op} (({right}) as i64)) as u64)",
			token = token,
			lookup = lambda index, values: "("
				+ rust_spelling(ast.LOOKUP, [index, *map(str, values)])
				+ " as u64)",
			element = element)
		orderable = let_ranges(struct, decl)
		consts = dict(self.resolved.layout.env.consts)
		lines: list[str] = []
		for let in read_lets(self.resolved.structs, struct, decl):
			scalar = let.type_ref.scalar
			assert scalar is not None
			rtype = f"{'i' if scalar.signed else 'u'}{scalar.bits}"
			lines += [
				"",
				f"\t/// `{let.name}`: `{expr_to_source(let.shown)}`, computed",
				"\t/// modulo 2^64 and held to its width (26.1056).",
				f"\tpub fn {_ident(let.name)}(&self) -> {rtype} {{",
				f"\t\t({let_source(let.expr, spell, consts, held_tokens, orderable)}) as {rtype}",
				"\t}",
			]
		return lines

	def _opaque(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		"""Treat-as-bytes, the whole of what an `opaque` region supports (9.4).

		It reached the fallthrough note, which claims the language does not
		support the construct.
		"""
		name   = _ident(c_name(local_name(struct, placement)))
		start  = self._offset_expression(struct, placement)
		# A FIXED region's length is its size: it has no expression, since
		# nothing in the message sizes it, and asking for one answered
		# nothing -- `opaque reserved[16]` got no accessor in three backends
		# and a length of 0 in C, at a static offset (26.1049).
		length = (str(placement.size_bits // BITS_PER_BYTE)
		          if placement.is_fixed_size
		          and placement.size_bits % BITS_PER_BYTE == 0
		          else self._length_expression(struct, placement))
		if start is None or length is None:
			return ["", f"\t// {placement.path}: this backend cannot resolve"
			        " where the region is."]

		at = self._unparen(start)
		return [
			"",
			f"\t/// `{placement.path}`: bytes and nothing more. An opaque",
			"\t/// region has no interior to address -- that is what it trades",
			"\t/// for carrying anything at all (9.4).",
			f"\tpub fn {name}(&self) -> &[u8] {{",
			f"\t\tlet at = core::cmp::min({at}, self.bytes.len());",
			# Held to the frame, as any run is, where this panicked for a
			# caller who did not `validate` (26.1835).
			*([f"\t\tlet n  = core::cmp::min({self._unparen(length)},"
			   " self.bytes.len() - at);"]
			  if not placement.is_fixed_size else
			  [f"\t\tlet n  = if self.bytes.len() - at < {length} {{ 0 }}"
			   f" else {{ {length} }};"]),
			"\t\t&self.bytes[at..at + n]",
			"\t}",
		]

	def _tag(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		"""A tag's bytes, the span it covers, and its dirty bit (14.2).

		This backend emitted the dirty constant and the setters that mark it,
		and then said "not in the static subset yet" about the tag itself -- so
		a caller could be told a write left the tag stale and had no way to
		reach the tag, ask whether it was stale, or say it no longer was.
		"""
		name  = _ident(c_name(local_name(struct, placement)))
		count = placement.array_count or 0
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t// {placement.path}: this backend cannot resolve"
			        " where the tag sits."]

		at    = self._unparen(start)
		# Empty where it does not fit: a tag sits after everything it covers,
		# so its offset is a sum of lengths the message chose, and slicing
		# past the end panics -- an abort in `no_std` (26.27).
		fits  = self._fits(struct, placement, count)
		# A sub-byte checksum is one VALUE: USB's five-bit CRC sits at bit 11
		# and reads with the bit load every other sub-byte field here uses.
		# Only the accessor changes -- the covered span and the dirty bit
		# below belong to the tag and stay (26.371).
		if bit_addressed_tag(placement) and placement.scalar is not None:
			lines = [
				"",
				f"\t/// `{placement.path}`: {placement.size_bits} bits, read"
				" as a value.",
				"\t/// The algorithm is the caller's to run -- situ says which"
				" bytes it",
				"\t/// covers and when the result has gone stale.",
				f"\tpub fn {name}(&self) ->"
				f" {self._rust_type(placement.scalar)} {{",
				f"\t\t{self._load(placement, placement.scalar)}",
				"\t}",
			]
		else:
			lines = [
			"",
			f"\t/// `{placement.path}`: {count} bytes. The algorithm is the",
			"\t/// caller's to run -- situ says which bytes it covers and when",
			"\t/// the result has gone stale, not how to compute it.",
			*([] if fits is None else [
				"\t///",
				"\t/// Empty where the member does not fit: its offset is a sum",
				"\t/// of lengths the message chose, and `validate` reports",
				"\t/// such a message as malformed.",
			]),
			f"\tpub fn {name}(&self) -> &[u8] {{",
			*([f"\t\t&self.bytes[{at}..{at} + {count}]"] if fits is None else [
				f"\t\tif !({fits}) {{",
				"\t\t\treturn &[];",
				"\t\t}",
				f"\t\t&self.bytes[{at}..{at} + {count}]",
			]),
			"\t}",
		]

		# A span that is not whole bytes -- USB's eleven-bit token -- which
		# `covered_run` refuses rather than truncating (26.367, 26.374).
		bitspan = covered_bit_span(struct, placement)
		if bitspan is not None:
			span_at, span_bits = bitspan
			lines.extend([
				"",
				f"\t/// The BITS `{placement.name}` covers:"
				f" `{'`, `'.join(placement.tag_covers)}`.",
				"\t///",
				"\t/// Bits rather than bytes: it is not a whole number of",
				"\t/// them, so a byte range would be short at one end.",
				f"\tpub fn {name}_covered_bits(&self) -> Result<(u32, u32)> {{",
				f"\t\tif ({span_at} + {span_bits} + 7) / 8"
				" > self.bytes.len() {",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				f"\t\tOk(({span_at}, {span_bits}))",
				"\t}",
			])

		run = covered_run(struct, placement)
		if run is not None:
			first, last = run
			lines.extend([
				"",
				f"\t/// The bytes `{placement.name}` covers:"
				f" `{'`, `'.join(placement.tag_covers)}`.",
				"\t///",
				"\t/// Write the result over the slice above and then clear the",
				"\t/// dirty bit. A gap in the coverage is reported rather than",
				"\t/// papered over with a range covering bytes the tag does",
				"\t/// not.",
				f"\tpub fn {name}_covered(&self) -> Result<(usize, usize)> {{",
				*self._covered_fits(struct, placement),
				f"\t\tlet start = {self._region_start(struct, first)};",
				f"\t\tlet end   = {self._region_end(struct, last)};",
				"",
				"\t\tif end < start || end > self.bytes.len() {",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				"\t\tOk((start, end - start))",
				"\t}",
			])

		filler = _self_as(placement.attrs)
		if filler is not None:
			# A checksum defined over its own field runs the algorithm with
			# those bytes taken as a constant. They are still there, so what
			# the compiler hands out is where they are and what they read as
			# (14.2); substituting them is the caller's loop.
			lines.extend([
				"",
				f"\t/// What `{placement.name}`'s own bytes read as while it is",
				"\t/// computed, and where they are. Sum the covered span,",
				"\t/// substituting this value for those bytes. RFC 1071 is the",
				"\t/// case this exists for.",
				f"\tpub const SELF_AS_{c_name(placement.name).upper()}: u8 ="
				f" {filler:#04x};",
				"",
				f"\tpub fn {name}_self_span(&self) -> Result<(usize, usize)> {{",
				f"\t\tlet at = {self._unparen(self._offset_expression(struct, placement) or '0')};",
				f"\t\tlet n  = {placement.size_bits // BITS_PER_BYTE};",
				"",
				"\t\tif at + n > self.bytes.len() {",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				"\t\tOk((at, n))",
				"\t}",
			])

		# The PATH, not the leaf: `covered_by` and an obligation's
		# label record the path now, because two nested members can
		# both hold a tag called `sig` (26.467).
		held = obligation(self.schema, struct,
		                  placement.path[len(struct.name) + 1:])
		if held is not None:
			lines.extend([
				"",
				f"\t/// Whether `{placement.name}` no longer matches the bytes",
				"\t/// it covers, and how to say it does again.",
				f"\tpub fn {name}_is_dirty(dirty: &Dirty) -> bool {{",
				# The constants are on the `Mut` struct, this backend putting
				# the write side there; the query belongs with the reader.
				f"\t\tdirty.is_stale({_pascal(struct.name)}Mut::"
				f"DIRTY_{name.upper()})",
				"\t}",
				"",
				f"\tpub fn {name}_finalize(dirty: &mut Dirty) {{",
				f"\t\tdirty.clear({_pascal(struct.name)}Mut::"
				f"DIRTY_{name.upper()})",
				"\t}",
			])
			# `compute` and `check` read the span through `_covered`,
			# which is not emitted where the coverage has no single range
			# -- so the call was to a method nothing defines (26.367).
			if placement.tag_before \
					and len(placement.path.split(".")) == 2:
				lines.extend(self._before_tag(struct, placement, name))
			elif (placement.tag_after or placement.tag_message) \
					and len(placement.path.split(".")) == 2:
				lines.extend(self._message_span_tag(struct, placement, name))
			elif covered_run(struct, placement) is None and bitspan is None:
				if placement.tag_codec is not None:
					# `//`: there is no item for it to document (26.1240).
					lines.extend([
						f"\t// No {placement.tag_codec} helpers for"
						f" `{placement.name}`: they run over the",
						"\t// covered span, and this one has no single"
						" range.",
					])
			elif placement.tag_codec in self._unimplemented_codecs():
				lines.extend([
					f"\t// No {placement.tag_codec} helpers for"
					f" `{placement.name}`: this backend does not",
					"\t// write that kernel, and there is no linker here to"
					" supply it.",
				])
			elif (placement.size_bits or 0) % BITS_PER_BYTE \
					and placement.offset_bits is None:
				lines.extend([
					f"\t/// No {placement.tag_codec} helpers for"
					f" `{placement.name}`: the stored value is",
					f"\t/// {placement.size_bits} bits at an offset the"
					" message decides, and the",
					"\t/// bit load needs a static one.",
				])
			else:
				lines.extend(self._checksum_codec(struct, placement, name))

		return lines

	def _before_tag(self, struct: ResolvedStruct, placement: Placement,
			name: str) -> list[str]:
		"""`covers(before)`: every byte of the message ahead of the tag
		(26.1050). A view here holds no message, so each helper takes the
		one this view was cut from, as `nesting_in` does; a slice that is
		not inside it is BOUNDS."""
		start = self._offset_expression(struct, placement) or "0"
		lines = [
			"",
			f"\t/// The bytes `{placement.name}` covers: every byte of the",
			"\t/// MESSAGE ahead of it, so the range starts at 0 and ends where",
			"\t/// the tag sits in `msg`, the message this view was cut from.",
			f"\tpub fn {name}_covered_in(&self, msg: &[u8])"
			" -> Result<(usize, usize)> {",
			"\t\tlet here = (self.bytes.as_ptr() as usize)"
			".wrapping_sub(msg.as_ptr() as usize);",
			"\t\tif here > msg.len() || msg.len() - here < self.bytes.len() {",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			# The tag's own bytes inside the frame (26.1062); see C.
			f"\t\tif ({start}) as usize + {((placement.size_bits or 0) + 7) // 8}"
			" > self.bytes.len() {",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			f"\t\tOk((0, here + ({start}) as usize))",
			"\t}",
		]
		codec = c_name(placement.tag_codec or "").lower()
		if placement.tag_codec is None \
				or placement.tag_codec in self._unimplemented_codecs() \
				or (placement.size_bits or 0) % BITS_PER_BYTE:
			return lines
		width = (placement.size_bits or 0) // BITS_PER_BYTE
		return lines + [
			"",
			f"\t/// {placement.tag_codec} over the bytes {name}_covered_in()"
			" names.",
			f"\tpub fn {name}_compute_in(&self, msg: &[u8]) -> Result<u32> {{",
			f"\t\tlet (at, n) = self.{name}_covered_in(msg)?;",
			f"\t\tOk(u32::from({codec}(&msg[at..at + n])))",
			"\t}",
			"",
			f"\t/// Whether the stored {placement.tag_codec} matches the"
			" message ahead of it.",
			f"\tpub fn {name}_check_in(&self, msg: &[u8]) -> Result<()> {{",
			f"\t\tlet want = self.{name}_compute_in(msg)?;",
			f"\t\tlet at = ({start}) as usize;",
			f"\t\tif at + {width} > self.bytes.len() {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			_held_sum(width, placement),
			"\t\tif u32::from(held) == want { Ok(()) } else"
			" { Err(Error::Checksum) }",
			"\t}",
		]

	def _message_span_tag(self, struct: ResolvedStruct, placement: Placement,
			name: str) -> list[str]:
		"""`covers(after)` and `covers(message)`, `before`'s twins
		(26.1117): as `_before_tag`, each helper takes the message this view
		was cut from. `after` runs from this struct's end -- its size is
		fixed, as `resolve` requires -- to the message's end; `message` is
		all of it, the tag's own bytes read as `self_as`."""
		start = self._offset_expression(struct, placement) or "0"
		wide  = ((placement.size_bits or 0) + 7) // 8
		size  = struct.layout.size_bytes
		where = [
			"\t\tlet here = (self.bytes.as_ptr() as usize)"
			".wrapping_sub(msg.as_ptr() as usize);",
			"\t\tif here > msg.len() || msg.len() - here < self.bytes.len() {",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
		]
		if placement.tag_after:
			body = [
				f"\t\tlet lo = here + {size};",
				"\t\tif lo > msg.len() {",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				"\t\tOk((lo, msg.len() - lo))",
			]
			said = "after this struct"
		else:
			body = [
				f"\t\tif ({start}) as usize + {wide} > self.bytes.len() {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				"\t\tOk((0, msg.len()))",
			]
			said = "its own read as `self_as`"
		lines = [
			"",
			f"\t/// The bytes `{placement.name}` covers: every byte of the",
			f"\t/// MESSAGE {said}, as a range of `msg`, the message this",
			"\t/// view was cut from (26.1117).",
			f"\tpub fn {name}_covered_in(&self, msg: &[u8])"
			" -> Result<(usize, usize)> {",
			*where,
			*body,
			"\t}",
		]
		codec = c_name(placement.tag_codec or "").lower()
		if placement.tag_codec is None \
				or placement.tag_codec in self._unimplemented_codecs() \
				or (placement.size_bits or 0) % BITS_PER_BYTE:
			return lines
		filler = _self_as(placement.attrs)
		if placement.tag_message and filler is not None:
			compute = [
				f"\t\tlet (hole_at, hole_n) = self.{name}_self_span()?;",
				"\t\tlet here = (self.bytes.as_ptr() as usize)"
				".wrapping_sub(msg.as_ptr() as usize);",
				"\t\tlet hole_at = here + hole_at;",
				"\t\tif hole_at < at {",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				f"\t\tOk(u32::from({codec}_spans(&[], &msg[at..at + n],"
				f" hole_at - at, hole_n, {filler:#04x})))",
			]
		else:
			compute = [f"\t\tOk(u32::from({codec}(&msg[at..at + n])))"]
		width = (placement.size_bits or 0) // BITS_PER_BYTE
		return lines + [
			"",
			f"\t/// {placement.tag_codec} over the bytes {name}_covered_in()"
			" names.",
			f"\tpub fn {name}_compute_in(&self, msg: &[u8]) -> Result<u32> {{",
			f"\t\tlet (at, n) = self.{name}_covered_in(msg)?;",
			*compute,
			"\t}",
			"",
			f"\t/// Whether the stored {placement.tag_codec} matches the"
			" bytes it covers.",
			f"\tpub fn {name}_check_in(&self, msg: &[u8]) -> Result<()> {{",
			f"\t\tlet want = self.{name}_compute_in(msg)?;",
			f"\t\tlet at = ({start}) as usize;",
			f"\t\tif at + {width} > self.bytes.len() {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			_held_sum(width, placement),
			"\t\tif u32::from(held) == want { Ok(()) } else"
			" { Err(Error::Checksum) }",
			"\t}",
		]

	def _unimplemented_codecs(self) -> frozenset[str]:
		"""Codecs named by a checksum that this backend cannot write a body
		for.

		`derived.generate`, the standalone path, has emitted a note for one
		since it was written. This path asserted instead, so a schema naming
		`crc7_mmc` -- a codec in situ's own standard library -- crashed the
		compiler rather than being declined. Rust inlines the
		implementation, so unlike C there is no linker to supply it: the
		helpers that would call it have to go with it (26.368).
		"""
		from situc.codegen.rust import derived as kernels

		return frozenset(
			decl.name for decl in self.schema.codecs()
			if decl.kernel is not None
			and kernels._for_kernel(decl, "situ") is None)

	def _derived_codecs(self) -> list[str]:
		"""The implementations a `checksum ... is <codec>` needs, inline.

		C leaves these to `gen-derived` and the linker, which is C's way of
		joining two translation units. Rust has no such culture: expecting a
		symbol from a module this file cannot name would invent a path
		convention, and the caller would have to satisfy it. So the function
		is emitted here, in the module that uses it (0053).

		Only where a checksum names one. A schema that binds no codec gets
		nothing, and a codec named by two checksums is emitted once.
		"""
		from situc.codegen.rust import derived as kernels

		wanted = sorted({placement.tag_codec
		                 for struct in self.resolved.structs.values()
		                 for placement in struct.layout.placements
		                 if placement.tag_codec}
		                | {held.codec
		                   for struct in self.resolved.structs.values()
		                   for held in own_members(struct)
		                   if held.codec and (
			                   self._decodes(held)
			                   or held.kind == "coded" and region_decodes(held)
			                   and decodes_in_room(self.schema, held.codec))})
		if not wanted:
			return []

		# The byte reader every `_spans` entry point goes through. It
		# comes from `derived.py` rather than being spelled again here,
		# because this path never goes through `derived.generate` and a
		# second copy is a second thing to be wrong.
		lines: list[str] = ([] if all(decodes_in_room(self.schema, one)
		                              for one in wanted)
		                    else list(kernels.span_byte_helper()))
		# And bit access, where a codec here reads bits: a region's table
		# code does, where no checksum did (26.996).
		if any(decl.name in wanted and decl.kernel is not None
		       and kernels._reads_bits(decl)
		       for decl in self.schema.codecs()):
			lines.extend(kernels.bits_helper())
		for decl in self.schema.codecs():
			if decl.name not in wanted:
				continue
			body = kernels._for_kernel(decl, "situ")
			if body is None:
				# What `derived.generate` says on the same condition. It is
				# not "wellformed admits only derived codecs", which is what
				# the assertion here claimed: `crc7_mmc` IS derived, and
				# what was declined is its WIDTH -- a non-reflected code
				# narrower than a byte needs a left-aligned loop that no
				# backend writes yet (0046, 26.368).
				assert decl.kernel is not None
				lines.extend([
					"",
					f"// No implementation for `{decl.name}`: a "
					f"{decl.kernel.family.value} kernel is described",
					"// but not yet generated in Rust. Its properties are",
					"// derived and correct, and the checksum helpers that",
					"// would call it are not emitted either.",
				])
				continue
			lines.extend(body)
		return lines

	def _checksum_codec(self, struct: ResolvedStruct, placement: Placement,
			name: str) -> list[str]:
		"""`is crc32` -- compute the sum, and compare it (0053).

		The implementation is emitted into this module by
		`_derived_codecs`, so the call is a plain one and the file is
		self-contained.

		Neither is called by `validate`: a coverage may run to the end of
		the message, and a constraint walk that costs a file read is not the
		flat model 0051 settled on.
		"""
		if placement.tag_codec is None:
			return []

		codec  = c_name(placement.tag_codec).lower()
		# Sized by the field, not assumed 32-bit. A CRC32 is four bytes
		# and the Internet checksum is two, and reading the wrong width
		# makes `compute` right and `check` wrong.
		width  = (placement.size_bits or 0) // BITS_PER_BYTE
		start  = self._offset_expression(struct, placement) or "0"

		spanning = covered_bit_span(struct, placement) is not None
		msb     = ("false" if placement.bit_order is ast.BitOrder.LSB_FIRST
		           else "true")
		spanned = max(1, -(-(((placement.offset_bits or 0) % BITS_PER_BYTE)
		                     + (placement.size_bits or 0)) // BITS_PER_BYTE)) \
		          if (placement.size_bits or 0) % BITS_PER_BYTE else width

		taken  = self._prefix_param(placement)
		passed = self._prefix_arg(placement)

		return [
			"",
			*self._prefix_note(placement, name),
			f"\t/// {placement.tag_codec} over the bytes {name}_covered()",
			"\t/// names. Not called by validate: the coverage may run to the",
			"\t/// end of the message.",
			"\tpub fn " + f"{name}_compute(&self{taken}) -> Result<u32> {{",
			(f"\t\tlet (at, n) = self.{name}_covered_bits()?;" if spanning
			 else f"\t\tlet (at, n) = self.{name}_covered()?;"),
			*(["\t\tOk(u32::from("
			   f"{codec}_bits(self.bytes, at, n)))"] if spanning
			  else self._codec_call(placement, codec, name)),
			"\t}",
			"",
			f"\t/// Whether the stored {placement.tag_codec} matches. Not",
			"\t/// `Error::Tag`: that means a cryptographic gate refused, and",
			"\t/// this means the message is corrupt or truncated.",
			f"\tpub fn {name}_check(&self{taken}) -> Result<()> {{",
			f"\t\tlet want = self.{name}_compute({passed})?;",
			f"\t\tlet at = ({start}) as usize;",
			f"\t\tif at + {spanned} > self.bytes.len() {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			# A value narrower than a byte is read with the bit load the
			# getter uses: `u0::from_be_bytes(&bytes[at..at + 0])` is not a
			# type and not a slice, and MMC's seven-bit CRC is the shape
			# that produced it (26.372).
			(f"\t\tlet held = situ_rt::read_bits(self.bytes,"
			 f" {placement.offset_bits}, {placement.size_bits}, {msb})"
			 f" as {self._rust_type_for_bits(placement.size_bits or 8)};"
			 if (placement.size_bits or 0) % BITS_PER_BYTE else
			 _held_sum(width, placement)),
			# A stored zero is "no sum" where the codec says so (26.754).
			(f"\t\tif held == 0 || u32::from(held) == want {{ Ok(()) }}"
			 if zero_means_none(self.schema, placement.tag_codec)
			 else f"\t\tif u32::from(held) == want {{ Ok(()) }}")
			+ " else { Err(Error::Checksum) }",
			"\t}",
		]

	def _prefix_bytes(self, placement: Placement) -> int | None:
		"""How many bytes the named prefix struct is, where that is fixed.

		C emits its `PREFIX_BYTES` macro under the same condition. A
		pseudo-header whose size the data decides has no constant to check
		a caller's slice against, and inventing one would refuse a correct
		call; the slice is passed through unchecked there and the length
		the codec sees is the one the caller supplied.
		"""
		if placement.tag_prefix is None:
			return None

		held = self.resolved.structs.get(placement.tag_prefix)
		if held is None or not held.layout.is_fixed_size:
			return None
		return held.layout.size_bytes

	def _prefix_param(self, placement: Placement) -> str:
		"""`compute` and `check` take the prefix where the schema names one.

		`prefix(...)` is bytes the algorithm reaches before this message's,
		built by the caller and not present in the message at all (14.2a).
		The compiler knows the struct and its size; it does not and cannot
		know the contents, which come from a layer this schema does not
		describe.

		A slice rather than C's pointer and length, because a slice carries
		its own -- so the length parameter C needs would be a second way to
		say the same thing here, and the one check worth making is against
		the size the schema fixed rather than against what the caller said
		twice.
		"""
		return "" if placement.tag_prefix is None else ", prefix: &[u8]"

	def _prefix_arg(self, placement: Placement) -> str:
		return "" if placement.tag_prefix is None else "prefix"

	def _prefix_note(self, placement: Placement, name: str) -> list[str]:
		"""Bytes the algorithm covers before this message's (14.2a).

		TCP's and UDP's pseudo-header: the addresses belong to the IP
		layer, so no accessor here can reach them and none is emitted.
		What situ contributes is the layout and the length, which is
		exactly what a caller cannot safely guess and exactly what a
		schema compiler is for.
		"""
		before = placement.tag_prefix
		if before is None:
			return []

		size = self._prefix_bytes(placement)
		out  = [
			f"\t/// `{placement.name}` also covers `{before}`, which this",
			"\t/// message does not contain: the algorithm runs over those",
			"\t/// bytes first and over the covered span after them.",
			"\t///",
			f"\t/// Build one with the `{_pascal(before)}` accessors in this",
			"\t/// module, in a buffer of your own, and pass it to",
			f"\t/// `{name}_compute` and `{name}_check`. Its contents are not",
			"\t/// situ's to supply -- they come from a layer this schema does",
			"\t/// not describe, which is the whole reason the clause exists.",
		]
		if size is not None:
			out.extend([
				f"\tpub const PREFIX_BYTES_{name.upper()}: usize = {size};",
				"",
			])
		return out

	def _codec_call(self, placement: Placement, codec: str,
			name: str) -> list[str]:
		"""The codec over the covered span, with `[self_as]`'s hole in it.

		A checksum covering its own field runs the algorithm with those
		bytes taken as a constant (14.2). The bytes are still there and
		generated code never allocates a copy, so the hole is passed to
		the codec rather than punched into a buffer -- which is what the
		`_self_span` accessor beside this has always described and
		nothing had ever called.

		Without it IPv4, ICMP and UDP could not bind a codec at all:
		their checksum is inside its own coverage, so a sum over the
		span as it stands reads the stored value and is wrong for every
		message.

		A prefix is the same call with the other span filled in (14.2a):
		the codec walks the concatenation, so the hole's index is measured
		from the front of the prefix rather than from the front of the
		message. UDP with no `[self_as]` would be a prefix and a zero-length
		hole, which is why the two are independent here rather than nested.
		"""
		filler = _self_as(placement.attrs)
		before = placement.tag_prefix
		if filler is None and before is None:
			return [f"\t\tOk(u32::from({codec}(&self.bytes[at as usize"
			        "..(at + n) as usize])))"]

		lines: list[str] = []

		# The prefix is summed first, so the hole's index is measured
		# against the concatenation rather than against the message.
		if before is None:
			head, ahead = "&[]", "hole_at - at"
		else:
			head, ahead = "prefix", "prefix.len() + (hole_at - at)"
			size = self._prefix_bytes(placement)
			if size is not None:
				lines.extend([
					f"\t\tif prefix.len() != Self::PREFIX_BYTES_{name.upper()}"
					" {",
					"\t\t\treturn Err(Error::Bounds);",
					"\t\t}",
				])

		if filler is None:
			return lines + [
				f"\t\tOk(u32::from({codec}_spans({head},",
				"\t\t\t&self.bytes[at..at + n], 0, 0, 0)))",
			]

		lines.extend([
			f"\t\tlet (hole_at, hole_n) = self.{name}_self_span()?;",
			"\t\t// The hole is an offset into the covered span, and C"
			" subtracts",
			"\t\t// these unguarded. Here the guard is not politeness:"
			" an",
			"\t\t// underflow panics, and a panic in `no_std` aborts.",
			"\t\tif hole_at < at {",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			f"\t\tOk(u32::from({codec}_spans({head},",
			f"\t\t\t&self.bytes[at..at + n], {ahead},"
			f" hole_n, {filler:#04x})))",
		])
		return lines

	def _region_start(self, struct: ResolvedStruct,
			region: Placement) -> str:
		"""Where a region begins.

		Its first member's offset, since a region consumes no bytes of its
		own. An EMPTY one has no first member, and the region's own offset
		expression answers with the struct's SIZE_MIN plus its variable
		part -- the END of the frame rather than the region's position. The
		range came out empty either way, so nothing was mis-authenticated
		here; C placed it at 0 and covered the whole frame, which is the
		half that mattered (26.448).
		"""
		members = [entry.placement for entry in own_entries(struct)]
		inside  = [held for held in members
		           if region.name in held.regions]
		if inside:
			found = self._offset_expression(struct, inside[0])
			return self._unparen(found) if found is not None else '0'

		order = list(struct.layout.placements)
		here  = next((i for i, held in enumerate(order)
		              if held.path == region.path), None)
		if here is not None:
			top   = {held.path for held in members}
			after = next((held for held in order[here + 1:]
			              if held.path in top), None)
			if after is not None:
				found = self._offset_expression(struct, after)
				if found is not None:
					return self._unparen(found)
		return "self.bytes.len()"

	def _region_end(self, struct: ResolvedStruct, region: Placement) -> str:
		"""Where a region stops, taken from where the next member starts.

		A region holding `[since]` members is its message's version's length
		(26.771), as C's `_region_end` says.
		"""
		by_version = versioned_region(struct, region)
		if by_version is not None:
			field, oldest, steps = by_version
			chain = str(oldest)
			for since, size in steps:
				chain = (f"if {self._version_of(field, 'self')} as u64"
				         f" >= {since} {{ {size} }} else {{ {chain} }}")
			return f"({self._region_start(struct, region)} + ({chain}))"
		if region.is_fixed_size and region.offset_bits is not None:
			return str(region.offset_bytes + region.size_bits // BITS_PER_BYTE)

		members = [entry.placement for entry in own_entries(struct)]
		index   = next((i for i, held in enumerate(members)
		                if held.path == region.path), None)
		# An `authenticated` region is not one of them: it consumes no bytes
		# of its own and names bytes its members already account for, so
		# `own_members` drops it. Falling through to the buffer's end told a
		# caller to sum every byte after the region -- for IPv4 that is the
		# whole payload, and the committed example was wrong in this backend
		# for as long as it has existed. C learned it from IPv4 and recorded
		# it; nothing carried the lesson across (26.244).
		if index is None:
			inside = [i for i, held in enumerate(members)
			          if region.name in held.regions]
			if not inside:
				# EMPTY: it ends where it starts, so a tag over it
				# covers nothing (26.448).
				return self._region_start(struct, region)
			index = inside[-1]

		after = traverse.following(members, index)
		if after is not None:
			found = self._offset_expression(struct, after)
			if found is not None:
				return self._unparen(found)

		# Nothing follows, so the region ends where its last member does.
		last   = members[index]
		base   = self._offset_expression(struct, last)
		# A field of a fixed width behind something variable, which was
		# taken to run to the frame's end (26.1817).
		if base is not None and last.offset_bits is None \
				and traverse.occupies_fixed_bytes(last):
			fixed = traverse.fixed_span_bits(last) // BITS_PER_BYTE
			return self._unparen(f"({base} + {fixed})")
		length = self._length_expression(struct, last)
		if base is not None and length is not None:
			# `_unparen`, because `-D warnings` refuses an outer pair around
			# an assigned value and every generated crate is built with it.
			return self._unparen(f"({base} + ({length}))")
		if last.is_fixed_size and last.offset_bits is not None:
			return str(last.offset_bytes + last.size_bits // BITS_PER_BYTE)
		return "self.bytes.len()"

	def _holds(self, at: str, width: int, empty: str) -> list[str]:
		"""Guard lines: leave early unless `width` bytes sit at `at`.

		Two shapes, because one of them warns. `-D warnings` is on the
		generated Rust (invariant 23), and `self.bytes.len() < 0` is a useless
		comparison to rustc -- so a constant offset folds into a single
		comparison and only a computed one needs the subtraction that avoids
		overflowing back under the length.
		"""
		if at.isdigit():
			return [f"\t\tif self.bytes.len() < {int(at) + width} {{",
			        f"\t\t\treturn {empty};",
			        "\t\t}"]
		return [f"\t\tif self.bytes.len() < {at}"
		        f" || self.bytes.len() - {at} < {width} {{",
		        f"\t\t\treturn {empty};",
		        "\t\t}"]

	def _fixed_text_number(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Digits in a field of declared width, padded (section 8.6.2).

		The bracket is a width in bytes and not a count, which is what this
		read it as -- so it reported "element type u16 has no fixed size"
		about a type that plainly has one.
		"""
		scalar = placement.scalar
		if scalar is None:
			return []

		name  = _ident(c_name(local_name(struct, placement)))
		width = placement.array_count or 0
		limit = placement.radix_max or 0
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t// {placement.path}: this backend cannot resolve"
			        " where the digits start."]

		rtype = self._rust_type(scalar)
		at    = self._unparen(start)
		if placement.array_count is None:
			# A count the message states is held to the frame, as no written
			# width has to be (26.924).
			declared = self._length_expression(struct, placement)
			# A length this cannot render declines, as every other caller
			# of `_length_expression` does, rather than writing `None` into
			# the Rust.
			if declared is None:
				return []
			return [
				"",
				f"\t/// `{placement.path}`: the bytes of one {scalar.name}, its"
				f" {'high' if placement.radix == ast.BYTES else 'low'} one first."
				if placement.is_bytes else
				f"\t/// `{placement.path}`: as many digits as the message says.",
				f"\tpub fn {name}_digits(&self) -> &[u8] {{",
				f"\t\tlet at = {at};",
				"\t\tlet room = situ_rt::remaining(self.bytes.len(), at);",
				# Unwrapped: the length arrives in parentheses, and
				# `unused_parens` refuses them on an assignment. No corpus
				# schema counted a text number by a field until
				# `edges.counted_digits` (26.1078).
				f"\t\tlet held = {self._unparen(declared)};",
				"\t\tif at > self.bytes.len() {",
				"\t\t\treturn &[];",
				"\t\t}",
				"\t\t&self.bytes[at..at + if held < room { held } else { room }]",
				"\t}",
				"",
				f"\tpub fn {name}(&self) -> Result<{rtype}> {{",
				f"\t\tif {declared} > situ_rt::remaining(self.bytes.len(), {at}) {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				f"\t\tsitu_rt::{_uint_parser(placement)}(self.{name}_digits(),"
				f" {placement.radix}, {limit})",
				f"\t\t\t.map(|v| v as {rtype})",
				"\t\t\t.ok_or(Error::Constraint)",
				"\t}",
				"",
				f"\tpub fn {name}_value(&self) -> {rtype} {{",
				f"\t\tsitu_rt::{_uint_parser(placement)}(self.{name}_digits(),"
				f" {placement.radix}, {limit})",
				f"\t\t\t.map_or(0, |v| v as {rtype})",
				"\t}",
			]

		return [
			"",
			f"\t/// `{placement.path}`: {width} digits, padded, holding"
			f" 0..{limit}.",
			"\t///",
			f"\t/// The range is the field's rather than {scalar.name}'s:"
			f" {width} bytes",
			f"\t/// cannot hold what {scalar.name} can, and a check against"
			" the type",
			"\t/// would accept a value the field cannot represent.",
			f"\tpub fn {name}_digits(&self) -> &[u8] {{",
			# Empty where the digits are not all here. The acquiring check
			# guarantees the fixed part of a frame *acquired through it*, and
			# an extent function builds a struct over whatever is left rather
			# than through it -- so a nested struct at the end of a short
			# message reached this with nothing behind it, and the slice
			# panicked where the runtime's own reads return zero.
			*self._holds(at, width, "&[]"),
			f"\t\t&self.bytes[{at}..{at} + {width}]",
			"\t}",
			"",
			f"\tpub fn {name}(&self) -> Result<{rtype}> {{",
			# Padding alone is zero, and so were no bytes at all (26.1790).
			*([f"\t\tif self.{name}_digits().is_empty() {{",
			   "\t\t\treturn Err(Error::Bounds);", "\t\t}"]
			  if placement.radix_padded or placement.offset_bits is None else []),
			f"\t\tsitu_rt::{_uint_parser(placement)}(self.{name}_digits(),"
			f" {placement.radix}, {limit})",
			f"\t\t\t.map(|v| v as {rtype})",
			"\t\t\t.ok_or(Error::Constraint)",
			"\t}",
		]

	def _varint_run(self, struct: ResolvedStruct, placement: Placement,
			declared: "ast.VarintDecl", name: str, start: str,
			width: int, read: str, rtype: str, decoded: str,
			encoded: str) -> list[str]:
		"""`uvar v[n]` -- a run of varints, walked (26.683).

		The C emitter's `_varint_run` carries the reasoning; this is the
		same four accessors. `_span` places every member after the run,
		`_span_min` is what `required` asks (a truncated element makes the
		span SHORTER, and a short span reads as a complete message), and
		`_at` walks because an element's offset is the sum of the lengths
		before it.
		"""
		count = _composed(name + "_count")
		span  = _composed(name + "_span")
		least = _composed(name + "_span_min")
		at_fn = _composed(name + "_at")

		def walk(bind: str) -> list[str]:
			return [
				f"\t\tlet start = {start};",
				f"\t\tlet n = self.{count}();",
				"\t\tlet mut at = start;",
				"\t\tlet mut seen: usize = 0;",
				"",
				"\t\twhile seen < n {",
				"\t\t\tif at >= self.bytes.len() {",
				"\t\t\t\tbreak;",
				"\t\t\t}",
				f"\t\t\tlet ({bind}, used) = match {read} {{",
				"\t\t\t\tSome(pair) => pair,",
				"\t\t\t\tNone => break,",
				"\t\t\t};",
			]

		refuse = ([
			"",
			f"\t\t\t// `{placement.varint}` is `minimal`: a padded element"
			" is a",
			"\t\t\t// second encoding of one value, which this schema does"
			" not",
			"\t\t\t// admit.",
			f"\t\t\tif used != {encoded} {{",
			"\t\t\t\treturn Err(Error::Constraint);",
			"\t\t\t}",
		] if declared.minimal else [])
		advance = [
			"\t\t\tat += used;",
			"\t\t\tseen += 1;",
			"\t\t}",
		]
		# `uvar v[remaining]`: the frame says how many BYTES and nothing
		# says how many varints, so the count is a walk to the end of the
		# view, and an element the frame cuts short is not counted --
		# `check` refuses that frame (26.742).
		if walks_to_the_frame_end(placement):
			counted = [
				f"\t\tlet mut at = {start};",
				"\t\tlet mut seen: usize = 0;",
				"",
				"\t\twhile at < self.bytes.len() {",
				f"\t\t\tlet (_, used) = match {read} {{",
				"\t\t\t\tSome(pair) => pair,",
				"\t\t\t\tNone => break,",
				"\t\t\t};",
				*advance,
				"\t\tseen",
			]
			says = [
				f"\t/// How many `{placement.varint}`s `{placement.path}` holds:"
				" the",
				"\t/// whole ones from its start to the end of the frame,"
				" which is",
				"\t/// what sizes it. One the frame cuts short is not counted"
				" (26.742).",
			]
		else:
			total = self._count_expression(struct, placement)
			if total is None:
				return ["", f"\t// {placement.path}: this backend cannot"
				        " resolve how many elements it holds."]
			counted = [f"\t\t{total}"]
			says    = [
				f"\t/// How many `{placement.varint}`s `{placement.path}` holds:"
				" the",
				"\t/// count the message declares, bounded (14.2b).",
			]
		at_body = [
			*walk("raw"),
			*refuse,
			"\t\t\tif seen == index {",
			f"\t\t\t\treturn Ok({decoded});",
			"\t\t\t}",
			*advance,
			"\t\tErr(Error::Bounds)",
			"\t}",
		]
		return [
			"",
			*says,
			f"\tpub fn {count}(&self) -> usize {{",
			*counted,
			"\t}",
			"",
			f"\t/// How far `{placement.path}` reaches, in bytes: the sum of",
			f"\t/// each element's own length, 1 to {width} apiece. This is",
			"\t/// what places every member after the run.",
			f"\tpub fn {span}(&self) -> usize {{",
			*walk("_"),
			*advance,
			"\t\tat - start",
			"\t}",
			"",
			f"\t/// How far `{placement.path}` reaches AT LEAST: the bytes"
			" of",
			"\t/// the elements that are whole, plus one for each that is"
			" not",
			"\t/// there yet. `required` asks this one, because a truncated",
			"\t/// element makes the span above SHORTER and a short span"
			" reads",
			"\t/// as a complete message.",
			f"\tpub fn {least}(&self) -> usize {{",
			*walk("_"),
			*advance,
			"\t\tif seen < n {",
			"\t\t\t// The walk stopped early, so the run needs MORE than",
			"\t\t\t// what is here: every byte present plus one, and then",
			"\t\t\t// one for each element it never started.",
			"\t\t\treturn self.bytes.len().saturating_sub(start)",
			"\t\t\t\t.saturating_add(1)",
			"\t\t\t\t.saturating_add(n - seen - 1);",
			"\t\t}",
			"\t\tat - start",
			"\t}",
			"",
			f"\t/// The `index`th `{placement.varint}` of"
			f" `{placement.path}`,",
			"\t/// reached by walking: this run is Sequential and the walk"
			" is",
			"\t/// the cost the capability names; `_next` walks the whole run",
			"\t/// in one pass.",
			"\t///",
			"\t/// `Error::Bounds` where `index` is past the count or the",
			"\t/// frame ends mid-element; `Error::Constraint` where an",
			"\t/// element is padded and `minimal` is declared.",
			f"\tpub fn {at_fn}(&self, index: usize) -> Result<{rtype}> {{",
			*at_body,
			*self._varint_cursor_of(_composed(name + "_next"),
			                        rtype, at_body,
			                        walks_to_the_frame_end(placement)),
		]

	@staticmethod
	def _varint_cursor_of(name: str, rtype: str, body: list[str],
			to_frame_end: bool) -> list[str]:
		"""A varint run's `_next`, derived from its `_at` (26.1173).

		The C backend's derivation: resumed where the element after the
		one handed out last starts, with `seen = index`; a run sized by
		the frame leaves out the count, whose walk stops exactly where
		this one does. Nothing is emitted for a body without each keyed
		line exactly once.
		"""
		starts = [line for line in body if line == "\t\tlet mut at = start;"]
		counts = [line for line in body if line.startswith("\t\tlet n = ")]
		seens  = [line for line in body if line == "\t\tlet mut seen: usize = 0;"]
		yields = [line for line in body if line.startswith("\t\t\t\treturn Ok(")]
		if not all(len(found) == 1 for found in (starts, counts, seens, yields)):
			return []

		lines = ["\t\tlet index = cursor.n;"]
		for line in body:
			if line == starts[0]:
				lines.append(
					"\t\tlet mut at = if index == 0 { start } else { cursor.at };")
			elif line == counts[0] and to_frame_end:
				lines.extend([
					"\t\t// No count: counting walks to the frame's end, and the",
					"\t\t// walk below stops exactly where counting would.",
					"\t\tlet n = usize::MAX;",
				])
			elif line == seens[0]:
				lines.append("\t\tlet mut seen: usize = index;")
			elif line == yields[0]:
				lines.extend([
					"\t\t\t\tcursor.at = at + used;",
					"\t\t\t\tcursor.n  = index + 1;",
					line,
				])
			else:
				lines.append(line)
		return [
			"",
			"\t/// The element after the one `cursor` last handed out, or the",
			"\t/// first for a default cursor; `Error::Bounds` once the run is",
			"\t/// over, and whatever `_at` refuses an element for. A pass over",
			"\t/// the whole run is linear, where one over the indexed accessor",
			"\t/// walks from the start every call.",
			f"\tpub fn {name}(&self, cursor: &mut situ_rt::Cursor)"
			f" -> Result<{rtype}> {{",
			*lines,
		]

	def _varint_field(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Decode a varint field, and say how wide it turned out to be.

		It classified as `NOTHING` and this backend emitted nothing at all --
		not an accessor and not a note. The member after it said its offset
		could not be resolved, which is the safe half of the same gap.
		"""
		declared = next((decl for decl in self.schema.varints()
		                 if decl.name == placement.varint), None)
		if declared is None:
			return []

		name  = c_name(local_name(struct, placement))
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t// {placement.path}: this backend cannot resolve"
			        " where it starts."]

		width  = declared.max_bytes
		signed = declared.transform is ast.VarintTransform.ZIGZAG
		rtype  = "i64" if signed else "u64"
		decoded = "situ_rt::zigzag_decode(raw)" if signed else "raw"
		stem   = f"situ_rt::{varint_stem(declared)}"

		read = f"{stem}_get(self.bytes, at, {varint_limits(declared)})"
		encoded = f"{stem}_len({varint_measure(declared, 'raw')})"

		# A RUN of varints, whose `access` `project.md` documents as
		# Sequential. A run is sized by the data, so the shared classifier
		# answered VARIABLE and this backend emitted a byte region for it:
		# the run's bytes, with no way to read an element (26.683).
		if is_varint_run(placement):
			return self._varint_run(struct, placement, declared, name,
			                        start, width, read, rtype, decoded,
			                        encoded)

		minimal = ([
			"",
			"\t\t// `minimal` is declared, so a padded encoding is a second",
			"\t\t// encoding of one value and this schema does not admit it.",
			f"\t\tif used != {encoded} {{",
			"\t\t\treturn Err(Error::Constraint);",
			"\t\t}",
		] if declared.minimal else [])

		return [
			"",
			f"\t/// `{placement.path}`: a `{placement.varint}`, 1 to {width}"
			f" bytes, and",
			"\t/// how many is in the bytes themselves.",
			"\t///",
			"\t/// `Error::Bounds` where the frame ends mid-value;"
			" `Error::Constraint`",
			"\t/// where a padded encoding is refused. Everything after it in"
			" this",
			"\t/// frame is measured through `_len`, which is what",
			"\t/// `offset = Dynamic` costs here -- a read, not a scan.",
			f"\tpub fn {_ident(name)}(&self) -> Result<{rtype}> {{",
			f"\t\tlet at = {start};",
			"",
			"\t\tif at >= self.bytes.len() {",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			"",
			f"\t\tlet (raw, {'used' if declared.minimal else '_'}) = {read}",
			"\t\t\t.ok_or(Error::Bounds)?;",
			*minimal,
			"",
			f"\t\tOk({decoded})",
			"\t}",
			"",
			f"\t/// How many bytes `{placement.path}` occupies. Zero where it",
			"\t/// cannot be read at all, which keeps every offset derived from",
			"\t/// it inside the frame.",
			f"\tpub fn {_composed(name + '_len')}(&self) -> usize {{",
			f"\t\tlet at = {start};",
			"",
			"\t\tif at >= self.bytes.len() {",
			"\t\t\treturn 0;",
			"\t\t}",
			f"\t\tmatch {read} {{",
			"\t\t\tSome((_, used)) => used,",
			"\t\t\tNone => 0,",
			"\t\t}",
			"\t}",
			"",
			"\t/// The same value where an error cannot be returned: the length",
			"\t/// arithmetic downstream is not fallible.",
			f"\tpub fn {_composed(name + '_value')}(&self) -> {rtype} {{",
			f"\t\tself.{_ident(name)}().unwrap_or(0)",
			"\t}",
		]

	def _undecoded_note(self, placement: object) -> list[str]:
		"""Name the entry point a caller must reach for, having declined it.

		The lines above say the region is not decoded here and, until this,
		did not say what to call instead -- a refusal naming no remedy. The
		symbol is decided in `traverse.codec_entry_point` so that the four
		backends cannot drift back to the three different answers they gave
		before it existed.
		"""
		codec = getattr(placement, "codec", None)
		if codec is None:
			return []
		symbol = codec_entry_point(self.schema, codec)
		if symbol is None:
			return [f"\t// `{codec}` has no `impl`, so there is nothing to"
			        f" call yet."]

		unit = ("bits" if decode_counts_bits(self.codecs.get(codec))
		        else "bytes")
		return [f"\t// Decode the bytes above by calling `{symbol}` from"
		        f" the C runtime;",
		        f"\t// its count is in {unit} (decision 0017)."]

	def _coded_region(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The encoded bytes of a coded region, and the decode beside them.

		A derived codec decodes through the native kernel this module
		defines (26.996), with no `unsafe`. A tier-1 `extern` one is the
		caller's C, reached through `extern "C"` and therefore `unsafe`,
		and section 26.18 says where that belongs: at the call site, with
		a note saying what the caller is promising.
		"""
		name  = _ident(c_name(local_name(struct, placement)))
		start = self._offset_expression(struct, placement)
		# A size the message states is the extent, `remaining` included
		# (26.1503): a PNG zTXt's text runs to its chunk's end.
		if start is None or placement.size_bits % BITS_PER_BYTE \
				or (placement.size_max_bits is None
				    and traverse.stated_region(placement) is None):
			return ["", f"\t// No accessor for {placement.path}: its encoded",
			        f"\t// extent is {placement.codec}'s to report.",
			        *self._undecoded_note(placement)]

		# The interior's extent through the codec's expansion
		# (`traverse.region_extent`), not the region's minimum: a region whose
		# interior the data sizes reported zero bytes, in all four backends
		# and with no refusal (26.35). A fixed interior is unaffected -- its
		# minimum is its extent.
		size = self._region_length(struct, placement)
		if size is None:
			return ["", f"\t// No accessor for {placement.path}: its encoded",
			        f"\t// extent is {placement.codec}'s to report.",
			        *self._undecoded_note(placement)]

		lines = [
			"",
			f"\t/// `{placement.path}` is `{placement.codec}` output: the bytes",
			"\t/// on the wire rather than the value. What they mean is behind",
			"\t/// the transform (13.5).",
			f"\tpub fn {name}(&self) -> &[u8] {{",
			f"\t\tlet at = {self._unparen(start)};",
			# Clamped, because the length is the interior's and the interior is
			# sized by fields the message chose.
			f"\t\tlet n  = core::cmp::min({size},",
			"\t\t\tself.bytes.len().saturating_sub(at));",
			"\t\t&self.bytes[at..at + n]",
			"\t}",
		]

		return lines + self._decode_accessor(struct, placement, size)

	def _coded_delimited(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A region found by scanning and then decoded (section 13.6).

		Scan first, decode second: a stuffing code protects its own terminator,
		so the sequence is unambiguous in the encoded bytes and would not be in
		the decoded ones. This backend emitted the bytes and said nothing about
		the transform, so a reader had no way to know they were not the value.
		"""
		name    = _ident(c_name(local_name(struct, placement)))
		decoded = self._decode_accessor(struct, placement, f"self.{name}_len()")
		# The note above documents the decoder, so no blank line between
		# them: clippy's `empty_line_after_doc_comments` (26.1240).
		if decoded[:1] == [""]:
			decoded = decoded[1:]

		about = ([("\t/// The decoded bytes are below: the transform is derived"
		           " from the"),
		          f"\t/// kernel, so the length is {placement.codec}'s to"
		          " report and not",
		          "\t/// this module's to guess."] if decoded else
		         [("\t/// There is no accessor for the decoded bytes: the"
		           " transform is"),
		          f"\t/// the caller's to run, and its length is"
		          f" {placement.codec}'s to report",
		          "\t/// rather than this module's to guess."])

		return [
			"",
			f"\t/// `{placement.path}` is `{placement.codec}` output, and the",
			"\t/// bytes above are the encoded form.",
			"\t///",
			*about,
			"\t///",
			"\t/// The scan runs on the encoded bytes, which is the order the",
			"\t/// format specifies -- a stuffing code protects its own",
			"\t/// terminator, so the sequence is unambiguous here and would",
			"\t/// not be after decoding.",
			*decoded,
		]

	def _decode_accessor(self, struct: ResolvedStruct, placement: Placement,
			encoded: str) -> list[str]:
		"""The decoded bytes, into a buffer the caller owns.

		`encoded` is how many bytes the wire form occupies: a constant for a
		sized region, the scan's own length for a delimited one -- and not the
		span, which includes a delimiter the codec has no business
		transforming.
		"""
		codec = self.codecs.get(placement.codec or "")
		if codec is None:
			return []

		# A tier-1 codec is bound to an implementation and to the ABI of
		# 13.2a, which is settled whatever the algorithm -- so a region with
		# an `extern` impl decodes here too (26.35).
		symbol = decoder_symbol(self.schema, placement.codec or "")
		if symbol is not None:
			return self._extern_decode(struct, placement, codec, symbol,
			                           encoded)

		if not self._decodes(placement):
			return []

		# `decode_ratio`, not `codec.ratio`: a length-preserving kernel
		# declares no ratio and its decoded size is the encoded one.
		ratio = decode_ratio(codec)
		assert ratio is not None

		name    = _ident(c_name(local_name(struct, placement)))
		bound   = decode_bound(codec, placement)
		bitwise = decode_counts_bits(codec)
		sym     = f"{c_name(placement.codec or '').lower()}_decode"
		scale   = " * 8" if bitwise else ""
		unscale = " / 8" if bitwise else ""
		return [
			"",
			f"\t/// The decoded bytes of `{placement.path}`, into a buffer the",
			"\t/// caller owns. Nothing here allocates, so the capacity is a",
			*(
			  # A BOUNDED ratio yields 1:1 from `decode_ratio`, which is the
			  # only safe upper bound -- but a stuffing code does not
			  # preserve length, so saying it does would replace the wrong
			  # arithmetic with a wrong sentence.
			  [f"\t/// parameter -- {placement.codec} stuffs bytes in, so"
			   " decoding takes",
			   "\t/// them out and never puts more back. The value is at"
			   " most as long",
			   "\t/// as the wire form, and that is the buffer."]
			  if getattr(codec, "expansion", None)
			  is ast.Expansion.RATIO_BOUNDED else
			  [f"\t/// parameter -- {placement.codec} preserves length, so"
			   " the value is",
			   "\t/// exactly as long as the wire form. A short buffer is",
			   "\t/// refused rather than half-filled."]
			  if ratio == (1, 1) else
			  [f"\t/// parameter -- {ratio[0]}:{ratio[1]}, so the value is"
			   " that much smaller",
			   "\t/// than the wire form. A short buffer is refused rather"
			   " than",
			   "\t/// half-filled."]),
			*([f"\tpub const {name.upper()}_DECODED_MAX: usize = {bound};", ""]
			  if bound is not None else []),
			f"\tpub fn {name}_decode(&self, out: &mut [u8]) -> Result<usize> {{",
			# The bytes the region holds, not the length its fields
			# claim: a short message gives fewer, and the native kernel
			# indexes them (26.996).
			f"\t\tlet input = self.{name}();",
			f"\t\tlet encoded = core::cmp::min({encoded}, input.len());",
			f"\t\tlet need = encoded * {ratio[1]} / {ratio[0]};",
			"",
			"\t\tif out.len() < need {",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			"\t\t// The kernel is derived and native (0017's amendment of",
			"\t\t// 2026-09-04), defined in this module: no `unsafe`.",
			f"\t\tlet written = {sym}(input, encoded{scale}, out);",
			f"\t\tOk(written{unscale})",
			"\t}",
		]

	def _unplaceable_coverage(self, placement: Placement) -> list[str]:
		"""Why no scattered accessor exists when a covered offset is unknown."""
		covered = ", ".join(f"`{name}`" for name in placement.coded_covers)
		return [
			"",
			f"\t// No transform accessor for `{placement.path}`: it covers"
			f" {covered},",
			"\t// and one of those does not sit at an offset this layout can",
			"\t// fix. The scattered ABI (13.2b) takes a list of spans, and a",
			"\t// span is an address and a length.",
		]

	def _scattered_transforms(self, struct: ResolvedStruct) -> list[str]:
		"""In-place transforms for every region whose `covers` clause sends it
		to the scattered ABI (13.2b, 14.1a).

		On the `Mut` view, because this writes: `self.bytes` is `&mut [u8]`
		here and `&[u8]` on the read-only one, so the borrow checker says what
		the other backends leave to a comment.

		Every run in one call: a mask derived per call is a different
		transform, which is what a `covers` clause asks for and why it does
		not decompose into one call per span.
		"""
		lines: list[str] = []

		for placement in own_members(struct):
			if placement.kind != "coded" or not placement.coded_covers:
				continue
			symbol = extern_symbol(self.schema, placement.codec or "")
			if symbol is None:
				continue

			name  = _ident(c_name(local_name(struct, placement)))
			names = ", ".join(f"`{one}`" for one in placement.coded_covers)
			runs  = coded_spans(struct, placement)
			if runs is None:
				lines += [
					"",
					f"\t// No transform accessor for `{placement.path}`: it"
					f" covers {names},",
					"\t// and one of those does not sit at an offset this"
					" layout can",
					"\t// fix. A span is an address and a length (13.2b).",
				]
				continue

			# 14.1b, as C's copy explains: `before` means the tag covers
			# this transform's output, so it goes stale and the caller has
			# to be handed the `Dirty` that records it.
			order = next((attr.value.name for attr in placement.attrs
			              if attr.name == "tag_order"
			              and isinstance(attr.value, ast.NameRef)), None)
			tags  = sorted({tag for held in struct.layout.placements
			                if held is placement
			                or held.name in placement.coded_covers
			                for tag in held.covered_by})
			stales = order == "before" and bool(tags)
			params = ("&mut self, dirty: &mut Dirty" if stales
			          else "&mut self")

			extent = self._region_length(struct, placement)
			if extent is None:
				lines += [
					"",
					f"\t// No transform accessor for `{placement.path}`: its",
					f"\t// encoded extent is {placement.codec}'s to report.",
				]
				continue

			for direction in ("encode", "decode"):
				lines += [
					"",
					f"\t/// Apply and remove `{placement.codec}` across"
					f" `{placement.path}`",
					f"\t/// and {names}, in place, over the spans below"
					" (13.2b).",
					f"\tpub fn {name}_{direction}_spans({params})"
					" -> Result<()> {",
					"\t\tlet mut spans = [SituSpan { base: "
					"core::ptr::null_mut(), len: 0 }; " + f"{len(runs)}];",
				]
				for index, (first, last) in enumerate(runs):
					assert first.offset_bits is not None
					assert last.offset_bits is not None
					lead = (last.offset_bits - first.offset_bits) // 8
					tail = (extent if last is placement
					        else str(last.size_bits // 8))
					size = f"{lead} + {tail}" if lead else tail
					lines += [
						f"\t\tspans[{index}].base = self.bytes"
						f"[{first.offset_bits // 8}..].as_mut_ptr();",
						f"\t\tspans[{index}].len  = ({size}) as u32;",
					]
				lines += [
					"\t\t// SAFETY: every span addresses this message's own",
					"\t\t// bytes and carries the length the layout gives it.",
					"\t\tlet code = unsafe {",
					f"\t\t\t{symbol}_{direction}_spans(spans.as_ptr(),"
					f" {len(runs)})",
					"\t\t};",
					"\t\tif code != 0 {",
					"\t\t\treturn Err(situ_rt::Error::from_code(code));",
					"\t\t}",
					*([f"\t\tdirty.mark({self._dirty_bits(struct, placement)});"]
					  if stales else []),
					"\t\tOk(())",
					"\t}",
				]

		return lines

	def _extern_decode(self, struct: ResolvedStruct, placement: Placement,
			codec: object, symbol: str, encoded: str) -> list[str]:
		"""The decode of a tier-1 region, through the ABI its `impl` binds."""
		name  = _ident(c_name(local_name(struct, placement)))
		bound = decode_bound(codec, placement)
		start = f"self.{name}().as_ptr()"
		# An `lz77` kernel's decoder is in this module, in safe Rust and
		# with C's refusals as its own (26.1532).
		native = (f"\t\tlet written = {c_name(placement.codec or '').lower()}_decode("
		          f"self.{name}(), &mut out[..ROOM])?;"
		          if decodes_in_room(self.schema, placement.codec or "")
		          else "")
		wrote = "written" if native else "written as usize"

		# A `covers` clause takes the scattered form of the ABI (13.2b),
		# which works in place -- so its accessor belongs on the `Mut` type
		# and not here. Rust is the only backend where that distinction is in
		# the type system rather than in a comment, and it is the right one:
		# an in-place transform is a write, and this view cannot write.
		if placement.coded_covers:
			name = _ident(c_name(local_name(struct, placement)))
			# `//`: it documents no item here (26.1240).
			return [
				"",
				f"\t// `{placement.path}` covers spans outside itself"
				" (14.1a), so",
				f"\t// its transform is in place: see"
				f" `{name}_encode_spans` and",
				f"\t// `{name}_decode_spans` on the `Mut` view.",
			]

		# A region whose encoded size the message states (26.1498): C's
		# contract -- the caller's buffer holds the interior's stated size,
		# the decoder is given exactly that, and a shorter output is the
		# mismatch.
		if traverse.stated_region(placement) is not None:
			rule = traverse.decoded_extent(struct, placement, codec,
			                               self.resolved.structs)
			lengths = ([self._length_expression(struct, one)
			            for one in rule.variable] if rule is not None else [None])
			most_stated = traverse.stated_maximum(placement,
			                                      self.resolved.layout.env)
			if (rule is None or any(one is None for one in lengths)) \
					and most_stated is not None:
				# No field says how many bytes decoding must give, and
				# `[max]` says how many it may: C's contract (26.1503).
				return [
					"",
					f"\t/// The most bytes decoding `{placement.path}` may give,"
					" its `[max]`.",
					f"\tpub const {name.upper()}_DECODED_MAX: usize ="
					f" {most_stated};",
					"",
					f"\t/// The decoded bytes of `{placement.path}`, into a"
					" buffer the caller",
					"\t/// owns of at least `[max]` bytes: longer output is"
					f" `{symbol}_decode`'s",
					"\t/// refusal (26.1503).",
					f"\tpub fn {name}_decode(&self, out: &mut [u8]) -> Result<usize> {{",
					f"\t\tlet most = Self::{name.upper()}_DECODED_MAX;",
					"\t\tif out.len() < most {",
					"\t\t\treturn Err(situ_rt::Error::Bounds);",
					"\t\t}",
					*([native.replace("ROOM", "most")] if native else [
					"\t\tlet mut written: u32 = 0;",
					"\t\t// SAFETY: the implementation is the one this schema",
					"\t\t// binds, handed this region's own bytes and the",
					"\t\t// caller's buffer with no more room than `[max]`.",
					"\t\tlet code = unsafe {",
					f"\t\t\t{symbol}_decode({start},"
					f" ({encoded}) as u32,",
					"\t\t\t\tout.as_mut_ptr(), most as u32, &mut written)",
					"\t\t};",
					"\t\tif code != 0 {",
					"\t\t\treturn Err(situ_rt::Error::from_code(code));",
					"\t\t}"]),
					*self._decoded_check(struct, placement, wrote),
					f"\t\tOk({wrote})",
					"\t}",
				]
			if rule is None or any(one is None for one in lengths):
				return ["",
				        f"\t// No decode for `{placement.path}`: its interior's"
				        " size is not one",
				        "\t// this can read before decoding (26.1498)."]
			want = " + ".join([f"{rule.constant}i64"]
			                  + [f"(({one}) as i64)" for one in lengths])
			most = traverse.decoded_max(struct, placement)
			return [
				"",
				f"\t/// How many bytes decoding `{placement.path}` must give:"
				" its",
				"\t/// interior's own extent, from fields outside it"
				" (26.1498).",
				*([f"\tpub const {name.upper()}_DECODED_MAX: usize = {most};",
				   ""] if most is not None else []),
				f"\tpub fn {name}_decoded_len(&self) -> usize {{",
				f"\t\tsitu_rt::nonneg({want})",
				"\t}",
				"",
				f"\t/// The decoded bytes of `{placement.path}`, into a buffer"
				" the caller",
				"\t/// owns and of at least the size the message states for"
				" them.",
				*([f"\t/// `{symbol}_decode`, generated from"
				   f" `{placement.codec}`'s kernel, is",
				   "\t/// handed exactly that size, so longer output is its"
				   " refusal",
				   "\t/// and shorter is a constraint (26.1498, 26.1532)."]
				  if native else [
				f"\t/// `{placement.codec}` is a tier-1 codec: `{symbol}_decode`"
				" is handed",
				"\t/// exactly that size, so longer output is its refusal and"
				" shorter",
				"\t/// is a constraint (26.1498)."]),
				f"\tpub fn {name}_decode(&self, out: &mut [u8]) -> Result<usize> {{",
				f"\t\tlet want = self.{name}_decoded_len();",
				"\t\tif out.len() < want {",
				"\t\t\treturn Err(situ_rt::Error::Bounds);",
				"\t\t}",
				*([native.replace("ROOM", "want")] if native else [
				"\t\tlet mut written: u32 = 0;",
				"\t\t// SAFETY: the implementation is the one this schema binds",
				"\t\t// and this is the one call that crosses to it. The input",
				"\t\t// is this region's own bytes and the output the caller's,",
				"\t\t// passed with no more room than the message states.",
				"\t\tlet code = unsafe {",
				f"\t\t\t{symbol}_decode({start},"
				f" ({encoded}) as u32,",
				"\t\t\t\tout.as_mut_ptr(), want as u32, &mut written)",
				"\t\t};",
				"",
				"\t\tif code != 0 {",
				"\t\t\treturn Err(situ_rt::Error::from_code(code));",
				"\t\t}"]),
				f"\t\tif {wrote} != want {{",
				"\t\t\treturn Err(situ_rt::Error::Constraint);",
				"\t\t}",
				*self._decoded_check(struct, placement, "want"),
				"\t\tOk(want)",
				"\t}",
			]

		if native:
			return [
				"",
				f"\t/// The decoded bytes of `{placement.path}`, into a buffer"
				" the",
				"\t/// caller owns: `Bounds` where that is short (26.1532).",
				f"\tpub fn {name}_decode(&self, out: &mut [u8]) -> Result<usize> {{",
				f"\t\t{c_name(placement.codec or '').lower()}_decode("
				f"self.{name}(), out)",
				"\t}",
			]

		return [
			"",
			f"\t/// The decoded bytes of `{placement.path}`, into a buffer the",
			"\t/// caller owns. Nothing here allocates, so the capacity is a",
			"\t/// parameter.",
			"\t///",
			f"\t/// `{placement.codec}` is a tier-1 codec: `{symbol}_decode`"
			" is the",
			"\t/// implementation this schema binds, and its error is its own",
			"\t/// to report (13.1, 13.2a).",
			*([f"\tpub const {name.upper()}_DECODED_MAX: usize = {bound};", ""]
			  if bound is not None else []),
			f"\tpub fn {name}_decode(&self, out: &mut [u8]) -> Result<usize> {{",
			"\t\tlet mut written: u32 = 0;",
			"\t\t// SAFETY: the implementation is the one this schema binds",
			"\t\t// and this is the one call that crosses to it. The input is",
			"\t\t// this region's own bytes and the output is the caller's,",
			"\t\t// both passed with the lengths they actually have.",
			"\t\tlet code = unsafe {",
			f"\t\t\t{symbol}_decode({start},"
			f" ({encoded}) as u32,",
			"\t\t\t\tout.as_mut_ptr(), out.len() as u32, &mut written)",
			"\t\t};",
			"",
			"\t\tif code != 0 {",
			"\t\t\treturn Err(situ_rt::Error::from_code(code));",
			"\t\t}",
			"\t\tOk(written as usize)",
			"\t}",
		]

	def _codec_externs(self) -> list[str]:
		"""Decoders this module calls, declared once at module scope."""
		# A derived decode is native and inline (`_derived_codecs`, 26.996),
		# so only the tier-1 implementations are C's.
		wanted: list[str] = []

		# The tier-1 ones, under the symbol their `impl` binds (13.2a).
		tier_one = sorted({
			symbol for struct in self.resolved.structs.values()
			for held in own_members(struct)
			if region_decodes(held)
			and (symbol := extern_symbol(self.schema,
			                             held.codec or "")) is not None})

		if not wanted and not tier_one:
			return []

		# And the scattered pair (13.2b), for a region whose `covers` clause
		# sends it there. Keyed on the clause rather than the codec: the same
		# codec may be reached both ways by two different schemas.
		scattered = sorted({
			symbol for struct in self.resolved.structs.values()
			for held in own_members(struct)
			if held.codec and held.kind == "coded" and held.coded_covers
			and (symbol := extern_symbol(self.schema, held.codec)) is not None})

		return [
			"",
			# `//` and not `///`: a doc comment on an `extern` block is an
			# `unused_doc_comments` warning, and warnings are errors here.
			"// The tier-1 codec implementations this schema binds, which are",
			"// the caller's C (13.2a); derived ones are defined in this module.",
			*([
				"// The span a scattered transform is handed (13.2b). `repr(C)`",
				"// because C is what reads it, and the layout is the contract.",
				"// `Copy` so that a fixed-size array of them can be built in",
				"// one expression before the list is filled in.",
				"#[derive(Clone, Copy)]",
				"#[repr(C)]",
				"pub struct SituSpan {",
				"\tpub base: *mut u8,",
				"\tpub len:  u32,",
				"}",
				"",
			] if scattered else []),
			'extern "C" {',
			*[f"\tfn situ_{c_name(name)}_decode(input: *const u8,"
			  f" {'bits' if decode_counts_bits(self.codecs[name]) else 'len'}:"
			  " u32, out: *mut u8) -> u32;" for name in wanted],
			*[f"\tfn {symbol}_decode(input: *const u8, in_len: u32,"
			  " out: *mut u8, out_cap: u32, out_len: *mut u32) -> u32;"
			  for symbol in tier_one if symbol not in scattered],
			*[line for symbol in scattered for line in (
				f"\tfn {symbol}_encode_spans(spans: *const SituSpan,"
				" count: u32) -> u32;",
				f"\tfn {symbol}_decode_spans(spans: *const SituSpan,"
				" count: u32) -> u32;")],
			"}",
		]

	def _decodes(self, placement: Placement) -> bool:
		"""Whether a DERIVED decode is declared for this region.

		Not merely whether one is. A codec whose `impl` binds an extern
		symbol decodes through that symbol under the tier-1 ABI, and
		`_decode_accessor` returns `_extern_decode` before it ever asks the
		kernel -- so the `fn situ_<name>_decode` this gates is one nothing
		calls. C declares neither, this backend and C++ declared both
		(26.138, 26.513); the C++ copy carries the longer note and 26.368's
		precedent.
		"""
		from situc.codegen.rust import derived as kernels

		if extern_symbol(self.schema, placement.codec or "") is not None:
			return False
		codec = self.codecs.get(placement.codec or "")
		if codec is None or not decodes_here(codec):
			return False
		ratio = decode_ratio(codec)
		if ratio is None or ratio[0] == 0:
			return False
		decl = next((one for one in self.schema.codecs()
		             if one.name == placement.codec), None)
		return decl is not None and decl.kernel is not None \
			and kernels._for_kernel(decl, "situ") is not None

	def _arm_accessors(self, struct: ResolvedStruct) -> list[str]:
		"""Each variant arm's members, guarded by the discriminant (9.6)."""
		lines: list[str] = []
		for variant in own_members(struct):
			if variant.kind != "variant":
				continue
			if offset_unresolvable(self.resolved.structs, struct, variant):
				lines.extend(["", f"\t// No accessors for the arms of"
				              f" `{variant.name}`: it stands behind",
				              "\t// a member nobody can measure."])
				continue
			for arm, member in arm_members(struct, variant):
				if member is not None:
					held = self._arm_member(struct, variant, arm, member)
					lines.extend(held)
					lines.extend(self._measured_from(struct, member, held))
		return lines

	def _arm_guard(self, struct: ResolvedStruct, variant: Placement,
			arm: Arm, selected: bool = False,
			placement: Placement | None = None) -> str | None:
		"""Whether this arm is NOT the one present -- or, given `selected`,
		whether it is.

		Lifted out of `_arm_member` so that `validate` can reuse the same
		sentence rather than write a second one. An arm's accessor and the
		arm's own constraints have to agree about which arm is there, and
		two spellings of one discriminant test are two places to be wrong
		about it. C keeps the same pair, under the same name.

		Both polarities from one place, because the two callers want
		opposite answers and C's spelling does not survive the trip: an
		accessor refuses the arm that is absent, while a check runs for the
		arm that is present, and wrapping the refusal gives `!(x != 1)`
		where Rust says `x == 1`. The negation is unavoidable only for a
		`default` arm, which is present exactly when nothing else matched.

		A `default` arm with no `case` beside it is present ALWAYS, which
		is how one struct is framed by a length the message carries. This
		said None for it and the accessor was never written while the C
		and Python checks called theirs (openmlx4, 2026-11-19); `false` and
		`true` now, and `_arm_member` drops the block an always-false
		refusal would guard.
		"""
		held = self._disc(struct, variant)

		# `[since]` ON THE ARM, in the same sentence (26.424). An arm the
		# message's own version predates is ABSENT, which is what this test
		# already answers about an arm the discriminant did not select --
		# so the two belong in one condition rather than two, and both
		# callers get it without either asking.
		#
		# Without it a version-1 message was judged by a version-2 rule:
		# `case 2: u8 b [since = 2, must_eq = 9]` refused `ver = 1` for
		# holding the wrong byte, when at version 1 the field is not there.
		# The ordinary member's accessor has always emitted the version
		# test; an arm's had only the discriminant.
		older = ""
		if placement is not None and placement.since \
				and placement.version_field:
			reads = self._over_fields(struct, placement.version_field, "self")
			older = (f" && {reads} >= {placement.since}" if selected
			         else f" || {reads} < {placement.since}")

		if arm.value is None:
			matched = matched_values(variant)
			if not matched:
				return older[len(" || "):] \
					or ("true" if selected else "false")
			joined = " || ".join(_is(held, one.value) for one in matched)
			base   = f"!({joined})" if selected else joined
			return f"({base}{older})" if older else base
		base = (_is if selected else _is_not)(held, arm.value)
		return f"({base}{older})" if older else base

	@staticmethod
	def _ok_wrapped(load: str) -> str:
		"""`Ok(...)` around a load that may open with its own comment.

		An enum load is a `match` with two comment lines above it, and
		wrapping the whole thing put `Ok(` in front of a `//` -- legal
		Rust that reads as though the comment were the value. The comments
		keep their place above the expression and only the expression is
		wrapped.
		"""
		lines   = load.split("\n")
		leading = 0
		while leading < len(lines) and lines[leading].lstrip().startswith("//"):
			leading += 1
		# The first line carries no indent of its own: every caller embeds
		# it after a `\t\t`, so lifting it out of the expression leaves it
		# at column zero unless it is given one here.
		above = [one if one.startswith("\t") else f"\t\t{one}"
		         for one in lines[:leading]]
		body  = "\n".join(lines[leading:]).lstrip("\t")
		return "\n".join([*above, f"\t\tOk({body})"])

	def _arm_in_window(self, struct: ResolvedStruct,
			variant: "Placement | None", placement: Placement,
			lines: list[str]) -> list[str]:
		"""An arm's accessors, each refusing it where the variant states a
		size shorter than the arm takes (26.1573), whether the schema says
		how much that is or the message does (26.1929)."""
		if variant is None:
			found = arm_of(struct, placement)
			if found is None:
				return lines
			variant = found[0]
		needs: str | None = None
		for _, member, fixed in traverse.arms_in_a_window(
				self.resolved.structs, struct, variant):
			if member is placement:
				raw = None if fixed is not None \
					else self._raw_length_expression(struct, member)
				needs = f"{fixed}" if fixed is not None \
					else raw and f"({raw})"
		length = self._variant_length(struct, variant) \
			if needs is not None and not in_a_region(struct, variant) else None
		if length is None:
			return lines
		kept: list[str] = []
		for at, line in enumerate(lines):
			kept.append(line)
			if line == "\t\t}" and lines[at - 1] \
					== "\t\t\treturn Err(Error::Version);":
				kept += [f"\t\tif ({length}) < {needs} {{",
				         "\t\t\treturn Err(Error::Bounds);", "\t\t}"]
		return kept

	def _versioned_member(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		"""The accessors of a `[since]` run of structs or varint: C's
		`_versioned_member` says why they are its member's own (26.1792)."""
		arm    = entry.placement
		own    = traverse.as_a_member(struct, arm)
		stem   = c_name(local_name(struct, own))
		reads  = self._rule_text(struct, arm.version_field or "")
		gate   = [f"\t\tif {reads} < {arm.since} {{",
		          "\t\t\treturn Err(Error::Version);", "\t\t}"]
		if own.radix is not None and own.is_fixed_size \
				and own.offset_bits is not None:
			gate += [f"\t\tif self.bytes.len() < {own.offset_bytes}"
			         f" + {own.size_bits // BITS_PER_BYTE} {{",
			         "\t\t\treturn Err(Error::Bounds);", "\t\t}"]
		lines: list[str] = []
		counted = False
		for line in self._getter_body(struct, replace(entry, placement=own)):
			lines.append(line)
			if line.startswith(tuple(f"\tpub fn {name}(" for name in (
					_ident(stem), f"{stem}_at", f"{stem}_next"))):
				lines.extend(gate)
			if line.startswith((f"\tpub fn {stem}_raw(",
			                    f"\tpub fn {stem}_digits(")):
				lines.extend([gate[0], "\t\t\treturn &[];", "\t\t}"])
			counted = counted or line.startswith(f"\tpub fn {stem}_count(")
		if counted:
			lines.extend([
				"",
				f"\t/// How many a message from version {arm.since} on has;"
				" an older one has",
				"\t/// no such member to count.",
				f"\tpub fn {stem}{traverse.ASKED_COUNT}(&self)"
				" -> Result<usize> {",
				*gate,
				f"\t\tOk(self.{stem}_count())", "\t}",
			])
			self._versioned_counts.append(stem)
		return lines

	def _arm_member(self, struct: ResolvedStruct, variant: Placement,
			arm: Arm, placement: Placement) -> list[str]:
		"""`_arm_member_lines`, less an `if false` block: an always-present
		arm's refusal can never run, and is left out rather than written."""
		if traverse.keeps_its_accessors(self.resolved.structs, placement):
			return self._versioned_member(struct, next(
				entry for entry in struct.entries
				if entry.placement.path == placement.path))
		lines = self._arm_in_window(struct, variant, placement, self._arm_member_lines(struct, variant, arm, placement))
		if placement.since is not None and placement.offset_bits is not None:
			# The frame's minimum does not reach a member only later
			# versions have, and a slice from past the end is a panic
			# whatever its length (26.1790).
			start = placement.offset_bytes
			lines = [re.sub(rf"^(\t+let at\s*=) {start};$",
			                rf"\1 self.bytes.len().min({start});", line)
			         for line in lines]
		kept: list[str] = []
		closing: str | None = None
		for line in lines:
			if closing is not None:
				if line == closing:
					closing = None
				continue
			if line.strip() == "if false {":
				closing = line[:len(line) - len(line.lstrip())] + "}"
				continue
			kept.append(line)
		return kept

	def _arm_member_lines(self, struct: ResolvedStruct, variant: Placement,
			arm: Arm, placement: Placement) -> list[str]:
		"""One arm member, as a `Result`: the arm may not be the one there.

		`Error::Version` is what an unrecognised discriminant gets, and
		reading an arm that is not present is the same mistake from the other
		end.
		"""
		test = self._arm_guard(struct, variant, arm,
		                       placement=placement)
		if test is None:
			return []

		placement = traverse.opaque_as_bytes(placement)

		# A `pad_to(n)` ARM gets no accessor, as a pad MEMBER does not
		# (26.848): the scalar branch below answers ONE byte of a span it
		# bounds-checks whole, a pad is a reserved RUN nothing is meant to
		# read, and the extent arithmetic does not need one -- a pad's
		# length comes from `pad_to`, not from the data. `situc diff`
		# probed it in all four, so the differential compared it and the
		# four agreed on one byte of three.
		if placement.pad_to is not None:
			# `//`, not `///`: nothing follows for it to document, and a
			# doc comment over a blank line is clippy's
			# `empty_line_after_doc_comments` (26.1240).
			return ["", f"\t// `{placement.path}` is reserved: no"
			        " accessor, and a pad", "\t// is a run the message"
			        " sizes, so there is no value to hand back."]

		# AN ARM PLACED BY `at`: the located member, behind the arm's test.
		# See the C backend (26.1044).
		if placement.located is not None:
			located = self._located(struct, placement)
			opened  = next(at for at, line in enumerate(located)
			               if line.startswith("\tpub fn ") and "<'m>(&self, msg"
			               in line and "_view" not in line)
			# One doc comment, not two: the located accessor's opens with
			# a blank line, which between them is clippy's
			# `empty_line_after_doc_comments` (26.1254).
			if located and located[0] == "":
				located = ["\t///", *located[1:]]
			return [
				"",
				f"\t/// `{placement.path}`, present when the discriminant selects",
				f"\t/// `{arm_label(arm)}`; `Error::Version` otherwise.",
				*located[:opened + 1],
				f"\t\tif {self._unparen(test)} {{",
				"\t\t\treturn Err(Error::Version);",
				"\t\t}",
				*located[opened + 1:],
			]

		name   = _ident(c_name(local_name(struct, placement)))
		scalar = placement.scalar
		start  = self._offset_expression(struct, placement)
		if start is None:
			return []

		head = [
			"",
			f"\t/// `{placement.path}`, present when the discriminant selects",
			f"\t/// `{arm_label(arm)}`; `Error::Version` otherwise.",
		]
		refuse = [f"\t\tif {self._unparen(test)} {{",
		          "\t\t\treturn Err(Error::Version);",
		          "\t\t}"]

		# `data_sized` in the guard, not just the two spellings that name a
		# count: `i32 run[n + 1]` sets neither `array_count` nor `sized_by`,
		# so an arm that is a run of values looked exactly like a scalar arm
		# and got a getter for the first element. The same sentence 26.47
		# wrote about the ordinary member dispatch, in the parallel one an
		# arm has.
		# A DELIMITED ARM (26.423), before the scalar branch below, which it
		# otherwise satisfies: `u8 line[] until "\n"` has a `scalar` and no
		# `array_count`, so it took that branch and answered ONE BYTE where
		# the identical member answers a span. Not one of the four arm
		# emitters mentioned delimiters at all.
		#
		# Three functions, as the member has: `_len` and `_span` ungated,
		# because the extent arithmetic reaches them only inside its own
		# test on the discriminant and a `usize` has no room to say
		# `Error::Version`; and the slice through a gated accessor.
		if placement.delimiters and scalar is not None:
			if traverse.framed_inside(struct, placement):
				# C's says why (26.1840).
				return ["", f"\t// No accessor for `{placement.path}`: it ends"
				        " where its", "\t// variant does, whose size is read"
				        " from inside the region. What", "\t// `inside()` gives"
				        " reads both."]
			at    = self._offset_expression(struct, placement)
			if at is None:
				return [*head, f"\t// ...and `{placement.name}` starts where"
				        " this backend cannot resolve."]
			# The CAP, which the arm ignored while the identical MEMBER
			# applied it (26.431): `until " " max 4` bounds the scan, and
			# without it the arm ran to the end of the frame. Measured on
			# `wide_delim_arm`, where the four answered len=6 over an
			# unterminated frame and the walker answered 4.
			room = self._scan_limit(struct, placement, at)
			# What a member asks the scan, an arm asks: C's 26.1836.
			many  = len(placement.delimiters) > 1
			scan  = f"{name}_raw_len" if placement.trimmed else f"{name}_len"
			found = self._scan_call(placement, self._scan_slice(struct, placement, at))
			value = f"self.{name}_raw()"
			trims: list[str] = []
			if placement.trimmed:
				value = (f"situ_rt::trim({value},"
				         f" {self._trim_set(placement)})")
				trims = [
					"\t/// `[trim]`: the whitespace at either end is framing,",
					"\t/// so the span keeps it and the value does not.",
					f"\tpub fn {name}_len(&self) -> usize {{",
					f"\t\t{value}.len()",
					"\t}",
					"",
				]
			return [
				*head,
				f"\tpub fn {scan}(&self) -> usize {{",
				f"\t\t{found}{'.0' if many else ''}",
				"\t}",
				"",
				# `before` is a SEPARATOR belonging to neither side and
				# `until` a terminator belonging to the member it ends
				# (26.291). The arm span added the delimiter either way, so
				# `before` answered as `until` inside an arm alone (26.444).
				*(["\t/// Content plus the delimiter: where the next member",
				   "\t/// starts. Where the delimiter is missing there is",
				   "\t/// nothing to add -- the arm ran to the end of the",
				   "\t/// slice.",
				   f"\tpub fn {name}_span(&self) -> usize {{",
				   *([f"\t\tlet (content, took) = {found};",
				      "\t\tcontent + took"] if many else
				     [f"\t\tlet content = self.{scan}();", "",
				      f"\t\tif content < {room} {{",
				      f"\t\t\tcontent + {len(placement.delimiter)}",
				      "\t\t} else {", "\t\t\tcontent", "\t\t}"]),
				   "\t}"]
				  if placement.delimiter_consumed else
				  ["\t/// The content alone: `before` makes the delimiter a",
				   "\t/// separator belonging to neither side.",
				   f"\tpub fn {name}_span(&self) -> usize {{",
				   f"\t\tself.{scan}()",
				   "\t}"]),
				"",
				# The delimiter is THERE, which separates a complete frame
				# from one cut short. A delimited MEMBER has had this all
				# along and an arm had none, so the arm's own check had
				# nothing to ask (26.423). Ungated for the same reason
				# `_len` is.
				"\t/// Whether the delimiter is within the slice: a frame",
				"\t/// that does not hold it was cut short, and the scan",
				"\t/// above stopped at the end of the slice rather than",
				"\t/// at the end of the member.",
				# ...and the content itself, ungated, which is what the
				# arm's own checks read. The GATED `{name}` beside it is
				# the caller's accessor and answers `err::version` for the
				# arm that is not present; a check already inside its own
				# test on the discriminant has nothing to do with that
				# answer, and the member's checks name `_raw`.
				f"\tpub fn {name}_raw(&self) -> &[u8] {{",
				f"\t\tlet at  = {at};",
				f"\t\tlet end = core::cmp::min(at + self.{scan}(),"
				" self.bytes.len());",
				"",
				"\t\t&self.bytes[core::cmp::min(at, end)..end]",
				"\t}",
				"",
				f"\tpub fn {name}_terminated(&self) -> bool {{",
				f"\t\tself.{scan}() < {room}",
				"\t}",
				"",
				*trims,
				f"\tpub fn {name}(&self) -> Result<&[u8]> {{",
				*refuse,
				f"\t\tOk({value})",
				"\t}",
			]

		if scalar is not None and placement.array_count is None \
				and placement.sized_by is None \
				and not data_sized(placement):
			# The arm question and the frame question are two. A struct's
			# minimum is its shortest arm's, so an arm past that minimum
			# sits outside a frame acquisition accepted. Rust does not read
			# past the slice -- it panics -- which is safe and is still a
			# different answer from the other three (26.325).
			span  = byte_span(placement)
			touch = (span[1] if span is not None
			         else (placement.size_bits + 7) // BITS_PER_BYTE)
			# The same two questions behind a variable member, where the
			# offset is an expression: an arm with no constant to compare
			# answered `Ok(0)` off the lax read for a byte past the frame,
			# where C and C++ said Bounds (26.885).
			bound = ([f"\t\tif self.bytes.len() < {span[0]} + {touch} {{",
			          "\t\t\treturn Err(Error::Bounds);",
			          "\t\t}"]
			         if span is not None else
			         [] if placement.offset_bits is not None else
			         [f"\t\tlet at = {start};",
			          f"\t\tif self.bytes.len() < at + {touch} {{",
			          "\t\t\treturn Err(Error::Bounds);",
			          "\t\t}"])
			# AN ENUM-TYPED ARM ANSWERS WHAT THE MEMBER ANSWERS (26.420).
			# Two settled decisions compose here rather than a new one
			# being taken. The member's getter hands back `Option<T>`,
			# because section 8.7 admits a value no member names, and
			# ships a `_bits` accessor beside it, because `Option<T> as
			# u64` is not a cast Rust has -- `_enum_bits` argues both. An
			# arm's getter hands back `Result<T>`, because it has a second
			# thing to report: the discriminant selects another arm, or
			# the frame is short. So an enum arm is `Result<Option<T>>`
			# and its bits are `Result<T>`.
			#
			# It answered `Result<u8>` until now: the value right and the
			# type the schema declared gone, so a caller of `plain` got
			# `Level::Low` where a caller of `held_lvl` got `1`.
			enumed = placement.type_name in self.enums
			rtype  = (self._field_type(placement) if enumed
			          else self._rust_type(scalar))
			offset = "at" if placement.offset_bits is None else None
			# The member's own reading of the bytes, whatever they hold: a
			# float's were converted here and packed decimal's not decoded,
			# so an arm of 1.5 read as 1069547520.0 (26.1843).
			value  = (
				self._ok_wrapped(self._load(placement, scalar, offset))
				if enumed else
				f"\t\tOk({self._load(placement, scalar, offset)})")
			bits = ([] if not enumed else [
				"",
				f"\t/// The bits behind `{name}`, whatever they spell.",
				"\t///",
				"\t/// The getter answers `None` for a value section 8.7 does",
				"\t/// not name; a key or a comparison still has to see it. The",
				"\t/// arm gate is asked first, as the getter asks it: reading",
				"\t/// the bits of an arm that is not present is the same",
				"\t/// mistake as reading its value.",
				f"\tpub fn {name}_bits(&self) -> Result<{self._rust_type(scalar)}> {{",
				*refuse,
				*bound,
				f"\t\tOk({self._unparen(self._raw_load(placement, scalar, offset))}"
				f" as {self._rust_type(scalar)})",
				"\t}",
			])
			return [
				*head,
				f"\tpub fn {name}(&self) -> Result<{rtype}> {{",
				*refuse,
				*bound,
				# `as` the field's type: `read_be` hands back a `u64` and
				# the ordinary getter casts the same way.
				#
				# The offset EXPRESSION where the arm's is dynamic, and
				# the default only where it is a constant. `_raw_load`
				# falls back to `placement.offset_bytes`, whose own
				# assertion reads *offset is dynamic* -- so an arm placed
				# after ANY data-sized member raised `AssertionError` out
				# of `situc build`. Three of four backends had it; C alone
				# did not (26.412).
				value,
				"\t}",
				*bits,
			]

		if scalar is not None and indexed_elements(placement):
			# A run of values wider than a byte. The slice below is not
			# available to it -- the element is ValueConverted, so the bytes
			# are not the values -- so it is the count and the indexed getter
			# an ordinary run gets, each of them a `Result` because the arm
			# may not be the one present.
			length = (self._length_expression(struct, placement)
			          if placement.array_count is None
			          else str(traverse.fixed_run_bytes(placement)))
			if length is not None:
				rtype = (self._field_type(placement)
				         if placement.type_name in self.enums
				         else self._rust_type(scalar))
				load  = self._run_element(placement, scalar,
				                          self._unparen(start))
				held  = self._elements_here(
					struct, placement,
					f"core::cmp::min({self._unparen(length)},\n"
					"\t\t\tself.bytes.len().saturating_sub(at))")
				return [
					*head,
					f"\tpub fn {_composed(name + '_count')}(&self)"
					" -> Result<usize> {",
					*refuse,
					f"\t\tlet at = {self._unparen(start)};",
					f"\t\tOk({held})",
					"\t}",
					"",
					f"\t/// Element `index` of `{placement.path}`. No slice",
					"\t/// accessor: the element is ValueConverted, so bytes",
					"\t/// handed back whole would not be the values.",
					f"\tpub fn {name}(&self, index: usize)"
					f" -> Result<{rtype}> {{",
					f"\t\tif index >= self.{_composed(name + '_count')}()? {{",
					"\t\t\treturn Err(Error::Bounds);",
					"\t\t}",
					self._ok_wrapped(self._unparen(load))
					if placement.type_name in self.enums
					else f"\t\tOk({self._unparen(load)})",
					"\t}",
				]

		if scalar is not None and scalar.bits == BITS_PER_BYTE:
			# A constant count is a length too, and `_length_expression`
			# answers only for the ones the data decides -- so `u8
			# gateway[4]`, an ICMP redirect's whole payload, got no accessor
			# and, unlike C++ next door, no note either. Silence about a
			# member is the one thing a reader cannot ask about.
			length = (self._length_expression(struct, placement)
			          if placement.array_count is None
			          else str(placement.array_count))
			if length is None:
				return [*head, f"\t// ...and its length is not one this"
				        " backend can compute."]
			return [
				*head,
				f"\tpub fn {name}(&self) -> Result<&[u8]> {{",
				*refuse,
				f"\t\tlet at = {self._unparen(start)};",
				# Clamped the way every other run is. Unclamped this did not
				# hand out too many bytes, which is what the same hole cost the
				# other three -- it panicked, on a DNS label declaring 55 bytes
				# in a five-byte frame. A panic is the safe end of that
				# spectrum and is still a generated accessor killing the
				# caller's process over bytes the caller did not choose.
				f"\t\tlet n  = core::cmp::min({self._unparen(length)},",
				"\t\t\tself.bytes.len().saturating_sub(at));",
				"\t\tOk(&self.bytes[at..at + n])",
				"\t}",
			]

		# A struct-typed arm: its members belong to its type, so handing back
		# one of those is the whole of the work.
		nested = self.resolved.structs.get(placement.type_name or "")

		# A RUN of records in an arm is not one record. The branch below
		# took `piece recs[n]` for a single `piece` and handed back the
		# first element under the run's name; C declines it with this
		# sentence, and `validate` walks the run itself (26.779).
		if is_struct_run(self.resolved.structs, placement):
			lines = self._arm_run(struct, placement, start, refuse)
			if lines:
				return [*head, *lines]
			return ["", f"\t// ...and `{placement.name}` is not a shape this "
			        f"backend reaches into yet."]

		# AN ARM OF A VARIANT THAT STATES ITS SIZE (26.1040) is read within
		# those bytes: `remaining` inside it ends where the variant does.
		if nested is not None and variant.size_expr is not None:
			inner = _pascal(nested.name)
			base  = c_name(local_name(struct, placement))
			size  = self._over_fields(struct, variant.size_expr, "self",
			                          cast="i64", bounded=True)
			return [
				*head,
				f"\tpub fn {_composed(base + '_extent')}(&self) -> usize {{",
				f"\t\tsitu_rt::nonneg({size})",
				"\t}",
				"",
				f"\tpub fn {name}(&self) -> Result<{inner}<'_>> {{",
				*refuse,
				f"\t\tlet at   = {self._unparen(start)};",
				f"\t\tlet size = self.{_composed(base + '_extent')}();",
				"\t\tif self.bytes.len() < at || self.bytes.len().saturating_sub(at) < size"
				f"{self._below(inner, 'SIZE' if nested.layout.is_fixed_size else 'SIZE_MIN', 'size')} {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				f"\t\tOk({inner} {{ bytes: &self.bytes[at..at + size]{self._child_fields(struct, placement)} }})",
				"\t}",
			]

		# A *variable-size* one, measured from its own bytes. C has emitted
		# this since variants landed and the other three demanded a single
		# size -- while `validate` called the accessor regardless, so a schema
		# with such an arm produced a module that does not compile. MQTT is
		# four of them: CONNECT, PUBLISH, SUBSCRIBE and UNSUBSCRIBE all end in
		# something the data sizes (26.55).
		if nested is not None and not nested.layout.is_fixed_size \
				and has_computable_extent(self.resolved.structs, nested):
			inner = _pascal(nested.name)
			base  = c_name(local_name(struct, placement))
			# An arm that IS the recursion -- `case 1: node kid`, which is
			# how a tagged tree is written. The depth travels with it.
			deep = descends(self.resolved.structs, struct, nested.name)
			return [
				*head,
				# How many bytes this arm occupies, for the switch that places
				# whatever follows the variant. The length chain names it and
				# only the ordinary nested member emitted one, so the first
				# schema with a variable-size arm named a method nothing
				# defines -- MQTT's CONNECT, three times over.
				*self._extent_from_at(struct, placement, base, inner, deep),
				*([] if not deep else [
					f"\tpub fn {_composed(base + '_extent_at')}"
					"(&self, depth: usize) -> usize {",
					f"\t\tlet at = {self._unparen(start)};",
					"\t\tif self.bytes.len() < at {",
					"\t\t\treturn 0;",
					"\t\t}",
					f"\t\t{inner} {{ bytes: &self.bytes[at..]{self._child_fields(struct, placement)} }}"
					".extent_at(depth + 1)",
					"\t}",
					"",
				]),
				*([] if deep else [
					f"\t/// How many bytes `{placement.path}` occupies, measured",
					"\t/// at an offset the caller already has. Summing these",
					"\t/// forward keeps an offset chain linear; without it",
					"\t/// `_extent` re-derived its own start and so did every",
					"\t/// earlier member, which cost 2^k for one access",
					"\t/// (26.555).",
					f"\tpub fn {_composed(base + '_extent_from')}(&self, at: usize)"
					" -> usize {",
					# Past the bytes, an empty slice rather than 0: the arm's
					# length may be its arguments' alone, read from bytes that
					# have arrived -- HTTP/2's padded HEADERS before its
					# payload -- as Python reads it (26.1182).
					"\t\tlet at = at.min(self.bytes.len());",
					f"\t\t{inner} {{ bytes: &self.bytes[at..]{self._child_fields(struct, placement)} }}.extent()",
					"\t}",
					"",
				]),
				*self._marked_from(struct, placement, base, inner, deep),
				f"\tpub fn {_composed(base + '_extent')}(&self) -> usize {{",
				*([f"\t\tself.{_composed(base + '_extent_at')}(0)"] if deep else
				  # The accumulating chain as statements, for `_chain_body`'s
				  # own reason: an expression cannot hold a running total, so
				  # every term in `_offset_expression` re-derives its start.
				  ((chain[:-1]
				    + [f"\t\tself.{_composed(base + '_extent_from')}(at)"])
				   if (chain := self._chain_body(struct, placement)) is not None
				   else [
					f"\t\tlet at = {self._unparen(start)};",
					f"\t\tself.{_composed(base + '_extent_from')}(at)",
				  ])),
				"\t}",
				"",
				f"\tpub fn {name}(&self) -> Result<{inner}<'_>> {{",
				*refuse,
				f"\t\tlet at = {self._unparen(start)};",
				"\t\tif self.bytes.len() < at {",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				"",
				"\t\t// Twice: once over what is left, to give the extent",
				"\t\t// something to measure, and once at the size it says.",
				f"\t\tlet whole = {inner} {{ bytes: &self.bytes[at..]{self._child_fields(struct, placement)} }};",
				"\t\tlet size  = whole.extent();",
				# Its own minimum as well, which `new` asks and this built
				# around: an `r` arm of one byte was walked where C, C++ and
				# Python refused it as BOUNDS, and a run cut inside answered
				# CONSTRAINT here alone.
				f"\t\tif whole.bytes.len() < size"
				f"{self._below(inner, 'SIZE_MIN', 'size')} {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				f"\t\tOk({inner} {{ bytes: &self.bytes[at..at + size]{self._child_fields(struct, placement)} }})",
				"\t}",
			]

		if nested is not None and nested.layout.is_fixed_size:
			inner = _pascal(nested.name)
			return [
				*head,
				f"\tpub fn {name}(&self) -> Result<{inner}<'_>> {{",
				*refuse,
				f"\t\tlet at = {self._unparen(start)};",
				# The same bounds question a nested member asks, asked here
				# too: an arm sits at an offset the discriminant chose, and
				# slicing to `at + SIZE` on a frame that stops earlier is a
				# panic rather than an `Err`.
				f"\t\tif self.bytes.len() < at"
				f"{self._below(inner, 'SIZE', 'self.bytes.len() - at')} {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				f"\t\t{inner}::new(&self.bytes[at..at + {inner}::SIZE]{self._child_args(struct, placement)})",
				"\t}",
			]

		# Said rather than skipped, for C's stated reason: "a header that
		# simply lacked the accessor would leave a reader looking for a
		# typo". This returned `[]`, so an arm whose type has no measurable
		# extent appeared in the generated Rust as neither an accessor nor a
		# note -- and the test comparing what the four backends refuse could
		# not see it, because an empty refusal set reads as "emitted it"
		# (26.190).
		# ...and the offset is not the extent. C has emitted one all along
		# while the other three emitted nothing, which the four-backend gate
		# recorded as a divergence it could not resolve (26.190). The map
		# settles it: `packet.body.publish` is `offset=Dynamic`, so it has an
		# offset the message decides, and the members inside it are
		# `FrameStatic` from there.
		#
		# Unguarded, as C's is: arithmetic over the lengths ahead of the arm,
		# which says nothing about which arm is present. The doc comment says
		# so.
		# `_arm_member`'s Python twin explains the condition: only a struct
		# arm whose extent cannot be computed, because C emits nothing for an
		# `opaque` arm and matching it is what keeps the four together.
		# The condition's text is "not a struct", which names every arm
		# member whose type is not one -- twelve of the corpus's seventy. What
		# it means is the one that reaches here, and the eleven scalar arms are
		# spared not by this line but by the three branches above returning
		# first. The two readings agree on a sample of one, `nl_message.body`'s
		# `rest`; `test_the_arm_shapes_are_the_ones_the_condition_was_written_`
		# `for` holds the population so a twelfth cannot arrive unnoticed.
		if self.resolved.structs.get(placement.type_name or "") is None:
			return [
				# C's wording exactly; see the Python twin.
				f"\t// ...and `{placement.name}` is not a shape this backend "
				f"reaches into yet.",
			]

		return [
			f"\t// No view for `{placement.path}`: one "
			f"`{placement.type_name}` is not measurable here, so nothing "
			f"can say where it ends. Its offset is below.",
			"",
			f"\t/// Where {placement.path} would start.",
			"\t///",
			"\t/// Arithmetic over the lengths ahead of it, so it is a number",
			"\t/// whether or not this arm is the one present -- ask the",
			"\t/// discriminant first. The members inside are at fixed",
			"\t/// offsets from here, which is what this is for.",
			f"\tpub fn {_composed(name + '_offset')}(&self) -> usize {{",
			f"\t\t{start}",
			"\t}",
		]

	def _no_parameter_accessor(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		"""Say why a `parameter` has no accessor of its own (0050).

		The struct field is the accessor: `new` takes the argument and
		stores it, so `view.arg_n` answers. A generated `fn n()` would
		read the bytes at the offset of the member AFTER it, a parameter
		occupying none, so the field is right and the method would be
		wrong.

		It used to be wrong for a second reason as well -- the field was
		spelled `n` too, so nothing in `view.n` against `view.n()` said
		which a caller had reached for. 26.706 prefixed the field and
		that reason is gone; this one is not.
		"""
		name = _ident(c_name(local_name(struct, entry.placement)))
		return [
			"",
			# Two spellings, and they are not the same one. The method
			# that is NOT emitted carries the schema's name, because that
			# is what a caller would have typed; the field that IS emitted
			# carries the prefix (26.706). Both were `{name}` until the
			# prefix landed, so the comment sent a reader to `view.n`,
			# which does not compile -- a comment in generated code is
			# read by somebody who cannot see this one.
			f"\t// No {name}(): `{entry.placement.path}` is a parameter, so"
			" the field",
			f"\t// `{self._argument_ident(entry.placement)}` above IS its"
			" value -- the caller gave it to `new`. A",
			"\t// method reading the bytes would read the member after it,"
			" which",
			"\t// occupies the offset a parameter does not.",
		]

	def _getter(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		bounds = self._value_bounds(struct, entry.placement) \
			if entry.placement.kind == "field" else []
		lead = self._lead_methods(struct, entry.placement)
		body = self._getter_body(struct, entry)
		return (bounds + lead + body
		        + self._measured_from(struct, entry.placement, body))

	def _secret_erase(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		"""A way to erase a `[secret]` member (section 14.6).

		`project.md` says `[secret]` "emits zeroization on scope exit or via
		an explicit `situ_zeroize()`", and said it without naming a target
		while one backend of four did it (26.314).

		`&mut self`, because erasing is a write and the borrow checker
		should refuse a live reader of the bytes being erased -- which is
		the same reason a setter takes it, and is a guarantee the other
		three targets cannot offer.
		"""
		since     = entry.placement.since \
			if entry.placement.version_field else None
		reads     = self._over_fields(
			struct, entry.placement.version_field or "", "self.as_ref()") \
			if since else ""
		asks      = ([f"\t\tif {reads} < {since} {{", "\t\t\treturn;", "\t\t}"]
		             if since else [])
		placement = traverse.as_a_member(struct, entry.placement)
		if not any(attr.name == "secret" for attr in placement.attrs):
			return []
		if placement.offset_bits is None or placement.size_bits is None:
			return []		# no constant span to erase

		name  = _ident(local_name(struct, placement))
		at    = placement.offset_bits // BITS_PER_BYTE
		width = placement.size_bits // BITS_PER_BYTE
		head  = [
			"",
			f"\t/// Erase {placement.path}, which is `[secret]`.",
			"\t///",
			"\t/// No debug or format accessor is generated for it: that is",
			"\t/// the most common way key material reaches a log. This is",
			"\t/// how a caller erases it when done, through the volatile",
			"\t/// write `situ_rt::zeroize` makes for the same reason C's",
			"\t/// runtime does.",
		]

		# `size_bits` is ZERO, not None, for a member the data sizes -- so
		# the guard above lets `u8 key[n] [secret]` through and the constant
		# span below was `bytes[1..1]`: an eraser that erases nothing, under
		# a doc comment promising erasure. The same shape reached C++ and
		# Python from this one, all three written in the pass that gave the
		# three backends an eraser at all (26.314, corrected in 26.316).
		# One some messages lack is erased from a message that has it, and
		# as far as the frame goes, whose minimum it is no part of (26.1790).
		if not placement.size_bits or since:
			declared = (str(width) if placement.size_bits
			            else self._length_expression(struct, placement))
			if declared is None:
				return [*head, "\t/// ...except that this backend cannot",
				        "\t/// compute the span, so there is no eraser: one",
				        "\t/// that guessed would clear the wrong bytes."]
			return [
				*head,
				f"\tpub fn {name}_zeroize(&mut self) {{",
				*asks,
				f"\t\tlet at = {at};" if not since
				else f"\t\tlet at = {at}.min(self.bytes.len());",
				# Clamped like every other run here: the length is the
				# message's, and C's unclamped one was a heap overflow
				# rather than a long slice.
				f"\t\tlet n  = core::cmp::min({self._unparen(declared)},",
				"\t\t\tself.bytes.len().saturating_sub(at));",
				"\t\tsitu_rt::zeroize(&mut self.bytes[at..at + n]);",
				"\t}",
			]

		return [
			*head,
			f"\tpub fn {name}_zeroize(&mut self) {{",
			f"\t\tsitu_rt::zeroize(&mut self.bytes[{at}..{at + width}]);",
			"\t}",
		]

	def _trim_set(self, placement: Placement) -> str:
		"""What `[trim]` removes for this member, as a byte-slice literal.

		The set stated by the file the MEMBER is written in, or space and
		tab where that file states none.
		Passed rather than known, because the runtime used to hold the
		answer and a format calling CR and LF whitespace kept them in the
		value.
		"""
		return "&[" + ", ".join(str(byte)
		                        for byte in placement.trim_set) + "]"

	def _lead_methods(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`skip`: the whitespace in front of a member, and what it costs.

		Three functions, each a different question. `_lead` is how many
		bytes of it stand at a given point; `_start` is where it begins,
		which is the sum of what precedes the member; `_stride_from` is how
		far the member reaches from there, lead included, which is what
		every later member adds.
		"""
		# The struct's OWN members only. A nested struct's member belongs to
		# that struct, an element's field to the element type, and an arm's
		# to the family that emits the arm -- each has its own offset chain,
		# and the lead belongs beside it. Emitting one here would name a
		# helper from a chain nothing in this class computes: C refuses that
		# at the point of use, and these three would not notice until the
		# accessor ran.
		if not placement.skip or not is_own_member(struct, placement):
			return []

		name  = c_name(local_name(struct, placement))
		chain = self._chain_body(struct, placement)
		if chain is None:
			return []

		deep = descends(self.resolved.structs, struct, placement.type_name or "")
		content = (str(fixed_span_bits(placement) // BITS_PER_BYTE)
		           if placement.is_fixed_size else
		           self._content_length_expression(
		               struct, placement, running="at + lead",
		               depth="depth" if deep else None))
		if content is None:
			return []

		set_   = ", ".join(str(byte) for byte in placement.skip)
		shown  = " ".join(placement.skip_shown) or "the declared set"
		lead   = _composed(name + "_lead")
		start  = _composed(name + "_start")
		suffix = "_at" if deep else ""
		carry  = ", depth: usize" if deep else ""
		stride = _composed(name + "_stride" + suffix)
		from_  = _composed(name + "_stride_from" + suffix)
		reach  = [f"\tpub fn {from_}(&self, at: usize{carry}) -> usize {{",
		          f"\t\tlet lead = self.{lead}(at);",
		          f"\t\tlead + ({content})",
		          "\t}"]

		return [
			"",
			f"\t/// The whitespace in front of {placement.path}: {shown}.",
			"\t///",
			"\t/// Those bytes are the member's own, so the struct still",
			"\t/// partitions its bytes exactly. What the lead costs is the",
			"\t/// offset, which is a scan from here on rather than a number.",
			f"\tpub fn {lead}(&self, at: usize) -> usize {{",
			f"\t\tif at >= self.bytes.len() {{",
			"\t\t\treturn 0;",
			"\t\t}",
			f"\t\tsitu_rt::skip_run(&self.bytes[at..], &[{set_}])",
			"\t}",
			"",
			"\t/// Where the whitespace begins, which is where the member",
			"\t/// before this one ended.",
			f"\tpub fn {start}(&self) -> usize {{",
			# A chain of constants never reassigns `at`, and `-D warnings`
			# makes `unused_mut` an error. `resolve_offsets` carries the
			# same allow for the same reason.
			"\t\t#[allow(unused_mut)]",
			*chain,
			"\t}",
			"",
			f"\t/// How far {placement.path} reaches from `at`: the",
			"\t/// whitespace, and then the member.",
			*reach,
			*self._marked_copy(struct, reach),
			"",
			f"\tpub fn {stride}(&self{carry}) -> usize {{",
			f"\t\tself.{from_}(self.{start}(){', depth' if deep else ''})",
			"\t}",
		]

	def _extent_from_at(self, struct: ResolvedStruct, placement: Placement,
			base: str, inner: str, deep: bool) -> list[str]:
		"""How far a member of a type that can contain this one reaches from
		a start the caller has, which an extent measuring by cursor is the one
		caller of: deriving the start here would measure everything in front
		of it again (26.909)."""
		if not deep or self._cursor(struct) is None:
			return []
		held = [f"\tpub fn {_composed(base + '_extent_from_at')}"
		        "(&self, at: usize, depth: usize) -> usize {",
		        "\t\tif self.bytes.len() < at {",
		        "\t\t\treturn 0;",
		        "\t\t}",
		        f"\t\t{inner} {{ bytes: &self.bytes[at..]"
		        f"{self._child_fields(struct, placement)} }}"
		        ".extent_at(depth + 1)",
		        "\t}",
		        ""]
		return [*held, *self._marked_copy(struct, held)]

	def _marked_from(self, struct: ResolvedStruct, placement: Placement,
			base: str, inner: str, deep: bool) -> list[str]:
		"""`_extent_from` over again where what it hands the type is read
		behind the recursion."""
		if deep:
			return []
		return self._marked_copy(struct, [
			f"\tpub fn {_composed(base + '_extent_from')}(&self, at: usize)"
			" -> usize {",
			"\t\tlet at = at.min(self.bytes.len());",
			f"\t\t{inner} {{ bytes: &self.bytes[at..]"
			f"{self._child_fields(struct, placement)} }}.extent()",
			"\t}",
			""])

	def _value_bounds(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`[min]`/`[max]` as associated consts a caller can share (26.125).
		The decision is `declared_value_bounds`; this is Rust's spelling."""
		low, high = declared_value_bounds(placement, self.resolved.layout.env)
		if low is None and high is None:
			return []
		scalar = placement.scalar
		assert scalar is not None
		name  = c_name(local_name(struct, placement)).upper()
		width = self._rust_type_for_bits(scalar.bits)
		rtype = width if not scalar.signed else "i" + width[1:]
		lines = [""]
		if low is not None:
			lines.append(f"\tpub const {name}_VALUE_MIN: {rtype} = {low};")
		if high is not None:
			lines.append(f"\tpub const {name}_VALUE_MAX: {rtype} = {high};")
		return lines

	def _getter_body(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		placement = entry.placement
		scalar    = placement.scalar

		kind = classify(struct, placement, self.structs)

		if kind is Member.OPAQUE:
			return self._opaque(struct, placement)
		if kind is Member.TAG:
			return self._tag(struct, placement)
		if kind is Member.MARKER:
			return self._marker(struct, placement)
		if kind is Member.RESERVED:
			return ["",
			        f"\t// {placement.path} is reserved: no accessor, and",
			        "\t// validate() holds it to the declared pattern."]
		if kind is Member.CODED:
			return self._coded_region(struct, placement)
		if kind is Member.TLV:
			return self._tlv_region(struct, placement)
		if kind is Member.INDEXED:
			return self._indexed_region(struct, placement)
		if kind is Member.LOCATED:
			return self._located(struct, placement)
		if kind is Member.REPEAT_WHILE:
			return self._repeat_while(struct, placement)
		if kind is Member.DELIMITED:
			lines = self._delimited(struct, placement)
			# A member of a sealed region names the region's codec, and is
			# plaintext where it may be read at all.
			if placement.codec is not None and placement.radix is None \
					and (placement.kind != "field"
					     or placement.sealed_by is None):
				lines.extend(self._coded_delimited(struct, placement))
			return lines
		if kind is Member.RECORD_RUN:
			return self._record_run(struct, placement)
		if kind is Member.VARIABLE:
			return self._variable(struct, placement)
		if kind is Member.UNPLACED or kind is Member.REGION:
			# A sealed region has no accessor of its own: its interior is behind
			# the gate, which is emitted below. The fallthrough note read as a
			# missing feature while sitting directly above the thing that supports
			# it -- the same contradiction the coded-region note had.
			if placement.kind == "sealed":
				if placement.unverified_ok:
					return self._waived(struct, placement)
				return ["",
				        f"\t// {placement.path} is sealed by"
				        f" {placement.codec}: it has no accessor",
				        f"\t// of its own, and its interior is reached through the"
				        " gate below,",
				        f"\t// which opens only once the tag has verified (14.3)."]

			if placement.kind == "variant":
				# Not a gap: a variant has no accessor of its own because
				# there is no one thing to hand back, and its arms are
				# emitted above. The fallthrough note said "not in the static
				# subset yet", which reads as a missing feature.
				late = traverse.carried_arm(struct, placement)
				if late is not None:
					return ["", f"\t// {placement.path} is in a message from"
					        f" version {late.since} on, and no",
					        "\t// part of an older one."]
				return ["",
				        f"\t// {placement.path} is a variant: exactly one arm",
				        "\t// is present, and each is above behind the",
				        "\t// discriminant that selects it. The variant itself",
				        "\t// has no accessor."]
			return ["", f"\t// {placement.path}: not in the static subset yet."]
		if kind is Member.VARINT:
			return self._varint_field(struct, placement)
		if kind is Member.NOTHING:
			return []

		name = _ident(local_name(struct, placement))

		if kind is Member.NESTED:
			nested = _pascal(placement.type_name or "")
			inner  = self.resolved.structs.get(placement.type_name or "")
			base   = c_name(local_name(struct, placement))
			at     = self._offset_expression(struct, placement)

			if inner is not None and not inner.layout.is_fixed_size \
					and at is not None:
				# The slice ran to the end of the buffer, which the inner
				# struct's own accessors survive -- they bound themselves --
				# so nothing crashed and nothing compiled wrong. What broke is
				# the member *after* it: with no extent to add, its offset
				# could not be resolved and it was silently left out of the
				# generated module entirely.
				#
				# `extent` is emitted on a stricter condition than this one,
				# so where the inner struct cannot be measured at all these
				# call a method that does not exist -- caught by rustc rather
				# than by anyone reading, which is the only mercy in it.
				if not has_computable_extent(self.resolved.structs, inner):
					return [
						"",
						f"\t// No accessor for {placement.path}: one "
						f"`{placement.type_name}` has no",
						"\t// extent this backend can compute, so nothing"
						" can say where it ends.",
					]
				# A member typed as something that can contain this
				# struct carries the depth on, exactly as a run's span
				# does -- the case only a mutual cycle reaches, since a
				# self-cycle recurses through a run.
				deep = descends(self.resolved.structs, struct, placement.type_name or "")
				return [
					"",
					f"\t/// How many bytes {placement.path} occupies here, read",
					"\t/// from its own contents.",
					*self._extent_from_at(struct, placement, base, nested, deep),
					*([] if not deep else [
						f"\tpub fn {_composed(f'{base}_extent_at')}"
						"(&self, depth: usize) -> usize {",
						f"\t\t{nested} {{ bytes: &self.bytes[({at})..]"
						f"{self._child_fields(struct, placement)} }}"
						".extent_at(depth + 1)",
						"\t}",
						"",
					]),
					# The `_from` form here too, for the same reason and
					# because the chain site cannot tell which emitter made a
					# member: asking the other one for a `_from` nobody wrote
					# is what `mqtt` found at once (26.555).
					*([] if deep else [
						f"\tpub fn {_composed(f'{base}_extent_from')}"
						"(&self, at: usize) -> usize {",
						"\t\tif self.bytes.len() < at {",
						"\t\t\treturn 0;",
						"\t\t}",
						f"\t\t{nested} {{ bytes: &self.bytes[at..]"
						f"{self._child_fields(struct, placement)} }}.extent()",
						"\t}",
						"",
					]),
					*self._marked_from(struct, placement, base, nested, deep),
					f"\tpub fn {_composed(f'{base}_extent')}(&self) -> usize {{",
					*([f"\t\tself.{_composed(f'{base}_extent_at')}(0)"] if deep
					  # The accumulating chain, not `{at}`: that is
					  # `_offset_expression`, and every term in it re-derives
					  # its own start. Emitting `_extent_from` and then handing
					  # it an expression left this at 2^k with the fix present
					  # and unused (26.555).
					  else ((chain[:-1]
					         + [f"\t\tself."
					            f"{_composed(f'{base}_extent_from')}(at)"])
					        if (chain := self._chain_body(struct, placement))
					           is not None
					        else [f"\t\tself."
					              f"{_composed(f'{base}_extent_from')}({at})"])),
					"\t}",
					"",
					f"\t/// {placement.path}, sized from its own contents.",
					"\t///",
					"\t/// `Err(Bounds)` where the frame does not contain it:",
					"\t/// every accessor on the result trusts that its own",
					"\t/// bytes are all here, which is 20.2's acquisition",
					"\t/// check one level in. C has refused this since phase",
					"\t/// 4 and the other three could not (26.31).",
					f"\tpub fn {name}(&self) -> Result<{nested}<'_>> {{",
					f"\t\tlet at = {at};",
					f"\t\tlet n  = self.{_composed(f'{base}_extent')}();",
					"\t\tif self.bytes.len() < at || self.bytes.len() - at < n {",
					"\t\t\treturn Err(Error::Bounds);",
					"\t\t}",
					# Fewer bytes than one can take is none: after a run the
					# frame cut, the extent of nothing is 0 (26.1466).
					*([f"\t\tif n < {floor} {{",
					   "\t\t\treturn Err(Error::Bounds);",
					   "\t\t}"]
					  if (floor := self._nested_floor(placement)) else []),
					f"\t\tOk({nested} {{ bytes: &self.bytes[at..at + n]"
					f"{self._child_fields(struct, placement)} }})",
					"\t}",
				]

			# A fixed-size nested struct at whatever offset the members before
			# it leave. This asked the placement for a constant one and
			# crashed the compiler on the assertion inside `offset_bytes` --
			# for a header, a variable-length field and another header, which
			# is as ordinary as a protocol gets. C reads its own offset
			# function here and always has.
			if at is None:
				return ["",
				        f"\t// No accessor for {placement.path}: this backend",
				        "\t// cannot resolve where it starts."]

			return [
				"",
				f"\t/// {placement.path} at {placement.offset_bytes}."
				if placement.offset_bits is not None else
				f"\t/// {placement.path}, at an offset the message decides.",
				"\t///",
				"\t/// `Err(Bounds)` where the frame does not contain it (26.31).",
				f"\tpub fn {name}(&self) -> Result<{nested}<'_>> {{",
				f"\t\tlet at = {self._unparen(at)};",
				f"\t\tif self.bytes.len() < at"
				f"{self._below(nested, 'SIZE', 'self.bytes.len() - at')} {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				# Cut to its own extent, as the other three cut it: a
				# nested struct's frame is itself, which is what makes
				# `[fills_frame]` hold there by construction (26.981). The
				# rest of the parent made Rust alone refuse `holder.inner`
				# for the byte after it (26.1063).
				f"\t\tOk({nested} {{ bytes: &self.bytes[at..at + {nested}::SIZE]"
				f"{self._child_fields(struct, placement)} }})",
				"\t}",
			]

		if kind is Member.TEXT_NUMBER:
			return self._fixed_text_number(struct, placement)
		if kind is Member.ARRAY:
			if scalar is None or scalar.bits != BITS_PER_BYTE:
				return self._struct_array(struct, placement)
			count = placement.array_count or 0
			# `_offset_expression`, not `offset_bytes`, which asserts on a
			# member the message places -- so `u8 head[2]` after any
			# variable-length member raised `offset is dynamic` rather than
			# building, a shape C has always handled. The bound is bound to a
			# local because the end is `at + count` in Rust once `at` stops
			# being a literal this backend can add to in Python.
			start = self._offset_expression(struct, placement)
			if start is None:
				return ["", f"\t// {placement.path}: its offset is a sum this"
				        " backend cannot render."]
			# A static offset keeps the literal arithmetic it always had, so
			# this fix shows up only where the shape was refused before: a
			# local for every array would have rewritten fifteen schemas'
			# Rust to say the same thing.
			if placement.offset_bits is not None:
				at, bind = str(placement.offset_bytes), []
				end = str(placement.offset_bytes + count)
			else:
				at, bind = "at", [f"\t\tlet at = {start};"]
				end = f"at + {count}"
			lines = [
				"",
				f"\t/// {placement.path}: {count} bytes. A slice, so the length",
				"\t/// travels with the pointer and cannot be lost.",
				f"\tpub fn {name}(&self) -> &[u8] {{",
				*bind,
				# Empty where they are not all here, for the reason the text
				# digits above give: a struct built over what is left of a
				# short message has no acquiring check behind it.
				f"\t\tif self.bytes.len() < {end} {{",
				"\t\t\treturn &[];",
				"\t\t}",
				f"\t\t&self.bytes[{at}..{end}]",
				"\t}",
			]
			if any(attr.name == "nul_terminated" for attr in placement.attrs):
				lines.extend([
					"",
					f"\t/// Content length: to the first zero byte, or {count}.",
					f"\tpub fn {name}_len(&self) -> usize {{",
					f"\t\tsitu_rt::nul_len(self.{name}())",
					"\t}",
				])
			return lines

		if scalar is None:
			return ["", f"\t// {placement.path}: not in the static subset yet."]

		# A member after a variable-length one is placed at run time. Its
		# arithmetic is the struct's own walk, and only where the read is
		# measured from differs.
		offset = (None if placement.offset_bits is not None
		          else self._offset_expression(struct, placement))

		# The layout solver refuses a bit-packed field at a dynamic offset
		# outright, so this asserts that rule rather than declaring a gap. If
		# the rule is relaxed it fires here instead of emitting a wrong bit
		# offset, which is undetectable at run time.
		assert not (placement.offset_bits is None and scalar.is_bit_packed), \
			f"{placement.path}: bit-packed at a dynamic offset"

		if placement.offset_bits is None and offset is None:
			return ["", f"\t// {placement.path}: its offset cannot be resolved."]

		if placement.since is not None and placement.version_field is not None:
			# `Result` rather than the value: there is nothing to return when
			# the field is not there, and returning the bytes that follow
			# would hand back another member's. `#[must_use]` means ignoring
			# the refusal does not compile clean.
			version = self._version(struct, placement, "self")
			return [
				"",
				*self._axes_doc(entry),
				f"\t/// Present from version {placement.since}. An older"
				" message does not",
				"\t/// carry these bytes, so this reports rather than reading"
				" what does.",
				f"\tpub fn {name}(&self) -> Result<{self._field_type(placement)}> {{",
				f"\t\tif {version} < {placement.since} {{",
				"\t\t\treturn Err(Error::Version);",
				"\t\t}",
				*self._versioned_bounds(placement),
				f"\t\tOk({self._load(placement, scalar, offset)})",
				"\t}",
			]

		# A scalar whose offset the message decides answers zero where it does
		# not fit. Rust's alternative is the panic inside `read_be`, which is
		# an abort in `no_std` -- a denial of service rather than a wrong
		# answer, and neither is what a caller wants (26.27).
		fits = self._fits(struct, placement,
		                  max(1, (scalar.bits + BITS_PER_BYTE - 1)
		                      // BITS_PER_BYTE))

		body = [
			*([f"\t\t{self._load(placement, scalar, offset)}"] if fits is None
			  else [
				f"\t\tif !({fits}) {{",
				# `None` where the field is an enum: the guard was written
				# for an integer getter and `return 0` does not typecheck
				# against `Option<T>`. An enum-typed member behind a
				# delimited one is the shape that has both.
				f"\t\t\treturn {self._nothing(placement)};",
				"\t\t}",
				f"\t\t{self._load(placement, scalar, offset)}",
			]),
			"\t}",
		]
		# The accessor again for a caller that knows where the field is, its
		# offset being every member in front of it measured over (26.909).
		known = [] if offset is None or not any(
			placement.path == held.path for held in self._reads(struct)) else [
			"",
			f"\tpub fn {_composed(c_name(local_name(struct, placement)) + '_from')}"
			f"(&self, at: usize) -> {self._field_type(placement)} {{",
			*(one.replace(offset, "at") for one in body),
		]

		return [
			"",
			*self._axes_doc(entry),
			*([] if fits is None else [
				"\t/// Zero where the member does not fit: its offset is a sum",
				"\t/// of lengths the message chose, and `validate` reports",
				"\t/// such a message as malformed.",
			]),
			f"\tpub fn {name}(&self) -> {self._field_type(placement)} {{",
			*body,
			*known,
			*self._enum_bits(placement, scalar, offset, fits, name),
		]

	def _enum_bits(self, placement: Placement, scalar: ScalarType,
			offset: str | None, fits: str | None, name: str) -> list[str]:
		"""The numeric read behind an enum-typed field's getter.

		The getter hands back `Option<T>`, because section 8.7 admits a value
		no member names -- and that is the right type for a *reader*, who has
		to be told the difference. It is the wrong one for anybody who wants
		the number: `Option<T> as u64` is not a cast Rust has, so a relation
		keyed on an enum field, or comparing two of them, did not compile at
		all. `example/dns` keys on `opcode` and is exactly that shape.

		The other three backends key on the raw bits and are right to. A
		conversation key must still correlate a message whose enum field
		holds a value the schema does not name, and mapping such a value to
		anything -- zero, say -- would collide every unnamed value with
		whichever member is spelled zero. C's accessor *is* the raw value cast
		to the enum typedef, C++ static_casts it, and Python's `as_enum` hands
		back a plain int; this is how Rust says the same thing while keeping
		`Option` for the reader who wants it.

		Inside this module an expression over an enum reads the backing bytes
		directly (`_raw_load`), which is why `case K.a:` compiles. The key
		builders cannot: `bytes` is private and they emit into their own
		modules, so the read has to be reachable through the type. Hence an
		accessor rather than another inline read.

		`_bits` follows the derived-name shape the backend already uses --
		`_len`, `_count`, `_offset`, `_at` -- and decision 0013 leaves a
		schema that collides with one to the compiler rather than to a
		reserved-separator scheme it rejected.
		"""
		if placement.type_name not in self.enums:
			return []

		rtype = self._rust_type(scalar)
		return [
			"",
			f"\t/// The bits behind `{name}`, whatever they spell.",
			"\t///",
			"\t/// The getter answers `None` for a value section 8.7 does not",
			"\t/// name; a key or a comparison still has to see it, and see it",
			"\t/// as itself rather than as a value it is not.",
			f"\tpub fn {name}_bits(&self) -> {rtype} {{",
			*([] if fits is None else [
				f"\t\tif !({fits}) {{",
				"\t\t\treturn 0;",
				"\t\t}",
			]),
			f"\t\t{self._raw_load(placement, scalar, offset)} as {rtype}",
			"\t}",
		]

	def _register(self, struct: ResolvedStruct) -> list[str]:
		"""A memory-mapped register (section 15).

		A `Word` is a copy of the bits and the register is a place on a bus,
		and keeping them apart is what the headline asks for: a partial-width
		field in a `no_rmw` register cannot be written alone, so composing the
		whole word and writing it once is the only shape the API has.

		The transport is `read_volatile`/`write_volatile` through a raw
		pointer, which is where a Rust program's `unsafe` lives -- marked at
		the call site rather than buried, because a reader auditing this needs
		to see it.
		"""
		info = struct.layout.register
		assert info is not None

		name  = _pascal(struct.name)
		word  = self._rust_type_for_bits(info.width)
		lines = [
			f"/// register {struct.name}"
			+ (f" at {info.address:#x}" if info.address is not None else "")
			+ f": {info.width} bits, {info.access_width}-bit bus access"
			+ (", volatile" if info.volatile else "")
			+ (", no read-modify-write" if info.no_rmw else "") + ".",
			"#[derive(Debug, Clone, Copy, PartialEq, Eq)]",
			f"pub struct {name}Word({word});",
			"",
			f"impl {name}Word {{",
			f"\tpub const fn new(raw: {word}) -> Self {{",
			"\t\tSelf(raw)",
			"\t}",
			"",
			f"\tpub const fn raw(self) -> {word} {{",
			"\t\tself.0",
			"\t}",
		]

		for entry in own_entries(struct):
			lines.extend(self._register_field(entry, name, word))

		lines.extend(["}", ""])

		# The bus moves one volatile word; the block's `endian` says how its
		# bytes become the register's value (C's `byte_order`, 26.1257).
		from situc.codegen.c.mmio import byte_order
		order = None
		if byte_order(struct, info) is not None:
			order = "be" if any(entry.placement.endian is ast.Endian.BIG
			                    for entry in struct.entries) else "le"
		lines.extend([
			f"/// The register itself: a place on a bus, not a value.",
			f"pub struct {name} {{",
			"	base: *mut u8,",
			"}",
			"",
			f"impl {name} {{",
		])
		if info.address is not None:
			lines.append(f"	pub const ADDRESS: usize = {info.address:#x};")
		if info.reset is not None:
			# What the register holds after reset (26.1268).
			lines.append(f"	pub const RESET: {word} = {info.reset:#x};")
		quiet = register_action.quiet(struct)
		if quiet:
			# The word to compose a whole word from (26.1282).
			lines.append(f"	pub const QUIET: {word} = {quiet:#x};")
		lines.extend([
			f"	pub const WIDTH: usize = {info.width};",
			"",
			"	/// # Safety",
			"	///",
			"	/// `base` must address this device's register block, and stay",
			"	/// valid for as long as this value does. Nothing situ knows can",
			"	/// check that -- it is the one thing the caller has to promise.",
			"	pub const unsafe fn new(base: *mut u8) -> Self {",
			"		Self { base }",
			"	}",
			"",
		])
		held, ones = register_action.reserved_masks(struct)
		if held:
			# On the register, not the word, where a field could be named
			# `validate` (26.1280).
			lines.extend([
				"	/// Whether `word` holds the reserved bits at their policy:",
				f"	/// {held & ~ones:#x} zero, {ones:#x} one.",
				f"	pub const fn validate(word: {name}Word) -> Result<()> {{",
				f"		if word.0 & {held:#x} == {ones:#x} {{",
				"			Ok(())",
				"		} else {",
				"			Err(Error::Constraint)",
				"		}",
				"	}",
				"",
			])
		lines.extend([
			f"	pub fn read(&self) -> {name}Word {{",
			"		// SAFETY: the pointer came from `new`, whose contract is that",
			"		// it addresses this block.",
			f"		{name}Word({word}::from_{order}(unsafe {{ self.word().read_volatile() }}))"
			if order else
			f"		{name}Word(unsafe {{ self.word().read_volatile() }})",
			"	}",
			"",
			f"	pub fn write(&self, value: {name}Word) {{",
			"		// SAFETY: as above.",
			f"		unsafe {{ self.word().write_volatile(value.raw().to_{order}()) }}"
			if order else
			"		unsafe { self.word().write_volatile(value.raw()) }",
			"	}",
		])

		for entry in own_entries(struct):
			lines.extend(self._register_action(struct, entry, name, word))

		lines.extend([
			"",
			f"	fn word(&self) -> *mut {word} {{",
			f"		// SAFETY: the offset is the register's declared address.",
			f"		(unsafe {{ self.base.add({info.address or 0:#x}) }}) as *mut {word}",
			"	}",
			"}",
			"",
		])
		return lines

	def _register_field(self, entry: Resolved, owner: str,
			word: str) -> list[str]:
		placement = entry.placement
		scalar    = placement.scalar

		if placement.kind == "reserved":
			return ["",
			        f"\t// {placement.path} is reserved: no accessor, and its",
			        "\t// bits ride through a compose untouched."]
		if scalar is None:
			return []

		name  = _ident(placement.path.rsplit(".", 1)[-1])
		base  = c_name(placement.path.rsplit(".", 1)[-1])
		mode  = placement.access_mode or ast.AccessMode.RW
		shift = placement.offset_bits or 0
		mask  = (1 << scalar.bits) - 1
		lines = ["", f"\t/// {placement.path}: {mode.value},"
		         f" bits {shift}..{shift + scalar.bits - 1}"]

		if mode.readable:
			lines.extend([
				f"\tpub const fn {name}(self) -> {word} {{",
				f"\t\t(self.0 >> {shift}) & {mask:#x}",
				"\t}",
			])
		else:
			lines.append(f"\t// No {name}(): the mode is {mode.value}, so a read"
			             f" returns nothing the field holds.")

		if mode.writable and mode.is_assignment:
			lines.extend([
				f"\tpub const fn {_composed('with_' + base)}(self, value: {word})"
				f" -> Self {{",
				# A field that is the whole word is the value: clearing it
				# first is `self.0 & 0`, which clippy's deny-by-default
				# `erasing_op` refused (26.1240).
				(f"\t\tSelf(value)"
				 if shift == 0 and f"u{scalar.bits}" == word else
				 f"\t\tSelf((self.0 & !({mask:#x} << {shift}))"
				 f" | ((value & {mask:#x}) << {shift}))"),
				"\t}",
			])
		elif mode.writable:
			lines.append(f"\t// No with_{base}(): `{mode.value}` is not an"
			             f" assignment; see the register's own method.")
		else:
			lines.append(f"\t// No with_{base}(): the mode is {mode.value}.")
		# A field with neither method has nothing for its `///` to document,
		# which clippy's `empty_line_after_doc_comments` says (26.1240).
		if not mode.readable and not mode.writable:
			lines[1] = lines[1].replace("\t///", "\t//", 1)
		return lines

	def _register_action(self, struct: ResolvedStruct, entry: Resolved,
			owner: str, word: str) -> list[str]:
		"""A write that is not an assignment: `w1c` and its kin, and
		`on_write`. Each sibling is written at the value that leaves it
		alone, reading first where that keeps fields (26.1270)."""
		placement = entry.placement
		scalar    = placement.scalar
		if scalar is None or placement.kind == "reserved":
			return []

		name  = c_name(placement.path.rsplit(".", 1)[-1])
		mode  = placement.access_mode or ast.AccessMode.RW
		if (mode is ast.AccessMode.RW
		        and placement.on_write is ast.SideEffect.NONE):
			plan = register_action.update(struct, placement.name)
			if plan is None:
				return []
			start = (f"(self.read().raw() & {plan.keep:#x}) | {plan.ones:#x}"
			         if plan.read else f"{plan.ones:#x}")
			return [
				"",
				f"\t/// Assign {placement.path} and leave every other field as it",
				"\t/// is: `write(read().with_x(v))` would write each pending",
				"\t/// write-one-to-clear flag back, and clear it (26.1271).",
				f"\tpub fn {_composed('update_' + name)}(&self, value: {word}) {{",
				f"\t\tself.write({owner}Word({start}).{_composed('with_' + name)}(value))",
				"\t}",
			]
		if placement.on_write is not ast.SideEffect.NONE:
			verb, ones = "trigger", True
			what = (f"has on_write = {placement.on_write.value}: the write is "
			        "the event.")
		elif mode in (ast.AccessMode.W1C, ast.AccessMode.W1S,
		              ast.AccessMode.W0C, ast.AccessMode.W0S):
			ones = mode in (ast.AccessMode.W1C, ast.AccessMode.W1S)
			verb = ("clear" if mode in (ast.AccessMode.W1C, ast.AccessMode.W0C)
			        else "set")
			what = (f"is {mode.value}: writing {'a one' if ones else 'a zero'} "
			        f"{verb}s it.")
		else:
			return []
		held = register_action.action(struct, placement.name, ones)
		body = ([f"\t\tself.write({owner}Word({held.ones:#x}))"]
		        if not held.read else
		        [f"\t\tlet now = self.read().raw();",
		         f"\t\tself.write({owner}Word((now & {held.keep:#x}) | "
		         f"{held.ones:#x}))"])
		return [
			"",
			f"\t/// {placement.path} {what}",
			*(f"\t/// {line}" for line in register_action.note(held)),
			f"\tpub fn {_composed(verb + '_' + name)}(&self) {{",
			*body,
			"\t}",
		]

	def _rust_type_for_bits(self, bits: int) -> str:
		return f"u{_storage_width(bits)}"

	def _sealed(self, struct: ResolvedStruct) -> list[Placement]:
		"""The sealed regions that still have a gate.

		A region carrying `[allow_unverified_read]` is not one of them. The
		attribute is written to give the gate up, so emitting a type and an
		`open_` for it would put back exactly what the schema asked to be
		rid of -- and the capability map, which says `stage=TransformTime`
		about the interior, would be describing a different API from the one
		this module offers. Those regions go to `_waived` instead.
		"""
		return [entry.placement for entry in struct.entries
		        if entry.placement.kind == "sealed"
		        and not entry.placement.unverified_ok
		        # The element type's of a run, or the nested struct's.
		        and not traverse.gated_by_its_own_type(entry.placement)]

	def _interior(self, struct: ResolvedStruct,
			region: Placement) -> list[Resolved]:
		"""The members of one region that get an accessor of their own.

		Not `offset_bits is not None`: a scalar behind a variable-length
		member *inside* the region has an offset the message decides, and
		dropping it left the member unreachable here and in C++ while C read
		it through the gate.
		"""
		return [entry for entry in struct.entries
		        if entry.placement.sealed_by == region.name
		        and entry.placement.kind == "field"
		        # Not a field of an element of a run: the element type has
		        # its own accessors and the walk is how a caller reaches one.
		        # Emitted here it read element zero at the region's base,
		        # under the run's name.
		        and "[]" not in entry.placement.path]

	def _waived(self, struct: ResolvedStruct,
			region: Placement) -> list[str]:
		"""A sealed region whose gate the schema handed back (14.3).

		`[allow_unverified_read]` is the one construct in this language whose
		whole purpose is to surrender a guarantee, so there is no gate type,
		no `open_`, and nothing between a caller and the plaintext. The
		interior lands here instead: ordinary accessors in the enclosing
		`impl`, beside the members outside the region.

		The names keep the region in them, which is the one thing that
		differs from a gated interior. Inside a gate `body.seq` is `seq()`,
		because the gate's own type says which region it belongs to; out here
		nothing does, and a schema with a `seq` of its own would have two
		methods of that name on one type.
		"""
		lines = [
			"",
			f"\t// {region.path} carries `[allow_unverified_read]`, so the",
			"\t// stage gate of 14.3 is not built: no gate type, no open, and",
			"\t// no verification to pass. Every accessor below reads bytes",
			"\t// that nothing has authenticated, at offsets the region's own",
			"\t// plaintext decides.",
			"\t//",
			"\t// The attribute is the whole of what buys that. Delete it and",
			"\t// the interior goes back behind a verified open, which is",
			"\t// where 14.3 wants it and where every other region here is.",
		]
		lines.extend(self._inside(struct, region))
		for entry in self._interior(struct, region):
			lines.extend(self._gated(struct, entry))
		return lines

	def _gate_opens(self, struct: ResolvedStruct) -> list[str]:
		"""The only thing that hands out a gate, and only once verified."""
		lines: list[str] = []

		for region in self._sealed(struct):
			name  = c_name(local_name(struct, region))
			gate  = _pascal(f"{struct.name}_{name}_gate")
			held  = self._argument_copies(struct)
			lines.extend([
				"",
				f"\t/// Open {region.path}, and only if the tag has verified.",
				"\t///",
				f"\t/// `{gate}` has a private field, so nothing outside this",
				"\t/// module can construct one and this is the only function",
				"\t/// that does. Section 14.3, as a type rather than a rule.",
				f"\tpub fn {_composed('open_' + name)}(&self, verified: bool)"
				f" -> Result<{gate}<'_>> {{",
				"\t\tif !verified {",
				"\t\t\treturn Err(Error::Tag);",
				"\t\t}",
				*([f"\t\tlet gate = {gate} {{ bytes: self.bytes{held} }};",
				   "\t\t// What the interior declares, asked before it is",
				   "\t\t// handed out: the tag says who sent it, not that it",
				   "\t\t// is well formed (26.1465).",
				   "\t\tlet mut which = 0u32;",
				   "\t\tgate.check_(&mut which)?;",
				   "\t\tOk(gate)"]
				  if self._gate_check(struct, region) else
				  [f"\t\tOk({gate} {{ bytes: self.bytes{held} }})"]),
				"\t}",
			])
			lines.extend(self._sealed_range(struct, region))
		return lines

	def _sealed_range(self, struct: ResolvedStruct,
			region: Placement) -> list[str]:
		"""C's `<region>_range`: where the ciphertext lies (26.1194)."""
		if region.delimiters:
			return []
		length = (f"{region.size_bits // 8}"
		          if region.is_fixed_size and region.size_bits
		          else self._region_length(struct, region))
		base = self._offset_expression(struct, region)
		if length is None or base is None:
			return []
		name = c_name(local_name(struct, region))
		return ["",
		        f"\t/// Where {region.path} lies: its offset and length.",
		        f"\tpub fn {_composed(name + '_range')}(&self) "
		        "-> Result<(usize, usize)> {",
		        f"\t\tlet at: usize = {base};",
		        f"\t\tlet n: usize = {length};",
		        "\t\tif self.bytes.len().saturating_sub(at) < n {",
		        "\t\t\treturn Err(Error::Bounds);",
		        "\t\t}",
		        "\t\tOk((at, n))",
		        "\t}"]

	def _arm_measures(self, struct: ResolvedStruct) -> list[str]:
		"""How long each arm of a sealed region is that the clear fields
		choose, which is how long the region is (26.1524)."""
		lines: list[str] = []
		for entry in struct.entries:
			if entry.placement.kind != "sealed":
				continue
			for member in interior.measured_arms(struct, entry.placement,
			                                     self.resolved.structs):
				at = self._offset_expression(struct, member)
				if at is None:
					continue
				name = _composed(f"{c_name(local_name(struct, member))}_extent")
				lines += [
					"",
					f"\t/// How many bytes {member.path} takes where it is the arm",
					"\t/// chosen: what places the members after the region.",
					f"\tpub fn {name}(&self) -> usize {{",
					f"\t\tlet at: usize = {self._unparen(at)};",
					f"\t\t{_pascal(member.type_name or '')} {{ bytes:"
					" self.bytes.get(at..).unwrap_or(&[]) }.extent()",
					"\t}",
				]
		return lines

	def _region_runs(self, struct: ResolvedStruct) -> list[str]:
		"""A run of records inside a region, walked from out here.

		Everything else in a sealed region is reached through the gate, and a
		run is too -- but how far it *reaches* is not a question about the
		plaintext: it places the members after the region, and the tag
		covering it has to span it. `own_entries` drops a dotted path, so this
		module had no walk while its own accessors named one. C and C++ emit
		the same family for the same reason.
		"""
		lines: list[str] = []
		for entry in struct.entries:
			placement = entry.placement
			if placement.kind != "field":
				continue
			# A `coded` region's interior as well as a `sealed` one's: the
			# region names its own length through its members, and a run
			# is measured by a walk whichever kind of region it is in.
			# Keyed on `sealed_by` alone, a run inside a `coded` region
			# named a span nothing emitted -- the same defect one
			# container over, found the day that container joined the
			# composed space.
			inside = (placement.sealed_by is not None
			          or (placement.codec is not None
			              and "." in placement.path[len(struct.name) + 1:]))
			if not inside or traverse.out_of_the_parents_reach(
					struct, self.resolved.structs, placement):
				continue
			if placement.type_name not in self.structs:
				continue
			if not is_counted_run(self.resolved.structs, placement) \
					and placement.repeat_while is None:
				continue
			walks = self._variable(struct, placement)
			if traverse.behind_the_gate(placement):
				# Its length places what follows; its elements are the
				# gate's, and were handed out here unverified (26.1524).
				name  = c_name(local_name(struct, placement))
				walks = measuring(walks, (_ident(name), f"{name}_next"))
			lines.extend(walks)
		return lines

	def _gates(self, struct: ResolvedStruct) -> list[str]:
		lines: list[str] = []

		for region in self._sealed(struct):
			name = c_name(local_name(struct, region))
			gate = _pascal(f"{struct.name}_{name}_gate")

			inside = self._interior(struct, region)

			lines.extend([
				f"/// {region.path}: reachable only through a verified open.",
				"///",
				"/// The field below is private to this module, so no code",
				"/// outside can make one of these. Parsing attacker-controlled",
				"/// plaintext before authenticating it is not discouraged here;",
				"/// it does not compile.",
				f"pub struct {gate}<'a> {{",
				"	bytes: &'a [u8],",
				# What the view was read with, which places the region and
				# sizes it as it does outside (26.1539).
				*(f"\t{self._argument_ident(one)}:"
				  f" {self._rust_type(one.scalar)},"
				  for one in self._arguments(struct) if one.scalar is not None),
				"}",
				"",
				f"impl<'a> {gate}<'a> {{",
			])
			# The view the gate was opened over, whose clear fields the tag
			# covers too: a reply matched behind the gate reads its key from
			# one value (26.1122). Not where a member owns the name.
			if "view" not in {
					_ident(self._gate_name(struct, entry.placement))
					for entry in inside}:
				lines += [
					"\t/// The view this gate was opened over.",
					f"\tpub fn view(&self) -> {_pascal(struct.name)}<'a> {{",
					f"\t\t{_pascal(struct.name)} {{ bytes: self.bytes"
					f"{self._argument_copies(struct)} }}",
					"\t}",
					"",
				]

			# Rendered for the enclosing struct, then moved into the gate's
			# vocabulary once, here, rather than in each emitter below: a
			# fragment transformed and then embedded is a fragment a later
			# pass rewrites again, and three sites patching the spellings
			# each had met is how C++ came to leave `label_span()`,
			# `n_len()` and `n_value()` behind (26.51).
			interior = {_ident(self._gate_name(struct, entry.placement))
			            for entry in inside}
			for entry in inside:
				got = self._gated(struct, entry)
				# A member this backend emits nothing for, named rather than
				# dropped in silence (26.574). `_gated` answers with an empty
				# list for a varint, and the four-way refusal comparison reads
				# a NOTE to know a member was declined -- so saying nothing
				# counted as an accessor this backend had emitted. Python lost
				# the same fault in 26.570.
				if not got:
					lines.extend([
						"",
						f"	// {entry.placement.path}: not emitted by this"
						" backend",
						"	// inside a gate, so it has no accessor here.",
					])
					continue
				lines.extend(self._in_gate(struct, interior, got))

			if not inside:
				lines.append("	// Nothing in this region has an accessor.")

			lines.extend(self._in_gate(struct, interior,
			                           self._inside(struct, region)))
			lines.extend(self._in_gate(struct, interior,
			                           self._gate_check(struct, region)))
			lines.extend(["}", ""])
		return lines

	def _inside(self, struct: ResolvedStruct,
			region: Placement) -> list[str]:
		"""The interior as the struct `situc.interior` declared for it."""
		held = self.resolved.insides.get(region.path)
		base = self._offset_expression(struct, region)
		if held is None or base is None:
			return []
		length = (f"{region.size_bits // 8}"
		          if region.is_fixed_size and region.size_bits
		          else self._region_length(struct, region))
		if region.path in self.resolved.opened:
			base, length = "0", "bytes.len()"
		called = (_composed(f"{c_name(local_name(struct, region))}_inside")
		          if region.unverified_ok else "inside")
		return [
			"",
			f"\t/// All of {region.path} as one struct, whose own accessors",
			"\t/// read what the gate's do not: nested structs, runs of them,",
			"\t/// variants and delimited members (26.1524).",
			f"\tpub fn {called}(&self) -> Result<{_pascal(held)}<'a>> {{",
			"\t\tlet bytes: &'a [u8] = self.bytes;",
			f"\t\tlet at: usize = {self._unparen(base)};",
			f"\t\tlet n: usize = "
			f"{self._unparen(length or 'situ_rt::remaining(bytes.len(), at)')};",
			"\t\tif situ_rt::remaining(bytes.len(), at) < n {",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			f"\t\t{_pascal(held)}::new(&bytes[at..at + n])",
			"\t}",
		]

	def _gate_check(self, struct: ResolvedStruct,
			region: Placement) -> list[str]:
		"""The interior's own constraints, asked through the gate (26.1465).

		C's `<region>_check` is the model: the checks a waived region's
		members get, each id numbered after `check_which`'s. Written for the
		enclosing struct and moved into the gate's vocabulary by the caller,
		as every other gated line is. Private: `open_` is its one caller.
		"""
		taken = len([member for member, _ in self._check_groups(struct)
		             if member])
		self._opening = region.path
		try:
			groups = [
				(member, group) for member, group in self._check_groups(struct)
				if member and any(
					c_name(local_name(struct, entry.placement)) == member
					and traverse.region_of(struct, entry.placement) is not None
					and entry.placement.sealed_by == region.name
					for entry in struct.entries)]
		finally:
			self._opening = None
		held = self.resolved.insides.get(region.path)
		if not groups and held is None:
			return []
		lines = [""]
		for member, _ in groups:
			lines.append(f"\tconst CHECK_{member.upper()}: u32 = {taken};")
			taken += 1
		lines.extend([
			"",
			"\t/// What the interior declares, once the tag has verified.",
			"\tfn check_(&self, which: &mut u32) -> Result<()> {",
			f"\t\t*which = {_NO_CHECK_RS};",
		])
		# The region's own members by the gate's names before `_in_gate`
		# moves the rest: `self.body_name()` is the gate's `name()`, and
		# read as the outer `body` with a suffix it went to the struct.
		inside = re.compile(
			rf"self\.{re.escape(c_name(local_name(struct, region)))}_(\w+)\(")
		for _, group in groups:
			lines.extend(inside.sub(r"self.\1(", line) for line in group)
		lines.extend(["\t\tOk(())" if held is None
		              else "\t\tself.inside()?.validate()", "\t}"])
		return lines

	def _gate_name(self, struct: ResolvedStruct, placement: Placement) -> str:
		"""What an interior member's accessor is called.

		The member's local name with the region's stripped, which is the same
		derivation C spells out in full -- `situ_s_body_run_a_get` -- and what
		C++ and the differential drivers now ask for. This took the *last*
		path component, which is the same answer for a member of the region
		and a different one for anything deeper: a field of an element of a
		run inside the region came out as `a()`, with nothing left to say
		which run it belongs to, and two runs in one region would have
		collided on it.
		"""
		local  = c_name(local_name(struct, placement))
		region = c_name(placement.sealed_by or "")

		# A waived region has no gate for the name to sit on: the accessor
		# joins the enclosing struct's own, where the region is the only
		# thing keeping `body.seq` apart from a `seq` the struct declares.
		# So nothing is stripped, and the spelling is the one C uses.
		if placement.unverified_ok:
			return local

		if region and local.startswith(f"{region}_"):
			return local[len(region) + 1:]
		return local

	def _in_gate(self, struct: ResolvedStruct, interior: set[str],
			lines: list[str]) -> list[str]:
		"""One accessor, moved from the struct's vocabulary into the gate's.

		Everything the expression machinery renders is written for the
		enclosing struct: `self.label_span()`, `self.n_value()`,
		`self.n_len()`. Inside the gate `self` is the gate, which has none of
		them -- so the module stopped compiling the moment an interior
		member's offset or length depended on anything but a constant. Four
		names, one cause, and the next schema would have found a fifth.

		The gate holds the same slice the enclosing struct does -- `open_`
		hands it `self.bytes` -- so a struct rebuilt from it answers exactly
		what the enclosing one would, and the accessors keep their meaning
		rather than being re-derived here.

		The *outer* members only, minus any name the region declares itself:
		`n()` inside the gate is the gate's `n()` where the interior has one,
		and reaching for the enclosing struct would be reaching for a member
		that is not there.
		"""
		stems = {_ident(c_name(local_name(struct, held)))
		         for held in own_members(struct)} - interior
		if not stems:
			return lines

		owner   = (f"{_pascal(struct.name)} {{ bytes: self.bytes"
		           f"{self._argument_copies(struct)} }}")
		pattern = "|".join(re.escape(stem)
		                   for stem in sorted(stems, key=len, reverse=True))
		# The suffix is left open rather than listed: `_span`, `_span_from`,
		# `_value`, `_len`, `_offset`, `_count` and `_extent` are the ones
		# reached so far, and a list of them is a list to fall behind. What
		# makes this safe is the stem set, not the suffix.
		def through(hit: re.Match[str]) -> str:
			return f"{owner}.{hit.group(1)}("

		return [re.sub(rf"self\.((?:{pattern})(?:_[a-z0-9_]+)?)\(", through, line)
		        for line in lines]

	def _gated_elements(self, struct: ResolvedStruct, placement: Placement,
			scalar: ScalarType) -> list[str]:
		"""A run of values wider than a byte, inside a sealed region.

		No slice, for the reason there is none outside a gate either: the
		element is ValueConverted, so the bytes are not the values. The count
		and the indexed getter, read through the gate's own view -- which this
		backend emitted for neither spelling, leaving the interior of a sealed
		`u16 x[n]` unreachable while C handed its elements out through a plain
		view (14.3).
		"""
		name  = _ident(self._gate_name(struct, placement))
		start = self._offset_expression(struct, placement)
		length = (str(traverse.fixed_run_bytes(placement))
		          if placement.array_count is not None
		          else self._length_expression(struct, placement))
		if start is None or length is None:
			return ["", f"\t// {placement.path}: this backend cannot resolve"
			        " its extent."]

		rtype = self._rust_type(scalar)
		load  = self._run_element(placement, scalar, self._unparen(start))
		held  = self._elements_here(
			struct, placement,
			f"core::cmp::min({self._unparen(length)},\n"
			"\t\t\tself.bytes.len().saturating_sub(at))")
		return [
			"",
			f"\tpub fn {_composed(name + '_count')}(&self) -> usize {{",
			f"\t\tlet at = {self._unparen(start)};",
			f"\t\t{held}",
			"\t}",
			"",
			f"\t/// Element `index`. No slice accessor: the element is",
			"\t/// ValueConverted, so bytes handed back whole would not be",
			"\t/// the values.",
			f"\tpub fn {name}(&self, index: usize) -> Result<{rtype}> {{",
			f"\t\tif index >= self.{_composed(name + '_count')}() {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			f"\t\tOk({self._unparen(load)})",
			"\t}",
		]

	def _gated_arm(self, struct: ResolvedStruct, placement: Placement,
			variant: Placement | None, arm: Arm | None) -> list[str]:
		"""One arm member inside a sealed region, through the gate.

		The plain arm's two questions, asked of the gate's bytes: is this
		the arm present, and is it in the frame. Neither was asked -- the
		member took the ordinary gated getter, which reads where the arm
		sits whatever the discriminant says, and panicked on a message the
		frame accepted holding the shorter arm its discriminant chose
		(26.760). A scalar at a constant offset only; C's copy carries why.
		"""
		name   = _ident(self._gate_name(struct, placement))
		scalar = placement.scalar
		region = placement.path.rsplit(".", 2)[0] + "."
		reads  = {held.name: f"self.{_ident(self._gate_name(struct, held))}()"
		          for held in struct.layout.placements
		          if held.path.startswith(region)
		          and "." not in held.path[len(region):]
		          and held.scalar is not None and held.array_count is None
		          and held.sized_by is None and held.radix is None
		          and held.varint is None}
		if scalar is None or _is_run(placement) \
				or placement.delimiters or placement.offset_bits is None \
				or placement.type_name in self.resolved.structs \
				or (variant is not None and placement.since):
			return ["", f"\t// {placement.path}: an arm of this shape has no",
			        "\t// gated accessor in this backend."]
		if variant is not None and arm is not None:
			held = self._disc(struct, variant, reads)
			if arm.value is None:
				matched = matched_values(variant)
				if not matched:
					return ["", f"\t// {placement.path}: a `default` arm"
					        " with no", "\t// `case` to negate has no test"
					        " to write."]
				test = " || ".join(_is(held, one.value) for one in matched)
			else:
				test = _is_not(held, arm.value)
			what = [f"\t/// `{placement.path}`, present when the discriminant"
			        " selects", f"\t/// `{arm_label(arm)}`; `Error::Version`"
			        " otherwise."]
		else:
			# A member present from a VERSION, with no arm (26.764): the
			# version field is outside the region and plaintext, at a
			# constant offset, so it is read where it sits in these bytes.
			field = next((one for one in struct.layout.placements
			              if one.path == f"{struct.name}."
			                             f"{placement.version_field}"), None)
			if field is None or field.scalar is None \
					or field.offset_bits is None:
				return ["", f"\t// {placement.path}: its version field is not"
				        " one", "\t// this backend reads through the gate."]
			version = self._unparen(self._raw_load(field, field.scalar))
			test = f"({version} as u64) < {placement.since}"
			what = [f"\t/// `{placement.path}`, present from version"
			        f" {placement.since};", "\t/// `Error::Version` otherwise."]
		width = (placement.size_bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE
		start = placement.offset_bytes
		return [
			"",
			*what,
			f"\tpub fn {name}(&self) -> Result<{self._field_type(placement)}> {{",
			f"\t\tif {test} {{",
			"\t\t\treturn Err(Error::Version);",
			"\t\t}",
			f"\t\tif self.bytes.len() < {start} + {width} {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			self._ok_wrapped(self._load(placement, scalar)),
			"\t}",
		]

	def _gated(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		placement = entry.placement
		scalar    = placement.scalar
		name      = _ident(self._gate_name(struct, placement))

		if any(attr.name == "secret" for attr in placement.attrs):
			return ["",
			        f"\t// {placement.path} is [secret]: no accessor is",
			        "\t// generated for it at all (section 14.6)."]

		if scalar is None:
			return []

		if not_the_gates_to_read(struct, placement):
			return ["", f"\t// {placement.path}: read by the view of what holds",
			        "\t// it: an arm that may not be there, a struct the message",
			        "\t// places, digits or a scan (26.763, 26.1830, 26.1840)."]
		found = arm_of(struct, placement)
		if found is not None:
			return self._gated_arm(struct, placement, *found)
		if placement.since:
			return self._gated_arm(struct, placement, None, None)

		# `data_sized`: see the note in the Python emitter (26.188).
		if _is_run(placement):
			if indexed_elements(placement):
				return self._gated_elements(struct, placement, scalar)
			if scalar.bits != BITS_PER_BYTE:
				return []

			# The offset may be the message's: a region that begins after a
			# delimited member starts wherever the scan ends, and so does
			# everything in it. This asked the placement for a constant and
			# raised the assertion inside `offset_bytes` -- a traceback out of
			# the compiler, where section 17 asks for a diagnostic. The scalar
			# branch below has read the expression since the interior grew
			# dynamic offsets; this one was never told.
			where = (str(placement.offset_bytes)
			         if placement.offset_bits is not None
			         else self._offset_expression(struct, placement))
			if where is None:
				return ["", f"\t// {placement.path}: this backend cannot resolve",
				        "\t// where it starts."]
			start = self._unparen(where)

			if placement.array_count is not None:
				count = placement.array_count
				return [
					"",
					f"\tpub fn {name}(&self) -> &[u8] {{",
					# Empty where they are not all here: a gate is handed the
					# region's bytes, and a frame cut short inside the region
					# leaves fewer of them than the schema declares.
					*self._holds(start, count, "&[]"),
					f"\t\t&self.bytes[{start}..{start} + {count}]",
					"\t}",
				]

			# A length the data decides, read through the gate's own view --
			# the driving field is plaintext at the same offsets, which is why
			# reading it here is not a reference to transform output (13.3).
			# This refused it as "not emitted yet" while the other three
			# emitted it, so a sealed payload was reachable in three languages
			# and not in this one.
			holder = self.resolved.structs.get(placement.path.split(".")[0])
			length = (None if holder is None else
			          self._length_expression(holder, placement))
			if length is None:
				return ["", f"\t// {placement.path}: this backend cannot"
				        " resolve its length."]

			return [
				"",
				f"\tpub fn {name}(&self) -> &[u8] {{",
				f"\t\tlet n = core::cmp::min({self._unparen(length)},",
				f"\t\t\tself.bytes.len().saturating_sub({start}));",
				f"\t\t&self.bytes[{start}..{start} + n]",
				"\t}",
			]

		at = (None if placement.offset_bits is not None
		      else self._offset_expression(struct, placement))
		if placement.offset_bits is None and at is None:
			return ["", f"\t// {placement.path}: this backend cannot resolve",
			        "\t// where it starts."]

		# Bounded where the offset is the message's, as every other dynamic
		# read is: `read_be` indexes the slice, so an unbounded one is a panic
		# rather than a wrong answer -- and the gate is the place where the
		# caller has already been told the bytes are trustworthy.
		width = max(1, (scalar.bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE)
		guard = ([] if at is None else [
			f"\t\tif self.bytes.len().saturating_sub({self._unparen(at)})"
			f" < {width} {{",
			"\t\t\treturn 0;",
			"\t\t}",
		])
		return [
			"",
			f"\tpub fn {name}(&self) -> {self._field_type(placement)} {{",
			*guard,
			f"\t\t{self._load(placement, scalar, at and self._unparen(at))}",
			"\t}",
		]

	# -- delimited members (section 8.6) --------------------------------

	def _scan_call(self, placement: Placement, slice_expr: str) -> str:
		delim = placement.delimiter
		assert delim is not None
		bytes_ = "b\"" + "".join(f"\\x{byte:02x}" for byte in delim) + "\""

		if len(placement.delimiters) > 1:
			# `scan_any` returns the pair, and the two callers each take the
			# half they want. Rust makes that free -- a tuple destructured
			# at the call site -- where C needed an out parameter.
			table = ", ".join(
				"b\"" + "".join(f"\\x{byte:02x}" for byte in one) + "\""
				for one in placement.delimiters)
			if byte_set(placement):
				# One byte each: the first of a set (26.1230).
				return (f"situ_rt::scan_bytes({slice_expr}, b\""
				        + "".join(f"\\x{one[0]:02x}"
				                  for one in placement.delimiters) + "\")")
			# With an escaping form, the fifth scan (26.955).
			if placement.delimiter_quote is not None \
					or placement.delimiter_escape is not None:
				quote  = (f"{placement.delimiter_quote}"
				          if placement.delimiter_quote is not None
				          else "situ_rt::NO_BYTE")
				escape = (f"{placement.delimiter_escape}"
				          if placement.delimiter_escape is not None
				          else "situ_rt::NO_BYTE")
				return (f"situ_rt::scan_any_relaxed({slice_expr}, &[{table}], "
				        f"{quote}, {escape})")
			return f"situ_rt::scan_any({slice_expr}, &[{table}])"

		if placement.delimiter_quote is None and placement.delimiter_escape is None:
			return f"situ_rt::scan({slice_expr}, {bytes_})"

		quote  = (f"{placement.delimiter_quote}"
		          if placement.delimiter_quote is not None else "situ_rt::NO_BYTE")
		escape = (f"{placement.delimiter_escape}"
		          if placement.delimiter_escape is not None else "situ_rt::NO_BYTE")
		return (f"situ_rt::scan_relaxed({slice_expr}, {bytes_}, "
		        f"{quote}, {escape})")

	def _scan_limit(self, struct: ResolvedStruct, placement: Placement,
			start: str) -> str:
		"""How far the scan may run: to the cap, to the end of the variant
		whose arm this is, or to the end of the slice (26.1900)."""
		room = self._framed(struct, placement,
		                    f"self.bytes.len().saturating_sub({start})")
		return room if placement.delimiter_cap is None else \
			f"core::cmp::min({placement.delimiter_cap}, {room})"

	def _scan_slice(self, struct: ResolvedStruct, placement: Placement,
			start: str) -> str:
		"""The bytes the scan may look at: to the cap, or to the end.

		The start is clamped as well as the end. `start` is a sum of length
		fields the message chooses, so it can exceed the slice -- and
		`&bytes[start..]` panics before any limit is applied, which is
		memory-safe and is still a message an attacker sends to stop the
		process. C++ read out of bounds on the same input; this panicked;
		Python returned a wrong number. All three now answer as C does, which
		is an empty scan.
		"""
		begin = f"core::cmp::min({start}, self.bytes.len())"
		if traverse.framing_variant(struct, placement) is not None:
			return (f"&self.bytes[{begin}..{begin} + "
			        f"{self._scan_limit(struct, placement, start)}]")
		if placement.delimiter_cap is None:
			return f"&self.bytes[{begin}..]"
		return (f"&self.bytes[{begin}..core::cmp::min("
		        f"{begin} + {placement.delimiter_cap}, self.bytes.len())]")

	def _delimited(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The same three numbers every backend gives.

		A slice carries its own length, so `len` here is the content and the
		accessor hands back exactly it -- there is no pointer to pair with a
		count and no way to lose one. `span` is content plus delimiter, which
		is what the next member's offset is computed from.
		"""
		assert placement.delimiters
		name  = _ident(local_name(struct, placement))
		base  = c_name(local_name(struct, placement))
		delim = placement.delimiter
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t// {placement.path}: this backend cannot resolve"
			        " where the scan starts."]

		sliced = self._scan_slice(struct, placement, start)
		# Saturating. `start` is a sum of length fields the message chooses,
		# so it can exceed the frame -- `u16 n` claiming 65535 in a ten-byte
		# view puts the scan base past the end, and an unsaturating
		# subtraction then hands `scan` about four billion bytes to search.
		# Measured as an AddressSanitizer SEGV before this line changed; the
		# C backend has been saturating here since the `[remaining]` fix and
		# these three were not.
		limit  = self._scan_limit(struct, placement, start)

		sliced_at = self._scan_slice(struct, placement, "at")
		limit_at  = self._scan_limit(struct, placement, "at")

		# With `[trim]` the framing and the value are different numbers.
		scan = _composed(f"{base}_raw_len" if placement.trimmed else f"{base}_len")

		many     = len(placement.delimiters) > 1
		consumed = placement.delimiter_consumed
		lines = [
			"",
			f"\t/// `{placement.path}` runs to the first "
			+ " or ".join(render_delimiter(one)
			              for one in placement.delimiters) + ".",
			f"\tpub fn {_composed(f'{base}_offset')}(&self) -> usize {{",
			*(self._offset_body(struct, placement)
			  or [f"\t\t{self._unparen(start)}"]),
			"\t}",
			"",
			"\t/// The scan, from a base the caller already knows. Every loop",
			"\t/// that sums offsets has one, and the plain form below",
			"\t/// re-derives it by rescanning everything before this member.",
			f"\tpub fn {scan}_from(&self, at: usize) -> usize {{",
			(f"\t\t{self._scan_call(placement, sliced_at)}.0" if many else
			 f"\t\t{self._scan_call(placement, sliced_at)}"),
			"\t}",
			"",
		] + ([
			"\t/// How long the alternative that matched is. With several",
			"\t/// the span's delimiter is a property of the message rather",
			"\t/// than of the schema, so it is read rather than written as",
			"\t/// a constant.",
			f"\tpub fn {_composed(f'{base}_took_from')}(&self, at: usize)"
			" -> usize {",
			f"\t\t{self._scan_call(placement, sliced_at)}.1",
			"\t}",
			"",
		] if many else []) + [
			f"\tpub fn {scan}(&self) -> usize {{",
			f"\t\tself.{scan}_from(self.{_composed(f'{base}_offset')}())",
			"\t}",
			"",
			f"\tpub fn {_composed(f'{base}_terminated_from')}(&self, at: usize)"
			" -> bool {",
			f"\t\tself.{scan}_from(at) < {limit_at}",
			"\t}",
			"",
			f"\tpub fn {_composed(f'{base}_span_from')}(&self, at: usize)"
			" -> usize {",
			# `before` adds nothing; see the C backend.
			# One scan for both halves: C's 26.1232.
			(f"\t\tself.{scan}_from(at)" if not consumed else
			 f"\t\tlet (end, took) = {self._scan_call(placement, sliced_at)};\n"
			 "\t\tend + took" if many else
			 f"\t\tlet end = self.{scan}_from(at);\n"
			 f"\t\tend + if end < {limit_at} {{ {len(delim)} }} else {{ 0 }}"),
			"\t}",
			"",
			# The claim is about what THIS predicate answers, not about what
			# parse can catch. It said the latter and was false wherever the
			# member also carries `[encoding]`, a token set (0055) or a `max`
			# on the scan: `http.rs` repeated it eight times while checking
			# `method`'s encoding in the same module (26.566).
			"\t/// Whether the delimiter is there. It is not when the frame was",
			"\t/// cut short, and the content cannot contain the delimiter --",
			"\t/// the scan stops at the first one -- so this is all there is",
			"\t/// for it to answer.",
			f"\tpub fn {_composed(f'{base}_terminated')}(&self) -> bool {{",
			f"\t\tself.{_composed(f'{base}_terminated_from')}"
			f"(self.{_composed(f'{base}_offset')}())",
			"\t}",
			"",
			"\t/// Content plus delimiter: where the next member starts.",
			f"\tpub fn {_composed(f'{base}_span')}(&self) -> usize {{",
			# Through `_span_from`, so the two forms cannot disagree. They
			# did: `_span_from` learned the matched length and this one kept
			# adding the FIRST alternative's, so an HTTP field ending in a
			# bare LF measured a byte long here and correctly there -- and
			# the run over those fields then took one element fewer than the
			# other three backends. Found by the four-way differential over
			# random bytes, which is what it is for.
			f"\t\tself.{_composed(f'{base}_span_from')}"
			f"(self.{_composed(f'{base}_offset')}())",
			"\t}",
			"",
			"\t/// The member's bytes, before anything is trimmed.",
			f"\tpub fn {_composed(f'{base}_raw')}(&self) -> &[u8] {{",
			# Clamped, as the scan is: a run of cut elements, or an arm past
			# the frame, reads one shorter than where its digits start, and
			# the slice panicked where every other length read answers 0
			# (26.1423).
			f"\t\tlet at = self.{_composed(f'{base}_offset')}()"
			".min(self.bytes.len());",
			f"\t\t&self.bytes[at..at + self.{scan}()]",
			"\t}",
		]

		if placement.trimmed:
			lines.extend([
				"",
				"\t/// `[trim]`: the whitespace at either end is framing rather",
				"\t/// than value, so the span above is unchanged.",
				f"\tpub fn {_composed(f'{base}_len')}(&self) -> usize {{",
				f"\t\tsitu_rt::trim(self.{_composed(f'{base}_raw')}(),"
				f" {self._trim_set(placement)}).len()",
				"\t}",
			])

		value = (f"situ_rt::trim(self.{_composed(f'{base}_raw')}(),"
		         f" {self._trim_set(placement)})"
		         if placement.trimmed else f"self.{_composed(f'{base}_raw')}()")

		if placement.radix is not None:
			return lines + self._text_number(struct, placement, value)

		fold = "situ_rt::ascii_ci_eq" if placement.case_insensitive else None
		return lines + [
			"",
			f"\tpub fn {name}(&self) -> &[u8] {{",
			f"\t\t{value}",
			"\t}",
			"",
			f"\t/// Whether `{placement.path}` is a given token, compared "
			+ ("folding ASCII case." if fold else "byte for byte."),
			"\t///",
			"\t/// The length is part of the comparison, so a prefix is not a",
			"\t/// match.",
			f"\tpub fn {_composed(f'{base}_eq')}(&self, other: &[u8]) -> bool {{",
			(f"\t\t{fold}({value}, other)" if fold
			 else f"\t\t{value} == other"),
			"\t}",
		]

	def _text_number(self, struct: ResolvedStruct, placement: Placement,
			value: str) -> list[str]:
		"""Digits, read through a `Result` that cannot be dropped.

		`#[must_use]` on `Result` is what makes this backend's version of the
		claim stronger than C's: there, ignoring the error is a warning nobody
		enabled; here it does not compile.
		"""
		assert placement.radix is not None
		scalar = placement.scalar
		assert scalar is not None

		name  = _ident(local_name(struct, placement))
		base  = c_name(local_name(struct, placement))
		rtype = self._field_type(placement, writing=True)
		# A signed text number takes the other parse: an optional leading
		# `-`, then digits, and never a `+` or a `-0`. It is delimited by
		# construction, so the range is the type's.
		signed_text = scalar.signed
		limit = placement.radix_max or 0
		floor = placement.radix_min or 0

		if placement.scaled:
			return [
				"",
				f"\t/// `{placement.path}`: an exact decimal, as a"
				" significand and a",
				"\t/// power of ten -- the value is `significand *"
				" 10^exponent`.",
				"\t///",
				"\t/// A tuple rather than an `f64`, and not for want of a"
				" parser:",
				"\t/// rounding is where four backends drift, C's `strtod`"
				" answers",
				"\t/// differently under different locales, and whoever"
				" wants a float",
				"\t/// should own the error (0056).",
				f"\tpub fn {name}(&self) -> Result<({rtype}, i32)> {{",
				f"\t\tlet raw = {value};",
				"",
				f"\t\tmatch situ_rt::parse_scaled(raw, {floor}, {limit}) {{",
				f"\t\t\tSome((value, scale)) => Ok((value as {rtype},"
				" scale)),",
				"\t\t\tNone => Err(Error::Constraint),",
				"\t\t}",
				"\t}",
				"",
				"\t/// The same digits where an error cannot be returned,"
				" which is the",
				"\t/// bargain every infallible accessor here makes:"
				" `validate`",
				"\t/// refuses a frame these cannot parse.",
				f"\tpub fn {_composed(f'{base}_significand')}(&self)"
				f" -> {rtype} {{",
				f"\t\tself.{name}().map(|held| held.0).unwrap_or(0)",
				"\t}",
				"",
				f"\t/// The power of ten `{placement.name}`'s significand"
				" carries.",
				f"\tpub fn {_composed(f'{base}_exponent')}(&self) -> i32 {{",
				f"\t\tself.{name}().map(|held| held.1).unwrap_or(0)",
				"\t}",
			]

		return [
			"",
			f"\t/// `{placement.path}`: digits, in the range of {scalar.name}.",
			"\t///",
			"\t/// The only accessor here that can fail. Every other conversion",
			"\t/// is total; a decimal parse is not, and returning 0 for `12x4`",
			"\t/// would hand back a number nobody wrote.",
			f"\tpub fn {name}(&self) -> Result<{rtype}> {{",
			f"\t\tlet raw = {value};",
			"",
			(f"\t\tmatch situ_rt::parse_int(raw, {placement.radix},"
			 f" {floor}, {limit}) {{" if signed_text and not placement.radix_signs
			 else f"\t\tmatch situ_rt::parse_int_signs(raw, {placement.radix},"
			 f" {floor}, {limit}, {placement.radix_signs}) {{" if signed_text else
			 f"\t\tmatch situ_rt::{_uint_parser(placement)}(raw, {placement.radix},"
			 f" {limit}) {{"),
			f"\t\t\tSome(value) => Ok(value as {rtype}),",
			"\t\t\tNone => Err(Error::Constraint),",
			"\t\t}",
			"\t}",
			"",
			"\t/// The same digits where an error cannot be returned: the offset",
			"\t/// arithmetic after this field is not fallible. `validate`",
			"\t/// refuses a frame whose digits are not digits, so a validated",
			"\t/// one always parses here.",
			f"\tpub fn {_composed(f'{base}_value')}(&self) -> {rtype} {{",
			f"\t\tself.{name}().unwrap_or(0)",
			"\t}",
		]

	def _nested_text_values(self, struct: ResolvedStruct) -> list[str]:
		"""The non-failing read of a *nested* text number.

		A member of a nested struct can drive a length -- `u8
		name[header.namesize]` in a cpio entry -- and an expression over it
		names a method on *this* type. Nothing emitted it.
		"""
		lines: list[str] = []
		for entry in struct.entries:
			placement = entry.placement
			scalar    = placement.scalar
			if placement.radix is None:
				continue
			within = traverse.counted_digits_within(
				struct, self.resolved.structs, placement)
			if within is not None:
				last = _ident(c_name(placement.path.rsplit(".", 1)[1]))
				name = _ident(c_name(local_name(struct, placement)))
				asked = "self"
				lines.extend([
					"",
					f"\t/// `{placement.path}`, as its own view reads it, where an",
					"\t/// error cannot be returned: a field there counts the digits.",
					f"\tpub fn {name}_value(&self)"
					f" -> {self._field_type(placement, writing=True)} {{",
				])
				for depth, step in enumerate(within):
					one = _ident(c_name(step.path.rsplit(".", 1)[1]))
					lines.append(f"\t\tlet Ok(held{depth}) = {asked}.{one}()"
					             " else { return 0; };")
					asked = f"held{depth}"
				lines.extend([f"\t\t{asked}.{last}_value()", "\t}"])
				continue
			# Nested *or* the struct's own. Restricting this to nested
			# members assumed the fixed-width form beside it emitted its own
			# `_value`, and it does not: `decimal u32 n[4]; u16 d[n]` named a
			# helper nothing defined. Every text driver in `example/` is
			# either delimited or nested, which are the two forms that had it.
			if scalar is None or placement.array_count is None:
				continue

			# AND AT A DYNAMIC OFFSET TOO (26.572), which this read
			# `offset_bits is not None` for and the body below could only
			# express a constant. The same half-fix as C++'s beside it, for
			# the same reason: no schema here had the shape, so the case that
			# existed was the case that got covered. `check()` names
			# `self.<field>_value()` whichever offset the field has, and
			# rustc answered E0599 for a method nobody defines.
			held_at = self._offset_expression(struct, placement)
			if held_at is None:
				continue

			name  = _ident(c_name(local_name(struct, placement)))
			rtype = self._field_type(placement, writing=True)
			limit = (1 << scalar.bits) - 1
			at    = held_at
			first = len(lines)
			lines.extend([
				"",
				f"\t/// `{placement.path}`, where an error cannot be returned:",
				"\t/// the offset arithmetic after it is not fallible, and",
				"\t/// `validate` refuses a frame whose digits are not digits.",
				# Behind a gate it is the open's check that reads it, and
				# what the region's own lengths come from (26.1524).
				*(["\t#[allow(dead_code)]", f"\tpub(crate) fn {name}_value(&self) -> {rtype} {{"]
				  if traverse.behind_the_gate(placement) else
				  [f"\tpub fn {name}_value(&self) -> {rtype} {{"]),
				# Zero where the digits are not all here, which is what the
				# runtime's reads answer and what this could not: an extent
				# function builds a struct over whatever bytes are left, so
				# this ran with an empty slice behind it and panicked --
				# an abort in `no_std`, over a message somebody else chose.
				f"\t\tlet at = {at};",
				f"\t\tif self.bytes.len() < at + {placement.array_count} {{",
				"\t\t\treturn 0;",
				"\t\t}",
				f"\t\tlet raw = &self.bytes[at..at + {placement.array_count}];",
				"",
				f"\t\tmatch situ_rt::{_uint_parser(placement)}(raw, {placement.radix},"
				f" {limit}) {{",
				f"\t\t\tSome(value) => value as {rtype},",
				"\t\t\tNone => 0,",
				"\t\t}",
				"\t}",
			])
			lines.extend(self._measured_from(struct, placement, lines[first:]))
		return lines

	def _cast_size(self, struct: ResolvedStruct, path: str,
			cast: str) -> str | None:
		held = self._size_term(struct, path)
		return None if held is None else f"(({held}) as {cast})"

	def _size_term(self, struct: ResolvedStruct, path: str) -> str | None:
		"""`size(member)` or `size(s)`: `traverse.size_term` (26.981).

		A variant is measured as the struct's own extent measures it, with a
		run in an arm walked: `[fills_frame]` over one stopped the compiler
		(26.1869). A `tlv` region has the rest of the frame: C said it had no
		bytes, and the others stopped (26.2097)."""
		return traverse.size_term(
			self.resolved, struct, path,
			lambda one, held: f"self.bytes.len().saturating_sub({self._offset_expression(one, held)})"
			if held.kind == "tlv" else self._length_expression(one, held)
			if held.kind == "variant" else self.size(one, held))

	def _tally_goal(self, struct: ResolvedStruct, goal: str,
			held: str = "self") -> str:
		"""The number a run's sum ends at (26.1979)."""
		# Of `self` and then named: `sum(run)` is read of nothing else.
		number = self._over_fields(struct, goal, "self", cast="i64",
		                           bounded=True).replace("self.", f"{held}.")
		return f"situ_rt::nonneg({number})"

	def _tally_call(self, struct: ResolvedStruct, run: str, goal: str,
			held: str) -> str:
		"""How many elements of `run` add up to `goal` (26.1979)."""
		member = traverse.member_named(struct, run)
		name   = _composed(c_name(local_name(struct, member)) + "_tally")
		start  = self._offset_expression(struct, member)
		if start is None:
			raise UnknownName(run)
		start = self._unparen(start).replace("self.", f"{held}.")
		return f"{held}.{name}({start}, {self._tally_goal(struct, goal, held)})"

	def _tally_walk(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The walk behind it: C's `_tally_walk` says what it answers."""
		element = self.resolved.structs.get(placement.type_name or "")
		if placement.tally_each is None or element is None:
			return []
		name  = _composed(c_name(local_name(struct, placement)) + "_tally")
		inner = _pascal(element.name)
		adds  = self._over_fields(element, placement.tally_each, "element",
		                          cast="i64", bounded=True)
		return [
			"",
			f"\t/// How many elements of `{placement.name}` add up to `goal`, by",
			f"\t/// `{placement.size_shown}`: one more than the frame holds",
			"\t/// where it ends first.",
			f"\tpub fn {name}(&self, start: usize, goal: usize) -> usize {{",
			"\t\tlet mut at  = start;",
			"\t\tlet mut n   = 0usize;",
			"\t\tlet mut sum = 0usize;",
			"",
			"\t\twhile at < self.bytes.len() && sum < goal {",
			f"\t\t\tlet element = {inner} {{ bytes: &self.bytes[at..]"
			f"{self._child_fields(struct, placement, index='n')} }};",
			(f"\t\t\tlet size    = {inner}::SIZE;"
			 if element.layout.is_fixed_size else
			 "\t\t\tlet size    = element.extent();"),
			"",
			"\t\t\tif size == 0 || size > situ_rt::remaining(self.bytes.len(), at) {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			"\t\t\tat  += size;",
			"\t\t\tn   += 1;",
			f"\t\t\tsum = sum.saturating_add(situ_rt::nonneg({self._unparen(adds)}));",
			"\t\t}",
			"\t\tif sum < goal { n + 1 } else { n }",
			"\t}",
		]

	def _sum_run(self, struct: ResolvedStruct, run: str) -> str:
		"""`sum(run)`: the elements added, from the bytes (26.896)."""
		found = self.resolved.find(f"{struct.name}.{run}")
		assert found is not None
		member = found.placement
		start  = self._offset_expression(struct, member)
		count  = self._count_expression(struct, member)
		width  = summed_width(member)
		big    = "true" if member.endian is ast.Endian.BIG else "false"
		return (f"situ_rt::sum_run(&self.bytes[core::cmp::min({start},"
		        f" self.bytes.len())..], {count}, {width}, {big})")

	def _element(self, struct: ResolvedStruct, source: str, index: str,
			held: str) -> tuple[str, bool]:
		"""One element of a run, `table[k].length`, and whether it is signed
		(26.1895)."""
		read = elements.of_text(source, struct.name, self.resolved.structs)
		text = self._element_of(
			struct, read, "0" if read.arm is not None else
			self._over_fields(struct, index, "self", cast="i64", bounded=True))
		return text if held == "self" \
			else re.sub(r"\bself\.", f"{held}.", text), read.signed

	def _element_of(self, struct: ResolvedStruct,
			read: "elements.ElementRead", where: str) -> str:
		if read.through:
			# As the holder's struct reads it, over its own view, and 0 where
			# the frame does not hold it (26.1939).
			holder = read.through[0]
			start  = self._offset_expression(struct, holder)
			least  = traverse.least_bytes(self.resolved.structs, holder)
			inner  = re.sub(r"\bself\.", "one.", self._element_of(
				self.resolved.structs[holder.type_name],
				replace(read, through=read.through[1:]),
				"which" if read.arm is None else "0"))
			handed = "".join(f", {name}: {value}" for name, value
			                 in self._child_values(struct, holder, "self"))
			value  = (f"match self.bytes.get({start}..) {{"
			          f" Some(held) if held.len() >= {least} => {{"
			          f" let one = {_pascal(holder.type_name)} {{ bytes: held"
			          f"{handed} }}; {_bare(inner)} }}, _ => 0 }}")
			return value if read.arm is not None or where == "which" else \
				f"{{ let which: i64 = {self._unparen(where)}; {value} }}"
		start = self._offset_expression(struct, read.run)
		until = ""
		if read.arm is not None:
			# A run of the one arm chosen; C's copy says more (26.1896).
			count = f"usize::from({self._arm_present(struct, read.run, read.arm)})"
			if read.run.size_expr is not None:
				size  = self._unparen(
					str(self._length_expression(struct, read.run)))
				until = (f"core::cmp::min(usize::saturating_add({start},"
				         f" {size}), self.bytes.len())")
		else:
			count = str(self._count_expression(struct, read.run))
		load  = (f"situ_rt::element(&self.bytes[core::cmp::min({start},"
		         f" self.bytes.len())..{until}], {self._unparen(where)}, {count},"
		         f" ({read.stride}, {read.first}), {read.width},"
		         f" {str(read.big).lower()})")
		return element_value(load, read.shift, read.bits, read.signed,
		                     read.width, "{}", "({} as i64)")

	def _disc(self, struct: ResolvedStruct, variant: Placement,
			extra: dict[str, str] | None = None) -> str:
		"""A variant's discriminant, as a Rust condition. `switch
		(remaining)` (26.1125) reads the bytes from the variant's start to
		the end of the view, as a size does (26.986); C's copy says more."""
		source = variant.discriminant or ""
		if "remaining" in source:
			at = next(one for one in struct.layout.placements
			          if one.path == variant.path)
			start = self._offset_expression(struct, at)
			assert start is not None, variant.path
			extra = {**(extra or {}), "remaining":
			         f"situ_rt::remaining(self.bytes.len(), {start})"}
		# `flag && kind < 2`: a number asked as a truth, which here is no
		# `bool` (26.2059).
		source = asked_as_truths(source)
		if source and counts_a_truth(parsed(source)):
			# A comparison computed with is a number, as in a size, and it
			# may compare a `u64`.
			text = f"({self._rule_text(struct, source, extra, True)})"
		else:
			text = self._rule_text(struct, source, extra)
			if is_truth(parsed(source)):
				text = f"u32::from({text})"

		def one_part(said: ast.Expr) -> str:
			"""`(k < 2) == 0`, or a range's two ends, each with its left the
			number it is there, as above."""
			assert isinstance(said, ast.Binary)
			if said.op in ("&&", "||"):
				return (f"({one_part(said.left)}) {said.op} "
				        f"({one_part(said.right)})")
			if not (is_truth(said.left) or counts_a_truth(said.left)):
				return self._rule_text(struct, expr_to_source(
					said, explicit=True), extra, wide=True)
			left = self._rule_text(struct, asked_as_truths(
				expr_to_source(said.left, explicit=True)), extra, True)
			right = self._rule_text(struct, expr_to_source(said.right), extra)
			return f"({left}) {said.op} {right}"

		return traverse.numbered(
			variant, _literals_closed(text),
			lambda part: _literals_closed(one_part(parsed(part))))

	def _matches_methods(self, struct: ResolvedStruct) -> list[str]:
		"""`matches(s.f, g)` in a `when` (26.1493): a method per run and
		grammar, `[matches]`'s check answering 1 or 0 rather than refusing."""
		from situc import grammar

		lines: list[str] = []
		made: set[str] = set()
		for when in traverse.messages(self.schema, struct.name):
			_expr, held = traverse.run_equalities(
				when.expr, struct, self.resolved.structs, when.name)
			for one in held.values():
				if not isinstance(one, traverse.RunMatches):
					continue
				method = self._matches_method(struct, one)
				if method in made:
					continue
				made.add(method)
				dfa = self.resolved.layout.env.grammars[one.grammar]
				body = [line.replace("return Err(Error::Constraint);",
				                     "return 0;")
				        for line in self._matches_check(
				            struct, one.run, (one.grammar, grammar.flat(dfa)))]
				lines.extend([
					"",
					f"\t/// `matches({one.run.path}, {one.grammar})`: 1 where the"
					" run is a word of the grammar (26.1493).",
					f"\tpub(crate) fn {method}(&self) -> u64 {{",
					*body,
					"\t\t1",
					"\t}",
				])
		return lines

	def _matches_method(self, struct: ResolvedStruct,
			held: "traverse.RunMatches") -> str:
		return _ident(f"{c_name(local_name(struct, held.run))}_is_"
		              f"{c_name(held.grammar)}")

	def _rule_methods(self, struct: ResolvedStruct) -> list[str]:
		"""One method per rule over a run's elements in this struct's
		`when`s (rules over lists, 2026-11-24): the run walked once, each
		element measured by its own extent and asked the rule's body."""
		lines: list[str] = []
		walks = traverse.shared_walks(self.schema, struct,
		                              self.resolved.structs)
		for when in traverse.messages(self.schema, struct.name):
			_expr, held = traverse.run_equalities(
				when.expr, struct, self.resolved.structs, when.name)
			for rule in held.values():
				if isinstance(rule, traverse.ArmRead):
					lines.extend(self._arm_read(struct, rule, when))
					continue
				if not isinstance(rule, traverse.RunRule):
					continue
				run   = _ident(c_name(local_name(struct, rule.run)))
				inner = _pascal(rule.element.name)
				# A run at a static offset has no `_offset()` of its own --
				# the first member of a struct is the case -- so its offset
				# is the constant (26.1170).
				# A fixed-size element has no `extent()`: its size is the
				# constant (found 2026-11-24, a bit-field element).
				fixed = (rule.element.layout.size_bytes
				         if rule.element.layout.is_fixed_size else None)

				handed = self._child_fields(struct, rule.run, index="n")
				other  = self._child_fields(struct, rule.run, index="m")
				more, none = self._steps(rule.run)
				later = self._steps(rule.run, "bt", size="bsize", n="m")

				def measured(at: str, inner: str = inner,
						fixed: "int | None" = fixed,
						handed: str = handed) -> str:
					return (f"{fixed}usize" if fixed is not None
					        else f"{inner} {{ bytes: &self.bytes[{at}..]{handed} }}.extent()")
				start = self._rule_start(struct, rule.run, f"self.{run}_offset()")
				if rule.kind == "unique":
					assert rule.key is not None
					field = _ident(c_name(rule.key.name))
					lines.extend([
						"",
						f"\t/// `unique` over `{rule.run.path}` by"
						f" `{rule.key.name}`, for `{when.name}`: every pair"
						" compared.",
						f"\tpub(crate) fn {_ident(c_name(rule.helper))}(&self) -> usize {{",
						f"\t\tlet total = {_run_total(rule.run, run)};",
						f"\t\tlet mut at = {start};",
						"\t\tlet mut n = 0usize;",
						f"\t\twhile n < total && {more} {{",
						f"\t\t\tlet size = {measured('at')};",
						f"\t\t\tif {none} || size > situ_rt::remaining(self.bytes.len(), at) {{",
						"\t\t\t\tbreak;",
						"\t\t\t}",
						f"\t\t\tlet a = {inner} {{ bytes: &self.bytes[at..at + size]{handed} }};",
						"\t\t\tlet mut bt = at + size;",
						"\t\t\tlet mut m = n + 1;",
						f"\t\t\twhile m < total && {later[0]} {{",
						f"\t\t\t\tlet bsize = {measured('bt', handed=other)};",
						f"\t\t\t\tif {later[1]} || bsize > situ_rt::remaining(self.bytes.len(), bt) {{",
						"\t\t\t\t\tbreak;",
						"\t\t\t\t}",
						f"\t\t\t\tlet b = {inner} {{ bytes: &self.bytes[bt..bt + bsize]{other} }};",
						f"\t\t\t\tif a.{field}() == b.{field}() {{",
						"\t\t\t\t\treturn 0;",
						"\t\t\t\t}",
						"\t\t\t\tbt += bsize;",
						"\t\t\t\tm += 1;",
						"\t\t\t}",
						"\t\t\tat += size;",
						"\t\t\tn += 1;",
						"\t\t}",
						"\t\t1",
						"\t}",
					])
					continue
				if traverse.walk_of(walks, rule) is not None:
					continue
				outer, asked = self._rule_parts(struct, rule)
				lines.extend([
					"",
					f"\t/// `{rule.kind}` over `{rule.run.path}`, for"
					f" `{when.name}`: the run walked once.",
					f"\tpub(crate) fn {_ident(c_name(rule.helper))}(&self)"
					f" -> {'u64' if rule.kind == 'sum' else 'usize'} {{",
					*self._rule_walk(struct, rule.run, rule.element, outer,
					                 asked, bool(rule.inner)),
					f"\t\t{self._rule_answer(rule)}",
					"\t}",
				])
		for walk in walks:
			parts = [tuple(traverse.apart(one, at)
			               for one in self._rule_parts(struct, rule))
			         for at, (_, rule) in enumerate(walk.rules)]
			# A total takes 64 bits wherever a pointer does not.
			total = any(rule.kind == "sum" for _, rule in walk.rules)
			lines.extend([
				"",
				f"\t/// Every rule over `{walk.run.path}` that "
				+ ("refuses" if walk.rules[0][0].severity
				   is ast.Severity.REFUSE else "warns or notes")
				+ ", the run",
				"\t/// walked once for them all (26.1570).",
				f"\tpub(crate) fn {_ident(c_name(walk.helper))}(&self)"
				f" -> [{'u64' if total else 'usize'}; {len(walk.rules)}] {{",
				*self._rule_walk(struct, walk.run, walk.element,
				                 [line for outer, _ in parts for line in outer],
				                 [line for _, asked in parts for line in asked],
				                 any(rule.inner for _, rule in walk.rules)),
				"\t\t[",
				*(traverse.apart([
					f"\t\t\t{self._rule_answer(rule)}"
					+ (" as u64" if total and self._rule_answer(rule) == "hits"
					   and rule.kind != "sum" else "") + ","], at)[0]
				  for at, (_, rule) in enumerate(walk.rules)),
				"\t\t]",
				"\t}",
			])
		return lines

	@staticmethod
	def _rule_answer(rule: "traverse.RunRule") -> str:
		return {"any": "if hits != 0 { 1 } else { 0 }",
		        "after": "if hits != 0 { 1 } else { 0 }",
		        "all": f"if {'hits + 1 >= n' if rule.prior else 'hits == n'}"
		               " { 1 } else { 0 }",
		        "count": "hits", "at": "hits", "sum": "hits"}[rule.kind]

	def _rule_parts(self, struct: ResolvedStruct,
			rule: "traverse.RunRule") -> tuple[list[str], list[str]]:
		"""C's: a rule's lines before the walk, and those for each element."""
		asked = [exact.rust_condition(
			self.schema, self.resolved, rule.element, stage,
			functools.partial(self._body_read, rule),
			rule = rule, outer_of = struct) for stage in rule.stages()]
		# What the body reads of this struct, each once before the walk
		# (26.1487). Held as `i128`, which no field is, so the body's own
		# cast is never one of a type to itself.
		outer = [f"\t\tlet mut hits = 0{'u64' if rule.kind == 'sum' else 'usize'};"]
		# An element read by position that is not there makes the body false
		# for every element (26.1488).
		positioned = any(traverse.positional(read, struct,
		                                     self.resolved.structs)
		                 for read in rule.outer)
		if positioned:
			outer.append("\t\tlet mut present = true;")
		if rule.parts > 1:
			outer.append("\t\tlet mut stage = 0u32;")
		for at, read in enumerate(rule.outer):
			assert isinstance(read, ast.Access)
			found = traverse.positional(read, struct, self.resolved.structs)
			outer.extend(
				self._positional_read(struct, found, at)
				if found is not None else
				[f"\t\tlet {traverse.OUTER}{at} = "
				 f"{_bare(self._over_fields(struct, traverse.outer_path(read), 'self', cast='i128'))};"])
		body = asked[-1]
		# `at` asks element `index` alone (26.1484).
		if rule.kind == "at":
			body = f"n == {rule.index} && {body}"
		if positioned:
			body  = f"present && ({body})"
			asked = [f"present && ({one})" for one in asked]
		# `after`, as C asks it (26.1569).
		early = [line for at, one in enumerate(asked[:-1]) for line in (
			f"\t\t\t{'} else if' if at else 'if'} stage == {at} {{",
			f"\t\t\t\tif {one} {{",
			f"\t\t\t\t\tstage = {at + 1};",
			"\t\t\t\t}")]
		if rule.kind == "sum":
			added = exact.rust_condition(
				self.schema, self.resolved, rule.element, rule.body,
				functools.partial(self._body_read, rule),
				rule = rule, outer_of = struct, amount = True)
			return outer, [
				*self._through_arms(rule),
				*([f"\t\t\tif present {{", f"\t\t\t\thits += {added};",
				   "\t\t\t}"] if positioned else [f"\t\t\thits += {added};"]),
			]
		# What the body reads of the element before, kept from it (26.1571),
		# an `i128` as an outer read is.
		kept = [(f"{traverse.PRIOR}{at}", held)
		        for at, held in enumerate(rule.prior)]
		outer += [f"\t\tlet mut {name} = 0i128;" for name, _ in kept]
		if rule.prior:
			body = f"n != 0 && ({body})"
		return outer, [
			*self._through_arms(rule),
			*early,
			f"\t\t\t{'} else if' if early else 'if'} {body} {{",
			"\t\t\t\thits += 1;",
			"\t\t\t}",
			*(f"\t\t\t{name} = "
			  f"{_bare(self._over_fields(rule.element, held.name, 'element', cast='i128'))};"
			  for name, held in kept),
		]

	def _rule_walk(self, struct: ResolvedStruct, held: Placement,
			element: ResolvedStruct, outer: list[str], asked: list[str],
			inner_reads: bool) -> list[str]:
		"""A run walked once, `asked` of each element."""
		run   = _ident(c_name(local_name(struct, held)))
		inner = _pascal(element.name)
		# What the run hands each element (0068), which its view holds.
		handed = self._child_fields(struct, held, index="n")
		more, none = self._steps(held)
		# A fixed-size element has no `extent()`, and a run at a static
		# offset no `_offset()` (26.1170).
		size  = (f"{element.layout.size_bytes}usize"
		         if element.layout.is_fixed_size
		         else f"{inner} {{ bytes: &self.bytes[at..]{handed} }}.extent()")
		start = self._rule_start(struct, held, f"self.{run}_offset()")
		return [
			f"\t\tlet total = {_run_total(held, run)};",
			f"\t\tlet mut at = {start};",
			"\t\tlet mut n = 0usize;",
			*outer,
			f"\t\twhile n < total && {more} {{",
			f"\t\t\tlet size = {size};",
			f"\t\t\tif {none} || size > situ_rt::remaining(self.bytes.len(), at) {{",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			# Bound only where the body reads it: `count(f in fs: 1)` does
			# not, and `-D warnings` refuses it unused.
			*([f"\t\t\tlet element = {inner} {{ bytes: "
			   f"&self.bytes[at..at + size]{handed} }};"]
			  if inner_reads or re.search(r"\belement\b", " ".join(asked))
			  else []),
			*asked,
			"\t\t\tat += size;",
			"\t\t\tn += 1;",
			"\t\t}",
		]

	def _shared_walks(self, struct: ResolvedStruct,
			same: "dict[str, traverse.RunEquality | traverse.RunRule | traverse.RunLength | traverse.RunMatches | traverse.ArmRead]",
			done: set[str]) -> list[str]:
		"""C's: the walks a `when` reads an answer of, asked before the first
		that does (26.1570)."""
		walks = traverse.shared_walks(self.schema, struct,
		                              self.resolved.structs)
		lines: list[str] = []
		for rule in same.values():
			found = traverse.walk_of(walks, rule) \
				if isinstance(rule, traverse.RunRule) else None
			if found is None or found[0].helper in done:
				continue
			walk = found[0]
			done.add(walk.helper)
			lines += [f"\t\tlet {walk.said} = "
			          f"self.{_ident(c_name(walk.helper))}();"]
		return lines

	def _arm_read(self, struct: ResolvedStruct, read: "traverse.ArmRead",
			when: ast.When) -> list[str]:
		"""C's (26.1551), as an `i128`, a type no member is."""
		found = read.found
		assert found.arm is not None
		value = "1" if read.there else _bare(self._over_fields(
			found.holder, found.member.name, "arm", cast="i128"))
		return [
			"",
			f"\t/// `{found.arm.path}"
			+ ("`, whether it is there" if read.there
			   else f".{found.member.name}`") + f", for `{when.name}`.",
			f"\tpub(crate) fn {_ident(c_name(read.helper))}(&self) -> i128 {{",
			f"\t\tmatch self.{self._opener(struct, found)}() {{",
			f"\t\t\tOk({'_' if read.there else 'arm'}) => {value},",
			"\t\t\tErr(_) => 0,",
			"\t\t}",
			"\t}",
		]

	def _opener(self, struct: ResolvedStruct,
			found: "traverse.Positional") -> str:
		"""The accessor that opens what `found` is read through: the arm's own,
		or the view of what a run of bytes holds (26.2009)."""
		assert found.arm is not None
		name = _ident(c_name(local_name(struct, found.arm)))
		return f"{name.removeprefix('r#')}_view" if found.framed else name

	def _through_arms(self, rule: "traverse.RunRule") -> list[str]:
		"""C's: a member of the element's own arm, through the arm's checked
		accessor, and whether it was there (26.1548). Held as `i128`, as an
		outer read is."""
		lines: list[str] = []
		for at, found in enumerate(rule.inner):
			assert found.arm is not None
			read = _bare(self._over_fields(
				found.holder, found.member.name, "arm", cast="i128"))
			arm  = self._opener(found.element, found)
			lines += [
				f"\t\t\tlet ({traverse.INNER}{at}, {traverse.THERE}{at})"
				f": (i128, i128) = match element.{arm}() {{",
				f"\t\t\t\tOk(arm) => ({read}, 1),",
				"\t\t\t\tErr(_) => (0, 0),",
				"\t\t\t};",
			]
		return lines

	def _positional_read(self, struct: ResolvedStruct,
			found: "traverse.Positional", at: int) -> list[str]:
		"""One element's member by position, before the walk (26.1488): the
		run walked to element N, the arm through its own checked accessor,
		and `present` cleared where either is not there. Held as `i128`,
		as an outer read is."""
		run    = _ident(c_name(local_name(struct, found.run)))
		inner  = _pascal(found.element.name)
		handed = self._child_fields(struct, found.run, index="index")
		more, none = self._steps(found.run, "place", n="index")
		fixed  = (found.element.layout.size_bytes
		          if found.element.layout.is_fixed_size else None)
		size   = (f"{fixed}usize" if fixed is not None
		          else f"{inner} {{ bytes: &self.bytes[place..]{handed} }}.extent()")
		start  = self._rule_start(struct, found.run, f"self.{run}_offset()")
		name   = f"{traverse.OUTER}{at}"
		# As a `when` reads it: an enum's backing bytes, where its getter
		# hands back an `Option` of the enum.
		read   = _bare(self._over_fields(
			found.holder, found.member.name,
			"arm" if found.arm is not None else "element", cast="i128"))
		taken  = ([f"\t\t\t\t\tif let Ok(arm) = element."
		           f"{_ident(c_name(local_name(found.element, found.arm)))}() {{",
		           f"\t\t\t\t\t\t{name} = {read};",
		           "\t\t\t\t\t\tfound = true;",
		           "\t\t\t\t\t}"]
		          if found.arm is not None else
		          [f"\t\t\t\t\t{name} = {read};",
		           "\t\t\t\t\tfound = true;"])
		return [
			f"\t\tlet mut {name}: i128 = 0;",
			"\t\t{",
			f"\t\t\tlet count = {_run_total(found.run, run)};",
			f"\t\t\tlet mut place = {start};",
			"\t\t\tlet mut index = 0usize;",
			"\t\t\tlet mut found = false;",
			f"\t\t\twhile index < count && {more} {{",
			f"\t\t\t\tlet size = {size};",
			f"\t\t\t\tif {none} || size > situ_rt::remaining("
			"self.bytes.len(), place) {",
			"\t\t\t\t\tbreak;",
			"\t\t\t\t}",
			f"\t\t\t\tif index == {found.index} {{",
			f"\t\t\t\t\tlet element = {inner} {{ bytes: "
			f"&self.bytes[place..place + size]{handed} }};",
			*taken,
			"\t\t\t\t\tbreak;",
			"\t\t\t\t}",
			"\t\t\t\tplace += size;",
			"\t\t\t\tindex += 1;",
			"\t\t\t}",
			"\t\t\tpresent = present && found;",
			"\t\t}",
		]

	def _same_reads(self, struct: ResolvedStruct,
			same: "dict[str, traverse.RunEquality | traverse.RunRule | traverse.RunLength | traverse.RunMatches | traverse.ArmRead]"
			) -> dict[str, str]:
		"""Each byte-run comparison of a `when` as Rust (26.1128): slice
		equality, over getters that answer an empty slice on a view too short
		for the run."""
		def run(placement: Placement) -> str:
			return f"self.{_ident(placement.name)}()"
		walks = traverse.shared_walks(self.schema, struct,
		                              self.resolved.structs)
		shared = {name: traverse.walk_of(walks, held)
		          for name, held in same.items()
		          if isinstance(held, traverse.RunRule)}
		return {name: (f"{found[0].said}[{found[1]}]"
		               if (found := shared.get(name)) is not None else
		               f"({run(held.run)}.len() as u64)"
		               if isinstance(held, traverse.RunLength) else
		               f"self.{self._matches_method(struct, held)}()"
		               if isinstance(held, traverse.RunMatches) else
		               f"self.{_ident(c_name(held.helper))}()"
		               if isinstance(held, (traverse.RunRule,
		                                    traverse.ArmRead)) else
		               f"({run(held.left)} {'==' if held.equal else '!='} "
		               f"{run(held.right)})")
		        for name, held in same.items()}

	def _body_read(self, rule: "traverse.RunRule", name: str,
			cast: str) -> str:
		"""A leaf of a rule's body over its element. What was read of the
		enclosing struct is held as an `i128` already."""
		if name.startswith((traverse.OUTER, traverse.INNER, traverse.PRIOR,
		                    traverse.THERE)) and cast == "i128":
			return name
		return self._over_fields(rule.element, name, "element", cast = cast,
		                         extra = traverse.outer_names(rule))

	def _when(self, struct: ResolvedStruct, expr: ast.Expr,
			same: "dict[str, traverse.RunEquality | traverse.RunRule | traverse.RunLength | traverse.RunMatches | traverse.ArmRead]"
			) -> str:
		"""A `when` over this struct as a Rust condition, exact (26.1490)."""
		decl = next((one for one in self.schema.structs()
		             if one.name == struct.name), None)
		extra = {"remaining": "self.bytes.len()",
		         **self._same_reads(struct, same),
		         **{let.name: f"self.{_ident(c_name(let.name))}()"
		            for let in (decl.lets if decl is not None else ())}}
		return exact.rust_condition(
			self.schema, self.resolved, struct, expr,
			lambda name, cast: self._over_fields(struct, name, "self",
			                                     cast = cast, extra = extra),
			same)

	def _rule_text(self, struct: ResolvedStruct, local: str,
			extra: dict[str, str] | None = None,
			numbers: bool = False, wide: bool = False) -> str:
		"""A `when` over a struct's fields, as a Rust condition, or where
		`numbers` as the number a switch computes, its comparisons 0 or 1;
		`wide` is that one's width for a condition.

		`usize` is a length's type, and a rule over a signed field is not one:
		`i8 x; when s.x >= 0` read -1 as a huge number and refused it, where
		the other three did not. Wide enough for a `u64` beside it (26.920).
		"""
		signed = any((held.scalar is not None and held.scalar.signed)
		             or held.varint_signed
		             for name, held in readable_by_name(struct).items()
		             if name in local
		             and re.search(rf"\b{re.escape(name)}\b", local))
		# A `let` it reads (26.1102), through its getter, and its sign counts in
		# the width chosen above as a field's does.
		decl = next((one for one in self.schema.structs()
		             if one.name == struct.name), None)
		lets = [let for let in (decl.lets if decl is not None else ())
		        if re.search(rf"\b{re.escape(let.name)}\b", local)]
		signed = signed or any(let.type_ref.scalar is not None
		                       and let.type_ref.scalar.signed for let in lets)
		cast = "i128" if signed or numbers or wide else "usize"
		extra = {**(extra or {}),
		         **{let.name: f"self.{_ident(c_name(let.name))}()"
		            for let in lets}}
		return self._over_fields(struct, local, "self", extra = extra,
		                         cast = cast, numbers = numbers)

	def _remaining_from(self, struct: ResolvedStruct,
			placement: Placement) -> dict[str, str] | None:
		"""`remaining` in a member's size: the bytes from where the member
		starts to the end of the view, as the walkers read it. C's copy
		says what reading it as a constant did (26.986)."""
		if "remaining" not in (placement.size_expr or ""):
			return None
		start = self._offset_expression(struct, placement)
		if start is None:
			return None
		return {"remaining": self._framed(
			struct, placement,
			f"situ_rt::remaining(self.bytes.len(), {start})")}

	def _framed(self, struct: ResolvedStruct, placement: Placement,
			room: str) -> str:
		"""`remaining` for a member: an arm's ends where its variant does."""
		variant = traverse.framing_variant(struct, placement)
		if variant is None:
			return room
		size = self._length_expression(struct, variant)
		return f"core::cmp::min({room}, {self._unparen(size or '0')})"

	def _lets_named(self, struct: ResolvedStruct, source: str, held: str
			) -> dict[str, tuple[str, bool]]:
		"""Each `let` of `struct` that `source` names, as its getter, and
		whether it is signed: C's says why (26.2027)."""
		return {let.name: (
			f"{held}.{_ident(c_name(let.name))}()",
			let.type_ref.scalar is not None and let.type_ref.scalar.signed)
			for let in traverse.lets_named(self.schema, struct.name, source)}

	def _over_fields(self, struct: ResolvedStruct, source: str,
			held: str, cast: str = "usize", bounded: bool = False,
			extra: dict[str, str] | None = None,
			numbers: bool = False) -> str:
		"""`cast` is `i64` and `bounded` true for a size expression (14.2b):
		signed throughout, every leaf held to `LEAF_MAX`, one clamp at the
		end. C's copy carries the reasoning.

		`extra` names the caller supplies as Rust expressions rather than as
		fields of `struct` -- `remaining` in a repeat condition, and nothing
		else. C's copy carries that reasoning too."""
		counted = tallies.parts(source)
		if counted is not None:
			return f"({self._tally_call(struct, *counted, held)} as {cast})"
		if bounded:
			source = exact.sized(self.resolved, struct, source)
		def in_held(text: str | None) -> str | None:
			# A rule over a run's elements read the size of the run's own
			# struct's member there (26.2046).
			return text and re.sub(r"\bself\b", held, text)

		if "sum(" in source or "size(" in source:
			source, sums = with_sums(
				source,
				lambda run: f"({self._sum_run(struct, run)} as {cast})",
				lambda path: in_held(self._cast_size(struct, path, cast)))
			extra = {**(extra or {}), **sums}
		signs: dict[str, tuple[str, bool]] = {}
		if "[" in source:
			source, signs = with_elements(
				source, lambda text, index: self._element(struct, text, index,
				                                          held))
		# `offset(s)` in a `when`: where these bytes start in the message
		# `check_which_in` is handed (26.1045). See the C backend.
		source, extra = with_index(source, extra, f"({EACH_TOKEN} as {cast})")
		source, here = traverse.with_offset_self(source, struct.name)
		if here:
			extra = {**(extra or {}), traverse.HERE:
			         f"(({held}.bytes.as_ptr() as usize)"
			         f".wrapping_sub(msg.as_ptr() as usize) as {cast})"}

		def leaf(text: str, signed: bool = False) -> str:
			"""One read, cast and bounded together.

			The cast has to be in the value's own domain: `as i64` on a
			`u64` above 2^63 produces a negative, and the bound would then
			clamp a huge length as though it were a negative one -- which
			reads as zero and puts the next member inside the frame.
			"""
			if not bounded:
				return f"({text} as {cast})"
			domain = "i64" if signed else "u64"
			helper = "leaf_i" if signed else "leaf_u"
			return f"situ_rt::{helper}({text} as {domain})"

		names = [entry.placement.name for entry in struct.entries
		         if entry.placement.scalar is not None
		         and "." not in entry.placement.path[len(struct.name) + 1:]]
		# `as {cast}` on every read, and Rust is right to demand it. A length
		# field is narrow -- `hdr_ext_len` is a u8 -- and `(len + 1) * 8` in
		# u8 arithmetic is 255 + 1 = 0, then zero. C computes the same
		# expression correctly only because integer promotion widens it to
		# `int` first, which is a rule this backend does not have and a
		# guarantee C stops giving above 16 bits.
		# An enum-typed field's getter hands back `Option<T>`, because
		# section 8.7 admits a value no member names -- and `Option<T> as
		# usize` is not a cast Rust has. So an expression over one reads the
		# backing bytes directly, which is what the expression means anyway:
		# a discriminant is compared against numbers.
		#
		# Every use of this was wrong for an enum discriminant -- the extent
		# chain, the `default: error` check, the arm guards -- so a schema
		# with `case K.a:` did not compile at all. No Rust test had one.
		# Own members only, and keyed by the same filter `names` uses. Keyed
		# by every entry, a *nested* member with the same name won -- entries
		# are in layout order and the deeper one comes later -- so a variant
		# switching on `nlmsg_type` read the `nlmsg_type` of the `nlmsghdr`
		# echoed inside its own error arm, twenty bytes further on. Every arm
		# guard and the whole extent chain were reading the wrong field.
		by_path = readable_by_name(struct)
		lets = self._lets_named(struct, source, held)
		# Constants too. A `const` is a compile-time value and the renderer
		# only rewrote *fields*, so `align_up(HEADER_BYTES + n, 4)` reached
		# the target as `HEADER_BYTES` -- an identifier that exists in the
		# schema and in no generated file. Folding it here keeps the emitted
		# arithmetic the arithmetic the schema wrote.
		# An enum member loses to a MEMBER of the same spelling.
		# `local_name` is a dotted path for a nested member, so
		# `hdr.len` can name both a field and an enum member, and
		# `read` below consults constants before fields -- which
		# would hand back the enum's value for a name that has
		# always resolved to the field. Filtering keeps this
		# additive: a name that resolved before resolves the same
		# way, and only a name that resolved to nothing gains one.
		consts = {name: value for name, value
		          in self.resolved.layout.env.named_constants.items()
		          if name not in by_path}
		source = constants_written(source, {
			name: value for name, value in consts.items()
			if name not in (extra or {})})

		def read(name: str) -> str:
			if name in signs:
				return leaf(name, signs[name][1])
			if extra is not None and name in extra:
				# Only where the caller says so: `remaining` means nothing
				# in a size expression, and a name that resolves everywhere
				# is a name that resolves where it should not.
				return leaf(extra[name])
			if name in lets:
				return leaf(*lets[name])
			if name in consts:
				return str(consts[name])
			held_at = by_path[name]
			# A parameter is the argument the caller gave `new`, carried on
			# the view as a field (0050). A read at its offset would read
			# the member after it, since a parameter occupies nothing.
			if held_at.parameter:
				return leaf(f"{held}.{self._argument_ident(held_at)}",
				            traverse.is_signed(held_at))
			# By the struct's own read, over the struct's own view (26.920).
			through = read_through_its_struct(struct, held_at)
			if through is not None:
				start = self._offset_expression(struct, through)
				if start is None:
					raise UnknownName(name)
				child = _pascal(through.type_name or "")
				rest  = name.split(".", 1)[1]
				least = traverse.least_bytes(self.resolved.structs, through)
				one   = (f"{child} {{ bytes: self.bytes.get({start}..)"
				         + (f".filter(|held| held.len() >= {least})"
				            if least else "")
				         + ".unwrap_or(&[])" + "".join(
					         f", {field}: {value}" for field, value
					         in self._child_values(struct, through, "self"))
				         + " }")
				if "." not in rest and (held_at.varint is not None
				                        or held_at.radix is not None):
					one += f".{_composed(rest)}_value()"
				else:
					# As that struct reads it, over its own view (26.1393).
					value = self._over_fields(
						self.resolved.structs[through.type_name or ""],
						rest, "one", cast, bounded)
					if held != "self":
						one = re.sub(r"\bself\.", f"{held}.", one)
					# One leaf, and it stands around the view it reads through.
					lifted = re.match(r"situ_rt::leaf_[ui]\(", value)
					if lifted is not None and value.endswith(")"):
						return (f"{lifted[0]}{{ let one = {one};"
						        f" {value[lifted.end():-1]} }})")
					return f"{{ let one = {one}; {_bare(value)} }}"
				return leaf(one if held == "self"
				            else re.sub(r"\bself\.", f"{held}.", one),
				            traverse.is_signed(held_at))
			# Its offset counts from a struct the message places, so the
			# read starts there, and answers zero where the frame stops
			# short, as any read at such an offset does (26.916).
			nest = behind_a_length(struct, name)
			if nest is not None:
				start = self._offset_expression(struct, nest[0])
				# A label of bytes is read as the word it is (26.1970).
				held_at = traverse.run_word_placement(
					self.resolved.layout.env.byte_enums, held_at) or held_at
				if start is None or held_at.scalar is None:
					raise UnknownName(name)
				place = f"situ_rt::advance({start}, {nest[1]}, self.bytes.len())"
				width = bytes_of_a_read(held_at, held_at.scalar)
				load  = self._unparen(self._number(held_at, held_at.scalar,
				                                     place))
				if held_at.scalar.is_bit_packed:
					load = load.replace(
						f"read_bits(self.bytes, {held_at.offset_bits},",
						f"read_bits(self.bytes, ({start}) * {BITS_PER_BYTE}"
						f" + {held_at.offset_bits},")
				gated = (f"(if self.bytes.len().saturating_sub({place}) >= {width}"
				         f" {{ {load} }} else {{ 0 }})")
				if held != "self":
					gated = re.sub(r"\bself\.", f"{held}.", gated)
				return leaf(gated, traverse.is_signed(held_at))
			if held_at.since is not None and held_at.scalar is not None:
				raw = self._versioned_read(struct, held_at)
				if held != "self":
					raw = re.sub(r"\bself\.", f"{held}.", raw)
				return leaf(raw, traverse.is_signed(held_at))
			# A byte-run enum a variant switches on is its whole run, read
			# as the word each case was folded to (26.1468): its scalar is
			# `u8`, and the branch below read the first byte alone.
			word = traverse.run_word_placement(
				self.resolved.layout.env.byte_enums, held_at)
			if word is not None and word.scalar is not None:
				at = (None if word.offset_bits is not None
				      else self._offset_expression(struct, word))
				if word.offset_bits is None and at is None:
					raise UnknownName(name)
				raw = self._number(word, word.scalar,
				                   at and self._unparen(at))
				if held != "self":
					raw = re.sub(r"\bself\.", f"{held}.", raw)
				return leaf(self._unparen(raw), False)
			# A text number is digits, not bytes of an integer: reading it
			# where it sits parses ASCII as a binary integer, which is a
			# plausible number nobody wrote.
			if "." in name and held_at.radix is not None:
				return leaf(f"{held}.{_composed(c_name(name))}_value()",
				            traverse.is_signed(held_at))
			# A nested member has no accessor of this struct's own -- `at
			# file.pixel_offset` in `example/bmp` -- and its offset is a
			# constant here, so it is read where it sits. Same spelling as
			# the enum case below, which needs the bytes for its own reason.
			if "." in name or (held_at.type_name in self.enums
			                   and held_at.scalar is not None):
				assert held_at.scalar is not None
				# The backing bytes, because the getter hands back an
				# `Option` and nothing compares that to a number. At a
				# dynamic offset there is no constant to read them at -- a
				# discriminant behind a delimited member is exactly that --
				# and asking the placement for one asserted out of the
				# compiler.
				at = (None if held_at.offset_bits is not None
				      else self._offset_expression(struct, held_at))
				if held_at.offset_bits is None and at is None:
					raise UnknownName(name)
				raw = self._number(held_at, held_at.scalar,
				                     at and self._unparen(at))
				# Written for this struct, and a `while` asks it of the
				# element: `self` in `required` is no value at all. At a
				# fixed offset too: gated on a dynamic one, an enum `next` at
				# offset 0 was read from the RUN's first byte, so IPv6's
				# extension chain never stopped at the header saying `tcp`
				# and Rust alone refused it -- found by replaying the atheris
				# corpus through the four-way differential (26.1131).
				if held != "self":
					raw = re.sub(r"\bself\.", f"{held}.", raw)
				return leaf(f"{self._unparen(raw)}",
				            traverse.is_signed(held_at))
			# A varint's own getter reports a truncated encoding; `_value` is
			# the read that cannot fail, which is what the count form uses --
			# and a text number's does too, which only the nested branch
			# above knew.
			if held_at.varint is not None or held_at.radix is not None:
				return leaf(f"{held}.{_composed(c_name(name) + '_value')}()",
				            traverse.is_signed(held_at))
			return leaf(f"{held}.{_ident(c_name(name))}()",
			            traverse.is_signed(held_at))

		# Guarded before the comparisons are marked: `over_fields` guards
		# by parsing the source, which the marks are not, so a division
		# beside a comparison went out bare and panicked on a divisor of
		# zero -- FAT's table kind, a cluster count compared with 4085
		# (26.1704). Only where there is a mark: guarding twice lifts a
		# bitwise leaf twice.
		source = _nots_as_comparisons(source, numbers or cast == "i64")
		marked = (_mark_comparisons(source) if numbers or cast == "i64"
		          else source)
		if marked != source:
			marked = _mark_comparisons(guard_divisions(source))
		rendered = expand_calls(
			over_fields([*by_path, *consts, *lets, *(extra or {}), *signs], marked,
			            sheltered(read, ("situ_rt::leaf_u(", "situ_rt::leaf_i("),
			                      signs)),
			rust_spelling)
		# A size is a number throughout, and a comparison in one is 0 or 1,
		# as it is in C, C++, Python and a `let` here -- but Rust's `>` is a
		# `bool`, and `u8 d[(a > 3) * b]` did not compile (26.1367).
		# `~`, which Rust spells `!` of a number (26.1981).
		return filled(rendered.replace(_AS_NUMBER, "(").replace(
			_AS_NUMBER_END, f") as {cast}").replace("~", "!"), signs)

	def _element_condition(self, element: ResolvedStruct,
			placement: Placement, limit: str,
			marked: bool = False) -> str:
		"""The repeat predicate, as Rust over the element's own view.

		Plus `remaining`, which is not a field of the element and is the
		only thing that can stop a stream with no count and no sentinel: a
		WOZ2 file is a header, a checksum over the rest, and chunks to the
		end. `situc wire` accepted `while (remaining > 0)` and every backend
		died on it with `UnknownName` -- a traceback where every other
		refusal situ gives is a diagnostic (reported by respec, 26.253).

		A `while` asks about the element just read, so at the point the
		condition runs `at` has advanced past it: `remaining` is the bytes
		after the element, which is exactly the question "is there another
		one".

		`limit` is where the walk ends, and it is not one name in this
		backend as it is in C: the accessors walk `self.bytes` and framing
		walks the `have` bytes that have arrived, so the caller names its
		own. Saturating, for the reason the runtime's `advance` is: `at` is
		arithmetic over lengths the message controls, and `limit - at` in
		`usize` reports a run of about eighteen quintillion bytes.
		"""
		extra = {"remaining": f"{limit}.saturating_sub(at)"}
		rendered = (self._over_fields(element, placement.repeat_while or "",
		                              "element", extra = extra)
		            if placement.repeat_ast is None else
		            exact.rust_condition(
			self.schema, self.resolved, element, placement.repeat_ast,
			lambda name, cast: self._over_fields(element, name, "element",
			                                     cast = cast, extra = extra)))
		return (self._reading_marks(element, rendered, "element", "read")
		        if marked else rendered)


	def _run_index(self, struct: ResolvedStruct, placement: Placement,
			walk: list[str], cond: str, inner: str) -> list[str]:
		"""The second family for a run: element offsets, resolved once (0022).

		C's shape rather than Python's list, because this backend is `no_std`
		and there is no allocator to lean on. `max N` bounds the array, and a
		run without one gets a note saying what to add. Three languages, one
		decision, three constructs -- which is what it means for the family to
		be the consumer's rather than the schema's.
		"""
		if not self.materialize:
			return []

		cap  = placement.repeat_cap or placement.delimiter_cap
		name = c_name(local_name(struct, placement))
		if cap is None:
			return [
				"",
				f"\t// No index for {placement.path}: the run has no `max`, so",
				"\t// how many offsets to hold is not a number this knows and",
				"\t// the array would have to be allocated. Add `max N`.",
			]

		kind = _pascal(f"{struct.name}_{name}_index")
		return [
			"",
			f"\t/// Where each element of `{placement.path}` starts.",
			"\t///",
			"\t/// The map calls this run `access = Sequential`: reaching",
			"\t/// element N means reading the N-1 before it, so the indexed",
			"\t/// accessor above walks from the base on every call. Building",
			"\t/// this is one pass; every lookup after it is arithmetic.",
			f"\tpub fn {_composed(name + '_indexed')}(&self) -> {kind} {{",
			f"\t\tlet mut out = {kind} {{ count: 0, start: [0; {cap} + 1] }};",
			"",
			*walk,
			"\t\t\tout.start[n] = at;",
			"\t\t\tat += size;",
			"\t\t\tn  += 1;",
			f"\t\t\tif !({cond}) {{",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			f"\t\t\tif n == {cap} {{",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			"\t\t}",
			"",
			"\t\tout.count = n;",
			"\t\tout.start[n] = at;",
			"\t\tout",
			"\t}",
			"",
			"\t/// Element `index`, in constant time: arithmetic rather than a",
			"\t/// walk. Calling the walking accessor here would build an index",
			"\t/// and then ignore it.",
			f"\tpub fn {_composed(name + '_at')}(&self, idx: &{kind},"
			" index: usize)",
			f"\t\t\t-> Result<{inner}<'_>> {{",
			"\t\tif index >= idx.count {",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			f"\t\tOk({inner} {{",
			"\t\t\tbytes: &self.bytes[idx.start[index]..idx.start[index + 1]]"
			f"{self._child_fields(struct, placement, index='index')},",
			"\t\t})",
			"\t}",
		]

	def _run_index_type(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The index's own type, at module scope rather than inside `impl`."""
		if not self.materialize:
			return []
		cap = placement.repeat_cap or placement.delimiter_cap
		if cap is None:
			return []

		name = c_name(local_name(struct, placement))
		kind = _pascal(f"{struct.name}_{name}_index")
		return [
			"",
			f"/// Element offsets for `{placement.path}`, held by the caller.",
			"///",
			"/// One more than `count`: the last entry is where the run ends,",
			"/// so an element's size is the gap to its neighbour.",
			"#[derive(Debug, Clone, Copy)]",
			f"pub struct {kind} {{",
			"\tpub count: usize,",
			f"\tpub start: [usize; {cap} + 1],",
			"}",
		]

	def _repeat_while(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A run ending after the element that fails a condition (8.6.6)."""
		element = self.resolved.structs.get(placement.type_name or "")
		if element is None or self._no_element_extent(element):
			return ["", f"\t// No accessors for {placement.path}: one"
			        f" `{placement.type_name}` has no extent",
			        "\t// this backend can compute."]

		base  = c_name(local_name(struct, placement))
		inner = _pascal(placement.type_name or "")
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t// {placement.path}: this backend cannot resolve"
			        " where the run starts."]

		cond = self._element_condition(element, placement, "self.bytes.len()")
		cap  = ("" if placement.repeat_cap is None
		        else f" && n < {placement.repeat_cap}")

		# The `_at` form takes a depth and has to SPEND it: Rust's
		# `-D warnings` refuses an unused parameter, and an unspent one means
		# the run restarts the counter one level down (26.112). The counted
		# run's emitter threaded it and this one only declared it, which no
		# schema could show until one recursed through a `while` run.
		deep = descends(self.resolved.structs, struct, placement.type_name or "")

		# The walk an extent makes asks the element about itself from what
		# measuring it found, or the question measures it again (26.909).
		found = self._reads(element) if deep else []

		def walk_from(from_: str, depth: str | None = None) -> list[str]:
			step = ("element.extent()" if depth is None
			        else f"element.extent_marked_at({depth} + 1, &mut read)"
			        if found
			        else f"element.extent_at({depth} + 1)")
			return [
			*([f"\t\tlet mut read = [0usize; {len(found)}];"]
			  if found and depth is not None else []),
			f"\t\tlet mut at = {from_};",
			"\t\tlet mut n  = 0usize;",
			"",
			f"\t\twhile at < self.bytes.len(){cap} {{",
			f"\t\t\tlet element = {inner} {{ bytes: &self.bytes[at..]{self._child_fields(struct, placement, index='n')} }};",
			f"\t\t\tlet size = {step};",
			"\t\t\tif size == 0 || size > situ_rt::remaining(self.bytes.len(), at) {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			]

		walk = walk_from(start)
		tail = [
			"\t\t\tat += size;",
			"\t\t\tn  += 1;",
			f"\t\t\tif !({cond}) {{",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			"\t\t}",
		]
		asked = [one.replace(cond, self._element_condition(
			element, placement, "self.bytes.len()", True)) for one in tail] \
			if found else tail
		spans = [
			f"\tpub fn {_composed(f'{base}_span_from_at')}(&self,"
			" start: usize, depth: usize) -> usize {",
			*walk_from("start", "depth"), *asked,
			"\t\tlet _ = n;",
			"\t\tat - start",
			"\t}",
		] if deep else [
			f"\tpub fn {_composed(f'{base}_span_from')}(&self, start: usize)"
			" -> usize {",
			*walk_from("start"), *tail,
			"\t\tlet _ = n;",
			"\t\tat - start",
			"\t}",
		]

		ended = [
			"",
			"\t/// Whether the last element read says the run is over: a frame",
			"\t/// that stops first cut it short.",
			f"\tpub(crate) fn {_composed(f'{base}_ended')}(&self) -> bool {{",
			*[line.replace("break;", "return false;") for line in walk],
			"\t\t\tat += size;",
			"\t\t\tn  += 1;",
			f"\t\t\tif !({cond}) {{",
			"\t\t\t\treturn true;",
			"\t\t\t}",
			"\t\t}",
			# `| end`: leaving the loop is reaching the frame's end.
			("\t\tlet _ = n;\n\t\ttrue" if placement.repeat_or_end
			 else "\t\tlet _ = n;\n\t\tfalse" if placement.repeat_cap is None
			 else f"\t\tn >= {placement.repeat_cap}"),
			"\t}",
		] if asks_its_end(placement) else []

		return [
			*ended,
			"",
			f"\t/// `{placement.path}` is a run of `{placement.type_name}`"
			f" ending after",
			f"\t/// the element for which `{placement.repeat_while}` is false.",
			"\t/// That element is part of the run: the condition is asked",
			"\t/// about it once it has been read.",
			f"\tpub fn {_composed(f'{base}_count')}(&self) -> usize {{",
			*walk, *tail,
			"\t\tn",
			"\t}",
			"",
			*(while_body := [
				f"\tpub fn {_ident(base)}(&self, index: usize) -> Result<{inner}<'_>> {{",
				*walk,
				"\t\t\tif n == index {",
				f"\t\t\t\treturn Ok({inner} {{ bytes: &self.bytes[at..at + size]{self._child_fields(struct, placement, index='n')} }});",
				"\t\t\t}",
				*tail,
				"\t\tErr(Error::Bounds)",
				"\t}",
			]),
			*self._cursor_of(_composed(f"{base}_next"), inner, while_body),
			"",
			"\t/// The walk, from a base the caller already knows: the same",
			"\t/// helper every delimited member has, for the same reason.",
			*spans,
			*self._marked_copy(struct, spans),
			"",
			*( [
				f"\tpub fn {_composed(f'{base}_span')}(&self) -> usize {{",
				f"\t\tself.{_composed(f'{base}_span_from')}({start})",
				"\t}",
			] if not descends(self.resolved.structs, struct, placement.type_name or "") else [
				# The element names itself, so the walk descends and the
				# depth travels with it.
				f"\tpub fn {_composed(f'{base}_span_from')}(&self,"
				" start: usize) -> usize {",
				f"\t\tself.{_composed(f'{base}_span_from_at')}(start, 0)",
				"\t}",
				"",
				f"\tpub fn {_composed(f'{base}_span_at')}(&self,"
				" depth: usize) -> usize {",
				f"\t\tself.{_composed(f'{base}_span_from_at')}({start}, depth)",
				"\t}",
				"",
				f"\tpub fn {_composed(f'{base}_span')}(&self) -> usize {{",
				f"\t\tself.{_composed(f'{base}_span_from_at')}({start}, 0)",
				"\t}",
			] ),
			*self._run_index(struct, placement, walk, cond, inner),
		]

	@staticmethod
	def _record_guard(placement: Placement, at: str = "at") -> str:
		"""How far a record run's walk may go: see C's `_record_prologue`."""
		delims = tuple(placement.delimiters)
		if record_simple(delims, record_open(placement)):
			return f"{at} + {len(delims[0])} <= self.bytes.len()"
		return f"{at} < self.bytes.len()"

	@staticmethod
	def _record_match(placement: Placement, at: str = "at",
			only: int | None = None, lead: tuple[int, ...] = ()) -> str:
		"""Whether one of the terminators stands at `at`, or the `only`th.

		Parenthesised only inside an `||`: rustc's `unused_parens` refuses a
		condition wrapped whole, and the build denies warnings.
		"""
		delims = tuple(placement.delimiters)
		def spelt(delim: bytes) -> str:
			return "b\"" + "".join(f"\\x{byte:02x}" for byte in delim) + "\""
		def test(delim: bytes) -> str:
			return f"&self.bytes[{at}..{at} + {len(delim)}] == {spelt(delim)}"
		if lead:
			# Past the element's lead, stepping over it on a match: see
			# C's (26.995). A block, so the lead is measured once.
			set_ = ", ".join(f"0x{one:02x}" for one in lead)
			# Each alternative parenthesised only among several: rustc's
			# `unused_parens` refuses a condition wrapped whole.
			alternatives = [
				f"{at} + lead + {len(one)} <= self.bytes.len() && "
				f"&self.bytes[{at} + lead..{at} + lead + {len(one)}] == "
				f"{spelt(one)}" for one in delims]
			past = (alternatives[0] if len(alternatives) == 1 else
			        " || ".join(f"({one})" for one in alternatives))
			return (f"{{ let lead = situ_rt::skip_run(&self.bytes[{at}..], "
			        f"&[{set_}]); if {past} {{ {at} += lead; true }} "
			        "else { false } }")
		if record_simple(delims, record_open(placement)) and only is None:
			return test(delims[0])
		chosen = range(len(delims)) if only is None else [only]
		guarded = [f"{at} + {len(delims[i])} <= self.bytes.len() && "
		           f"{test(delims[i])}" for i in chosen]
		if len(guarded) == 1:
			return guarded[0]
		return "\n\t\t\t\t|| ".join(f"({one})" for one in guarded)

	def _record_took(self, placement: Placement, indent: str,
			at: str = "at") -> list[str]:
		"""Step past the terminator the walk stopped at: see C's."""
		if not placement.delimiter_consumed:
			return []
		delims = tuple(placement.delimiters)
		if record_simple(delims, record_open(placement)):
			# Where it stands, not merely where there is room: see C's.
			width = len(delims[0])
			return [f"{indent}if {at} + {width} <= self.bytes.len()"
			        f" && {self._record_match(placement, at)} {{",
			        f"{indent}\t{at} += {width};",
			        f"{indent}}}"]
		ranked = sorted(range(len(delims)), key=lambda i: -len(delims[i]))
		lines: list[str] = []
		for n, i in enumerate(ranked):
			lines += [f"{indent}{'} else ' if n else ''}if "
			          f"{self._record_match(placement, at, i)} {{",
			          f"{indent}\t{at} += {len(delims[i])};"]
		return [*lines, f"{indent}}}"]

	def _record_run(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A run of records, ending where the terminator would be an element."""
		assert placement.delimiters
		element = self.resolved.structs.get(placement.type_name or "")
		if element is None or self._no_element_extent(element):
			return ["", f"\t// No accessors for {placement.path}: one"
			        f" `{placement.type_name}` has no extent",
			        "\t// this backend can compute, so the run cannot be walked."]

		base  = c_name(local_name(struct, placement))
		delims = tuple(placement.delimiters)
		inner = _pascal(placement.type_name or "")
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t// {placement.path}: this backend cannot resolve"
			        " where the run starts."]

		# A run of a RECURSIVE record carries the depth counter the other
		# two run emitters already carry (26.428). Without it `extent_at`
		# called a `_span_at` nothing defined and the generated Rust did
		# not compile -- C++ had the same hole, in the same emitter, for
		# the same reason.
		deep = descends(self.resolved.structs, struct, placement.type_name or "")

		def walk_from(from_: str, depth: str | None = None) -> list[str]:
			return traverse.capped_walk([
			f"\t\tlet mut at = {from_};",
			"\t\tlet mut n  = 0usize;",
			"",
			f"\t\twhile {self._record_guard(placement)} {{",
			f"\t\t\tif {self._record_match(placement, lead = traverse.element_lead(self.resolved.structs, placement))} {{",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			f"\t\t\tlet element = {inner} {{ bytes: &self.bytes[at..]{self._child_fields(struct, placement, index='n')} }};",
			("\t\t\tlet size = element.extent();" if depth is None else
			 f"\t\t\tlet size = element.extent_at({depth} + 1);"),
			"\t\t\tif size == 0 || size > situ_rt::remaining(self.bytes.len(), at) {",
			"\t\t\t\t// A zero-extent element would loop here forever, and",
			"\t\t\t\t// one past the end was never in this frame.",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			], placement, "let mut at = ",
				"let run_end = at + usize::min(CAP, situ_rt::remaining(self.bytes.len(), at));",
				"self.bytes.len()", "run_end")

		walk = walk_from(start)
		spans = [
			(f"\tpub fn {_composed(f'{base}_span_from')}(&self, start: usize)"
			 " -> usize {" if not deep else
			 f"\tpub fn {_composed(f'{base}_span_from_at')}(&self,"
			 " start: usize, depth: usize) -> usize {"),
			*walk_from("start", "depth" if deep else None),
			"\t\t\tat += size;",
			"\t\t\tn  += 1;",
			"\t\t}",
			"\t\tlet _ = n;",
			*traverse.capped_tests(self._record_took(placement, "\t\t"),
			                       placement, "self.bytes.len()", "run_end"),
			"\t\tat - start",
			"\t}",
		]

		plain = walk_from(start)
		ended = [
			"",
			"\t/// Whether the terminator stands where the walk ends: a frame",
			"\t/// that runs out first was cut short.",
			f"\tpub(crate) fn {_composed(f'{base}_ended')}(&self) -> bool {{",
			*[line.replace("break;", "return true;", 1) if index == plain.index(
				"\t\t\t\tbreak;") else line.replace("break;", "return false;")
			  for index, line in enumerate(plain)],
			"\t\t\tat += size;",
			"\t\t\tn  += 1;",
			"\t\t}",
			"\t\tlet _ = n;",
			"\t\tfalse",
			"\t}",
		] if must_be_terminated(placement) else []

		return [
			*ended,
			"",
			f"\t/// `{placement.path}` is a run of `{placement.type_name}`,"
			f" ending where",
			f"\t/// {' or '.join(render_delimiter(one) for one in delims)} stands in for one. Walked, not"
			" indexed: a view",
			"\t/// borrows the caller's slice and nothing here allocates, so",
			"\t/// there is nowhere to keep a table of offsets.",
			f"\tpub fn {_composed(f'{base}_count')}(&self) -> usize {{",
			*walk,
			"\t\t\tat += size;",
			"\t\t\tn  += 1;",
			"\t\t}",
			"\t\tn",
			"\t}",
			"",
			*(record_body := [
				f"\tpub fn {_ident(base)}(&self, index: usize) -> Result<{inner}<'_>> {{",
				*walk,
				"\t\t\tif n == index {",
				f"\t\t\t\treturn Ok({inner} {{ bytes: &self.bytes[at..at + size]{self._child_fields(struct, placement, index='n')} }});",
				"\t\t\t}",
				"\t\t\tat += size;",
				"\t\t\tn  += 1;",
				"\t\t}",
				"\t\tErr(Error::Bounds)",
				"\t}",
			]),
			*self._cursor_of(_composed(f"{base}_next"), inner, record_body),
			"",
			"\t/// Every element plus the terminator: where the next member",
			"\t/// starts. Where the run ran out of buffer there is none to add.",
			*spans,
			*self._marked_copy(struct, spans),
			"",
			*( [
				f"\tpub fn {_composed(f'{base}_span')}(&self) -> usize {{",
				f"\t\tself.{_composed(f'{base}_span_from')}({start})",
				"\t}",
			] if not deep else [
				# The element names itself, so the walk descends and the
				# depth travels with it (26.428). Four entry points, as the
				# other two run emitters already have: the `_at` forms carry
				# the counter and the plain ones start it at zero.
				f"\tpub fn {_composed(f'{base}_span_from')}(&self, start: usize)"
				" -> usize {",
				f"\t\tself.{_composed(f'{base}_span_from_at')}(start, 0)",
				"\t}",
				"",
				f"\tpub fn {_composed(f'{base}_span_at')}(&self, depth: usize)"
				" -> usize {",
				f"\t\tself.{_composed(f'{base}_span_from_at')}({start}, depth)",
				"\t}",
				"",
				f"\tpub fn {_composed(f'{base}_span')}(&self) -> usize {{",
				f"\t\tself.{_composed(f'{base}_span_from_at')}({start}, 0)",
				"\t}",
			]),
		]

	def _delimiter_checks(self, struct: ResolvedStruct,
			placement: Placement, for_arm: bool = False) -> list[str]:
		"""The delimiter is there, and a text number's digits are digits.

		Terminated first: for a frame cut short before the digits both are
		wrong, and "this frame stops early" is the more useful answer. The
		other three report it in that order too.
		"""
		# `for_arm`: an ARM's delimited member is not a dotted path this
		# should drop (26.423). The line below means "an element's members
		# are checked under the element's own struct", which is true -- and
		# an arm is not an element. `_arm_validation` asks for the lines and
		# gates them, as it already does for a pinned span and a run.
		if not for_arm and self._dotted(struct, placement):
			return []		# checked under the element's own struct

		base  = c_name(local_name(struct, placement))
		# `before` asks for nothing here; see `traverse.must_be_terminated`.
		lines = [
			f"\t\tif !self.{_composed(f'{base}_terminated')}() {{",
			"\t\t\treturn Err(Error::Constraint);",
			"\t\t}",
		] if must_be_terminated(placement) else []
		# The encoding, over the span the scan found. See the C backend for
		# why it lives here rather than with the fixed-width check, which
		# needs a static offset and a declared count.
		named = next((attr for attr in placement.attrs
		              if attr.name == "encoding"), None)
		spelling = getattr(named.value, "name", None) if named else None
		if spelling in ("ascii", "utf8", "utf16le", "utf16be"):
			lines.extend([
				f"\t\tif !situ_rt::{spelling}_valid("
				f"{self._value_bytes(placement, base)}) {{",
				"\t\t\treturn Err(Error::Constraint);",
				"\t\t}",
			])
		else:
			lines.extend(self._declared_encoding_checks(
				struct, placement, named,
				self._value_bytes(placement, base)))

		# A TEXT NUMBER on an ARM is checked now, and 26.423's reason for
		# leaving it was real: these read the member's parsed value, and an
		# arm's accessor of that name answers its BYTES, so reusing them
		# would have diverged from C and C++. All four checked NOTHING on a
		# delimited arm, so they agreed, and a partial port is the one
		# outcome worse than the gap.
		#
		# 26.850's clause answers it by parsing the SPAN rather than
		# reusing a parsed accessor, and the arm's own content accessor IS
		# the span -- guarded by the discriminant, which is what makes
		# reading it safe here (26.852).
		if not for_arm:
			lines.extend(self._text_number_checks(struct, placement, base))
		else:
			lines.extend(self._arm_digits(struct, placement, base))
		lines.extend(self._token_checks(placement, base))
		return lines

	def _arm_digits(self, struct: ResolvedStruct, placement: Placement,
			base: str) -> list[str]:
		"""A delimited text number arm's spelling, digits and bounds.

		The spelling first and the digits second, the order every reader
		emits: a field of non-digits that is also padded is a `[minimal]`
		failure before it is a parse failure. The terminator comes before
		both and the caller has asked it.
		"""
		if placement.radix is None:
			return []
		limit = placement.radix_max or 0
		held  = _composed(f"{base}_parsed")
		span  = f"self.{_ident(base)}()"
		# A signed or a scaled one by the member's own parse (26.1836).
		low   = placement.radix_min or 0
		signs = placement.radix_signs
		parse = (f"situ_rt::parse_scaled(_digits, {low}, {limit})"
		         if placement.scaled else
		         f"situ_rt::{_uint_parser(placement)}(_digits,"
		         f" {placement.radix}, {limit})"
		         if placement.scalar is None or not placement.scalar.signed else
		         f"situ_rt::parse_int_signs(_digits, {placement.radix},"
		         f" {low}, {limit}, {signs})" if signs else
		         f"situ_rt::parse_int(_digits, {placement.radix}, {low},"
		         f" {limit})")
		spell = ([f"\t\t// `[minimal]`: one spelling per value.",
		          f"\t\tif let Ok(_digits) = {span} {{",
		          f"\t\t\tif !situ_rt::{_spell(placement)}(_digits,"
		          f" {placement.radix}{_rules(placement)}) {{",
		          "\t\t\t\treturn Err(Error::Constraint);",
		          "\t\t\t}",
		          "\t\t}"]
		         if spelling_check(placement) else [])
		return [
			*spell,
			f"\t\tif let Ok(_digits) = {span} {{",
			f"\t\t\tlet {held} = match {parse} {{",
			f"\t\t\t\tSome({'(value, _)' if placement.scaled else 'value'})"
			" => value,",
			"\t\t\t\tNone => return Err(Error::Constraint),",
			"\t\t\t};",
			*[f"\t{one}" for one in
			  self._attr_checks(struct, placement, held)],
			"\t\t}",
		]

	def _declared_encoding_checks(self, struct: ResolvedStruct,
			placement: Placement, named: "ast.Attr | None",
			span: str) -> list[str]:
		"""`[encoding = from(f)]`: the check the message's own field picks.

		A token set is the mapping (0058): its arms are text keywords with
		names, so the arm names ARE the encodings and the set's own `which`
		selects the branch. `check_encoding_from` refuses a set whose arms
		are not all checkable at the element's width, so the match is total
		and the wildcard is unreachable through a well-formed message.

		`span` is the caller's slice, because the two forms name their bytes
		differently -- a delimited member has a `_raw` accessor over the
		content, a fixed-count one a slice of the declared width -- and
		nothing else about the check differs. Taking it as an argument is
		what gave the fixed-count form a check at all.
		"""
		from situc.wellformed import _encoding_source

		source = _encoding_source(named) if named else None
		if source is None:
			return []

		held_by = encoding_source(self.resolved.structs, struct, source)
		if held_by is None:
			return []
		decl = self.tokens.get(held_by.type_name or "")
		if decl is None:
			return []

		picked = (f"{_module(decl.name)}::which("
		          f"{self._value_bytes(held_by, source)})")
		lines = [
			f"\t\t// `{source}` says which check this is (0058).",
			f"\t\tmatch {picked} {{",
		]
		for arm in self.resolved.layout.env.token_sets[decl.name]:
			lines.extend([
				f"\t\t\t{_module(decl.name)}::{arm.upper()} => {{",
				f"\t\t\t\tif !situ_rt::{arm}_valid({span}) {{",
				"\t\t\t\t\treturn Err(Error::Constraint);",
				"\t\t\t\t}",
				"\t\t\t}",
			])
		lines.extend([
			"\t\t\t// Unreachable through a well-formed message: the set's",
			"\t\t\t// own membership check refuses an unknown arm.",
			"\t\t\t_ => {}",
			"\t\t}",
		])
		return lines

	def _chars_check(self, struct: ResolvedStruct, placement: Placement,
			span: str | None = None) -> list[str]:
		"""`[chars = "..."]`: every byte of the run is in the class (26.1099),
		against the table `situc.chars` computes, through the run's own
		accessor. A nested struct's member is that struct's to check."""
		from situc import chars

		held = chars.of(placement.attrs)
		if held is None:
			return []
		arm = arm_of(struct, placement) is not None
		if not arm and self._dotted(struct, placement):
			return []
		name  = _ident(c_name(local_name(struct, placement)))
		table = chars.table(held)
		rows  = [", ".join(f"0x{one:02X}" for one in table[at:at + 8])
		         for at in range(0, len(table), 8)]
		shown = chars.canonical(held)
		# A block of its own, so two classes in one `validate` do not
		# declare one constant twice.
		return [
			f'\t\t// {placement.path} [chars = "{shown}"]',
			"\t\t{",
			"\t\t\tconst CHARS_TABLE: [u8; 32] = [",
			*(f"\t\t\t\t{row}," for row in rows),
			"\t\t\t];",
			# An arm's accessor is `Err(Version)` where another arm is
			# selected, which is nothing to check (26.1105).
			*([f"\t\t\tlet chars_run: &[u8] = match self.{name}() {{",
			   "\t\t\t\tOk(run) => run,",
			   "\t\t\t\tErr(Error::Version) => &[],",
			   "\t\t\t\tErr(other) => return Err(other),",
			   "\t\t\t};"] if arm else
			  [f"\t\t\tlet chars_run: &[u8] = {span or f'self.{name}()'};"]),
			"\t\t\tif chars_run.iter()"
			".any(|&b| (CHARS_TABLE[usize::from(b >> 3)] >> (b & 7)) & 1 == 0) {",
			"\t\t\t\treturn Err(Error::Constraint);",
			"\t\t\t}",
			"\t\t}",
		]

	def _matches_check(self, struct: ResolvedStruct,
			placement: Placement,
			chosen: "tuple[str, object] | None" = None,
			span: str | None = None) -> list[str]:
		"""`[matches = g]`: the run is a word of the grammar (26.1473),
		through the DFA table `situc.grammar` builds and the run's own
		accessor; an arm's only where it is selected."""
		from situc import grammar

		held = chosen if chosen is not None else \
			grammar.of(placement.attrs, self.resolved.layout.env.grammars)
		if held is None:
			return []
		arm = arm_of(struct, placement) is not None
		if not arm and self._dotted(struct, placement):
			return []
		gname, dfa = held
		assert isinstance(dfa, grammar.Flat)
		name = _ident(c_name(local_name(struct, placement)))
		kind = "u8" if dfa.states <= 256 else "u16"

		def rows(values: "tuple[int, ...] | bytes") -> list[str]:
			return [f"\t\t\t\t{', '.join(str(one) for one in values[at:at + 16])},"
			        for at in range(0, len(values), 16)]

		walk = [
			"\t\t\tlet mut matches_state: usize = 0;",
			"\t\t\tfor &b in matches_run {",
			"\t\t\t\tmatches_state = usize::from(MATCHES_TABLE[matches_state"
			f" * {dfa.class_count}",
			"\t\t\t\t\t+ usize::from(MATCHES_CLASSES[usize::from(b)])]);",
			*([] if dfa.dead < 0 else [
				f"\t\t\t\tif matches_state == {dfa.dead} {{",
				"\t\t\t\t\treturn Err(Error::Constraint);",
				"\t\t\t\t}"]),
			"\t\t\t}",
			"\t\t\tif (MATCHES_ACCEPTING[matches_state >> 3]"
			" >> (matches_state & 7)) & 1 == 0 {",
			"\t\t\t\treturn Err(Error::Constraint);",
			"\t\t\t}",
		]
		# Another arm selected is nothing to check (26.1105).
		reach = ([f"\t\t\tif let Ok(matches_run) = match self.{name}() {{",
		          "\t\t\t\tErr(Error::Version) => Err(()),",
		          "\t\t\t\tErr(other) => return Err(other),",
		          "\t\t\t\tOk(run) => Ok(run),",
		          "\t\t\t} {",
		          *["\t" + line for line in walk],
		          "\t\t\t}"] if arm else
		         ["\t\t\tlet matches_run: &[u8] = "
		          f"{span or f'self.{name}()'};", *walk])
		return [
			f"\t\t// {placement.path} [matches = {gname}]",
			"\t\t{",
			"\t\t\tconst MATCHES_CLASSES: [u8; 256] = [",
			*rows(dfa.classes),
			"\t\t\t];",
			f"\t\t\tconst MATCHES_TABLE: [{kind}; {len(dfa.table)}] = [",
			*rows(dfa.table),
			"\t\t\t];",
			f"\t\t\tconst MATCHES_ACCEPTING: [u8; {len(dfa.accepting)}] = [",
			*rows(dfa.accepting),
			"\t\t\t];",
			*reach,
			"\t\t}",
		]

	def _sized_token_check(self, struct: ResolvedStruct,
			placement: Placement, span: str | None = None) -> list[str]:
		"""A SIZED token member holds one of its arms (0070): the span its
		length says, compared as a delimited one's is. C's carries it."""
		if placement.type_name not in self.tokens or placement.delimiters \
				or self._dotted(struct, placement):
			return []
		decl = self.tokens[placement.type_name]
		if decl.effective_default is not ast.EnumDefault.ERROR:
			return []
		run = span or f"self.{_ident(c_name(placement.name))}()"
		return [
			f"\t\tif {_module(decl.name)}::which({run})"
			f" == {_module(decl.name)}::UNKNOWN {{",
			"\t\t\treturn Err(Error::Constraint);",
			"\t\t}",
		]

	def _value_bytes(self, placement: Placement, base: str) -> str:
		"""A delimited member's bytes less what `[trim]` removes, ungated:
		what a check reads (26.1836)."""
		raw = f"self.{_composed(f'{base}_raw')}()"
		return (f"situ_rt::trim({raw}, {self._trim_set(placement)})"
		        if placement.trimmed else raw)

	def _token_checks(self, placement: Placement, base: str) -> list[str]:
		"""A delimited member typed by a token set holds one of its arms.

		Only where the set says `default = error`; `pass` means the protocol
		has an extension point, and an unknown spelling is a message this
		reader does not understand rather than a malformed one (0055).
		"""
		decl = self.tokens.get(placement.type_name or "")
		if decl is None or decl.effective_default is not ast.EnumDefault.ERROR:
			return []

		return [
			f"\t\tif {_module(decl.name)}::which("
			f"{self._value_bytes(placement, base)})"
			f" == {_module(decl.name)}::UNKNOWN {{",
			"\t\t\treturn Err(Error::Constraint);",
			"\t\t}",
		]

	def _text_number_checks(self, struct: ResolvedStruct,
			placement: Placement, base: str) -> list[str]:
		"""A text number's spelling and its digits, in that order.

		One derivation for both forms. The delimited one has had this since
		text numbers arrived; the fixed-width one had nothing, because
		`classify_check` read its digit count as an array -- cpio's fourteen,
		checked by no backend.

		`base` is what the byte accessors are named from, and differs between
		the two forms: a delimited member's digits come from `_raw`, a
		fixed-width one's from `_digits`.
		"""
		if placement.radix is None:
			return []

		lines: list[str] = []
		digits = (f"self.{_composed(f'{base}_raw')}()"
		          if placement.delimiters
		          else f"self.{_composed(f'{base}_digits')}()")

		if spelling_check(placement):
			value = (f"situ_rt::trim({digits}, {self._trim_set(placement)})"
			         if placement.trimmed
			         else digits)
			lines.extend([
				f"\t\tif !situ_rt::{_spell(placement)}({value}, {placement.radix}{_rules(placement)}) {{",
				"\t\t\treturn Err(Error::Constraint);",
				"\t\t}",
			])

		# Reading it is the check. `?` rather than a match, because the
		# error is already the right one and `Result` cannot be dropped.
		lines.append(f"\t\tself.{_ident(local_name(struct, placement))}()?;")

		# And whatever the schema declared about the number. The delimited
		# branch `continue`s before the scalar path that emits those, so a
		# delimited text number's `[min]` and `[max]` reached no backend.
		if placement.delimiters:
			lines.extend(self._attr_checks(
				struct, placement,
				f"self.{_composed(local_name(struct, placement))}_value()"))
		return lines

	def _element_guard(self, struct: ResolvedStruct,
			expr: "ast.Expr") -> list[str] | None:
		"""Refuse a message whose run is too short for the element a bound names.

		`[max = n[0].f]` reads element zero, and a run of no elements has no
		element zero -- the bytes at that offset belong to whatever follows.
		Reading them would compare against a number nobody wrote, which is
		the failure situ refuses rather than the kind it cannot prevent, so
		the message is malformed and `validate` says so.

		Emitted beside the comparison rather than inside it because the two
		say different things: one is "this run is too short to describe",
		the other "this value is out of range".
		"""
		from situc.invariant import element_target

		target = element_target(struct, expr)
		if target is None:
			return None
		run, index, _member = target
		count = self._count_expression(struct, run)
		if count is None:
			return None
		return self._element_guard_lines(run, index, count)

	def _element_guard_lines(self, run: Placement, index: int,
			count: str) -> list[str]:
		return [
			f"\t\t// {run.path}[{index}] has to be present to bound against.",
			f"\t\tif ({count}) <= {index} {{",
			"\t\t\treturn Err(Error::Constraint);",
			"\t\t}",
		]

	def _attr_checks(self, struct: ResolvedStruct, placement: Placement,
			read: str) -> list[str]:
		"""`[must_eq]`, `[min]` and `[max]`, against whatever reads the value.

		Both routes into a constrained member need these; only `read`
		differs -- a raw load, an infallible `_value`, a bound local.
		"""
		from situc.diagnostics import SituError
		from situc.invariant import bound as bound_expression
		from situc.invariant import bound_refusal, bound_widening

		lines: list[str] = []
		for attr in placement.attrs:
			if attr.name not in ("must_eq", "max", "min") or attr.value is None:
				continue
			operator = {"must_eq": "!=", "max": ">", "min": "<"}[attr.name]
			# A bound the member's own type already guarantees generates a
			# comparison nothing can make true. C's compiler proves it and
			# refuses the build under this project's flags; the other three
			# emit it in silence. Omitted in all four, because a check that
			# cannot fire is worse than none wherever it sits, and because
			# omitting it in one would renumber that backend's check ids
			# against the other three (0061).
			try:
				folded = evaluate(attr.value, self.resolved.layout.env)
			except SituError:
				folded = None
			if folded is not None \
					and bound_cannot_fail(placement, attr.name, folded):
				continue

			try:
				expected = str(evaluate(attr.value, self.resolved.layout.env))
				read_as  = read
			except SituError as why:
				# A bound naming a sibling is checked against a message that
				# is in front of you, so the value is there to read.
				rendered = bound_expression(struct, attr.value,
				                            _SignedTerms(self))
				if rendered is None:
					raise bound_refusal(struct, attr.value, why) from why
				too_wide = bound_widening(
					struct, placement, attr.value,
					self.resolved.layout.env.enums.get(placement.type_name, {}))
				if too_wide is not None:
					raise too_wide from why
				expected = f"({rendered})"
				read_as  = f"({read} as i64)"
			if traverse.is_float(placement):
				assert placement.scalar is not None
				read_as  = (f"f64::from({read})" if placement.scalar.bits == 32
				            else read)
				expected = (f"{expected}.0" if folded is not None
				            else f"{expected} as f64")

			guard = self._element_guard(struct, attr.value)
			if guard is not None:
				lines.extend(guard)

			lines.extend([
				f"\t\tif {read_as} {operator} {expected} {{",
				"\t\t\treturn Err(Error::Constraint);",
				"\t\t}",
			])
		return lines

	def _required(self, struct: ResolvedStruct) -> list[str]:
		"""Framing: is a whole message here, and if not how many bytes? (20.3)

		Returns `Framing` rather than `Result<usize>`, because both arms carry
		a number and they mean different things -- one is the length, the
		other a lower bound on it. A `Result` would have to drop one or
		smuggle it through the error.

		An associated function over a slice: framing is asked before there is
		a struct to ask. The length expressions read through `self`, so it
		builds one over the prefix, which is a slice and costs nothing.
		"""
		if struct.layout.register is not None:
			return []

		name = _pascal(struct.name)
		head = [
			"",
			"\t/// How many bytes a whole one needs, given `data` of them.",
			"\t///",
			"\t/// `Complete(n)` when one is present and `n` bytes long;",
			"\t/// `Need(n)` when not, with `n` a lower bound on the total.",
			# The arguments too, where the struct takes any (0050): how far
			# a message reaches can follow one, and a framer that could not
			# be told would answer about a different message. Same order
			# and spelling as `new`, so a caller holding both hands them on
			# rather than remembering two shapes.
			f"\tpub fn required(data: &[u8]"
			f"{self._argument_signature(struct)}) -> situ_rt::Framing {{",
			"\t\tlet have = data.len();",
		]

		by_version = version_steps(struct)
		if by_version is not None and not (struct.layout.is_fixed_size
		                                   and struct.layout.is_byte_sized):
		# A struct whose length is its VERSION's (19.4, 26.766): the members
		# every version carries, then each `[since]` step the message's own
		# version reaches. It answered the newest version's length for every
		# message, as C's did, so a stream of older messages was framed
		# with the start of the next. Read through the same view as the
		# rest, the version field being among the members every version
		# carries and so inside `base`.
			field, base, after = by_version
			body = [f"\t\tif have < {version_readable_from(field)} {{",
			        f"\t\t\treturn situ_rt::Framing::Need({base});", "\t\t}",
			        f"\t\tlet probe = {_pascal(struct.name)} {{ bytes: data"
			        f"{self._argument_fields(struct)} }};",
			        f"\t\tlet version = probe.{_ident(c_name(field.name))}()"
			        " as u64;", f"\t\tlet mut at = {base};"]
			if field.parameter:
				body = [f"\t\tlet version = {self._argument_ident(field)}"
				        " as u64;", f"\t\tlet mut at = {base};"]
			for since, end in after:
				body.extend([f"\t\tif version >= {since} {{",
				             f"\t\t\tat = {end};", "\t\t}"])
			return [*head, *body, "\t\tif have < at {",
			        "\t\t\treturn situ_rt::Framing::Need(at);", "\t\t}",
			        "\t\tsitu_rt::Framing::Complete(at)", "\t}"]

		if struct.layout.is_fixed_size and struct.layout.is_byte_sized:
			# A fixed struct's length takes nothing from its arguments, so
			# the signature's are unused -- an error under `-D warnings`,
			# first met by a TIFF directory entry handed its byte order
			# (26.968).
			return [*head,
			        *(f"\t\tlet _ = {self._argument_ident(one)};"
			          for one in self._arguments(struct)),
			        *(["\t\tlet _ = have;"] if struct.layout.size_bytes == 0 else [
			            "\t\tif have < Self::SIZE {",
			            "\t\t\treturn situ_rt::Framing::Need(Self::SIZE);",
			            "\t\t}"]),
			        "\t\tsitu_rt::Framing::Complete(Self::SIZE)",
			        "\t}"]

		# `frameable` IS THE AUTHORITY, as C's `_required` says at length
		# (26.729): this function's own conditions matched it over the
		# corpus until 26.745 gave it a case they lack -- a run or a count
		# that reads `remaining`, which ends where the FRAME does and so
		# cannot be found in a prefix -- and three backends went on framing
		# `edges.hops` four bytes short while C declined it.
		if not frameable(self.resolved.structs, struct):
			return self._unframeable(struct)

		parts = extent_parts(self.resolved.structs, struct)
		if parts is None:
			return self._unframeable(struct)

		constant, variable = parts
		if constant == 0 and not variable:
			return self._unframeable(struct,
			        "a complete one can be zero bytes, so every buffer already"
			        " holds one")

		steps: list[str] = []
		floor = peek_floor(struct)
		if floor:
			steps.extend(["", f"\t\tif have < {floor} {{",
			              f"\t\t\treturn situ_rt::Framing::Need({floor});",
			              "\t\t}"])
		# WHERE EACH MEMBER SITS, derived rather than asked for (26.684).
		# The C emitter's `_required` carries the reasoning and the proof.
		gaps = framing_gaps(self.resolved.structs, struct)
		cursor = "pos" if gaps is not None else None
		# Every variable member's floor is owed from the start and taken
		# back as the member is reached: C's `_required` says why (26.952).
		floors = [traverse.nested_floor(self.resolved.structs, one)
		          for one in variable]
		# Where each member's steps start, and the versioned one among them:
		# a `[since]` member no scalar is framed as the member it was
		# written as, where the version has it (26.1792).
		starts: list[int] = []
		arms = [traverse.carried_arm(struct, one) for one in variable]
		fixed: dict[int, int] = {}
		for index, placement in enumerate(variable):
			starts.append(len(steps))
			placement = traverse.as_a_member(struct, arms[index] or placement)
			# Owed from the start, once the version says it is there.
			arm = arms[index]
			if arm is not None and placement.is_fixed_size:
				assert arm.since is not None
				held = placement.size_bits // BITS_PER_BYTE
				fixed[arm.since] = fixed.get(arm.since, 0) + held
				if cursor and index + 1 < len(variable):
					steps.append(f"\t\t{cursor} = situ_rt::need({cursor}, {held});")
				steps.extend(self._gap_step(cursor, gaps, index))
				continue
			if placement.kind == "indexed":
				return self._unframeable(struct, "an `indexed` region reaches"
				        " wherever its furthest element ends, which its offset"
				        " table does not say")
			# A counted run of variable-size elements is framed the same
			# way, and was not -- see `_framing_walk` (26.557).
			# A PAD READS NOTHING, so none of the branches below applies
			# to it: no bytes have to have arrived to know how long it is,
			# and the length is the padding from its own base (0043). This
			# backend had no branch for one at all, so a `pad_to` member
			# fell through to a length expression -- which answers an array
			# count a pad has not got -- and the struct was declined. That
			# is 26.692's "three backends short of a construct", and
			# `padded.situ`'s `pickle_string` and `byte_run` were the two
			# structs C framed and nobody else did (26.731).
			#
			# THE ALIGNMENT IS TAKEN AT THE PAD'S OWN BASE, not at `at`.
			# `at` is a running TOTAL whose constant includes every fixed
			# member, the ones AFTER this pad included, so aligning `at` for
			# `u16 used; u8 data[used]; pad_to(4); u16 trailer;` aligns
			# `2 + n + 2` and answers 4 where the truth is 6.
			#
			# AND IT IS NOT CLAMPED. The accessors' `align_up` caps its
			# result at the view because an accessor asks which bytes are in
			# the frame; this asks how many a whole one needs. C emitted the
			# clamped form for eleven months under a comment forbidding it,
			# and a struct ending in a pad was reported COMPLETE three bytes
			# short -- the one-sided safety property (26.730). So this ports
			# the form that record left, not the one that stood there.
			pad = pad_alignment(placement)
			if pad is not None:
				if cursor is None:
					# C falls back to a static base expression here. This
					# backend has none, and no schema in the tree reaches
					# it -- `framing_gaps` gives a cursor for both pad
					# structs. Declining is the honest answer rather than
					# a base guessed at, and it is what this backend did
					# for every pad until now.
					return self._unframeable(struct, "a pad whose base this"
					        " backend cannot name")
				ahead = cursor if index + 1 < len(variable) else None
				steps.extend([
					"",
					f"\t\t// {placement.path}: a pad reads nothing. Its",
					f"\t\t// length is the bytes from its own base to the next",
					f"\t\t// multiple of {pad}, and `at` is a total rather than",
					"\t\t// an offset (0043).",
					"\t\t{",
					f"\t\t\tlet len = situ_rt::pad_to({cursor}, {pad});",
					"",
					"\t\t\tat = situ_rt::need(at, len);",
					*([f"\t\t\t{ahead} = situ_rt::need({ahead}, len);"]
					  if ahead else []),
					"\t\t}",
				])
				steps.extend(self._gap_step(cursor, gaps, index))
				continue

			# THE GUARD GOES BEFORE THE RUN BRANCH, WHICH IS WHERE THE C
			# EMITTER HAS ALWAYS HAD IT (26.723). A counted run reads its
			# count from a STATIC OFFSET, and the branch below `continue`s,
			# so with the guard further down the count was read out of a
			# buffer too short to hold it: bbq-predictor reported
			# `stations_body::required(p, 5, need)` reading `p[8]` through
			# `ids_count()` under ASan on 2026-10-28, and a 12-line schema
			# in this tree reproduces it.
			#
			# Until 26.693 the `have < SIZE_MIN` floor stood at the top of
			# this function and hid it. That floor was unsound as a claim
			# about the message, which is why it went, and sound as a bounds
			# guard, which is what went with it. This is the second half
			# back -- as the STRUCTURAL minimum the cursor already carries,
			# which is the form 26.693's own record said it would have to
			# take.
			# A length is read as soon as the bytes it names have
			# arrived, not once everything before the member has: the
			# copyright holder's answer to 26.693 (26.946). A counted run
			# reads its count early too, and its walk credits each
			# element not yet here with its floor; a run that ends where
			# the bytes say keeps the old guard.
			early = traverse.length_readable_from(
				struct, placement, self.structs,
				counted=traverse.counts_records(self.resolved.structs,
				                                placement),
				constants=self.resolved.layout.env.named_constants)
			if early is None:
				early = traverse.discriminant_readable_from(
					struct, placement,
					self.resolved.layout.env.named_constants)
			ready = (f"{early}" if early is not None
			         and not is_run(placement, self.structs)
			         else cursor or "at")
			# A cursor still at zero makes `have < pos` dead (26.1074);
			# the C emitter carries the reasoning.
			known = ("0" if cursor is not None and gaps
			         and index == 0 and gaps[0] == 0 else None)
			if ready == cursor and known is not None:
				ready = known
			# And before a nested struct's bytes arrive, its own floor
			# is owed already: it needs no reading (26.946). `at` holds it
			# from the start, and gives it back here (26.952).
			floor = floors[index]
			steps.extend([
				"",
				f"\t\t// {placement.path}: reading its length means reading",
				"\t\t// bytes that have to be here first.",
				*([f"\t\tif have < {ready} {{",
				   "\t\t\treturn situ_rt::Framing::Need(at);",
				   "\t\t}"] if ready != "0" else []),
				*([f"\t\tif at < u32::MAX as usize {{",
				   f"\t\t\tat -= {floor}; // its own length goes in below",
				   "\t\t}"] if floor else []),
			])
			if (is_run(placement, self.structs)
					or is_counted_run(self.resolved.structs, placement)):
				walk = self._framing_walk(
					struct, placement, cursor,
					cursor if index + 1 < len(variable) else None)
				if walk is None:
					return self._unframeable(struct, "a run whose element"
					        " cannot be framed cannot be framed either")
				steps.extend(walk)
				# The walk advanced both itself, element by element.
				steps.extend(self._gap_step(cursor, gaps, index))
				continue

			# A SINGLE VARINT whose bytes have not all arrived. Its
			# `_len` answers ZERO for one it cannot read -- the
			# lax-reader convention, right for the offset chain and
			# wrong here -- so `required` added nothing for the member
			# and reported a complete message (26.685). One byte more
			# than has arrived, as the delimiter branch answers. A run
			# of them is its own case, `_span_min`.
			if placement.varint is not None \
					and not is_varint_run(placement):
				width = _composed(c_name(local_name(struct, placement))
				               + "_len")
				steps.extend([
					f"\t\tif probe.{width}() == 0 {{",
					f"\t\t\t// {placement.path}: mid-varint, so one more",
					"\t\t\t// byte and ask again.",
					"\t\t\t// ... and never below the total the walk has",
					"\t\t\t// already accounted: the two are different",
					"\t\t\t// quantities and neither bounds the other",
					"\t\t\t// (26.726).",
					*self._partial_need(cursor, "situ_rt::need(have, 1)"),
					"\t\t}",
				])

			# `leaf_bounded=False`, the only caller that asks: this
			# reports a byte count to a caller rather than placing a
			# member, so it saturates at the type's maximum. Bounded, a
			# `u32` length of 0xFFFFFFFF answered 0x80000004 -- two
			# gigabytes, which a caller can satisfy and would then be
			# handed a body truncated from the four declared (26.651).
			length = self._length_expression(struct, placement,
			                                 leaf_bounded=False)
			if length is None:
				return self._unframeable(struct)

			if placement.delimiters:
				steps.extend(self._awaited(struct, placement, cursor))
			# The cursor is advanced only where a LATER variable member
			# reads it: the last one's store is dead, and Rust's
			# `-D warnings` refuses a dead store outright.
			ahead = cursor if index + 1 < len(variable) else None
			handed = (self._nested_framing(struct, placement, cursor,
			                               ahead, ready, known)
			          or self._variant_framing(struct, placement, cursor,
			                                   ahead, ready, known))
			if handed is not None:
				steps.extend(handed)
				steps.extend(self._gap_step(cursor, gaps, index))
				continue

			rendered = self._unparen(length).replace("self.", "probe.")
			if cursor is None:
				steps.append(f"\t\tat = situ_rt::need(at, {rendered});")
			else:
				steps.extend([
					f"\t\tlet len_ = {rendered};",
					"\t\tat = situ_rt::need(at, len_);",
					*([f"\t\t{ahead} = situ_rt::need({ahead}, len_);"]
					  if ahead else []),
				])
			steps.extend(self._gap_step(cursor, gaps, index))

		starts.append(len(steps))
		brought = traverse.brought_at_once(
			struct, versioned_tail(self.resolved.structs, struct), fixed)
		for index in reversed(range(len(variable))):
			arm = arms[index]
			own = steps[starts[index]:starts[index + 1]]
			gap = self._gap_step(cursor, gaps, index)
			if arm is not None and own != gap:
				steps[starts[index]:starts[index + 1]] = self._framed_from(
					struct, arm, own, gap,
					not brought and not any(arms[:index]))

		# THE `[since]` TAIL, which the message's version decides and `at`
		# is opened without (26.768): read once the version has arrived.
		if brought is not None:
			constant -= brought[1]
			ends = version_readable_from(brought[0])
			first = starts[0] if any(arms) else len(steps)
			steps[first:first] = [
				"",
				f"\t\t// The members `{struct.name}`'s version adds (19.4).",
				*([f"\t\tif have < {'at' if ends is None else ends} {{",
				   "\t\t\treturn situ_rt::Framing::Need(at);",
				   "\t\t}"] if ends != 0 else []),
				f"\t\tat = situ_rt::need(at, "
				f"{self._version_tail(brought, 'probe')});",
			]

		return self._bounded_framing(struct, [
			*head,
			# `mut` only where something adds to it. A schema whose only
			# variable member is a versioned one resolves entirely to
			# constants, and `unused_mut` is an error under `-D warnings`.
			f"\t\tlet {'mut ' if steps else ''}at = {constant + sum(floors)};",
			# `mut` on the same terms as `at`'s, and declared only where
			# something reads it: `unused_mut`, `unused_variables` and
			# `unused_assignments` are all errors under `-D warnings`,
			# which is why this backend is the one that finds every dead
			# store the other three accept in silence.
			*([f"\t\tlet {'mut ' if cursor and any(f'{cursor} =' in line for line in steps) else ''}{cursor} = {gaps[0]}usize;"]
			  if cursor and gaps
			  and uses_local(steps, cursor) else []),
			"",
			# No floor from `SIZE_MIN`: see the C backend's note at the
			# same site. It is derived from the declared constraints and
			# this function is handed unvalidated bytes, so the two
			# disagree for a message that violates a `[min]` and the walk
			# is the only number computed from what arrived (26.693).
			"",
			*([
				"\t\t// A struct over what has arrived, so every length below",
				"\t\t// reads through the same bounds the accessors do.",
				f"\t\tlet probe = {name} {{ bytes: data"
				f"{self._argument_fields(struct)} }};",
			] if any("probe." in line for line in steps) else []),
			*steps,
			# Read once at the end: since 26.946 a guard may stand on where a
			# length's fields end rather than on the cursor, so the cursor's
			# last advance can go unread, and `unused_assignments` is an
			# error under `-D warnings` (arp's four address runs).
			*([f"\t\tlet _ = {cursor};"]
			  if cursor and gaps
			  and any(f"{cursor} =" in line for line in steps) else []),
			"",
			"\t\tif have < at {",
			"\t\t\treturn situ_rt::Framing::Need(at);",
			"\t\t}",
			"\t\tsitu_rt::Framing::Complete(at)",
			"\t}",
		])

	def _framed_from(self, struct: ResolvedStruct, arm: Placement,
			steps: list[str], gap: list[str], first: bool) -> list[str]:
		"""One member's framing, asked of a message whose version has it.

		The version is read once its own bytes are here and no sooner, and
		`first` is the member that asks; until then `at` is the lower bound.
		The fixed bytes after the member are its neighbour's, so stepping
		over them stays outside.
		"""
		field = next(held for held in struct.layout.placements
		             if held.path == f"{struct.name}.{arm.version_field}")
		ends  = 0 if field.parameter \
			else traverse.version_readable_from(field)
		first = first and not field.parameter		# known from the start
		body  = steps[:-len(gap)] if gap and steps[-len(gap):] == gap else steps
		body  = body[1:] if body[:1] == [""] else body
		version = self._rule_text(struct, field.name).replace(
			"self.", "probe.")
		return [
			*(["",
			   f"\t\t// The version decides whether `{arm.path.rsplit('.', 1)[0]}`"
			   " is there (19.4).",
			   f"\t\tif have < {ends} {{",
			   "\t\t\treturn situ_rt::Framing::Need(at);",
			   "\t\t}"] if first else [""]),
			f"\t\tif {version} >= {arm.since} {{",
			*[f"\t{line}" if line else line for line in body],
			"\t\t}",
			*gap,
		]

	def _bounded_framing(self, struct: ResolvedStruct,
			lines: list[str]) -> list[str]:
		"""`required` carrying the depth, for a recursive struct (26.1174).

		C's `_required_at`: each level of the cycle is a call, so a hostile
		message nested a frame per byte until the stack ran out, where
		`validate` refuses it at the format's bound. `required_at` takes the
		depth and answers `Refused` past the bound; `required` starts it at
		zero.
		"""
		if not is_recursive(self.resolved.structs, struct.name):
			return lines
		declared = declared_depth(self.schema, struct.name)
		limit    = depth_limit(self.schema, struct.name)
		refused  = "Depth" if limit < declared else "Constraint"
		signed   = (f"\tpub fn required(data: &[u8]"
		            f"{self._argument_signature(struct)}) -> situ_rt::Framing {{")
		have     = "\t\tlet have = data.len();"
		if lines.count(signed) != 1 or lines.count(have) != 1:
			return lines
		out: list[str] = []
		for line in lines:
			if line == signed:
				out.append(f"\tpub fn required_at(data: &[u8]"
				           f"{self._argument_signature(struct)}, depth: usize)"
				           " -> situ_rt::Framing {")
			elif line == have:
				out.extend([
					line,
					f"\t\t// `{struct.name}` nests at most {min(declared, limit)}"
					" deep and each level is",
					"\t\t// a call: past the bound the message is refused,"
					" which no",
					"\t\t// further byte can change, and the stack stays"
					" bounded (20.1).",
					f"\t\tif depth > {min(declared, limit)} {{",
					f"\t\t\treturn situ_rt::Framing::Refused(Error::{refused});",
					"\t\t}",
				])
			else:
				out.append(line)
		return [
			*out,
			"",
			"\t/// As `required_at`, from the top: `Refused` where the message",
			"\t/// nests past its bound.",
			signed,
			f"\t\tSelf::required_at(data{self._argument_fields(struct)}, 0)",
			"\t}",
		]

	def _framed_call(self, struct: ResolvedStruct,
			inner: ResolvedStruct) -> str:
		"""The `required` a framing step calls: C's `_framed_call`, through
		the same `descends` (26.1174)."""
		if is_recursive(self.resolved.structs, struct.name) \
				and carries_framing_depth(self.resolved.structs, inner) \
				and descends(self.resolved.structs, struct, inner.name):
			return f"{_pascal(inner.name)}::required_at"
		return f"{_pascal(inner.name)}::required"

	def _deeper(self, struct: ResolvedStruct, inner: ResolvedStruct) -> str:
		"""The depth `_framed_call`'s `required_at` is handed."""
		return (", depth + 1" if self._framed_call(struct, inner)
		        .endswith("::required_at") else "")

	def _frames_itself(self, struct: ResolvedStruct) -> bool:
		"""Whether `required` is emitted for this struct at all."""
		if struct.name in self._in_required:
			# Re-entered from its own arm: yes, because a recursive
			# `required` exists and is bounded by `[depth]`, which is
			# what makes the arm describable. The outer call renders it.
			return True
		self._in_required.add(struct.name)
		try:
			rendered = self._required(struct)
		finally:
			self._in_required.discard(struct.name)
		return any("pub fn required(" in line for line in rendered)

	def _nested_framing(self, struct: ResolvedStruct,
			placement: Placement,
			cursor: str | None,
			ahead: str | None = None,
			checked: str | None = None,
			known: str | None = None) -> list[str] | None:
		"""Framing a nested struct: through its own `required` (26.684).

		The C emitter's `_nested_framing` carries the reasoning. `ahead`
		is the cursor again, or None where nothing after this member
		reads it -- a dead store, which `-D warnings` refuses.
		"""
		if cursor is None:
			return None
		name = placement.type_name
		if name is None or name not in self.resolved.structs:
			return None
		# ONE nested struct, asked in `traverse` because the same four
		# conditions stood in four emitters and all four were missing the
		# fifth: an array of FIXED-SIZE structs is neither a run that ends
		# where the bytes decide nor a counted run of variable elements,
		# so `ent months[count]` was framed as a single `ent` and a
		# message of two entries read as complete after one (26.734).
		if not nests_one_struct(self.resolved.structs, placement):
			return None
		inner = self.resolved.structs[name]
		if not frameable(self.resolved.structs, inner) \
				or not self._frames_itself(inner):
			return None

		return [
			"",
			f"\t\t// {placement.path}: a nested `{inner.name}` frames",
			"\t\t// itself. Its EXTENT shrinks when the bytes run out, so",
			"\t\t// adding that reported a complete message (26.684).",
			*self._framing_guard(placement, cursor, cursor, checked, known),
			f"\t\tlet len_ = match {self._framed_call(struct, inner)}"
			f"(&data[{cursor}..]"
			f"{self._child_args(struct, placement, 'probe')}"
			f"{self._deeper(struct, inner)}) {{",
			"\t\t\tsitu_rt::Framing::Complete(n) => n,",
			"\t\t\tsitu_rt::Framing::Refused(e) => return situ_rt::Framing::Refused(e),",
			"\t\t\tsitu_rt::Framing::Need(n) =>",
			"\t\t\t\treturn situ_rt::Framing::Need("
			"situ_rt::need(at, n)),",
			"\t\t};",
			"\t\tat = situ_rt::need(at, len_);",
			*([f"\t\t{ahead} = situ_rt::need({ahead}, len_);"]
			  if ahead else []),
		]

	@staticmethod
	def _framing_guard(placement: Placement, operand: str, cursor: str,
			checked: str | None, known: str | None) -> list[str]:
		"""`have < operand`, unless it cannot be true or was just asked --
		the C emitter's `_framing_guard` (26.1074)."""
		value = known if operand == cursor and known is not None else operand
		if value == "0" or value == checked:
			return []
		return [f"\t\tif have < {value} {{",
		        "\t\t\treturn situ_rt::Framing::Need(at);",
		        "\t\t}"]

	def _variant_framing(self, struct: ResolvedStruct,
			placement: Placement,
			cursor: str | None,
			ahead: str | None = None,
			checked: str | None = None,
			known: str | None = None) -> list[str] | None:
		"""Framing a variant: through the selected arm's own `required`.

		None unless every arm is accounted for, since a chain handling
		some would report the rest as zero bytes.
		"""
		if cursor is None or not placement.arm_cases \
				or placement.discriminant is None:
			return None
		# A variant that states its size is framed by it, as Python frames
		# it (26.1157): through the arm, `variant d[len]` holding a struct
		# needed the struct's bytes and not `len`, so a 12-byte prefix of
		# a 64024-byte RIFF chunk was whole while `validate` refused it --
		# 26.1157 said C and Rust already did this, true of its run arm
		# only (26.1346).
		if placement.size_expr is not None:
			return None
		pairs = [(arm, member)
		         for arm, member in arm_members(struct, placement)
		         if member is not None]
		if not pairs:
			return None

		# What the arm hands its type travels with the call, as in C's
		# (26.904).
		chosen = traverse.discriminant_readable_from(
			struct, placement, self.resolved.layout.env.named_constants)
		plan: list[tuple[object, str | None, str, str]] = []
		awaited: dict[int, list[str]] = {}
		# A located arm is placed by `at` and holds no bytes of this
		# chain; framed through its own `required`, its size was added to
		# what follows the variant (test_a_located_chain, 26.1182).
		if any(member.located is not None for _arm, member in pairs):
			return None
		for arm, member in pairs:
			inner = self.resolved.structs.get(member.type_name or "")
			if inner is not None \
					and nests_one_struct(self.resolved.structs, member) \
					and frameable(self.resolved.structs, inner) \
					and self._frames_itself(inner):
				plan.append((arm, self._framed_call(struct, inner), "",
				             self._child_args(struct, member, "probe")
				             + self._deeper(struct, inner)))
			elif member.is_fixed_size:
				plan.append((arm, None,
				             str(member.size_bits // BITS_PER_BYTE), ""))
			elif member.delimiters and inner is None:
				# A run to a delimiter, waited for as a member's is (26.2107).
				awaited[id(arm)] = self._awaited(struct, member, cursor)
				plan.append((arm, None, "probe." + _composed(c_name(
					local_name(struct, member)) + "_span") + "()", ""))
			elif (inner is None or a_run_of_fixed_structs(
					self.resolved.structs, member)) and not member.delimiters \
					and not is_run(member, self.resolved.structs) \
					and traverse.sized_arm_readable(
						struct, member, self.resolved.structs, chosen,
						self.resolved.layout.env.named_constants) \
					and (sized := self._length_expression(
						struct, member, leaf_bounded=False)) is not None:
				# An arm the data or the caller sizes -- `u8 bytes[length]`
				# beside struct arms, HTTP/2's unpadded DATA -- as Python
				# frames it (26.1052). Declining it sent the whole variant
				# back to the extent, which shrinks when the bytes run out,
				# and the four answered differently (26.1182). Only where
				# its length reads nothing the guard has not established,
				# as C and C++ require: their reads in `required` are not
				# checked, and the three answer alike.
				plan.append((arm, None,
				             self._unparen(sized).replace("self.", "probe."),
				             ""))
			else:
				return None
		if not awaited and not any(call for _, call, _, _ in plan):
			return None

		disc = self._disc(struct, placement)
		disc = self._unparen(disc).replace("self.", "probe.")
		# Guarded where the discriminant ends rather than where the
		# variant begins: the arm is chosen from it, and an arm with no
		# bytes yet answers its floor (26.946).
		opens = f"{chosen}" if chosen is not None else cursor
		# A peeked discriminant behind a lead has to have arrived, as in
		# C's (`traverse.peeked_at_the_cursor`).
		peeked = (traverse.peeked_at_the_cursor(struct, placement)
		          if chosen is None else None)
		reach  = f"situ_rt::need({cursor}, {peeked})"
		guard  = ([f"\t\tif have < {reach} {{",
		           f"\t\t\treturn situ_rt::Framing::Need({reach}.max(at));",
		           "\t\t}"] if peeked else
		          self._framing_guard(placement, opens, cursor, checked,
		                              known))
		lines = [
			"",
			f"\t\t// {placement.path}: the arm the discriminant selects",
			"\t\t// frames itself -- reported by bbq-predictor against a",
			"\t\t// variant arm, whose extent shrank (26.684).",
			*guard,
			"\t\tlet len_;",
		]
		opened = False
		for case, call, size, handed in plan:
			value = getattr(case, "value", None)
			if value is None:
				head = "\t\t} else {" if opened else "\t\t{"
			else:
				head = (f"\t\t}} else if {disc} == {value} {{"
				        if opened else f"\t\tif {disc} == {value} {{")
			lines.append(head)
			opened = True
			if call is None:
				lines.extend(f"\t{line}" for line in awaited.get(id(case), ()))
				lines.append(f"\t\t\tlen_ = {size};")
			else:
				lines.extend([
					f"\t\t\tlen_ = match {call}"
					f"(&data[{cursor}.min(data.len())..]{handed}) {{",
					"\t\t\t\tsitu_rt::Framing::Complete(n) => n,",
					"\t\t\t\tsitu_rt::Framing::Refused(e) => return situ_rt::Framing::Refused(e),",
					"\t\t\t\tsitu_rt::Framing::Need(n) =>",
					"\t\t\t\t\treturn situ_rt::Framing::Need("
					"situ_rt::need(at, n)),",
					"\t\t\t};",
				])
		# A chain with no `default:` arm matches nothing for an
		# unexpected discriminant, and then `len_` is never assigned --
		# which Rust refuses outright ("possibly-uninitialized") and
		# Python would meet as a NameError at run time. Zero is the
		# answer the other two already give, being what
		# `_length_expression`'s own chain opens with: no arm matched, so
		# no bytes are claimed, and `validate` is what refuses the
		# discriminant.
		if not any(getattr(case, "value", None) is None
		           for case, _call, _size, _handed in plan):
			lines.extend(["\t\t} else {", "\t\t\tlen_ = 0;"])
		lines.extend([
			"\t\t}",
			"\t\tat = situ_rt::need(at, len_);",
			*([f"\t\t{ahead} = situ_rt::need({ahead}, len_);"]
			  if ahead else []),
		])
		return lines

	def _gap_step(self, cursor: str | None, gaps: list[int] | None,
			index: int) -> list[str]:
		"""Step the cursor over the fixed bytes after this member."""
		if cursor is None or gaps is None or index + 1 >= len(gaps):
			return []
		gap = gaps[index + 1]
		if gap == 0:
			return []
		return [f"\t\t{cursor} = situ_rt::need({cursor}, {gap});"]

	@staticmethod
	def _partial_need(cursor: str | None, alone: str,
			unspent: int | None = None) -> list[str]:
		"""What a member still arriving owes: one byte past what is here,
		on top of `at` -- C's `_partial_need` says why (26.952)."""
		if cursor is None:
			return [f"\t\t\treturn situ_rt::Framing::Need({alone}.max(at));"]
		if unspent is not None:
			ahead = cursor if not unspent else f"{cursor} + {unspent}"
			return ["\t\t\treturn situ_rt::Framing::Need(situ_rt::need(at,"
			        f" have.saturating_sub({ahead})).max(have + 1));"]
		return ["\t\t\treturn situ_rt::Framing::Need(situ_rt::need(at,"
		        f" have.saturating_sub({cursor}) + 1));"]

	def _awaited(self, struct: ResolvedStruct, placement: Placement,
			cursor: str | None) -> list[str]:
		"""`required` of a run its delimiter ends, until that is here: a
		member's, and an arm's, which was its extent, and that stops with the
		bytes (26.2107)."""
		local = _composed(c_name(local_name(struct, placement)) + "_terminated")
		most = traverse.capped_scan(placement, cursor)
		return [
			f"\t\tif !probe.{local}()"
			+ (f" && have - {cursor} < {most}" if most is not None
			   else "") + " {",
			"\t\t\t// The delimiter is not in what we have, and how"
			" much more",
			"\t\t\t// is the sender's to know. One byte is the honest"
			" bound.",
			"\t\t\t// ... and never below the total the walk has",
			"\t\t\t// already accounted: the two are different",
			"\t\t\t// quantities and neither bounds the other",
			"\t\t\t// (26.726).",
			*self._partial_need(cursor, "(have + 1)",
			                    traverse.unspent(placement)),
			"\t\t}",
		]

	def _framing_walk(self, struct: ResolvedStruct,
			placement: Placement,
			cursor: str | None = None,
			ahead: str | None = None) -> list[str] | None:
		"""Framing a run: one element at a time, through the element's own
		`required`.

		The walk the accessors use stops at the end of the bytes as readily as
		at the end of the run, and those are opposite answers to "is a whole
		one here?". The element's own framing is what separates them, being
		the same question one level down.
		"""
		element = self.resolved.structs.get(placement.type_name or "")
		if element is None or not frameable(self.resolved.structs, element):
			return None

		inner = _pascal(element.name)
		called = self._framed_call(struct, element)
		deeper = self._deeper(struct, element)
		# THE STRUCTURAL MINIMUM, not `SIZE_MIN` (26.724). `SIZE_MIN` is
		# `layout.size_bytes` and is derived from the declared constraints,
		# so quoting it for the elements this walk has not reached made the
		# total FALL as bytes arrived: the element ahead completes and is
		# re-counted at its own honest bound, which is lower than a `[min]`
		# says. `framing_floor` is what each unreached element will itself
		# report once reached, which is what makes the total monotone --
		# 26.693's rule in the one place that still broke it. The VALUE
		# rather than the constant, so the emitted comment names the
		# figure's origin and no declaration order can matter.
		floor = traverse.owed_floor(self.resolved.structs, placement, element)
		read  = [
			# `at` has been advanced by a length the message chose, so
			# the slice panics where C and C++ read past the end --
			# 26.27's three behaviours, on the framing path (26.678).
			"\t\t\tif have < pos {",
			"\t\t\t\treturn situ_rt::Framing::Need(at);",
			"\t\t\t}",
			f"\t\t\tlet part = match {called}(&data[pos..]{self._child_args(struct, placement, 'probe', 'seen')}{deeper}) {{",
			"\t\t\t\tsitu_rt::Framing::Complete(n) => n,",
			"\t\t\t\tsitu_rt::Framing::Refused(e) => return situ_rt::Framing::Refused(e),",
			"\t\t\t\tsitu_rt::Framing::Need(n) =>",
			"\t\t\t\t\treturn situ_rt::Framing::Need("
				"situ_rt::need(at, n)),",
			"\t\t\t};",
		]
		cap     = placement.repeat_cap if placement.repeat_while else None
		counted = is_counted_run(self.resolved.structs, placement)
		base    = c_name(local_name(struct, placement))
		# The count once, at the head of the walk: read in the loop, a count
		# placed behind another run -- bitcoin's outputs, behind the inputs
		# -- walked that run for every element (26.1218).
		asked   = f"probe.{_composed(base + '_count')}()"
		count   = "total"
		# A run that ends at a sum adds as it frames, its count being a walk
		# of its own (26.1979).
		summed: list[str] = []
		if placement.tally_each is not None:
			held = tallies.parts(placement.size_expr or "")
			assert held is not None
			asked  = self._tally_goal(struct, held[1], "probe")
			count  = "(if sum < total { seen + 1 } else { seen })"
			adds   = self._over_fields(element, placement.tally_each,
			                           "element", cast="i64", bounded=True)
			summed = [*([f"\t\t\tlet element = {inner} {{"
			             " bytes: &data[pos..pos + part]"
			             f"{self._child_fields(struct, placement, 'probe', 'seen')} }};"]
			            if "element." in adds else []),
			          "\t\t\tsum  = sum.saturating_add(situ_rt::nonneg("
			          f"{self._unparen(adds)}));"]
		body: list[str] = []

		each  = traverse.hands_its_index(placement)
		empty = [] if not traverse.may_be_empty(
			self.resolved.structs, element.name) else [
			f"\t\t\tif {self._steps(placement, '', 'have', 'part', 'seen')[1][1:-1]} {{",
			"\t\t\t\treturn situ_rt::Framing::Need(have + 1);",
			"\t\t\t}",
		] if traverse.passes_empty(self.resolved.structs, placement) else [
			"\t\t\t// An element of no bytes is followed by itself: the run ends",
			"\t\t\t// here, as every walk of it does (26.1592).",
			"\t\t\tif part == 0 {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
		]
		if placement.repeat_while is not None:
			# `have` rather than `self.bytes`: framing is an associated
			# function over a slice, and what has arrived is the only limit
			# it knows. A run reaching to the end of the view cannot be
			# framed from a prefix, and this says so honestly -- more bytes
			# here means another element is expected.
			cond = self._element_condition(element, placement, "have")
			body.extend([
				*read,
				# A whole element of nothing never advances: the run ends
				# there, as C's does (found 2026-11-24, a spin).
				"\t\t\tif part == 0 {",
				"\t\t\t\tbreak;",
				"\t\t\t}",
				# Bound only where the condition reads it. A condition over
				# `remaining` alone names no field of the element, and an
				# unused binding is an error under `-D warnings` -- which
				# is generated code that fails for the user. Same test as
				# the `probe` above, for the same reason.
				*([f"\t\t\tlet element = {inner} {{"
				   " bytes: &data[pos..pos + part]"
				   f"{self._child_fields(struct, placement, 'probe', 'seen')} }};"]
				  if "element." in cond else []),
				"\t\t\tat  = situ_rt::need(at, part);",
				"\t\t\tpos = situ_rt::need(pos, part);",
				"",
				"\t\t\t// The condition is asked about the element just"
				" read, which",
				"\t\t\t// is the whole difference from a delimiter -- and"
				" only once",
				"\t\t\t// that element is known to be entirely here.",
				f"\t\t\tif !({cond}) {{",
				"\t\t\t\tbreak;",
				"\t\t\t}",
				*([] if cap is None and not each else ["\t\t\tseen += 1;"]),
				*([] if cap is None else [
					f"\t\t\tif seen == {cap} {{",
					"\t\t\t\tbreak;",
					"\t\t\t}",
				]),
			])
		elif counted:
			# A counted run of variable-size elements is framed the same way
			# and was not: `is_run` names the two spellings that end where the
			# bytes decide, and a count ends where the count says -- which
			# reads as a different question and is the same one. Each element
			# still has to be whole, and the accessors' walk stops at the end
			# of the buffer indistinguishably from the end of the run, so two
			# of five declared elements came back Complete (26.557).
			body.extend([
				f"\t\t\tif seen >= {count} {{",
				"\t\t\t\tbreak;",
				"\t\t\t}",
				"\t\t\tif have < pos {",
				"\t\t\t\t// Each element still owed is at least its floor",
				"\t\t\t\t// once the count is read (26.946).",
				"\t\t\t\treturn situ_rt::Framing::Need(situ_rt::need(at,",
				f"\t\t\t\t\tsitu_rt::need_mul({count} - seen, {floor})));",
				"\t\t\t}",
				f"\t\t\tlet part = match {called}(&data[pos..]{self._child_args(struct, placement, 'probe', 'seen')}{deeper}) {{",
				"\t\t\t\tsitu_rt::Framing::Complete(n) => n,",
				"\t\t\t\tsitu_rt::Framing::Refused(e) => return situ_rt::Framing::Refused(e),",
				"\t\t\t\tsitu_rt::Framing::Need(n) => {",
				"\t\t\t\t\t// The element is short, so its own lower bound"
				" is part",
				"\t\t\t\t\t// of this run's -- and so is a minimum for"
				" each element",
				"\t\t\t\t\t// the count still promises after it --"
				" the",
				"\t\t\t\t\t// STRUCTURAL minimum, every value constraint"
				" ignored,",
				"\t\t\t\t\t// so that it agrees with what each of those"
				" elements",
				"\t\t\t\t\t// will itself report once reached (26.724).",
				"\t\t\t\t\treturn situ_rt::Framing::Need(situ_rt::need(",
				"\t\t\t\t\t\tsitu_rt::need(at, n),",
				f"\t\t\t\t\t\tsitu_rt::need_mul({count} - seen - 1,",
				f"\t\t\t\t\t\t                  {floor})));",
				"\t\t\t\t}",
				"\t\t\t};",
				*empty,
				*summed,
				"\t\t\tat  = situ_rt::need(at, part);",
				"\t\t\tpos = situ_rt::need(pos, part);",
				"\t\t\tseen += 1;",
			])

		else:
			delim = placement.delimiter
			assert delim is not None
			bytes_ = "b\"" + "".join(f"\\x{byte:02x}" for byte in delim) + "\""
			capped = traverse.capped_framing(placement)
			short  = ["\t\t\t\treturn situ_rt::Framing::Need(at.max(have + 1));"] \
				if capped is not None and capped.open_end else None
			ends   = [] if capped is None else [
				f"\t\t\tif run_end - pos < {len(delim)} {{" if capped.simple
				else "\t\t\tif run_end == pos {",
				"\t\t\t\tbreak;", "\t\t\t}"]
			inside = "" if capped is None or capped.simple \
				else f"run_end - pos >= {len(delim)} && "
			if capped is not None:
				need = next(at for at, line in enumerate(read)
				            if line.endswith("Framing::Need(n) =>"))
				read = [*read[:need],
				        "\t\t\t\t// It does not fit in what the run has left, so"
				        " it is",
				        "\t\t\t\t// not the run's.",
				        "\t\t\t\tsitu_rt::Framing::Need(n) if n > run_end - pos =>"
				        " break,",
				        read[need],
				        *([f"\t{line}".replace(";", ",") for line in short]
				          if short is not None else read[need + 1:-1]),
				        read[-1],
				        "\t\t\tif part > run_end - pos {", "\t\t\t\tbreak;",
				        "\t\t\t}"]
				if short is not None:
					read = [line.replace("Framing::Need(n) =>",
					                     "Framing::Need(_) =>") for line in read]
			body.extend([
				*ends,
				f"\t\t\tif {inside}have < pos + {len(delim)} {{",
				*(short or [
					f"\t\t\t\treturn situ_rt::Framing::Need(at + {len(delim)});"]),
				"\t\t\t}",
				"",
				"\t\t\t// The terminator only terminates where an element"
				" would",
				"\t\t\t// start. It belongs to this member, as a delimiter"
				" does.",
				f"\t\t\tif {inside}&data[pos..pos + {len(delim)}] == {bytes_} {{",
				# `at` always; the cursor only where something reads it after this
				# break, and `-D warnings` refuses the dead store --
				# which is how the other three learned about it.
				f"\t\t\t\tat = situ_rt::need(at, {len(delim)});",
				# The cursor too, where a member after the run reads it:
				# framed from the terminator itself, `tail` read its
				# atom one byte early in all four (26.757).
				*([f"\t\t\t\tpos = situ_rt::need(pos, {len(delim)});"] if ahead else []),
				"\t\t\t\tbreak;",
				"\t\t\t}",
				"",
				*read,
				*empty,
				"\t\t\tat  = situ_rt::need(at, part);",
				"\t\t\tpos = situ_rt::need(pos, part);",
				*(["\t\t\tseen += 1;"] if each else []),
			])

		# WHERE THIS ELEMENT STARTS, which is not the running total
		# (26.685). `at` is the sum of every fixed member including the
		# ones AFTER this run, so slicing from it read each element that
		# many bytes late -- `withtail { u8 n; one d[n]; u16 t; }` answered
		# Complete(5) for a six-byte message.
		# The CALLER's cursor where there is one (26.684): `required`
		# derives every member's offset now, so the walk advances that
		# rather than opening a second one from a base expression -- a
		# call naming an offset accessor some members do not have.
		own = cursor is None
		start = ""
		if own:
			# `where` rather than `base`, which this function already
			# binds as a `str` further down -- mypy named the collision
			# rather than letting an optional flow into it.
			where = self._offset_expression(struct, placement)
			if where is None:
				return None	# no base, so no cursor, so no walk
			# `probe.` rather than `self.`: framing is an associated
			# function over a slice, so there is no `self`.
			start = self._unparen(where).replace("self.", "probe.")
		loop = ["\t\tloop {", *body, "\t\t}"]
		loop = ["\t\t{",
		        *([f"\t\t\tlet mut pos = {start};"] if own else []),
		        *([f"\t\t\tlet run_end = pos + {placement.delimiter_cap};"]
		          if traverse.capped_framing(placement) is not None else []),
		        *(["\t\t\tlet mut seen = 0usize;"]
		          if cap is not None or counted or each else []),
		        *([f"\t\t\tlet total = {asked};"] if counted else []),
		        *(["\t\t\tlet mut sum = 0usize;"] if summed else []),
		        *[f"\t{line}" if line else line for line in loop],
		        "\t\t}"]

		return [
			"",
			f"\t\t// {placement.path}: a run of `{element.name}`, framed one",
			"\t\t// element at a time -- the walk the accessors use cannot"
			" tell the",
			"\t\t// end of the run from the end of the bytes, and this asks"
			" each",
			"\t\t// element whether it is whole.",
			*loop,
		]

	def _unframeable(self, struct: ResolvedStruct,
			why: str | None = None) -> list[str]:
		if struct.layout.register is not None:
			return []
		reason = why or (
			"it ends where the view ends, so how long one is is the"
			" transport's answer rather than the message's"
			if any(held.sized_by == "remaining" for held in own_members(struct))
			else "one of its members has no length this can compute")
		return [
			"",
			f"\t// No `required`: {reason}.",
			"\t// Framing such a message is the layer below's job.",
		]

	def _no_element_extent(self, element: ResolvedStruct) -> bool:
		"""Whether a run of `element` cannot be walked, one having no length."""
		return self._extent_expression(element) is None \
			or not has_computable_extent(self.resolved.structs, element)

	def _extent_expression(self, struct: ResolvedStruct,
			depth: str | None = None) -> str | None:
		"""How many bytes one instance of a variable struct occupies."""
		# The arithmetic and the refusals are shared
		# (traverse.extent_parts); rendering one length is Rust's business.
		# A fixed-size element still has an extent: it is the size. Only
		# variable structs reach `extent_parts`, which says so by returning
		# None for a fixed one -- so a `while` run over `struct e { u8 k; u8
		# pad; }` got no walk at all, and every member after the run went on
		# calling the span function nobody emitted. C computes this from the
		# size directly and was the only backend that built such a schema.
		if struct.layout.is_fixed_size and struct.layout.is_byte_sized:
			return str(int(struct.layout.size_bytes))
		# A struct whose length is its VERSION's (19.4, 26.766): it summed
		# every member whatever the message's version said, so a nested
		# version-1 struct pushed what follows it to where a version-3 one
		# ends. The members every version carries, then each `[since]`
		# step the version reaches -- and the short-frame floor every
		# extent here has, the version field being inside it.
		by_version = version_steps(struct)
		if by_version is not None:
			field, base, after = by_version
			chain = str(base)
			for since, end in after:
				chain = (f"if {self._version_of(field, 'self')} as u64"
				         f" >= {since} {{ {end} }} else {{ {chain} }}")
			return (f"if self.bytes.len() < {base} {{ {base} }}"
			        f" else {{ {chain} }}")

		# The view, and not a sum: a walked run stops at a cut element, and a
		# view narrowed to it would hide it from `validate` (26.907). Never
		# less than what it holds in front of its tail, or a parent handed
		# back a view its fixed getters read past (26.1374).
		if ends_in_the_frame(self.resolved.structs, struct, always=True):
			least = struct.layout.size_bytes
			front, held = before_the_rest(self.resolved.structs, struct)
			sized = [self._length_expression(struct, one) for one in held]
			# And the tail this message's version carries behind that, for
			# which the frame has no room (26.1950).
			tail  = versioned_tail(self.resolved.structs, struct)
			later = (f" + ({self._version_tail(tail, 'self')})" if tail
			         else "")
			if sized and None not in sized:
				return ("core::cmp::max("
				        f"{' + '.join([str(front), *map(str, sized)])},"
				        f" self.bytes.len()){later}")
			return (f"core::cmp::max({least}, self.bytes.len())" if least
			        else "self.bytes.len()") + later

		parts = extent_parts(self.resolved.structs, struct)
		if parts is None:
			return None
		constant, variable = parts

		tail = versioned_tail(self.resolved.structs, struct)
		terms = [str(constant - (tail[1] if tail else 0))]
		for placement in variable:
			length = self._length_expression(struct, placement, depth=depth)
			if length is None:
				return None
			terms.append(length)
		if tail is not None:
			terms.append(f"({self._version_tail(tail, 'self')})")
		return " + ".join(terms)

	def _version_of(self, field: Placement, holder: str) -> str:
		"""What a version field holds, in a view or handed to it."""
		return f"{holder}.{self._argument_ident(field)}" if field.parameter \
			else f"{holder}.{_ident(c_name(field.name))}()"

	def _version_tail(self, tail: tuple[Placement, int,
	                                    tuple[tuple[int, int], ...]],
			holder: str) -> str:
		"""The bytes of the `[since]` tail this message's version carries.

		`versioned_tail` takes the tail out of the constant and this puts
		back what the version reaches (26.768): none where the version has
		not arrived to be read, which is the shorter answer and the one a
		caller then asks again about.
		"""
		field, _, steps = tail
		read  = f"{self._version_of(field, holder)} as u64"
		chain = "0"
		carried = 0
		for since, added in steps:
			carried += added
			chain = f"if {read} >= {since} {{ {carried} }} else {{ {chain} }}"
		# One the data places answers zero where it is not here.
		if field.parameter or field.offset_bits is None:
			return chain
		ends  = (field.offset_bits + field.size_bits) // BITS_PER_BYTE
		return f"if {holder}.bytes.len() < {ends} {{ 0 }} else {{ {chain} }}"

	def _extent_by_cursor(self, struct: ResolvedStruct,
			steps: list[CursorStep], limit: int,
			head: list[str]) -> list[str]:
		"""The extent of a struct with something behind its recursion.

		Summing the members measures the recursion once for itself and once
		for each term behind it, every one of which finds its own base by
		measuring it again, so a level cost twice the level below it (26.909).
		So each member is measured from where the last one ended. `marks`
		holds where each field read behind the recursion is, for the terms
		here and for a `while` run over this struct.
		"""
		reads = self._reads(struct)
		parts = extent_parts(self.resolved.structs, struct)
		assert parts is not None
		body  = [f"\t\tmarks[{index}] = self.bytes.len();"
		         for index in range(len(reads))]
		body.extend([f"\t\tif depth >= {limit} {{",
		             "\t\t\treturn self.bytes.len();\t// `[depth]`/`[limit]`: the rest (26.1127)",
		             "\t\t}"])
		if parts[0] and parts[1]:
			body.extend([f"\t\tif self.bytes.len() < {parts[0]} {{",
			             f"\t\t\treturn {parts[0]};",
			             "\t\t}"])
		body.extend([f"\t\tlet mut extent = {parts[0]}usize;",
		             "\t\tlet mut at = 0usize;"])
		for step in steps:
			if step.kind == "advance":
				body.append(f"\t\tat = situ_rt::advance(at, {step.size},"
				            " self.bytes.len());")
				continue
			member = step.member
			assert member is not None
			if step.kind == "read":
				index = [held.path for held in reads].index(member.path)
				where = "at"
				if member.skip:
					lead  = _composed(c_name(local_name(struct, member)) + "_lead")
					where = (f"situ_rt::advance(at, self.{lead}(at),"
					         " self.bytes.len())")
				body.append(f"\t\tmarks[{index}] = {where};")
				continue
			# A pad's length is how far `at` is from the next multiple, which
			# only the cursor knows: it has no expression, and `0` here left
			# the padding out of the sum `at` had just moved past.
			if step.kind == "pad":
				# Held to the frame, as C's says (26.1902).
				body.extend(["\t\tlet reached = at;",
				             f"\t\tat = situ_rt::align_up(at, {step.size},"
				             " self.bytes.len());",
				             "\t\textent += at - reached;"])
				continue
			rendered = self._length_expression(struct, member, "at",
			                                   depth="depth")
			assert rendered is not None, "`_cursor` asked"
			length = self._reading_marks(struct, rendered)
			for one in self._measures.get(member.path, ()):
				length = re.sub(rf"\bself\.{one}\(\)",
				                f"self.{one}_from(at)", length)
			# A length that says where it starts says the same thing.
			if member.offset_bits is None:
				length = length.replace(
					self._offset_expression(struct, member) or "\0", "at")
			body.extend([f"\t\tlet term = {self._unparen(length)};",
			             "\t\textent += term;",
			             "\t\tat = situ_rt::advance(at, term,"
			             " self.bytes.len());"])
		body.append("\t\textent")
		# The cursor moves past the last member and nothing reads it there,
		# which `-D warnings` calls an error rather than arithmetic.
		lines = [*head, "\t#[allow(unused_assignments, unused_mut)]",
		         ("\tpub fn extent_marked_at(&self, depth: usize,"
		          " marks: &mut [usize]) -> usize {" if reads
		          else "\tpub fn extent_at(&self, depth: usize) -> usize {"),
		         *body, "\t}"]
		if reads:
			lines.extend(["", "\tpub fn extent_at(&self, depth: usize) -> usize {",
			              f"\t\tlet mut marks = [0usize; {len(reads)}];",
			              "\t\tself.extent_marked_at(depth, &mut marks)",
			              "\t}"])
		return [*lines, "", "\tpub fn extent(&self) -> usize {",
		        "\t\tself.extent_at(0)", "\t}"]

	def _cursor(self, struct: ResolvedStruct) -> list[CursorStep] | None:
		"""How this struct measures itself, where a sum would not do.

		Held once it is known, because the answer is asked for every field
		and the lengths it depends on are rendered to find out.
		"""
		if struct.name not in self._cursors:
			self._cursors[struct.name] = None
			steps = cursor_walk(self.resolved.structs, struct)
			if steps is not None and all(
					step.member is None or step.kind in ("read", "pad")
					or self._length_expression(struct, step.member) is not None
					for step in steps):
				self._cursors[struct.name] = steps
		return self._cursors[struct.name]

	def _reads(self, struct: ResolvedStruct,
			own: bool = False) -> list[Placement]:
		"""The fields a pass over this struct records, in `marks` order.

		The whole list, or with `own` what the struct's own terms read and so
		what its helpers have to be handed.
		"""
		walk = self._walk(struct)
		if walk is not None:
			return walk[1]
		if self._cursor(struct) is None:
			return []
		reads, every = read_behind_recursion(self.resolved.structs, struct)
		return reads if own else every

	def _passes(self, struct: ResolvedStruct) -> bool:
		"""Whether anything measures this struct front to back, and so has to
		be handed a start rather than deriving one."""
		return self._cursor(struct) is not None \
			or self._walk(struct) is not None

	def _walk(self, struct: ResolvedStruct
			) -> tuple[list[CursorStep], list[Placement]] | None:
		"""The pass to a struct's chained lengths, where each can be rendered.

		Held once known. The rendering asks about the struct's offsets, and
		those ask this, so the answer is None while it is being worked out.
		"""
		if struct.name not in self._walks:
			self._walks[struct.name] = None
			walk = offset_walk(self.resolved.structs, struct)
			if walk is not None and all(
					step.member is None or step.kind in ("read", "pad")
					or self._length_expression(struct, step.member) is not None
					for step in walk[0]):
				self._walks[struct.name] = walk
		return self._walks[struct.name]

	def _walked(self, struct: ResolvedStruct) -> list[str]:
		"""Where each field a length reads is, found in one pass (26.918)."""
		walk = self._walk(struct)
		if walk is None:
			return []
		steps, reads = walk
		body = [f"\t\tlet mut marks = [self.bytes.len(); {len(reads)}];",
		        "\t\tlet mut at = 0usize;"]
		for step in steps:
			if step.kind == "advance":
				body.append(f"\t\tat = situ_rt::advance(at, {step.size},"
				            " self.bytes.len());")
				continue
			member = step.member
			assert member is not None
			if step.kind == "read":
				index = [held.path for held in reads].index(member.path)
				where = "at"
				if member.skip:
					lead  = _composed(c_name(local_name(struct, member)) + "_lead")
					where = (f"situ_rt::advance(at, self.{lead}(at),"
					         " self.bytes.len())")
				body.append(f"\t\tmarks[{index}] = {where};")
				continue
			if step.kind == "pad":
				body.append(f"\t\tat = situ_rt::align_up(at, {step.size},"
				            " self.bytes.len());")
				continue
			# A variant's arms from the cursor, as every other step is: an
			# arm measured through its own extent derives its start, which
			# reads the discriminants this pass exists to find, so the walk
			# asked itself again -- a stack overflow in all four backends
			# (26.992). Python's copy says how hull met it.
			rendered = (self._variant_length(struct, member, None, "at")
			            if member.kind == "variant"
			            else self._length_expression(struct, member, "at"))
			assert rendered is not None, "`_walk` asked"
			length = self._reading_marks(struct, rendered).replace(
				"_marked(marks", "_marked(&marks")
			if member.offset_bits is None:
				length = length.replace(
					self._offset_expression(struct, member) or "\0", "at")
			body.append(f"\t\tat = situ_rt::advance(at, {self._unparen(length)},"
			            " self.bytes.len());")
		return ["", "\t/// Where the fields the lengths read are, in one pass.",
		        "\t#[allow(unused_assignments, unused_mut)]",
		        "\tpub(crate) fn _walked(&self, index: usize) -> usize {",
		        *body, "\t\tmarks[index]", "\t}"]

	def _reading_marks(self, struct: ResolvedStruct, text: str,
			held: str = "self", marks: str = "marks") -> str:
		"""`text` with each read behind the recursion taken from `marks`,
		and each helper that makes one handed them."""
		for index, member in enumerate(self._reads(struct)):
			name = c_name(local_name(struct, member))
			# By name as well, since a walk can be emitted ahead of the element
			# it asks about.
			for one in {*self._measures.get(member.path, ()), f"{name}_value"}:
				text = re.sub(rf"\b{held}\.{one}\(\)",
				              f"{held}.{one}_from({marks}[{index}])", text)
			text = re.sub(rf"\b{held}\.{re.escape(_ident(name))}\(\)",
			              f"{held}.{_composed(name + '_from')}({marks}[{index}])",
			              text)
			# A count reads its field where it sits rather than through the
			# accessor, so what it names is the offset -- and a run's
			# condition reads it over `element`, which re-measured the arm
			# at depth zero and read `g` past the ceiling C's mark stops at
			# (26.927's `enum_while`).
			offset = self._offset_expression(struct, member)
			if offset is not None:
				text = text.replace(
					offset if held == "self"
					else re.sub(r"\bself\.", f"{held}.", offset),
					f"{marks}[{index}]")
		for helper in self._marked.get(struct.name, ()):
			text = re.sub(rf"\b{held}\.{helper}\(\)",
			              f"{held}.{helper}_marked({marks})", text)
			text = re.sub(rf"\b{held}\.{helper}\(",
			              f"{held}.{helper}_marked({marks}, ", text)
		return text

	def _measured_from(self, struct: ResolvedStruct, placement: Placement,
			lines: list[str]) -> list[str]:
		"""The accessors in `lines` that find `placement` for themselves,
		over again for a caller that knows where it is.

		A varint, a text number and a delimited arm: their offset is every
		member in front of them measured over, which from inside an extent is
		the second measurement, and their length is a term of that extent
		whether anything reads them (26.909).
		"""
		if not self._passes(struct) or placement.offset_bits is not None \
				or (placement.varint is None and placement.radix is None
				    and (not placement.delimiters
				         or arm_of(struct, placement) is None)):
			return []
		base = self._offset_expression(struct, placement)
		if base is None:
			return []
		base = self._unparen(base)
		call = f"self.{_composed(c_name(local_name(struct, placement)) + '_offset')}()"
		held = {found.group(1): found.group(0).replace(call, base)
		        for found in re.finditer(
		            r"^\tpub fn (\w+)\(&self\) -> [^\n]*\{\n.*?^\t\}$",
		            "\n".join(lines), re.M | re.S)}
		names: set[str] = set()
		while True:
			more = {name for name, body in held.items()
			        if name not in names and (base in body or any(
			            re.search(rf"\bself\.{one}\(\)", body)
			            for one in names))}
			if not more:
				break
			names |= more
		copies = []
		for name in held:
			if name not in names or re.search(rf"\b{name}_from\(",
			                                  "\n".join(lines)):
				continue
			body = held[name].replace(base, "known").replace(
				f"fn {name}(&self)", f"fn {name}_from(&self, known: usize)", 1)
			for one in names:
				body = re.sub(rf"\bself\.{one}\(\)",
				              f"self.{one}_from(known)", body)
			copies.extend(["", *body.split("\n")])
		self._measures.setdefault(placement.path, []).extend(sorted(names))
		return copies + self._counted_run_from(struct, placement, copies)

	def _counted_run_from(self, struct: ResolvedStruct, placement: Placement,
			copies: list[str]) -> list[str]:
		"""The span in `copies` of a run of varints the message counts, for a
		pass that holds the marks. It asked its count by name, which finds
		the field the count reads by that very pass, and so without end:
		`rec a[2]; u8 n; uvar m[n]; rec e; u8 c[e.n];` (26.1946)."""
		if not is_varint_run(placement) or walks_to_the_frame_end(placement):
			return []
		count = self._count_expression(struct, placement)
		if count is None:
			return []
		name  = c_name(local_name(struct, placement))
		span  = _composed(name + "_span")
		found = re.search(rf"^\tpub fn {span}_from\(.*?^\t\}}$",
		                  "\n".join(copies), re.M | re.S)
		if found is None:
			return []
		copy = self._marked_copy(
			struct, found.group(0).replace(
				f"self.{_composed(name + '_count')}()", count).split("\n"))
		return ["", *copy] if copy else []

	@staticmethod
	def _cursor_of(name: str, inner: str, body: list[str]) -> list[str]:
		"""A run's `_next`, derived from its walking accessor's body (0060).

		The C backend's derivation: every walking accessor opens `at =
		<base>; n = 0` and hands out the element at `n == index`, so
		resumed from the cursor the same lines re-read the element handed
		out last -- where a `while` run asks whether it ended -- and hand
		out the next. Nothing is emitted for a body without each of those
		lines exactly once.
		"""
		yields = "\t\t\tif n == index {"
		starts = [line for line in body if line.startswith("\t\tlet mut at = ")]
		counts = [line for line in body if line == "\t\tlet mut n  = 0usize;"]
		if len(starts) != 1 or len(counts) != 1 or body.count(yields) != 1:
			return []

		base  = starts[0].removeprefix("\t\tlet mut at = ").removesuffix(";")
		# Bound first: a counted run refuses an index past its count before
		# it declares `at`.
		lines = [body[0], "\t\tlet index = cursor.n;"]
		for line in body[1:]:
			if line == starts[0]:
				lines.append(
					f"\t\tlet mut at = if index == 0 {{ {base} }} else {{ cursor.at }};")
			elif line == counts[0]:
				lines.append(
					"\t\tlet mut n  = if index == 0 { 0 } else { index - 1 };")
			elif line.startswith("\t\tlet run_end = at + "):
				# A `max` is measured from the run's start, where `at` is
				# on the first call alone (26.2073).
				ended = line.removeprefix("\t\tlet run_end = ")
				lines.extend(["\t\tif index == 0 {",
				              f"\t\t\tcursor.total = {ended}", "\t\t}",
				              "\t\tlet run_end = cursor.total;"])
			elif line == yields:
				lines.extend([
					yields,
					"\t\t\t\tcursor.at = at;",
					"\t\t\t\tcursor.n  = index + 1;",
				])
			elif re.fullmatch(r"\t\tif index >= .+ \{", line) \
					and not any("cursor.total" in one for one in lines):
				# The count once per pass, on the cursor (26.1224).
				counted = line.removeprefix("\t\tif index >= ") \
					.removesuffix(" {")
				lines.extend(["\t\tif index == 0 {",
				              f"\t\t\tcursor.total = {counted};", "\t\t}",
				              "\t\tif index >= cursor.total {"])
			else:
				lines.append(line)
		return [
			"",
			"\t/// The element after the one `cursor` last handed out, or the",
			"\t/// first for a default cursor; `Error::Bounds` once the run is",
			"\t/// over. A pass over the whole run is linear, where one over the",
			"\t/// indexed accessor walks from the start every call.",
			f"\tpub fn {name}(&self, cursor: &mut situ_rt::Cursor)"
			f" -> Result<{inner}<'_>> {{",
			*lines[1:],
		]

	def _marked_copy(self, struct: ResolvedStruct,
			lines: list[str]) -> list[str]:
		"""A helper over again, for a caller holding the marks.

		A helper of this struct that reads a field behind the recursion finds
		the field by measuring everything in front of it, which is the second
		measurement from one call further down. Empty where it reads none.
		"""
		if not self._reads(struct, own=True):
			return []
		text = "\n".join(lines)
		held = self._reading_marks(struct, text)
		if held == text:
			return []
		found = re.search(r"fn (\w+)\(&self", held)
		assert found is not None
		self._marked.setdefault(struct.name, []).append(found.group(1))
		return held.replace(found.group(0),
		                    f"fn {found.group(1)}_marked(&self,"
		                    " marks: &[usize]", 1).split("\n")

	def _extent_method(self, struct: ResolvedStruct) -> list[str]:
		"""Emitted only for a type something walks a run of."""
		# A run walks them and a nested member sizes its slice from one -- and
		# a *count*-driven run of elements with no single size walks them too,
		# which this did not name (26.36).
		def walks(holder: ResolvedStruct, entry: Resolved) -> bool:
			placement = entry.placement
			if placement.type_name != struct.name:
				return False
			# Placed by `at`, and measured by its extent there (26.1376).
			if placement.located is not None:
				return True
			if classify(holder, placement, self.structs) in (
					Member.RECORD_RUN, Member.REPEAT_WHILE, Member.NESTED,
					Member.INDEXED):
				return True
			# `is_counted_run`, not `data_sized`: a LITERAL count is a
			# count too, and asking only about the data-driven spellings
			# left `vrec run[2]` without the extent its own walk calls.
			# One predicate answers `[n]`, `[n + 1]` and `[2]` (26.267).
			return is_counted_run(self.resolved.structs, placement)

		if not any(walks(other, entry)
		           for other in self.resolved.structs.values()
		           for entry in other.entries) \
				and not traverse.a_rule_measures_an_arms_run(
				    self.schema, self.resolved.structs, struct):
			return []

		extent = self._extent_expression(struct)
		if extent is None and self._cursor(struct) is None:
			return []

		head = [
			"",
			f"\t/// How many bytes one `{struct.name}` occupies. A run of these",
			"\t/// is walked, and the walk needs to know where each one ends.",
		]
		if not is_recursive(self.resolved.structs, struct.name):
			return [*head, "\tpub fn extent(&self) -> usize {",
			        f"\t\t{extent}", "\t}"]

		# A struct that names itself (0054): the body carries the depth so
		# the recursion is bounded by the schema rather than by the message's
		# own length. Zero at the limit stops the walk rather than refusing,
		# because this returns a length and has no error channel -- the
		# refusal belongs in `validate`, and this is a stack backstop.
		# One ABOVE the format's `[depth]`, and the format's rather than this
		# build's `[limit]`. The view a caller gets for an element is sized
		# by this, so a smaller cap does not refuse a deep message -- it
		# makes the offending bytes invisible, every walk over them comes
		# back short, and `validate` sees a conforming message. "At the
		# limit" and "past the limit" have to be distinguishable, or a cap on
		# a length can only truncate. `[limit]` is a refusal, and refusals
		# belong in `validate`.
		limit = declared_depth(self.schema, struct.name) + 1
		steps = self._cursor(struct)
		if steps is not None:
			return self._extent_by_cursor(struct, steps, limit, head)
		deep  = self._extent_expression(struct, depth="depth")
		# C and C++'s floor (26.901), for agreement rather than for safety:
		# nothing here reads past the slice, but an argument-sized member
		# adds to the sum without reading, so on a frame shorter than the
		# fixed part this answered more than they do and `required` said
		# another number (26.904).
		parts = extent_parts(self.resolved.structs, struct)
		floor = ([f"\t\tif self.bytes.len() < {parts[0]} {{",
		          f"\t\t\treturn {parts[0]};",
		          "\t\t}"]
		         if parts is not None and parts[0] and parts[1] else [])
		return [*head,
		        "\tpub fn extent_at(&self, depth: usize) -> usize {",
		        f"\t\tif depth >= {limit} {{",
		        "\t\t\treturn self.bytes.len();\t// `[depth]`/`[limit]`: the rest (26.1127)",
		        "\t\t}",
		        *floor,
		        f"\t\t{deep or extent}",
		        "\t}",
		        "",
		        "\tpub fn extent(&self) -> usize {",
		        "\t\tself.extent_at(0)",
		        "\t}"]

	def _below(self, rust_name: str, constant: str, held: str) -> str:
		"""` || held < Name::SIZE`, or nothing where the constant is zero.

		A `usize` is never below zero, and clippy's
		`absurd_extreme_comparisons` is deny-by-default: 234 such
		comparisons in 31 schemas stopped `cargo clippy` in a consumer's
		crate outright (26.1240)."""
		held_struct = next((one for one in self.resolved.structs.values()
		                    if _pascal(one.name) == rust_name), None)
		if held_struct is not None:
			# The other three's figure: an argument may make a whole one
			# shorter than the constant says (26.1466, 26.1595).
			floor = traverse.size_floor(self.resolved.structs, held_struct.name)
			if floor == 0:
				return ""
			if floor != held_struct.layout.size_bytes:
				return f" || {held} < {floor}"
		return f" || {held} < {rust_name}::{constant}"

	def _rule_start(self, struct: ResolvedStruct, run: Placement,
			accessor: str) -> str:
		"""Where a rule's run starts: a `while` run has no `_offset` here,
		its walk finding where it starts, so a rule over one where the data
		places it asks the chain (26.1577: GIF's blocks, behind a colour
		table its screen sizes). Nor has one a delimiter ends (26.2012)."""
		if run.offset_bits is not None:
			return f"{run.offset_bits // 8}usize"
		if run.repeat_while is not None or run.array_count is not None \
				or run.delimiters:
			chain = self._offset_expression(struct, run)
			assert chain is not None, run.path
			return chain
		return accessor

	def _offset_expression(self, struct: ResolvedStruct,
			placement: Placement) -> str | None:
		"""Where a member starts, past its lead where it has one.

		The chain appears twice in the wrapped form. Same bargain as the
		other backends: the statement form next door is what a caller reads
		when the cost matters.
		"""
		walk = self._walk(struct)
		if walk is not None:
			for index, held in enumerate(walk[1]):
				if held.path == placement.path:
					return f"self._walked({index})"

		if traverse.out_of_the_parents_reach(
				struct, self.resolved.structs, placement):
			return None		# its own struct places it (26.1393)
		chain = self._chain_expression(struct, placement)
		if chain is None or not placement.skip:
			return chain

		name = _composed(c_name(local_name(struct, placement)) + "_lead")
		# Through `advance` rather than `saturating_add`, and not only for
		# the saturation the other terms get: a chain that is the constant
		# `0` is an ambiguous integer literal with a method called on it,
		# which rustc refuses. A function signature gives it a type.
		return (f"situ_rt::advance({chain}, self.{name}({chain}),"
		        " self.bytes.len())")

	def _alignment(self, struct: ResolvedStruct,
			other: Placement) -> str | None:
		"""What `other` aligns the running offset to, where it does."""
		pad = pad_alignment(other)
		if pad is not None:
			return str(pad)
		arms = arm_alignments(struct, other)
		if arms is None or other.discriminant is None:
			return None
		held  = self._disc(struct, other)
		chain = "1"
		for arm, unit in reversed(arms):
			chain = (str(unit) if arm.value is None
			         else f"if {_bare(_is(held, arm.value))} {{ {unit} }}"
			              f" else {{ {chain} }}")
		return chain

	def _chain_expression(self, struct: ResolvedStruct,
			placement: Placement) -> str | None:
		"""Where a member starts: the same walk every backend does."""
		if placement.offset_bits is not None:
			return str(placement.offset_bits // BITS_PER_BYTE)
		if placement.from_end is not None:
			back = placement.from_end
			return (f"self.bytes.len().checked_sub({back})"
			        ".unwrap_or(self.bytes.len())")

		parts = preceding_parts(struct, placement)
		if parts is None:
			return None

		# The leading bytes alone: see the Python backend (26.889).
		leading, tail = leading_bytes(struct, parts)
		terms: list[str | tuple[str, str]] = []
		noted = self._from_noted(struct, placement, parts)
		if noted is not None:
			tail = noted[2]

		for other in tail:
			if isinstance(other, int):
				if other or noted is None:
					terms.append(str(other))
				continue
			unit = self._alignment(struct, other)
			if unit is not None:
				terms.append(("align", unit))
				continue
			length = self._length_expression(struct, other)
			if length is None:
				return None
			if noted is not None:
				length = self._beside(struct, noted[1], length, noted[0])
			terms.append(length)

		if not terms:
			return str(leading)

		# Saturating, term by term: one of these is a length the message
		# chose, and the slice that follows an out-of-range offset panics --
		# an abort in `no_std`, which is the denial of service rather than the
		# mitigation (26.27).
		folded = str(leading) if noted is None else noted[0]
		if noted is None and traverse.leads_past_the_minimum(struct, leading):
			folded = f"self.bytes.len().min({leading})"
		for term in terms:
			# `_unparen`, because `-D warnings` rejects a parenthesised
			# argument and a length expression arrives wrapped.
			if isinstance(term, tuple):
				folded = (f"situ_rt::align_up({folded}, {term[1]},"
				          " self.bytes.len())")
			else:
				folded = (f"situ_rt::advance({folded}, {self._unparen(term)},"
				          " self.bytes.len())")
		return folded

	def _version(self, struct: ResolvedStruct, placement: Placement,
			held: str) -> str:
		"""The version a `[since]` member asks, of the view `held`."""
		if traverse.handed_version(struct, placement):
			return self._over_fields(struct, placement.version_field or "", held)
		return f"{held}.{_ident(c_name(placement.version_field or ''))}()"

	def _versioned_read(self, struct: ResolvedStruct, placement: Placement) -> str:
		"""A `[since]` scalar as a length or a choice reads it: its value,
		and zero where the frame stops before it (26.1792).

		Its getter has an error to hand back and an expression nowhere to
		put one. What reads it is `[since]` its version or a later one
		(append-only), and asks the version first. The runtime's own reads
		answer the zero."""
		assert placement.scalar is not None
		start = (None if placement.offset_bits is not None
		         else self._offset_expression(struct, placement))
		if placement.offset_bits is None and start is None:
			raise UnknownName(placement.name)
		return self._unparen(self._number(
			placement, placement.scalar, start and self._unparen(start)))

	def _fits(self, struct: ResolvedStruct, placement: Placement,
			bytes_: int) -> str | None:
		"""Whether a fixed-size member at a *dynamic* offset is in the slice.

		None where the question does not arise: a statically placed member is
		inside the frame by the check that made the view (20.2).
		"""
		# A parameter is in no frame: its value is the caller's (26.1616).
		if placement.parameter:
			return None
		if traverse.out_of_the_parents_reach(
				struct, self.resolved.structs, placement) \
				and plain_steps(struct, placement, handed=True):
			# Asked of the struct that places it, over its own bytes
			# (26.1393).
			first, rest = local_name(struct, placement).split(".", 1)
			outer = self.resolved.find(f"{struct.name}.{first}")
			assert outer is not None
			start = self._offset_expression(struct, outer.placement)
			inner = self.resolved.structs[outer.placement.type_name or ""]
			below = self.resolved.find(f"{inner.name}.{rest}")
			if start is None or below is None:
				return None
			fits = self._fits(inner, below.placement, bytes_) or (
				f"self.bytes.len() >= {below.placement.offset_bytes} + {bytes_}")
			least = traverse.least_bytes(self.resolved.structs,
			                             outer.placement)
			floor = f"one.bytes.len() >= {least} && " if least else ""
			given = "".join(f", {field}: {value}" for field, value
			                in self._child_values(struct, outer.placement,
			                                      "self"))
			return (f"{{ let one = {_pascal(inner.name)} {{ bytes:"
			        f" self.bytes.get({start}..).unwrap_or(&[]){given} }}; {floor}"
			        + re.sub(r"\bself\.", "one.", fits) + " }")
		if placement.offset_bits is not None:
			return None
		start = self._offset_expression(struct, placement)
		if start is None:
			return None
		return (f"self.bytes.len().saturating_sub({start}) >= {bytes_}")

	def _versioned_bounds(self, placement: Placement,
			held: str = "self.bytes") -> list[str]:
		"""And the frame has to hold it, which the acquiring check did not say.

		The one place 20.2's argument does not reach: a versioned struct's
		minimum is its *first* version's, so a message declaring version 2 in
		three bytes is a well-formed question about a member that is not
		there. All four backends asked the version and stopped -- C read past
		the view, this panicked in `read_be`, which `no_std` makes an abort.
		"""
		scalar = placement.scalar
		if scalar is None or placement.offset_bits is None:
			return []
		width = max(1, (scalar.bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE)
		return [
			f"\t\tif {held}.len().saturating_sub({placement.offset_bytes})"
			f" < {width} {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
		]

	def _arm_validation(self, struct: ResolvedStruct,
			placement: Placement, variant: Placement | None = None,
			arm: Arm | None = None) -> list[str]:
		"""Validate the arm the discriminant selects, through its own type.

		Nothing did, in any backend: a variant's check was the discriminant
		and nothing else, so every constraint inside an arm was declared by
		the schema and enforced by nobody. Through the arm's own accessor,
		which already refuses the arm that is not present.

		`Err(Error::Version)` is what "not this arm" gets, and it is the only
		one of the accessor's refusals that means nothing to check. Any other
		is the arm the discriminant *did* select failing to fit the frame,
		which is a malformed message and is what `validate` is for
		(invariant 42).
		"""
		inner = self.resolved.structs.get(placement.type_name or "")
		if inner is None:
			return []
		if not inner.layout.is_fixed_size \
				and not has_computable_extent(self.resolved.structs, inner):
			return []

		# One of them, not a run of them. The arm accessor is emitted for an
		# arm that *is* a struct, and this named it for an arm that is a run
		# of one -- so `validate` called `body_run()` for `vrec run[n + 1]`,
		# which the arm emitter had declined a page earlier. A validator
		# naming what its own backend refused to emit is that refusal
		# arriving as a compile error.
		if not self._is_arm_struct(placement):
			return []

		name = _ident(c_name(local_name(struct, placement)))
		# Its present test first, the negation of the one the accessor
		# answers `Version` on: a JSON value opened all five arms, and
		# each absent one found `kind` behind its whitespace (26.1215).
		scrutinee = f"self.{name}()"
		if variant is not None and arm is not None \
				and traverse.discriminant_is_placed(struct, variant):
			present = self._arm_guard(struct, variant, arm, selected=True,
			                          placement=placement)
			if present is not None and present not in ("true", "false"):
				scrutinee = (f"if {unwrap_parens(present)} {{ self.{name}() }}"
				             " else { Err(Error::Version) }")
		return [
			f"\t\t// {placement.path}: the arm the discriminant selects",
			"\t\t// carries its own constraints, and its own validator is",
			"\t\t// what knows them. A different arm is nothing to check;",
			"\t\t// this arm not fitting the frame is malformed.",
			# A located arm is placed from the message, which `validate_in`
			# carries and hands on (26.1044).
			# Each refusal a statement of its own, as `_REFUSES` reads one and
			# as `*which` is set above it: a run of elements whose only
			# refusal was here was never walked, where C and both walkers
			# refused it (26.1602).
			*([f"\t\tmatch self.{name}_view(msg) {{",
			   "\t\t\tOk(arm) => {",
			   # `validate_in` only where the arm reaches a member `at`
			   # places: a plain struct has none (26.1607).
			   f"\t\t\t\tarm."
			   f"{self._element_validate(struct, placement.type_name)}?;"]
			  if placement.located is not None else
			  [f"\t\tmatch {scrutinee} {{",
			   "\t\t\tOk(arm) => {",
			   f"\t\t\t\tarm."
			   f"{self._element_validate(struct, placement.type_name)}?;"]),
			"\t\t\t}",
			"\t\t\tErr(Error::Version) => {}",
			"\t\t\tErr(other) => {",
			"\t\t\t\treturn Err(other);",
			"\t\t\t}",
			"\t\t}",
		]

	def _arm_each(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""An arm's elements, each held to what a member's of that type is: an
		enum's to its names, packed decimal's to digits (26.1790).

		A member's check reads through accessors with no way to refuse; an
		arm's have one, so this asks which arm it is and reads the bytes.
		"""
		kind = traverse.arm_elements(self.enums, placement)
		held = arm_of(struct, placement)
		if held is None:
			return []
		ordered = self._ordering_check(struct, placement, of_an_arm=True)
		start = self._offset_expression(struct, placement)
		size  = (str(placement.size_bits // BITS_PER_BYTE)
		         if placement.is_fixed_size
		         else self._raw_length_expression(struct, placement))
		if ordered:
			ordered = [f"\t\tif {self._arm_present(struct, *held)} {{",
			           *[f"\t{line}" if line else line for line in ordered],
			           "\t\t}"]
		if kind is None or start is None or size is None:
			return ordered
		scalar = placement.scalar
		assert scalar is not None
		width = scalar.bits // BITS_PER_BYTE
		if kind == "digits":
			said = "every nibble must be a decimal digit"
			loop = "for &v in self.bytes.iter().skip(start).take(size) {"
			bad  = "!situ_rt::bcd_valid(u64::from(v), 2)"
		elif kind in ("zeros", "ones"):
			said = f"reserved [{reserved_stated(placement)}]"
			loop = "for &v in self.bytes.iter().skip(start).take(size) {"
			bad  = "v != 0" if kind == "zeros" else "v != 0xFF"
		else:
			enum  = self.enums[placement.type_name or ""]
			said  = f"every element is a `{enum.name}`"
			known = f"{_pascal(enum.name)}::is_known"
			loop  = ("for &v in self.bytes.iter().skip(start).take(size) {" if width == 1
			         and not scalar.signed else
			         f"for at in (start..start + size).step_by({width}) {{")
			read  = ("v" if width == 1 and not scalar.signed else
			         f"{self._raw_load(placement, scalar, 'at')}"
			         f" as {self._rust_type(scalar)}")
			bad   = f"!{known}({read})"
		return [
			f"\t\t// {placement.path}: {said}, where the message",
			f"\t\t// holds it ({'26.1790' if kind in ('enum', 'digits') else '26.1843'}).",
			f"\t\tif {self._arm_present(struct, *held)} {{",
			f"\t\t\tlet start = {self._unparen(start)};",
			f"\t\t\tlet size  = {self._unparen(size)};",
			"\t\t\tif size > situ_rt::remaining(self.bytes.len(), start) {",
			"\t\t\t\treturn Err(Error::Bounds);",
			"\t\t\t}",
			f"\t\t\t{loop}",
			f"\t\t\t\tif {bad} {{",
			"\t\t\t\t\treturn Err(Error::Constraint);",
			"\t\t\t\t}",
			"\t\t\t}",
			"\t\t}",
			*ordered,
		]

	def _arm_member_checks(self, struct: ResolvedStruct, variant: Placement,
			arm: Arm, placement: Placement) -> list[str]:
		"""A FIELD arm's own constraints, behind the discriminant.

		`_arm_validation` above does this for a STRUCT arm by calling the
		arm's accessor and passing over `Error::Version`. A field arm has no
		nested type to validate through: it is a scalar or a span, so its
		`[max]`, its `[must_eq]` and a byte-run enum's membership were
		declared by the schema and enforced by no backend (26.414) --
		while `situc gen-checks` wrote a test asserting they were, so two
		generators disagreed about one schema.

		They were SUPPRESSED rather than gated, and the reason is recorded
		on C's equivalent branch: `example/packet` emitted the `connect`
		arm's magic inline and refused every packet that was not a CONNECT,
		whatever the discriminant said. **The answer to a check asked
		unconditionally is to ask it conditionally**, not to delete it --
		so what is new here is the condition, and neither shape below
		writes a comparison of its own:

		  * A SPAN -- a byte-run enum's membership, or `[must_eq]` on a run
		    -- reuses `_pinned_run_check` under `_arm_guard`. A second byte
		    comparison would be two places that have to agree about what
		    `[must_eq = "BM" | "MZ"]` means.
		  * A SCALAR goes through the arm's own accessor, which already
		    refuses `Error::Version` for the arm that is not present, and
		    hands the value to `_attr_checks` as a local -- a route that
		    helper's docstring already names ("a raw load, an infallible
		    `_value`, a bound local"). Any other error is the arm the
		    discriminant DID select failing to fit, which is malformed and
		    is carried out (invariant 42), exactly as `_arm_validation`
		    carries it out for a struct arm.
		"""
		scalar = placement.scalar
		guard  = self._arm_guard(struct, variant, arm, selected=True,
		                         placement=placement)
		# Read inside a region, whose own struct asks it (26.1840, 26.1900).
		if guard is None or traverse.framed_inside(struct, placement):
			return []
		name = _ident(c_name(local_name(struct, placement)))

		pinned = pinned_runs(placement)
		if pinned is not None:
			inner = self._pinned_run_check(struct, placement, name, pinned)
			# A note rather than a check: `_pinned_run_check` declines where
			# it cannot resolve the offset, and an `if` wrapped round a
			# comment is an empty block that refuses nothing.
			if not any(_REFUSES.match(one) for one in inner):
				return []
			return [
				f"\t\t// {placement.path}: checked where the discriminant",
				"\t\t// selects this arm, and nothing to check where it does",
				"\t\t// not.",
				f"\t\tif {guard} {{",
				*[f"\t{one}" for one in inner],
				"\t\t}",
			]

		# A DELIMITED arm: its terminator, its `[encoding]`, its token set
		# (26.423). The member's own check, wrapped, for the same reason the
		# branches around it wrap rather than rewrite.
		#
		# It had nothing at all, in every backend, because a delimited
		# member's checks are written by `_delimiter_checks` and that
		# function drops a dotted path -- right for an element inside a run,
		# wrong for an arm, which no other route reaches.
		#
		# A delimited run of RECORDS has no `_terminated` to ask: no
		# accessor reaches into one, and the variant's check walks it
		# (26.781).
		if placement.delimiters \
				and not is_struct_run(self.resolved.structs, placement):
			inner = self._delimiter_checks(struct, placement, for_arm=True)
			if not any(_REFUSES.match(one) for one in inner):
				return []
			return [
				f"\t\t// {placement.path}: checked where the discriminant",
				"\t\t// selects this arm, and nothing to check where it does",
				"\t\t// not.",
				f"\t\tif {guard} {{",
				*[f"\t{one}" if one.strip() else one for one in inner],
				"\t\t}",
			]

		# A run of WIDE values carrying an encoding -- `[encoding =
		# utf16be]` over a `u16` run (26.422). `_utf16_checks` reads the
		# message bytes from a static offset rather than through an
		# accessor, so unlike the byte-run branch below there is nothing to
		# bind: the discriminant test is the whole gate.
		#
		# Split out because a `u16` arm has no slice accessor at all -- the
		# element is ValueConverted -- so the `if let Ok(span)` shape below
		# names a method this backend does not emit.

		# A PAD arm, which is a reserved RUN: every byte of the aligned
		# span has to be zero (26.848's other half). Read INLINE from the
		# span -- there is no accessor at all, 26.853 having declined the
		# one that read a single byte of it.
		if placement.pad_to is not None:
			return self._arm_pad_check(struct, placement, guard)

		# A fixed-width TEXT NUMBER arm (26.850). Its digits, its
		# spelling and its declared range were asked by none of the six
		# readers: the wide-values branch below takes it for a run and
		# answers only about `[encoding]`, the scalar branch after that
		# excludes anything with a count, and the packer's arm pass drops
		# everything that is not `CONSTRAINED`.
		#
		# Before the wide branch rather than after, which is where the C++
		# port put it first and got nothing: a `decimal u32 code[3]` IS a
		# run of wide values by that branch's test, so it matched, found no
		# encoding to check and returned. A clause after a branch that
		# already claims the construct is a clause that never runs.
		if placement.radix is not None and not placement.delimiters:
			return self._arm_text_number(struct, placement, guard)

		if scalar is not None and scalar.bits != BITS_PER_BYTE \
				and (placement.array_count is not None
				     or data_sized(placement)):
			inner = self._utf16_checks(struct, placement, scalar)
			if inner:
				return [
					f"\t\t// {placement.path}: checked where the"
					" discriminant",
					"\t\t// selects this arm, and nothing to check where it"
					" does not.",
					f"\t\tif {guard} {{",
					*[f"\t{one}" for one in inner],
					"\t\t}",
				]
			return []

		# A BYTE-RUN arm's span constraints (26.422). Its getter answers
		# `Result<&[u8]>`, so the gate is the `Ok` binding rather than the
		# `match` a scalar arm uses, and the binding is what the checks
		# read. This backend emitted nothing for such an arm, so a
		# `[nul_terminated]` arm with no terminator validated clean --
		# while C asked every arm's question of every message and refused
		# the ones that were fine.
		if scalar is not None and scalar.bits == BITS_PER_BYTE \
				and placement.array_count is not None \
				and placement.sized_by is None \
				and not data_sized(placement) \
				and self._offset_expression(struct, placement) is not None:
			inner = self._array_checks(struct, placement, name, "span")
			if not inner:
				return []
			return [
				f"\t\t// {placement.path}: the arm the discriminant selects",
				"\t\t// carries its own constraints. A different arm is"
				" nothing",
				"\t\t// to check, which is what the getter's"
				" `Error::Version` says.",
				f"\t\tif let Ok(span) = self.{name}() {{",
				*[f"\t{one}" for one in inner],
				"\t\t}",
			]

		# A byte run the MESSAGE sizes, whose `[encoding]` every branch above
		# passed by (26.1540). Through the arm's accessor, as its `[chars]`
		# are read.
		if scalar is not None and scalar.bits == BITS_PER_BYTE \
				and (placement.sized_by is not None or data_sized(placement)) \
				and self._offset_expression(struct, placement) is not None:
			named = next((attr for attr in placement.attrs
			              if attr.name == "encoding"), None)
			spelling = getattr(named.value, "name", None) if named else None
			inner = ([f"\t\tif !situ_rt::{spelling}_valid(said) {{",
			          "\t\t\treturn Err(Error::Constraint);", "\t\t}"]
			         if spelling in ("ascii", "utf8", "utf16le", "utf16be") else
			         self._declared_encoding_checks(struct, placement, named,
			                                        "said"))
			if not inner:
				return []
			return [
				f"\t\t// {placement.path}: its encoding, where it is selected.",
				f"\t\tmatch self.{name}() {{",
				"\t\t\tOk(said) => {",
				*[f"\t\t{one}" for one in inner],
				"\t\t\t}",
				"\t\t\tErr(Error::Version) => {}",
				"\t\t\tErr(other) => return Err(other),",
				"\t\t}",
			]

		# The scalar arm an accessor IS emitted for, and only that one. A
		# run of values or a message-sized span has a different accessor
		# shape, and naming this one for them is a validator calling what
		# its own backend declined to emit -- which is the fault
		# `_arm_validation` records one method up, as a compile error.
		if scalar is None or placement.array_count is not None \
				or placement.sized_by is not None \
				or data_sized(placement):
			return []
		if self._offset_expression(struct, placement) is None:
			return []

		mine: list[str] = []

		# A RESERVED arm's policy, which neither route asked (26.848): the
		# validate loop does not reach an arm's member, and this branch
		# asked the enum and the bounds only. Against the bound local
		# rather than a raw read, the `match` above having settled that
		# this arm is the one the discriminant selects.
		want = reserved_want(placement)
		if want is not None:
			mine.extend([
				f"\t\t// {placement.path} is reserved"
				f" [{reserved_stated(placement)}] (section 8.8)",
				f"\t\tif value != {want} {{",
				"\t\t\treturn Err(Error::Constraint);",
				"\t\t}",
			])

		enum = self.enums.get(placement.type_name or "")
		if enum is not None \
				and enum.effective_default is ast.EnumDefault.ERROR:
			mine.extend([
				f"\t\tif !{_pascal(enum.name)}::is_known(value) {{",
				"\t\t\treturn Err(Error::Constraint);",
				"\t\t}",
			])
		mine.extend(self._attr_checks(struct, placement, "value"))
		if not mine:
			return []

		# The BITS accessor where the arm is enum-typed, because every
		# check below is about the number: `is_known` takes the backing
		# integer and `_attr_checks` compares against one. The getter now
		# answers `Option<T>` (26.420), which is right for a reader and is
		# not what a check asks -- and the member path already passes a raw
		# read to the same two helpers for the same reason.
		#
		# Found by compiling: `Level::is_known(value)` stopped type-checking
		# the moment the getter's type changed, which is the good direction.
		# A backend whose validator had taken the value less strictly would
		# have gone on compiling and asked the question of the wrong thing.
		reads = f"{name}_bits" if placement.type_name in self.enums else name
		return [
			f"\t\t// {placement.path}: the arm the discriminant selects",
			"\t\t// carries its own constraints. A different arm is nothing",
			"\t\t// to check, which is what the accessor's `Error::Version`",
			"\t\t// says.",
			f"\t\tmatch self.{reads}() {{",
			"\t\t\tOk(value) => {",
			*[f"\t\t{one}" for one in mine],
			"\t\t\t}",
			"\t\t\tErr(Error::Version) => {}",
			"\t\t\tErr(other) => return Err(other),",
			"\t\t}",
		]

	def _arm_pad_check(self, struct: ResolvedStruct,
			placement: Placement, present: str) -> list[str]:
		"""A pad arm: every byte of the aligned span is zero (26.853)."""
		width = (placement.size_bits or 0) // BITS_PER_BYTE
		start = self._offset_expression(struct, placement)
		if not width or start is None:
			return []

		name = c_name(local_name(struct, placement))
		return [
			f"\t\t// {placement.path} is reserved, and a pad is a run:",
			"\t\t// every byte of it is zero where the discriminant",
			"\t\t// selects this arm, and nothing to check where it does",
			"\t\t// not.",
			f"\t\tif {present} {{",
			f"\t\t\tlet {name}_at = {start};",
			f"\t\t\tif self.bytes.len() < {name}_at + {width} {{",
			"\t\t\t\treturn Err(Error::Bounds);",
			"\t\t\t}",
			f"\t\t\tif self.bytes[{name}_at..{name}_at + {width}]",
			"\t\t\t\t\t.iter().any(|one| *one != 0) {",
			"\t\t\t\treturn Err(Error::Constraint);",
			"\t\t\t}",
			"\t\t}",
		]

	def _arm_text_number(self, struct: ResolvedStruct,
			placement: Placement, present: str) -> list[str]:
		"""A fixed-width text number arm: digits, spelling, declared range.

		Read INLINE, from the span: no backend reaches into the member, so
		there is no fallible getter to ask -- only the infallible `_value`
		the offset arithmetic needs, which answers zero for bytes that are
		not digits, so a check resting on it could not fail.
		"""
		scalar = placement.scalar
		limit  = placement.radix_max or 0
		start  = self._offset_expression(struct, placement)
		name   = c_name(local_name(struct, placement))
		width  = str(placement.array_count or 0)
		wide: list[str] = []
		short  = f"self.bytes.len() < {name}_at + {width}"
		if data_sized(placement):
			counted = self._raw_length_expression(struct, placement)
			if counted is None:
				return []
			width = f"{name}_size"
			wide  = [f"\t\t\tlet {width} = {self._unparen(counted)};"]
			short = (f"{width} > situ_rt::remaining(self.bytes.len(),"
			         f" {name}_at)")
		if scalar is None or width == "0" or start is None:
			return []

		asked = f"({name}_parsed as i64)" if scalar.signed \
			else f"{name}_parsed"
		inner = self._attr_checks(struct, placement, asked)
		spell = ([f"\t\t\tif !situ_rt::{_spell(placement)}("
		          f"&self.bytes[{name}_at..{name}_at + {width}],"
		          f" {placement.radix}{_rules(placement)}) {{",
		          "\t\t\t\treturn Err(Error::Constraint);",
		          "\t\t\t}"]
		         if spelling_check(placement) else [])

		read  = (f"situ_rt::{_uint_parser(placement)}(",
		         f"\t\t\t\t\t&self.bytes[{name}_at..{name}_at + {width}],"
		         f" {placement.radix}, {limit})")
		# A value no rule asks is one `rustc -D warnings` calls unused.
		parse = ([f"\t\t\tlet {name}_parsed = match {read[0]}",
		          f"{read[1]} {{",
		          "\t\t\t\tSome(value) => value,",
		          "\t\t\t\tNone => return Err(Error::Constraint),",
		          "\t\t\t};"]
		         if any(f"{name}_parsed" in one for one in inner) else
		         [f"\t\t\tif {read[0]}",
		          f"{read[1]}.is_none() {{",
		          "\t\t\t\treturn Err(Error::Constraint);",
		          "\t\t\t}"])

		return [
			f"\t\t// {placement.path}: checked where the discriminant",
			"\t\t// selects this arm, and nothing to check where it does",
			"\t\t// not. The span has to be in the frame first: a struct's",
			"\t\t// minimum is its shortest arm's, and a slice of a short",
			"\t\t// one would panic rather than refuse.",
			f"\t\tif {present} {{",
			f"\t\t\tlet {name}_at = {start};",
			*wide,
			f"\t\t\tif {short} {{",
			"\t\t\t\treturn Err(Error::Bounds);",
			"\t\t\t}",
			*spell,
			*parse,
			*[f"\t{one}" for one in inner],
			"\t\t}",
		]

	def _is_arm_struct(self, placement: Placement) -> bool:
		"""Whether an arm is one struct rather than a run of them.

		The same question C and C++ ask before naming an arm's accessor, and
		the same answer: a bracket after the type makes it a run, whichever
		way the count is written.
		"""
		return (placement.array_count is None
		        and not placement.delimiters
		        and placement.repeat_while is None
		        and not data_sized(placement))

	def _arm_fits_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The arm the discriminant selects has to fit the frame it is in.

		A variant was outside the length checks in all four backends -- a DNS
		label declaring 55 bytes in a five-byte frame is the same lie
		`u8 opts[hdr.length]` tells. The accessors clamp it (26.35); this is
		the other half, without which clamping turns a lie into a truncation.

		Through the accessor rather than by re-deriving the discriminant test:
		it refuses the arm that is not present and clamps the one that is, so
		a short answer is the mismatch.
		"""
		scalar = placement.scalar
		if placement.sized_by is None or scalar is None:
			return []
		if scalar.bits != BITS_PER_BYTE:
			return []
		declared = self._length_expression(struct, placement)
		if declared is None:
			return []

		name = _ident(c_name(local_name(struct, placement)))
		return [
			f"\t\t// {placement.path}: the arm the discriminant selects has to",
			"\t\t// fit the frame. The accessor clamps; this is where a message",
			"\t\t// that does not fit is called malformed.",
			f"\t\tif let Ok(held) = self.{name}() {{",
			f"\t\t\tif held.len() < ({declared}) {{",
			"\t\t\t\treturn Err(Error::Bounds);",
			"\t\t\t}",
			"\t\t}",
		]

	def _tlv_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A `tlv` region's items fill it exactly (26.737), through the
		`_whole` the cursor block defines beside the walk."""
		if "." in placement.path[len(struct.name) + 1:]:
			return []
		grammar = placement.tlv_grammar
		if placement.kind != "tlv" or grammar is None or not grammar.walkable:
			return []
		if self._offset_expression(struct, placement) is None:
			return []
		name = c_name(local_name(struct, placement))
		return [
			f"\t\t// {placement.path}: every item is whole and admitted, to"
			" the end",
			"\t\t// of the region (26.737).",
			# Not `?;`: the id is set on the line before a refusal, and a
			# `?` line is one whether it refuses or not, so a passing check
			# would leave `*which` naming this member rather than NO_CHECK.
			f"\t\tif let Err(e) = self.{name}_whole"
			+ ("_within(situ_deep) {" if traverse.follows_itself(
				self.schema, self.resolved.structs, placement) else "() {"),
			"\t\t\treturn Err(e);",
			"\t\t}",
		]

	def _least_run_check(self, struct: ResolvedStruct, placement: Placement,
			element: ResolvedStruct) -> list[str]:
		"""A run of elements nobody can step over, held to what is known: as
		many as the count declares, each of its minimum. `validate` took two
		declared elements over an empty frame for well formed (26.1382)."""
		least = element.layout.size_bytes
		local = local_name(struct, placement)
		base  = self._offset_expression(struct, placement)
		if not least or base is None or "." in local \
				or arm_of(struct, placement) is not None:
			return []
		room  = f"self.bytes.len().saturating_sub({self._unparen(base)})"
		count = (str(placement.array_count)
		         if placement.array_count is not None
		         else f"self.{_composed(c_name(local) + '_count')}()")
		test  = (f"{room} != 0 && {room} < {least}"
		         if placement.sized_by == "remaining"
		         else f"{room} / {least} < {count}")
		return [
			f"\t\t// {placement.path}: no `{element.name}` can be measured, and"
			" each is",
			f"\t\t// {least} bytes at least (26.1382).",
			f"\t\tif {test} {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
		]

	def _run_fits_call(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`check`'s call to a counted run's `_fits`, or nothing.

		Keyed on the same shape the definition is. A LITERAL count reaches
		none of the branches below, so the predicate was emitted and never
		called -- found by the walker disagreeing (26.676).
		"""
		element = self.resolved.structs.get(placement.type_name or "")
		if (element is None
				or not is_counted_run(self.resolved.structs, placement)):
			return []
		if not steps_over(self.resolved.structs, placement, element):
			return self._least_run_check(struct, placement, element)
		# `is_counted_run` admits a `[remaining]` run -- mqtt's
		# `subscription filters[remaining]` -- and this asks no further: the
		# definition walks one to the end of the frame (26.736). It used to
		# decline it, as having no count to fall short of.
		member = _composed(local_name(struct, placement) + "_fits")
		return [
			f"\t\t// {placement.path}: every element the count declares is",
			"\t\t// in the frame. No span check can see this -- a span is"
			" how",
			"\t\t// far the run REACHED (26.676).",
			f"\t\tif !self.{member}() {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
		]

	def _varint_whole(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A single varint has to be whole inside the frame.

		Its length is in its own bytes, so it declares none `_fits_check`
		can hold against the frame, and at a constant offset it was not
		asked about at all -- the shape of 26.776 and 26.777 once more.
		`u8 k; lv v;` with `01 80`, a continuation byte and then the end,
		validated clean in all four while `required` asked for a third
		byte. `_len` answers zero for a varint it cannot read whole, which
		is the test (26.778). A run of them has its own (26.742).
		"""
		if placement.varint is None or is_varint_run(placement) \
				or not self._reads_varint(placement):
			return []
		width = "self." + _composed(c_name(local_name(struct, placement)) + "_len") + "()"
		return [
			f"\t\t// {placement.path}: a varint whose bytes run out before",
			"\t\t// it ends is not one (26.778).",
			f"\t\tif {width} == 0 {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
		]

	def _variant_fits(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The arm a variant selects must fit the frame it is in.

		A variant whose arms differ in size declares no length and may sit
		at a constant offset, so it fell between both branches of
		`_fits_check` as a coded region did (26.776): `case 1: u32 four;`
		selected in a two-byte message validated clean in all four while
		the arm's own accessor refused it and `required` asked for five
		bytes (26.777).

		Where an arm holds a run of records each arm is asked on its own
		instead (26.689): C's says why its walk is not enough.
		"""
		# One size at every version it is there is still none in an older
		# message, so the frame's minimum does not count it (26.1790).
		fixed = placement.is_fixed_size \
			and not has_a_versioned_arm(struct, placement)
		if placement.kind != "variant" \
				or fixed and not traverse.states_its_size(placement):
			return []
		# A variant of pads aligns and reads nothing, and what it aligns for
		# is asked this question itself (26.889).
		if arm_alignments(struct, placement) is not None:
			return []
		length = self._variant_length(struct, placement, measured=False)
		base   = self._offset_expression(struct, placement)
		if base is None:
			return []
		if length is None:
			return self._arm_caps(struct, placement, base, None) \
				+ self._arms_fit(struct, placement, base)
		# A size the schema writes: C's says why (26.1900).
		return ([] if fixed and placement.offset_bits is not None else [
			f"\t\t// {placement.path}: the arm the discriminant selects",
			"\t\t// has to fit the frame (26.777).",
			f"\t\tif self.bytes.len().saturating_sub({base}) < ({length}) {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
		]) + self._arm_strides(struct, placement, length) \
		  + self._arm_caps(struct, placement, base, length) \
		  + self._sized_arm_runs(struct, placement, base, length)

	def _arm_present(self, struct: ResolvedStruct, placement: Placement,
			arm: Arm) -> str:
		"""The test that this arm is the one the message holds, for a check
		over the arm: the discriminant selects it, and the message's version
		carries it.

		Spelled at each of five sites until 26.1790, and none of them asked
		the version: an arm a message predates is absent (26.424), so a
		check on its bytes judged what the sender never wrote.
		"""
		disc   = self._disc(struct, placement)
		others = [one.value for one, _ in arm_members(struct, placement)
		          if one.value is not None]
		if arm.value is not None:
			when = _is(disc, arm.value)
		elif others:
			when = " && ".join(_is_not(disc, value)
			                   for value in others)
		else:
			when = "true"
		for held, member in arm_members(struct, placement):
			if held is arm and member is not None and member.since \
					and member.version_field:
				reads = self._over_fields(struct, member.version_field, "self")
				newer = f"{reads} >= {member.since}"
				when  = newer if when == "true" else f"({when}) && {newer}"
		return when

	def _sized_arm_runs(self, struct: ResolvedStruct, placement: Placement,
			base: str, length: str) -> list[str]:
		"""A run of records an arm of a sized variant holds, walked to the
		end the variant states before any of its elements is validated.

		C's `_sized_arm_runs` says why (26.1683): `_arms_fit`'s walk, with
		the variant's end for the frame's.
		"""
		arms  = arm_members(struct, placement)
		lines: list[str] = []
		for arm, member in arms:
			if member is None or not is_struct_run(self.resolved.structs,
			                                       member):
				continue
			walk = (self._arm_run_walk(struct, member, base)
			        or self._arm_ended_walk(struct, member, base, 0))
			if walk is None:
				continue
			when = self._arm_present(struct, placement, arm)
			lines.extend([
				f"\t\t// {member.path}: the run as the arm's frame ends it,",
				"\t\t// before its elements (26.1683).",
				f"\t\tif {when} {{",
				"\t\t\tlet arm_end = usize::saturating_add("
				f"{self._unparen(base)}, {self._unparen(length)})"
				".min(self.bytes.len());",
				*[_framed_by_arm(line) for line in walk],
				"\t\t}",
			])
		return lines

	def _arm_caps(self, struct: ResolvedStruct, placement: Placement,
			base: str, length: str | None) -> list[str]:
		"""An arm that is a `[remaining] max N` run of elements of one size
		holds no more than N, of the variant's stated size or of what the
		frame leaves (26.1803)."""
		found = traverse.arm_caps(self.resolved.structs, struct, placement)
		if not found:
			return []
		room  = (length if length is not None
		         and traverse.states_its_size(placement)
		         else f"situ_rt::remaining(self.bytes.len(), {base})")
		lines: list[str] = []
		for arm, member, most in found:
			when = self._arm_present(struct, placement, arm)
			lines.extend([
				f"\t\t// {member.path}: its declared cap, {member.remaining_cap}"
				" elements (26.1803).",
				f"\t\tif ({when}) && ({room}) > {most} {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
			])
		return lines

	def _arm_strides(self, struct: ResolvedStruct, placement: Placement,
			length: str) -> list[str]:
		"""A sized variant's arm holding a `[remaining]` run of fixed
		elements is whole elements, as such a run is at the top level
		(26.736, 26.1164)."""
		found = arm_remaining_strides(self.resolved.structs, struct,
		                              placement)
		windows = traverse.arms_in_a_window(self.resolved.structs, struct,
		                                    placement)
		if not found and not windows:
			return []
		lines: list[str] = []
		for arm, stride in found:
			when = self._arm_present(struct, placement, arm)
			lines.extend([
				f"\t\t// {placement.path}: the arm is whole {stride}-byte elements",
				f"\t\tif ({when}) && ({length}) % {stride} != 0 {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
			])
		for arm, member, fixed in windows:
			when = self._arm_present(struct, placement, arm)
			needs = (str(fixed) if fixed is not None
			         else self._raw_length_expression(struct, member))
			if needs is None:
				continue
			lines.extend([
				f"\t\t// {member.path}: the arm is inside the size the variant"
				" states",
				f"\t\tif ({when}) && ({length}) < ({needs}) {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
			])
		return lines

	def _arm_tails(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""What follows a variant no backend measures, after its elements:
		one whose arm is a run of records that say no length (26.1877).

		`_arms_fit`'s second pass. The members after such a variant are
		placed by nothing, so the arm's check holds them; it did so in the
		same pass as the arm's own frame, which put them ahead of the arm's
		elements -- where both walkers, like the top level, reach them
		last. A cut `kv` in an arm then answered BOUNDS for the tail in the
		four and CONSTRAINT for the record in the walkers (26.790).
		"""
		if placement.kind != "variant" or placement.is_fixed_size \
				or self._variant_length(struct, placement) is not None:
			return []
		base = self._offset_expression(struct, placement)
		if base is None:
			return []
		return self._arms_fit(struct, placement, base, tails=True)

	def _arms_fit(self, struct: ResolvedStruct, placement: Placement,
			base: str, tails: bool = False) -> list[str]:
		"""Each arm held to the frame on its own, where no one length can be.

		C's `_arms_fit` says why: an arm holding a counted run of records
		has no closed-form length, so `check` said nothing about any arm
		and a record overrunning the message validated clean (26.689).
		"""
		arms  = arm_members(struct, placement)
		# What follows the variant is placed by nothing, so it is held to
		# the frame here, arm by arm, where it is fixed-size (26.779).
		tail  = fixed_tail_bytes(struct, placement) or 0
		# Two passes: the arm's own frame first, and the tail only after
		# the arm's elements, in `_arm_tails` (26.790).
		if not tails:
			tail = 0
		elif not tail:
			return []
		lines: list[str] = []
		for arm, member in arms:
			if member is None:
				continue
			when = self._arm_present(struct, placement, arm)
			walk = self._arm_run_walk(struct, member, base, tail)
			if walk is not None:
				lines.extend([
					f"\t\t// {member.path}: every record the count declares",
					"\t\t// is in the frame. No accessor walks a run in an",
					"\t\t// arm, so this does (26.689).",
					f"\t\tif {when} {{",
					*walk,
					"\t\t}",
				])
				continue
			walk = self._arm_ended_walk(struct, member, base, tail)
			if walk is not None:
				lines.extend([
					f"\t\t// {member.path}: what follows the variant is in",
					"\t\t// the frame, after the run as far as it reaches",
					"\t\t// (26.785).",
					f"\t\tif {when} {{",
					*walk,
					"\t\t}",
				])
				continue
			if member.is_fixed_size and member.size_bits == 0:
				continue		# nothing to fit
			if member.is_fixed_size:
				length = str(member.size_bits // BITS_PER_BYTE)
			else:
				rendered = self._length_expression(struct, member)
				if rendered is None:
					continue
				length = self._unparen(rendered)
			lines.extend([
				f"\t\t// {member.path}: the arm the discriminant selects",
				"\t\t// has to fit the frame (26.777, 26.689).",
				f"\t\tif {when} && self.bytes.len().saturating_sub("
				f"{self._unparen(base)}) < {length}{f' + {tail}' if tail else ''} {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
			])
		return lines

	def _arm_run(self, struct: ResolvedStruct, placement: Placement,
			base: str, refuse: list[str]) -> list[str]:
		"""A run of records in an arm: how many, one by its number, and the
		next one. C's `_arm_run` says why (26.2064)."""
		variant = own_variant_of(struct, placement)
		if variant is None:
			return []
		framed = variant.size_expr is not None
		ends: list[str] = []
		if variant.size_expr is not None:
			size = self._over_fields(struct, variant.size_expr, "self",
			                         cast="i64", bounded=True)
			ends = ["\t\tlet arm_end = usize::saturating_add("
			        f"{self._unparen(base)}, situ_rt::nonneg({size}))"
			        ".min(self.bytes.len());"]

		def walked(each: list[str]) -> list[str]:
			walk = self._element_validation(
				struct, placement, base, each=each,
				limit="arm_end" if framed else "self.bytes.len()")
			return [_framed_by_arm(line) for line in walk] \
				if framed else walk

		whole = walked([])
		if not whole:
			return []
		name  = c_name(local_name(struct, placement))
		inner = _pascal(placement.type_name or "")
		held  = self._child_fields(struct, placement, index="n")
		if traverse.one_stride(self.resolved.structs, placement):
			end   = "arm_end" if framed else "self.bytes.len()"
			room  = f"situ_rt::remaining({end}, {self._unparen(base)}) / {inner}::SIZE"
			if placement.sized_by != "remaining":
				room = (f"usize::min({self._count_expression(struct, placement)},"
				        f"\n\t\t\t{room})")
			count = _composed(name + "_count")
			made  = (f"Ok({inner} {{ bytes: &self.bytes[at..at + {inner}::SIZE]"
			         f"{held} }})")
			return [
				f"\tpub fn {count}(&self) -> Result<usize> {{",
				*refuse, *ends, f"\t\tOk({room})", "\t}", "",
				"\t/// Record `index`, found by its number.",
				f"\tpub fn {name}(&self, index: usize) -> Result<{inner}<'_>> {{",
				f"\t\tif index >= self.{count}()? {{",
				"\t\t\treturn Err(Error::Bounds);", "\t\t}",
				*(["\t\tlet n = index;"]
				  if traverse.hands_its_index(placement) else []),
				f"\t\tlet at = {base} + index * {inner}::SIZE;",
				f"\t\t{made}", "\t}", "",
				"\t/// The record after the one `cursor` last handed out, or the",
				"\t/// first for a default cursor; `Error::Bounds` once the run is",
				"\t/// over.",
				f"\tpub fn {_composed(name + '_next')}(&self, cursor: &mut"
				f" situ_rt::Cursor) -> Result<{inner}<'_>> {{",
				"\t\tif cursor.n == 0 {",
				f"\t\t\tcursor.total = self.{count}()?;", "\t\t}",
				"\t\tif cursor.n >= cursor.total {",
				"\t\t\treturn Err(Error::Bounds);", "\t\t}",
				f"\t\tlet at = if cursor.n == 0 {{ {self._unparen(base)} }}"
				f" else {{ cursor.at + {inner}::SIZE }};",
				*(["\t\tlet n = cursor.n;"]
				  if traverse.hands_its_index(placement) else []),
				"\t\tcursor.at = at;",
				"\t\tcursor.n += 1;",
				f"\t\t{made}", "\t}",
			]
		body  = [
			f"\tpub fn {name}(&self, index: usize) -> Result<{inner}<'_>> {{",
			*refuse, *ends,
			*walked([
				"\t\t\tif n == index {",
				f"\t\t\t\treturn Ok({inner} {{ bytes:"
				f" &self.bytes[at..at + size]{held} }});",
				"\t\t\t}",
			]),
			"\t\tErr(Error::Bounds)",
			"\t}",
		]
		return [
			f"\tpub fn {_composed(name + '_count')}(&self) -> Result<usize> {{",
			*refuse, *ends, *whole,
			"\t\tOk(n)",
			"\t}",
			"",
			"\t/// Record `index`, walked to from the first. For all of them in",
			f"\t/// turn, `{_composed(name + '_next')}`.",
			*body,
			*self._cursor_of(_composed(name + "_next"), inner, body),
		]

	def _arm_run_elements(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Every element of a run of structs in an arm, under its value.

		C's `_arm_run_elements` says why: the element walk from where the
		variant starts, after the arm is held to the frame, naming the
		variant (26.790).
		"""
		if placement.kind != "variant" or "." in placement.path[
				len(struct.name) + 1:]:
			return []
		base = self._offset_expression(struct, placement)
		if base is None:
			return []
		arms  = arm_members(struct, placement)
		lines: list[str] = []
		for arm, member in arms:
			if member is None or not is_struct_run(self.resolved.structs,
			                                       member):
				continue
			# A variant that states its size frames its arm (openmlx4,
			# 2026-11-19); C's `_arm_run_elements` says why.
			if placement.size_expr is not None:
				size = self._over_fields(struct, placement.size_expr, "self",
				                         cast="i64", bounded=True)
				walk = self._element_validation(
					struct, member, base, limit="arm_end",
					# A record past the variant ends a `while` or a
					# delimited run, as it does anywhere (26.680).
					overrun=(member.repeat_while is None
					         and not member.delimiters))
				# A `while` or delimited run's walk reads the frame's end
				# as the view's: the variant's goes in its place (26.1683).
				walk = [
					"\t\t{",
					"\t\t\tlet arm_end = usize::saturating_add("
					f"{self._unparen(base)}, situ_rt::nonneg({size}))"
					".min(self.bytes.len());",
					*[_framed_by_arm(line) for line in walk],
					"\t\t}",
				] if walk else walk
			else:
				walk = self._element_validation(struct, member, base)
			if not any(_REFUSES.match(one) for one in walk):
				continue
			when = self._arm_present(struct, placement, arm)
			lines.extend([
				f"\t\tif {when} {{",
				*[f"\t{line}" if line else line for line in walk],
				"\t\t}",
			])
		return lines

	def _run_ended_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A run a terminator ends has it, or the frame stopped early (26.926)."""
		if classify(struct, placement, self.structs) not in (
				Member.RECORD_RUN, Member.REPEAT_WHILE) \
				or not asks_its_end(placement):
			return []
		element = self.resolved.structs.get(placement.type_name or "")
		if element is None or self._no_element_extent(element) \
				or self._offset_expression(struct, placement) is None:
			return []
		base = c_name(local_name(struct, placement))
		return [f"\t\tif !self.{_composed(f'{base}_ended')}() {{",
		        "\t\t\treturn Err(Error::Constraint);",
		        "\t\t}"]

	def _indexed_elements(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Every element an `indexed` region's table reaches, validated.

		C's `_indexed_elements` says why, and why an entry the frame holds no
		element at is BOUNDS (26.792).
		"""
		element = self.resolved.structs.get(placement.type_name or "")
		if (element is None
				or (arguments(element) and not placement.arguments)
				or (not element.layout.is_fixed_size
				    and not has_computable_extent(self.resolved.structs,
				                                  element))):
			return []
		# Where it is, whatever the element asks: C's 26.1380.
		asks = self._element_refuses(element)
		name = c_name(local_name(struct, placement))
		msg  = "msg, " if self._rooted_table(placement) else ""
		return [
			f"\t\t// {placement.path}: each `{element.name}` its table"
			" reaches,",
			"\t\t// through its own validator (26.792).",
			f"\t\tfor i in 0..self.{_composed(f'{name}_count')}() {{",
			*([f"\t\t\tlet one = match self.{_composed(f'{name}_at')}({msg}i) {{",
			   "\t\t\t\tOk(one) => one,",
			   "\t\t\t\tErr(_) => return Err(Error::Bounds),",
			   "\t\t\t};",
			   "\t\t\tif let Err(e) = one."
			   f"{self._element_validate(struct, element.name)} {{",
			   "\t\t\t\treturn Err(e);",
			   "\t\t\t}"] if asks else
			  [f"\t\t\tif self.{_composed(f'{name}_at')}({msg}i).is_err() {{",
			   "\t\t\t\treturn Err(Error::Bounds);",
			   "\t\t\t}"]),
			"\t\t}",
		]

	def _element_refuses(self, element: ResolvedStruct) -> bool:
		"""Whether `element`'s `check` can refuse anything, so a run of it
		gains an id (26.789).

		Memoised, and a struct already on the path answers yes: a recursive
		element's checks include its own run's element walk, which asks
		this again, so the question has to be cut where it meets itself --
		as `has_computable_extent` cuts it (26.791).
		"""
		memo = self._refuses_memo
		if element.name not in memo:
			memo[element.name] = True
			# A `refuse` too, which `check` raises after every member: an
			# element refusing only by a rule was never walked, and a run of
			# hull's index entries passed one the walkers refuse (26.993).
			memo[element.name] = any(
				name for name, _ in self._check_groups(element)) or any(
				when.severity is ast.Severity.REFUSE
				for when in traverse.messages(self.schema, element.name))
		return memo[element.name]

	def _element_validation(self, struct: ResolvedStruct,
			placement: Placement, base: str | None = None,
			limit: str = "self.bytes.len()",
			overrun: bool = False,
			each: list[str] | None = None) -> list[str]:
		"""Every element of a run of structs, through its own validator, or
		`each` done at every one of them, for an arm's accessors (26.2064).

		C's `_element_validation` says why and what is left out: the run's
		own walk, each element at the extent that walk gives it, and a
		refusal naming the run (26.789). `limit` and `overrun` are C's: an
		arm of a variant that states its size ends where the variant does,
		and an element past it is `Bounds` (openmlx4, 2026-11-19).
		"""
		element = self.resolved.structs.get(placement.type_name or "")
		if base is None:
			base = self._offset_expression(struct, placement)
		if (element is None or base is None
				# An element taking arguments is validated with the ones
				# the run hands it (0068).
				or (arguments(element) and not placement.arguments)
				or each is None and not self._element_refuses(element)
				or (not element.layout.is_fixed_size
				    and not steps_over(self.resolved.structs, placement,
				                       element))):
			return []
		inner = _pascal(element.name)
		step  = ["\t\t\tat += size;", "\t\t\tn  += 1;"]
		scan: list[str] = []
		more, none = self._steps(placement, limit=limit)
		if placement.repeat_while is not None:
			cap  = ("" if placement.repeat_cap is None
			        else f" && n < {placement.repeat_cap}")
			cond = self._element_condition(element, placement, limit)
			head = [f"\t\twhile at < {limit}{cap} {{"]
			step = [*step,
			        f"\t\t\tif !({cond}) {{",
			        "\t\t\t\tbreak;",
			        "\t\t\t}"]
		elif placement.delimiters:
			head = [f"\t\twhile {self._record_guard(placement)} {{"]
			scan = [
				f"\t\t\tif {self._record_match(placement, lead = traverse.element_lead(self.resolved.structs, placement))} {{",
				"\t\t\t\tbreak;",
				"\t\t\t}",
			]
		elif placement.sized_by == "remaining":
			head = [f"\t\twhile at < {limit} {{"]
		else:
			count = self._count_expression(struct, placement)
			if count is None:
				return []
			head = [f"\t\tlet total: usize = {self._unparen(count)};",
			        f"\t\twhile n < total && {more} {{"]
		size = (f"{inner}::SIZE" if element.layout.is_fixed_size
		        else "element.extent()")
		body = traverse.capped_walk([
			f"\t\tlet mut at = {self._unparen(base)};",
			"\t\tlet mut n  = 0usize;",
			*head,
			*scan,
			# Bound only where something reads it: a fixed element's
			# size is a constant and only a condition asks its fields.
			*([] if element.layout.is_fixed_size
			  and placement.repeat_while is None else
			  [f"\t\t\tlet element = {inner} {{ bytes: &self.bytes[at..]{self._child_fields(struct, placement, index='n')} }};"]),
			f"\t\t\tlet size    = {size};",
			*([f"\t\t\tif {self._unparen(none)} {{",
			   "\t\t\t\tbreak;",
			   "\t\t\t}",
			   f"\t\t\tif size > situ_rt::remaining({limit}, at) {{",
			   "\t\t\t\treturn Err(Error::Bounds);",
			   "\t\t\t}"]
			  if overrun else
			  [f"\t\t\tif {none}"
			   f" || size > situ_rt::remaining({limit}, at) {{",
			   "\t\t\t\tbreak;",
			   "\t\t\t}"]),
			*(each if each is not None else [
			f"\t\t\tif let Err(e) = ({inner} {{ bytes: &self.bytes[at..at + size]{self._child_fields(struct, placement, index='n')} }})"
			f".{self._element_validate(struct, placement.type_name)} {{",
			"\t\t\t\treturn Err(e);",
			"\t\t\t}",
			]),
			*step,
			"\t\t}",
			*([] if each is not None else ["\t\tlet _ = n;"]),
		], placement, "let mut at = ",
			"let run_end = at + usize::min(CAP,"
			" situ_rt::remaining(self.bytes.len(), at));",
			limit, "run_end")
		if each is not None:
			return body
		return [
			f"\t\t// {placement.path}: each `{element.name}` the run holds,",
			"\t\t// through its own validator. A refusal names the run",
			"\t\t// or the variant it is an arm of (26.789, 26.790).",
			"\t\t{",
			*[f"\t{line}" for line in body],
			"\t\t}",
		]

	def _arm_ended_walk(self, struct: ResolvedStruct, member: Placement,
			base: str, tail: int, spans: bool = False) -> list[str] | None:
		"""The tail after an arm's `while` or delimited run of records.

		C's `_arm_ended_walk` says why: the run's own span walk, which an
		arm does not emit, and then the fixed members after the variant
		(26.785). `spans` is the walk with nothing asked behind it.
		"""
		element = self.resolved.structs.get(member.type_name or "")
		# With no tail the walk is asked for the terminator alone (26.926).
		ended = not tail and not spans
		if ((ended and not asks_its_end(member))
				or element is None
				or not is_struct_run(self.resolved.structs, member)
				or (member.repeat_while is None and not member.delimiters)
				or not spans and is_recursive(self.resolved.structs, element.name)
				or self._no_element_extent(element)):
			return None
		inner = _pascal(element.name)
		scan: list[str] = []
		if member.repeat_while is not None:
			cap   = ("" if member.repeat_cap is None
			         else f" && n < {member.repeat_cap}")
			cond  = self._element_condition(element, member,
			                                "self.bytes.len()")
			loop  = f"\t\t\twhile at < self.bytes.len(){cap} {{"
			after = [
				f"\t\t\t\tif !({cond}) {{",
				*(["\t\t\t\t\tfound = true;"] if ended else []),
				"\t\t\t\t\tbreak;",
				"\t\t\t\t}",
				"\t\t\t}",
			]
		else:
			loop   = f"\t\t\twhile {self._record_guard(member)} {{"
			scan   = [
				f"\t\t\t\tif {self._record_match(member, lead = traverse.element_lead(self.resolved.structs, member))} {{",
				*(["\t\t\t\t\tfound = true;"] if ended else []),
				"\t\t\t\t\tbreak;",
				"\t\t\t\t}",
			]
			after  = [
				"\t\t\t}",
				*self._record_took(member, "\t\t\t"),
			]
		return traverse.capped_walk([
			f"\t\t\tlet mut at = {self._unparen(base)};",
			"\t\t\tlet mut n  = 0usize;",
			*(["\t\t\tlet mut found = false;"] if ended else []),
			"",
			loop,
			*scan,
			f"\t\t\t\tlet element = {inner} {{ bytes: &self.bytes[at..]{self._child_fields(struct, member, index='n')} }};",
			"\t\t\t\tlet size    = element.extent();",
			"\t\t\t\tif size == 0"
			" || size > situ_rt::remaining(self.bytes.len(), at) {",
			"\t\t\t\t\tbreak;",
			"\t\t\t\t}",
			"\t\t\t\tat += size;",
			"\t\t\t\tn  += 1;",
			*after,
			"\t\t\tlet _ = (at, n);" if ended else "\t\t\tlet _ = n;",
			*(["\t\t\tif !found"
			   + ("" if member.repeat_cap is None
			      else f" && n < {member.repeat_cap}")
			   # `| end`: reaching the frame's end ended it too (26.927).
			   + (" && at < self.bytes.len()" if member.repeat_or_end else "")
			   + " {",
			   "\t\t\t\treturn Err(Error::Constraint);",
			   "\t\t\t}"] if ended else [] if spans else [
				f"\t\t\tif situ_rt::remaining(self.bytes.len(), at) < {tail} {{",
				"\t\t\t\treturn Err(Error::Bounds);",
				"\t\t\t}",
			]),
		], member, "let mut at = ",
			"let run_end = at + usize::min(CAP,"
			" situ_rt::remaining(self.bytes.len(), at));",
			"self.bytes.len()", "run_end")

	def _arm_run_walk(self, struct: ResolvedStruct, member: Placement,
			base: str, tail: int = 0) -> list[str] | None:
		"""The walk over a counted run of records in an arm, or None.

		The shape C's `_arm_run_walk` takes: a counted run of a variable
		element with an extent.
		A recursive element is measured at depth one, as the top-level walk
		measures it from `check`'s zero (26.786).
		"""
		element = self.resolved.structs.get(member.type_name or "")
		count   = self._count_expression(struct, member)
		# A `[remaining]` run walks to the end of the frame rather than to
		# a count, as C's does; nothing follows one (26.782).
		to_end  = member.sized_by == "remaining"
		cap     = traverse.cap_count(self.resolved.structs, member)
		if (element is None or (count is None and not to_end)
				or not is_counted_run(self.resolved.structs, member)
				or member.delimiters
				or member.repeat_while is not None
				or element.layout.is_fixed_size
				or not steps_over(self.resolved.structs, member, element)):
			return None
		step = ("extent_at(1)" if descends(self.resolved.structs, struct, element.name)
		        else "extent()")
		inner = _pascal(element.name)
		each  = traverse.hands_its_index(member)
		more, none = self._steps(member)
		return [
			*([f"\t\t\tlet mut at = {self._unparen(base)};",
			   *([] if cap is None and not each
			     else ["\t\t\tlet mut n  = 0usize;"]),
			   "",
			   "\t\t\twhile at < self.bytes.len() {",
			   # The declared cap: bytes left behind N elements (26.1802).
			   *([] if cap is None else [
				f"\t\t\t\tif n == {cap} {{",
				"\t\t\t\t\treturn Err(Error::Bounds);",
				"\t\t\t\t}"])] if to_end else
			  [f"\t\t\tlet total: usize = {self._unparen(count or '0')};",
			   f"\t\t\tlet mut at = {self._unparen(base)};",
			   "\t\t\tlet mut n  = 0usize;",
			   "",
			   "\t\t\twhile n < total {"]),
			"\t\t\t\tif at >= self.bytes.len() {"
			if more == "at < self.bytes.len()" else
			"\t\t\t\tif at > self.bytes.len() {",
			"\t\t\t\t\treturn Err(Error::Bounds);",
			"\t\t\t\t}",
			f"\t\t\t\tlet element = {inner} {{ bytes: &self.bytes[at..]{self._child_fields(struct, member, index='n')} }};",
			f"\t\t\t\tlet size    = element.{step};",
			"",
			f"\t\t\t\tif {self._unparen(none)} {{",
			("\t\t\t\t\treturn Err(Error::Bounds);"
			 if cap is not None or none != "size == 0"
			 or never_empty(self.resolved.structs, member)
			 else "\t\t\t\t\tbreak;"),
			"\t\t\t\t}",
			"\t\t\t\tif size > situ_rt::remaining(self.bytes.len(), at) {",
			"\t\t\t\t\treturn Err(Error::Bounds);",
			"\t\t\t\t}",
			"\t\t\t\tat += size;",
			*([] if to_end and cap is None and not each
			  else ["\t\t\t\tn  += 1;"]),
			"\t\t\t}",
			*([] if not tail else [
				f"\t\t\tif situ_rt::remaining(self.bytes.len(), at) < {tail} {{",
				"\t\t\t\treturn Err(Error::Bounds);",
				"\t\t\t}",
			]),
		]

	def _region_fits(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A region's computed extent must fit the frame it is in.

		A coded or sealed region declares no length of its own -- its
		extent is the interior put through the codec's expansion -- so it
		fell between both branches of `_fits_check` and nothing held it to
		the frame: `coded body(doubling) { u8 c[n]; }` with `n = 2` and a
		three-byte body validated clean in all four (26.776).
		"""
		if placement.kind not in ("coded", "sealed") \
				or placement.delimiters or placement.is_fixed_size:
			return []
		length = self._region_length(struct, placement)
		base   = self._offset_expression(struct, placement)
		if length is None or base is None:
			return []
		path = placement.path
		return [
			f"\t\t// {path}: the extent its codec gives the interior has to",
			"\t\t// fit the frame (26.776).",
			f"\t\tif self.bytes.len().saturating_sub({base}) < ({length}) {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
		]

	def _covered_nested(self, struct: ResolvedStruct,
			member: Placement) -> bool:
		"""Whether a covered member is one nested struct of no fixed size,
		which `_fits_check` gives no extent to: measured inside a view
		already clamped to the frame, its overrun was a span cut short
		(`edges.blocked_arg`, 26.1071). Asked through its own accessor,
		which refuses a struct the frame does not hold."""
		from situc.traverse import has_computable_extent, is_struct_run
		inner = self.resolved.structs.get(member.type_name or "")
		return (inner is not None and member.kind == "field"
		        and not inner.layout.is_fixed_size
		        and has_computable_extent(self.resolved.structs, inner)
		        and member.located is None
		        and member.array_count is None
		        and member.repeat_while is None
		        and not is_struct_run(self.resolved.structs, member)
		        and "." not in member.path[len(struct.name) + 1:])

	def _covered_fits(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""What `_covered` asks before it answers: that every length a
		covered member declares fits the frame (26.1058).

		The accessors clamp a declared length to the frame, so a span read
		off them alone ended where the FRAME ends -- and a sum over it was
		a checksum of bytes the sender never covered, answered as though it
		were the message's. `validate` calls such a message malformed with
		these same checks; the span refuses it for the same reason.
		"""
		from situc.traverse import (covered_members, covered_regions,
		                             covered_variants)
		lines: list[str] = []
		for member in covered_members(struct, placement):
			# Every covered member asked to fit: a declared length is what the
			# accessors clamp, and a fixed member placed after a run the frame
			# clamps is clamped with it -- `covered_tail`'s three-byte `head`
			# became a span of nothing at the frame's end (26.1071). A
			# `[since]` member absent at this version is not in the span.
			if member.since:
				continue
			if self._covered_nested(struct, member):
				name = _ident(local_name(struct, member))
				lines += [
					f"\t\t// {member.path}: a nested struct whose own extent the",
					"\t\t// frame has to hold (26.1071).",
					f"\t\tlet _ = self.{name}()?;",
				]
				continue
			lines.extend(self._fits_check(struct, member))
		# And a coded or sealed region's extent, which is the codec's and
		# declared by no member above (26.1071).
		# And a variant: its declared size (26.1489), or the arm its
		# discriminant selects, which `covered_members` leaves out with
		# the arms (26.1680).
		for variant in covered_variants(struct, placement):
			lines.extend(self._fits_check(struct, variant))
		for region in covered_regions(struct, placement):
			lines.extend(self._region_fits(struct, region))
		return lines

	def _fits_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""What holds this member to the frame, and then to its spelling."""
		return [*self._fits_the_frame(struct, placement),
		        *self._varint_spelled(struct, placement)]

	def _varint_spelled(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A `minimal` varint is in its one spelling, and each of a run's.

		The getter refused a longer one and `validate` did not, in every
		reader, so a message `canonical` by its schema had as many valid
		forms as its lengths had spellings: DER's and WebSocket's lengths,
		Bitcoin's counts (26.1572). Asked after the bounds, and of a run
		through its last element, whose accessor walks past the rest and
		refuses each."""
		declared = next((one for one in self.schema.varints()
		                 if one.name == placement.varint), None)
		if declared is None or not declared.minimal \
				or placement.kind != "field":
			return []
		if not self._reads_varint(placement):
			return []
		name = _ident(c_name(local_name(struct, placement)))
		run  = is_varint_run(placement)
		read = (f"self.{_composed(c_name(local_name(struct, placement)) + '_at')}(self.{_composed(c_name(local_name(struct, placement)) + '_count')}() - 1)"
		        if run else f"self.{name}()")
		some = (f"self.{_composed(c_name(local_name(struct, placement)) + '_count')}() != 0 && "
		        if run else "")
		return [
			f"\t\t// {placement.path}: `{placement.varint}` is `minimal`, so a"
			" longer",
			"\t\t// spelling of the value is refused (26.1572).",
			f"\t\tif {some}matches!({read}, Err(Error::Constraint)) {{",
			"\t\t\treturn Err(Error::Constraint);",
			"\t\t}",
		]

	def _opened_run_fits(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""What a `[remaining]` run directly in a sealed region is held to
		where the region is read: its declared cap and whole elements, as
		one of the struct's own is (26.1822). The region's own check holds
		it to the frame."""
		if placement.sized_by != "remaining" or placement.varint is not None \
				or self._dotted(struct, placement):
			return []
		room = self._length_expression(struct, placement)
		if room is None:
			return []
		lines: list[str] = []
		cap = traverse.cap_bytes(self.resolved.structs, placement)
		if cap is not None:
			lines.extend([
				f"\t\t// {placement.path}: its declared cap (26.1822).",
				f"\t\tif {room} > {cap} {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
			])
		stride = remaining_stride(self.resolved.structs, placement)
		if stride is not None:
			lines.extend([
				f"\t\t// {placement.path}: whole {stride}-byte elements (26.1822).",
				f"\t\tif {room} % {stride} != 0 {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
			])
		return lines

	def _fits_the_frame(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A length the message declares must fit the frame it is in.

		Nothing checked this in any backend: `u8 opts[hdr.length]` with a
		`u16` length in a 32-byte frame parsed clean. The accessor clamps,
		which is what keeps a caller who skips validation safe; this is what
		tells a caller who does not that the message is malformed rather than
		short. Clamping alone silently turns a lie into a truncation.
		"""
		if "." in placement.path[len(struct.name) + 1:]:
			return self._opened_run_fits(struct, placement)

		placed = traverse.placed_pin(placement)
		if placed is not None:
			declared = self._raw_length_expression(struct, placement)
			return self._within_pin(placement, declared, placed) \
				if declared is not None else []

		# A run placed by `at` is where the message puts it, and `[remaining]`
		# there is to the message's end, which this view does not know
		# (26.1829).
		if placement.located is not None \
				and placement.sized_by == "remaining":
			return []

		# Computed first and prepended to whatever the branches below
		# decide: a literal count reaches none of them (26.676).
		run_fits = self._run_fits_call(struct, placement)
		# A `[remaining] max N` run's own length against its cap. The
		# struct-level maximum bounds the run only where nothing variable
		# precedes it, so `u8 n; u8 d[n]; u8 t[remaining] max 2` accepted a
		# six-byte frame with `t` four bytes long (26.681). 0059 is explicit
		# that a cap refuses rather than truncates.
		run_cap = traverse.cap_bytes(self.resolved.structs, placement)
		if run_cap is not None:
			at = self._offset_expression(struct, placement)
			if at is not None:
				run_fits = run_fits + [
					f"\t\t// {placement.path}: its declared cap (26.681).",
					f"\t\tif situ_rt::remaining(self.bytes.len(), {at})"
					f" > {run_cap} {{",
					"\t\t\treturn Err(Error::Bounds);",
					"\t\t}",
				]
		# And what the frame leaves is whole elements, which the count's
		# division cannot see: `u16 v[remaining]` over three bytes was one
		# element and a byte nobody read (26.736).
		stride = remaining_stride(self.resolved.structs, placement)
		at     = self._offset_expression(struct, placement)
		if stride is not None and at is not None:
			run_fits = run_fits + [
				f"\t\t// {placement.path}: whole {stride}-byte elements"
				" (26.736).",
				f"\t\tif situ_rt::remaining(self.bytes.len(), {at})"
				f" % {stride} != 0 {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
			]
		# And a `[remaining]` run of varints is whole varints to the frame's
		# end: its count stops where the frame does, so the 26.735 test
		# below cannot fail, and what can be wrong is the last element, cut
		# short (26.742).
		if walks_to_the_frame_end(placement) and at is not None:
			span = _composed(c_name(local_name(struct, placement)) + "_span")
			run_fits = run_fits + [
				f"\t\t// {placement.path}: whole varints, the last not cut"
				" short (26.742).",
				f"\t\tif situ_rt::remaining(self.bytes.len(), {at})"
				f" != self.{span}() {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
			]
			most = traverse.cap_count(self.resolved.structs, placement)
			if most is not None:
				count = _composed(c_name(local_name(struct, placement))
				                  + "_count")
				run_fits = run_fits + [
					f"\t\t// {placement.path}: and no more than its declared"
					" cap (26.1802).",
					f"\t\tif self.{count}() > {most} {{",
					"\t\t\treturn Err(Error::Bounds);",
					"\t\t}",
				]

		# A LOCATED member's bytes are not in this frame's sequence at all:
		# `at off` puts them where the MESSAGE says, so whether the view
		# holds them is not a question the view can answer. Its own
		# accessor bounds-checks against the message on every call, which
		# is where the question belongs (section 9.8) -- and C says exactly
		# that in a comment beside the check it declines to emit.
		#
		# This emitted the generic dynamic-offset check instead, against
		# the offset the member would have had if `at` were absent, and
		# refused every frame: `u8 payload[2] at off` with `off = 1` in a
		# five-byte message was BOUNDS in C++ and Python while C, Rust and
		# the walker read it correctly (26.446). A false refusal, which
		# blocks a schema outright rather than answering it wrongly.
		if placement.located is not None:
			return run_fits

		# The other half of the same sentence: a member *placed* after a
		# variable-length region has an offset the message chose.
		run_fits = run_fits + self._region_fits(struct, placement)
		run_fits = run_fits + self._variant_fits(struct, placement)
		run_fits = run_fits + self._arm_run_elements(struct, placement)
		run_fits = run_fits + self._arm_tails(struct, placement)
		run_fits = run_fits + self._varint_whole(struct, placement)

		# A run of varints the schema counts, whose last the struct's
		# minimum does not cover (26.1679).
		if varints_the_schema_counts(placement) and at is not None:
			least = _composed(c_name(local_name(struct, placement)) + "_span_min")
			run_fits = run_fits + [
				f"\t\t// {placement.path}: every varint the schema counts is",
				"\t\t// in the frame, the last not cut short (26.1679).",
				f"\t\tif situ_rt::remaining(self.bytes.len(), {at})"
				f" < self.{least}() {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
			]

		if not declares_its_own_length(placement):
			extent = (placement.size_bits // BITS_PER_BYTE
			          if placement.is_fixed_size
			          and placement.size_bits % BITS_PER_BYTE == 0 else None)
			fits = (None if not extent
			        else self._fits(struct, placement, extent))
			# Nor a variant some versions have nothing in, whose version
			# `_variant_fits` asked already (26.1790).
			if fits is None or has_a_versioned_arm(struct, placement):
				return run_fits
			return run_fits + [
				f"\t\t// {placement.path}: its offset is a sum of lengths the",
				"\t\t// message chose, so the frame is not known to contain"
				" it.",
				f"\t\tif !({fits}) {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
			]

		declared = self._raw_length_expression(struct, placement)
		start    = self._offset_expression(struct, placement)
		if declared is None or start is None:
			return run_fits
		pinned = pinned_bytes(placement)
		# All of a pinned member's room has to be there, not only as much of
		# it as the message fills: behind a member the data sizes nothing
		# else asked, and the next one began past the frame (26.1417).
		room = f"({declared})" if pinned is None else f"{pinned}"
		lines = [
			f"\t\t// {placement.path}: the length the message declares has to",
			"\t\t// fit the frame it is in.",
			f"\t\tif self.bytes.len().saturating_sub({start}) < {room} {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
		]

		# And every varint the count declares, which the test above cannot
		# see for the same reason: `_span` is how far the walk reached, and
		# the walk stops at the frame. `_span_min` is more than the frame
		# holds exactly where the walk stopped early (26.735).
		if is_varint_run(placement) and not walks_to_the_frame_end(placement):
			least = _composed(c_name(local_name(struct, placement)) + "_span_min")
			lines += [
				f"\t\t// {placement.path}: and every varint the count declares",
				"\t\t// is in the frame (26.735).",
				f"\t\tif self.bytes.len().saturating_sub({start}) < self.{least}() {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
			]

		# And every element the count declares, which the test above cannot
		# see: it holds the frame against how far the walk REACHED, and a
		# walk that gave up early reaches less (26.676).
		element = self.resolved.structs.get(placement.type_name or "")
		if (element is not None
				and is_counted_run(self.resolved.structs, placement)
				and steps_over(self.resolved.structs, placement, element)):
			member = _composed(local_name(struct, placement) + "_fits")
			lines += [
				f"\t\t// {placement.path}: and every element the count",
				"\t\t// declares is in the frame, which the comparison above",
				"\t\t// cannot see (26.676).",
				f"\t\tif !self.{member}() {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
			]
		return run_fits + lines + self._within_pin(placement, declared, pinned)

	def _within_pin(self, placement: Placement, declared: str,
			pinned: int | None) -> list[str]:
		"""A length the message declares is within its `[size = N]` (0039)."""
		if pinned is None:
			return []
		return [
			f"\t\t// and within the {pinned} bytes `[size]` pins it to,"
			" which the",
			"\t\t// frame check does not cover (0039).",
			f"\t\tif ({declared}) > {pinned} {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
		]

	def _discriminant_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`default: error` -- the discriminant must select an arm.

		Section 14.5 says an unrecognised discriminant is rejected on parse,
		and no backend rejected it. It stayed invisible while a variant had no
		computable extent, because nothing walked one.
		"""
		if placement.discriminant is None:
			return []
		found = traverse.discriminant_refused(
			placement, self._disc(struct, placement), " && ", " || ",
			str)
		if found is None:
			return []
		test, said = found
		return [
			f"\t\t// {placement.path}: {said}",
			f"\t\tif {test} {{",
			"\t\t\treturn Err(Error::Version);",
			"\t\t}",
		]

	@staticmethod
	def _unparen(expr: str) -> str:
		"""Strip parentheses that enclose the whole expression.

		`unused_parens` is a hard error under `-D warnings`, and it fires on
		the tail expression of a block and on a match arm alike -- so an
		`if`/`else` chain cannot carry a length expression that arrived
		already wrapped, which every one of them does.

		Only a pair that encloses everything: `(a) + (b)` opens and closes
		twice and keeps both.
		"""
		while expr.startswith("(") and expr.endswith(")"):
			depth = 0
			for index, char in enumerate(expr):
				depth += (char == "(") - (char == ")")
				if depth == 0 and index < len(expr) - 1:
					return expr		# the opener closed early
			expr = expr[1:-1]
		return expr

	def _located(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A member the data positions, reached from the message (9.8).

		Takes the message bytes as well as `self`, because a generated struct
		holds the *frame* slice and a located member is not in it. The
		returned slice borrows the message rather than the frame, which is the
		lifetime the signature has to say out loud.
		"""
		name   = _ident(c_name(local_name(struct, placement)))
		# Wide and held, as C's `at_wide` is: every leaf to `LEAF_MAX` and
		# the sum in `i64`, refused below zero or past the message. In
		# `usize` GPT's `entries_lba * sector` overflowed for a sector
		# number past 2^55 -- a panic with overflow checks, and without
		# them the table placed at 0, where C and Python refuse (26.1650).
		# Not for a holder's start handed down, which is an address.
		wide   = (None if placement.located_handed is not None else
		          self._over_fields(struct, placement.located or "", "self",
		                            cast="i64", bounded=True))
		offset = self._over_fields(struct, placement.located or "", "self")
		if placement.located_handed is not None:
			# A holder's start handed down is its bytes' address in Rust
			# (26.1601): the message's address taken from the sum.
			offset = (f"(({offset}) as usize).wrapping_sub("
			          "msg.as_ptr() as usize)")
		if placement.located_from_self:
			# Counted from this struct's start: where its bytes begin in the
			# message, which a frame cut from another buffer does not have,
			# and the bounds check below then refuses (26.1600).
			# One pair of parentheses fewer where the offset is wrapped in
			# one whole: the call's are enough, and rustc warns of the
			# other, which `-D warnings` refuses (26.1600).
			unwrapped = offset[1:-1] if _balanced(offset) else offset
			offset = ("(self.bytes.as_ptr() as usize).wrapping_sub("
			          f"msg.as_ptr() as usize).wrapping_add({unwrapped})")
			if wide is not None:
				wide = ("((self.bytes.as_ptr() as usize).wrapping_sub("
				        f"msg.as_ptr() as usize) as i64 + {wide})")
		length = self._length_expression(struct, placement)
		if length is None and placement.is_fixed_size \
				and placement.size_bits % BITS_PER_BYTE == 0:
			length = str(placement.size_bits // BITS_PER_BYTE)
		# A run to the end reaches the end of the MESSAGE from `at`, as C's
		# does, not the frame past an offset a member placed elsewhere does
		# not have -- which agreed with C only where the frame was the
		# whole message (26.1333).
		if isinstance(placement.length_ast, ast.Remaining):
			length = "msg.len().saturating_sub(at)"
		# A STRUCT the data sizes is measured where the message places it,
		# by its own extent over the message from `at` on: the length above
		# named `first_extent()`, a frame-relative helper never emitted for
		# a located member (26.967). Not by `required`, for C++'s reason
		# (26.1376).
		inner = self.resolved.structs.get(placement.type_name or "")
		if inner is not None and not placement.is_fixed_size:
			length = (None if not has_computable_extent(
			              self.resolved.structs, inner) else
			          f"{_pascal(inner.name)} {{ bytes:"
			          " msg.get(at..).ok_or(Error::Bounds)?"
			          f"{self._child_fields(struct, placement)} }}.extent()")
		if length is None:
			return ["",
			        f"\t// No accessor for {placement.path}: it is placed by",
			        f"\t// `{placement.located_shown}`, and how long it is is not",
			        "\t// something this backend can work out."]

		# REFUSE where the frame does not reach the field the offset is
		# computed from, rather than taking the zero its getter hands
		# back. Set by the copyright holder after `Probe.LOCATED` found
		# all four answering `ok=1 len=2 first=234` over a 22-byte frame
		# that cannot reach `located_tail.spot` -- the run served from
		# offset 0, two real bytes of the message under a name whose
		# offset nobody wrote (26.654).
		#
		# Only for a field at a DYNAMIC offset: `_fits` answers None for
		# a constant one, which the bounds check that acquired the view
		# already covers.
		reaches = [test for test in
		           (self._fits(struct, named,
		                       max(1, (named.scalar.bits + BITS_PER_BYTE - 1)
		                           // BITS_PER_BYTE))
		            for named in traverse.fields_placing(struct, placement)
		            if named.scalar is not None)
		           if test is not None]

		return [
			"",
			f"\t/// {placement.path}, at `{placement.located_shown}` bytes from the",
			"\t/// start of the *message* rather than of this frame.",
			"\t///",
			"\t/// The offset is the message's, so nothing about this frame",
			"\t/// says it is inside the buffer -- checked here, on every",
			"\t/// call, which is what a message-relative offset costs.",
			f"\tpub fn {name}<'m>(&self, msg: &'m [u8]) -> Result<&'m [u8]> {{",
			# `let x = (expr);` is `unused_parens` too, which is a hard error
			# under `-D warnings`. Same helper as the variant chain: the
			# sub-expressions arrive parenthesised because that is how a
			# generator stays composable, and Rust objects to it everywhere.
			*(["\t\tif !(" + " && ".join(reaches) + ") {",
			   "\t\t\treturn Err(Error::Bounds);",
			   "\t\t}"] if reaches else []),
			*([f"\t\tlet at = {self._unparen(offset)};"] if wide is None else [
			   f"\t\tlet at_wide: i64 = {self._unparen(wide)};",
			   "\t\tif at_wide < 0 || at_wide as u64 > msg.len() as u64 {",
			   "\t\t\treturn Err(Error::Bounds);",
			   "\t\t}",
			   "\t\tlet at = at_wide as usize;"]),
			f"\t\tlet n  = {self._unparen(length)};",
			"",
			*([f"\t\tif n < {floor} {{",
			   "\t\t\treturn Err(Error::Bounds);",
			   "\t\t}"] if (floor := traverse.located_floor(
			       self.resolved.structs, placement)) else []),
			"\t\tif n > msg.len() || at > msg.len() - n {",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			"\t\tOk(&msg[at..at + n])",
			"\t}",
			*self._located_value(placement, name),
			*self._located_view(struct, placement, name),
		]

	def _located_view(self, struct: ResolvedStruct, placement: Placement,
			name: str) -> list[str]:
		"""`<name>_view`: a struct placed by `at`, as the struct (26.976).

		The accessor above hands back the message's bytes; this takes the
		struct over them with the arguments the member hands it, which a
		caller otherwise did by hand. C has had `_view` for this.
		"""
		inner = self.resolved.structs.get(placement.type_name or "")
		if inner is None:
			return []
		cls = _pascal(inner.name)
		return [
			"",
			f"\t/// {placement.path} as a `{inner.name}`, where"
			f" `{placement.located_shown}` places it.",
			f"\tpub fn {name}_view<'m>(&self, msg: &'m [u8])"
			f" -> Result<{cls}<'m>> {{",
			f"\t\t{cls}::new(self.{name}(msg)?"
			f"{self._child_args(struct, placement)})",
			"\t}",
		]

	def _located_value(self, placement: Placement, name: str) -> list[str]:
		"""`<name>_value`: the number a placed scalar holds, read through
		the slice accessor above so its bounds check stays the only one
		(26.959). C's `_located_value` says which scalars get one."""
		if not located_value(placement):
			return []
		scalar = placement.scalar
		assert scalar is not None
		held = self._rust_type(scalar)
		read = ("from_le_bytes" if placement.endian is ast.Endian.LITTLE
		        else "from_be_bytes")
		return [
			"",
			f"\t/// `{placement.path}`'s value, read where `{name}` says it is.",
			f"\tpub fn {name}_value(&self, msg: &[u8]) -> Result<{held}> {{",
			f"\t\tlet bytes = self.{name}(msg)?;",
			f"\t\tlet mut held = [0u8; {scalar.bits // BITS_PER_BYTE}];",
			"\t\theld.copy_from_slice(bytes);",
			f"\t\tOk({held}::{read}(held))",
			"\t}",
		]

	def _variant_length(self, struct: ResolvedStruct, placement: Placement,
			depth: str | None = None,
			running: str | None = None,
			leaf_bounded: bool = True,
			measured: bool = True,
			cursor: str | None = None) -> str | None:
		"""How many bytes the selected arm occupies, as one expression.

		A conditional chain rather than a statement `switch`, because callers
		want this inside a sum -- the extent of the struct around it, or the
		offset of whatever follows.

		An unmatched discriminant yields zero, which is not a claim that such
		a message is empty: `default: error` says there is no such message,
		and `validate` is where that is said. Zero is the value the run walk
		already refuses to advance by.

		An arm that is a run of records is walked (`_arm_spans`), except
		where `validate` asks of the arms themselves, `measured` false: C's
		says why.
		"""
		# `variant body[length]` (26.1040): as long as it says.
		if placement.size_expr is not None:
			# As C's: a size read inside a region (26.1840).
			if traverse.a_variant_chosen_inside(struct, placement):
				return None
			# Unbounded where `required` asks, as C's (26.1355).
			# Sums there; a product's numbers are bounded first, where a
			# `u64` left `i64` and panicked or wrapped (26.1536).
			sized = self._over_fields(struct, placement.size_expr, "self",
			                          cast="i64", bounded=True)
			if not leaf_bounded and traverse.stays_whole(
					struct, placement.size_expr):
				sized = sized.replace("situ_rt::leaf_u(",
				                      "situ_rt::saturate_i64(")
			# Unbounded, the read arrives as `(x as i64)`, and the extra
			# pair is `unused_parens` under `-D warnings` (26.1355 did
			# that to some thirty gallery imports).
			return f"situ_rt::nonneg({self._unparen(sized)})"

		if not placement.arm_cases or placement.discriminant is None:
			return None

		held    = self._disc(struct, placement)
		refused = (_bare(held) if traverse.takes_what_remains(placement)
		           else "0")
		chain   = refused
		for arm, member in reversed(arm_members(struct, placement)):
			if member is None and arm.opaque:
				member = traverse.rest_as_a_run(placement)
			if member is None:
				# `error`: the zero above, or under a `default` that holds
				# something that value's own (26.1911).
				if arm.value is not None and chain != refused:
					chain = (f"if {_bare(_is(held, arm.value))} {{ {refused} }}"
					         f" else {{ {chain} }}")
				continue
			since   = member.since
			carried = member.name.startswith(HELD)
			member  = traverse.as_a_member(struct, member)
			if member.located is not None:
				length = "0"	# placed from the message, not in the frame
			elif member.is_fixed_size:
				length = str(member.size_bits // BITS_PER_BYTE)
			elif measured and traverse.measures_an_arms_run(
					self.resolved.structs, struct, placement, member):
				walked = self._arm_span(struct, placement, member,
				                        running or cursor)
				if walked is None:
					return None
				length = walked
			elif not carried and is_unmeasured_run(self.resolved.structs,
			                                       member):
				# A delimited run of RECORDS is not a delimited byte run:
				# no accessor reaches into one, so no `_span` is emitted
				# for the branch below to name (26.781).
				return None
			elif member.delimiters:
				# A DELIMITED arm's extent is its scan plus the delimiter,
				# which is what `_span` answers (26.423).
				# `_length_expression` has no delimiter case, so this
				# returned None and every member after such a variant
				# reported that its offset could not be resolved -- in this
				# backend and in C++, C having named the span accessor here
				# all along.
				length = (f"self.{_ident(c_name(local_name(struct, member)))}"
				          "_span()" if running is None
				          # At an offset the schema states no form is handed
				          # one (26.2110).
				          or placement.offset_bits is not None else
				          f"self.{_ident(c_name(local_name(struct, member)))}"
				          f"_span_from({running})")
			else:
				# The depth travels into the arm too, or a tagged tree
				# restarts the counter at every level of itself. Unbounded
				# where `required` asks (26.651, 26.1685).
				rendered = self._length_expression(struct, member, running,
				                                   depth=depth,
				                                   leaf_bounded=leaf_bounded)
				if rendered is None:
					return None
				# A branch body is a block and `-D warnings` rejects
				# parentheses around its value, however they got there.
				length = self._unparen(rendered)

			# `if` is an expression here, so this nests the same way the
			# ternary does in C. Built without parentheses of its own and
			# wrapped once at the end: each round puts the previous chain in
			# an `else` block, and a parenthesised block value is the error
			# `_unparen` exists for.
			# An arm the message's version predates is ABSENT, and frames
			# as no bytes: the holder's answer to the versioned arm
			# (26.947). The accessor already treats it so (26.424).
			if since is not None and member.version_field:
				version = self._rule_text(struct, member.version_field)
				length = f"if {version} >= {since} {{ {length} }} else {{ 0 }}"
			chain = (length if arm.value is None
			         else f"if {_bare(_is(held, arm.value))} {{ {length} }}"
			              f" else {{ {chain} }}")
		return chain if chain == "0" else f"({chain})"

	def _offset_body(self, struct: ResolvedStruct,
			placement: Placement) -> list[str] | None:
		"""Where the member starts: the chain, and then past its lead.

		Two steps because they are two facts. `_chain_body` sums what
		precedes the member, which is where its whitespace begins; this is
		where the member itself does.
		"""
		chain = self._chain_body(struct, placement)
		if chain is None or not placement.skip:
			return chain

		name = c_name(local_name(struct, placement))
		return chain[:-1] + [
			f"\t\tat = situ_rt::advance(at, self.{_composed(name + '_lead')}(at),"
			" self.bytes.len());",
			"\t\tat",
		]

	def _from_noted(self, struct: ResolvedStruct, placement: Placement,
			parts: list[int | Placement]
			) -> tuple[str, int, list[int | Placement]] | None:
		"""The nearest field the pass notes ahead of `placement`: where it
		is, its index, and what lies between (`traverse.parts_after`). None
		where the sum reads no such field, and so walks to none."""
		walk  = self._walk(struct)
		found = (parts_after(struct, walk[1], placement, parts)
		         if walk is not None else None)
		if walk is None or found is None:
			return None
		index, rest = found
		if index == 0 and not any(
				length is not None
				and self._beside(struct, index, length) != length
				for length in (self._length_expression(struct, other,
				                                       running="at")
				               for other in rest
				               if not isinstance(other, int)
				               and self._alignment(struct, other) is None)):
			return None
		start = self._offset_expression(struct, walk[1][index])
		return (start, index, rest) if start is not None else None

	def _beside(self, struct: ResolvedStruct, index: int, length: str,
			held: str = "noted") -> str:
		"""`length` with its read of the noted field made at `held`, where
		each read walked to the field again."""
		moved = self._reading_marks(struct, length)
		if set(re.findall(r"marks\[(\d+)\]", moved)) != {str(index)} \
				or "_marked(" in moved:
			return length
		return moved.replace(f"marks[{index}]", held)

	def _chain_body(self, struct: ResolvedStruct,
			placement: Placement) -> list[str] | None:
		"""The offset accessor's body, accumulating rather than summing.

		`_offset_expression` builds `0 + a_span() + b_span()`, and each of
		those re-derives its own base by rescanning everything before it, so
		the expression costs far more than the terms in it. Measured on an
		eight-member record: 1590ms, against 57ms once the sum keeps a
		running total. An expression cannot hold one; this is the same sum as
		statements.
		"""
		if placement.offset_bits is not None:
			return None

		walk = self._walk(struct)
		if walk is not None and not placement.skip \
				and any(held.path == placement.path for held in walk[1]):
			expression = self._offset_expression(struct, placement)
			# Two lines, as the rest of this function's answers end: a caller
			# drops the last and goes on from `at`.
			return [f"\t\tlet at = {expression};", "\t\tat"]

		parts = preceding_parts(struct, placement)
		if parts is None:
			return None

		lines = ["\t\tlet mut at = 0usize;"]
		noted = self._from_noted(struct, placement, parts)
		if noted is not None:
			lines = [f"\t\tlet noted = {noted[0]};", "\t\tlet mut at = noted;"]
			parts = noted[2]
		for other in parts:
			if isinstance(other, int):
				# And the constant term was left plain when the dynamic one
				# below was fixed, which is the same incompleteness the
				# comment there describes, one step further in. The sum is
				# what has to stay inside the frame: a clamped term followed
				# by a bare `+= 2` is how `at` passed the limit (26.675).
				if other:
					lines.append(f"\t\tat = situ_rt::advance(at, {other}, "
					             "self.bytes.len());")
				continue
			unit = self._alignment(struct, other)
			if unit is not None:
				lines.append(f"\t\tat = situ_rt::align_up(at, {unit},"
				             " self.bytes.len());")
				continue
			length = self._length_expression(struct, other, running="at")
			if length is None:
				return None
			if noted is not None:
				length = self._beside(struct, noted[1], length)
			# Saturating, like the expression form. This one was left plain
			# when that was fixed, so `example/message` with a hostile
			# `rec_count` resolved `trailer` a quarter of a megabyte into a
			# kilobyte slice and panicked -- found by the differential test,
			# which is what an incomplete fix looks like from outside.
			lines.append(f"\t\tat = situ_rt::advance(at,"
			             f" {self._unparen(length)}, self.bytes.len());")
		return [*lines, "\t\tat"]

	def _arm_span(self, struct: ResolvedStruct, variant: Placement,
			member: Placement, running: str | None = None) -> str | None:
		"""How far an arm's run of records reaches, from where the variant
		starts: `running`, where the caller has it."""
		start = running if running is not None \
			else self._offset_expression(struct, variant)
		if start is None:
			return None
		start = self._unparen(start)
		if member.sized_by == "remaining":
			return f"situ_rt::remaining(self.bytes.len(), {start})"
		name = c_name(local_name(struct, member))
		return f"self.{_composed(name + '_span_from')}({start})"

	def _arm_spans(self, struct: ResolvedStruct
			) -> dict[str, list[tuple[str, list[str]]]]:
		"""`<arm>_span_from`, for each run of records in an arm (26.1788),
		as `with_walks` puts them in.

		C's `_arm_spans`: the walk `validate` makes over such a run, stopping
		where that refuses.
		"""
		found: list[tuple[str, list[str]]] = []
		for member in traverse.arm_runs_to_measure(self.resolved.structs, struct):
			walk = (self._arm_run_walk(struct, member, "start")
			        or self._arm_ended_walk(struct, member, "start", 0,
			                                spans=True))
			assert walk is not None, "`has_computable_extent` asked the element"
			name = c_name(local_name(struct, member))
			lines = [
				f"\t/// How far `{member.path}` reaches from `start`, its",
				"\t/// records walked.",
				f"\tpub fn {_composed(name + '_span_from')}(&self,"
				" start: usize) -> usize {",
				*[line.replace("return Err(Error::Bounds);", "break;")[1:]
				  for line in walk],
				"\t\tat - start",
				"\t}",
			]
			called = _composed(name + '_span_from')
			found.append((called, ["", *lines]))
			copy = self._marked_copy(struct, lines)
			if copy:
				found.append((f"{called}_marked", ["", *copy]))
		return {"": found}

	def _region_length(self, struct: ResolvedStruct,
			region: Placement) -> str | None:
		"""How many bytes a coded or sealed region occupies, at runtime.

		Only C had this, so the other three could place nothing after such a
		region.
		"""
		rule = region_extent(struct, region,
		                     self.codecs.get(region.type_name), self.resolved.structs)
		if rule is None:
			return None

		terms = [str(rule.constant)]
		wides = [f"(({rule.constant}) as i64)"]
		for member in rule.variable:
			length = self._length_expression(struct, member)
			if length is None:
				return None
			terms.append(f"({length})")
			wides.append(f"(({length}) as i64)")
		# The `[since]` tail the message's version carries (26.774).
		if rule.version is not None:
			for since, added in rule.steps:
				term = (f"(if {self._version_of(rule.version, 'self')} as u64"
				        f" >= {since} {{ {added} }} else {{ 0 }})")
				terms.append(term)
				wides.append(f"({term} as i64)")
		inner = " + ".join(terms)
		wide  = " + ".join(wides)

		# Each term widened on its own, not the sum cast afterwards: a
		# cast applied to `32 + (length)` widens a value the 32-bit
		# addition has already wrapped, which is this same rule failing
		# one step earlier. And `preserving` adds too, wherever the
		# interior has a constant part -- measured UNREACHABLE in this
		# corpus (a stride-1 run caps at `LEAF_MAX`, and the one
		# stride-2 run inside a region is driven by a `u8`) and fixed
		# anyway, because it was the last arithmetic here outside the
		# clamp and an exception wider than its reason is how a rule
		# stops being enforced (26.650).
		if rule.kind == "preserving":
			return inner if not rule.variable else f"situ_rt::nonneg({wide})"
		# The arithmetic kinds in 64 bits, clamped once -- 14.2b. Each
		# length above is already clamped, which makes it as large as
		# `UINT32_MAX`, and the clamp saturates there rather than at
		# `LEAF_MAX`: so a `ratio` codec doubling a clamped length
		# computed `2147483648 * 2` in 32-bit arithmetic, which is
		# exactly 2^32 and therefore exactly ZERO, and a `coded` body
		# read as empty. A clamp bounds only the arithmetic it encloses
		# (26.646).
		if rule.kind == "add":
			return f"situ_rt::nonneg({wide} + {rule.add})"
		if rule.kind == "ratio":
			# `wide` is a SUM, so it is parenthesised: `2 + n * 2`
			# doubled only the variable part of `u8 c[n]; u16 x;` and
			# the region was two bytes short of what C and Python say
			# (26.773).
			return (f"situ_rt::nonneg((({wide}) * {rule.out})"
			        f" / {rule.into})")
		return (f"situ_rt::nonneg((({wide} + {rule.group_in - 1})"
		        f" / {rule.group_in}) * {rule.group_out})")

	def _length_expression(self, struct: ResolvedStruct,
			placement: Placement, running: str | None = None,
			depth: str | None = None,
			leaf_bounded: bool = True) -> str | None:
		"""The length a caller sees, clamped to `[size = N]` where one is.

		A pinned member holds N bytes whatever the length field says, so a
		declared 127 inside a 16-byte pin is 16 here. `validate` wants the
		raw value instead -- it reports the 127 as malformed -- and asks
		`_raw_length_expression` for it.

		The clamp lives here rather than at the accessor sites because
		there are four of them per backend and the differential found the
		one that was missed (0039).

		`leaf_bounded` is True for every caller but one. `required` passes
		False, because what it answers is not an offset inside the frame
		but a byte count to hand a caller, and those want different
		saturation: 14.2b holds a leaf to `LEAF_MAX` so that four backends
		place a member identically, while `required` must report a need no
		caller can satisfy where the message claims one. Bounded, a `u32`
		length of 0xFFFFFFFF came back as a need of 0x80000004 -- two
		gigabytes, which a caller CAN satisfy. Set by the copyright
		holder: `required` saturates at the type's maximum (26.651).
		"""
		found = self._raw_length_expression(struct, placement, running,
		                                    depth, leaf_bounded)
		pin   = pinned_bytes(placement)
		if pin is None or found is None:
			return found
		# `-D unused-parens` is on, and the length expression usually arrives
		# already parenthesised -- so wrapping it produced `min((x), 16)` and
		# a denied lint. Strip one redundant outer pair, and only where it
		# genuinely wraps the whole expression.
		return f"core::cmp::min({unwrap_parens(found)}, {pin})"

	def _raw_length_expression(self, struct: ResolvedStruct,
			placement: Placement, running: str | None = None,
			depth: str | None = None,
			leaf_bounded: bool = True) -> str | None:
		"""How many bytes a member occupies -- its lead included.

		The span rather than the size, because this is what every offset
		chain and every extent sums.
		"""
		if placement.skip:
			name = c_name(local_name(struct, placement))
			# The depth rides through a lead as it does in C: a stride that
			# starts its own count measures past `[depth]` where C stops.
			deep  = "_at" if descends(self.resolved.structs, struct,
			                          placement.type_name or "") else ""
			carry = (depth or "0") if deep else ""
			if running is not None:
				return (f"self.{_composed(name + '_stride_from' + deep)}"
				        f"({running}{', ' + carry if deep else ''})")
			return f"self.{_composed(name + '_stride' + deep)}({carry})"
		return self._content_length_expression(struct, placement, running,
		                                       depth, leaf_bounded)

	def _content_length_expression(self, struct: ResolvedStruct,
			placement: Placement, running: str | None = None,
			depth: str | None = None,
			leaf_bounded: bool = True) -> str | None:
		# The rest of a variant whose size this view cannot read (26.1840).
		if traverse.framed_inside(struct, placement):
			return None
		# A `tlv` region that names its `end` is walked to it (26.1261).
		if placement.kind == "tlv" and placement.tlv_grammar is not None \
				and placement.tlv_grammar.end is not None:
			return f"self.{c_name(local_name(struct, placement))}_len()"
		# A pad at an offset the data decides, as C's says (26.928).
		if placement.pad_to is not None and placement.offset_bits is None:
			start = running if running is not None else \
				self._offset_expression(struct, placement)
			if start is None:
				return None
			return (f"(situ_rt::align_up({self._unparen(start)},"
			        f" {placement.pad_to}, self.bytes.len()) - {start})")

		# An `indexed` region's count counts entries, and an entry is an
		# `offset_type` wide (`traverse.index_entry_bytes`). Asking the
		# *element* for a width finds a struct with no fixed one and gives up,
		# so the region had no length here and `validate` had no check.
		entry = index_entry_bytes(placement)
		if entry is not None:
			table = self._count_expression(struct, placement,
						       leaf_bounded=leaf_bounded)
			return None if table is None else f"({table}) * {entry}"

		# A length only a transform can produce is not a length (26.570).
		# The sibling of 26.440's name branch below: a varint, a delimited
		# run and a `while` run have no name to ask the renderer about --
		# their length is in their own bytes, which inside a coded region
		# are the codec's output. Asked of `traverse` so the four backends
		# cannot answer it three ways.
		if length_is_transform_output(placement):
			return None

		if placement.kind == "variant":
			# Where the arms are measured from: `arm_offset` says when.
			return self._variant_length(struct, placement, depth,
			                            arm_offset(struct, placement,
			                                       running, depth),
			                            leaf_bounded, cursor=running)

		# A run inside a variant arm has no length here, because the arm
		# emitter has no walk: an arm is emitted by a family of its own, and
		# that family reaches a scalar, a byte run, a run of wide values and
		# one fixed-size struct -- never a run of records. Answering anyway
		# named `<arm>_span()`, which nothing defines, so the framing did not
		# compile for `vrec run[n + 1]` in an arm. C and C++ decline the same
		# member for the same reason; the gap is one gap in four backends
		# rather than four answers to one schema.
		if arm_of(struct, placement) is not None \
				and (placement.repeat_while is not None
				     or placement.delimiters
				     or is_counted_run(self.resolved.structs, placement)):
			return None

		# Wherever the delimiter turns out to be. One name for "how far this
		# member reaches", whether it is a byte run or a run of records.
		if placement.delimiters or placement.repeat_while is not None:
			name = c_name(local_name(struct, placement))
			# Every kind that reaches here has the `_from` form: a byte array's
			# scan, a record run's walk and a `while` run's. The runs were the
			# exception, and it cost a rescan of everything before the run on
			# every accumulating pass over it.
			# Inside a recursive extent's `_at` body the span carries the
			# depth on, or the counter restarts one level down and bounds
			# nothing (26.112).
			# `_at` only where the ELEMENT recurses; see the C backend.
			deep = depth is not None and descends(self.resolved.structs, struct, placement.type_name or "")
			if running is not None:
				return (f"self.{_composed(name + '_span_from_at')}"
				        f"({running}, {depth})" if deep else
				        f"self.{_composed(name + '_span_from')}({running})")
			return (f"self.{_composed(name + '_span_at')}({depth})" if deep
			        else f"self.{_composed(name + '_span')}()")

		# Arithmetic over a field rather than a reference to one. Without this
		# the member fell through to the scalar case and this backend read one
		# byte and called it the field.
		if is_counted_run(self.resolved.structs, placement):
			# Of elements nobody can measure it has no span either, and the
			# member behind it called one (26.1382).
			if not steps_over(self.resolved.structs, placement,
			                  self.resolved.structs[placement.type_name or ""]):
				return None
			base = c_name(local_name(struct, placement))
			# Inside a recursive extent's `_at` body the span carries the
			# depth on, or the counter restarts one level down (26.112).
			# `_at` only where the ELEMENT recurses; see the C backend.
			deep = depth is not None and descends(self.resolved.structs, struct, placement.type_name or "")
			if running is not None:
				return (f"self.{_composed(base + '_span_from_at')}"
				        f"({running}, {depth})" if deep else
				        f"self.{_composed(base + '_span_from')}({running})")
			return (f"self.{_composed(base + '_span_at')}({depth})" if deep
			        else f"self.{_composed(base + '_span')}()")

		if placement.size_expr is not None and placement.varint is None:
			# Bounded leaves, signed arithmetic, one clamp (14.2b).
			# A name this view cannot read is not a length (26.440): a
			# member inside a `sealed` region has its getter on the gate,
			# and this arithmetic runs where there is none. The renderer
			# raises `UnknownName` for exactly those names, and this
			# function already answers None for a length it cannot form.
			try:
				counted = self._over_fields(struct, exact.counted(
				                                self.resolved, struct, placement),
				                            "self", cast="i64", bounded=True,
				                            extra=self._remaining_from(struct, placement))
			except UnknownName:
				return None
			# Said whole where `required` asks and 64 bits hold it, as a
			# sized variant's size is (26.651, 26.1536, 26.1685).
			if not leaf_bounded and traverse.stays_whole(
					struct, placement.size_expr):
				counted = counted.replace("situ_rt::leaf_u(",
				                          "situ_rt::saturate_i64(")
			return ("situ_rt::nonneg("
			        f"{self._unparen(traverse.run_bytes(placement, counted))})")

		# A nested struct with no single size. Without this the member after
		# it had no resolvable offset and was dropped from the module.
		inner = self.resolved.structs.get(placement.type_name or "")
		if (inner is not None and not inner.layout.is_fixed_size
				and placement.kind == "field"
				and placement.array_count is None
				and placement.sized_by is None):
			if not has_computable_extent(self.resolved.structs, inner):
				return None		# and so nothing after it can be placed
			base = c_name(local_name(struct, placement))
			if depth is None or not descends(self.resolved.structs, struct, placement.type_name or ""):
				# The offset the caller has accumulated. Gated on
				# non-recursive because that is when `_extent_from` is
				# emitted (26.555).
				if running is not None and not descends(self.resolved.structs, struct, placement.type_name or ""):
					return f"self.{_composed(base + '_extent_from')}({running})"
				return f"self.{_composed(base + '_extent')}()"
			if running is not None:
				return (f"self.{_composed(base + '_extent_from_at')}"
				        f"({running}, {depth})")
			return f"self.{_composed(base + '_extent_at')}({depth})"
		if placement.kind in ("coded", "sealed"):
			return self._region_length(struct, placement)

		if placement.varint is not None:
			if not self._reads_varint(placement):
				return None
			name = c_name(local_name(struct, placement))
			# A RUN's length is its span, and `required` asks for the
			# minimum: a run whose first element is truncated has a span
			# of zero, which reads as a complete message (26.683).
			if not is_varint_run(placement):
				which = "_len"
			elif leaf_bounded:
				which = "_span"
			else:
				which = "_span_min"
			return f"self.{_composed(name + which)}()"

		# An opaque region's size expression is already a byte count: there are
		# no elements to multiply by, and asking for an element width finds no
		# scalar and gives up. C has had this branch all along.
		if placement.kind == "opaque" and placement.sized_by != "remaining":
			count = self._count_expression(struct, placement,
						       leaf_bounded=leaf_bounded)
			return None if count is None else f"({count})"

		if placement.sized_by == "remaining":
			start = (running if running is not None and depth is not None
			         else self._offset_expression(struct, placement))
			if start is None:
				return None
			room = self._framed(struct, placement,
			                    f"self.bytes.len().saturating_sub({start})")
			if placement.tail_source is not None:
				left = self._over_fields(struct, placement.tail_source, "self")
				return (f"{room}"
				        f".saturating_sub({placement.tail_bytes})"
				        f".saturating_sub(({left}) as usize)")
			return (f"{room}.saturating_sub({placement.tail_bytes})"
			        if placement.tail_bytes
			        else room)
		if placement.sized_by is None:
			return None

		count = self._count_expression(struct, placement,
						       leaf_bounded=leaf_bounded)
		if count is not None and traverse.bit_run(placement):
			# In 64 bits, and saturated as a length is (26.1837).
			whole = traverse.run_bytes(placement, f"{count} as i64")
			return f"situ_rt::nonneg({whole})"
		element = self._element_bytes(placement)
		if count is None or element is None:
			return None
		return f"({count})" if element == 1 else f"({count}) * {element}"

	def _count_expression(self, struct: ResolvedStruct,
			placement: Placement,
			leaf_bounded: bool = True) -> str | None:
		"""The count a run is walked by, bounded where a message gave it.

		`_count_read` finds it and says whether it came out of the
		message; this clamps it when it did. One clamp, at the exit
		(14.2b) -- the reading branches each returned their own `as
		usize` and only the arithmetic one bounded anything, so a bare
		`[n]` over a varint read 637019603630 here against C's
		truncated 1364443822 (26.646).
		"""
		counted, from_data = self._count_read(struct, placement,
		                                      leaf_bounded=leaf_bounded)
		if counted is None or not from_data:
			return counted
		return f"situ_rt::nonneg({self._unparen(counted)})"

	def _count_read(self, struct: ResolvedStruct,
			placement: Placement,
			leaf_bounded: bool = True) -> tuple[str | None, bool]:
		def leaf(text: str, signed: bool = False) -> str:
			"""The leaf bound, where the caller asked for one.

			`leaf_bounded` False is `required`'s, and it drops the bound
			without dropping the clamp: the result then saturates at the
			TYPE's maximum rather than the leaf's (26.651).
			"""
			# A sibling call rather than a bare cast: see
			# `saturate_i64`'s own comment for why (26.651). The text
			# arrives already cast -- `x as u64` for an unsigned source,
			# `x as i64` for a signed one -- which is what each sibling
			# takes.
			if not leaf_bounded:
				if signed:
					return f"({text})"
				return f"situ_rt::saturate_i64({text})"
			return f"situ_rt::leaf_{'i' if signed else 'u'}({text})"

		# A count the SCHEMA gives. `sized_by` and `size_expr` are the two
		# the message carries, and `T x[2]` carries neither -- so a caller
		# walking a run asked for the count, got None, and fell back to "the
		# frame is the bound", walking past the elements the schema asked
		# for (26.267).
		if placement.array_count is not None:
			return (str(placement.array_count), False)
		if placement.index_table is not None and placement.sized_by is None \
				and placement.index_table.count_fixed is not None:
			return (str(placement.index_table.count_fixed), False)

		# A count written as arithmetic. `sized_by` holds a path and holds
		# nothing for `x[n + 1]`, so this looked up a driver named "None",
		# found none, and handed its caller a Python `None` -- which C++
		# formatted straight into `return None;`. The expression *is* the
		# count; it is only the bare-reference form that needs a driver
		# looked up (invariant 69, in the fourth place that spells this
		# question two ways).
		if placement.sized_by is None and placement.size_expr is not None:
			# A name this view cannot read is not a count (26.440). The
			# renderer raises `UnknownName` for exactly the names it could
			# not emit -- a member inside a `sealed` region, whose getter
			# takes the gate this arithmetic has no access to -- and the
			# caller above already knows how to decline a count of None.
			# Left to raise, it was a traceback out of the code generator.
			try:
				# `bounded` holds each leaf to `LEAF_MAX` and the cast
				# keeps the arithmetic in `i64`; the caller clamps the
				# sum. No stride multiplication, unlike the length path:
				# this is elements, not bytes.
				return (self._over_fields(struct, placement.size_expr,
				                          "self", cast="i64",
				                          bounded=leaf_bounded,
				                          extra=self._remaining_from(struct, placement)), True)
			except UnknownName:
				return (None, False)

		# `x[remaining]` over elements of ONE size: the bytes left are
		# known and so is the stride, so the count is a division and not
		# the walk below. Falling through to the lookup found no member
		# called `remaining`, answered None, and the caller emitted the
		# refusal comment instead -- whose stated reason, that one
		# element cannot be measured from its own bytes, is false for a
		# fixed-size one. The walking form was fixed for elements with no
		# single size and this shape was left behind (26.638).
		if placement.sized_by == "remaining" and placement.type_name:
			inner = self.resolved.structs.get(placement.type_name)
			if (inner is not None and inner.layout.is_fixed_size
					and placement.array_count is None):
				at = _composed(f"{local_name(struct, placement)}_offset")
				# Derived from the frame rather than from a leaf, and
				# `saturating_sub` already holds the low end. Nothing
				# for the clamp to do.
				return (f"self.bytes.len().saturating_sub(self.{at}())"
				        f" / {_pascal(placement.type_name)}::SIZE", False)

		driver = traverse.driver_of(self.resolved, struct, placement)
		if driver is None:
			return (None, False)

		# A `[stream]` driver is the argument the caller gave `new`, carried
		# on the view (0050) -- the second of the two spellings, which is
		# where one of them gets missed.
		# Caller-supplied rather than read (0050), and bounded all the
		# same: C's parameter is a `uint32_t` and Python's an `int`, so
		# a caller passing 2^40 would have them disagree for the reason
		# a lying varint did.
		kind = "i64" if traverse.is_signed(driver.placement) else "u64"
		if driver.placement.parameter:
			name = self._argument_ident(driver.placement)
			return (leaf(f"self.{name} as u64"), True)

		# Of a sealed region, and placed by the message (26.1833).
		if only_the_gate_reads(driver.placement):
			return (None, False)

		# A field of a struct the message places: the expression reads it
		# where it is, and a constant offset here is not one (26.916).
		if read_through_its_struct(struct, driver.placement) is not None:
			text = self._over_fields(struct, local_name(struct, driver.placement),
			                         "self")
			return (leaf(f"({text}) as {kind}",
			             traverse.is_signed(driver.placement)), True)
		if driver.placement.scalar is not None \
				and is_behind_a_length(struct, driver.placement):
			text = self._over_fields(struct, local_name(struct, driver.placement),
			                         "self")
			return (leaf(f"({text}) as {kind}",
			             traverse.is_signed(driver.placement)), True)

		# A varint driver has no scalar and no constant offset, so neither the
		# guard above nor the load below applies to it. It was refused by the
		# `scalar is None` check, which is why a length-prefixed field -- the
		# thing a varint is usually for -- could not be sized by one.
		if driver.placement.varint is not None:
			if not self._reads_varint(driver.placement):
				return (None, False)
			name = _composed(c_name(local_name(struct, driver.placement)) + "_value")
			return (leaf(f"self.{name}() as {kind}",
			             traverse.is_signed(driver.placement)), True)

		if driver.placement.scalar is None:
			return (None, False)
		if driver.placement.since is not None:
			return (leaf(f"{self._versioned_read(struct, driver.placement)}"
			             f" as {kind}",
			             traverse.is_signed(driver.placement)), True)

		# Digits, not bits, and behind the scans of everything before it --
		# so neither the offset check nor the raw load below applies.
		if driver.placement.radix is not None:
			name = _composed(c_name(local_name(struct, driver.placement)) + "_value")
			return (leaf(f"self.{name}() as {kind}",
			             traverse.is_signed(driver.placement)), True)

		if driver.placement.offset_bits is None:
			# The driver is itself behind a variable-length member, so there
			# is no constant to read it at -- but its own accessor knows where
			# it is, and this backend has always emitted one. Reading at a
			# static offset was the only thing tried, so the member it sizes
			# was dropped with a note, which is the whole of what "cannot
			# resolve" meant. All three backends had it; C did not.
			name = _ident(c_name(local_name(struct, driver.placement)))
			return (leaf(f"self.{name}() as "
			             f"{kind}",
			             traverse.is_signed(driver.placement)), True)
		loaded = self._number(driver.placement, driver.placement.scalar)
		# A signed scalar can drive a count, and `as u64` on a negative
		# one is 1.8e19 rather than something a clamp reads as too small.
		return (leaf(f"{loaded} as {kind}",
		             traverse.is_signed(driver.placement)), True)

	def _run_element(self, placement: Placement, scalar: ScalarType,
			start: str) -> str:
		"""Element `index` of a run beginning `start` bytes in (26.1837)."""
		if not traverse.bit_run(placement):
			return self._load(placement, scalar,
			                  offset=f"{start} + index * "
			                         f"{scalar.bits // BITS_PER_BYTE}")
		lead = (placement.offset_bits or 0) % BITS_PER_BYTE
		if start.isdigit():
			# One number: clippy denies a nought multiplied.
			first = str(int(start) * BITS_PER_BYTE + lead)
		else:
			first = f"({start}) * 8" + (f" + {lead}" if lead else "")
		return self._load(placement, scalar,
		                  bits=("" if first == "0" else f"{first} + ")
		                       + f"index * {scalar.bits}")

	def _elements_here(self, struct: ResolvedStruct, placement: Placement,
			size: str) -> str:
		"""How many elements of a run `size` bytes hold: for a bit run no more
		than were counted, its last byte having room for others (26.1837)."""
		assert placement.scalar is not None
		width = placement.scalar.bits
		if not traverse.bit_run(placement):
			return f"{size} / {width // BITS_PER_BYTE}"
		fit   = f"{size} * 8 / {width}"
		count = (None if placement.sized_by == "remaining" else
		         self._count_expression(struct, placement))
		return (fit if count is None else
		        f"core::cmp::min({self._unparen(count)},\n\t\t\t{fit})")

	def _element_bytes(self, placement: Placement) -> int | None:
		if placement.radix is not None:
			return 1		# a digit, whatever the value's type
		nested = self.resolved.structs.get(placement.type_name or "")
		if nested is not None:
			return (int(nested.layout.size_bytes)
			        if nested.layout.is_fixed_size else None)
		if placement.scalar is not None and placement.scalar.bits % BITS_PER_BYTE == 0:
			return max(placement.scalar.bits // BITS_PER_BYTE, 1)
		return None

	def _variable(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A member whose extent the data decides."""
		name   = _ident(local_name(struct, placement))
		base   = c_name(local_name(struct, placement))
		start  = self._offset_expression(struct, placement)
		length = self._length_expression(struct, placement)

		nested = self.resolved.structs.get(placement.type_name or "")

		# The length is the member's total extent, which a walk does not need:
		# it steps element by element. Asking for it first refused a run of
		# variable-size records before the branch that walks them ran (26.36).
		if start is None or (length is None and (nested is None
		                                         or nested.layout.is_fixed_size)):
			return ["", f"\t// {placement.path}: sized by"
			        f" `{sized_shown(placement)}`, which this backend cannot"
			        " resolve."]
		lines  = [
			"",
			f"\t/// {placement.path}: offset and extent both from the data.",
			f"\tpub fn {_composed(base + '_offset')}(&self) -> usize {{",
			# Accumulating, like the delimited members' own offset above.
			# This summed instead, and every term in the sum re-derived its
			# base by rescanning the members before it -- so the fix of 26.30
			# had reached the delimited members here and nothing placed after
			# them.
			*(self._offset_body(struct, placement) or [f"\t\t{start}"]),
			"\t}",
		]

		if nested is None:
			# `length` is not None here: the refusal above only lets a
			# missing one through for a variable-size struct element, which
			# this branch is not.
			assert length is not None
			# An element wider than a byte is reached by index, which the
			# constant-count emitter below has always done and this did not:
			# the same array with its count in the message came back as a
			# `&[u8]`, and the values in it are whatever byte order the schema
			# named rather than the host's.
			if indexed_elements(placement):
				lines.extend(self._variable_elements(struct, placement, length))
				return lines
			# Clamped to what the slice holds. The length is a field, so it is
			# whatever the message says, and `&bytes[at..at + declared]`
			# *panics* on a message that claims more than it carries -- which
			# is memory-safe and is still a denial of service in a `no_std`
			# build where a panic aborts. `validate` reports it as malformed;
			# this is what keeps a caller who skipped it running.
			lines.extend([
				"",
				f"\tpub fn {name}(&self) -> &[u8] {{",
				f"\t\tlet at = self.{_composed(base + '_offset')}();",
				f"\t\tlet n  = core::cmp::min({self._unparen(length)},",
				"\t\t\tself.bytes.len().saturating_sub(at));",
				"\t\t&self.bytes[at..at + n]",
				"\t}",
			])
			return lines

		inner = _pascal(placement.type_name or "")
		count = self._count_expression(struct, placement)

		# `[remaining]` says how many *bytes* are left, not how many elements
		# are in them, and an element with no single size has no stride to
		# divide the one by to get the other -- so there is no count here that
		# is not the walk itself. This wrote the Python `None` it came back as
		# straight into the module, where `None` is not a `usize` in any
		# language. C++ had the same line and the same defect.
		#
		# The walk is the answer rather than a refusal: every accessor below
		# reads `_count()`, and so does the offset of every member after the
		# run, so declining it would take the rest of the struct with it.
		# Of elements that end in their frame too, the first taking the rest:
		# C counts those, and these three declined what it answered (26.1376).
		walked = (count is None and not nested.layout.is_fixed_size
		          and has_computable_extent(self.resolved.structs, nested))
		if count is None and not walked:
			return lines + [
				"",
				f"\t// No {_composed(base + '_count')}(): one"
				f" `{placement.type_name}` cannot be measured",
				"\t// from its own bytes, so a run of them can neither be"
				" counted nor walked.",
			]

		# ...and where the count *is* the walk, the walks below stop at the
		# frame rather than calling it. A stopping rule that walks would make
		# every step of a walk a walk of its own.
		lines += self._tally_walk(struct, placement)
		total = f"self.{_composed(base + '_count')}()"
		# A run that ends at a sum adds as it steps, in place of counting by
		# a walk of its own and then taking it again (26.1980).
		so_far, adding = "n", []
		if placement.tally_each is not None:
			held = tallies.parts(placement.size_expr or "")
			assert held is not None
			total, so_far = self._tally_goal(struct, held[1]), "sum"
			adds   = self._over_fields(nested, placement.tally_each,
			                           "element", cast="i64", bounded=True)
			adding = ["\t\t\tsum = sum.saturating_add(situ_rt::nonneg("
			          f"{self._unparen(adds)}));"]
		bound = "" if count is None else f"n < self.{_composed(base + '_count')}() && "
		cap   = traverse.cap_count(self.resolved.structs, placement)
		each  = traverse.hands_its_index(placement)
		more, none = self._steps(placement)
		told  = [f"\tpub fn {_composed(base + '_count')}(&self) -> usize {{",
		         f"\t\t{count}",
		         "\t}"]

		if not nested.layout.is_fixed_size and not has_computable_extent(
				self.resolved.structs, nested):
			# The count is the message's; what it counts cannot be stepped
			# over, as C and C++ say (26.1382).
			return lines + ["", *told, "",
			                f"\t// No `{_ident(base)}`(): one"
			                f" `{placement.type_name}` cannot be measured",
			                "\t// from its own bytes, so a run of them cannot"
			                " be walked."]

		lines.extend([
			"",
			*([f"\t/// How many elements are here: `{placement.sized_by}` gives",
			   "\t/// the bytes that are left, and only the walk says how many",
			   "\t/// elements fit in them.",
			   f"\tpub fn {_composed(base + '_count')}(&self) -> usize {{",
			   f"\t\tlet mut at = self.{_composed(base + '_offset')}();",
			   "\t\tlet mut n  = 0usize;",
			   "",
			   "\t\twhile at < self.bytes.len() {",
			   f"\t\t\tlet element = {inner} {{ bytes: &self.bytes[at..]{self._child_fields(struct, placement, index='n')} }};",
			   "\t\t\tlet size    = element.extent();",
			   "",
			   f"\t\t\tif {none} || size > situ_rt::remaining(self.bytes.len(), at) {{",
			   "\t\t\t\t// A zero-extent element would walk here forever,",
			   "\t\t\t\t// and one past the end was never in this frame.",
			   "\t\t\t\tbreak;",
			   "\t\t\t}",
			   "\t\t\tat += size;",
			   "\t\t\tn  += 1;",
			   "\t\t}",
			   "\t\tn",
			   "\t}"]
			  if count is None else told),
			*([] if count is None else self._marked_copy(struct, told)),
			"",
			# WHAT IT COSTS, where it costs anything -- see the Python
			# emitter's note and 0060. A fixed-size element is indexed; a
			# walked one costs its index, so a loop over all of them is
			# quadratic. Spelled out rather than written with the same
			# characters the emitted line uses: a comment carrying the
			# literal mark made two sabotages land on the comment and
			# establish nothing.
			*([f"\t/// Element `index`. Bounded by the count as well as the",
			   "\t/// extent: bytes after the array are inside the view and are",
			   "\t/// not elements."]
			  if nested.layout.is_fixed_size else
			  ["\t/// Element `index`. An argument says how long each is, so the",
			   "\t/// first one's size finds any of them."]
			  if traverse.one_size(self.resolved.structs, placement) else [
				f"\t/// Element `index`. Bounded by the count as well as the",
				"\t/// extent. Walked: these have no single size, so there is",
				"\t/// no stride to index by.",
				"\t///",
				"\t/// O(index). A loop calling this for every element is",
				"\t/// O(n^2); walk the run with the cursor below instead",
				f"\t/// (`{_composed(base + '_next')}`, 0060).",
			  ]),
			*(counted_body := [
				f"\tpub fn {name}(&self, index: usize) -> Result<{inner}<'_>> {{",
				*([] if count is None else [
					f"\t\tif index >= self.{_composed(base + '_count')}() {{",
					"\t\t\treturn Err(Error::Bounds);",
					"\t\t}",
				]),
				*([f"\t\tlet at = self.{_composed(base + '_offset')}()"
				   f" + index * {inner}::SIZE;",
				   # The parent's arguments, as the walked form below hands
				   # them: a fixed element that takes one -- a TIFF directory
				   # entry in its file's byte order -- was built without and
				   # did not compile (26.968).
				   f"\t\t{inner}::new(&self.bytes[at..]"
				   f"{self._child_args(struct, placement, index='index')})"]
				  if nested.layout.is_fixed_size else [
					# No stride to index by, so the run is walked -- the
					# terminated run's walk with the count as its stopping rule.
					f"\t\tlet mut at = self.{_composed(base + '_offset')}();",
					"\t\tlet mut n  = 0usize;",
					"",
					f"\t\twhile {more} {{",
					f"\t\t\tlet element = {inner} {{ bytes: &self.bytes[at..]{self._child_fields(struct, placement, index='n')} }};",
					"\t\t\tlet size    = element.extent();",
					"",
					f"\t\t\tif {none} || size > situ_rt::remaining(self.bytes.len(), at) {{",
					"\t\t\t\t// A zero-extent element would walk here forever,",
					"\t\t\t\t// and one past the end was never in this frame.",
					"\t\t\t\tbreak;",
					"\t\t\t}",
					"\t\t\tif n == index {",
					f"\t\t\t\treturn {inner}::new(&self.bytes[at..at + size]"
					f"{self._child_args(struct, placement, index='n')});",
					"\t\t\t}",
					*self._step_over(placement, "index"),
					"\t\t}",
					"\t\tErr(Error::Bounds)",
				  ]),
				"\t}",
			]),
			*self._cursor_of(_composed(base + "_next"), inner, counted_body),
		])
		if placement.tally_each is not None and nested.layout.is_fixed_size:
			# Its count is a walk, and the indexed accessor holds an index to
			# it (26.1984).
			lines.extend([
				"",
				"\t/// The element after the one `cursor` last handed out, or the",
				"\t/// first for a default cursor; `Error::Bounds` once the run is",
				"\t/// over. The indexed accessor counts the run on every call,",
				"\t/// and this once, so a pass over the whole run is linear.",
				f"\tpub fn {_composed(base + '_next')}(&self, cursor: &mut"
				f" situ_rt::Cursor) -> Result<{inner}<'_>> {{",
				"\t\tlet index = cursor.n;",
				"\t\tif index == 0 {",
				f"\t\t\tcursor.total = self.{_composed(base + '_count')}();",
				"\t\t}",
				"\t\tif index >= cursor.total {",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				"\t\tlet at = if index == 0 {",
				f"\t\t\tself.{_composed(base + '_offset')}()",
				"\t\t} else {",
				f"\t\t\tcursor.at + {inner}::SIZE",
				"\t\t};",
				f"\t\tlet held = {inner}::new(self.bytes.get(at..)"
				".ok_or(Error::Bounds)?"
				f"{self._child_args(struct, placement, index='index')})?;",
				"\t\tcursor.at = at;",
				"\t\tcursor.n  = index + 1;",
				"\t\tOk(held)",
				"\t}",
			])

		if not nested.layout.is_fixed_size:
			lines.extend([
				"",
				"\t/// How far the whole run reaches: the walk above with no",
				"\t/// index to stop at. It is what places every member after",
				"\t/// the run, and nothing emitted it -- so those members",
				"\t/// were declined as having an offset this could not",
				"\t/// resolve, which was true only because this was missing.",
			])
			spanning = [
				(f"\tpub fn {_composed(base + '_span_from')}(&self,"
				 " start: usize) -> usize {"
				 if not descends(self.resolved.structs, struct, placement.type_name or "") else
				 f"\tpub fn {_composed(base + '_span_from_at')}(&self,"
				 " start: usize, depth: usize) -> usize {"),
				"\t\tlet mut at = start;",
				# The counter only where the stopping rule reads it. A run the
				# message counts stops at `n`; one that runs to the end of the
				# frame does not, and incrementing a number nothing looks at is
				# a warning -- which `-D warnings` makes an error, and which
				# invariant 23 says not to teach a reader to ignore.
				*((["\t\tlet mut n  = 0usize;"] if each else [])
				  if not bound else [
				  *(["\t\tlet mut sum = 0usize;"] if adding else []),
				  *(["\t\tlet mut n  = 0usize;"] if each or not adding else []),
				  # The count once: asked in the loop's condition it was read
				  # for every element, and bitcoin's outputs' count, behind
				  # the inputs, walked them each time (26.1218).
				  f"\t\tlet total = {total};"]),
				"",
				f"\t\twhile {f'{so_far} < total && ' if bound else ''}{more} {{",
				f"\t\t\tlet element = {inner} {{ bytes: &self.bytes[at..]{self._child_fields(struct, placement, index='n')} }};",
				("\t\t\tlet size    = element.extent();"
				 if not descends(self.resolved.structs, struct, placement.type_name or "") else
				 "\t\t\tlet size    = element.extent_at(depth + 1);"),
				"",
				f"\t\t\tif {none} || size > situ_rt::remaining(self.bytes.len(), at) {{",
				"\t\t\t\tbreak;",
				"\t\t\t}",
				*(self._step_over(placement, "total")
				  if each or bound and not adding else
				  ["\t\t\tat += size;"]),
				*adding,
				"\t\t}",
				"\t\tat - start",
				"\t}",
			]
			lines.extend(spanning)
			lines.extend(self._marked_copy(struct, spanning))
			lines.extend([
				# Whether every declared element is inside the frame, which
				# `check` asks and a span cannot answer: a span is summed
				# into the enclosing extent, so an unsatisfiable value there
				# wraps when added (26.676). A zero extent is a `[depth]`
				# cap or a degenerate element rather than a short frame, so
				# stopping there answers yes and leaves the message to the
				# nesting guard.
				#
				# And for a `[remaining]` run, with no count: it walks to
				# the end of the frame, and an element that runs past it is
				# the answer no (26.736).
				*([
					"",
					f"\t/// Whether every one of `{base}`'s declared elements"
					" is inside",
					"\t/// the frame. `check` asks this; a span cannot"
					" answer it, being",
					"\t/// summed into the enclosing extent (26.676). A zero"
					" extent is",
					"\t/// a `[depth]` cap or a degenerate element rather"
					" than a short",
					"\t/// frame, so stopping there answers yes and leaves"
					" it to the",
					"\t/// nesting guard.",
					f"\tpub fn {_composed(base + '_fits')}"
					+ ("_at(&self, depth: usize) -> bool {"
					   if descends(self.resolved.structs, struct, placement.type_name or "")
					   else "(&self) -> bool {"),
					*([f"\t\tlet mut at = self.{_composed(base + '_offset')}();",
					   *([] if cap is None and not each
					     else ["\t\tlet mut n  = 0usize;"]),
					   "",
					   "\t\twhile at < self.bytes.len() {",
					   # At most `max N` elements (26.1802).
					   *([] if cap is None else [
						f"\t\t\tif n == {cap} {{",
						"\t\t\t\treturn false;",
						"\t\t\t}"])] if not bound else
					  [f"\t\tlet total = self.{_composed(base + '_count')}();",
					   f"\t\tlet mut at = self.{_composed(base + '_offset')}();",
					   "\t\tlet mut n  = 0usize;",
					   "",
					   "\t\twhile n < total {",
					   "\t\t\tif at >= self.bytes.len() {"
					   if more == "at < self.bytes.len()" else
					   "\t\t\tif at > self.bytes.len() {",
					   "\t\t\t\treturn false;",
					   "\t\t\t}"]),
					f"\t\t\tlet element = {inner} {{"
					" bytes: &self.bytes[at..]"
					f"{self._child_fields(struct, placement, index='n')} }};",
					("\t\t\tlet size    = element.extent();"
					 if not descends(self.resolved.structs, struct, placement.type_name or "") else
					 "\t\t\tlet size    = element.extent_at(depth + 1);"),
					"",
					f"\t\t\tif {self._unparen(none)} {{",
					("\t\t\t\treturn false;"
					 if cap is not None or none != "size == 0"
					 or never_empty(self.resolved.structs, placement)
					 else "\t\t\t\treturn true;"),
					"\t\t\t}",
					"\t\t\tif size > situ_rt::remaining(self.bytes.len(),"
					" at) {",
					"\t\t\t\treturn false;",
					"\t\t\t}",
					*(["\t\t\tat += size;"]
					  if not bound and cap is None and not each
					  else self._step_over(placement, "total")),
					"\t\t}",
					"\t\ttrue",
					"\t}",
					*([] if not descends(self.resolved.structs, struct, placement.type_name or "") else [
						"",
						f"\tpub fn {_composed(base + '_fits')}(&self) -> bool {{",
						f"\t\tself.{_composed(base + '_fits_at')}(0)",
						"\t}",
					]),
				]),
				*( ["",
				    f"\tpub fn {_composed(base + '_span')}(&self) -> usize {{",
				    f"\t\tself.{_composed(base + '_span_from')}"
				    f"(self.{_composed(base + '_offset')}())",
				    "\t}"]
				   if not descends(self.resolved.structs, struct, placement.type_name or "") else
				   # The element names itself: the depth travels with the
				   # walk, and the plain forms start it at zero.
				   ["",
				    f"\tpub fn {_composed(base + '_span_from')}(&self,"
				    " start: usize) -> usize {",
				    f"\t\tself.{_composed(base + '_span_from_at')}(start, 0)",
				    "\t}",
				    "",
				    f"\tpub fn {_composed(base + '_span_at')}(&self,"
				    " depth: usize) -> usize {",
				    f"\t\tself.{_composed(base + '_span_from_at')}"
				    f"(self.{_composed(base + '_offset')}(), depth)",
				    "\t}",
				    "",
				    f"\tpub fn {_composed(base + '_span')}(&self) -> usize {{",
				    f"\t\tself.{_composed(base + '_span_from_at')}"
				    f"(self.{_composed(base + '_offset')}(), 0)",
				    "\t}"] ),
			])
		return lines

	def _variable_elements(self, struct: ResolvedStruct, placement: Placement,
			length: str) -> list[str]:
		"""`u16 x[n]`: a count the message gives, and a getter taking an index.

		The count is clamped to the slice, which is the same clamp the byte
		spelling above puts on its length and for the same reason: the number
		is the message's, and a caller looping to it would otherwise index
		past the frame (invariant 41).
		"""
		name   = _ident(local_name(struct, placement))
		base   = c_name(local_name(struct, placement))
		scalar = placement.scalar
		assert scalar is not None
		# The element's own type, which for an enum is `Option<E>` --
		# `_load` converts, and declaring the raw type here was a
		# getter that did not compile (26.1013).
		rtype = self._field_type(placement)
		load   = self._run_element(placement, scalar,
		                           f"self.{_composed(base + '_offset')}()")
		held   = self._elements_here(
			struct, placement,
			f"core::cmp::min({self._unparen(length)},\n"
			"\t\t\tself.bytes.len().saturating_sub(at))")

		return [
			"",
			f"\t/// How many {scalar.name} elements of `{placement.path}` are"
			" here.",
			"\t///",
			"\t/// The message says how many there are; this says how many the",
			"\t/// frame holds, which is the one a caller may loop to.",
			f"\tpub fn {_composed(base + '_count')}(&self) -> usize {{",
			f"\t\tlet at = self.{_composed(base + '_offset')}();",
			f"\t\t{held}",
			"\t}",
			"",
			f"\t/// Element `index`, an {scalar.name}.",
			"\t///",
			"\t/// No slice accessor: the element is ValueConverted, so bytes",
			"\t/// handed back whole would not be the values.",
			f"\tpub fn {name}(&self, index: usize) -> Result<{rtype}> {{",
			f"\t\tif index >= self.{_composed(base + '_count')}() {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			f"\t\tOk({load})",
			"\t}",
			*self._element_bits(
				placement, scalar, base, f"self.{_composed(base + '_offset')}()",
				[f"\t\tif index >= self.{_composed(base + '_count')}() {{",
				 "\t\t\treturn Err(Error::Bounds);",
				 "\t\t}"]),
		]

	def _element_bits(self, placement: Placement, scalar: ScalarType,
			base: str, start: str, guard: list[str]) -> list[str]:
		"""`_enum_bits` of an element: its number whatever it spells, which
		the getter answers `None` for and nothing else handed out (26.1856)."""
		if placement.type_name not in self.enums:
			return []
		plain = replace(placement, type_name=scalar.name)
		return [
			"",
			f"\t/// The bits behind element `index` of `{base}`, whatever they",
			"\t/// spell.",
			f"\tpub fn {_composed(base + '_bits')}(&self, index: usize)"
			f" -> Result<{self._rust_type(scalar)}> {{",
			*guard,
			f"\t\tOk({self._run_element(plain, scalar, start)})",
			"\t}",
		]

	def _scalar_array(self, struct: ResolvedStruct, placement: Placement,
			scalar: ScalarType) -> list[str]:
		"""`u16 samples[4]`: one getter taking an index.

		No slice: the element is `ValueConverted`, so bytes handed back whole
		would not be the values. Index them individually, which is C's rule and
		the reason it gives.
		"""
		name  = _ident(c_name(local_name(struct, placement)))
		count = placement.array_count or 0
		width = scalar.bits // BITS_PER_BYTE
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t// {placement.path}: this backend cannot resolve"
			        " where the array starts."]

		# The element's own type, which for an enum is `Option<E>` --
		# `_load` converts, and declaring the raw type here was a
		# getter that did not compile (26.1013).
		rtype = self._field_type(placement)
		load  = self._run_element(placement, scalar, self._unparen(start))

		# The check above is about the ARRAY: the index is the caller's and
		# the count is the schema's. Whether the FRAME reaches the element is
		# a different question, and at a dynamic offset it is one index 0 can
		# fail -- so "the first element is always there", which the
		# differential's own probe assumes, stops being true. `Err` rather
		# than a zero, matching what a data-sized run of these answers past
		# its clamped count; the probe maps it to 0 and the four agree.
		reach = ([] if placement.offset_bits is not None else [
			f"\t\tif self.bytes.len().saturating_sub("
			f"{self._unparen(start)} + index * {width}) < {width} {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
		])

		return [
			"",
			f"\t/// `{placement.path}`: {count} elements of {scalar.name}.",
			"\t///",
			"\t/// No slice accessor: the element is ValueConverted, so bytes",
			"\t/// handed back whole would not be the values.",
			f"\tpub const {name.upper()}_COUNT: usize = {count};",
			f"\tpub fn {name}(&self, index: usize) -> Result<{rtype}> {{",
			f"\t\tif index >= {count} {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			*reach,
			f"\t\tOk({load})",
			"\t}",
			*self._element_bits(
				placement, scalar, c_name(local_name(struct, placement)),
				self._unparen(start),
				[f"\t\tif index >= {count} {{",
				 "\t\t\treturn Err(Error::Bounds);",
				 "\t\t}", *reach]),
		]

	def _struct_array(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A counted array of structs, or of wide scalars."""
		# A wide scalar element gets an indexed getter, which is what C emits.
		# It reached the note below, which said `u16` has no fixed size -- of a
		# type that plainly has one, because the branch was only ever written
		# for struct elements.
		scalar = placement.scalar
		if scalar is not None and (traverse.bit_run(placement)
		                           or not scalar.is_bit_packed):
			return self._scalar_array(struct, placement, scalar)

		inner = self.resolved.structs.get(placement.type_name or "")
		if inner is None or not inner.layout.is_fixed_size:
			return ["", f"\t// {placement.path}: element type"
			        f" {placement.type_name} has no fixed size."]

		name  = _ident(local_name(struct, placement))
		count = placement.array_count or 0
		outer = _pascal(placement.type_name or "")

		# `offset_bytes` asserts on a member the message places, so a
		# `rec run[2]` behind a variable-length member raised `offset is
		# dynamic` rather than building -- the third path to reach that
		# assertion after the byte array (26.259) and the wide scalar
		# (26.262). C and C++ have always used the offset function here and
		# bounded the sub-view with it.
		start = self._offset_expression(struct, placement)
		if start is None:
			return ["", f"\t// {placement.path}: its offset is a sum this"
			        " backend cannot render."]

		# A static offset sits inside `SIZE_MIN`, which acquisition checked,
		# and keeps the slice it always had. A dynamic one is a sum the
		# message chose and can land past the end -- where an unchecked
		# slice panics rather than answering, which is the one thing an
		# accessor may not do. Same shape as the single nested member above.
		# The parent's arguments too, which a fixed array of structs that
		# take one was built without, so it did not compile (26.968).
		handed = self._child_args(struct, placement, index="index")
		# One a version brings is in no minimum: it is asked too (26.1853).
		if placement.offset_bits is not None \
				and (traverse.carried_end(placement) or 0) \
				<= struct.layout.size_bytes:
			body = [f"\t\t{outer}::new(&self.bytes[{placement.offset_bytes}"
			        f" + index * {outer}::SIZE..]{handed})"]
		else:
			body = [
				f"\t\tlet at = {start} + index * {outer}::SIZE;",
				f"\t\tif self.bytes.len() < at"
				f"{self._below(outer, 'SIZE', 'self.bytes.len() - at')} {{",
				"\t\t\treturn Err(Error::Bounds);",
				"\t\t}",
				f"\t\t{outer}::new(&self.bytes[at..]{handed})",
			]

		return [
			"",
			f"\t/// {placement.path}: {count} elements of {outer}.",
			f"\tpub fn {name}(&self, index: usize) -> Result<{outer}<'_>> {{",
			f"\t\tif index >= {count} {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
			*body,
			"\t}",
		]

	def _axes_doc(self, entry: Resolved) -> list[str]:
		vector = entry.vector
		axes   = " ".join(f"{axis.value}={vector.get(axis).render()}"
		                  for axis in (Axis.OFFSET, Axis.SIZE, Axis.REPR,
		                               Axis.ATOMIC, Axis.MUTATE))
		return [f"\t/// {entry.placement.path}: {axes}"]

	def _marker(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The byte-order marker's constants and accessors (section 8.3).

		Compared as a byte sequence rather than decoded as a number: it has to
		be readable before its own byte order is known.

		This backend said "not in the static subset yet" for the marker and
		then read every field it governs big-endian regardless, so a
		little-endian TIFF -- which is most of them -- came back byte-swapped
		with no diagnostic. The map said `ConditionallyConverted(byte_order)`
		on those fields the whole time.
		"""
		marker = self.markers.get(placement.type_name or placement.name)
		scalar = placement.scalar
		if marker is None or scalar is None:
			return []

		env    = self.resolved.layout.env
		little = evaluate(marker.little, env)
		big    = evaluate(marker.big, env)
		width  = scalar.bits
		name   = c_name(local_name(struct, placement))
		digits = width // 4

		return [
			"",
			f"\t/// `{placement.path}`: which byte order the rest of this frame",
			"\t/// uses, read from the data (8.3). Compared as a byte sequence",
			"\t/// rather than decoded as a number -- it has to be readable",
			"\t/// before its own order is known.",
			f"\tpub const {name.upper()}_LITTLE: u{width} ="
			f" 0x{little:0{digits}X};",
			f"\tpub const {name.upper()}_BIG: u{width} = 0x{big:0{digits}X};",
			"",
			"\t/// The host's own order. A writer stores this rather than",
			"\t/// picking one, which is what makes the writer deterministic",
			"\t/// even though the format admits both.",
			f"\tpub const {name.upper()}_HOST: u{width} ="
			f" if cfg!(target_endian = \"big\") {{",
			f"\t\tSelf::{name.upper()}_BIG",
			"\t} else {",
			f"\t\tSelf::{name.upper()}_LITTLE",
			"\t};",
			"",
			# The marker as read, big-endian whatever it says: what a member
			# hands a struct that takes its order as an argument.
			f"\tpub fn {_ident(name)}(&self) -> u{width} {{",
			f"\t\tsitu_rt::read_be(self.bytes, {placement.offset_bytes},"
			f" {width // 8}) as u{width}",
			"\t}",
			f"\tpub fn {_composed(name + '_is_little')}(&self) -> bool {{",
			f"\t\tlet held = situ_rt::read_be(self.bytes, {placement.offset_bytes},"
			f" {width // 8}) as u{width};",
			"\t\t" + " || ".join(
				f"held == 0x{one:0{digits}X}" for one in
				traverse.marker_literals(marker, "little",
				                         self.resolved.layout.env)),
			"\t}",
		]

	def _marker_predicate(self, placement: Placement) -> str:
		# Or the argument it was handed (`parameter magic order;`): the
		# caller's marker as the caller read it, against the literal the
		# marker declares. `self.` first either way, which the setter's
		# `as_ref()` rewrite below relies on.
		owner = placement.path.partition(".")[0]
		held  = self.resolved.structs.get(owner)
		# A field of a nested struct's is governed by a name in THAT
		# struct's scope, which this view answers from its own (26.1785).
		found = traverse.nested_marker(self.resolved.structs, placement)
		given = (None if held is None else
		         traverse.marker_argument(held, placement) if found is None
		         else found if found.parameter else None)
		if given is not None:
			marker = self.markers[given.type_name]
			width  = given.scalar.bits if given.scalar is not None else 32
			member = self._argument_ident(given)
			return " || ".join(
				f"self.{member} == 0x{one:0{width // 4}X}u{width}" for one in
				traverse.marker_literals(marker, "little",
				                         self.resolved.layout.env))
		if found is not None and found.path.count(".") > 1 \
				and found.scalar is not None and found.offset_bits is not None:
			width = found.scalar.bits
			return " || ".join(
				f"situ_rt::read_be(self.bytes, {found.offset_bytes},"
				f" {width // BITS_PER_BYTE}) == 0x{one:0{width // 4}X}"
				for one in traverse.marker_literals(
					self.markers[found.type_name or found.name], "little",
					self.resolved.layout.env))
		name = c_name(placement.marker or "" if found is None else found.name)
		return f"self.{_composed(name + '_is_little')}()"

	def _enum_match(self, enum: str, held: str) -> str:
		"""The member `held` is, or None."""
		return ("// SAFETY-FREE: the raw value is handed back where it is\n"
		        "\t\t// not a member; section 8.7 rejects those on parse.\n"
		        f"\t\tmatch {held} {{\n"
		        + "\n".join(
		            f"\t\t\t{value} => Some({_pascal(enum)}::"
		            f"{_pascal_part(member)}),"
		            for member, value in
		            self.resolved.layout.env.enums[enum].items())
		        + "\n\t\t\t_ => None,\n\t\t}")

	def _load(self, placement: Placement, scalar: ScalarType,
			offset: str | None = None, bits: str | None = None) -> str:
		raw   = self._raw_load(placement, scalar, offset, bits)
		rtype = self._rust_type(scalar)

		if scalar.is_bcd:
			raw = f"situ_rt::bcd_decode({raw}, {scalar.digits})"

		if placement.type_name in self.enums:
			return self._enum_match(
				placement.type_name or "",
				f"{raw} as {self._rust_type(scalar)}")

		if scalar.kind is ScalarKind.FLOAT and scalar.bits in (32, 64):
			# Reinterpreted, not converted: `bits as f64` is the number
			# 4.6e18 where the bytes say 1.5 (26.1349's fault in C).
			return f"{rtype}::from_bits({raw} as u{scalar.bits})"
		return f"{raw} as {rtype}"

	def _number(self, placement: Placement, scalar: ScalarType,
			offset: str | None = None) -> str:
		"""The integer a field states, for a length or an expression: an
		enum's is its bytes, and packed decimal's is not -- `bcd2 t; u8 x[t]`
		over 0x12 is twelve and was eighteen (26.1396)."""
		raw = self._raw_load(placement, scalar, offset)
		return (f"situ_rt::bcd_decode({self._unparen(raw)}, {scalar.digits})"
		        if scalar.is_bcd else raw)

	def _raw_load(self, placement: Placement, scalar: ScalarType,
			offset: str | None = None, bits: str | None = None) -> str:
		at  = offset if offset is not None else str(placement.offset_bytes)

		if scalar.is_bit_packed:
			msb  = placement.bit_order is not ast.BitOrder.LSB_FIRST
			first = bits if bits is not None else placement.offset_bits
			raw  = (f"situ_rt::read_bits(self.bytes, {first},"
			        f" {scalar.bits}, {str(msb).lower()})")
			if scalar.signed:
				return f"situ_rt::sign_extend({raw}, {scalar.bits})"
			return raw

		# A field the data decides the order of. Without this it read the
		# marker's own format big-endian whatever the marker said.
		if placement.marker is not None:
			predicate = self._marker_predicate(placement)
			width     = scalar.bits // BITS_PER_BYTE
			raw       = (f"(if {predicate} {{"
			             f" situ_rt::read_le(self.bytes, {at}, {width}) }}"
			             f" else {{ situ_rt::read_be(self.bytes, {at},"
			             f" {width}) }})")
			if scalar.signed:
				# Bare as an argument: `unused_parens` refuses the
				# parentheses the `as` cast below needs, and a signed
				# marker-ordered member is where the two meet -- pcap's
				# `thiszone`, the first in the corpus (26.961).
				return (f"situ_rt::sign_extend({raw[1:-1]},"
				        f" {scalar.bits})")
			return raw

		reader = _reader(placement.endian)
		raw    = (f"situ_rt::{reader}(self.bytes, {at},"
		          f" {scalar.bits // BITS_PER_BYTE})")
		if scalar.signed:
			return f"situ_rt::sign_extend({raw}, {scalar.bits})"
		return raw

	# -- writes --------------------------------------------------------

	# -- obligations (sections 14.2 and 16.1) ---------------------------

	def _dirty_bits(self, struct: ResolvedStruct, placement: Placement) -> str:
		"""The bits every obligation over this field stands for, ORed.

		Every one, not the first: a field under a tag *and* an invariant leaves
		both stale, and marking one of the two is a buffer that reports itself
		ready to send while a covered byte no longer matches what
		authenticates it.
		"""
		names = [("Self" if holder is struct else
		          f"{_pascal(holder.name)}Mut")
		         + f"::DIRTY_{c_name(held.local).upper()}"
		         for holder, held in traverse.obligations_of(
			         self.schema, self.resolved.structs, struct, placement)]
		return " | ".join(names) if names else "0"

	def _dirty_constants(self, struct: ResolvedStruct) -> list[str]:
		"""One associated constant per obligation over this struct's bytes.

		The numbering is `traverse.obligations`, shared with the other three
		backends: a caller who reads a bit out of one language's generated code
		and checks it against another's must find the same answer.
		"""
		held = obligations(self.schema, struct)
		if not held:
			return []

		lines = ["",
		         "\t/// Dirty bits. A covered write sets one; the buffer is not",
		         "\t/// transmittable until it is cleared -- a tag by being",
		         "\t/// recomputed and finalized, a derived field by its recompute."]
		lines.extend(
			f"\tpub const DIRTY_{c_name(one.local).upper()}: u32 = {hex(1 << one.bit)};"
			for one in held)
		lines.append(f"\tpub const DIRTY_MASK: u32 = {hex(dirty_mask(held))};")
		return lines

	def _invariants(self, struct: ResolvedStruct) -> list[str]:
		"""A derived field, and the one thing allowed to write it.

		The lattice has already refused the plain setter -- `mutate` is
		Immutable -- so without this the schema could state a relationship and
		never satisfy it.
		"""
		lines: list[str] = []

		for decl in derived_by(self.schema, struct):
			field = decl.derived.partition(".")[2]
			entry = next((e for e in struct.entries
			              if e.placement.path == f"{struct.name}.{field}"), None)
			if entry is None or entry.placement.scalar is None:
				continue

			base  = c_name(field)
			right, asked = traverse.derived_from(
				self.schema, self.resolved.structs, struct, decl)
			walked = self._shared_walks(struct, asked, set())
			value = invariant_expression(
				struct, right, self,
				lambda: self._size_term(struct, struct.name),
				# A length stays a `usize` here, where a rule widens it.
				{name: text.removeprefix("(").removesuffix(" as u64)")
				 if isinstance(asked[name], traverse.RunLength) else text
				 for name, text in self._same_reads(struct, asked).items()})
			# A field the data places is stored where its setter would store
			# it, behind the same question of whether the frame reaches it
			# (26.2126). What no setter reaches gets 16.1's answer for what a
			# build cannot do, as a right side it cannot evaluate does.
			fits = self._fits(struct, entry.placement,
			                  max(1, (entry.placement.scalar.bits + BITS_PER_BYTE - 1)
			                         // BITS_PER_BYTE))
			why = never_stored(entry.placement) or (
				"sits where no setter reaches it"
				if entry.placement.offset_bits is None and fits is None
				else None)
			if why is not None:
				lines.extend([
					"",
					f"\t// No recompute_{base}(): `{field}` {why}.",
					"\t// The refusal to write it directly still stands.",
				])
				continue
			if value is None:
				lines.extend([
					"",
					f"\t// No recompute_{base}(): this backend cannot evaluate",
					f"\t// `{unparse_expr(decl.expr)}` at run time. The refusal to",
					"\t// write the field directly still stands, so the invariant",
					"\t// cannot be broken -- only left unsatisfiable here.",
				])
				continue

			# Read through the view: an extent lives on it and not on this
			# `Mut`, and `size(s.body)` named one that did not exist here,
			# so the schema compiled in three backends and not in this one.
			value  = value.replace("self.", "self.as_ref().")
			scalar = entry.placement.scalar
			rtype  = self._field_type(entry.placement, writing=True)
			bit    = f"Self::DIRTY_{base.upper()}"
			most   = most_it_holds(struct, decl, entry.placement)

			lines.extend([
				"",
				f"\t/// `{decl.derived} == {unparse_expr(decl.expr)}`",
				"\t///",
				f"\t/// Writing anything the right side reads sets `{bit}`, and",
				"\t/// the buffer is not transmittable until this recomputes",
				"\t/// (section 16.1).",
				f"\tpub fn {_composed(f'recompute_{base}')}(&mut self,"
				" dirty: &mut Dirty) {",
				*(line.replace("self.", "self.as_ref().") for line in walked),
				# C's: one that does not fit is left stale.
				*([f"\t\tlet value = {value};",
				   f"\t\tif value as u64 > {most} {{",
				   "\t\t\treturn;",
				   "\t\t}",
				   f"\t\tlet value = value as {rtype};"]
				  if most is not None else
				  [f"\t\tlet value = ({value}) as {rtype};"]),
				*([f"\t\tif !({_through_the_reader(fits)}) {{",
				   "\t\t\treturn;", "\t\t}",
				   "\t\t" + _through_the_reader(self._store(
					entry.placement, scalar, self._unparen(
						self._offset_expression(struct, entry.placement)
						or "")))]
				  if fits is not None else
				  [f"\t\t{self._store(entry.placement, scalar)}"]),
				f"\t\tdirty.clear({bit});",
				"\t}",
			])

		return lines

	# -- invariant.Terms, in Rust ---------------------------------------

	def literal(self, value: int) -> str:
		return f"{value}usize"

	def binary(self, op: str, left: str, right: str) -> str:
		return f"({left} {op} {right})"

	def offset(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		return (f"{placement.offset_bytes}usize" if placement.offset_bits is not None
		        else None)

	def size(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		if placement.is_fixed_size:
			return f"{placement.size_bits // BITS_PER_BYTE}usize"
		return self._length_expression(struct, placement)

	def count(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		return self._count_expression(struct, placement)

	def value(self, struct: ResolvedStruct,
			placement: Placement) -> str | None:
		"""What a sibling holds, for a bound that names one.

		`_bits` where that sibling is an enum, for the key builders' reason:
		its getter answers `Option<T>` and `Option<T> as i64` is not a cast,
		so `u8 n [max = kind]` did not compile. A bound compares numbers, and
		an unnamed value is a number like any other. `_value` for a varint,
		whose getter answers a `Result`.
		"""
		if not traverse.holds_one_number(placement):
			return None
		if traverse.bounds_from_inside(struct, placement):
			return "(" + self._over_fields(
				struct, local_name(struct, placement), "self", "i64") + ")"
		if not is_own_member(struct, placement):
			return None
		# A parameter is the caller's argument (0050), not a member the
		# view holds bytes for: reading it through the getter named an
		# accessor no backend emits (26.798).
		if placement.parameter:
			return f"(self.{self._argument_ident(placement)} as i64)"
		if placement.since:
			return "(" + self._over_fields(
				struct, local_name(struct, placement), "self", "i64") + ")"
		name = _ident(local_name(struct, placement))
		if placement.type_name in self.enums:
			name = f"{name}_bits"
		if placement.varint is not None:
			name = f"{name}_value"
		return f"(self.{name}() as i64)"

	def element_value(self, struct: ResolvedStruct, run: Placement,
			index: int, member: Placement) -> str | None:
		"""A bound reading one element of a run -- `[max = n[0].f]`."""
		if run.element_bits is None or member.scalar is None:
			return None
		if member.offset_bits is None:
			return None
		base = self._offset_expression(struct, run)
		if base is None:
			return None
		fixed = index * (run.element_bits // 8) + member.offset_bits // 8
		at = f"({base}) + {fixed}"
		return f"({self._load(member, member.scalar, at)} as i64)"

	def bound_literal(self, value: int) -> str:
		"""Plain, because a bound is compared against a widened value."""
		return str(value)


	def _setter(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		placement = entry.placement
		scalar    = placement.scalar

		if placement.kind != "field":
			return []
		if scalar is None or placement.array_count is not None \
				or placement.sized_by is not None:
			# A run has no setter: its bytes are the slice above. Where the
			# map has *weakened* `mutate`, though, that is a claim about the
			# member and section 1 says the absence is explained -- and this
			# said nothing for `message.opts`, whose length a field decides.
			mutate = entry.vector.get(Axis.MUTATE)
			if scalar is None or mutate.base in ("InPlaceFixed",
			                                     "InPlaceSlack"):
				return []
			name = _composed(f"set_{c_name(local_name(struct, placement))}")
			return ["",
			        f"\t// No {name}(): mutate is {mutate.render()}. The slice",
			        "\t// above is where the bytes are; making room for more of",
			        "\t// them is a rewrite of the frame rather than a store."]
		if placement.type_name in self.structs:
			return []

		# A member placed by `at` is the MESSAGE's, at an offset from its
		# start: a setter on this view wrote it at its nominal place in the
		# frame -- `u8 v at off` stored into the element's byte 1, whatever
		# sat there -- where C, C++ and Python emit none (26.1364).
		if placement.located is not None:
			return ["",
			        f"	// No {_composed('set_' + c_name(local_name(struct, placement)))}"
			        "(): placed by `at` in the message, which this view does",
			        "	// not hold."]

		# A scalar at a *dynamic* offset is writable too, and this backend
		# emitted nothing at all for one -- no setter and no note, so a field
		# the capability map calls `mutate = InPlaceFixed` could be read here
		# and not written. `example/dnsname`'s `question.qtype` sits after a
		# name and is the case; the other three have had the setter since
		# 26.27, and each does nothing where the member does not fit (26.35).
		if placement.offset_bits is None:
			return self._dynamic_setter(struct, entry)

		# `set_` plus a raw identifier is not one: `r#` has to prefix the whole
		# name. `set_type` is not a keyword, so the escape is only needed on
		# the getter.
		base = c_name(local_name(struct, placement))
		name = _ident(local_name(struct, placement))
		setter = _composed(f"set_{base}")

		if entry.vector.get(Axis.MUTATE).base != "InPlaceFixed":
			return ["",
			        f"\t// No {setter}(): mutate is"
			        f" {entry.vector.get(Axis.MUTATE).render()}."]
		rtype = self._field_type(placement, writing=True)

		if placement.since is not None and placement.version_field is not None:
			# Writing it to an earlier message puts these bytes past that
			# message's end. `Result` is `#[must_use]`, so unlike C the
			# refusal cannot be dropped without a warning.
			version = self._version(struct, placement, "self.as_ref()")
			# ...and where a tag covers it, the write marks the tag stale as
			# the covered setter below does. This returned first and took
			# no dirty word, so a covered versioned write left the tag
			# stale with nothing to say so (26.765).
			dirty = ("dirty: &mut Dirty, " if placement.covered_by else "")
			mark  = ([f"\t\tdirty.mark({self._dirty_bits(struct, placement)});"]
			         if placement.covered_by else [])
			return [
				"",
				f"\t/// Writing this to a message older than version"
				f" {placement.since} would put",
				"\t/// these bytes past its end, so it refuses.",
				f"\tpub fn {setter}(&mut self, {dirty}value: {rtype})"
				" -> Result<()> {",
				f"\t\tif {version} < {placement.since} {{",
				"\t\t\treturn Err(Error::Version);",
				"\t\t}",
				# The declared version is the message's claim, not a fact
				# about the buffer: `ver = 2` in three bytes passed this and
				# panicked in `write_be` on the byte after the frame.
				*self._versioned_bounds(placement, "self.bytes"),
				f"\t\t{self._store(placement, scalar)}",
				*mark,
				"\t\tOk(())",
				"\t}",
			]

		# A covered write takes the dirty word, because it has to mark a bit
		# that outlives the view. This backend used to refuse the setter
		# outright, which is sound but leaves a field the map calls writable
		# with no way to write it -- and the schema then means something
		# narrower in Rust than in the other three.
		if placement.covered_by:
			what = ", ".join(placement.covered_by)
			return [
				"",
				f"\t/// Writing this leaves {what} stale, so it takes the dirty",
				"\t/// word and marks the bit. The cost is in the signature",
				"\t/// rather than in a comment somebody may not read.",
				f"\tpub fn {setter}(&mut self, dirty: &mut Dirty, value: {rtype}) {{",
				f"\t\t{self._store(placement, scalar)}",
				f"\t\tdirty.mark({self._dirty_bits(struct, placement)});",
				"\t}",
			]

		return [
			"",
			f"\tpub fn {setter}(&mut self, value: {rtype}) {{",
			f"\t\t{self._store(placement, scalar)}",
			"\t}",
		]

	def _nothing(self, placement: Placement) -> str:
		"""What a getter returns where the member is not in the frame."""
		if placement.type_name in self.enums:
			return "None"
		scalar = placement.scalar
		if scalar is not None and scalar.kind is ScalarKind.FLOAT \
				and scalar.bits in (32, 64):
			return "0.0"	# a float literal: `0` is an integer (26.1350)
		return "0"

	def _dynamic_setter(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		"""A setter for a scalar whose offset the message decides.

		Does nothing where the member does not fit, which is what C, C++ and
		Python do: writing past the frame is somebody else's data, and
		`validate` is where the caller learns the message was malformed.
		"""
		placement = entry.placement
		scalar    = placement.scalar
		assert scalar is not None

		base   = c_name(local_name(struct, placement))
		setter = _composed(f"set_{base}")

		if entry.vector.get(Axis.MUTATE).base != "InPlaceFixed":
			return ["",
			        f"\t// No {setter}(): mutate is"
			        f" {entry.vector.get(Axis.MUTATE).render()}."]

		offset = self._offset_expression(struct, placement)
		fits   = self._fits(struct, placement,
		                    max(1, (scalar.bits + BITS_PER_BYTE - 1)
		                        // BITS_PER_BYTE))
		if offset is None or fits is None:
			return ["",
			        f"\t// No {setter}(): this backend cannot resolve where"
			        " the member starts."]

		rtype = self._field_type(placement, writing=True)

		# A covered member takes the dirty word here as it does at a constant
		# offset. This returned an empty list saying "the covered form is
		# emitted below", and below is in the caller, which had already
		# dispatched here -- so a tag-covered member behind a variable-length
		# one had no setter in this backend and no note either, while the
		# other three wrote it (invariant 48).
		covered = list(placement.covered_by)
		what    = ", ".join(covered)
		# A `[since]` member the message places is still versioned. This
		# path was taken before the versioned setter's, so it stored into
		# a version-1 message whatever followed `d[n]` -- the next
		# message's bytes, in a stream (26.770). The version first, as the
		# static one asks it, and then the 26.27 guard.
		versioned = placement.since is not None \
		            and placement.version_field is not None
		# A value whose first byte the reader skips is refused: written, it
		# would be passed over and the next byte read as this member
		# (26.1432). It panics, as Python's raises, rather than answering a
		# `Result`: the setter's signature is 1.0's, and what 1.x promises
		# about it is the holder's (0a).
		lead = skipped_lead(placement)
		answers = versioned
		done = "return Ok(());" if answers else "return;"
		refuse_lead = [] if lead is None else [
			"\t\tif " + " || ".join(
				f"((value as u64) >> {lead[1]}) & 0xFF == {byte:#04x}"
				for byte in lead[0]) + " {",
			f'\t\t\tpanic!("{placement.path}: begins with a byte its reader'
			' skips");',
			"\t\t}"]
		return [
			"",
			*([] if not covered else [
				f"\t/// Writing this leaves {what} stale, so it takes the dirty",
				"\t/// word and marks the bit.",
			]),
			*([] if not versioned else [
				f"\t/// Writing this to a message older than version"
				f" {placement.since} would put",
				"\t/// these bytes past its end, so it refuses.",
			]),
			*([] if lead is None else [
				"\t/// # Panics",
				"\t/// On a value whose first byte its reader skips: the reader",
				"\t/// would pass over it and read the next byte as this member.",
			]),
			"\t/// Does nothing where the member does not fit: its offset is a",
			"\t/// sum of lengths the message chose, and writing past the frame",
			"\t/// is somebody else's data. `validate` reports such a message.",
			f"\tpub fn {setter}(&mut self,"
			+ (" dirty: &mut Dirty," if covered else "")
			+ f" value: {rtype})"
			+ (" -> Result<()>" if answers else "") + " {",
			*refuse_lead,
			*([] if not versioned else [
				"\t\tif "
				+ self._version(struct, placement, "self.as_ref()")
				+ f" < {placement.since} {{",
				"\t\t\treturn Err(Error::Version);",
				"\t\t}",
			]),
			f"\t\tif !({_through_the_reader(fits)}) {{",
			f"\t\t\t{done}",
			"\t\t}",
			f"\t\t{_through_the_reader(self._store(placement, scalar, self._unparen(offset)))}",
			*([] if not covered else [
				f"\t\tdirty.mark({self._dirty_bits(struct, placement)});",
			]),
			*(["\t\tOk(())"] if answers else []),
			"\t}",
		]

	def _store(self, placement: Placement, scalar: ScalarType,
			offset: str | None = None) -> str:
		at    = offset if offset is not None else str(placement.offset_bytes)
		value = "value as u64"
		if scalar.kind is ScalarKind.FLOAT and scalar.bits in (32, 64):
			value = "value.to_bits() as u64"

		if placement.type_name in self.enums:
			value = "value as u64"
		if scalar.is_bcd:
			value = f"situ_rt::bcd_encode({value}, {scalar.digits})"

		if scalar.is_bit_packed:
			msb = placement.bit_order is not ast.BitOrder.LSB_FIRST
			return (f"situ_rt::write_bits(self.bytes, {placement.offset_bits},"
			        f" {scalar.bits}, {str(msb).lower()}, {value});")

		# The write has to agree with the read, or a round trip swaps the
		# value: the getter branched on the marker and the setter did not.
		if placement.marker is not None:
			# Through `as_ref`: the setters are on the `Mut` struct and the
			# marker accessor is on the read one, which is the split this
			# backend makes everywhere rather than anything about markers.
			width = scalar.bits // BITS_PER_BYTE
			predicate = self._marker_predicate(placement).replace(
				"self.", "self.as_ref().", 1)
			return (f"if {predicate} {{"
			        f" situ_rt::write_le(self.bytes, {at}, {width}, {value}) }}"
			        f" else {{ situ_rt::write_be(self.bytes, {at}, {width},"
			        f" {value}) }}")

		writer = _writer(placement.endian)
		return (f"situ_rt::{writer}(self.bytes, {at},"
		        f" {scalar.bits // BITS_PER_BYTE}, {value});")

	# -- validation ----------------------------------------------------

	def _arguments(self, struct: ResolvedStruct) -> list[Placement]:
		"""The `parameter`s this struct takes, in declaration order (0050).

		Scalars by construction: `wellformed.check_parameters` refuses a
		struct-typed one, so the callers below may ask for a Rust type
		without a second guard for a case the front end has already closed.
		"""
		return [held for held in own_members(struct)
		        if held.parameter and held.scalar is not None]

	def _argument_ident(self, held: Placement) -> str:
		"""The field's spelling, which is also the argument's.

		Prefixed, because the view has a `bytes` field of its own and a
		parameter named `bytes` declared it twice -- see
		`traverse.argument_spelling`. One spelling for the field and the
		argument both, since `Self { bytes, arg_n }` is shorthand and
		breaks the moment they differ.
		"""
		return traverse.argument_spelling(held.name, _ident)

	def _argument_signature(self, struct: ResolvedStruct) -> str:
		"""What `new` adds for them, undefaulted: Rust has no default
		argument and should not grow one here by convention -- situ does
		not know the caller's block size, and a view built on a guessed
		one reads the wrong bytes confidently."""
		return "".join(
			f", {self._argument_ident(one)}: {self._rust_type(one.scalar)}"
			for one in self._arguments(struct) if one.scalar is not None)

	def _step_over(self, placement: Placement, goal: str) -> list[str]:
		"""C's: past every element the size of this one at once (26.1990)."""
		if not traverse.one_size(self.resolved.structs, placement):
			return ["\t\t\tat += size;", "\t\t\tn  += 1;"]
		return [
			"\t\t\t// Every element is as long as this one.",
			"\t\t\tlet by = (situ_rt::remaining(self.bytes.len(), at) / size)"
			f".min({goal} - n);",
			"\t\t\tat += by * size;",
			"\t\t\tn  += by;",
		]

	def _steps(self, placement: Placement, at: str = "at",
			limit: str = "self.bytes.len()", size: str = "size",
			n: str = "n") -> tuple[str, str]:
		"""Whether an element may start at `at`, and whether one of `size`
		ends the walk: `traverse.passes_empty`."""
		if not traverse.passes_empty(self.resolved.structs, placement):
			return f"{at} < {limit}", f"{size} == 0"
		return (f"{at} <= {limit}",
		        f"({size} == 0 && {n} / 8 >= {limit} + {traverse.EMPTIES // 8})")

	def _child_values(self, struct: ResolvedStruct, placement: Placement,
			held: str, index: str | None = None) -> list[tuple[str, str]]:
		"""What this member hands its type, as (field, value) (0068).

		Rendered in the PARENT over `held`, in the order the child declares
		its parameters, each cast to the parameter's own type -- which the
		layout has already shown it fits. `index` is the element's own,
		where a run may hand it on (26.1897).
		"""
		if not placement.arguments:
			return []
		inner = self.resolved.structs[placement.type_name or ""]
		given = dict(placement.arguments)
		found = []
		for one in self._arguments(inner):
			assert one.scalar is not None
			source = given[one.name]
			# Held to the parameter's range where the type alone does not
			# say it fits (26.904). In `i64`, or `length - 4` panics in a
			# debug build on the message whose `[min]` it reads.
			bounds = handed_range(struct, one, source)
			# Where this struct begins, handed to a member counted from it
			# further down (26.1601): its bytes' ADDRESS, there being no
			# message here to measure from. The located accessor, which has
			# the message, takes the message's address from it.
			if re.fullmatch(rf"offset\(\s*{re.escape(struct.name)}\s*\)",
			                source.strip()):
				found.append((self._argument_ident(one),
				              f"{held}.bytes.as_ptr() as usize as u64"))
				continue
			# `remaining` from the member's start, signed: C's copy says why
			# (26.993).
			extra  = None
			start  = self._offset_expression(struct, placement)
			if start is not None and held == "self" \
					and re.search(r"\bremaining\b", source):
				room  = self._framed(
					struct, placement,
					f"situ_rt::remaining(self.bytes.len(), {start})")
				extra = {"remaining": f"({room} as i64)"}
			# Signed where it compares: in the parameter's `u64` a child
			# id held against -1 was one Rust has no negative of (26.1786).
			whole  = exact.handed(self.resolved, struct, source)
			value  = (f"({self._over_fields(struct, whole, held, cast='i64', bounded=True, extra=extra)})"
			          f" as {self._rust_type(one.scalar)}"
			          if bounds is None and (_COMPARISON.search(source)
			                                 or _LOGICAL.search(source)) else
			          self._over_fields(struct, source, held,
			                            cast=self._rust_type(one.scalar),
			                            extra=extra)
			          if bounds is None else
			          self._clamped(self._over_fields(
			              struct, whole, held, cast="i64", bounded=True,
			              extra=extra), *bounds)
			          + f" as {self._rust_type(one.scalar)}")
			found.append((self._argument_ident(one), traverse.at_index(
				self._unparen(value), index, placement)))
		return found

	@staticmethod
	def _clamped(value: str, low: int, high: int) -> str:
		"""`value` held to a range, in `i64`: said where a literal shifted
		stands in it, which a method called on makes an `i32` (26.2030)."""
		if " Ok(by) " in value:
			return f"i64::clamp({unwrap_parens(value)}, {low}, {high})"
		return f"({value}).clamp({low}, {high})"

	def _entering_depth(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`[depth]` asked of a member that enters a cycle, over the frame.

		A view is sized by an extent that stops one level past the bound, so
		a chain ending where the view does hides the level that breaks it,
		and `validate` on that view called a message too deep short. Asked of
		what remains of the frame instead, and first, as the struct's own
		`validate` asks it at the top of a message (26.904).
		"""
		if not enters_a_cycle(self.resolved.structs, struct, placement):
			return []
		start = self._offset_expression(struct, placement)
		if start is None:
			return []
		nested   = placement.type_name or ""
		declared = declared_depth(self.schema, nested)
		limit    = depth_limit(self.schema, nested)
		refused  = "Depth" if limit < declared else "Constraint"
		# A chain `at` places is followed through the MESSAGE, as the
		# member's own check follows it: over the member's bytes alone its
		# links, which are offsets in the message, were read from the
		# member's start (26.1254).
		probe    = ("nesting_in(msg)"
		            if self._reaches_located(self.resolved.structs[nested])
		            else "nesting()")
		return [
			"\t\t{",
			f"\t\t\tlet at = {self._unparen(start)};",
			f"\t\t\tif at < self.bytes.len() && ({_pascal(nested)} {{"
			f" bytes: &self.bytes[at..]{self._child_fields(struct, placement)}"
			f" }}).{probe} > {min(declared, limit)} {{",
			*([f"\t\t\t\treturn Err(Error::{refused});"]
			  if not self._loops(self.resolved.structs[nested]) else
			  ["\t\t\t\t// Unless it loops (26.1254).",
			   f"\t\t\t\treturn Err(if ({_pascal(nested)} {{"
			   " bytes: &self.bytes[at..] }).loops_in(msg) {",
			   "\t\t\t\t\tError::Constraint",
			   "\t\t\t\t} else {",
			   "\t\t\t\t\tError::Depth",
			   "\t\t\t\t});"]),
			"\t\t\t}",
			"\t\t}",
		]

	def _child_fields(self, struct: ResolvedStruct, placement: Placement,
			held: str = "self", index: str | None = None) -> str:
		"""The same, as a struct literal's trailing fields."""
		return "".join(f", {field}: {value}" for field, value
		               in self._child_values(struct, placement, held, index))

	def _child_args(self, struct: ResolvedStruct, placement: Placement,
			held: str = "self", index: str | None = None) -> str:
		"""The same, as a call's trailing arguments."""
		return "".join(f", {value}" for _, value
		               in self._child_values(struct, placement, held, index))

	def _argument_fields(self, struct: ResolvedStruct) -> str:
		return "".join(f", {self._argument_ident(one)}"
		               for one in self._arguments(struct))

	def _argument_copies(self, struct: ResolvedStruct) -> str:
		"""`as_ref` hands the same arguments on: the read-only view is the
		same message under the same assumptions, and one that dropped them
		would answer a different question about the same bytes."""
		return "".join(f", {self._argument_ident(one)}:"
		               f" self.{self._argument_ident(one)}"
		               for one in self._arguments(struct))

	def _nested_floor(self, placement: Placement) -> int:
		"""The fewest bytes one of a nested member's struct takes."""
		return traverse.size_floor(self.resolved.structs, placement.type_name)

	def _dotted(self, struct: ResolvedStruct, placement: Placement) -> bool:
		"""Whether a member is another type's to check, not this struct's.

		C's copy says why: a sealed region's own member is this struct's,
		on the view when the region waives its gate and in the gate's
		check (`self._opening`) when it does not (26.1465)."""
		if "." not in placement.path[len(struct.name) + 1:]:
			return False
		region = traverse.region_of(struct, placement)
		if region is None:
			return True
		if placement.unverified_ok:
			return False
		return self._opening != region.path

	def _checked_entries(self, struct: ResolvedStruct) -> list[Resolved]:
		"""The members `validate` asks about: the struct's own, and a
		waived sealed region's, which nobody else checks -- or, while the
		open's check is written, the opened region's (26.1465)."""
		return [entry for entry in struct.entries
		        if traverse.is_own_member(struct, entry.placement)
		        or not self._dotted(struct, entry.placement)
		        and traverse.region_of(struct, entry.placement) is not None]

	def _reserved_since(self, struct: ResolvedStruct, placement: Placement,
			lines: list[str]) -> list[str]:
		"""A reserved member's checks, asked only of a message that has it.

		It has no accessor to say so, as every other versioned member's
		does: an older message was held to the pattern in whatever bytes
		followed it, and one the frame cut was read past its end (26.1756).
		"""
		if not traverse.reserved_from_a_version(struct, placement) or not lines:
			return lines
		fits = self._fits_check(struct, placement)
		if placement.offset_bits is not None and placement.is_fixed_size:
			end  = (placement.offset_bits + placement.size_bits + BITS_PER_BYTE - 1) \
				// BITS_PER_BYTE
			fits = [f"\t\tif self.bytes.len() < {end} {{",
			        "\t\t\treturn Err(Error::Bounds);", "\t\t}"]
		version = self._version(struct, placement, "self")
		return [f"\t\tif {version} >= {placement.since} {{",
		        *[f"\t{line}" if line else line for line in [*fits, *lines]],
		        "\t\t}"]

	def _from_a_version(self, struct: ResolvedStruct, arm: Placement,
			lines: list[str]) -> list[str]:
		"""Statements over a member only a message from `arm`'s version on
		has, asked of no other (26.1792)."""
		if not lines:
			return lines
		version = self._rule_text(struct, arm.version_field or "")
		return [f"\t\tif {version} >= {arm.since} {{",
		        *[f"\t{line}" if line else line for line in lines], "\t\t}"]

	def _carried_fits(self, member: Placement) -> list[str]:
		"""That the frame holds a carried member: `traverse.carried_end`."""
		end = traverse.carried_end(member)
		if end is None:
			return []
		return [
			f"\t\t// {member.path}: all of it is in the frame (26.1853).",
			f"\t\tif self.bytes.len() < {end} {{",
			"\t\t\treturn Err(Error::Bounds);",
			"\t\t}",
		]

	def _check_groups(self, struct: ResolvedStruct) -> list[tuple[str, list[str]]]:
		"""One group per member that `validate` says anything about.

		C's copy carries the reasoning, and this is deliberately its shape
		rather than a shared helper: whether a member CAN refuse is a fact
		about what this backend emits, not about the schema, so there is no
		schema-level answer to put in `traverse`. What must not diverge is
		the numbering, and that is held by a test comparing the ids the
		backends publish.
		"""
		groups: list[tuple[str, list[str]]] = []
		for each in self._checked_entries(struct):
			entry, arm = traverse.checked_as(self.resolved.structs, struct,
			                                 each)
			if entry is None:
				continue
			if unplaced(struct, entry.placement,
			            self._offset_expression(struct, entry.placement)):
				continue
			placed = self._placed_checks(struct, entry.placement)
			lines = [*([*self._fits_check(struct, entry.placement), *placed]
			           if placed else [
			         *self._reserved_since(struct, entry.placement,
			                               self._member_checks(struct, entry)),
			         *self._sized_token_check(struct, entry.placement),
			         *self._chars_check(struct, entry.placement),
			         *self._matches_check(struct, entry.placement)]),
			         *self._holds_check(struct, entry.placement),
			         *self._ordering_check(struct, entry.placement)]
			if arm is not None:
				lines = self._from_a_version(struct, arm, [
					*self._carried_fits(entry.placement), *lines])
			if not any(_REFUSES.match(one) for one in lines):
				groups.append(("", lines))
				continue
			# `c_name`, which is what C and C++ name theirs with, rather
			# than `_ident`: that escapes a Rust keyword as `r#type` and
			# would spell the constant `CHECK_R#TYPE`, and a constant is
			# SCREAMING_SNAKE_CASE where no keyword can reach. It also has
			# to flatten a reserved member's `<reserved0>`, whose angle
			# brackets rustc read as chained comparisons.
			groups.append((c_name(local_name(struct, entry.placement)), lines))
		return traverse.one_group_each(groups)

	def _placed_checks(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""What a run or a float placed by `at` is held to, over the bytes
		its own accessor finds in the message: C's says why (26.1842)."""
		asked = traverse.placed_checks(self.resolved.structs, self.tokens,
		                               struct, placement)
		if not asked:
			return []
		scalar = placement.scalar
		assert scalar is not None
		name = _ident(c_name(local_name(struct, placement)))
		run  = "placed"

		def number() -> list[str]:
			read = self._raw_load(placement, scalar, "0") \
				.replace("self.bytes,", f"{run},")
			if traverse.is_float(placement):
				read = f"f{scalar.bits}::from_bits({read} as u{scalar.bits})"
			return [f"\t\tlet value = {read};",
			        *self._attr_checks(struct, placement, "value")]

		made = {
			"pinned":    lambda: self._pinned_run_check(
				struct, placement, name, pinned_runs(placement) or (), run),
			"digits":    lambda: [
				f"\t\tif !{run}.iter().all(|&v|"
				" situ_rt::bcd_valid(u64::from(v), 2)) {",
				"\t\t\treturn Err(Error::Constraint);", "\t\t}"],
			"text":      lambda: (
				self._utf16_checks(struct, placement, scalar, run)
				if scalar.bits != BITS_PER_BYTE else
				self._array_checks(struct, placement, name, run)),
			"token":     lambda: self._sized_token_check(struct, placement, run),
			"chars":     lambda: self._chars_check(struct, placement, run),
			"matches":   lambda: self._matches_check(struct, placement,
			                                         span=run),
			"ascending": lambda: self._ordering_check(struct, placement,
			                                          span=run),
			"number":    number,
		}
		checks = ["\t" + line for kind in asked for line in made[kind]()]
		return [
			f"\t\t// {placement.path}: at `{placement.located_shown}` from the"
			" start of the message.",
			*(["\t\t{",
			   f"\t\t\tlet {run} = self.{name}(msg)"
			   ".map_err(|_| Error::Bounds)?;"]
			  if traverse.placed_held(asked) else
			  [f"\t\tif let Ok({run}) = self.{name}(msg) {{"]),
			*checks,
			"\t\t}",
		]

	def _ordering_check(self, struct: ResolvedStruct,
			placement: Placement, of_an_arm: bool = False,
			span: str | None = None) -> list[str]:
		"""`[ascending]`: each element's key above the one before (26.985).

		C's copy says where it sits. A slice compares as bytes, highest
		first, which is the order a byte key is held to; `read_be` answers
		zero past the end rather than panicking, though the run's own check
		has already held it inside the frame."""
		held = traverse.run_ordering(self.resolved.structs, placement)
		if not isinstance(held, traverse.RunOrdering) \
				or not of_an_arm and "." in placement.path[len(struct.name) + 1:] \
				or placement.located is not None and span is None:
			return []
		base  = self._offset_expression(struct, placement)
		count = self._count_expression(struct, placement)
		run   = "self.bytes"
		if span is not None:
			run, base = span, "0"
			count = (f"{span}.len()" if held.stride == 1
			         else f"{span}.len() / {held.stride}")
		if base is None or count is None:
			return []
		if held.key is None:
			width = held.key_bytes
			test  = (f"{run}.get(next..next + {width}) <= "
			         f"{run}.get(prev..prev + {width})")
		else:
			assert held.key.scalar is not None
			bits  = held.key.scalar.bits
			order = "be" if held.key.endian is ast.Endian.BIG else "le"
			read  = f"situ_rt::read_{order}({run}, {{}}, {bits // BITS_PER_BYTE})"
			if held.key.scalar.signed:
				read = f"situ_rt::sign_extend({read}, {bits})"
			test  = f"{read.format('next')} <= {read.format('prev')}"
		return [
			f"\t\t// {placement.path}: each key above the one before (26.985).",
			"\t\t{",
			f"\t\t\tlet total: usize = {count};",
			f"\t\t\tlet first: usize = {self._unparen(base)};",
			"\t\t\tlet mut i = 1usize;",
			"\t\t\twhile i < total {",
			f"\t\t\t\tlet prev = first + (i - 1) * {held.stride} + {held.key_at};",
			f"\t\t\t\tlet next = prev + {held.stride};",
			f"\t\t\t\tif {test} {{",
			"\t\t\t\t\treturn Err(Error::Constraint);",
			"\t\t\t\t}",
			"\t\t\t\ti += 1;",
			"\t\t\t}",
			"\t\t}",
		]

	def _counts_depth(self, struct: ResolvedStruct,
			lines: list[str]) -> list[str]:
		"""C's: the check handed how many messages deep this one is, and the
		one a caller asks over it from the top (26.1957)."""
		if not any(traverse.follows_itself(self.schema, self.resolved.structs,
		                                   entry.placement)
		           for entry in struct.entries):
			return lines
		# The function that asks the region, whichever of the forms below
		# this struct's checks took.
		asks = next(at for at, line in enumerate(lines)
		            if "_whole_within(situ_deep)" in line)
		at   = next(index for index in range(asks, -1, -1)
		            if lines[index].startswith("\tpub fn "))
		found = re.fullmatch(r"\tpub fn (\w+)\(&self((?:, \w+: [^,)]+)*)\)"
		                     r" -> Result<\(\)> \{", lines[at])
		assert found is not None, lines[at]
		name, taken = found[1], found[2]
		passed = "".join(f"{one}, " for one in re.findall(r", (\w+):", taken))
		out = [*lines[:at + 1], f"\t\tself.{name}_within({passed}0)", "\t}",
		       "", f"\tfn {name}_within(&self{taken}, situ_deep: u32)"
		       " -> Result<()> {", *lines[at + 1:]]
		# A message in this one asks for the verdict alone, by one name.
		if name != "validate":
			handed = {"which": "&mut sink", "msg": "self.bytes"}
			given  = "".join(f"{handed[one]}, "
			                 for one in re.findall(r", (\w+):", taken))
			out += ["", "\tfn validate_within(&self, situ_deep: u32)"
			        " -> Result<()> {",
			        *(["\t\tlet mut sink = Self::NO_CHECK;"]
			          if "which" in taken else []),
			        f"\t\tself.{name}_within({given}situ_deep)", "\t}"]
		return out

	def _validate(self, struct: ResolvedStruct) -> list[str]:
		groups = self._check_groups(struct)
		ids    = [member for member, _ in groups if member]

		checks: list[str] = []
		for member, group in groups:
			for one in group:
				if member and ids and _REFUSES.match(one):
					indent = one[:len(one) - len(one.lstrip("\t"))]
					checks.append(
						f"{indent}*which = Self::CHECK_{member.upper()};")
				checks.append(one)

		depth = self._depth_checks(struct)

		# Before any field is read. Every check below reaches a member at an
		# offset the layout gives, and a view shorter than the struct cannot
		# hold them. Acquisition refuses a short frame; a sub-view taken at a
		# computed extent does not go through it, which is how a four-byte
		# JSON buffer reached `value.validate` (26.322). Rust would panic
		# rather than read out of bounds, which is safe and is still not the
		# answer the other three give.
		floor = ([f"\t\tif self.bytes.len() < {struct.layout.size_bytes} {{",
		          "\t\t\treturn Err(situ_rt::Error::Bounds);",
		          "\t\t}"]
		         if struct.layout.size_bytes and struct.layout.register is None
		         else [])

		# The mirror of that floor, and only where the cap was DECLARED. A
		# struct that merely has a maximum is read out of a longer buffer
		# every day; one ending in `[remaining] max N` is not, because that
		# run takes the whole remainder (0059).
		capped = frame_cap(struct)
		if capped is None or struct.layout.register is not None:
			ceiling: list[str] = []
		elif enforceable_max(struct) is None:
			# `usize` is 32 bits on a 32-bit target, where this literal makes
			# the comparison useless by type limits -- rustc's own words, and
			# an error under `-D warnings`. The other three backends cannot
			# express the bound at all, so none of them checks it (26.558).
			ceiling = [
				f"\t\t// No ceiling check: `{capped.path}`'s cap puts this"
				" struct's",
				f"\t\t// maximum at {struct.layout.size_max_bytes} bytes, which"
				" no 32-bit",
				"\t\t// frame length reaches, and `usize` is 32 bits on a"
				" 32-bit target.",
			]
		else:
			ceiling = [
				f"\t\tif self.bytes.len() > "
				f"{(struct.layout.size_max_bits or 0) // BITS_PER_BYTE} {{",
				"\t\t\treturn Err(situ_rt::Error::Bounds);",
				"\t\t}"]

		refusals = [*self._refuse_checks(struct), *self._follow_check(struct)]

		body = [
			*floor,
			*ceiling,
			*depth,
			*(checks or refusals or ([] if depth or floor or ceiling else
			             ["\t\t// Nothing in this struct is constrained."])),
			# Back to NO_CHECK once every member has passed (26.739). A `?;`
			# line is preceded by its member's id whether it refuses or not,
			# so a passing nested `validate` left `*which` naming it -- an
			# `Ok` naming a member, against the doc comment above, and a
			# `when` refusal below reported against that member where C
			# reports NO_CHECK, its ids being set only inside a refusal.
			*(["\t\t*which = Self::NO_CHECK;"]
			  if checks and ids and any("?;" in one for one in checks)
			  else []),
			*(refusals if checks else []),
			"\t\tOk(())",
			"\t}",
		]
		# A struct whose checks reach a member placed by `at` reads it from
		# the MESSAGE, which this backend's views do not hold: so it takes
		# one, as its located accessors already do, and `validate()` hands
		# it its own bytes -- the message, for a view acquired over the
		# whole of one (26.967).
		if self._reaches_located(struct):
			if not ids:
				return [
					*self._nesting_probe(struct),
					"",
					"\t/// Every constraint the schema declares, on parse,",
					"\t/// reading what `at` places from `msg`.",
					"\tpub fn validate_in(&self, msg: &[u8]) -> Result<()> {",
					*body,
					"",
					"\t/// `validate_in` over this view's own bytes.",
					"\tpub fn validate(&self) -> Result<()> {",
					"\t\tself.validate_in(self.bytes)",
					"\t}",
				]
			return [
				*self._nesting_probe(struct),
				"",
				"\t/// The id `check` reports when nothing refused.",
				f"\tpub const NO_CHECK: u32 = {_NO_CHECK_RS};",
				*(f"\tpub const CHECK_{member.upper()}: u32 = {at};"
				  for at, member in enumerate(ids)),
				"",
				"\t/// Every constraint the schema declares, naming the member",
				"\t/// that refused, reading what `at` places from `msg`.",
				"\tpub fn check_which_in(&self, msg: &[u8], which: &mut u32)"
				" -> Result<()> {",
				"\t\t*which = Self::NO_CHECK;",
				*body,
				"",
				"\t/// `check_which_in` over this view's own bytes.",
				"\tpub fn check_which(&self, which: &mut u32) -> Result<()> {",
				"\t\tself.check_which_in(self.bytes, which)",
				"\t}",
				"",
				"\t/// The verdict alone, reading what `at` places from `msg`.",
				"\tpub fn validate_in(&self, msg: &[u8]) -> Result<()> {",
				"\t\tlet mut sink = Self::NO_CHECK;",
				"\t\tself.check_which_in(msg, &mut sink)",
				"\t}",
				"",
				"\t/// `validate_in` over this view's own bytes.",
				"\tpub fn validate(&self) -> Result<()> {",
				"\t\tself.validate_in(self.bytes)",
				"\t}",
			]

		if self._probes_once(struct):
			# The probe once, at the top of the cycle (26.1175): the entry
			# probes and hands on to `_below`, which is everything else and
			# is what a level below calls.
			cut  = next((at for at in range(len(body) - len(depth) + 1)
			             if body[at:at + len(depth)] == depth), None)
			rest = (body[:cut] + body[cut + len(depth):]
			        if cut is not None else None)
			if rest is not None:
				if not ids:
					return [
						*self._nesting_probe(struct),
						"",
						"\t/// Every constraint the schema declares, on parse.",
						"\tpub fn validate(&self) -> Result<()> {",
						*floor, *ceiling, *depth,
						"\t\tself.validate_below()",
						"\t}",
						"",
						"\t/// `validate` without the nesting probe, for a level",
						"\t/// the probe at the cycle's top bounds (26.1175).",
						"\tpub fn validate_below(&self) -> Result<()> {",
						*rest,
					]
				return [
					*self._nesting_probe(struct),
					"",
					"\t/// The id `check` reports when nothing refused.",
					f"\tpub const NO_CHECK: u32 = {_NO_CHECK_RS};",
					*(f"\tpub const CHECK_{member.upper()}: u32 = {at};"
					  for at, member in enumerate(ids)),
					"",
					"\t/// Every constraint the schema declares, naming the",
					"\t/// member that refused; `*which` is `NO_CHECK` where",
					"\t/// nothing did.",
					"\tpub fn check_which(&self, which: &mut u32) -> Result<()> {",
					"\t\t*which = Self::NO_CHECK;",
					*floor, *ceiling, *depth,
					"\t\tself.check_which_below(which)",
					"\t}",
					"",
					"\t/// `check_which` without the nesting probe, for a level",
					"\t/// the probe at the cycle's top bounds (26.1175).",
					"\tpub fn check_which_below(&self, which: &mut u32)"
					" -> Result<()> {",
					"\t\t*which = Self::NO_CHECK;",
					*rest,
					"",
					"\t/// The verdict alone, which is what most callers want.",
					"\tpub fn validate(&self) -> Result<()> {",
					"\t\tlet mut sink = Self::NO_CHECK;",
					"\t\tself.check_which(&mut sink)",
					"\t}",
					"",
					"\t/// `validate` without the nesting probe (26.1175).",
					"\tpub fn validate_below(&self) -> Result<()> {",
					"\t\tlet mut sink = Self::NO_CHECK;",
					"\t\tself.check_which_below(&mut sink)",
					"\t}",
				]

		if not ids:
			return [
				*self._nesting_probe(struct),
				"",
				"\t/// Every constraint the schema declares, on parse.",
				"\tpub fn validate(&self) -> Result<()> {",
				*body,
			]

		return [
			*self._nesting_probe(struct),
			"",
			"\t/// The id `check` reports when nothing refused.",
			f"\tpub const NO_CHECK: u32 = {_NO_CHECK_RS};",
			*(f"\tpub const CHECK_{member.upper()}: u32 = {at};"
			  for at, member in enumerate(ids)),
			"",
			"\t/// Every constraint the schema declares, naming the member",
			"\t/// that refused. `*which` is `NO_CHECK` where nothing did --",
			"\t/// it is written either way, so a caller must not expect its",
			"\t/// own value to survive the call.",
			"\t///",
			"\t/// C and C++ call this `check` and Rust cannot: `cpio_header`",
			"\t/// has a member called `check`, so the accessor takes that",
			"\t/// name, and Rust has no overloading to resolve the two. The",
			"\t/// same hazard already reaches `validate`, `extent` and",
			"\t/// `required` here and has never fired, no schema having such",
			"\t/// a member; this one would have fired on the first build.",
			"\tpub fn check_which(&self, which: &mut u32) -> Result<()> {",
			"\t\t*which = Self::NO_CHECK;",
			*body,
			"",
			"\t/// The verdict alone, which is what most callers want.",
			"\tpub fn validate(&self) -> Result<()> {",
			"\t\tlet mut sink = Self::NO_CHECK;",
			"\t\tself.check_which(&mut sink)",
			"\t}",
		]

	def _reads_its_offset(self, struct: ResolvedStruct) -> bool:
		"""Whether a `when` on `struct` asks where it sits (26.1045)."""
		return any(traverse.with_offset_self(
		               unparse_expr(when.expr, explicit=True), struct.name)[1]
		           for when in traverse.messages(self.schema, struct.name))

	def _decoded_check(self, struct: ResolvedStruct, placement: Placement,
			length: str) -> list[str]:
		"""C's: where the interior is one struct, it is validated over the
		bytes just decoded (26.1509)."""
		inner = traverse.decoded_struct(struct, placement,
		                                self.resolved.structs)
		if inner is None:
			return []
		return [
			f"\t\t// What was decoded is checked as the message was: a"
			f" {inner.name} (26.1509).",
			f"\t\t{_pascal(inner.name)}::new(&out[..{length}])?.validate()?;",
		]

	def _joins(self, struct: ResolvedStruct) -> list[str]:
		"""C's `_join` (26.1508): of each element meeting the condition, its
		byte run, in order, into `out`; past `[max]` a constraint, past the
		buffer bounds; the run's walk ends it."""
		lines: list[str] = []
		for held in traverse.join_of(self.schema, self.resolved.structs,
		                             struct):
			run  = _ident(c_name(local_name(struct, held.run)))
			cond = self._over_fields(
				held.element, expr_to_source(held.condition, explicit=True),
				"join_e")
			take = _ident(c_name(local_name(held.element, held.take)))
			got  = (f"join_e.{take}().map_err(|_| situ_rt::Error::Constraint)?"
			        if traverse.arm_of(held.element, held.take) is not None
			        else f"join_e.{take}()")
			lines += [
				"",
				f"\t/// Of each element of `{held.run.path}` the `join` takes,"
				f" its `{held.take.name}`,",
				f"\t/// in order, into `out`: at most {held.most} bytes, its"
				" length returned (26.1508).",
				f"\tpub fn {run}_join(&self, out: &mut [u8]) -> Result<usize> {{",
				"\t\tlet mut join_cur = situ_rt::Cursor::default();",
				"\t\tlet mut join_total: usize = 0;",
				f"\t\twhile let Ok(join_e) = self.{run}_next(&mut join_cur) {{",
				f"\t\t\tif !({cond}) {{",
				"\t\t\t\tcontinue;",
				"\t\t\t}",
				f"\t\t\tlet join_take: &[u8] = {got};",
				f"\t\t\tif join_take.len() > {held.most} - join_total {{",
				"\t\t\t\treturn Err(situ_rt::Error::Constraint);",
				"\t\t\t}",
				"\t\t\tlet join_to = out",
				"\t\t\t\t.get_mut(join_total..join_total + join_take.len())",
				"\t\t\t\t.ok_or(situ_rt::Error::Bounds)?;",
				"\t\t\tjoin_to.copy_from_slice(join_take);",
				"\t\t\tjoin_total += join_take.len();",
				"\t\t}",
				"\t\tOk(join_total)",
				"\t}",
			]
		return lines

	def _follow_copy(self, struct: ResolvedStruct) -> list[str]:
		"""C's `_copy` (26.1482), from `msg`: the run's elements across its
		pointers, the pointers left out, into `out`; `validate`'s walk."""
		held = traverse.follow_of(self.schema, self.resolved.structs, struct)
		if held is None:
			return []
		run     = _ident(c_name(local_name(struct, held.run)))
		owner   = _pascal(struct.name)
		element = _pascal(held.element.name)
		cond    = self._over_fields(held.element, held.condition, "follow_e")
		last    = self._over_fields(held.element, held.condition, "follow_last")
		where   = self._over_fields(held.element, held.offset, "follow_last",
		                            "u64")
		going   = self._over_fields(held.element,
		                            held.run.repeat_while or "0 != 0",
		                            "follow_last")
		return [
			"",
			f"\t/// `{held.run.path}` across its pointers into `out`, the",
			f"\t/// pointers left out: at most {held.total} bytes, its length",
			"\t/// returned (26.1482). `msg` is the message the pointers name.",
			f"\tpub fn {run}_copy(&self, msg: &[u8], out: &mut [u8])"
			" -> Result<usize> {",
			f"\t\tlet mut follow_at = {owner} {{ bytes: self.bytes }};",
			"\t\tlet mut follow_hops: u32 = 0;",
			"\t\tlet mut follow_total: usize = 0;",
			"\t\tloop {",
			"\t\t\tlet mut follow_cur = situ_rt::Cursor::default();",
			f"\t\t\tlet mut follow_seen: {std_option(self.resolved)}<{element}<'_>> = None;",
			f"\t\t\twhile let Ok(follow_e) = follow_at.{run}_next(&mut follow_cur) {{",
			"\t\t\t\tif follow_hops > 0 {",
			"\t\t\t\t\tfollow_e.validate()?;",
			"\t\t\t\t}",
			f"\t\t\t\tif !({cond}) {{",
			"\t\t\t\t\tlet follow_n = follow_e.extent();",
			f"\t\t\t\t\tif follow_total + follow_n > {held.total} {{",
			"\t\t\t\t\t\treturn Err(situ_rt::Error::Constraint);",
			"\t\t\t\t\t}",
			"\t\t\t\t\tlet follow_to = out",
			"\t\t\t\t\t\t.get_mut(follow_total..follow_total + follow_n)",
			"\t\t\t\t\t\t.ok_or(situ_rt::Error::Bounds)?;",
			"\t\t\t\t\tfollow_to.copy_from_slice(",
			"\t\t\t\t\t\tfollow_e.bytes.get(..follow_n).ok_or(situ_rt::Error::Bounds)?);",
			"\t\t\t\t\tfollow_total += follow_n;",
			"\t\t\t\t}",
			"\t\t\t\tfollow_seen = Some(follow_e);",
			"\t\t\t}",
			"\t\t\tlet Some(follow_last) = follow_seen else {",
			"\t\t\t\tif follow_hops > 0 {",
			"\t\t\t\t\treturn Err(situ_rt::Error::Constraint);",
			"\t\t\t\t}",
			"\t\t\t\treturn Ok(follow_total);",
			"\t\t\t};",
			f"\t\t\tif follow_hops > 0 && ({going}) {{",
			"\t\t\t\treturn Err(situ_rt::Error::Constraint);",
			"\t\t\t}",
			f"\t\t\tif !({last}) {{",
			"\t\t\t\treturn Ok(follow_total);",
			"\t\t\t}",
			f"\t\t\tlet follow_to = ({where}) as usize;",
			"\t\t\tlet follow_here = (follow_last.bytes.as_ptr() as usize)",
			"\t\t\t\t.wrapping_sub(msg.as_ptr() as usize);",
			"\t\t\tfollow_hops += 1;",
			f"\t\t\tif follow_to >= follow_here || follow_hops > {held.hops} {{",
			"\t\t\t\treturn Err(situ_rt::Error::Constraint);",
			"\t\t\t}",
			f"\t\t\tfollow_at = {owner} {{",
			"\t\t\t\tbytes: msg.get(follow_to..).ok_or(situ_rt::Error::Bounds)?,",
			"\t\t\t};",
			"\t\t}",
			"\t}",
		]

	def _follow_check(self, struct: ResolvedStruct) -> list[str]:
		"""The chain a pointer starts, as C walks it (26.1475), from `msg`,
		which `validate_in` carries because a `follow` reaches it. A run
		reached through a pointer has ended where its last element fails
		its own `while`, which is the cursor's own stopping rule."""
		held = traverse.follow_of(self.schema, self.resolved.structs, struct)
		if held is None:
			return []
		run     = _ident(c_name(local_name(struct, held.run)))
		owner   = _pascal(struct.name)
		element = _pascal(held.element.name)
		cond    = self._over_fields(held.element, held.condition, "follow_e")
		last    = self._over_fields(held.element, held.condition, "follow_last")
		where   = self._over_fields(held.element, held.offset, "follow_last",
		                            "u64")
		going   = self._over_fields(held.element,
		                            held.run.repeat_while or "0 != 0",
		                            "follow_last")
		return [
			f"\t\t// {held.run.path} is followed (26.1475): a pointer strictly",
			f"\t\t// backward, at most {held.hops} of them and {held.total}"
			" bytes behind them.",
			"\t\t{",
			f"\t\t\tlet mut follow_at = {owner} {{ bytes: self.bytes }};",
			"\t\t\tlet mut follow_hops: u32 = 0;",
			"\t\t\tlet mut follow_total: usize = 0;",
			"\t\t\tloop {",
			"\t\t\t\tlet mut follow_cur = situ_rt::Cursor::default();",
			f"\t\t\t\tlet mut follow_seen: {std_option(self.resolved)}<{element}<'_>> = None;",
			f"\t\t\t\twhile let Ok(follow_e) = follow_at.{run}_next(&mut follow_cur) {{",
			"\t\t\t\t\tif follow_hops > 0 {",
			"\t\t\t\t\t\tfollow_e.validate()?;",
			"\t\t\t\t\t}",
			f"\t\t\t\t\tif !({cond}) {{",
			"\t\t\t\t\t\tfollow_total += follow_e.extent();",
			f"\t\t\t\t\t\tif follow_total > {held.total} {{",
			"\t\t\t\t\t\t\treturn Err(situ_rt::Error::Constraint);",
			"\t\t\t\t\t\t}",
			"\t\t\t\t\t}",
			"\t\t\t\t\tfollow_seen = Some(follow_e);",
			"\t\t\t\t}",
			# Behind a pointer the run has to be there and end: no element
			# at all is a name the message does not hold.
			"\t\t\t\tlet Some(follow_last) = follow_seen else {",
			"\t\t\t\t\tif follow_hops > 0 {",
			"\t\t\t\t\t\treturn Err(situ_rt::Error::Constraint);",
			"\t\t\t\t\t}",
			"\t\t\t\t\tbreak;",
			"\t\t\t\t};",
			f"\t\t\t\tif follow_hops > 0 && ({going}) {{",
			"\t\t\t\t\treturn Err(situ_rt::Error::Constraint);",
			"\t\t\t\t}",
			f"\t\t\t\tif !({last}) {{",
			"\t\t\t\t\tbreak;",
			"\t\t\t\t}",
			f"\t\t\t\tlet follow_to = ({where}) as usize;",
			"\t\t\t\tlet follow_here = (follow_last.bytes.as_ptr() as usize)",
			"\t\t\t\t\t.wrapping_sub(msg.as_ptr() as usize);",
			"\t\t\t\tfollow_hops += 1;",
			f"\t\t\t\tif follow_to >= follow_here || follow_hops > {held.hops} {{",
			"\t\t\t\t\treturn Err(situ_rt::Error::Constraint);",
			"\t\t\t\t}",
			f"\t\t\t\tfollow_at = {owner} {{",
			"\t\t\t\t\tbytes: msg.get(follow_to..).ok_or(situ_rt::Error::Bounds)?,",
			"\t\t\t\t};",
			"\t\t\t}",
			"\t\t}",
		]

	def _reaches_located(self, struct: ResolvedStruct,
			seen: set[str] | None = None) -> bool:
		"""Whether `validate` reads a member `at` places, here or below.

		Directly: a constrained scalar with a value getter, or a struct.
		Below: through a single nested member, which is the delegation
		that passes the message on. A run's elements and an arm's member
		validate through their own paths, which do not carry it.
		"""
		# One set for the whole question: a struct already asked said no, or
		# is being asked further up, and this wants any yes (26.1410).
		seen = set() if seen is None else seen
		if struct.name in seen:
			return False
		seen.add(struct.name)
		# `offset(s)` in its own `when` is a read of the message too, and a
		# `follow` reads where its pointer leads (26.1475).
		if self._reads_its_offset(struct) or traverse.follow_of(
				self.schema, self.resolved.structs, struct) is not None:
			return True
		# A STRUCT ARM placed by `at` is reached from the message too, and its
		# check passes the message on (26.1044).
		for variant in own_members(struct):
			if variant.kind != "variant":
				continue
			for _arm, member in arm_members(struct, variant):
				if member is not None and member.located is not None \
						and member.type_name in self.resolved.structs:
					return True
				# And an arm whose struct reaches one below, as a run's
				# elements do (26.1365): mach-o's blob holds its
				# requirements in an arm, and they read their located
				# blobs against the arm's own bytes.
				arm_struct = self.resolved.structs.get(
					member.type_name or "") if member is not None else None
				if arm_struct is not None and member is not None \
						and member.located is None \
						and self._reaches_located(arm_struct,
						                          seen):
					return True
		for held in own_members(struct):
			if self._rooted_table(held):
				return True
			if held.located is not None:
				if held.type_name in self.resolved.structs \
						or traverse.placed_checks(self.resolved.structs,
						                          self.tokens, struct,
						                          held):
					return True
				enum = self.enums.get(held.type_name or "")
				if traverse.located_raw(held) and (any(
						attr.name in ("must_eq", "min", "max")
						for attr in held.attrs)
						or (enum is not None and enum.effective_default
						    is ast.EnumDefault.ERROR)
						or (held.scalar is not None and held.scalar.is_bcd)):
					return True
				continue
			inner = self.resolved.structs.get(held.type_name or "")
			if inner is not None and held.array_count is None \
					and held.sized_by is None and not held.size_expr \
					and held.repeat_while is None and not held.delimiters \
					and self._reaches_located(inner,
					                          seen):
				return True
			# And a run's elements (26.1362): an `idx items[n]` whose `idx`
			# places a member by `at` read it against the element's own
			# bytes, so a constraint on it came back as a bounds error
			# where C, C++ and Python said the constraint -- and mach-o's
			# recursion through such a member went unbounded.
			if inner is not None and self._run_of_structs(held) \
					and self._reaches_located(inner, seen):
				return True
			# And a struct a run of bytes holds (26.898), which a `follow`
			# inside reads against the message rather than the run: a DNS
			# record's name behind `[holds = name]` took its pointer to the
			# message's offset 12 as a pointer past its own rdata (26.1481).
			holds = held_here(struct, held)
			if holds is not None and holds in self.resolved.structs \
					and self._reaches_located(self.resolved.structs[holds],
					                          seen):
				return True
		return False

	def _rooted_table(self, held: Placement) -> bool:
		"""Whether `held` is a table whose offsets count from the message and
		whose elements `validate` reads there (26.1917)."""
		table   = held.index_table
		element = self.resolved.structs.get(held.type_name or "")
		return (table is not None and table.base == "message"
		        and element is not None
		        and (not arguments(element) or bool(held.arguments))
		        and has_computable_extent(self.resolved.structs, element))

	def _run_of_structs(self, held: Placement) -> bool:
		"""Whether `held` is a run whose elements are structs."""
		return held.type_name in self.resolved.structs and (
			held.array_count is not None or held.sized_by is not None
			or bool(held.size_expr) or held.repeat_while is not None
			or bool(held.delimiters) or held.length_ast is not None)

	def _element_validate(self, struct: ResolvedStruct,
			inner: str | None) -> str:
		"""A run element's validator: `validate_in(msg)` where the element
		reaches a member `at` places, which only the message holds."""
		held = self.resolved.structs.get(inner or "")
		if held is not None and self._reaches_located(held):
			return "validate_in(msg)"
		return self._child_validate(struct, inner)

	def _refuse_checks(self, struct: ResolvedStruct) -> list[str]:
		"""A `refuse` makes a message illegal, so `validate` says so (0051).

		Last, after every member check, which is where the other four
		descriptions put theirs: a member that is wrong is the more specific
		answer, and order decides which code comes back.
		"""
		held = [when for when in traverse.messages(self.schema, struct.name)
		        if when.severity is ast.Severity.REFUSE]
		if not held:
			return []

		lines = ["\t\t// What the schema refuses this message over (0051)."]
		walked: set[str] = set()
		for when in held:
			expr, same = traverse.run_equalities(
				when.expr, struct, self.resolved.structs, when.name)
			lines.extend(self._shared_walks(struct, same, walked))
			lines.extend([
				f"\t\tif {self._when(struct, expr, same)} {{",
				f"\t\t\t// {when.name}",
				"\t\t\treturn Err(situ_rt::Error::Constraint);",
				"\t\t}",
			])
		return lines

	def _messages(self, struct: ResolvedStruct) -> list[str]:
		"""0051's sibling, as a method and an associated constant per id.

		Beside `validate` rather than inside it: `validate` short-circuits
		because for a verdict the first failure is the answer, and a caller
		asking what a message SAYS wants all of it.

		`cap` is what there was room for and the RETURN is how many hold,
		which may exceed it -- the contract C's out-parameter states. Rust
		could take a slice and return one, and this takes a pointer-free
		slice with the same two numbers so that the four backends agree
		about truncation rather than each spelling it its own way.
		"""
		held = traverse.messages(self.schema, struct.name)
		if not held:
			return []

		lines = ["",
		         "\t/// Every message the schema states about this frame whose",
		         "\t/// predicate holds, in declaration order and without",
		         "\t/// stopping at the first. The return is how many hold,",
		         "\t/// which may exceed `ids.len()`: a caller that cares",
		         "\t/// about truncation compares the two (0051)."]
		lines.extend(
			f"\tpub const MSG_{_ident(when.name).upper()}: u32 = {at};"
			for at, when in enumerate(held))
		# `offset(s)` is where these bytes start in a message, so a struct
		# whose `when` asks it takes the message, as `validate_in` does, and
		# `messages` hands it its own bytes (26.1045).
		placed = self._reads_its_offset(struct)
		lines.extend([
			*(["\tpub fn messages(&self, ids: &mut [u32]) -> usize {",
			   "\t\tself.messages_in(self.bytes, ids)",
			   "\t}",
			   "",
			   "\t/// `messages`, where this frame sits in `msg`.",
			   "\tpub fn messages_in(&self, msg: &[u8], ids: &mut [u32])"
			   " -> usize {"] if placed else
			  ["\tpub fn messages(&self, ids: &mut [u32]) -> usize {"]),
			"\t\tlet mut found = 0usize;",
		])
		walked: set[str] = set()
		for when in held:
			expr, same = traverse.run_equalities(
				when.expr, struct, self.resolved.structs, when.name)
			lines.extend(self._shared_walks(struct, same, walked))
			lines.extend([
				f"\t\t// {when.severity.value} {when.name}",
				f"\t\tif {self._when(struct, expr, same)} {{",
				"\t\t\tif found < ids.len() {",
				f"\t\t\t\tids[found] = Self::MSG_{_ident(when.name).upper()};",
				"\t\t\t}",
				"\t\t\tfound += 1;",
				"\t\t}",
			])
		lines.extend(["\t\tfound", "\t}"])

		if self.messages:
			lines.extend([
				"",
				"\t/// The default rendering of one id, or `None` for an id",
				"\t/// this struct does not state. A consumer with its own",
				"\t/// catalogue keys on the id and never calls this.",
				f"\tpub fn message_text(id: u32) -> {std_option(self.resolved)}<&'static str> {{",
				"\t\tmatch id {",
			])
			for when in held:
				escaped = when.text.replace("\\", "\\\\").replace('"', '\\"')
				lines.append(
					f'\t\t\tSelf::MSG_{_ident(when.name).upper()} '
					f'=> Some("{escaped}"),')
			lines.extend(["\t\t\t_ => None,", "\t\t}", "\t}"])
		return lines

	def _probe_room(self, struct: ResolvedStruct, placement: Placement,
			start: str) -> str | None:
		"""How far an arm of a variant that states its size goes on, or None
		where only the view ends it. The probe gave such an arm all that is
		left, so what followed the variant was counted as nested in it: a
		node of seven children was refused as nesting too deep, and a tree
		cost the square of its bytes at every level (26.1945)."""
		variant = traverse.framing_variant(struct, placement)
		if variant is None or traverse.a_variant_chosen_inside(
				struct, variant):
			return None
		return self._framed(
			struct, placement,
			f"situ_rt::remaining(self.bytes.len(), {start})")

	def _nesting_probe(self, struct: ResolvedStruct) -> list[str]:
		"""The depth counter `validate` reads. The extent cannot answer it:
		at its cap it returns zero, which is also what an absent run
		returns, so a message that nests too far measures short and
		validates clean. See the C backend."""
		if not is_recursive(self.resolved.structs, struct.name):
			return []
		cap = min(depth_limit(self.schema, struct.name),
		          declared_depth(self.schema, struct.name)) + 1
		# `cap + 1` in the sentence below is deliberate: it is the value it SATURATES at, which is one above the depth the walk stops descending at -- measured, not read off the guard: a chain of four returns 5 and so does a chain of nine. Naming the guard here instead said 4 for a function that returns 5, in three backends, while C said 5.
		# A chain placed by `at` is reached from the MESSAGE, which this
		# backend's views do not hold, so a struct whose checks already take
		# one (`validate_in`) gets a probe that takes it too; `nesting_at`
		# hands it the view's own bytes, as `validate` does (openmlx4's FS2).
		taking = self._reaches_located(struct)

		def descend(name: str) -> str:
			peer = self.resolved.structs.get(name)
			if taking and peer is not None and self._reaches_located(peer):
				return "nesting_in_at(msg, depth + 1)"
			return "nesting_at(depth + 1)"

		lines = [
			"",
			f"\t/// How deep this `{struct.name}` nests, capped at {cap + 1}.",
			*(["\tpub fn nesting_in_at(&self, msg: &[u8], depth: usize)"
			   " -> usize {"] if taking else
			  ["\tpub fn nesting_at(&self, depth: usize) -> usize {"]),
			"\t\tlet mut deepest = depth;",
			"",
			f"\t\tif depth > {cap} {{",
			"\t\t\treturn depth;",
			"\t\t}",
		]
		# A view shorter than the struct can be holds no child (26.1901).
		least = traverse.size_floor(self.resolved.structs, struct.name)
		if least:
			lines.extend([f"\t\tif self.bytes.len() < {least} {{",
			              "\t\t\treturn depth;",
			              "\t\t}"])
		# The cycle, and `own_members` rather than the flattened `entries`;
		# and it navigates by FRAME rather than through the accessors, whose
		# sub-views are sized by the bounded extent -- a window the bound has
		# already closed. See the C backend's probe for both.
		cycle = set(recursion_cycle(self.resolved.structs, struct.name))
		for placement, guard in self._recursive_members(struct, cycle):
			target = placement.type_name or ""
			base  = c_name(local_name(struct, placement))
			inner = _pascal(target)
			# A varint cut short ahead of it leaves it unplaced (26.1135).
			cut = ["self." + _composed(c_name(local_name(struct, held)) + "_len")
			       + "() == 0"
			       for held in traverse.cut_short_ahead(struct, placement)
			       if self._reads_varint(held)]
			if cut:
				lines.extend([f"\t\tif {' || '.join(cut)} {{",
				              "\t\t\treturn deepest;",
				              "\t\t}"])
			if placement.located is not None:
				# The arm's own test refuses another arm with `Version`, so
				# no guard is needed beside it -- and `if let ... &&` is not
				# stable in edition 2021.
				lines.extend([
					f"\t\tif let Ok(element) = self.{_composed(base + '_view')}(msg) {{",
					f"\t\t\tlet found = element.{descend(target)};",
					"\t\t\tif found > deepest {",
					"\t\t\t\tdeepest = found;",
					"\t\t\t}",
					"\t\t}",
				])
				continue
			if holds_of(placement) in cycle:
				lines.extend([
					f"\t\tif let Ok(element) = self.{_composed(base + '_view')}() {{",
					f"\t\t\tlet found = element.{descend(holds_of(placement) or '')};",
					"\t\t\tif found > deepest {",
					"\t\t\t\tdeepest = found;",
					"\t\t\t}",
					"\t\t}",
				])
				continue
			at    = self._offset_expression(struct, placement)
			if at is None:
				continue

			if classify(struct, placement, self.structs) is Member.NESTED:
				room  = self._probe_room(struct, placement, "at")
				limit = "self.bytes.len()" if room is None else "end"
				upto  = "" if room is None else "end"
				reach = (f"at < {limit}" if guard is None
				         else f"at < {limit} && ({guard})")
				lines.extend([
					f"\t\tlet at = {at};",
					*([] if room is None else [f"\t\tlet end = at + {room};"]),
					f"\t\tif {reach} {{",
					f"\t\t\tlet element = {inner} {{ bytes:"
					f" &self.bytes[at..{upto}]"
					f"{self._child_fields(struct, placement)} }};",
					f"\t\t\tlet found = element.{descend(target)};",
					"\t\t\tif found > deepest {",
					"\t\t\t\tdeepest = found;",
					"\t\t\t}",
					"\t\t}",
				])
				continue

			element_struct = self.resolved.structs.get(placement.type_name or "")
			measured = (f"{inner}::SIZE" if element_struct is not None
			            and element_struct.layout.is_fixed_size
			            else "element.extent()")
			each = "n" if traverse.hands_its_index(placement) else "_"
			more, none = self._steps(placement)
			lines.extend([
				"\t\t{",
				f"\t\t\tlet mut at = {at};",
				"",
				f"\t\t\tfor {each} in 0..self.{_composed(base + '_count')}() {{",
				("\t\t\t\tif at >= self.bytes.len() {"
				 if more == "at < self.bytes.len()"
				 else "\t\t\t\tif at > self.bytes.len() {"),
				"\t\t\t\t\tbreak;",
				"\t\t\t\t}",
				f"\t\t\t\tlet element = {inner} {{ bytes: &self.bytes[at..]"
				f"{self._child_fields(struct, placement, index='n')} }};",
				f"\t\t\t\tlet found = element.{descend(target)};",
				"\t\t\t\tif found > deepest {",
				"\t\t\t\t\tdeepest = found;",
				"\t\t\t\t}",
				# A fixed-size element has `SIZE` and no `extent()`, as in
				# C++ (26.1361).
				f"\t\t\t\tlet size = {measured};",
				f"\t\t\t\tif {none} || size > situ_rt::remaining(self.bytes.len(), at) {{",
				"\t\t\t\t\tbreak;",
				"\t\t\t\t}",
				"\t\t\t\tat += size;",
				"\t\t\t}",
				"\t\t}",
			])
		# Stop at the first "too deep": every such answer is `cap + 1`, and
		# probing the siblings after it re-measured one level's bytes per
		# level -- see the C backend's `_nesting_probe`; a run of CBOR maps took
		# Python 159 s and C a second for 40 maps.
		stopped: list[str] = []
		for line in lines:
			stopped.append(line)
			if line.strip() == "deepest = found;":
				indent = line[:len(line) - len(line.lstrip())]
				stopped.extend([f"{indent}if deepest > {cap} {{",
				                f"{indent}\treturn deepest; // too deep: nothing further changes that",
				                f"{indent}}}"])
		lines = stopped
		lines.extend(["\t\tdeepest", "\t}"])
		if taking:
			# The recursion may run through the frame while only some other
			# member is located, and then nothing below reads the message.
			opened = lines.index("\t\tlet mut deepest = depth;")
			if not any("msg" in one for one in lines[opened:]):
				lines.insert(opened, "\t\tlet _ = msg;")
			lines.extend(["",
			              "\tpub fn nesting_at(&self, depth: usize) -> usize {",
			              "\t\tself.nesting_in_at(self.bytes, depth)", "\t}",
			              "",
			              "\tpub fn nesting_in(&self, msg: &[u8]) -> usize {",
			              "\t\tself.nesting_in_at(msg, 0)", "\t}"])
		lines.extend(["",
		              "\tpub fn nesting(&self) -> usize {",
		              "\t\tself.nesting_at(0)", "\t}"])
		return lines + self._loop_probe(struct, cap)

	def _loops(self, struct: ResolvedStruct) -> bool:
		"""Whether the over-limit branch asks `loops_in`. See the C backend."""
		return chain_link(self.resolved.structs, self.schema, struct.name) \
			is not None and depth_limit(self.schema, struct.name) \
			< declared_depth(self.schema, struct.name)

	def _loop_probe(self, struct: ResolvedStruct, cap: int) -> list[str]:
		"""Whether a linked list links back to an element it has passed
		(26.1254). See the C backend's `_loop_probe`.

		From the element after this one, so that both cursors borrow the
		message rather than one of them this view: the chain loops from
		here exactly when it loops from there. No guard beside the step:
		the arm's own test refuses another arm, as in the probe above."""
		if not self._loops(struct):
			return []
		link = chain_link(self.resolved.structs, self.schema, struct.name)
		assert link is not None
		step = _composed(c_name(local_name(struct, link)) + "_view")
		own  = _pascal(struct.name)
		return [
			"",
			f"\t/// Whether the chain links back to a `{struct.name}` it has"
			" passed:",
			"\t/// endless, so malformed, where one merely past `[limit]` is",
			"\t/// well formed and refused as `Depth`. Two cursors, one twice",
			"\t/// as fast, meet if it loops.",
			"\tpub fn loops_in(&self, msg: &[u8]) -> bool {",
			f"\t\tlet mut slow = match self.{step}(msg) {{",
			"\t\t\tOk(one) => one,",
			"\t\t\tErr(_) => return false,",
			"\t\t};",
			f"\t\tlet mut fast = {own} {{ bytes: slow.bytes }};",
			# As many steps as the message has bytes (26.1496): C's
			# reasoning.
			"\t\tfor _ in 0..=msg.len() {",
			f"\t\t\tfast = match fast.{step}(msg).and_then(|one| one.{step}(msg)) {{",
			"\t\t\t\tOk(one) => one,",
			"\t\t\t\tErr(_) => return false,",
			"\t\t\t};",
			f"\t\t\tslow = match slow.{step}(msg) {{",
			"\t\t\t\tOk(one) => one,",
			"\t\t\t\tErr(_) => return false,",
			"\t\t\t};",
			"\t\t\tif fast.bytes.as_ptr() == slow.bytes.as_ptr()"
			" && fast.bytes.len() == slow.bytes.len() {",
			"\t\t\t\treturn true;",
			"\t\t\t}",
			"\t\t}",
			"\t\tfalse",
			"\t}",
		]

	def _recursive_members(self, struct: ResolvedStruct,
			cycle: set[str]) -> list[tuple[Placement, str | None]]:
		"""Members typed as something in this struct's cycle, arms too, each
		with the condition under which it is present. See the C backend."""
		found: list[tuple[Placement, str | None]] = []
		for placement in own_members(struct):
			if (placement.type_name or "") in cycle \
					or holds_of(placement) in cycle:
				found.append((placement, None))
				continue
			if placement.kind != "variant" or placement.discriminant is None:
				continue
			disc = self._disc(struct, placement)
			for arm, member in arm_members(struct, placement):
				if member is None or (member.type_name or "") not in cycle:
					continue
				# A `default:` is there when no case is, and it is where a
				# chain recurses: `case 0: nothing none; default: payload
				# more;`. Unguarded, the last payload of a message with bytes
				# after it counted them as one more level (26.904).
				found.append((member,
				              _is(disc, arm.value)
				              if arm.value is not None else
				              " && ".join(_is_not(disc, one.value)
				                        for one in matched_values(placement))
				              or None))
		return found

	def _probes_once(self, struct: ResolvedStruct) -> bool:
		"""C's `_probes_once` (26.1175): a recursive struct whose cycle
		states one bound, and whose checks read nothing placed by `at`
		(those take the message, and keep their probe)."""
		if not is_recursive(self.resolved.structs, struct.name) \
				or not self._depth_checks(struct) \
				or self._reaches_located(struct):
			return False
		bounds = {(declared_depth(self.schema, peer),
		           depth_limit(self.schema, peer))
		          for peer in recursion_cycle(self.resolved.structs,
		                                      struct.name)}
		return len(bounds) == 1

	def _child_validate(self, struct: ResolvedStruct,
			inner: str | None) -> str:
		"""How a check calls a nested struct's: `validate_below()` for a
		level of this cycle the probe at its top bounds (26.1175)."""
		held = self.resolved.structs.get(inner or "")
		if held is not None and self._probes_once(held) \
				and is_recursive(self.resolved.structs, struct.name) \
				and descends(self.resolved.structs, struct, held.name):
			return "validate_below()"
		return "validate()"

	def _one_pass(self, lines: list[str]) -> list[str]:
		"""Each cycle's one-pass check (26.1199), where it can be derived:
		`check_which` in `lines` tries it before the probe, and the methods
		come back as an `impl` block per view, for the end of the module."""
		from situc.codegen.rust.one_pass import OnePass
		blocks: list[str] = []
		if not self.one_pass:
			return blocks
		done: set[str] = set()
		pascal = {name: _pascal(name) for name in self.resolved.structs}
		# The flat set first, so a cycle's leaf arm can be checked by its
		# leaf's fast check (C's 26.1228); emitted after, with those kept.
		flat = self._flat_derive(lines, pascal)
		leaves: set[str] = set()
		for leaf, made in flat[1].items():
			text = "\n".join(made.methods)
			if made.worth or any(
					called != leaf and re.search(
						rf"\b{re.escape(pascal[called])} \{{", text)
					for called in flat[1]):
				leaves.add(leaf)
		used: set[str] = set()
		for name in sorted(self.structs):
			struct = self.resolved.structs[name]
			if name in done or not self._probes_once(struct):
				continue
			cycle = recursion_cycle(self.resolved.structs, name)
			done.update(cycle)
			if not all(self._probes_once(self.resolved.structs[peer])
			           for peer in cycle):
				continue
			deriving = OnePass(self, lines, pascal)
			deriving.leaves = leaves
			derived = deriving.derive(list(cycle))
			if derived is None:
				continue
			if not all(self._tries_fast(lines, self.resolved.structs[peer],
			                            apply=False) for peer in derived):
				continue
			used |= deriving.leaves_used
			for peer, built in derived.items():
				self._tries_fast(lines, self.resolved.structs[peer])
				built.methods.extend(self._walks_for(peer, built.methods))
				blocks.extend(["", f"/// One pass over `{peer}`'s cycle"
				               " (26.1199).",
				               f"impl<'a> {built.name}<'a> {{", *built.methods,
				               "}"])
		blocks.extend(self._flat_pass(lines, pascal, flat, used))
		return blocks

	def _walks_for(self, name: str, text: list[str]) -> list[str]:
		"""C++'s `_walks_for` (26.1877)."""
		held = self._uncalled.get(name, {})
		return [line for walk in walks_called(held, text) for line in held[walk]]

	def _flat_derive(self, lines: list[str],
			pascal: dict[str, str]) -> _FlatSet:
		"""C's one-pass check for a struct nothing recurses through
		(26.1206), in Rust (26.1210): children first, each walk calling its
		children's fast checks, and `check_which` trying it first where it
		gains, by C++'s measured rule (26.1209). Derived here, before any
		cycle, and emitted by `_flat_pass`."""
		from situc.codegen.rust.one_pass import OnePass, Refused, _Fast
		structs = self.resolved.structs
		below = [name for name in sorted(structs)
		         if not is_recursive(structs, name)
		         and not self._arguments(structs[name])
		         and not structs[name].layout.is_fixed_size
		         and f"impl<'a> {pascal[name]}<'a> {{" in lines]
		order: list[str] = []
		seen: set[str] = set()

		def visit(name: str) -> None:
			if name in seen:
				return
			seen.add(name)
			for member in own_members(structs[name]):
				for held in (member.type_name,
				             *(arm.type_name for _, arm in
				               arm_members(structs[name], member)
				               if arm is not None)):
					if held in below:
						visit(held)
			order.append(name)

		for name in below:
			visit(name)
		one_pass = OnePass(self, lines, pascal)
		one_pass.flat = True
		#: Why each struct is not in the set, for a test or a reader asking.
		self.flat_refused: dict[str, str] = {}
		derived: dict[str, _Fast] = {}
		for name in order:
			one_pass.cycle = {*derived, name}
			try:
				derived[name] = one_pass._struct(structs[name])
			except Refused as why:
				self.flat_refused[name] = str(why)
		return order, derived, one_pass

	def _flat_pass(self, lines: list[str], pascal: dict[str, str],
			flat: _FlatSet, used: set[str]) -> list[str]:
		"""The flat set `_flat_derive` derived, emitted, with each struct a
		cycle's leaf arm calls (`used`) kept."""
		order, derived, one_pass = flat
		# Kept: each whose `check_which` tries it, every view a kept walk
		# names, and a cycle's leaf arm; the rest is code nothing calls.
		kept: set[str] = set()
		pending = [name for name in order
		           if name in derived and (derived[name].worth
		                                   or name in used)]
		while pending:
			name = pending.pop()
			if name in kept:
				continue
			kept.add(name)
			text = "\n".join(derived[name].methods)
			pending.extend(called for called in derived
			               if called != name and re.search(
			                   rf"\b{re.escape(pascal[called])} \{{", text))
		blocks: list[str] = []
		for name in order:
			if name not in kept:
				continue
			built = derived[name]
			if built.worth and not self._tries_flat(lines, name, pascal):
				continue
			built.methods.extend(self._walks_for(name, built.methods))
			blocks.extend(["", f"/// One pass over `{name}` (26.1210).",
			               f"impl<'a> {built.name}<'a> {{", *built.methods,
			               "}"])
		return blocks

	def _tries_flat(self, lines: list[str], name: str,
			pascal: dict[str, str]) -> bool:
		"""A flat struct's `check_which` asking its fast check first, after
		it says no member refused, which an acceptance leaves standing."""
		owner = f"impl<'a> {pascal[name]}<'a> {{"
		start = lines.index(owner)
		end = lines.index("}", start)
		check = next((at for at in range(start, end)
		              if lines[at] == "\tpub fn check_which(&self, which:"
		                              " &mut u32) -> Result<()> {"), None)
		if check is None or lines[check + 1] != "\t\t*which = Self::NO_CHECK;":
			return False
		marks = len(self._reads(self.resolved.structs[name]))
		lines[check + 2:check + 2] = [
			"\t\t{",
			"\t\t\tlet mut span = 0usize;",
			f"\t\t\tlet mut marks = [0usize; {marks}];",
			"\t\t\tif self.check_fast(false, &mut span, &mut marks, 0) {",
			"\t\t\t\treturn Ok(());",
			"\t\t\t}",
			"\t\t}",
		]
		return True

	def _tries_fast(self, lines: list[str], struct: ResolvedStruct,
			apply: bool = True) -> bool:
		"""`check_which` trying the one pass before the probe; False,
		touching nothing, where it is not shaped as this expects."""
		owner = f"impl<'a> {_pascal(struct.name)}<'a> {{"
		if owner not in lines:
			return False
		start = lines.index(owner)
		end = lines.index("}", start)
		depth = self._depth_checks(struct)
		check = next((at for at in range(start, end)
		              if lines[at] == "\tpub fn check_which(&self, which:"
		                              " &mut u32) -> Result<()> {"), None)
		if check is None or not depth:
			return False
		probe = next((at for at in range(check, end)
		              if lines[at:at + len(depth)] == depth), None)
		if probe is None:
			return False
		if apply:
			marks = len(self._reads(struct))
			lines[probe:probe] = [
				"\t\t{",
				"\t\t\tlet mut span = 0usize;",
				f"\t\t\tlet mut marks = [0usize; {marks}];",
				"\t\t\tif self.check_fast(false, &mut span, &mut marks, 0) {",
				"\t\t\t\treturn Ok(());",
				"\t\t\t}",
				"\t\t}",
			]
		return True

	def _depth_checks(self, struct: ResolvedStruct) -> list[str]:
		"""The two depth verdicts, which are different verdicts (0054)."""
		if not is_recursive(self.resolved.structs, struct.name):
			return []
		declared = declared_depth(self.schema, struct.name)
		limit    = depth_limit(self.schema, struct.name)
		# Through the message where the probe follows a chain `at` places,
		# since `nesting()` over the view alone has no message to reach it in.
		nesting  = ("self.nesting_in(msg)" if self._reaches_located(struct)
		            else "self.nesting()")
		if limit < declared:
			return [
				f"\t\t// This build follows only {limit} (`[limit]`) where"
				f" {format_allows(self.schema, struct.name)}.",
				"\t\t// A refusal by the reader rather than a"
				" verdict on the",
				"\t\t// bytes, and such a message is not also judged"
				" against the format's",
				"\t\t// depth: finding that out costs the frames the limit"
				" saves.",
				f"\t\tif {nesting} > {limit} {{",
				*(["\t\t\treturn Err(Error::Depth);"]
				  if not self._loops(struct) else
				  ["\t\t\t// Unless it loops: then no limit would take it.",
				   "\t\t\treturn Err(if self.loops_in(msg) { Error::Constraint }"
				   " else { Error::Depth });"]),
				"\t\t}",
			]
		return [
			f"\t\t// `{struct.name}` nests at most {declared} deep, so past"
			" it the message",
			"\t\t// is malformed as a thirteenth month is.",
			f"\t\tif {nesting} > {declared} {{",
			"\t\t\treturn Err(Error::Constraint);",
			"\t\t}",
		]

	def _pad_bounds_checks(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`pad_random(min, max)`: the pad's length falls within its bounds.

		See the C backend for why it is a check rather than only an extent:
		a schema stating what the generated code does not enforce is what
		17.0 refuses, which is 0045's own argument against a `random`
		content policy.
		"""
		bounds = placement.pad_bounds
		if bounds is None or placement.array_count is not None:
			return []
		count = self._length_expression(struct, placement)
		if count is None:
			return []

		low, high = bounds
		# `low == 0` admits every length, and `n < 0` on an unsigned value
		# is a warning rather than a check.
		test = f"n > {high}" if low == 0 else f"n < {low} || n > {high}"
		return [
			f"\t\t// {placement.path} pad_random({low}, {high})",
			"\t\t{",
			# `-D unused-parens` rejects a parenthesised assigned value, and
			# the length expression arrives parenthesised -- the same strip
			# `_reserved_checks` does one function down, and the reason this
			# backend is the one that catches it: no other reader compiles
			# its own output with warnings as errors.
			f"\t\t\tlet n = {self._unparen(count)};",
			f"\t\t\tif {test} {{",
			"\t\t\t\treturn Err(Error::Constraint);",
			"\t\t\t}",
			"\t\t}",
		]

	def _reserved_checks(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Reserved bytes hold their pattern, however many of them there are.

		This backend was the one that did not crash on a run the message
		sizes, because it returned early on a count of None -- so it emitted
		no check at all and said nothing, which invariant 27 rates below the
		crash.
		"""
		policy = _reserved_policy(placement.attrs)
		scalar = placement.scalar
		if policy not in RESERVED_STATED or scalar is None:
			return []
		if scalar.is_bit_packed or scalar.bits % BITS_PER_BYTE != 0:
			return []

		start = self._offset_expression(struct, placement)
		if start is None:
			return [f"\t\t// {placement.path}: this backend cannot resolve"
			        " where the reserved bytes are."]

		width = scalar.bits // BITS_PER_BYTE
		pad   = pad_alignment(placement)
		if pad is not None and placement.offset_bits is None:
			# `-D unused-parens` rejects a parenthesised call argument, and
			# `start` arrives parenthesised; strip it for the align argument
			# and keep the subtraction readable.
			bare = self._unparen(start)
			count: str | None = (f"situ_rt::align_up({bare}, {pad}, "
			                     f"self.bytes.len()) - {start}")
		elif placement.array_count is not None:
			count = str(placement.array_count * width)
		elif data_sized(placement):
			count = self._length_expression(struct, placement)
			if count is None:
				return [f"\t\t// {placement.path}: this backend cannot resolve"
				        " how many reserved bytes there are."]
		elif pad is not None:
			# A pad at a known offset: all of it, which may be none (26.1139).
			count = str(placement.size_bits // BITS_PER_BYTE)
		else:
			count = str(width)

		want = 0 if policy == "must_be_zero" else 0xFF
		return [
			f"\t\t// {placement.path} is reserved [{policy}]",
			"\t\t{",
			f"\t\t\tlet at = {start};",
			f"\t\t\tlet n = {count};",
			"\t\t\tlet end = core::cmp::min(at + n, self.bytes.len());",
			f"\t\t\tif self.bytes[core::cmp::min(at, end)..end]"
			f".iter().any(|&b| b != {want}) {{",
			"\t\t\t\treturn Err(Error::Constraint);",
			"\t\t\t}",
			"\t\t}",
		]

	def _pinned_run_check(self, struct: ResolvedStruct, placement: Placement,
			name: str, expected: tuple[bytes, ...],
			run: str | None = None) -> list[str]:
		"""`[must_eq = "WOZ2"]`: the run against the literal, as written.

		Rust compares slices with `!=`, so this is the one backend where the
		comparison is a single expression rather than a loop.
		"""
		shown = " | ".join(f'"{pinned_shown(run)}"' for run in expected)
		width = len(expected[0])
		rows  = ", ".join(
			"[" + ", ".join(f"0x{byte:02X}" for byte in run) + "]"
			for run in expected)
		# The bytes rather than the accessor: a `preamble` is anonymous and
		# has none, which is what makes it inaccessible (0052).
		start = "0" if run is not None else \
			self._offset_expression(struct, placement)
		if start is None:
			return [f"\t\t// {placement.path}: this backend cannot resolve"
			        " where the pinned bytes are."]
		# A block per check: two pinned members in one `validate` otherwise
		# declare `WANT` twice in one scope, which is an error rather than
		# the shadowing `let` would have got away with.
		return [
			f"\t\t// {placement.path} [must_eq = {shown}]",
			"\t\t{",
			f"\t\t\tconst WANT: [[u8; {width}]; {len(expected)}]"
			f" = [{rows}];",
			*([f"\t\t\tlet at = ({start}) as usize;",
			   f"\t\t\tif !WANT.iter().any(|arm| "
			   f"arm == &self.bytes[at..at + {width}]) {{"] if run is None else
			  [f"\t\t\tif !WANT.iter().any(|arm| arm == {run}) {{"]),
			"\t\t\t\treturn Err(Error::Constraint);",
			"\t\t\t}",
			"\t\t}",
		]

	def _array_checks(self, struct: ResolvedStruct, placement: Placement,
			name: str, span: str | None = None) -> list[str]:
		"""The span checks a byte run carries: an encoding, a terminator.

		`span` names the slice, and defaults to the member's own accessor.
		A variant ARM passes the binding its gated getter produced, because
		an arm's getter answers `Result<&[u8]>` rather than the slice
		(26.422) -- and the terminator check reads `nul_len` over that
		binding for the same reason, an arm having no `_len` accessor of
		its own.
		"""
		# A run of an `error`-defaulting enum, every element against its
		# members: no backend read them (26.1013).
		enum = self.enums.get(placement.type_name or "")
		scalar = placement.scalar
		# A fixed run's count is a constant of the module, no method.
		held_by = (str(placement.array_count)
		           if placement.array_count is not None
		           else f"self.{name}_count()")
		if span is None and scalar is not None and enum is not None \
				and enum.width is None \
				and enum.effective_default is ast.EnumDefault.ERROR:
			known = f"{_pascal(enum.name)}::is_known"
			if scalar.bits == BITS_PER_BYTE:
				return [f"\t\tfor &v in self.{name}().iter() {{",
				        # `u8` bytes, and the enum's own type where that is
				        # signed (26.1845).
				        f"\t\t\tif !{known}({'v as i8' if scalar.signed else 'v'}) {{",
				        "\t\t\t\treturn Err(Error::Constraint);",
				        "\t\t\t}", "\t\t}"]
			# The indexed getter converts, and answers `None` for a value no
			# member names.
			return [f"\t\tfor i in 0..{held_by} {{",
			        f"\t\t\tif self.{name}(i)?.is_none() {{",
			        "\t\t\t\treturn Err(Error::Constraint);",
			        "\t\t\t}", "\t\t}"]
		# Every nibble of a packed-decimal run, C's `_bcd_run_check` (26.1379).
		if span is None and scalar is not None \
				and traverse.is_bcd_run(placement):
			if traverse.bit_run(placement):
				# One digit an element: its value is the nibble (26.1837).
				return [f"\t\tfor i in 0..{held_by} {{",
				        f"\t\t\tif self.{name}(i)? > 9 {{",
				        "\t\t\t\treturn Err(Error::Constraint);",
				        "\t\t\t}", "\t\t}"]
			width = scalar.bits // BITS_PER_BYTE
			size  = (str(placement.array_count * width)
			         if placement.array_count is not None else
			         f"self.{name}().len()" if width == 1 else
			         f"self.{name}_count() * {width}")
			start = self._offset_expression(struct, placement) or "0"
			return [f"\t\tfor &v in self.bytes.iter().skip({self._unparen(start)})"
			        f".take({size}) {{",
			        "\t\t\tif !situ_rt::bcd_valid(u64::from(v), 2) {",
			        "\t\t\t\treturn Err(Error::Constraint);",
			        "\t\t\t}", "\t\t}"]
		checks: list[str] = []
		if placement.kind == "reserved":
			return [*self._pad_bounds_checks(struct, placement),
			        *self._reserved_checks(struct, placement)]

		if placement.scalar is None:
			return checks
		# utf16's code unit is two bytes, so a `u16` run is validated over a
		# byte slice of the message rather than the parsed values (0044). A
		# plain `u16` run carries no encoding and emits nothing.
		if placement.scalar.bits != BITS_PER_BYTE:
			return self._utf16_checks(struct, placement, placement.scalar)

		from situc.wellformed import _encoding_source

		# The count is `nul_terminated`'s business and nobody else's: the
		# encoding checks take a SLICE, whose length is its own. Bailing
		# here for a message-sized run therefore dropped the encoding too,
		# so `u8 text[n] [encoding = ascii]` was accepted with any bytes in
		# it while the literal-length sibling was refused correctly -- the
		# attribute inert in three of four backends, which is the state
		# `c/emit.py` calls worse than having none.
		count = placement.array_count
		where = span if span is not None else f"self.{name}()"
		# The slice's own: `_len` is the same call, and is not emitted for
		# a member of a waived sealed region, which is checked here too
		# (26.1465).
		holds = f"situ_rt::nul_len({where})"

		for attr in placement.attrs:
			if attr.name == "encoding":
				named = getattr(attr.value, "name", None)
				if named in ("ascii", "utf8"):
					checks.extend([
						f"\t\tif !situ_rt::{named}_valid({where}) {{",
						"\t\t\treturn Err(Error::Constraint);",
						"\t\t}",
					])
				# `[encoding = from(f)]` over the same slice. Asked of
				# `_encoding_source` rather than of `named`, which is
				# "from" here -- `ast.Call` carries a name of its own, so a
				# `named is None` test reads a declared encoding as none.
				elif _encoding_source(attr) is not None:
					checks.extend(self._declared_encoding_checks(
						struct, placement, attr, where))
			# Only where the count is declared here. A message-sized run
			# is skipped by C and Python too, and which answer is right is
			# an open question rather than this backend's to settle -- see
			# project.md.
			if attr.name == "nul_terminated" and count is not None:
				checks.extend([
					f"\t\tif {holds} >= {count} {{",
					"\t\t\treturn Err(Error::Constraint);",
					"\t\t}",
				])
		return checks

	def _utf16_checks(self, struct: ResolvedStruct, placement: Placement,
			scalar: ScalarType, run: str | None = None) -> list[str]:
		"""`[encoding = utf16le|be]` over a `u16` run's bytes.

		The same message slice `_reserved_checks` reads: the byte length is
		the code unit count times two -- a literal for a fixed run, the shared
		length expression for a message-sized one (0044) -- clamped to the
		frame the way every other run is.
		"""
		encoding = next((attr for attr in placement.attrs
		                 if attr.name == "encoding"), None)
		if encoding is None:
			return []
		named = getattr(encoding.value, "name", None)
		if named not in ("utf16le", "utf16be"):
			return []
		if run is not None:
			return [f"\t\t// {placement.path} [encoding = {named}]",
			        f"\t\tif !situ_rt::{named}_valid({run}) {{",
			        "\t\t\treturn Err(Error::Constraint);", "\t\t}"]
		start = self._offset_expression(struct, placement)
		if start is None:
			return []

		width = scalar.bits // BITS_PER_BYTE
		if placement.array_count is not None:
			count: str | None = str(placement.array_count * width)
		elif data_sized(placement):
			count = self._length_expression(struct, placement)
			if count is None:
				return []
		else:
			return []
		return [
			f"\t\t// {placement.path} [encoding = {named}]",
			"\t\t{",
			f"\t\t\tlet at = {start};",
			f"\t\t\tlet n = {count};",
			"\t\t\tlet end = core::cmp::min(at + n, self.bytes.len());",
			f"\t\t\tif !situ_rt::{named}_valid("
			"&self.bytes[core::cmp::min(at, end)..end]) {",
			"\t\t\t\treturn Err(Error::Constraint);",
			"\t\t\t}",
			"\t\t}",
		]

	# -- types ---------------------------------------------------------

	def _field_type(self, placement: Placement, writing: bool = False) -> str:
		if placement.type_name in self.enums:
			enum = _pascal(placement.type_name or "")
			# A field may hold a value no member names; section 8.7 rejects
			# those on parse, not on read, so the getter says so in its type.
			return enum if writing else f"{std_option(self.resolved)}<{enum}>"
		scalar = placement.scalar
		assert scalar is not None
		return self._rust_type(scalar)

	def _rust_type(self, scalar: ScalarType) -> str:
		if scalar.kind is ScalarKind.FLOAT and scalar.bits in (32, 64):
			# The value 8.1 names, as C and C++ hand it back (26.1350);
			# `f16` has no stable Rust type and stays its bits.
			return f"f{scalar.bits}"
		width = _storage_width(scalar.bits)
		return f"i{width}" if scalar.signed else f"u{width}"

	def _pad_ends_at(self, struct: ResolvedStruct, placement: Placement,
			got: list[str]) -> list[str]:
		"""Where a member behind a pad the data sizes starts, for the builder
		filling the pad; where it has no `_offset` already (26.1415)."""
		name  = _composed(c_name(local_name(struct, placement)) + "_offset")
		start = self._offset_expression(struct, placement) \
			if got and behind_a_sized_pad(struct, placement) else None
		if start is None or any(f"fn {name}(&self)" in line for line in got):
			return []
		return ["", "\t/// Where it starts, for the pad ahead of it.",
		        f"\tpub fn {name}(&self) -> usize {{",
		        f"\t\t{self._unparen(start)}", "\t}"]

	def _holds_view(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The struct a run of bytes holds, framed by those bytes (26.898)."""
		held = held_here(struct, placement)
		if held is None:
			return []
		name  = _ident(local_name(struct, placement))
		child = _pascal(held)
		return [
			"",
			f"\t/// The `{held}` {placement.path} holds, framed by its bytes.",
			f"\tpub fn {name}_view(&self) -> Result<{child}<'_>> {{",
			f"\t\t{child}::new(self.{name}())",
			"\t}",
		]

	def _holds_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""What a held struct says about the bytes that frame it (26.898),
		and a waived sealed region's interior about itself (26.1524)."""
		if placement.kind == "sealed" and placement.unverified_ok \
				and placement.path in self.resolved.insides:
			return [f"\t\tself.{c_name(local_name(struct, placement))}_inside()?"
			        ".validate()?;"]
		if held_here(struct, placement) is None:
			return []
		name = _ident(local_name(struct, placement))
		inner = self.resolved.structs.get(held_here(struct, placement) or "")
		# Handed the message where the held struct reads it (26.1481).
		if inner is not None and self._reaches_located(inner):
			return [f"\t\tself.{name}_view()?.validate_in(msg)?;"]
		return [f"\t\tself.{name}_view()?."
		        f"{self._child_validate(struct, held_here(struct, placement))}?;"]

	def _member_checks(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		"""Everything `validate` says about one member.

		Lifted out of `validate`'s loop so that the lines belonging to one
		member can be grouped under it -- which is what naming the member
		that refused needs, and what C and C++ already had. The loop's
		`continue` is this function's `return` and nothing else moved: the
		generated module is byte-identical across every schema in the
		repository, which is the proof a mechanical change carries."""
		from situc.expr import evaluate

		out: list[str] = []
		placement = entry.placement
		scalar    = placement.scalar
		name      = _ident(local_name(struct, placement))

		# A parameter's own bound is the solver's, and `validate` reads the
		# message, not the argument (26.805). This checked it against the
		# BYTE at the parameter's nominal offset -- which is the next
		# member's, since a parameter occupies nothing -- so `struct t {
		# parameter u8 b [max = 10]; u8 x; }` refused every `x` above 10,
		# and the check took id 0 where C's `x` holds it (26.1051).
		if placement.parameter:
			return out

		check = classify_check(struct, placement, self.structs)
		# A marker states one of its two orders; anything else is a header
		# that names none, which every read would take as big (26.964).
		if check is Check.MARKER:
			if self._dotted(struct, placement):
				return out
			held   = c_name(local_name(struct, placement))
			marker = self.markers[placement.type_name or placement.name]
			every  = [*traverse.marker_literals(marker, "little",
			                                    self.resolved.layout.env),
			          *traverse.marker_literals(marker, "big",
			                                    self.resolved.layout.env)]
			return [
				"\t\tif " + " && ".join(
					f"self.{_ident(held)}() != 0x{one:0{placement.size_bits // 4}X}"
					for one in every) + " {",
				"\t\t\treturn Err(Error::Constraint);",
				"\t\t}",
			]

		# The bounds question first, and it does not replace the rest: a
		# member can be both outside the frame and constrained, and
		# `continue` here left `[must_eq]` unchecked for every
		# dynamically placed field.
		#
		# NOT for a `[since]` member, whose versioned read below asks the
		# same question only where the version carries it. Asked here, it
		# refused every whole message older than the member: `u8 n; u8
		# d[n]; u16 x [since = 2];` at version 1 has no `x` to hold, and C
		# has asked it inside the version guard all along (26.768).
		if not placement.since:
			out.extend(self._fits_check(struct, placement))
		out.extend(self._tlv_check(struct, placement))

		# 0052: a byte run pinned to a literal is one comparison, above
		# the dispatch because `classify_check` calls it an array.
		pinned = pinned_runs(placement)
		if pinned is not None:
			out.extend(self._pinned_run_check(struct, placement,
			                                    name, pinned))
			return out

		# A variant, before the `NOTHING` test below, because the two
		# questions are not one: "does the discriminant need checking"
		# and "do the arms need validating" have different answers, and
		# nesting the second inside the first meant a variant whose
		# discriminant is already covered got no arm validation at all.
		# `classify_check` answers NOTHING for `json`'s `value.body`, so
		# Rust validated none of its four arms while the other three
		# validated all of them -- invisible until an arm refused, which
		# took a guard added elsewhere to produce (26.322).
		if placement.kind == "variant":
			if check is Check.DISCRIMINANT:
				out.extend(self._discriminant_check(struct, placement))
			# Each arm in declaration order, which is where the other
			# three emit theirs: `own_entries` drops a dotted path, so an
			# arm member never reaches this loop on its own.
			for arm, member in arm_members(struct, placement):
				if member is not None:
					out.extend(self._arm_fits_check(struct, member))
					out.extend(self._arm_validation(struct, member,
					                                placement, arm))
					out.extend(self._arm_each(struct, member))
					out.extend(self._arm_member_checks(
						struct, placement, arm, member))
					out.extend(self._chars_check(struct, member))
					out.extend(self._matches_check(struct, member))
			return out

		# A RUN of structs: each element through its own validator, which
		# C's `_element_validation` says why (26.789).
		if is_struct_run(self.resolved.structs, placement) \
				and arm_of(struct, placement) is None \
				and not self._dotted(struct, placement):
			out.extend(self._run_ended_check(struct, placement))
			out.extend(self._element_validation(struct, placement))
			return out
		# An `indexed` region's elements, through the region's `_at`
		# (26.792).
		if placement.kind == "indexed" \
				and not self._dotted(struct, placement):
			out.extend(self._indexed_elements(struct, placement))
			return out

		if check is Check.NOTHING:
			return out
		if check is Check.DISCRIMINANT:
			out.extend(self._discriminant_check(struct, placement))
			for arm, member in arm_members(struct, placement):
				if member is not None:
					out.extend(self._arm_fits_check(struct, member))
					out.extend(self._arm_validation(struct, member,
					                                placement, arm))
					out.extend(self._arm_each(struct, member))
					out.extend(self._arm_member_checks(
						struct, placement, arm, member))
			return out
		if check is Check.DELIMITED:
			out.extend(self._delimiter_checks(struct, placement))
			return out
		if check is Check.REPEATED:
			out.extend(self._array_checks(struct, placement, name))
			return out
		if check is Check.NESTED:
			# Only where the accessor exists.
			inner = self.resolved.structs.get(placement.type_name or "")
			if inner is not None and not inner.layout.is_fixed_size \
					and not has_computable_extent(
						self.resolved.structs, inner):
				out.append(f"\t\t// {placement.path}: no accessor to"
				              " validate through.")
				return out
			# Two questions rather than one: the frame may not contain
			# the member at all, which the accessor refuses now (26.31),
			# and the member may be there and malformed. `?` carries both
			# out, in that order.
			# Placed by `at`: its accessor takes the MESSAGE and hands back
			# its bytes, so the struct is taken over them. This called
			# `self.first()` with no message and did not compile (26.967).
			if placement.located is not None and inner is not None:
				tail = ("validate_in(msg)" if self._reaches_located(inner)
				        else "validate()")
				out.append(f"\t\t{_pascal(inner.name)}::new("
				           f"self.{name}(msg)?"
				           f"{self._child_args(struct, placement)})?.{tail}?;")
				return out
			out.extend(self._entering_depth(struct, placement))
			tail = ("validate_in(msg)" if inner is not None
			        and self._reaches_located(inner) else
			        self._child_validate(struct, placement.type_name))
			out.append(f"\t\tself.{name}()?.{tail}?;")
			return out

		# A VARINT'S VALUE BOUNDS (26.426). It has no `scalar` -- its width
		# is in the bytes -- so every read below refuses it, and the check
		# reads the value through the accessor this backend already emits.
		# That accessor answers a `Result`, because a varint can be
		# truncated or overlong, and a bound on a value nobody could read
		# is nothing to check rather than something that failed.
		if placement.varint is not None:
			reads  = _ident(c_name(local_name(struct, placement)))
			bounds = self._attr_checks(struct, placement, "value")
			if not bounds:
				return []
			return [
				f"\t\t// {placement.path}: the bounds on a varint's value,"
				" read through",
				"\t\t// its own accessor -- there is no fixed width to load"
				" from.",
				# A varint the frame does not hold is a MALFORMED message
				# rather than a bound nobody can test: both walkers answer
				# Bounds for such bytes and all four backends answered Ok.
				f"\t\tmatch self.{reads}() {{",
				"\t\t\tOk(value) => {",
				*[f"\t\t{one}" for one in bounds],
				"\t\t\t}",
				"\t\t\tErr(e) => {",
				f"\t\t\t\t*which = Self::{_composed(f'check_{reads}').upper()};",
				"\t\t\t\treturn Err(e);",
				"\t\t\t}",
				"\t\t}",
			]

		assert scalar is not None

		# The same offset the accessor uses. A member after a
		# variable-length one is placed at run time, and the validator
		# reads it the same way the getter does.
		offset = (None if placement.offset_bits is not None
		          else self._offset_expression(struct, placement))
		assert not (placement.offset_bits is None
		            and scalar.is_bit_packed), \
			f"{placement.path}: bit-packed at a dynamic offset"
		if placement.offset_bits is None and offset is None:
			return out

		if check is Check.RESERVED:
			# A pad is a *run* of 0..n-1 bytes, not a single scalar
			# (0043); the scalar read below would check one byte where
			# the pad is empty, which is C++ and Python already route
			# through `_reserved_checks`. Rust's fast path for a
			# one-byte reserved is the odd one out, so send a pad the
			# long way.
			if pad_alignment(placement) is not None:
				out.extend(
					self._pad_bounds_checks(struct, placement))
				out.extend(self._reserved_checks(struct, placement))
				return out
			policy = _reserved_policy(placement.attrs)
			if policy in RESERVED_STATED:
				want = 0 if policy == "must_be_zero" else (1 << scalar.bits) - 1
				out.extend([
					f"\t\tif {self._raw_load(placement, scalar, offset)} != {want} {{",
					"\t\t\treturn Err(Error::Constraint);",
					"\t\t}",
				])
			return out

		# Rust reads the bytes rather than calling the getter, so unlike C
		# and C++ it compiled -- and checked a member the message does not
		# carry. A `[must_eq]` behind a `[since = 2]` was enforced against
		# whatever a v1 message has at that offset, which is the next
		# message's bytes or none at all. Invariant 27: silence is worse
		# than a crash, and this was the silent one of the four.
		versioned = placement.since is not None \
		            and placement.version_field is not None
		mine: list[str] = []

		# Placed by `at`, and read where the MESSAGE places it: this read
		# the bytes at a fixed offset in its own frame, which is not where
		# the member is (26.967). A member the message does not reach is a
		# bounds failure, as both walkers say.
		if placement.located is not None:
			if not traverse.located_raw(placement):
				return out
			held   = f"{_composed(local_name(struct, placement))}_located"
			bounds = self._attr_checks(struct, placement, held)
			enum   = self.enums.get(placement.type_name or "")
			# An enum that refuses an unknown value is a check too, read as
			# the integer its bytes hold (26.971).
			if enum is not None \
					and enum.effective_default is ast.EnumDefault.ERROR:
				bounds = [f"\t\tif !{_pascal(enum.name)}::is_known({held}) {{",
				          "\t\t\treturn Err(Error::Constraint);",
				          "\t\t}", *bounds]
			if not bounds and not (scalar is not None and scalar.is_bcd):
				return out
			held_at = _ident(local_name(struct, placement))
			if traverse.located_value(placement):
				out.append(f"\t\tlet {held} = self.{held_at}_value(msg)"
				           ".map_err(|_| Error::Bounds)?;")
			else:
				assert scalar is not None
				stored = self._raw_load(placement, scalar, "0").replace(
					"self.bytes,", f"{held}_bytes,")
				out.append(f"\t\tlet {held}_bytes = self.{held_at}(msg)"
				           ".map_err(|_| Error::Bounds)?;")
				if scalar.is_bcd:
					out.extend([
						f"\t\tif !situ_rt::bcd_valid({self._unparen(stored)},"
						f" {scalar.digits}) {{",
						"\t\t\treturn Err(Error::Constraint);",
						"\t\t}"])
					stored = (f"situ_rt::bcd_decode({self._unparen(stored)},"
					          f" {scalar.digits})")
				if bounds:
					out.append(f"\t\tlet {held} = {stored} as"
					           f" {self._rust_type(scalar)};")
			out.extend(bounds)
			return out

		# The parsed value, not the bytes. This backend reads a member's
		# raw load everywhere else, which for a text number is its digits
		# as an integer -- so `[min = 70701]` on cpio's magic compared
		# 0x303730373031 against 70701 and refused GNU cpio's own header.
		# The bits-versus-values distinction the walkers keep meeting,
		# arriving here the moment the shared classifier stopped calling a
		# text number an array.
		if check is Check.TEXT_NUMBER:
			mine.extend(self._text_number_checks(
				struct, placement, _ident(local_name(struct, placement))))
			read = f"self.{_composed(local_name(struct, placement))}_value()"
		elif scalar.is_bcd:
			# The same bits-versus-values fault as the text number above,
			# in the other conversion, and it was not carried across when
			# that one was fixed. `[max = 12]` on a `bcd2 month` compared
			# the raw byte, so December -- 0x12, which this backend's own
			# getter reads as 12 -- was refused by its own validator.
			# Measured against C over 0x01, 0x09, 0x10, 0x12, 0x13 and
			# 0x99: the two agreed on four and disagreed on 0x10 and
			# 0x12, both of them valid months Rust alone refused.
			#
			# Spelled as the decode rather than as `self.name()` so the
			# versioned arm below, which matches on the getter, does not
			# end up calling it inside a match on itself.
			read = (f"situ_rt::bcd_decode("
			        f"{self._raw_load(placement, scalar, offset)},"
			        f" {scalar.digits})")
		else:
			read = (self._load(placement, scalar, offset)
			        if traverse.is_float(placement)
			        else self._raw_load(placement, scalar, offset))

		if scalar.is_bcd:
			mine.extend([
				f"\t\tif !situ_rt::bcd_valid("
				f"{self._raw_load(placement, scalar, offset)},"
				f" {scalar.digits}) {{",
				"\t\t\treturn Err(Error::Constraint);",
				"\t\t}",
			])

		enum = self.enums.get(placement.type_name or "")
		if enum is not None \
				and enum.effective_default is ast.EnumDefault.ERROR:
			mine.extend([
				f"\t\tif !{_pascal(enum.name)}::is_known("
				f"{read} as {self._rust_type(scalar)}) {{",
				"\t\t\treturn Err(Error::Constraint);",
				"\t\t}",
			])

		mine.extend(self._attr_checks(struct, placement, read))

		# ...and the bounds question with them, which `_check` leaves to
		# this for a `[since]` member: the accessor asks it at a static
		# offset, and nothing did at a dynamic one where the version
		# carries the member (26.768).
		# Every versioned member: the accessor is the frame check (26.746).
		if versioned:
			mine[:0] = self._fits_check(struct, placement)
			# The accessor answers whether the field is *there*; the raw
			# load below answers what it holds, which is how every other
			# check in this function reads a member. Binding the accessor's
			# value instead would drag in its return shape -- an enum
			# getter hands back `Option<Kind>`, which is not what
			# `is_known` takes.
			out.extend([
				f"\t\t// {placement.path} arrives in version"
				f" {placement.since}. A message older",
				"\t\t// than that does not carry it, and a field that is not",
				"\t\t// there is not a field that is wrong.",
				f"\t\tmatch self.{name}() {{",
				"\t\t\tOk(_) => {",
				*[f"\t\t{line}" for line in mine],
				"\t\t\t}",
				"\t\t\tErr(Error::Version) => {}",
				"\t\t\tErr(other) => return Err(other),",
				"\t\t}",
			])
		else:
			out.extend(mine)
		return out


#: A comparison, and a logical joint, as situ source spells them: a shift is
#: neither, having no space inside it.
_COMPARISON = re.compile(r" (?:==|!=|<=|>=|<|>) ")
_LOGICAL    = re.compile(r" (?:&&|\|\|) ")
#: Where a comparison read as a number opens and closes, until the names
#: around it are Rust's. No schema holds either character.
_AS_NUMBER, _AS_NUMBER_END = "\x01", "\x02"


def _nots_as_comparisons(source: str, number: bool) -> str:
	"""`!x` as the comparison it is, `x == 0`: 0 or 1 in a number, and in a
	condition only of a number, a `bool` having its own `!`.

	Rust's `!` of a number turns its bits over, so `u8 d[!(a == 2)]` was no
	bytes where the other readers read one, `!1` being -2 (26.1981)."""
	if re.search(r"!(?!=)", source) is None:
		return source

	def asked(node: ast.Expr) -> ast.Expr:
		if isinstance(node, ast.Unary):
			held = asked(node.operand)
			if node.op != "!" or not number and is_truth(node.operand):
				return ast.Unary(node.span, node.op, held)
			return ast.Binary(node.span, "==", held,
			                  ast.IntLiteral(node.span, 0, "0"))
		if isinstance(node, ast.Binary):
			return ast.Binary(node.span, node.op, asked(node.left),
			                  asked(node.right))
		if isinstance(node, ast.Call):
			return ast.Call(node.span, node.name,
			                tuple(map(asked, node.args)))
		return node

	return expr_to_source(asked(parsed(source)), explicit=True)



def _held_sum(width: int, placement: Placement) -> str:
	"""The line that reads a stored sum of `width` bytes at `at`: three are
	no integer of the language's (26.2061)."""
	little = placement.tag_codec_endian is ast.Endian.LITTLE
	if width in (1, 2, 4, 8):
		return (f"\t\tlet held = u{width * 8}::from_{'le' if little else 'be'}"
		        f"_bytes(self.bytes[at..at + {width}].try_into().unwrap());")
	return (f"\t\tlet held = situ_rt::read_bits(self.bytes, at * 8, {width * 8},"
	        f" {'false' if little else 'true'}) as u32;")


def _mark_comparisons(source: str, boolean: bool = False) -> str:
	"""Each comparison a size reads as a number, marked in SITU's source.

	In the source rather than in the Rust it becomes: there a group is a
	situ expression and nothing else, where the rendered text holds an
	`if x == 1 { .. }` among a call's arguments, and casting what looked
	like a comparison broke gzip (26.1367). An operand of `&&` or `||` stays
	the `bool` those take; what they join is a number like any other, and a
	number among them is held against zero (26.1786)."""
	pieces: list[str] = [""]
	groups: list[str] = []		# what each `\x00` in a piece stands for
	depth, start = 0, 0
	for at, char in enumerate(source):
		if char in "([":
			if depth == 0:
				start = at
			depth += 1
		elif char in ")]":
			depth -= 1
			if depth == 0:
				pieces[-1] += "\x00"
				groups.append(source[start:at + 1])
		elif depth == 0:
			if char == ",":
				pieces.append("")
			else:
				pieces[-1] += char
	held = iter(groups)
	out  = []

	def filled(part: str, truth: bool) -> str:
		text = ""
		for char in part:
			if char != "\x00":
				text += char
				continue
			group = next(held)
			text += group[0] + _mark_comparisons(group[1:-1], truth) + group[-1]
		return text

	for piece in pieces:
		logical = _LOGICAL.search(piece) is not None
		text    = ""
		for part in re.split(r"( (?:&&|\|\|) )", piece):
			# An operand `&&` takes is a comparison, or a group of them; a
			# number standing there is whether it is not zero, as in C.
			bare = part.strip()
			if not (logical or boolean) or part in (" && ", " || ") \
					or not bare or _COMPARISON.search(part):
				text += filled(part, False)
			elif bare.lstrip("!") == "\x00":
				text += filled(part, True)
			else:
				nots  = bare[:len(bare) - len(bare.lstrip("!"))]
				inner = filled(bare[len(nots):], False)
				text += f"{nots}(({inner}) != 0)" if nots else f"({inner}) != 0"
		if not boolean and (logical or _COMPARISON.search(piece)):
			lead = text[:len(text) - len(text.lstrip())]
			text = f"{lead}{_AS_NUMBER}{text.strip()}{_AS_NUMBER_END}"
		out.append(text)
	return ",".join(out)


def _storage_width(bits: int) -> int:
	for width in WORD_WIDTHS:
		if bits <= width:
			return width
	return 64


#: Which reserved policy `validate` must check (26.658). One function in
#: `traverse` because this had four copies, each spelling the policy names
#: as literals where the frozensets hold them -- identical when they were
#: replaced, and waiting on a new stated policy to diverge silently.
_reserved_policy = traverse.reserved_constraint

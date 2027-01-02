"""Generate C11 accessors from a resolved schema.

The generated API exposes exactly the operations the capability vector supports
(project.md section 4). Where an operation is refused, the header says why and
what would have to change -- a user grepping for a missing setter has to find
the explanation in the header itself, not only in compiler output (section
20.2).

Principles that shape every line emitted here:

- **Views are values.** A view is a small struct passed by value. No allocation,
  no lifetime management.
- **Field access is a constant offset from the view base.** Accessors are
  `static inline` so they compile to `base + K`.
- **Errors are return codes.** Never errno, never longjmp.
- **Getters for ValueConverted fields return by value only.** A pointer into a
  byte-swapped field is a bug waiting to happen, so none is offered.
- **Nothing allocates, recurses, or uses a VLA.** Ever.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Iterable

from math import lcm

from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Callable

from situc.timespec import timed_members
from situc import ast, element as elements, exact, interior
from situc.kernels import zero_means_none
from situc.capability import Axis, Value
from situc.codegen import arm_offset, byte_set, measuring, record_open, record_simple
from situc.codegen import WALKS_HERE, walks_called, with_walks
from situc.codegen import reserved_policy as reserved_stated
from situc.codegen import reserved_want, uses_local
from situc.codegen.doc import extractable
from situc.codegen.c.names import (
	Entity, check_deferred_collisions,
	RUNTIME_GUARD, bare_name, c_name, check_collisions, check_runtime_collisions,
	PROVIDED, UNITS, entities, header_guard, ident, is_linked, macro,
	part_argument, part_name)
from situc.codegen.varint import (varint_limits, varint_measure,
                                  varint_put_tail, varint_stem)
from situc import tlv_read, tlv_write
from situc.tlv_read import TypedRead
from situc.diagnostics import Diagnostic, SituError
from situc.expr import Env
from situc.layout import (
	Arm, BITS_PER_BYTE, IndexTable, Placement, TagPart, TlvGrammar, ValueRule,
	expansion_is_closed_form,
)
from situc.names import (UnknownName, constants_written, c_spelling, element_value,
                         expand_calls, filled,
                         with_elements, with_index, with_sums, grouped,
                         sheltered,
                         over_fields, render_delimiter, truths_joined,
                         wide_shifts)
from situc.propagate import Resolved
from situc.invariant import derived as derived_by
from situc.invariant import expression as invariant_expression
from situc.invariant import most_it_holds, never_stored
from situc import tally as tallies, traverse
from situc.unparse import expr_to_source
from situc.traverse import (a_struct_behind_the_gate, a_variant_chosen_inside,
	arm_remaining_strides, chain_link,
	LetSpelling,
	let_source, skipped_lead,
	let_ranges, let_split, read_lets,
	let_tokens,
	located_value, summed_width, version_readable_from,
	behind_a_length, plain_steps, read_through_its_struct,
	bytes_of_a_read,
	has_a_versioned_arm,
	is_behind_a_length,
	Check,
	NOT_A_MEMBER,
	RESERVED_STATED,
	arm_members,
	fixed_tail_bytes,
	arm_of, encoding_source, in_a_region, inside_a_nested_member,
	not_written_from_here,
	version_steps, versioned_region,
	versioned_tail,
	not_the_gates_to_read,
	bit_addressed_tag,
	bit_extractor,
	bound_cannot_fail,
	byte_span,
	classify_check,
	coded_spans,
	containment_order,
	covered_bit_span,
	covered_run,
	covered_run_refusal,
	CursorStep,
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
	fields_named,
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
	invalidating_members,
	is_counted_run,
	is_own_member,
	carries_framing_depth,
	descends,
	reaches_a_cycle,
	enters_a_cycle,
	is_recursive,
	is_run,
	is_struct_run, own_variant_of,
	is_varint_run,
	length_is_transform_output,
	local_name,
	matched_values,
	must_be_terminated,
	asks_its_end,
	must_end,
	obligation,
	obligations,
	offset_plan,
	own_members,
	arm_alignments,
	cursor_walk,
	pad_alignment,
	pinned_bytes,
	pinned_runs,
	preceding_parts,
	offset_walk,
	parts_after,
	read_behind_recursion,
	readable_by_name,
	readable_names,
	recursion_cycle,
	region_extent,
	remaining_stride,
	tlv_admitted_tags,
	tlv_single_tags,
	tlv_wide_parts,
	tlv_typed_tags,
	TypedTag,
	spelling_check,
	walk_order,
	held_here,
	holds_of,
	walks_to_the_frame_end, varints_the_schema_counts,
)
from situc.resolve import ResolvedSchema, ResolvedStruct
from situc.unparse import expr_to_source as unparse_expr
from situc.types import ScalarKind, ScalarType, lookup, pinned_shown
from situc.versions import worded
from situc import __version__
from situc.versions import HELD

if TYPE_CHECKING:
	from situc.codegen.c.one_pass import OnePass, _Fast

	#: `_flat_derive`'s: the order, each struct derived, the deriving pass.
	_FlatSet = tuple[list[str], dict[str, _Fast], OnePass]

WORD_WIDTHS = (8, 16, 32, 64)

#: A refusal that names no member -- a member noted rather than walked, or a
#: struct that validates. Distinguished from any real id, because "nothing
#: refused" and "something refused with no name" are the two states invariant
#: 154 is about.
_NO_CHECK = "0xFFFFFFFFu"

#: A line that leaves `validate` with a refusal. Every one of them is inside
#: exactly one member's group, so the identity to record is that member's.
#: A line that refuses, and so needs `*which` set before it. `return e;`
#: is here because a digit check propagates the accessor's own status
#: rather than naming a constant: without it the member was grouped as
#: having no refusal, got no CHECK id, and `check()` returned refused
#: while leaving `*which` at the sentinel its own header documents as
#: "nothing refused" -- the two halves of one result contradicting each
#: other, and the member identity 0051 asks for lost exactly where a
#: caller most wants it.
#:
#: `err` is the same case in a second spelling, and it was missed: a nested
#: member propagates its own `situ_err_t err`, so `header.flags` -- a struct
#: whose nested `validate` can refuse -- was grouped as having no refusal
#: and got no id. Found by the test comparing the ids C and C++ publish,
#: which is the instrument this class of fault needs: the C header alone
#: looks complete, because what is missing is a macro nobody named.
_REFUSES = re.compile(r"\s*return (?:SITU_ERR_\w+|e|err);\s*$")


def _is(held: str, value: int | None) -> str:
	"""That the discriminant is this case, as its arm is asked (26.2029)."""
	return traverse.selects(held, value, traverse.case_label)


def _is_not(held: str, value: int | None) -> str:
	return traverse.selects(held, value, traverse.case_label, "!")


def _uint_parser(placement: Placement) -> str:
	"""The runtime's digit parse for this text number (26.948).

	`[padded]` lets the digits stop at a NUL or a space inside the width; the
	function has `situ_parse_uint`'s signature, so only the name differs.
	"""
	if placement.is_bytes:
		return ("situ_parse_signed_bytes" if placement.scalar is not None
		        and placement.scalar.signed else "situ_parse_bytes")
	return ("situ_parse_uint_padded" if placement.radix_padded
	        else "situ_parse_uint_plus" if placement.radix_signs & 1
	        else "situ_parse_uint")


def _int_parser(placement: Placement) -> str:
	"""The signed parse: `situ_parse_int`, or `situ_parse_int_signs` where
	the schema admits `+` or `-0` (26.1166), which takes them as `_signs`."""
	return "situ_parse_int_signs" if placement.radix_signs else "situ_parse_int"


def _signs(placement: Placement) -> str:
	return f", {placement.radix_signs}u" if placement.radix_signs else ""


def _reads_signed(placement: Placement) -> bool:
	"""Whether a varint or a text number holds a signed value."""
	return placement.varint_signed \
		or (placement.scalar is not None and placement.scalar.signed)


def _spell(placement: Placement) -> str:
	"""The runtime's spelling check for a text number (26.1166)."""
	check = spelling_check(placement)
	assert check is not None
	return check[0]


def _rules(placement: Placement) -> str:
	"""`digits_spelled`'s rules argument, or nothing for `digits_minimal`."""
	check = spelling_check(placement)
	return "" if check is None or check[1] is None else f", {check[1]}u"


def _composed(width: int, little: bool, base: str = "situ_base(view)",
		cast: str = "(uint64_t)") -> str:
	"""A width with no `situ_get_` of its own -- `u24` -- byte by byte."""
	terms = [f"({cast}{base}[at + {i}u] << {8 * i if little else 8 * (width - 1 - i)})"
	         for i in range(width)]
	return "(" + " | ".join(terms) + ")"


@dataclass
class Generated:
	"""The two files a schema compiles to, and what it had to say about them."""

	header: str
	source: str
	basename: str
	warnings: list[Diagnostic] = field(default_factory=list)

	def files(self) -> dict[str, str]:
		return {f"{self.basename}.h": self.header, f"{self.basename}.c": self.source}


#: A function as this backend writes one: a signature, a brace on its own
#: line, and a closing brace in the first column.
_DEFINITION = re.compile(
	r"^((?:static )?(?:inline )?[^\n;{}()]*?\b\w+\(([^()]*)\))\n\{\n(.*?)^\}$",
	re.M | re.S)


def void_unused_arguments(text: str) -> str:
	"""`(void)` each parameter a function takes and its body never names.

	An accessor takes its struct's whole argument tail where it reads any
	argument, so one sizing a member by one parameter of four took the
	other three and read none of them -- an unused parameter, which this
	tree's `-Werror` refuses. `_argument_unused` does this where an
	emitter remembered to call it; schemas imported from Kaitai's gallery,
	whose structs take several parameters each, found eight accessor
	families that had not (26.1337), and one rule over the text is what
	keeps the next one from needing a ninth.
	"""
	def fix(found: re.Match[str]) -> str:
		names = [held.group(1) for held in
		         (re.search(r"(\w+)\s*$", one.strip())
		          for one in found.group(2).split(","))
		         if held is not None and held.group(1) != "void"]
		body = found.group(3)
		missing = [name for name in names
		           if not re.search(rf"\b{name}\b", body)]
		if not missing:
			return found.group(0)
		voids = "".join(f"\t(void){name};\n" for name in missing)
		return f"{found.group(1)}\n{{\n{voids}{body}}}"
	return _DEFINITION.sub(fix, text)


def generate_header(schema: ast.Schema, resolved: ResolvedSchema,
		basename: str) -> str:
	"""`generate`'s header, without the source it is written beside.

	What the other three languages' builders read, to learn which structs
	frame themselves. They had the whole of C generated for it, twice a build,
	and its one-pass checks are the dearest thing there is to write (26.1406).
	"""
	from situc.codegen.c.offset_once import rewrite

	schema, resolved = interior.expand(schema, resolved)
	deferred: list[tuple[Entity, Entity]] = []
	check_collisions(resolved, "situ", [
		*(("struct", decl.name, decl.span) for decl in schema.structs()),
		*(("enum", decl.name, decl.span) for decl in schema.enums()),
	], deferred)
	emitter   = Emitter(schema, resolved, basename, "situ")
	header, _ = rewrite(traverse.counts_apart(emitter.header(),
	                                          emitter._versioned_counts))
	from situc.codegen.c.typed import plumb
	header    = plumb({"h.h": void_unused_arguments(header)}, resolved,
	                  "situ")["h.h"]
	check_deferred_collisions(header, deferred)
	return worded(header)


def generate(schema: ast.Schema, resolved: ResolvedSchema, basename: str,
		prefix: str = "situ", materialize: bool = False,
		messages: bool = False, one_pass: bool = True) -> Generated:
	# Before anything is emitted: two constructs that flatten to one C
	# identifier would otherwise surface as a redefinition error in generated
	# code, naming a function nobody wrote.
	schema, resolved = interior.expand(schema, resolved)
	deferred: list[tuple[Entity, Entity]] = []
	warnings = check_collisions(resolved, prefix, [
		*(("struct", decl.name, decl.span) for decl in schema.structs()),
		*(("enum", decl.name, decl.span) for decl in schema.enums()),
	], deferred)

	emitter = Emitter(schema, resolved, basename, prefix, materialize,
	                  messages, one_pass)
	header = emitter.header()
	source = emitter.source()
	header, source = (traverse.counts_apart(text, emitter._versioned_counts)
	                  for text in (header, source))
	# After the source, whose one-pass checks read the header's functions
	# as written: an accessor asks a repeated offset once (26.1211).
	from situc.codegen.c.offset_once import rewrite
	header, source = rewrite(header, source)
	header, source = void_unused_arguments(header), void_unused_arguments(source)
	# The arguments a body names through another function (26.1535), here so
	# that what this returns compiles, whoever asks for it.
	from situc.codegen.c.typed import plumb
	whole = plumb({"h.h": header, "c.c": source}, resolved, prefix)
	# And again where it took one from a call, which was all that named it.
	header, source = (new if new == old else void_unused_arguments(new)
	                  for old, new in ((header, whole["h.h"]),
	                                   (source, whole["c.c"])))
	# An enum and a member path that share a stem, refused only where the
	# header really defines a name twice (26.1093).
	check_deferred_collisions(header, deferred)

	# And after emitting, because a generated name is not always `ident()`'s
	# result -- `_extent_from` is built by appending to one. Nothing has been
	# written to disk at this point: `generate` hands back text and the caller
	# writes it, so refusing here refuses before any file exists (26.562).
	check_runtime_collisions(header + source, entities(resolved, prefix, [
		*(("struct", decl.name, decl.span) for decl in schema.structs()),
		*(("enum", decl.name, decl.span) for decl in schema.enums()),
	]))

	return Generated(
		header   = worded(header),
		source   = worded(source),
		basename = basename,
		warnings = warnings,
	)



def _already_have(ready: str, floor: int) -> bool:
	"""Whether `have < ready` is already known false: `ready` a literal at or
	below the floor `_required`'s opening guard established (26.1107)."""
	held = ready[:-1] if ready.endswith("u") else ready
	return held.isdigit() and int(held) <= (floor or 0)

class Emitter:
	def __init__(self, schema: ast.Schema, resolved: ResolvedSchema,
			basename: str, prefix: str, materialize: bool = False,
			messages: bool = False, one_pass: bool = True) -> None:
		self._refuses_memo: dict[str, bool] = {}
		#: The runs whose count asks the version (`_versioned_member`).
		self._versioned_counts: list[str] = []
		#: Leave the one-pass checks out (`--no-one-pass`, 26.1201): they make
		#: a recursive struct's check O(n) and cost code, and which of the two
		#: matters is the deployment's choice, not the schema's.
		self.one_pass = one_pass
		self.schema   = schema
		self._named_paths: set[str] | None = None
		self.resolved = resolved
		self.basename = basename
		self.prefix   = prefix
		#: Per struct, the members whose write moves a later one (12.3).
		#: One rule for four backends, asked of the decision layer.
		self._invalidating = invalidating_members(resolved.structs)
		#: Accessor paths this emitter actually wrote, recorded as it writes
		#: them. `validate` consults it rather than re-deriving whether an
		#: accessor exists: three backends each grew their own answer to that
		#: and each was wrong once (26.74, invariant 111). Whether *this*
		#: backend declined is not a layout fact, so it is not asked of the
		#: layout -- it is asked of the emitter, which knows.
		#:
		#: Sound only because accessors are emitted before the validator that
		#: names them, which is the order every backend here already builds
		#: in -- `header()` before `source()` in C, and the accessors before
		#: `validate` within one class or module in the others. A backend
		#: that changed that would read an empty set and silently check
		#: nothing, which is worse than the compile error this replaced. What
		#: holds the order is
		#: `test_a_versioned_constraint_is_actually_checked`.
		self._emitted: set[str] = set()
		#: The sealed region whose open check is being written, whose gated
		#: members are then this struct's to check (26.1465).
		self._opening: str | None = None
		#: Which structs arrived by `import`, keyed by name and computed once.
		#: Filled on first use rather than here, because it needs
		#: `schema.root` and reads every declaration's span (26.559).
		self._from_import: dict[str, bool] | None = None
		#: Structs whose extent is being rendered right now. A variant arm
		#: that is the recursion asks for its own struct's extent while that
		#: extent is being built, and every such caller is asking a yes/no
		#: question -- `_struct_extent` answers it from here rather than
		#: re-entering. The solver's `in_progress` guard, one layer out.
		self._in_extent: set[str] = set()
		self._run_elements: frozenset[str] | None = None
		#: What `_has_extent` and `_frames_itself` answered, by the question,
		#: the struct and what was in flight, which the answer rests on.
		self._answered: dict[tuple[str, str, frozenset[str],
		                           frozenset[str]], bool] = {}
		#: Which helpers of each struct have a copy taking the marks, which
		#: is what an extent measured by cursor calls in their place.
		self._marked: dict[str, list[str]] = {}
		#: The walks over an arm's run that nothing in the header calls, by
		#: name: `source` writes one its one-pass check does (26.1877).
		self._uncalled: dict[str, list[str]] = {}
		self._cursors: dict[str, list[CursorStep] | None] = {}
		self._walks: dict[str, tuple[list[CursorStep],
		                             list[Placement]] | None] = {}
		#: Which of a member's own functions have a copy taking its offset.
		self._measures: dict[str, list[str]] = {}
		#: Structs whose `required` is being rendered, for the same reason
		#: `_in_extent` exists one function over: `_frames_itself` renders
		#: `_required` to see whether it emits, `_required` asks
		#: `_variant_framing` whether each arm frames, and an arm that IS
		#: the recursion asks `_frames_itself` about the struct already in
		#: flight. The gate found it as a RecursionError on
		#: `test_recursion`'s `arm` shape (26.684).
		self._in_required: set[str] = set()
		#: Emit the second accessor family (decision 0022). The consumer's
		#: choice rather than the schema's: an embedded receiver and a desktop
		#: inspector read the same bytes and want opposite trade-offs, and a
		#: schema that picked would put a deployment decision in the file that
		#: defines the wire contract.
		self.materialize = materialize
		#: Emit the default rendering of each message beside its id (0051).
		#: The same shape of choice as `materialize`: the identity is the
		#: contract and costs a small integer, while the text needs a locale,
		#: a log format and a flash budget situ cannot choose for a target it
		#: has never seen.
		self.messages = messages
		self.structs  = {decl.name: decl for decl in schema.structs()}
		self.enums    = {decl.name: decl for decl in schema.enums()}
		self.tokens   = {decl.name: decl for decl in schema.token_sets()}
		self.markers  = {decl.name: decl for decl in schema.markers()}
		self.codecs   = {decl.name: decl for decl in schema.codecs()}

	# -- header ---------------------------------------------------------

	def header(self) -> str:
		guard = header_guard(self.prefix, self.basename, "h")
		lines = [
			*self._banner(),
			f"#ifndef {guard}",
			f"#define {guard}",
			"",
			'#include "situ.h"',
			*RUNTIME_GUARD,
			# `--linked`: what another unit emits, included rather than
			# emitted again (fuzznet, inbox 20261121T0400Z).
			*(f'#include "{stem}.h"' for stem, _ in UNITS),
			"",
			"#ifdef __cplusplus",
			'extern "C" {',
			"#endif",
		]

		from situc.codegen.c.derived import declarations
		lines.extend(declarations(self.schema, self.prefix))

		for decl in self.schema.enums():
			if not is_linked(decl.name):
				lines.extend(self._enum(decl))

		for token_set in self.schema.token_sets():
			if not is_linked(token_set.name):
				lines.extend(self._tokens(token_set))

		# Containment order, not declaration order: a sub-view accessor names
		# the nested struct's SIZE_FIXED macro and an indexed region calls its
		# element's `extent`, both of which are `static inline` and have to be
		# above the call. This trusted the solver's insertion order until the
		# first schema whose indexed element was declared after its container
		# emitted a header that did not compile -- an element is not a layout
		# dependency, so the solver had no reason to place it first.
		# And no order serves a cycle: one fixed in size by its recursion
		# being placed by `at` is named by what it holds (26.1813).
		round_again = [name for name, struct in self.resolved.structs.items()
		               if struct.layout.is_fixed_size and not is_linked(name)
		               and is_recursive(self.resolved.structs, name)]
		if round_again:
			lines.append("")
		for name in round_again:
			lines.append(self._size_fixed(self.resolved.structs[name]))
		for name in containment_order(self.resolved.structs,
		                              list(self.resolved.structs)):
			if not is_linked(name):
				lines.extend(self._struct_header(self.resolved.structs[name]))
			elif ident(self.prefix, name, "extent") not in PROVIDED:
				# What this unit needs of a linked struct and its own unit
				# does not offer: the extent, which a unit emits only where
				# it walks one. Here, under this unit's prefix, reading the
				# linked unit's member functions.
				linked = self.resolved.structs[name]
				walks = {held.path: self._arm_spans(linked, held)
				         for held in own_members(linked)}
				lines.extend(with_walks(
					[WALKS_HERE, *self._struct_extent(linked)], walks)[0])

		# Registries last: each reads the structs its cells are (0070).
		from situc.codegen.c.registry import Registry, policy_macros
		lines.extend(policy_macros(self.schema, self.prefix))
		for registry in self.schema.registries():
			lines.extend(Registry(self, registry).header())

		lines.extend([
			"",
			"#ifdef __cplusplus",
			"}",
			"#endif",
			"",
			f"#endif /* {guard} */",
		])
		# Kept for `source`, which derives a cycle's one-pass check from the
		# walks this header defines (26.1196).
		self._header_text = "\n".join(_declared_once(extractable(lines))) + "\n"
		return self._header_text

	def _banner(self) -> list[str]:
		return [
			f"/* Generated by situc {__version__} from {self.basename}.situ -- do not edit.",
			" *",
			" * The operations below are exactly the ones this schema's capability",
			" * vectors support. Where one is missing, a comment says why and what",
			" * would have to change; see the committed capability map for the full",
			" * picture.",
			" */",
			"",
		]

	def _enum(self, decl: ast.EnumDecl) -> list[str]:
		if decl.width is not None:
			return self._byte_enum(decl)

		backing = decl.backing.scalar
		assert backing is not None
		values = self.resolved.layout.env.enums[decl.name]

		lines = [
			"",
			f"/* enum {decl.name} : {decl.backing.name}"
			f" -- unknown values are {decl.effective_default.value} */",
			f"typedef enum {ident(self.prefix, decl.name)} {{",
		]
		for member in decl.members:
			lines.append(f"\t{macro(self.prefix, decl.name, member.name)}"
			             f" = {exact.enumerated(values[member.name])},")
		lines.append(f"}} {ident(self.prefix, decl.name)}_t;")
		lines.extend(self._enum_is_known(decl))
		return lines

	def _tokens(self, decl: ast.TokensDecl) -> list[str]:
		"""A token set: named spans of differing length, and a lookup (0055).

		A table of `{ bytes, len }` rather than the byte-run enum's array of
		equal-width arrays, because the lengths differ -- which is the whole
		construct. The lookup reports WHICH arm matched rather than whether
		one did: a caller that has to compare the span itself to find out is
		the caller this replaces.
		"""
		arms = self.resolved.layout.env.token_sets[decl.name]
		how  = "ignoring case" if decl.case_insensitive else "byte for byte"
		lines = [
			"",
			f"/* tokens {decl.name} -- compared {how}; unknown spellings are"
			f" {decl.effective_default.value} */",
		]
		for index, (name, run) in enumerate(arms.items()):
			lines.append(f"#define {macro(self.prefix, decl.name, name)}"
			             f" {index}u")
		lines.append(f"#define {macro(self.prefix, decl.name, 'unknown')}"
		             " 0xFFFFFFFFu")
		lines.append("")

		for name, run in arms.items():
			body = ", ".join(f"0x{byte:02X}u" for byte in run)
			lines.append(
				f"static const uint8_t {ident(self.prefix, decl.name, name)}"
				f"[{len(run)}] = {{ {body} }};")

		lines.extend([
			"",
			f"/** Which member of `{decl.name}` these bytes spell, or",
			f" * {macro(self.prefix, decl.name, 'unknown')}.",
			" *",
			" * The length is compared first, so a prefix is not a match --"
			" which is",
			" * what a `strncmp` against a literal quietly makes it.",
			" */",
			f"static inline uint32_t {ident(self.prefix, decl.name, 'which')}"
			"(const uint8_t *bytes, uint32_t len)",
			"{",
			"	static const struct { const uint8_t *run; uint32_t len; }"
			" arms[] = {",
		])
		for name, run in arms.items():
			lines.append(f"		{{ {ident(self.prefix, decl.name, name)},"
			             f" {len(run)}u }},")
		lines.extend([
			"	};",
			"	uint32_t a, i;",
			"",
			"	for (a = 0; a < sizeof arms / sizeof arms[0]; a++) {",
			"		if (arms[a].len != len) continue;",
			"		for (i = 0; i < len; i++) {",
		])
		if decl.case_insensitive:
			# Folded here rather than by `tolower`, which is locale-dependent
			# and would make a wire format's vocabulary depend on the
			# environment the reader happens to run in.
			lines.extend([
				"			uint8_t got = bytes[i];",
				"			uint8_t want = arms[a].run[i];",
				"",
				"			if (got >= 0x41u && got <= 0x5Au) got |= 0x20u;",
				"			if (want >= 0x41u && want <= 0x5Au) want |= 0x20u;",
				"			if (got != want) break;",
			])
		else:
			lines.append("			if (bytes[i] != arms[a].run[i]) break;")
		lines.extend([
			"		}",
			"		if (i == len) return (uint32_t)a;",
			"	}",
			f"	return {macro(self.prefix, decl.name, 'unknown')};",
			"}",
		])
		return lines

	def _byte_enum(self, decl: ast.EnumDecl) -> list[str]:
		"""A byte-run enum: named spans, not a C enum (0052).

		There is no integer to enumerate. `"BM"` as a number is 0x424D or
		0x4D42 depending on byte order, and a signature has none -- which is
		the whole reason the construct exists, so inventing one here to get a
		C `enum` out of it would undo it.
		"""
		arms  = self.resolved.layout.env.byte_enums[decl.name]
		width = decl.width or 0
		lines = [
			"",
			f"/* enum {decl.name} : {decl.backing.name}[{width}]"
			f" -- unknown values are {decl.effective_default.value} */",
		]
		for name, run in arms.items():
			body = ", ".join(f"0x{byte:02X}u" for byte in run)
			lines.append(
				f"static const uint8_t {ident(self.prefix, decl.name, name)}"
				f"[{width}] = {{ {body} }};")

		# An inline loop rather than `memcmp`, which would put `<string.h>`
		# in every generated header for one comparison, and rather than a
		# new runtime helper, which would be a runtime change for a
		# construct that does not need one.
		lines.extend([
			"",
			f"/** Whether {width} bytes name a member of `{decl.name}`. */",
			f"static inline int {ident(self.prefix, decl.name, 'is_known')}"
			"(const uint8_t *bytes)",
			"{",
			f"\tstatic const uint8_t *const arms[] = {{",
		])
		for name in arms:
			lines.append(f"\t\t{ident(self.prefix, decl.name, name)},")
		lines.extend([
			"\t};",
			"\tsize_t a;",
			f"\tuint32_t i;",
			"",
			f"\tfor (a = 0; a < sizeof arms / sizeof arms[0]; a++) {{",
			f"\t\tfor (i = 0; i < {width}u; i++) {{",
			"\t\t\tif (bytes[i] != arms[a][i]) break;",
			"\t\t}",
			f"\t\tif (i == {width}u) return 1;",
			"\t}",
			"\treturn 0;",
			"}",
		])
		return lines

	def _enum_is_known(self, decl: ast.EnumDecl) -> list[str]:
		"""Whether a value names a member.

		Section 8.7 makes `default = error` the default and says unknown values
		are rejected on parse. Nothing enforced that: the backends emitted the
		rule as a comment and validated nothing, so a field declared to admit
		seven protocol numbers accepted all 256.

		Emitted for both defaults, because a `pass` schema may still want to
		ask -- what changes is whether `validate` calls it.
		"""
		name = ident(self.prefix, decl.name)
		return [
			"",
			f"/* Whether a value names a member of {decl.name}"
			f" (section 8.7). */",
			f"static inline int {name}_is_known({name}_t value)",
			"{",
			"	switch (value) {",
			*[f"	case {macro(self.prefix, decl.name, member.name)}:"
			  for member in decl.members],
			"		return 1;",
			"	default:",
			"		return 0;",
			"	}",
			"}",
		]

	def _struct_header(self, struct: ResolvedStruct) -> list[str]:
		layout = struct.layout

		# A register is a bus transaction rather than bytes in a buffer, so it
		# gets an entirely different API (section 15.1). Everything before this
		# point -- the solver, the lattice, the map -- treated it as a struct,
		# which is the whole reason one lattice answers both.
		if layout.register is not None:
			from situc.codegen.c.mmio import RegisterEmitter
			return RegisterEmitter(self.resolved, self.prefix).register(struct)

		lines = ["", f"/* ---- struct {struct.name} ---- */", ""]

		if not layout.is_byte_sized:
			lines.append(f"/* {struct.name} is {layout.size_bits} bits, not a whole")
			lines.append(" * number of bytes, so no accessors are generated for it. */")
			return lines

		lines.extend(self._size_constants(struct))
		lines.extend(self._tag_constants(struct))
		lines.extend(self._view_acquisition(struct))
		lines.extend(self._recursive_prototypes(struct))
		lines.extend(self._walked_prototype(struct))

		ahead = len(lines)
		# The walk over a run in an arm goes behind its variant's accessors,
		# where the count it reads is declared and whom it places is not yet.
		# Written here, so that what is written after knows its copies, and
		# kept by `with_walks` where something calls it (26.1877).
		walks: dict[str, list[tuple[str, list[str]]]] = {}
		held: Placement | None = None
		for entry in struct.entries:
			if held is not None \
					and not entry.placement.path.startswith(held.path + "."):
				walks[held.path] = self._arm_spans(struct, held)
				lines.append(WALKS_HERE + held.path)
				held = None
			lines.extend(self._explained(struct, entry))
			if entry.placement.kind == "variant" \
					and is_own_member(struct, entry.placement):
				held = entry.placement
		if held is not None:
			walks[held.path] = self._arm_spans(struct, held)
			lines.append(WALKS_HERE + held.path)
		lines[ahead:ahead] = self._read_ahead(struct, lines[ahead:])
		lines.extend(self._walked(struct))

		# After the members, not before: it sums their `_span` functions, and
		# the C preprocessor is not a scope. Emitting it beside the size
		# constants -- where a reader would look for it -- put every call
		# ahead of its declaration.
		lines.append(WALKS_HERE)
		lines.extend(self._struct_extent(struct))
		lines.extend(self._nesting_probe(struct))
		lines.extend(self._required(struct))
		lines.extend(self._offsets(struct))
		lines.extend(self._handed_arguments(struct))
		lines.extend(self._lets(struct))
		lines.extend(self._let_setters(struct))

		# After `_offsets`, for the reason `_struct_extent` above gives and
		# from the same failure. A tag's covered span may end at a member's
		# offset function -- `payload[remaining]` puts
		# `situ_tcp_header_payload_offset` in the expression -- and the tag
		# is declared where the schema writes it, which for TCP's checksum
		# is eighty lines before the payload it reaches. Emitted beside the
		# member, every such call was ahead of its declaration.
		#
		# It never fired while a covered span ended at a *field*: UDP's
		# payload is `length - 8`, so its end is arithmetic on a value and
		# needs no offset function. TCP's is `remaining`, which does.
		for entry in struct.entries:
			tag = entry.placement
			if tag.kind not in ("tag", "checksum"):
				continue
			# Both guards the tag branch applied before this moved out of it.
			# A tag whose offset nothing can resolve -- something before it
			# has no computable extent -- gets no offset function, so a
			# covered span calling one would name a function nobody emitted.
			# The branch expressed that as an early return, and moving the
			# call out of a branch is moving it out of the branch's
			# conditions.
			if tag.offset_bits is None \
					and self._offset_blocker(struct, tag) is not None:
				continue
			# A tag inside a run's elements (`items[].crc`) is each
			# element's, and the element struct emits its support over the
			# element's view; the parent has no one tag to answer for. A
			# counted run was kept out by the guard above only because its
			# elements' offsets were unresolved; a `[remaining]` run of
			# PNG chunks was not, and `png_file` emitted a covered span and
			# a check for a `chunks_view` nothing defines (26.1124).
			if "[]" in tag.path:
				continue
			lines.extend(self._tag_support(struct, entry))

		lines.extend(self._shifting_setters(struct))
		lines.extend(self._covered_setters(struct))
		lines.extend(self._invariants(struct))
		lines.extend(self._validate_decl(struct))
		lines.extend(self._region_checks(struct))
		lines.extend(self._messages_decl(struct))
		kept, uncalled = with_walks(lines, walks)
		self._uncalled.update(uncalled)
		return kept

	def _read_ahead(self, struct: ResolvedStruct,
			emitted: list[str]) -> list[str]:
		"""Prototypes for the getters a stated region reads before they are
		defined: gzip's `isize`, behind the stream it is the size of
		(26.1532). Copied from the definition, so the two cannot differ."""
		lines: list[str] = []
		seen = False
		for placement in struct.layout.placements:
			if seen and placement.scalar is not None:
				name = ident(self.prefix, struct.name,
				             c_name(self._local(struct, placement)), "get") + "("
				first = next((line for line in emitted if name in line), "")
				named = next((line for line in emitted if name in line
				              and line.startswith("static inline ")), "")
				if named and first != named:
					lines.append(f"{named};")
			seen = seen or traverse.stated_region(placement) is not None
		return (["", "/* Read by a region's decode before they are defined. */",
		         *lines] if lines else [])

	# -- invariants (open question 3) -----------------------------------

	def _invariants(self, struct: ResolvedStruct,
			apart: str | None = None) -> list[str]:
		"""A derived field, and the one thing allowed to write it.

		The lattice has already refused the plain setter -- `mutate` is
		Immutable and the header says why. What is missing without this is any
		way to make the invariant true again, which would leave a schema that
		can state a relationship and never satisfy it.

		Recompute takes the message rather than the view, as every covered
		write does: it clears a dirty bit, and the bit lives on the message.

		One that counts by walking a run calls the walk `check` makes, which
		stands beside `check`: `apart`, a linkage, asks for the definitions
		of those alone, and the header declares them (26.2128).
		"""
		held = derived_by(self.schema, struct)
		if not held:
			return []

		lines: list[str] = []

		for decl in held:
			field = decl.derived.partition(".")[2]
			entry = next((e for e in struct.entries
			              if e.placement.path == f"{struct.name}.{field}"), None)
			if entry is None or entry.placement.scalar is None:
				continue

			# A field the data places is stored where its setter would store
			# it, behind the same question of whether the frame reaches it
			# (26.2126). What no setter reaches gets 16.1's answer for what a
			# build cannot do, as a right side it cannot evaluate does.
			fits = self._fits(struct, entry.placement,
			                  self._scalar_bytes(entry.placement.scalar))
			why = never_stored(entry.placement) or (
				"sits where no setter reaches it"
				if entry.placement.offset_bits is None and fits is None
				else None)
			if why is not None:
				lines += [] if apart is not None else ([
					"",
					f"/* No {field} recompute: `{field}` {why}.",
					" * The refusal to write it directly still stands. */",
				])
				continue

			right, asked = traverse.derived_from(
				self.schema, self.resolved.structs, struct, decl)
			walked = self._shared_walks(struct, asked, set())
			value = invariant_expression(
				struct, right, self,
				lambda: self._size_term(struct, struct.name),
				self._same_reads(struct, asked))
			if value is None:
				lines += [] if apart is not None else ([
					"",
					f"/* No {field} recompute: this build cannot evaluate",
					f" * `{unparse_expr(decl.expr)}` at run time. The refusal to",
					" * write the field directly still stands, so the invariant",
					" * cannot be broken -- only left unsatisfiable here. */",
				])
				continue

			local  = c_name(self._local(struct, entry.placement))
			scalar = entry.placement.scalar
			bit    = self._invariant_bit(struct, field)
			most   = most_it_holds(struct, decl, entry.placement)

			called = (f"void {ident(self.prefix, struct.name, local, 'recompute')}"
			          "(situ_msg_t *msg, situ_view_t view)")
			stored = [
				"{",
				*walked,
				*([f"	const uint64_t situ_value = {value};",
				   "",
				   "	/* More than the field can say: it stays as it was, and"
				   " stale. */",
				   f"	if (situ_value > {most}u) {{",
				   "		return;",
				   "	}"] if most is not None else []),
				*([f"	if (!({fits})) {{", "		return;", "	}"]
				  if fits is not None else []),
				f"	{self._store_statement(scalar, entry.placement, self._value_base(struct, entry.placement), 'situ_value' if most is not None else f'({value})', offset=self._value_offset(entry.placement))}",
				f"	situ_msg_clear_dirty(msg, {bit});",
				"}",
			]
			walks = any(isinstance(one, (traverse.RunRule, traverse.ArmRead))
			            for one in asked.values())
			if apart is not None:
				lines += [apart + called, *stored, ""] if walks else []
				continue
			inline = "static inline " if not walks \
				or self._imported(struct.name) else ""
			lines.extend([
				"",
				f"/* {decl.derived} == {unparse_expr(decl.expr)}",
				" *",
				f" * Writing anything the right side reads sets {bit}, and the",
				" * message refuses to be transmittable until this recomputes",
				" * (section 14.2, the same machinery a tag uses). */",
				*([f"{inline}{called};"] if walks else
				  [inline + called, *stored]),
				"",
				f"static inline int {ident(self.prefix, struct.name, local, 'is_stale')}"
				f"(const situ_msg_t *msg)",
				"{",
				f"	return (msg->dirty & {bit}) != 0u;",
				"}",
			])

		return lines

	def _invariant_bit(self, struct: ResolvedStruct, field: str) -> str:
		return macro(self.prefix, struct.name, field, "STALE")

	# -- invariant.Terms, in C ------------------------------------------
	#
	# Which expressions are evaluable is the language's answer and lives in
	# `situc.invariant`. These four are this backend's answer to how to spell
	# the ones that are.

	def literal(self, value: int) -> str:
		return f"{value}u"

	def binary(self, op: str, left: str, right: str) -> str:
		return f"({left} {op} {right})"

	def offset(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		return (f"{placement.offset_bytes}u" if placement.offset_bits is not None
		        else None)

	def size(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		if placement.is_fixed_size:
			return f"{placement.size_bits // BITS_PER_BYTE}u"
		return (self._length_expression(struct, placement)
		        if self._has_length(struct, placement) else None)

	def count(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		# `_count_expression` says 0 where nothing counts, as a variant or
		# words in the bytes left, and it was stored (26.2128).
		if placement.array_count is None and placement.index_table is None \
				and placement.size_expr is None \
				and traverse.driver_of(self.resolved, struct, placement) is None:
			return None
		return self._count_expression(struct, placement)

	def value(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		"""What a sibling holds, for a bound that names one.

		One reaching an array has no single value to compare against. A
		varint has, whose `_value` is zero where it is cut (26.1860), and a
		nested struct's field is read as a length reads it (26.1864).
		"""
		if not traverse.holds_one_number(placement):
			return None
		if traverse.bounds_from_inside(struct, placement):
			return "(int64_t)" + self._over_fields(
				struct, local_name(struct, placement), "view")
		if not is_own_member(struct, placement):
			return None
		# A parameter is the caller's argument (0050), not a member the
		# view holds bytes for: reading it through the getter named an
		# accessor no backend emits (26.798).
		if placement.parameter:
			return f"(int64_t){self._argument_name(placement)}"
		# A late one's getter asks the version, which the member it bounds
		# has answered (26.1860).
		if placement.since:
			return "(int64_t)" + self._over_fields(
				struct, local_name(struct, placement), "view")
		getter = ident(self.prefix, struct.name, local_name(struct, placement),
		               "get" if placement.varint is None else "value")
		return f"(int64_t){getter}(view{self._member_args(struct, placement)})"

	def element_value(self, struct: ResolvedStruct, run: Placement,
			index: int, member: Placement) -> str | None:
		"""A bound reading one element of a run -- `[max = n[0].f]`.

		The run's start is an expression and the rest is a constant, so the
		dynamic half goes into the pointer and the fixed half into the
		subscript `_raw_load` already applies. `element_target` has refused
		a variable stride and a bit-packed member, so there is nothing to
		walk.
		"""
		if run.element_bits is None or member.scalar is None:
			return None
		if member.offset_bits is None:
			return None
		base = self._base_expression(struct, run)
		fixed = index * (run.element_bits // 8) + member.offset_bits // 8
		read = self._load_expression(member.scalar, member,
		                             f"(situ_base(view) + ({base}))", fixed)
		return f"(int64_t){read}"

	def bound_literal(self, value: int) -> str:
		"""Plain, because a bound is compared against a widened value."""
		return str(value)


	# -- the cryptographic model (section 14) ---------------------------

	def _tags(self, struct: ResolvedStruct) -> list[Placement]:
		return [entry.placement for entry in struct.entries
		        if entry.placement.kind in ("tag", "checksum")]

	def _tag_bit(self, struct: ResolvedStruct, label: str) -> str:
		"""The macro naming the bit a `covered_by` entry stands for.

		`label` is what `covered_by` holds, which for an invariant is a phrase
		rather than an identifier. Pasting it straight into a macro name gave
		`SITU_S_INVARIANT TOTAL_DIRTY` -- a space inside an identifier, in a
		header offered to a C compiler.
		"""
		held = obligation(self.schema, struct, label)
		if held is None:
			return macro(self.prefix, struct.name, label, "DIRTY")
		return macro(self.prefix, struct.name, held.local, held.suffix)

	def _tag_bits(self, struct: ResolvedStruct, placement: Placement) -> str:
		"""The bits a write of this field sets, or nothing (26.2127)."""
		return " | ".join(
			macro(self.prefix, holder.name, held.local, held.suffix)
			for holder, held in traverse.obligations_of(
				self.schema, self.resolved.structs, struct, placement))

	def _tag_constants(self, struct: ResolvedStruct) -> list[str]:
		"""One bit per obligation, plus the mask of all of them.

		The bits are what a covered setter ORs into the message. Ordered as
		`traverse.obligations` orders them -- tags as declared, then invariants
		-- so the numbering is stable across a rebuild and a caller may store
		one.

		All of them are defined here, before any accessor, because the C
		preprocessor is not a scope: a covered setter that ORs a bit defined
		two hundred lines below it does not compile. The invariant bits used to
		be defined beside their recompute, which is where a reader would look
		for them and where the compiler would not.
		"""
		held = obligations(self.schema, struct)
		if not held:
			return []

		lines = ["/* Dirty bits (sections 14.2 and 16.1). A covered write sets one;",
		         " * the message refuses to be transmittable until it is cleared.",
		         " * A tag goes DIRTY, a derived field goes STALE: the same bit,",
		         " * and two different things to say about it. */"]

		for one in held:
			lines.append(
				f"#define {macro(self.prefix, struct.name, one.local, one.suffix)} "
				f"{hex(1 << one.bit)}u")

		mask = (1 << len(held)) - 1
		lines.append(f"#define {macro(self.prefix, struct.name, 'DIRTY_MASK')} "
		             f"{hex(mask)}u")
		lines.append("")
		return lines

	def _before_tag_support(self, struct: ResolvedStruct,
			placement: Placement, local: str) -> list[str]:
		"""`covers(before)`: every byte of the message ahead of the tag
		(26.1050), PCI VPD's RV being the case.

		The span is the MESSAGE's, so `covered` answers from its start and
		reaches it through the view's owner, as a located member does; a
		view acquired without a message has none to sum, and is BOUNDS.
		Where the tag is a nested struct's and no plain view reaches that
		struct, only the holder's dirty bit is here -- the helpers are the
		declaring struct's."""
		bit = self._tag_bit(struct, self._local(struct, placement))
		dirty = [
			f"static inline int "
			f"{ident(self.prefix, struct.name, local, 'is_dirty')}"
			"(const situ_msg_t *msg)",
			"{",
			f"\treturn (msg->dirty & {bit}) != 0u;",
			"}",
			f"static inline void "
			f"{ident(self.prefix, struct.name, local, 'finalize')}(situ_msg_t *msg)",
			"{",
			f"\tsitu_msg_clear_dirty(msg, {bit});",
			"}",
		]
		if len(placement.path.split(".")) > 2:
			return [f"/* `{placement.name}` covers bytes of the message;"
			        " its span and sum are",
			        " * asked of the struct that declares it. */", *dirty]
		where = self._base_expression(struct, placement)
		wide  = ((placement.size_bits or 0) + BITS_PER_BYTE - 1) \
			// BITS_PER_BYTE
		if placement.tag_after or placement.tag_message:
			lines = self._message_span_covered(struct, placement, local,
			                                   where, wide) + dirty
			if placement.tag_message:
				lines += self._self_as_hole(struct, placement)
			if placement.tag_codec is not None \
					and placement.tag_codec not in self._underivable_codecs() \
					and not (placement.size_bits or 0) % BITS_PER_BYTE:
				lines += self._checksum_codec(struct, placement, local)
			return lines
		lines = [
			f"/* `{placement.name}` covers every byte of the MESSAGE ahead of"
			" it, so",
			" * `offset` is 0 and `len` is where the tag sits in the message"
			" (26.1050). */",
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, local, 'covered')}"
			"(situ_view_t view, uint32_t *offset, uint32_t *len)",
			"{",
			"\tif (view.owner == NULL) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			# The tag's own bytes inside the frame (26.1062). Every offset
			# ahead of it is taken from lengths the frame clamps, so a
			# declared length that overruns puts the tag at the frame's
			# end -- and the span, read off it, would be summed over bytes
			# the message does not say are there.
			f"\tif (!situ_in_bounds(view, {where}, {wide}u)) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"\t*offset = 0u;",
			f"\t*len    = (uint32_t)(situ_base(view) - view.owner->base)"
			f" + {where};",
			"\treturn SITU_OK;",
			"}",
			*dirty,
		]
		if placement.tag_codec is not None \
				and placement.tag_codec not in self._underivable_codecs() \
				and not (placement.size_bits or 0) % BITS_PER_BYTE:
			lines += self._checksum_codec(struct, placement, local)
		return lines

	def _message_span_covered(self, struct: ResolvedStruct,
			placement: Placement, local: str, where: str, wide: int
			) -> list[str]:
		"""`covers(after)` and `covers(message)`, `before`'s twins
		(26.1117): the span is the message's, reached through the view's
		owner. `after` runs from the end of this struct -- which has a fixed
		size, as `layout` requires of it -- to the message's end;
		`message` is all of it, the tag's own bytes included."""
		name = ident(self.prefix, struct.name, local, "covered")
		head = [
			f"static inline situ_err_t {name}"
			"(situ_view_t view, uint32_t *offset, uint32_t *len)",
			"{",
			"\tif (view.owner == NULL) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
		]
		if placement.tag_after:
			size = macro(self.prefix, struct.name, "SIZE_FIXED")
			return [
				f"/* `{placement.name}` covers every byte of the MESSAGE after"
				" this struct, so",
				" * `offset` is where this struct ends in the message (26.1117). */",
				*head,
				"\tconst uint32_t lo = (uint32_t)(situ_base(view)"
				f" - view.owner->base) + {size};",
				"",
				"\tif (lo > view.owner->size) {",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				"\t*offset = lo;",
				"\t*len    = view.owner->size - lo;",
				"\treturn SITU_OK;",
				"}",
			]
		return [
			f"/* `{placement.name}` covers every byte of the MESSAGE, its own"
			" read as",
			" * its `self_as` (26.1117). */",
			*head,
			f"\tif (!situ_in_bounds(view, {where}, {wide}u)) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"\t*offset = 0u;",
			"\t*len    = view.owner->size;",
			"\treturn SITU_OK;",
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
			split = let_split(decl, let, struct,
			                  self._invalidating.get(struct.name, set()))
			if split is None:
				continue
			scalar = let.type_ref.scalar
			assert scalar is not None
			mask = 0
			for _, shift, bits in split:
				mask |= ((1 << bits) - 1) << shift
			names = ", ".join(name for name, _, _ in split)
			ctype = f"uint{scalar.bits}_t"
			lines += [
				"",
				f"/* {struct.name}.{let.name}: split back into {names}"
				" (26.1061). */",
				f"static inline situ_err_t "
				f"{ident(self.prefix, struct.name, c_name(let.name), 'set')}"
				f"(situ_view_t view, {ctype} value)",
				"{",
				f"\tif (((uint64_t)value & ~UINT64_C({mask:#x})) != 0u) {{",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
			]
			stores: list[str] = []
			for name, shift, bits in split:
				width = next(w for w in (8, 16, 32, 64) if w >= bits)
				found = self.resolved.find(f"{struct.name}.{name}")
				# The field's setter takes its tail before the value: in a
				# marked struct, the order argument (26.1348).
				args = (self._member_args(struct, found.placement)
				        if found is not None else "")
				stores.append(
					f"\t{ident(self.prefix, struct.name, c_name(name), 'set')}"
					f"(view{args}, (uint{width}_t)(((uint64_t)value >> {shift}u)"
					f" & UINT64_C({(1 << bits) - 1:#x})));")
			tail = self._argument_tail_in(struct, *stores)
			if tail:
				at = max(index for index, line in enumerate(lines)
				         if line.startswith("static inline situ_err_t "))
				lines[at] = lines[at].replace(
					"(situ_view_t view,", f"(situ_view_t view{tail},")
			lines += [*stores, "\treturn SITU_OK;", "}"]
		return lines

	def _lets(self, struct: ResolvedStruct) -> list[str]:
		"""A getter per named value the struct's fields assemble (26.1056).

		Modulo 2^64, each read widened first -- `data_offset_high << 32` on
		a promoted `u16` is undefined -- and `/`, `%` by zero and a shift by
		64 or more are 0, which `traverse.LetSpelling` sets for all four."""
		decl = next((one for one in self.schema.structs()
		             if one.name == struct.name), None)
		if decl is None or not decl.lets:
			return []
		fields = {getattr(member, "name", None): member
		          for member in decl.members}
		texts: list[str] = []		# text numbers a let reads (26.1079)

		def read(name: str) -> str:
			# A nested struct's number or a varint, as a size reads it.
			if name in struct.layout.let_elements:
				got = self._over_fields(struct, name, "view")
				return (f"(uint64_t)(int64_t){got}"
				        if traverse.reads_signed(struct, name)
				        else f"(uint64_t){got}")
			held = fields[name]
			assert isinstance(held, ast.Field) \
				and held.type_ref.scalar is not None
			signed = held.type_ref.scalar.signed
			if held.parameter:
				# The argument itself; `plumb` gives the getter it (26.1545).
				given = traverse.argument_name(
					traverse.argument_named(struct, name))
				return (f"(uint64_t)(int64_t){given}" if signed
				        else f"(uint64_t){given}")
			if held.radix is not None:
				# Its value where the getter has one, and 0 where it has
				# not, which is every reader's `ok=0 value=0`. Not
				# `_value`, which parses to the 64-bit ceiling rather than
				# the member's own.
				if name not in texts:
					texts.append(name)
				got = (f"{ident(self.prefix, struct.name, c_name(name), 'let')}"
				       f"(view{handed(name)})")
				return got
			# The member's own tail: a field read in the order an argument
			# states takes the argument, and `raw_get(view)` against
			# `raw_get(view, arg_order)` was ELF's `version_index` (26.1348).
			got = (f"{ident(self.prefix, struct.name, c_name(name), 'get')}"
			       f"(view{handed(name)})")
			return (f"(uint64_t)(int64_t){got}" if signed
			        else f"(uint64_t){got}")

		def handed(name: str) -> str:
			found = self.resolved.find(f"{struct.name}.{name}")
			return (self._member_args(struct, found.placement)
			        if found is not None else "")

		held_tokens = let_tokens(self.schema, decl)

		def token(name: str, index: int) -> str:
			set_name = held_tokens[name][0]
			local = c_name(name)
			ptr  = ident(self.prefix, struct.name, local, "ptr")
			member = self.resolved.find(f"{struct.name}.{name}")
			count = (member.placement.array_count
			         if member is not None else None)
			wide = (f"{count}u" if count is not None
			        else f"{ident(self.prefix, struct.name, local, 'len')}(view)")
			return (f"(uint64_t)({ident(self.prefix, set_name, 'which')}"
			        f"({ptr}(view), {wide}) == {index}u)")

		def binary(op: str, left: str, right: str) -> str:
			if op in ("/", "%"):
				return (f"({right} == 0u ? (uint64_t)0u"
				        f" : (uint64_t)({left} {op} {right}))")
			if op in ("<<", ">>"):
				# A literal shift below 64 needs no guard.
				held = re.fullmatch(r"UINT64_C\((\d+)\)", right)
				if held is not None and int(held.group(1)) < 64:
					return f"(uint64_t)({left} {op} {held.group(1)}u)"
				return (f"({right} >= 64u ? (uint64_t)0u"
				        f" : (uint64_t)({left} {op} {right}))")
			return f"(uint64_t)({left} {op} {right})"

		def compare(op: str, left: str, right: str) -> str:
			return f"(uint64_t)({left} {op} {right})"

		spell = LetSpelling(
			read = read,
			literal = lambda value: f"UINT64_C({value})",
			binary = binary,
			negate = lambda inner: f"(uint64_t)(0u - {inner})",
			invert = lambda inner: f"(uint64_t)~{inner}",
			compare = compare,
			compare_signed = lambda op, left, right:
				f"(uint64_t)((int64_t){left} {op} (int64_t){right})",
			token = token,
			lookup = lambda index, values: "(uint64_t)" + c_spelling(
				ast.LOOKUP, [f"(int64_t){index}", *map(str, values)]),
			element = lambda source, index:
				f"(uint64_t){self._element(struct, source, index, 'view')[0]}")
		consts = dict(self.resolved.layout.env.consts)
		orderable = let_ranges(struct, decl)
		bodies = [(let, let_source(let.expr, spell, consts, held_tokens,
		                           orderable))
		          for let in read_lets(self.resolved.structs, struct, decl)]
		lines: list[str] = []
		for name in texts:
			held = fields[name]
			assert isinstance(held, ast.Field) \
				and held.type_ref.scalar is not None	# `read` asserted it
			digits = held.type_ref.scalar
			ctype = f"{'int' if digits.signed else 'uint'}{digits.bits}_t"
			widen = "(uint64_t)(int64_t)" if digits.signed else "(uint64_t)"
			args = handed(name)
			lines += [
				"",
				f"/* {struct.name}.{name} as a named value reads it: its value,",
				" * or 0 where its digits are not one of its type (26.1079). */",
				f"static inline uint64_t "
				f"{ident(self.prefix, struct.name, c_name(name), 'let')}"
				f"(situ_view_t view{self._argument_tail_in(struct, args)})",
				"{",
				f"\t{ctype} value = 0;",
				"",
				f"\treturn {ident(self.prefix, struct.name, c_name(name), 'get')}"
				f"(view{args}, &value) == SITU_OK ? {widen}value : UINT64_C(0);",
				"}",
			]
		for let, body in bodies:
			scalar = let.type_ref.scalar
			assert scalar is not None
			ctype = f"{'int' if scalar.signed else 'uint'}{scalar.bits}_t"
			lines += [
				"",
				f"/* {struct.name}.{let.name}: a value its fields assemble,",
				f" *   {expr_to_source(let.shown)}",
				" * computed modulo 2^64 and held to its width (26.1056). */",
				f"static inline {ctype} "
				f"{ident(self.prefix, struct.name, c_name(let.name), 'get')}"
				f"(situ_view_t view{self._argument_tail_in(struct, body)})",
				"{",
				# A value reading no field -- a constant mask, as gettext's
				# is -- leaves the view unread, which `-Werror` refuses
				# (26.1330).
				*([] if re.search(r"\bview\b", body) else ["\t(void)view;"]),
				f"\treturn ({ctype}){body};",
				"}",
			]
		return lines

	def _nested_tag(self, struct: ResolvedStruct, placement: Placement
			) -> tuple[list[tuple[str, str, str]], ResolvedStruct, Placement] | None:
		"""The plain nested members leading to the struct that owns this tag,
		that struct, and the tag as it sees it -- or None for a tag that is
		this struct's own, or one no single view reaches."""
		found = self._nested_way(struct, placement,
		                         placement.offset_bits is None)
		return None if found is None else found[:3]

	def _nested_way(self, struct: ResolvedStruct, placement: Placement,
			handing: bool
			) -> tuple[list[tuple[str, str, str]], ResolvedStruct, Placement,
			           str] | None:
		"""`_nested_tag` of any member, and what its struct was handed;
		`handing` says a struct that takes arguments may be on the way."""
		parts = placement.path.split(".")[1:]
		if len(parts) < 2:
			return None
		steps: list[tuple[str, str, str]] = []
		handed = ""
		values: dict[str, str] = {}
		owner = struct
		ahead = parts[:-1]
		# A struct with arguments is asked through its own view, which holds
		# them; here the tag is this struct's while its place is a constant,
		# and one that moves had a span naming offsets nobody emits (26.1539).
		while ahead:
			step = ahead.pop(0)
			held = next((entry.placement for entry in owner.entries
			             if entry.placement.path == f"{owner.name}.{step}"),
			            None)
			# An arm is one step with its variant, and its view asks whether
			# it is the one selected. As this struct's own, the tag covered no
			# bytes and `compute` summed them (26.1418).
			if held is not None and held.kind == "variant" and ahead:
				step = f"{step}.{ahead.pop(0)}"
				held = next((member for _arm, member in arm_members(owner, held)
				             if member is not None
				             and member.path == f"{owner.name}.{step}"), None)
			inner = self.resolved.structs.get(
				(held.type_name or "") if held is not None else "")
			if held is None or inner is None or held.array_count is not None \
					or held.located is not None \
					or self._child_args(owner, held) and not handing:
				return None
			# A view whose own place and size ask no argument takes none.
			steps.append((owner.name, step,
			              handed if self._member_reads_arguments(owner, held)
			              else ""))
			# What the next step's view is asked with, read in this one's.
			if steps[1:] and any(re.search(r"\bremaining\b", source)
			                     for _, source in held.arguments or ()):
				return None
			own   = values
			given = dict(held.arguments or ())
			values = {}
			for one in self._arguments(inner) if given else ():
				value = self._handed_value(
					owner, one, given[one.name],
					f"held{len(steps) - 2}" if steps[1:] else "view", held)
				# An argument of this one's own is what it was handed.
				for name, spelled in own.items():
					value = re.sub(rf"\b{name}\b", lambda _: spelled, value)
				values[self._argument_name(one)] = value
			handed = "".join(f", {value}" for value in values.values())
			owner = inner
		tag = next((entry.placement for entry in owner.entries
		            if entry.placement.path == f"{owner.name}.{parts[-1]}"),
		           None)
		if tag is None or self._argument_args(owner) and not handing:
			return None
		return steps, owner, tag, handed

	def _nested_tag_support(self, struct: ResolvedStruct, placement: Placement,
			local: str, steps: list[tuple[str, str, str]],
			owner: ResolvedStruct,
			tag: Placement) -> list[str]:
		"""`covered`, `compute` and `check` for a nested struct's tag, each
		the nested struct's own over the nested view, plus this struct's
		dirty bit. Emitted only where the nested struct emits them."""
		inner_local = c_name(self._local(owner, tag))
		reach = ["\tsitu_err_t e;"]
		held  = "view"
		for depth, (holder, step, handed) in enumerate(steps):
			reach += [f"\tsitu_view_t held{depth};",
			          f"\te = {ident(self.prefix, holder, c_name(step), 'view')}"
			          f"({held}, &held{depth}{handed});",
			          "\tif (e != SITU_OK) {",
			          "\t\treturn e;",
			          "\t}"]
			held = f"held{depth}"
		plain = (tag.tag_prefix is None
		         and not self._argument_args(owner)
		         and not self._covered_tail(owner, tag)
		         and covered_bit_span(owner, tag) is None
		         and self._covered_spans(owner, tag) is not None)
		bit = self._tag_bit(struct, self._local(struct, placement))
		lines: list[str] = []
		if plain:
			lines += [
				f"static inline situ_err_t "
				f"{ident(self.prefix, struct.name, local, 'covered')}"
				"(situ_view_t view, uint32_t *offset, uint32_t *len)",
				"{",
				*reach,
				f"\te = {ident(self.prefix, owner.name, inner_local, 'covered')}"
				f"({held}, offset, len);",
				"\tif (e != SITU_OK) {",
				"\t\treturn e;",
				"\t}",
				# A `covers(before)` span is the message's already (26.1050).
				*([] if tag.tag_before else
				  [f"\t*offset += (uint32_t)(situ_base({held}) - situ_base(view));"]),
				"\treturn SITU_OK;",
				"}",
			]
		else:
			lines += [f"/* No covered-span accessor for `{placement.name}`"
			          " here: ask the nested struct's own. */"]
		lines += [
			f"static inline int "
			f"{ident(self.prefix, struct.name, local, 'is_dirty')}"
			"(const situ_msg_t *msg)",
			"{",
			f"\treturn (msg->dirty & {bit}) != 0u;",
			"}",
			f"static inline void "
			f"{ident(self.prefix, struct.name, local, 'finalize')}(situ_msg_t *msg)",
			"{",
			f"\tsitu_msg_clear_dirty(msg, {bit});",
			"}",
		]
		sums = (plain and tag.tag_codec is not None
		        and tag.tag_codec not in self._underivable_codecs()
		        and not ((tag.size_bits or 0) % BITS_PER_BYTE
		                 and tag.offset_bits is None))
		if sums:
			lines += [
				"",
				f"/** {tag.tag_codec} over `{placement.name}`'s coverage, as"
				f" {ident(self.prefix, owner.name, inner_local, 'compute')}()"
				" computes it. */",
				f"static inline situ_err_t "
				f"{ident(self.prefix, struct.name, local, 'compute')}"
				"(situ_view_t view, uint32_t *out)",
				"{",
				*reach,
				f"\treturn {ident(self.prefix, owner.name, inner_local, 'compute')}"
				f"({held}, out);",
				"}",
				"",
				f"/** Whether `{placement.name}` matches its bytes, as"
				f" {ident(self.prefix, owner.name, inner_local, 'check')}()"
				" says. */",
				f"static inline situ_err_t "
				f"{ident(self.prefix, struct.name, local, 'check')}"
				"(situ_view_t view)",
				"{",
				*reach,
				f"\treturn {ident(self.prefix, owner.name, inner_local, 'check')}"
				f"({held});",
				"}",
			]
		return lines

	def _tag_support(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		"""What a tag needs beyond its bytes: its coverage, and finalize.

		The algorithm is the caller's -- a signature says what a transform does,
		never how (section 13.1) -- so what the compiler contributes is the one
		thing only it knows: which bytes are covered, and whether they are
		currently stale.
		"""
		placement = entry.placement
		local     = c_name(self._local(struct, placement))
		name      = placement.name
		covers    = ", ".join(f"`{region}`" for region in placement.tag_covers) \
			or ("what is before it" if placement.tag_before else
			    "what is after this struct" if placement.tag_after else
			    "the whole message" if placement.tag_message else "nothing")
		spans     = self._covered_spans(struct, placement)

		lines = [
			f"/* {name} covers {covers}.",
			" *",
			" * The span below is what the algorithm runs over. Write the result",
			f" * through {ident(self.prefix, struct.name, local, 'ptr')}() and then",
			f" * call {ident(self.prefix, struct.name, local, 'finalize')}(), which",
			" * clears the dirty bit. Until then the message is not transmittable. */",
		]

		# A tag of a NESTED struct is that struct's, and so are its span and
		# its sum: answered over the nested view rather than re-derived here.
		# Derived here, the span was asked in this struct's terms, where the
		# region it covers is no member -- FS2's `gph_chain` handed out
		# `section.crc`'s coverage as bytes 0 to 0, and `check` called a
		# `_section_crc_offset` nothing emits, so the header did not
		# compile once the CRC sat behind a variable-length payload.
		nested = self._nested_tag(struct, placement)
		if nested is not None:
			return [*lines, *self._nested_tag_support(struct, placement,
			                                          local, *nested)]
		if placement.tag_before or placement.tag_after \
				or placement.tag_message:
			return [*lines, *self._before_tag_support(struct, placement, local)]

		# A prefix the message does not contain (14.2a). Situ knows its layout
		# and its size and cannot know its contents, so it says both and stops
		# there -- which is 14.1's division of labour, not a new one.
		if placement.tag_prefix is not None:
			lines.extend(self._tag_prefix(struct, placement, local))

		bitspan = covered_bit_span(struct, placement)
		if spans is None and bitspan is not None:
			# A span that is not whole bytes, which is USB's token: eleven
			# bits, so a byte range cannot say it and `covered_run` refuses
			# rather than truncating (26.367). The algorithm runs over bits
			# here and the codec has an entry point that counts them
			# (26.373).
			at, extent = bitspan
			lines.extend([
				f"static inline situ_err_t "
				f"{ident(self.prefix, struct.name, local, 'covered_bits')}"
				"(situ_view_t view, uint32_t *offset, uint32_t *len)",
				"{",
				f"\tconst uint32_t start = {at}u;",
				f"\tconst uint32_t bits  = {extent}u;",
				"",
				f"\tif (!situ_in_bounds(view, start / 8u,"
				f" ({at % BITS_PER_BYTE} + bits + 7u) / 8u)) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				"",
				"\t*offset = start;",
				"\t*len    = bits;",
				"\treturn SITU_OK;",
				"}",
			])
		elif spans is None:
			lines.extend([
				f"/* No covered-span accessor for `{name}`:",
				f" * {covered_run_refusal(struct, placement)},",
				" * so there is no single range to hand out. */",
			])
		else:
			first, last = spans
			# THE SPANS CAN NAME THE CALLER'S ARGUMENT AND THIS SIGNATURE
			# WAS A FIXED STRING. A coverage that ends at a member the
			# argument sizes renders `situ_s_sig_offset(view, arg_blk)` into
			# `end`, and the function declaring no `arg_blk` does not
			# compile -- C alone, the other three taking the same schema.
			# Asked of the span text through `_covered_tail`, which
			# `compute` asks too, so the definition and the call cannot
			# disagree (26.708).
			lines.extend([
				f"static inline situ_err_t "
				f"{ident(self.prefix, struct.name, local, 'covered')}"
				f"(situ_view_t view, uint32_t *offset, uint32_t *len"
				f"{self._covered_tail(struct, placement)})",
				"{",
				*self._covered_fits(struct, placement),
				f"\tuint32_t start = {first};",
				f"\tuint32_t end   = {last};",
				"",
				"\tif (end < start || !situ_in_bounds(view, start, end - start)) {",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				"",
				"\t*offset = start;",
				"\t*len    = end - start;",
				"\treturn SITU_OK;",
				"}",
			])

		lines.extend(self._self_as_hole(struct, placement))

		lines.extend([
			f"static inline int "
			f"{ident(self.prefix, struct.name, local, 'is_dirty')}"
			"(const situ_msg_t *msg)",
			"{",
			f"\treturn (msg->dirty & "
			f"{self._tag_bit(struct, self._local(struct, placement))}) != 0u;",
			"}",
			f"static inline void "
			f"{ident(self.prefix, struct.name, local, 'finalize')}(situ_msg_t *msg)",
			"{",
			f"\tsitu_msg_clear_dirty(msg, "
			f"{self._tag_bit(struct, self._local(struct, placement))});",
			"}",
		])
		# `compute` and `check` read the span through `_covered`, so neither
		# can be emitted where that helper was not. All four backends
		# emitted them anyway, and the result is a call to something nothing
		# defines: C and C++ do not compile, Rust does not compile, and
		# Python raises `AttributeError` the first time a caller asks
		# (26.367).
		if spans is None and bitspan is None:
			lines.extend([
				f"/* No {placement.tag_codec} helpers for `{name}`: they run",
				" * over the covered span, and this one has no single range. */",
			] if placement.tag_codec is not None else [])
		elif bitspan is not None and (_self_as(placement.attrs) is not None
				or placement.tag_prefix is not None):
			# `[self_as]` punches a hole in the span and `prefix(...)` puts
			# bytes ahead of it, and both are byte machinery: the codec's
			# bit entry point takes neither. No schema asks for both, and
			# saying so is better than summing the wrong thing (26.374).
			lines.extend([
				f"/* No {placement.tag_codec} helpers for `{name}`: its span",
				" * is bit-valued and it carries a hole or a prefix, which"
				" are",
				" * byte machinery. */",
			])
		elif placement.tag_codec in self._underivable_codecs():
			lines.extend([
				f"/* No {placement.tag_codec} helpers for `{name}`: the schema",
				" * asks for a derived implementation and that kernel is not",
				" * one situ writes, so the symbol would have no provider. */",
			])
		elif (placement.size_bits or 0) % BITS_PER_BYTE \
				and placement.offset_bits is None:
			# The bit load needs a static bit offset, and a checksum behind
			# a variable-length member has none. Every other shape reads.
			lines.extend([
				f"/* No {placement.tag_codec} helpers for `{name}`: the stored",
				f" * value is {placement.size_bits} bits at an offset the"
				" message decides,",
				" * and the bit load needs a static one. */",
			])
		else:
			lines.extend(self._checksum_codec(struct, placement, local))

		return lines

	def _underivable_codecs(self) -> frozenset[str]:
		"""Codecs the schema asks situ to DERIVE and that nothing will write.

		`impl crc7_mmc derived;` is the schema saying "you write it", and
		`gen-derived` declines a non-reflected code narrower than a byte --
		its loop needs the register left-aligned in the byte (0046). So the
		symbol has no provider: not this header, not `gen-derived`, and no
		`extern` binding either, because the impl did not name one. Calling
		it anyway is a link error at the far end of a build (26.368).

		An `extern` impl is the other case and stays: there the symbol is
		the caller's to supply and naming it is the whole point.
		"""
		from situc.codegen.c import derived as kernels

		derived = {impl.codec for impl in self.schema.impls()
		           if impl.kind is ast.ImplKind.DERIVED}
		return frozenset(
			decl.name for decl in self.schema.codecs()
			if decl.name in derived and decl.kernel is not None
			and kernels._for_kernel(decl, "situ") is None)

	def _sub_byte_tag_store(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Where a caller puts the result, for a checksum that is not bytes.

		A byte-string tag is written through `_ptr`: the caller runs the
		algorithm and copies the digest in. A five-bit one has no pointer
		to write through, so `compute` would hand back a value with nowhere
		to put it and a message could be read and never assembled.

		It takes the message rather than the view, like every other write
		that touches a covered member -- but it does NOT mark the tag
		dirty, because writing the tag is what discharges the obligation
		rather than incurring it. `finalize` clears the bit (26.374).
		"""
		if placement.scalar is None or placement.offset_bits is None:
			return []

		local = c_name(self._local(struct, placement))
		order = ("lsb" if placement.bit_order is ast.BitOrder.LSB_FIRST
		         else "msb")
		return [
			"",
			f"/** Store a computed {placement.tag_codec or 'checksum'} into"
			f" `{placement.name}`.",
			" *",
			" * The byte-string form is written through its pointer; this one",
			" * is bits, so it is written here. Writing the tag does not mark",
			" * it dirty -- that is what",
			f" * {ident(self.prefix, struct.name, local, 'finalize')}() says"
			" it no longer is. */",
			f"static inline void "
			f"{ident(self.prefix, struct.name, local, 'store')}"
			f"(situ_view_t view, {self._ctype(placement.scalar)} value)",
			"{",
			f"\tsitu_bits_set_{order}(situ_base(view),"
			f" {placement.offset_bits}u, {placement.size_bits}u,"
			" (uint64_t)value);",
			"}",
		]

	def _checksum_codec(self, struct: ResolvedStruct, placement: Placement,
			local: str) -> list[str]:
		"""`is crc32` -- compute the sum, and compare it (0053).

		Two functions rather than one, because they answer different
		questions: a writer wants the value to store, and a reader wants a
		verdict. Both read the coverage through the same `_covered` helper
		the caller would have used, so a schema that changes what is covered
		changes both without either being re-derived.

		Neither is called by `validate`. A coverage running to EOF is a pass
		over the whole message, and folding that into a constraint walk
		would make a field check cost a file read -- 0051 settled that the
		model is flat and runs once, at the end.
		"""
		if placement.tag_codec is None:
			return []

		# Whichever accessor this tag got. A span of eleven bits has no
		# byte range, so `compute` reads it in bits and calls the codec's
		# bit entry point (26.373, 26.374).
		spanning = covered_bit_span(struct, placement) is not None
		covered = ident(self.prefix, struct.name, local,
		                "covered_bits" if spanning else "covered")
		compute = ident(self.prefix, struct.name, local, "compute")
		check   = ident(self.prefix, struct.name, local, "check")
		codec   = ident(self.prefix, placement.tag_codec)
		width   = (placement.size_bits or 0) // BITS_PER_BYTE
		# Sized by the field, not assumed 32-bit. A CRC32 is four bytes and
		# the Internet checksum is two, and reading the wrong width made
		# `compute` right and `check` wrong -- which the first IPv4 probe
		# caught, because compute had already matched the published value.
		order   = ("le" if placement.tag_codec_endian is ast.Endian.LITTLE
		           else "be")
		# A single byte has no byte order, and the runtime has no
		# `situ_get_be8` to spell one -- the index read and the length read
		# beside it already say this, and the checksum path is the third
		# site. No schema in the tree had a one-byte checksum until
		# `mmc_command`, and CRC-7 is exactly that (26.370).
		# ...and a value narrower than a byte is read with the bit load the
		# getter above uses. MMC's command is exactly this shape -- a
		# seven-bit CRC over whole bytes -- so `check` compares five or
		# seven bits rather than the byte they sit in (26.372).
		assembly = ("lsb" if placement.bit_order is ast.BitOrder.LSB_FIRST
		            else "msb")
		spanned  = max(1, -(-(((placement.offset_bits or 0) % BITS_PER_BYTE)
		                      + (placement.size_bits or 0)) // BITS_PER_BYTE))
		if (placement.size_bits or 0) % BITS_PER_BYTE:
			stored = (f"(uint32_t)situ_bits_get_{assembly}(situ_base(view),"
			          f" {placement.offset_bits}u, {placement.size_bits}u)")
		elif width == 1:
			stored = "(uint32_t)situ_base(view)[crc_at]"
		elif width not in (2, 4, 8):
			# Three bytes, OpenPGP's CRC-24 and Bluetooth's (26.2061).
			stored = (f"(uint32_t)situ_bits_get_{'lsb' if order == 'le' else 'msb'}"
			          f"(situ_base(view) + crc_at, 0u, {width * 8}u)")
		else:
			stored = f"situ_get_{order}{width * 8}(situ_base(view) + crc_at)"
		where   = self._base_expression(struct, placement)

		return [
			"",
			f"/** {placement.tag_codec} over the bytes"
			f" {covered}() names.",
			" *",
			" * Not called by `validate`: the coverage may run to the end of",
			" * the message, and a constraint walk that costs a file read is",
			" * not the flat model 0051 settled on. Call it where the caller",
			" * has the whole message.",
			" */",
			f"static inline situ_err_t {compute}(situ_view_t view,"
			f"{self._prefix_params(placement)} uint32_t *out"
			f"{self._covered_tail(struct, placement)})",
			"{",
			"\tuint32_t at, n;",
			# `covered`'s tail rather than its own, because this body names
			# the argument only by passing it on: asking
			# `_argument_tail_in` of the text below would find nothing
			# until the call already carried it, which is the loop a
			# text-driven tail cannot close on itself.
			f"\tconst situ_err_t e = {covered}(view, &at, &n"
			f"{self._covered_args(struct, placement)});",
			"",
			"\tif (e != SITU_OK) {",
			"\t\treturn e;",
			"\t}",
			*self._codec_call(struct, placement, codec),
			"\treturn SITU_OK;",
			"}",
			"",
			f"/** Whether the stored {placement.tag_codec} matches the bytes.",
			" *",
			" * `SITU_ERR_CHECKSUM` on a mismatch, which is deliberately not",
			" * `SITU_ERR_TAG`: that one means a cryptographic gate refused,",
			" * and this means the message is corrupt or truncated.",
			" */",
			# `crc_at` below is a span expression of its own and can name
			# the argument independently of the coverage, so this tail is
			# the union: what `compute` takes, and what `where` reads.
			f"static inline situ_err_t {check}(situ_view_t view"
			f"{self._prefix_tail(placement)}"
			f"{self._argument_tail_in(struct, self._covered_tail(struct, placement), where)})",
			"{",
			"\tuint32_t want;",
			f"\tconst situ_err_t e = {compute}(view,"
			f"{self._prefix_args(placement)} &want"
			f"{self._covered_args(struct, placement)});",
			"",
			"\tif (e != SITU_OK) {",
			"\t\treturn e;",
			"\t}",
			# The stored sum's own offset, which is dynamic whenever the
			# coverage is: PNG's crc follows a chunk whose length the
			# message decides. Reading `offset_bytes` here asserted, and no
			# synthetic schema reached it because a fixed-size region puts
			# the checksum at a constant.
			f"\tconst uint32_t crc_at = {where};",
			"",
			# The bytes the value SPANS, not `size_bits // 8`, which is
			# zero for a sub-byte field: a seven-bit CRC in byte 5 asked
			# whether zero bytes at offset 5 were in the frame, which is a
			# question with no wrong answer (26.372).
			f"\tif (!situ_in_bounds(view, crc_at, {spanned}u)) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			# A stored zero is "no sum" where the codec says so (26.754).
			(f"\treturn ({stored} == 0u || {stored} == want)"
			 if zero_means_none(self.schema, placement.tag_codec)
			 else f"\treturn {stored} == want"),
			"\t       ? SITU_OK : SITU_ERR_CHECKSUM;",
			"}",
		]

	def _self_as_hole(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Where the tag's own bytes sit inside what it covers (14.2).

		A checksum defined over its own field -- the Internet checksum, a GPT
		header CRC -- runs the algorithm with those bytes taken as a constant.
		The bytes are still there, so the compiler cannot hand out a span with
		a hole in it and generated code never allocates a copy (invariant 4).
		What it can say is exactly where the hole is and what it reads as,
		which is the whole of what only the compiler knows.
		"""
		filler = _self_as(placement.attrs)
		if filler is None:
			return []

		local = c_name(self._local(struct, placement))
		return [
			f"/* `{placement.name}` covers its own bytes, which the algorithm",
			f" * takes as {filler:#04x} rather than as what is there. Sum the",
			" * covered span, substituting that value for the `len` bytes at",
			" * `offset` below. RFC 1071 is the case this exists for. */",
			f"#define {macro(self.prefix, struct.name, local + '_self_as')}"
			f" {filler:#04x}u",
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, local, 'self_span')}"
			"(situ_view_t view, uint32_t *offset, uint32_t *len)",
			"{",
			f"	const uint32_t at = {self._base_expression(struct, placement)};",
			f"	const uint32_t n  = {self._fixed_extent(placement) or 0}u;",
			"",
			"	if (!situ_in_bounds(view, at, n)) {",
			"		return SITU_ERR_BOUNDS;",
			"	}",
			"",
			"	*offset = at;",
			"	*len    = n;",
			"	return SITU_OK;",
			"}",
		]

	def _covered_spans(self, struct: ResolvedStruct,
			tag: Placement) -> tuple[str, str] | None:
		"""The byte range a tag authenticates, as two C expressions.

		Only a contiguous run has one. Nested coverage is contiguous by
		construction and disjoint coverage of adjacent regions usually is, but
		nothing guarantees it, so a gap is reported rather than papered over
		with a range that covers bytes the tag does not.
		"""
		run = covered_run(struct, tag)
		if run is None:
			return None

		first, last = run
		return (self._base_expression(struct, first),
		        self._region_end(struct, last))

	def _region_end(self, struct: ResolvedStruct, region: Placement) -> str:
		"""Where a region stops, as a C expression.

		Taken from where the next member starts rather than by summing the
		region's own contents. A region's extent is its interior put through a
		codec's expansion, and reconstructing that in C would duplicate the
		solver -- badly, since the interior is not addressable from outside the
		gate. The member after it already knows, and if nothing follows, the
		region runs to the end of the view.

		A region holding `[since]` members is its message's version's length
		(26.771): its size is the newest version's, so a tag over one covered
		bytes a version-1 message does not have and every backend refused to
		say what it covers.
		"""
		by_version = versioned_region(struct, region)
		if by_version is not None:
			field, oldest, steps = by_version
			version = f"(uint64_t){self._version_of(struct, field, 'view')}"
			chain = f"{oldest}u"
			for since, size in steps:
				chain = f"({version} >= {since}u ? {size}u : {chain})"
			return f"({self._base_expression(struct, region)} + {chain})"
		if region.is_fixed_size and region.offset_bits is not None:
			return f"{region.offset_bytes + region.size_bits // BITS_PER_BYTE}u"

		members = self._top_level(struct)
		index   = next((i for i, held in enumerate(members)
		                if held.path == region.path), None)

		# An `authenticated` region is not one of them: it consumes no bytes
		# of its own and names bytes its members already account for, which is
		# why `own_members` drops it (see `traverse.NOT_A_MEMBER`). So its end
		# is the end of its last member. Reaching for the region itself was a
		# StopIteration out of the emitter for the first schema whose
		# authenticated region is not fixed-size -- an IPv4 header, whose
		# checksum covers its options.
		if index is None:
			inside = [i for i, held in enumerate(members)
			          if region.name in held.regions]
			if not inside:
				# EMPTY: it ends where it starts, so a tag over it covers
				# nothing -- which is what the static-and-empty case
				# already produced (`start = 1u; end = 1u`) and what this
				# dynamic one answered `view.limit` to, handing the tag
				# the whole frame (26.448).
				return self._base_expression(struct, region)
			index = inside[-1]

		after = traverse.following(members, index)
		if after is not None:
			return self._base_expression(struct, after)

		# Nothing follows, so the region runs to the end of what it holds --
		# which is the end of the *view* only where its last member's extent
		# is not something this backend can compute. An IPv4 header's checksum
		# covers to the end of its options, and a caller who framed the whole
		# datagram would otherwise be told to sum the payload too.
		last = members[index]
		# A tagged region that names no `end` is all that is left: its length
		# was rendered 0, and the sum ran to where it starts (26.1419).
		if last.kind == "tlv" and (last.tlv_grammar is None
		                           or last.tlv_grammar.end is None):
			return "view.limit"
		# A field of a fixed width behind something variable: rendered 0
		# wide, or as the frame's end (26.1817).
		if traverse.occupies_fixed_bytes(last) and last.offset_bits is None:
			return (f"({self._base_expression(struct, last)} + "
			        f"{traverse.fixed_span_bits(last) // BITS_PER_BYTE}u)")
		if self._has_length(struct, last):
			return (f"({self._base_expression(struct, last)}"
			        f" + ({self._length_expression(struct, last)}))")
		if last.is_fixed_size and last.offset_bits is not None:
			return f"{last.offset_bytes + last.size_bits // BITS_PER_BYTE}u"
		return "view.limit"

	def _sealed_gate(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		"""The stage gate of 14.3, as a type C will not let a caller around.

		The interior accessors take `<struct>_<region>_t` and nothing produces
		one but the open function below, which demands the verification result.
		A caller holding a plain `situ_view_t` cannot reach a single interior
		field -- not by convention, but because the program does not compile.

		The gate wraps the enclosing frame's view rather than a sub-view, so an
		interior field stays the same constant offset it has everywhere else and
		the gate costs nothing at run time.
		"""
		placement = entry.placement
		local     = c_name(self._local(struct, placement))
		gate      = ident(self.prefix, struct.name, local, "t")
		tags      = ", ".join(placement.covered_by) or "its tag"

		if placement.unverified_ok:
			return [
				f"/* `{placement.name}` is `[allow_unverified_read]`: the stage gate",
				" * of section 14.3 is waived, and the interior accessors below take",
				" * an ordinary view. They run on bytes nobody has authenticated.",
				" *",
				" * This is the loud spelling on purpose. Removing the attribute",
				" * makes the interior unreachable before verification, which is the",
				" * single highest-value security property in the design. */",
				*self._inside(struct, placement, local, None),
			]

		return [
			*self._arm_measures(struct, placement),
			f"/* A verified view into `{placement.name}`.",
			" *",
			" * Every accessor for the interior takes this type, and the only thing",
			f" * that produces one is {ident(self.prefix, struct.name, local, 'open')}(),",
			f" * which will not hand one out until {tags} has verified. Parsing",
			" * attacker-controlled plaintext before authenticating it is therefore",
			" * not discouraged here; it does not compile. */",
			f"typedef struct {gate} {{",
			"\tsitu_view_t view;",
			f"}} {gate};",
			"",
			*(self._checked_open(struct, placement, local, gate)
			  if self._opened_groups(struct, placement)
			  or placement.path in self.resolved.insides else [
				f"static inline situ_err_t {ident(self.prefix, struct.name, local, 'open')}"
				f"(situ_view_t view, int verified, {gate} *out)",
				"{",
				"\tif (!verified) {",
				"\t\treturn SITU_ERR_TAG;",
				"\t}",
				"",
				"\tout->view = view;",
				"\treturn SITU_OK;",
				"}",
			]),
			*self._inside(struct, placement, local, gate),
		]

	def _arm_measures(self, struct: ResolvedStruct,
			region: Placement) -> list[str]:
		"""How long each arm is that the clear fields choose, which is how
		long the region is (26.1524)."""
		lines: list[str] = []
		for member in interior.measured_arms(struct, region,
		                                     self.resolved.structs):
			extent = self._element_extent_call(
				self.resolved.structs[member.type_name or ""])
			local = c_name(self._local(struct, member))
			lines += [
				f"/* How many bytes `{member.path}` takes where it is the arm",
				" * chosen: what places the members after the region. */",
				f"static inline uint32_t "
				f"{ident(self.prefix, struct.name, local, 'extent')}"
				"(situ_view_t view)",
				"{",
				f"\tconst uint32_t at = {self._base_expression(struct, member)};",
				"\tsitu_view_t element;",
				"",
				"\tif (situ_view_sub(view, at, situ_remaining_u32(view.limit, at),"
				" &element) != SITU_OK) {",
				"\t\treturn 0u;",
				"\t}",
				f"\treturn {extent};",
				"}",
				"",
			]
		return lines

	def _inside(self, struct: ResolvedStruct, placement: Placement,
			local: str, gate: str | None) -> list[str]:
		"""The interior as the struct `situc.interior` declared for it, from
		the gate, or from the view where the gate is waived."""
		held = self.resolved.insides.get(placement.path)
		if held is None:
			return []
		length = (f"{placement.size_bits // 8}u"
		          if placement.is_fixed_size and placement.size_bits
		          else self._region_length(struct, placement))
		base = self._base_expression(struct, placement)
		if placement.path in self.resolved.opened:
			base, length = "0u", "view.limit"
		return [
			"",
			f"/* All of `{placement.name}` as one struct, `{held}`, whose",
			" * own accessors read what the gate's do not: nested structs, runs",
			" * of them, variants and delimited members (26.1524). */",
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, local, 'inside')}"
			f"({gate} gate, situ_view_t *out)" if gate is not None else
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, local, 'inside')}"
			"(situ_view_t view, situ_view_t *out)",
			"{",
			*(["\tconst situ_view_t view = gate.view;"]
			  if gate is not None else []),
			f"\tconst uint32_t at = {base};",
			"",
			"\treturn situ_view_sub(view, at, "
			f"{length or 'situ_remaining_u32(view.limit, at)'}, out);",
			"}",
		]

	def _checked_open(self, struct: ResolvedStruct, placement: Placement,
			local: str, gate: str) -> list[str]:
		"""The open of a region whose interior declares checks (26.1465)."""
		return [
			f"/* Every constraint declared inside `{placement.name}`, asked once",
			" * the tag has verified: the interior is attacker bytes until then",
			" * and the message's own constraints after (26.1465). */",
			f"static inline situ_err_t {ident(self.prefix, struct.name, local, 'check')}"
			f"({gate} gate, uint32_t *which);",
			"",
			f"static inline situ_err_t {ident(self.prefix, struct.name, local, 'open')}"
			f"(situ_view_t view, int verified, {gate} *out)",
			"{",
			f"\t{gate} held;",
			"\tsitu_err_t err;",
			"",
			"\tif (!verified) {",
			"\t\treturn SITU_ERR_TAG;",
			"\t}",
			"\theld.view = view;",
			f"\terr = {ident(self.prefix, struct.name, local, 'check')}(held, NULL);",
			"\tif (err != SITU_OK) {",
			"\t\treturn err;",
			"\t}",
			"\t*out = held;",
			"\treturn SITU_OK;",
			"}",
		]

	def _sealed_range(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Where a sealed region's bytes are, for whoever opens them.

		`_open` takes the caller's verdict, so the caller decrypts first --
		and needs the region's place to do it, which only the interior
		accessors knew, each adding its own constant. A receiver had to
		restate it by hand; the builder's unseal asks this (26.1194).
		`_range` because a delimited member's `_span` is another thing.
		None where the region's extent has no closed form or a delimiter
		ends it: then the place is a scan, not an expression. Nor where the
		gate is waived, as in the other three: there is no gate for an
		unseal to hand out.
		"""
		if placement.delimiters or placement.unverified_ok:
			return []
		length = (f"{placement.size_bits // 8}u"
		          if placement.is_fixed_size and placement.size_bits
		          else self._region_length(struct, placement))
		base = self._base_expression(struct, placement)
		if length is None or base is None:
			return []
		local = c_name(self._local(struct, placement))
		return [
			*self._offsets_ahead(struct, placement, base + length),
			f"/** Where `{placement.name}` lies: its offset in the frame and",
			" * its length, the ciphertext a caller opens before",
			f" * {ident(self.prefix, struct.name, local, 'open')}(). */",
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, local, 'range')}"
			f"(situ_view_t view, uint32_t *offset, uint32_t *len"
			f"{self._argument_tail(struct)})",
			"{",
			f"\tconst uint32_t at = {base};",
			f"\tconst uint32_t n  = {length};",
			"",
			"\tif (situ_remaining_u32(view.limit, at) < n) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"\t*offset = at;",
			"\t*len    = n;",
			"\treturn SITU_OK;",
			"}",
		]

	def _offsets_ahead(self, struct: ResolvedStruct, region: Placement,
			text: str) -> list[str]:
		"""Declarations of the interior offsets `text` calls, which stand below.

		A run to the end behind a varying member is as long as what is left
		from its own start, and a region's range is said before its members:
		it called a function nothing had declared yet (26.1820)."""
		ahead: list[str] = []
		for held in struct.layout.placements:
			if held.offset_bits is not None \
					or not held.path.startswith(region.path + "."):
				continue
			name = ident(self.prefix, struct.name,
			             c_name(self._local(struct, held)), "offset")
			if f"{name}(" not in text:
				continue
			first = self._offset_function(struct, held)[0]
			if first.startswith("static inline uint32_t "):
				ahead.append(first + ";")
		return ahead

	def _region_member(self, struct: ResolvedStruct,
			placement: Placement) -> Placement | None:
		"""The sealed region this member sits in directly (26.1465)."""
		return traverse.region_of(struct, placement)

	def _dotted(self, struct: ResolvedStruct, placement: Placement) -> bool:
		"""Whether a member is another type's to check, not this struct's.

		A sealed region's own member is this struct's, where it may be
		read: on the view when the region waives its gate, and in the
		region's open check (`self._opening`) when it does not."""
		if "." not in placement.path[len(struct.name) + 1:]:
			return False
		region = self._region_member(struct, placement)
		if region is None:
			return True
		if placement.unverified_ok:
			return False
		return self._opening != region.path

	def _gate_type(self, struct: ResolvedStruct, placement: Placement) -> str | None:
		"""The gated view type an interior field's accessors take, if gated."""
		if placement.sealed_by is None or placement.unverified_ok:
			return None
		# The region's place in THIS struct: one a nested struct seals is
		# `held.sealed` here, its gate is declared as that, and naming it
		# `sealed` named no type there was (26.1384).
		# Found by what holds it, a member inside being free to share its name.
		parts = placement.path[len(struct.name) + 1:].split(".")
		local = placement.sealed_by
		for end in range(len(parts), 0, -1):
			holder = self.resolved.find(
				f"{struct.name}.{'.'.join(parts[:end])}")
			if holder is not None and holder.placement.kind == "sealed":
				local = ".".join(parts[:end])
				break
		return ident(self.prefix, struct.name, c_name(local), "t")

	def _coverage_noun(self, struct: ResolvedStruct, placement: Placement) -> str:
		"""What goes stale when these bytes are written.

		A tag no longer matches the bytes; a derived field no longer equals
		what it is defined to equal. Both are the `auth` axis and both set a
		bit, but a header that calls an invariant "an authentication tag"
		is telling a reader something that is not so.
		"""
		kinds = {held.kind for label in placement.covered_by
		         if (held := obligation(self.schema, struct, label)) is not None}
		if kinds == {"tag"}:
			return "an authentication tag"
		if kinds == {"invariant"}:
			return "an invariant"
		return "an obligation over these bytes"

	@staticmethod
	def _region_arm(struct: ResolvedStruct, placement: Placement) -> bool:
		"""Whether this member is an arm of a variant in a sealed region."""
		found = arm_of(struct, placement)
		return (found is not None and in_a_region(struct, found[0])) \
			or not_the_gates_to_read(struct, placement)

	def _covered_setters(self, struct: ResolvedStruct) -> list[str]:
		"""Setters that mark an obligation dirty, for the fields under one.

		These take the message, as the shifting setters do and for the same
		reason: the cost of the write shows up in the signature rather than in a
		comment somebody may not read. A field under a tag cannot be written
		without acknowledging that the tag now has to be recomputed.
		"""
		# Scalars only. An array's bytes are reached through its pointer
		# accessor, and a setter that wrote one element of it would be a worse
		# API than the pointer plus an explicit mark.
		# A field that drives a length is emitted by `_shifting_setters`,
		# which marks the dirty bit itself where the field is also covered.
		# Both used to claim it: `u16 count` covered by a tag and sizing
		# `u8 opts[count]` got two `_set` definitions with one signature, and
		# the header did not compile. Neither emitter is wrong on its own --
		# a write that both moves later members and stales a tag needs one
		# setter doing both, not two doing half each (invariant 34).
		drives = set(self._drivers(struct))
		covered = [entry for entry in struct.entries
		           if entry.placement.covered_by
		           and entry.placement.scalar is not None
		           and entry.placement.kind == "field"
		           and local_name(struct, entry.placement) not in drives
		           # Not a field of an *element* of a run: it belongs to the
		           # element type, and a setter here would write element zero
		           # under the run's name. The getter beside it was removed
		           # for the same reason; a write with that name is worse
		           # (invariant 28).
		           and "[]" not in entry.placement.path
		           # Nor an arm inside a sealed region, which wrote where
		           # the arm sits whatever the discriminant chose -- past
		           # the frame where a shorter arm was chosen (26.760). Its
		           # getter is guarded; a plain arm has no setter either.
		           and not self._region_arm(struct, entry.placement)
		           # Nor a `parameter`, which is not a field: it occupies no
		           # bytes and the caller supplies it. It arrives here with
		           # `offset_bits` 0 like anything at the start of its
		           # struct, so this emitter wrote a setter that stored at
		           # the nested member's BASE -- `situ_p_k_b_set` writing
		           # byte zero of `kid.body` under the name of a parameter.
		           # The child's own emitter declines it and says so in a
		           # comment; only this path got it wrong (26.818).
		           and not entry.placement.parameter
		           # Nor a field inside a nested MEMBER at a dynamic offset.
		           # The `[]` test above is this rule for a run's element;
		           # the general case is any nested struct, because the
		           # parent emits offset functions for ITS members and not
		           # for the interior of one of them -- that member's own
		           # type does, on a sub-view. Where the interior is at a
		           # static offset the parent addresses it with constants
		           # and this is fine, which is why the test is the offset
		           # rather than the nesting: 18 covered fields in the
		           # corpus are inside a fixed-size nested member and
		           # work. A dynamic one made this emitter call
		           # `situ_p_k_mark_offset`, which nothing defines (26.818).
		           and not not_written_from_here(
		               struct, self.resolved.structs, entry.placement)
		           and entry.placement.array_count is None
		           and entry.placement.sized_by is None
		           and entry.vector.get(Axis.MUTATE).base in ("InPlaceFixed",
		                                                      "InPlaceSlack")
		           # And an offset there is a function for. A member behind
		           # something whose extent cannot be measured gets no
		           # `_offset` emitted, and this setter calls one: a
		           # pre-existing gap, reached for the first time by 26.570
		           # making a varint inside a sealed region unmeasurable.
		           # The ordinary accessor path asks `_offset_blocker` before
		           # emitting anything; this one never did, because until now
		           # every covered scalar had an offset.
		           and (entry.placement.offset_bits is not None
		                or self._offset_blocker(struct,
		                                        entry.placement) is None)]
		if not covered:
			return []

		noun  = self._coverage_noun(struct, covered[0].placement)
		lines = ["", f"/* Writing any of these leaves {noun} stale, so each one",
		         " * takes the message and marks the bit. The message then refuses",
		         " * to be transmittable until that is discharged -- a tag by being",
		         " * recomputed and finalized (section 14.2), a derived field by",
		         " * its recompute (section 16.1). */"]

		for entry in covered:
			placement = entry.placement
			scalar    = placement.scalar
			assert scalar is not None
			if traverse.gated_by_its_own_type(placement) \
					and not placement.unverified_ok:
				continue		# the gate it would take is not declared

			local = c_name(self._local(struct, placement))
			ctype = self._field_ctype(placement)
			mask  = self._tag_bits(struct, placement) or "0u"
			gate  = self._gate_type(struct, placement)
			view  = f"{gate} gate" if gate else "situ_view_t view"
			# A count inside the region moves what follows it there.
			moved = (["\tsitu_msg_touch(msg);"]
			         if local_name(struct, placement)
			         in self._invalidating.get(struct.name, set()) else [])
			base  = self._value_base(struct, placement, gated=gate is not None)
			at    = self._value_offset(placement)

			# A field of a nested struct that sits behind a variable-length
			# member has a *frame-relative* offset: measured from the nested
			# struct, which is not where this view starts. Writing at the
			# parent's base plus that offset put `s.head.seq` over the top of
			# `s.n`, silently, in the one backend that got this far.
			owner = dynamic_frame_owner(struct, placement)
			held  = "gate.view" if gate else "view"
			guard: list[str] = []
			if owner is not None:
				where = self._base_expression(struct, owner,
				                              gated=gate is not None)
				base  = f"(situ_base({held}) + {where})"
				at    = placement.offset_bytes
				# ...and the offset is the message's, so the frame is not known
				# to hold it. Every other dynamic setter says this; the covered
				# one wrote whatever the sum came to.
				guard = [
					f"\tif (!situ_in_bounds({held}, {where} + {at}u,"
					f" {self._scalar_bytes(scalar)}u)) {{",
					"\t\treturn;",
					"\t}",
				]
			elif placement.offset_bits is None:
				fits = self._fits(struct, placement,
				                  self._scalar_bytes(scalar), held,
				                  gate is not None)
				if fits is not None:
					guard = [f"\tif (!({fits})) {{", "\t\treturn;", "\t}"]
			elif traverse.past_the_minimum(struct, placement):
				# A constant offset the struct's minimum does not reach: an
				# arm's member, which is there only in a message long enough
				# to hold its arm. PNG's IHDR height is at 12 in a chunk of
				# twelve bytes, and this wrote four bytes past it (26.1472).
				guard = [
					f"\tif (!situ_in_bounds({held}, {placement.offset_bytes}u,"
					f" {self._scalar_bytes(scalar)}u)) {{",
					"\t\treturn;",
					"\t}",
				]

			# A member present from a VERSION is not there to write in an
			# older message, and this wrote it anyway -- past the end of a
			# version-1 message wherever the member is last (26.765). The
			# plain versioned setter has refused since 19.4; this is its
			# test, with its `situ_err_t`, on the setter a tag takes over.
			if placement.since and placement.version_field:
				version = self._version(struct, placement, held)
				lines.extend([
					f"static inline situ_err_t "
					f"{ident(self.prefix, struct.name, local, 'set')}"
					f"(situ_msg_t *msg, {view}, {ctype} value)",
					"{",
					f"\tif ({version} < {placement.since}u) {{",
					"\t\treturn SITU_ERR_VERSION;",
					"\t}",
					*self._versioned_bounds(placement, held),
					*[line.replace("\t\treturn;", "\t\treturn SITU_ERR_BOUNDS;")
					  for line in guard],
					f"\t{self._store_statement(scalar, placement, base, 'value', offset=at)}",
					*moved,
					f"\tsitu_msg_mark_dirty(msg, {mask});",
					"\treturn SITU_OK;",
					"}",
				])
				continue

			lines.extend([
				f"static inline void "
				f"{ident(self.prefix, struct.name, local, 'set')}"
				f"(situ_msg_t *msg, {view}, {ctype} value)",
				"{",
				*guard,
				f"\t{self._store_statement(scalar, placement, base, 'value', offset=at)}",
				*moved,
				f"\tsitu_msg_mark_dirty(msg, {mask});",
				"}",
			])

		return lines

	def _tag_prefix(self, struct: ResolvedStruct, placement: Placement,
			local: str) -> list[str]:
		"""Bytes the algorithm covers before this message's (14.2a).

		TCP's and UDP's pseudo-header: the addresses belong to the IP layer,
		so no accessor here can reach them and none is emitted. What situ
		contributes is the layout and the length, which is exactly what a
		caller cannot safely guess and exactly what a schema compiler is for.
		"""
		prefix = placement.tag_prefix or ""
		held   = self.resolved.structs.get(prefix)
		size   = (held.layout.size_bytes
		          if held is not None and held.layout.is_fixed_size else None)

		out = [
			"",
			f"/* {placement.name} also covers `{prefix}`, which this message"
			" does not",
			" * contain: the algorithm runs over those bytes first, then over"
			" the",
			" * span below.",
			" *",
			f" * Build one with the `{ident(self.prefix, prefix)}` accessors in"
			" this header,",
			" * in a buffer of your own, and sum it before this message. Its"
			" contents",
			" * are not situ's to supply -- they come from a layer this schema"
			" does",
			" * not describe, which is the whole reason the clause exists. */",
		]
		if size is not None:
			out.append(f"#define {macro(self.prefix, struct.name, local, 'PREFIX_BYTES')}"
			           f" {size}u")
		return out

	def _covered_pointer_note(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A pointer into covered bytes cannot mark anything by itself.

		The scalar setters take the message and do it for the caller; a pointer
		hands over the bytes and leaves the obligation with them, so the header
		says which bit to set rather than leaving it to be inferred.
		"""
		if not placement.covered_by:
			return []

		mask = self._tag_bits(struct, placement)
		if not mask:
			return []
		return [
			f"/* COVERAGE: writing through this pointer leaves "
			f"{', '.join(placement.covered_by)} stale.",
			f" * Call situ_msg_mark_dirty(msg, {mask}) after doing so; there is no",
			" * setter that can do it here, because a pointer write is not a call. */",
		]

	def _secret_note(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		"""No debug accessor, and a way to erase it (section 14.6).

		The length is taken two ways because no one way is right for both
		shapes, and each backend had shipped exactly one of them.
		`_length_expression` reads a count out of the bytes, which is what a
		member sized by another field needs -- and for a member with a
		constant span it produced `0u * 2u` for a nested struct and `0u` for
		an `opaque`, erasers that erase nothing. `size_bits` is right for
		every constant shape and is **zero, not None**, for a runtime-sized
		one, so preferring it unguarded reintroduces the same silent no-op
		from the other side.

		So: the constant where there is one, the expression otherwise. C had
		the expression and not the constant; C++, Rust and Python had the
		constant and not the expression, and emitted a zero-length erase for
		`u8 key[n] [secret]` behind a doc comment promising erasure (26.316).
		"""
		placement = entry.placement
		local     = c_name(self._local(struct, placement))
		gate      = self._gate_type(struct, placement)
		taken     = f"{gate} gate" if gate else "situ_view_t view"
		held      = "gate.view" if gate else "view"
		base      = self._base_expression(struct, placement,
		                                  gated=gate is not None)
		# `-> str` here, unlike the other three backends where it is
		# `str | None`, so this one always has a length to clamp.
		declared  = self._length_expression(struct, placement, held)

		# Clamped, for the reason every other run in this file is, and this
		# was the one place that never had been. `_length_expression` is the
		# length the DATA declares; the length accessor emitted directly
		# above wraps it in exactly this `situ_min_u32`, and the eraser took
		# the raw one. `struct r { u8 n; u8 key[n] [secret]; }` in a
		# five-byte buffer with `n` = 255 erased 255 bytes -- a
		# wire-controlled heap overrun, confirmed under ASan, sitting two
		# lines under a `_len` that answered 4 (26.316).
		#
		# And so is a constant one of a member some messages lack: the
		# frame's minimum does not reach it, and it is erased only from a
		# message that has it (26.1790).
		guard     = self._arm_guard(struct, placement, gated=gate is not None)
		absent    = guard[0] if guard is not None else (
			f"{self._over_fields(struct, placement.version_field or '', held)}"
			f" < {placement.since}u"
			if placement.since and traverse.own_version(struct, placement)
			else None)
		# Of a struct inside this one the question is that struct's, and so
		# is the eraser: `situ_o_one_k_zeroize` cleared whatever stood there.
		if absent is None and (placement.since or any(
				held.kind == "variant"
				and placement.path.startswith(f"{held.path}.")
				for held in struct.layout.placements)):
			return ["", f"/* `{placement.name}` is `[secret]` and not in every"
			        " message: erase it through its own", " * struct. */"]
		if placement.size_bits and absent is not None:
			declared = f"{placement.size_bits // BITS_PER_BYTE}u"
		length    = (f"{placement.size_bits // BITS_PER_BYTE}u"
		             if placement.size_bits and absent is None
		             else f"situ_min_u32({declared},\n"
		                  f"\t\tsitu_remaining_u32({held}.limit, {base}))")

		return [
			f"/* `{placement.name}` is `[secret]`. No debug or format accessor is",
			" * generated for it at all: that is the most common way key material",
			" * reaches a log. The accessors that do exist branch on nothing they",
			" * read, so the access pattern does not depend on the value.",
			" *",
			" * The erase goes through a volatile pointer, so it is observable",
			" * behaviour the compiler may not drop as a dead store. */",
			f"static inline void "
			f"{ident(self.prefix, struct.name, local, 'zeroize')}({taken})",
			"{",
			*([f"\tif ({absent}) {{", "\t\treturn;", "\t}"]
			  if absent not in (None, "0") else []),
			f"\tsitu_zeroize(situ_base({held}) + {base}, {length});",
			"}",
		]

	def _size_fixed(self, struct: ResolvedStruct) -> str:
		return (f"#define {macro(self.prefix, struct.name, 'SIZE_FIXED')} "
		        f"{struct.layout.size_bytes}u")

	def _size_constants(self, struct: ResolvedStruct) -> list[str]:
		"""So callers can size static buffers without running the compiler.

		SIZE_FIXED is emitted only when there is one. A frame has a range, and
		pretending otherwise would hand a caller a number that is wrong for
		every message but the shortest.
		"""
		layout = struct.layout
		name   = struct.name
		lines  = []

		if layout.is_fixed_size \
				and not is_recursive(self.resolved.structs, name):
			lines.append(self._size_fixed(struct))

		lines.append(f"#define {macro(self.prefix, name, 'SIZE_MIN')}   "
		             f"{layout.size_bytes}u")

		if enforceable_max(struct) is not None:
			lines.append(f"#define {macro(self.prefix, name, 'SIZE_MAX')}   "
			             f"{layout.size_max_bytes}u")
		elif layout.size_max_bytes is not None:
			# Bounded, and bounded above what a frame length holds. The macro
			# is withheld rather than published wide, because every length in
			# this API is a `uint32_t` and a consumer's `uint32_t cap =
			# SITU_X_SIZE_MAX;` truncates in silence -- which is what
			# `raidcfgd` reported, from a tree whose snapshot bound is about
			# 10^12 (26.558). Absent, the same line fails to compile, and a
			# loud failure beats a quiet wrong answer.
			#
			# The number is in the comment so it is not lost: it is what the
			# schema says, and `situc wire` prints it on the `size=` line.
			lines.extend([
				f"/* No {macro(self.prefix, name, 'SIZE_MAX')}: this struct is"
				" bounded, at",
				f" * {layout.size_max_bytes} bytes, and that does not fit the"
				" `uint32_t` every",
				" * length in this API is -- so no view can describe one and no",
				" * buffer can hold one. A macro here would be a number an",
				" * assignment truncates without saying so.",
				" *",
				" * Lower the `[max]` on whatever drives the length if a",
				" * statically allocatable bound is what you were after. */",
			])
		else:
			lines.extend([
				f"/* No {macro(self.prefix, name, 'SIZE_MAX')}: nothing in the "
				"schema bounds this",
				" * struct's length. Give the driving length field a `[max = N]`",
				" * to make it statically allocatable. */",
			])

		lines.append("")
		return lines

	def _view_acquisition(self, struct: ResolvedStruct) -> list[str]:
		"""One bounds check at the frame boundary (section 12.2).

		A fixed struct knows its own extent. A frame does not: how many bytes it
		occupies depends on the data, so the caller supplies what they have and
		the check is against that.
		"""
		layout = struct.layout
		name   = struct.name

		if layout.is_fixed_size:
			return [
				*self._durability_note(struct),
				*self._invalidation_note(struct),
				"/* Acquire a view. This is the one bounds check; the field",
				" * accessors below are constant offsets from the view base. */",
				f"static inline situ_err_t {ident(self.prefix, name, 'view')}"
				"(const situ_msg_t *msg, uint32_t offset, situ_view_t *out)",
				"{",
				# `[fills_frame]`: the frame is the rest of the message, so
				# a byte after the struct is there to be refused (26.1063).
				# Of a struct with no bytes nothing is less than its size,
				# which `-Wextra` says (26.2095).
				*(["\tif (msg == NULL || offset > msg->size"
				   + (" || msg->size - offset < "
				      + macro(self.prefix, name, "SIZE_FIXED")
				      if layout.size_bytes else "") + ") {",
				   "\t\treturn SITU_ERR_BOUNDS;",
				   "\t}",
				   "\treturn situ_view_at(msg, offset, msg->size - offset,"
				   " out);"]
				  if traverse.takes_its_frame(self.schema, struct) else
				  [f"\treturn situ_view_at(msg, offset, "
				   f"{macro(self.prefix, name, 'SIZE_FIXED')}, out);"]),
				"}",
			]

		lines = [
			*self._durability_note(struct),
			*self._invalidation_note(struct),
			"/* Acquire a view. This struct is a frame: its extent depends on the",
			" * data, so the caller supplies the length they have and the bounds",
			" * check is made against that. The fields at a static offset are then",
			" * constant offsets from the base; the rest resolve through their own",
			" * offset functions below. */",
			f"static inline situ_err_t {ident(self.prefix, name, 'view')}"
			"(const situ_msg_t *msg, uint32_t offset, uint32_t length,",
			"\t\tsitu_view_t *out)",
			"{",
		]

		# A minimum of zero would compile to `length < 0u`, which no compiler
		# should have to be told is always false. The check is omitted rather
		# than emitted and suppressed: a check that cannot fire is noise.
		if layout.size_bytes > 0:
			lines.extend([
				f"\tif (length < {macro(self.prefix, name, 'SIZE_MIN')}) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				"",
			])
		else:
			lines.append("\t/* No minimum: every member of this struct may be empty. */")

		lines.extend(["\treturn situ_view_at(msg, offset, length, out);", "}"])
		return lines

	def _drivers(self, struct: ResolvedStruct) -> list[str]:
		"""Fields whose value decides where later members start.

		The decision layer's answer, not a second one. This read `sized_by`
		alone, which holds a path and holds nothing at all for `u8 data[len
		- 8]` -- so 23 of the corpus's 48 such fields got the ordinary
		setter, wrote a length, and left every view of the message valid.
		`ipv4_header.ihl`, `udp_header.length` and `bmp`'s `pixel_offset`
		were among them (26.306).

		Not one behind a gate: `_covered_setters` writes that through the
		gate, and bumps the generation there (26.1747). Nor one inside a
		`coded` region, whose bytes here are the codec's output: the setter
		stored the field over them (26.1870).
		"""
		return sorted(name for name in self._invalidating.get(struct.name, set())
		              if not self._is_gated(struct, name)
		              and ((held := self.resolved.find(f"{struct.name}.{name}"))
		                   is None
		                   or not traverse.a_codecs_output(held.placement)))

	def _is_gated(self, struct: ResolvedStruct, local: str) -> bool:
		held = self.resolved.find(f"{struct.name}.{local}")
		return held is not None \
			and self._gate_type(struct, held.placement) is not None

	def _durability_note(self, struct: ResolvedStruct) -> list[str]:
		"""Say that a store to this struct outlives the process.

		The same argument as `_invalidation_note` below, which states it: the
		C type system cannot enforce the rule, so the header has to say it, or
		the only record of it is in the compiler's head. `target file` moves
		the `effect` axis and nothing in the generated code changes -- the
		accessors are the same arithmetic over a mapping -- so the header is
		the *only* place a reader of this API can learn that a setter is not
		scratch (0047).

		Keyed on the axis rather than on the directive, because what the
		header documents is what the lattice concluded.
		"""
		if struct.vector.get(Axis.EFFECT) != Value("EffectOnWrite"):
			return []

		return [
			f"/* DURABILITY: a store to a {struct.name} lands in the file. It",
			" * outlives this process and another reader may already have seen",
			" * it, so a setter here is not scratch and not a store the",
			" * compiler may repeat, reorder or elide on your behalf.",
			" *",
			" * When it reaches the disk is the caller's: situ writes the bytes",
			" * and says nothing about `msync`.",
			" */",
		]

	def _invalidation_note(self, struct: ResolvedStruct) -> list[str]:
		"""Document, per view type, exactly what invalidates it.

		Section 12.3 asks for this by name. The C type system cannot enforce
		view invalidation, so the generated header has to say what does it --
		otherwise the only record of the rule is in the compiler's head.
		"""
		drivers = self._drivers(struct)
		# A `parameter` drives a length and is not a byte, so no write can
		# reach it (0050). Naming it beside the others would send a caller
		# to a setter that does not exist and cannot: an argument is
		# changed by acquiring the view again with a different one, which
		# is not a write and leaves nothing stale.
		arguments = [name for name in drivers
		             if self._is_parameter(struct, name)]
		written = [name for name in drivers if name not in arguments]

		def argument_note(alongside: bool) -> list[str]:
			listed = ", ".join(f"`{name}`" for name in arguments)
			single = len(arguments) == 1
			verb = "decides" if single else "decide"
			comes = "arrives" if single else "arrive"
			one = "it" if single else "them"
			lead = "also " if alongside else ""
			return [
				f" * {listed} {lead}{verb} where later members start, and"
				f" {comes}",
				" * as an argument rather than as bytes: pass a different one"
				" and",
				" * the accessors answer differently on the spot. Nothing"
				f" writes {one},",
				" * so no view goes stale.",
			]

		if not written:
			if not arguments:
				return [
					f"/* INVALIDATION: nothing invalidates a {struct.name} view.",
					" * Every member has a fixed size, so no write can move"
					" another.",
					" */",
				]
			return [
				f"/* INVALIDATION: nothing invalidates a {struct.name} view.",
				" * No write can move a member of it.",
				" *",
			] + argument_note(alongside=False) + [" */"]

		listed = ", ".join(f"`{name}`" for name in written)
		return [
			f"/* INVALIDATION: a {struct.name} view, and every view derived from",
			f" * it, is invalidated by writing {listed} -- those decide where the",
			" * members after them start. Use the setters at the end of this",
			" * struct's section, which bump the message generation; a stale view",
			" * is then caught on use in a SITU_CHECKED build.",
			" *",
			" * Re-acquire the view after any such write.",
		] + ([" *"] + argument_note(alongside=True) if arguments else []) \
			+ [" */"]

	def _shifting_setters(self, struct: ResolvedStruct) -> list[str]:
		"""Setters for fields that drive a length in this struct.

		Writing one of these moves every member after the region it sizes, so
		the message's generation has to be bumped: that is the only thing
		standing between a caller and a stale view (section 12.3). The setter
		therefore takes the message, which also makes the cost visible in the
		signature rather than only in a comment.
		"""
		# A `parameter` drives a length and has no bytes to write it in
		# (0050). This setter's whole job is to store the value and bump the
		# generation; with no storage it would store over the member the
		# argument sizes, under a name that says it is setting the argument.
		# A caller changes the argument by building another view with a
		# different one. Filtered here rather than in the loop, so a struct
		# whose only driver is a parameter emits no heading either.
		drivers = [path for path in self._drivers(struct)
		           if not self._is_parameter(struct, path)]
		if not drivers:
			return []

		lines = ["", "/* Writing any of these changes where later members start, so each",
		         " * one bumps the message generation and invalidates outstanding",
		         " * views. In a SITU_CHECKED build a stale view is then caught on",
		         " * use; in a release build the check compiles out. */"]

		for path in drivers:
			target = self.resolved.find(f"{struct.name}.{path}")
			if target is None or target.placement.scalar is None \
					or self._unplaced(struct, target.placement):
				continue

			local = c_name(path)

			# A text number has no fixed bytes to store into. Writing 4096
			# where 12 was takes two more digits than the field holds, so the
			# write moves everything after it -- which is a re-encode of the
			# frame, not a store. Emitting the ordinary setter here wrote four
			# raw bytes over the digits, which is not even the wrong number.
			if target.placement.radix is not None:
				lines.extend([
					f"/* No {ident(self.prefix, struct.name, local, 'set')}():"
					f" `{path}` is written as digits, and a",
					" * longer number needs more of them. Rewrite the frame"
					" rather than the",
					" * field -- there is no store here that leaves the bytes"
					" after it where",
					" * they were. */",
				])
				continue

			# A byte-run enum a variant switches on (26.1468) is bytes, and
			# its setter wrote one of them as a `situ_chunk_type_t` nothing
			# declares. The run is written through `_ptr`, and the caller
			# touches the message as this setter would have.
			if traverse.run_word(self.resolved.layout.env.byte_enums,
			                     target.placement) is not None:
				lines.extend([
					f"/* No {ident(self.prefix, struct.name, local, 'set')}():"
					f" `{path}` is a run of bytes. Write it",
					f" * through {ident(self.prefix, struct.name, local, 'ptr')}()"
					" and call situ_msg_touch(msg), since it",
					" * chooses the arm that follows. */",
				])
				continue

			ctype = self._field_ctype(target.placement)
			within = None
			if traverse.out_of_the_parents_reach(
					struct, self.resolved.structs, target.placement):
				within = self._store_within(struct, target.placement)
				if within is None:
					lines.extend([
						f"/* No {ident(self.prefix, struct.name, local, 'set')}():"
						f" `{path}` is placed by the struct",
						" * that holds it, whose own view writes it. */",
					])
					continue
			store = self._store_statement(
				target.placement.scalar, target.placement,
				self._value_base(struct, target.placement), "value",
				offset=self._value_offset(target.placement)) \
				if within is None else ""

			# Both effects where the field is covered as well: the write
			# moves what follows *and* leaves a tag stale, and a caller
			# needs the message to say either.
			stale = [f"\tsitu_msg_mark_dirty(msg, {bits});"] if (
				bits := self._tag_bits(struct, target.placement)
			) else []

			# Where the store's own arithmetic reaches the caller's
			# argument (0050) -- the same tail the getter for this member
			# takes, since a setter writes where the getter reads.
			taken = ("situ_msg_t *msg, situ_view_t view"
			         + self._member_tail(struct, target.placement))
			# And where the offset is the message's, the frame is not known
			# to hold it. The covered and plain setters have said so since
			# 26.27 and C++, Rust and Python's setter for a driver does
			# nothing when it does not fit; this one stored past the frame
			# -- `located_tail.spot` behind `u8 v[n]`, one byte past an
			# exactly-sized buffer under ASan (26.767).
			fits = (self._fits(struct, target.placement,
			                   self._scalar_bytes(target.placement.scalar))
			        if target.placement.offset_bits is None
			        and within is None else None)
			guard = ([] if fits is None else
			         [f"\tif (!({fits})) {{", "\t\treturn;", "\t}"])
			# What the plain setter refuses, this one does: a first byte
			# the reader skips (26.1432). A length never had one, and a
			# discriminant can (26.1747).
			lead     = skipped_lead(target.placement)
			declined = []
			if lead is not None:
				skipped = " || ".join(
					f"(((uint64_t)value >> {lead[1]}) & 0xFFu) == 0x{byte:02X}u"
					for byte in lead[0])
				lines.append("/* Writes nothing for a value whose first byte"
				             " its reader skips (26.1432). */")
				declined = [f"\tif ({skipped}) {{", "\t\treturn;", "\t}"]
			# A length a member of its own version is measured by, which an
			# older message has no more than that member (26.1792).
			if target.placement.since and within is None:
				held    = self._taken_view(taken)
				version = self._version(struct, target.placement, held)
				lines.extend([
					f"static inline situ_err_t "
					f"{ident(self.prefix, struct.name, local, 'set')}"
					f"({taken}, {ctype} value)",
					"{",
					f"\tif ({version} < {target.placement.since}u) {{",
					"\t\treturn SITU_ERR_VERSION;", "\t}",
					*self._versioned_bounds(target.placement, held),
					*[line.replace("\t\treturn;", "\t\treturn SITU_OK;")
					  for line in (*declined, *guard)],
					f"\t{store}",
					"\tsitu_msg_touch(msg);",
					*stale,
					"\treturn SITU_OK;",
					"}",
				])
				continue
			lines.extend([
				f"static inline void "
				f"{ident(self.prefix, struct.name, local, 'set')}"
				f"({taken}, {ctype} value)",
				"{",
				*declined,
				*(within or [*guard, f"\t{store}"]),
				"\tsitu_msg_touch(msg);",
				*stale,
				"}",
			])

		return lines

	def _descent(self, owner: ResolvedStruct, steps: list[str], view: str,
			refuse: str, first: int = 0, given: dict[str, str] | None = None,
			rest: bool = False) -> tuple[list[str], ResolvedStruct, str, dict[str, str] | None]:
		"""The lines that take `view`, of `owner`, down through `steps`, and
		the struct and the view they end at and what that struct's arguments
		are. Each step by the accessor of the view in hand, and `refuse` where
		the frame does not reach it.

		`given` is what `owner`'s own arguments are, where it is handed any.
		`rest` takes what is left of the frame and the least a step has to
		have, for a reader of one field: the accessor asks for the whole of
		it, and refused a field the frame held (26.2036)."""
		lines: list[str] = []
		for depth, step in enumerate(steps, first):
			found = self.resolved.find(f"{owner.name}.{step}")
			assert found is not None
			held  = found.placement
			at    = self._in_given(re.sub(
				r"\bview\b", view, self._base_expression(owner, held)), given) \
				if rest else ""
			room  = f"situ_remaining_u32({view}.limit, {at})"
			least = traverse.least_bytes(self.resolved.structs, held)
			lines += [
				"\tif (" + (f"{room} < {least}u\n\t    || " if least else "")
				+ f"situ_view_sub({view}, {at}, {room}, &in{depth})"
				" != SITU_OK) {",
				f"\t\t{refuse}",
				"\t}",
			] if rest else [
				f"\tif ({ident(self.prefix, owner.name, c_name(step), 'view')}"
				f"({view}, &in{depth}"
				f"{self._given_args(owner, found.placement, given)}) != SITU_OK) {{",
				f"\t\t{refuse}",
				"\t}",
			]
			# What it hands on is read where it stands, over the view in hand.
			inner = self.resolved.structs[found.placement.type_name or ""]
			given = dict(zip(
				map(self._argument_name, self._arguments(inner)),
				(self._in_given(one, given) for one in self._child_values(
					owner, found.placement, view))))
			view, owner = f"in{depth}", inner
		return lines, owner, view, given

	def _given_args(self, owner: ResolvedStruct, placement: Placement,
			given: dict[str, str] | None) -> str:
		"""The arguments of an accessor of `owner`'s member, each as what
		`given` says it is."""
		return self._in_given(self._member_args(owner, placement), given)

	@staticmethod
	def _in_given(text: str, given: dict[str, str] | None) -> str:
		"""`text`, written in a struct's own arguments, in its holder's."""
		return re.sub(r"\barg_\w+",
		              lambda name: (given or {}).get(name[0], name[0]), text)

	def _handed_as(self, struct: ResolvedStruct,
			outer: Placement) -> dict[str, str]:
		"""What each argument of `outer`'s struct is, said in `struct`."""
		return dict(zip(
			map(self._argument_name, self._arguments(
				self.resolved.structs[outer.type_name or ""])),
			self._child_values(struct, outer)))

	def _store_within(self, struct: ResolvedStruct,
			placement: Placement) -> list[str] | None:
		"""The store of a member of a nested struct the message places.

		Through that struct's view and in its own terms: its offset here
		counts from there, and stored at the parent's start it wrote `t` of
		`struct s { u8 c; u8 pre[c]; held h; u8 x[h.t]; }` over `c` (26.1393).
		None where a step on the way cannot be taken.
		"""
		if not plain_steps(struct, placement):
			return None
		steps = local_name(struct, placement).split(".")
		lines, owner, view, _ = self._descent(struct, steps[:-1], "view",
		                                      "return;")
		held = self.resolved.find(f"{owner.name}.{steps[-1]}")
		if held is None or held.placement.scalar is None:
			return None
		own   = held.placement
		store = self._store_statement(
			held.placement.scalar, own, self._value_base(owner, own), "value",
			offset=self._value_offset(own))
		fits  = self._fits(owner, own, self._scalar_bytes(held.placement.scalar))
		guard = ([] if fits is None else
		         [f"\tif (!({fits})) {{", "\t\treturn;", "\t}"])
		return [*[f"\tsitu_view_t in{depth};"
		          for depth in range(len(steps) - 1)],
		        "",
		        *lines,
		        *[re.sub(r"\bview\b", view, line)
		          for line in [*guard, f"\t{store}"]]]

	# -- one field ------------------------------------------------------

	def _explained(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		"""One member, and where it has no setter, why.

		Section 1: "A field that cannot be mutated in place does not get an
		in-place setter. The absence is deliberate, explained, and
		assertable." The explanation lived in `_scalar_set`, which a delimited
		or variable member never reaches -- so `http.request_line.method` had
		a pointer, a length, no setter and nothing saying so. Rust alone said
		it, from a setter emitter it calls for every member (26.35).

		A member with no accessor at all is left alone: the branch that
		declined it has already said why, and two refusals read as two
		problems.
		"""
		lines  = [*self._field(struct, entry),
		          *self._holds_view(struct, entry.placement)]
		mutate = entry.vector.get(Axis.MUTATE)

		if not lines or mutate.base in ("InPlaceFixed", "InPlaceSlack"):
			return lines
		if any("mutate is" in line or "No setter" in line or "No plain setter"
		       in line for line in lines):
			return lines
		# A pointer *is* the write path for a byte run, and the map says
		# `Shifting` because the run's length moves what follows rather than
		# because the bytes are unreachable. A ValueConverted run has no
		# pointer but is still read through its indexed getter, so it is
		# read-accessible-but-unwritable the same way -- and said so about
		# nobody until a `u16` utf16 run was the only unwritable member in a
		# schema (0044). Its own "No pointer accessor" note is the signal.
		if any("_ptr(" in line or "No accessor" in line
		       or "No pointer accessor" in line for line in lines):
			refusal = self._setter_refusal(entry)
			return lines if refusal is None else lines + ["", *refusal]

		return lines

	def _field(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		placement = entry.placement

		# An element entry describes every element of an array at once, so it
		# has no accessor of its own: the array field emits an indexed one.
		if placement.kind == "element":
			return []

		lines_bounds = self._value_bounds(struct, placement)
		body = self._field_body(struct, entry)

		# Here rather than inside `_field_body`, which is eleven early
		# returns deep and had this hanging off the last two of them: the
		# array branch and the scalar branch. So `[secret]` on a nested
		# struct, an array of structs, an `opaque` span or a text number
		# emitted no eraser at all and no "no debug accessor" note --
		# silently, since the attribute is accepted everywhere.
		#
		# The other three backends emit this from their own per-member
		# choke point and were correct for all five shapes; C was the
		# reference when zeroization was added to them (26.314) and so was
		# the one tree nobody re-read. This is that entry's own lesson
		# arriving where it came from.
		#
		# Not of one nothing here can place: `_field_body` said so, and the
		# eraser named the offset function it does not write (26.1833).
		if _has_attr(placement.attrs, "secret") and (
				placement.offset_bits is not None
				or self._offset_blocker(struct, placement) is None):
			body = body + self._secret_note(struct, entry)

		# After the body, because the stride is the lead plus the CONTENT and
		# a delimited member's content length is its own `_span_from`, which
		# the body emits. Nothing earlier calls it: a stride is read by the
		# members that follow this one and by the struct's extent, both of
		# which are emitted later still.
		if self._leads_here(struct, placement):
			body = body + self._stride_helpers(struct, placement)

		# A varint and a text number find themselves through their offset, and
		# their length is a term of the extent whether anything reads them.
		if placement.varint is not None or placement.radix is not None:
			body = body + self._measured_from(struct, placement, body)

		return lines_bounds + body if lines_bounds else body

	def _value_bounds(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`[min]`/`[max]` as macros a hand-written caller can share (26.125).

		The bound was stated once in the schema, enforced in `validate`, and
		reachable from nowhere else -- so code validating the same value
		before it crosses this wire (a CLI flag, a config key) restated the
		number and drifted. `VALUE_MIN`/`VALUE_MAX` rather than `MIN`/`MAX`,
		both because it is the *value's* domain rather than the field's byte
		size, and because a field named `size` would otherwise collide with
		the struct's own `SIZE_MIN`.
		"""
		low, high = declared_value_bounds(placement, self.resolved.layout.env)
		if low is None and high is None:
			return []

		scalar = placement.scalar
		assert scalar is not None
		suffix = "" if scalar.signed else "u"
		base   = macro(self.prefix, struct.name,
		               c_name(self._local(struct, placement)), "VALUE")
		lines  = [""]
		if low is not None:
			lines.append(f"#define {base}_MIN {low}{suffix}")
		if high is not None:
			lines.append(f"#define {base}_MAX {high}{suffix}")
		return lines

	def _delimited_tail(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The scan, and what may be said about the bytes it frames.

		One method because two dispatch paths reach it: an ordinary
		delimited member falls through to it, and a `sealed` region that
		ends at a delimiter is handed to it after its gate. Duplicating
		the three arms into the second caller is how this backend's
		dispatch has drifted from `traverse.classify` before (26.535).
		"""
		lines = self._delimited(struct, placement)
		if placement.radix is not None:
			lines.extend(self._text_number(struct, placement))
			lines.extend(self._text_value_helper(struct, placement))
		elif placement.codec is not None:
			# The bytes are the transform's output. A token comparison
			# over them would compare ciphertext, or stuffed text, to a
			# literal somebody wrote in the clear -- and the pointer is
			# not the value either, which is the one thing a caller has
			# to be told here (section 13.6).
			lines.extend(self._coded_delimited_note(struct, placement))
		else:
			lines.extend(self._token_compare(struct, placement))
			lines.extend(self._covered_pointer_note(struct, placement))
		return lines

	def _field_body(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		placement = entry.placement

		# A `parameter` is the caller's own value and occupies no bytes
		# (0050), so there is nothing here to read or write. The accessors
		# this branch declines are the reason every backend refused a
		# parameter until now: emitted, `_get` reads the offset the member
		# AFTER it begins at, and `_set` WRITES there -- over the first byte
		# of the member the argument sizes, through a name that says it is
		# setting the argument.
		#
		# Nor is a getter worth having with the right answer in it. The
		# caller passed the value in; handing it back is a second name for
		# something they hold.
		if placement.parameter:
			# "No accessor for" rather than a sentence naming the member
			# first, and not for tidiness: `codegen.doc` binds a comment
			# block to the declaration under it unless the block opens that
			# way, so any other wording would document the NEXT member --
			# which is the member this one sizes.
			return [
				"",
				f"/* No accessor for `{placement.name}`: it is a `parameter`,",
				" * which the caller supplies and which occupies no bytes.",
				" * The accessors of this struct that read it take it as a",
				" * trailing argument. */",
			]

		# A nested struct's members are emitted under their own struct, so only
		# the aggregate itself gets an accessor here. The interior of a sealed
		# region is the exception: its accessors take the gated view type, which
		# belongs to this struct, and the region's own type is a codec rather
		# than something with a section of its own. Checked before the reserved
		# case, or a nested reserved region would be noted twice.
		# An arm's members are nested by path and are this struct's to emit:
		# an arm is not a type, so there is no other section they could go in.
		# Each is guarded by the discriminant that selects its arm.
		if not_the_gates_to_read(struct, placement):
			return ["", f"/* No accessor for `{placement.path}`: an arm that may"
			        " not be there", " * holds it, or a struct whose place the"
			        " message decides, and that", " * one's own view reads"
			        " it (26.763, 26.1830). */"]
		if arm_of(struct, placement) is not None \
				and self._gate_type(struct, placement) is not None:
			return self._gated_arm_member(struct, placement)
		if traverse.keeps_its_accessors(self.resolved.structs, placement) \
				and traverse.in_an_own_arm(struct, placement):
			return self._versioned_member(struct, entry)
		guard = self._arm_guard(struct, placement)
		if guard is not None:
			return self._arm_member(struct, placement, *guard)

		# A field of an *element* of a run is the element type's to emit, not
		# this struct's. Inside a sealed region the interior loop reached them
		# and emitted `<run>_<field>_get(gate)` reading at the region's base --
		# element zero's field, under a name that reads as the run's. The
		# walk beside it (`_at`) is how a caller reaches an element, and then
		# the element type's own accessors answer: one way in, and a name that
		# says what it does (invariants 25 and 74).
		if "[]" in placement.path:
			return []
		if traverse.gated_by_its_own_type(placement):
			if placement.kind != "sealed":
				return []
			return ["", f"/* No gate here for `{placement.path}`: it is measured"
			        " from the struct",
			        " * that declares it, whose own view has one"
			        " (26.1392). */"]

		nested = "." in placement.path[len(struct.name) + 1 :]
		# A member of a nested struct inside a sealed region at an offset
		# that moves: it counts past runs of the nested struct's own, and the
		# sum called `_span_from` and `_extent_from` functions of members
		# nobody emits here (26.1452). Where it sits at a constant offset it
		# stays on the gate, as `p.len` of a `piece` does (26.761).
		if nested and placement.sealed_by is not None \
				and placement.offset_bits is None \
				and inside_a_nested_member(struct, self.resolved.structs,
				                           placement):
			return ["", f"/* No accessor for `{placement.path}`: it is inside"
			        " a nested struct of", " * a sealed region at an offset"
			        " the region's own struct cannot", " * compute. */"]
		if nested and placement.sealed_by is None:
			# One exception, and it is the read an expression needs. A member
			# of a nested struct that is a *text number* can drive a length --
			# `u8 name[header.namesize]` in a cpio entry -- and an expression
			# over it names `<outer>_<path>_value`, which the loop below emits
			# only for the struct's own members. The name was already right;
			# nothing emitted the function, so the generated C called
			# something that does not exist.
			#
			# Not a DELIMITED one, though, and that is the half this
			# missed. Its length is a scan, and both the scan accessor and
			# the span helper belong to the inner struct -- so the helper
			# emitted here named `situ_outer_held_n_len`, which nothing
			# defines, and the header did not compile. No schema had the
			# shape: every text driver in `example/` was delimited OR a
			# member of a nested struct and none was both, until json's
			# number became one.
			#
			# Nothing needs it. A caller reaches such a member through its
			# own struct's view -- `situ_number_value_significand(num)` --
			# and the helper exists only so an EXPRESSION can name
			# `<outer>_<path>_value` to drive a length, which requires a
			# constant offset the scan does not have.
			within = traverse.counted_digits_within(
				struct, self.resolved.structs, placement)
			if within is not None and (
					any(step.offset_bits is None for step in within)
					or self._nested_digits(struct, placement) is None):
				return self._viewed_text_value(struct, placement)
			# In a struct placed by `at` it is not where this struct's frame
			# says, and no expression may read it there (26.2034).
			if any(one.placement.located is not None
			       and placement.path.startswith(f"{one.placement.path}.")
			       for one in struct.entries):
				return []
			if placement.radix is not None \
					and placement.offset_bits is not None \
					and not placement.delimiters \
					and (placement.array_count is not None
					     or self._nested_digits(struct, placement) is not None):
				return self._text_value_helper(struct, placement)
			return []

		if placement.kind == "reserved":
			# No accessor, and one function all the same: `validate` has to
			# reach the bytes, and where the offset is a sum of lengths the
			# message chose there is nothing else that can resolve it. The
			# alternative was a second accumulation inside `validate`, which
			# is invariant 34 -- two places computing one offset will compute
			# it differently -- and this one saturates at the view already.
			lines = []
			if placement.offset_bits is None \
					and self._offset_blocker(struct, placement) is None:
				lines.extend(self._offset_function(struct, placement))
			return [*lines, *self._reserved_note(placement)]

		lines = ["", *self._field_comment(entry)]
		lines.extend(self._scale_macros(struct, placement))

		# A located member is reached from the message rather than from the
		# frame, so none of the offset machinery below applies to it: it has no
		# place in the offset chain and nothing follows it.
		if placement.located is not None:
			lines.extend(self._located_accessor(struct, placement))
			# Every unwritable member says why (26.35), and this one said
			# nothing: the view *is* the accessor here, so the branch that
			# writes the refusal for a plain member was never reached and
			# `bitmap_file.pixels` was the first member to reach this one.
			lines.extend(self._setter_refusal(entry) or [])
			return lines

		if placement.kind in ("tag", "checksum"):
			# A tag lands after everything it covers, so its own offset is
			# usually dynamic and has to be resolved before either its bytes or
			# its covered span can be reached.
			#
			# ...and where something before it has no computable extent, there
			# is no offset to emit and nothing after it to emit either: a tag
			# behind a region whose interior cannot be measured named an
			# offset function that was a comment, and `_ptr` called it. The
			# ordinary members ask this before emitting; the tag branch runs
			# before they do.
			if placement.offset_bits is None:
				blocker = self._offset_blocker(struct, placement)
				if blocker is not None:
					return lines + self._unresolvable_offset(placement, blocker)
				lines.extend(self._offset_function(struct, placement))
			# A tag is normally a byte string and `_array` gives it `len`,
			# `ptr` and `count` in bytes. A sub-byte checksum is one value
			# five bits wide, and that arithmetic divides by its element's
			# byte width: `crc_count` came out as `crc_len(view) / 0u`,
			# which gcc refuses outright. The bit-addressed getter is the
			# rest of 0046; until it exists the field places, the map
			# describes it, and this says so (26.371).
			# A sub-byte checksum is one value, not a byte string, so it
			# reads the way every other sub-byte field does -- the bit load
			# the runtime already has, which is what `endpoint` beside it
			# gets. `_array` is for the byte-string form and its arithmetic
			# divides by the element's byte width: `crc_count` came out as
			# `crc_len(view) / 0u`, which gcc refuses outright (26.371).
			if bit_addressed_tag(placement):
				lines.extend(self._scalar_get(struct, entry))
				lines.extend(self._sub_byte_tag_store(struct, placement))
				return lines
			lines.extend(self._array(struct, entry))
			return lines

		if placement.kind == "sealed":
			# Its offset first, where the data decides it. A sealed region is
			# a member and gets one -- but this branch returned before the
			# block that emits it, so a tag's covered span and `validate`
			# both named `<region>_offset` and the header did not compile.
			# The same omission the tag branch above documents, in the
			# construct the tag is usually over.
			if placement.offset_bits is None \
					and self._offset_blocker(struct, placement) is None:
				lines.extend(self._offset_function(struct, placement))
			lines.extend(self._sealed_gate(struct, entry))
			lines.extend(self._sealed_range(struct, placement))
			# A sealed region that ends at a delimiter is framed like any
			# other delimited member: the scan is over the ENCODED bytes,
			# which is the order 13.6 specifies. The gate is in ADDITION
			# to that, not instead of it.
			#
			# This backend does not use `traverse.classify`, which has
			# answered DELIMITED for `sealed` all along -- so when the
			# grammar gained `sealed ... until` the other three followed
			# the shared dispatch and C returned here, emitting call sites
			# for a scan nothing defined. The header would not compile,
			# which is the good failure; the delimited-`coded` case reaches
			# the same tail by falling through a branch guarded against
			# delimiters, and this is the route `sealed` had no equivalent
			# of (26.533, 26.535).
			if placement.delimiters:
				lines.extend(self._delimited_tail(struct, placement))
			return lines

		if placement.kind == "authenticated":
			lines.extend(self._authenticated_note(struct, entry))
			return lines

		if placement.kind == "marker":
			lines.extend(self._marker(struct, placement))
			return lines

		if placement.kind == "variant":
			lines.extend(self._variant_note(struct, placement))
			return lines

		if placement.kind == "tlv":
			# The offset function first, where the region is dynamically
			# placed: `first` reads from it, and the branch below that
			# emits it is past this return. A `tlv` region behind a
			# variable-length member -- CoAP's options, after a token
			# whose length the header declares -- named
			# `situ_coap_options_offset` and nothing defined it, which is
			# the fault the comment below this already describes for
			# every other kind (26.667).
			if placement.offset_bits is None:
				blocker = self._offset_blocker(struct, placement)
				if blocker is not None:
					return lines + self._unresolvable_offset(placement,
					                                         blocker)
				lines.extend(self._offset_function(struct, placement))
			lines.extend(self._tlv_region(struct, placement))
			return lines

		if placement.kind == "indexed":
			lines.extend(self._indexed_region(struct, placement))
			return lines

		if placement.kind == "opaque":
			if self._gate_type(struct, placement) is not None:
				return lines + self._ungated_scan_note(placement)
			# Its accessors name the offset function where the message places
			# it, and none was written: the header did not compile (26.1835).
			if placement.offset_bits is None:
				blocker = self._offset_blocker(struct, placement)
				if blocker is not None:
					return lines + self._unresolvable_offset(placement,
					                                         blocker)
				lines.extend(self._offset_function(struct, placement))
			lines.extend(self._region_note(struct, entry))
			return lines

		# A dynamically placed member needs its offset worked out at runtime
		# before anything can read it -- and where that cannot be worked out,
		# nothing else about the member can either. Emitting the accessors
		# anyway named an offset function that was never defined, which C
		# happens to refuse; a language that resolved it later would have
		# taken the wrong bytes instead.
		if self._leads_here(struct, placement):
			# Before the offset function, which calls it. The lead is what
			# makes the offset dynamic in the first place, so there is no
			# arrangement in which this comes later.
			lines.extend(self._lead_scan(struct, placement))

		if placement.offset_bits is None:
			blocker = self._offset_blocker(struct, placement)
			if blocker is not None:
				return lines + self._unresolvable_offset(placement, blocker)
			lines.extend(self._offset_function(struct, placement))

		# After the offset block, not before it. A varint at a dynamic offset
		# needs its own `_offset` emitted first -- the accessors below read
		# from it, and returning early named a function that was never
		# defined. The second varint of a pair is exactly that shape.
		if placement.varint is not None:
			lines.extend(self._varint_field(struct, placement))
			return lines

		# A text number with a width rather than a delimiter (8.6.2): three
		# digits, padded, and no scan at all.
		if placement.radix is not None and not placement.delimiters:
			if self._gate_type(struct, placement) is not None:
				return lines + self._ungated_scan_note(placement)
			lines.extend(self._fixed_text_number(struct, placement))
			# And the non-failing read, which the delimited form beside it has
			# always emitted. An expression over a text driver names
			# `<struct>_<field>_value` whichever form the driver takes, so
			# `decimal u32 n[4]; u16 d[n]` called a function nothing defined
			# -- generated C that does not compile, in a shape no schema here
			# has: every text driver in `example/` is either delimited or a
			# member of a nested struct, and those are the two cases that got
			# this helper.
			lines.extend(self._text_value_helper(struct, placement))
			return lines

		if placement.repeat_while is not None \
				or self._is_record_run(placement):
			walks = (self._repeat_while(struct, entry)
			         if placement.repeat_while is not None
			         else self._record_run(struct, placement))
			if self._gate_type(struct, placement) is not None:
				# How far it reaches places what follows the region; its
				# elements are the gate's to hand out, and were handed out
				# here to whoever held the plain view (26.1524).
				stem = ident(self.prefix, struct.name,
				             c_name(self._local(struct, placement)))
				return lines + measuring(walks, (f"{stem}_at", f"{stem}_next"))
			lines.extend(walks)
			lines.extend(self._run_index(struct, placement))
			return lines

		if placement.delimiters:
			if self._gate_type(struct, placement) is not None:
				return lines + self._ungated_scan_note(placement)
			return lines + self._delimited_tail(struct, placement)

		# A coded region with no delimiter. It fell through every branch
		# below and got a comment header and nothing else -- so the encoded
		# bytes of one were unreachable, which is a strange thing for a
		# treat-as-bytes region. The delimited case has had a pointer all
		# along, because the scan path emits one.
		if placement.kind == "coded" and not placement.delimiters:
			lines.extend(self._coded_region(struct, placement))
			return lines

		# A struct inside a sealed region. Its view was cut from the plain
		# `situ_view_t`, so `<region>_<member>_view` handed out the sealed
		# plaintext with no token, the bypass 26.571 closed for scanned
		# members -- and a run of them counted by a field beside it read
		# that field from outside the region, so its count was a constant
		# zero, or, for `x[c + 1]`, situc stopped on the unknown name `c`
		# in every language's drive layer (26.1452). Declined, as C++ and
		# Rust decline it; its scalars at fixed offsets stay on the gate.
		if placement.type_name in self.structs \
				and self._gate_type(struct, placement) is not None:
			return lines + [
				f"/* No accessor for `{placement.name}`: a {placement.type_name}"
				" inside a sealed region,",
				" * whose view would be cut from the plain view rather than the",
				" * gate, so reaching it would skip the token section 14.3",
				" * requires. */",
			]

		if placement.type_name in self.structs:
			if self._is_array(placement):
				lines.extend(self._element_view(struct, placement))
			else:
				lines.extend(self._sub_view(struct, placement))
				lines.extend(self._values_through(struct, placement))
				lines.extend(self._elements_through(struct, placement))
				lines.extend(self._reached_through(struct, placement))
			return lines

		# `data_sized` as well as the two spellings that name a count, because a
		# length written as arithmetic is an array too. `u16 d[n + 1]` set
		# neither `array_count` nor `sized_by`, fell through to the scalar case
		# below, and got a getter returning the first element -- no index, no
		# length, and every element after the first unreachable. The docstring
		# on `data_sized` names three places that asked this question and
		# answered it differently; this was a fourth.
		if placement.array_count is not None or placement.sized_by is not None \
				or data_sized(placement):
			lines.extend(self._array(struct, entry))
			lines.extend(self._covered_pointer_note(struct, placement))
			return lines

		lines.extend(self._scalar_get(struct, entry))
		lines.extend(self._scalar_set(struct, entry))
		return lines

	def _authenticated_note(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		"""A region with no accessor of its own, and a warning that matters.

		Its members keep their own accessors at their own offsets -- the block
		moves nothing. What it changes is the cost of writing them, and where a
		member is reached through a sub-view of another type that cost is not
		visible in that type's accessors, so it is said here.
		"""
		placement = entry.placement
		tags      = ", ".join(f"`{tag}`" for tag in placement.covered_by)

		return [
			f"/* COVERAGE: the bytes of `{placement.name}` are authenticated by",
			f" * {tags or 'no tag'}. Writing any of them through this struct's",
			" * coverage-aware setters marks the tag dirty; writing them through a",
			" * sub-view of another struct type does not, because that type has no",
			" * coverage of its own. Prefer the setters at the end of this",
			" * struct's section. */",
		]

	def _scale_macros(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Constants a caller needs to do the arithmetic situ will not do for it.

		Emitting `_SCALE` rather than a conversion function is the whole
		position on fixed point: the scale is exact and belongs in the header,
		while the conversion needs a type situ cannot choose for an embedded
		target.
		"""
		scalar = placement.scalar
		if scalar is None or placement.kind != "field":
			return []
		if "." in placement.path[len(struct.name) + 1:]:
			return []

		local = c_name(self._local(struct, placement))
		timed = next((spec for held, spec
		              in timed_members(self.schema, struct)
		              if held is placement), None)
		if timed is not None:
			# 26.1165: what the count is in, as a fraction of a second (or
			# of a month), and from when -- the constants and not the
			# conversion, for the reason `_SCALE` is one.
			return [
				f"#define {macro(self.prefix, struct.name, local, 'UNIT_NUM')} "
				f"{timed.numerator}ull",
				f"#define {macro(self.prefix, struct.name, local, 'UNIT_DEN')} "
				f"{timed.denominator}ull\t/* of a "
				f"{'month' if timed.calendar else 'second'} */",
				*([f"#define {macro(self.prefix, struct.name, local, 'EPOCH')} "
				   f"\"{timed.epoch}\""] if timed.epoch is not None else []),
			]

		if scalar.is_fixed_point:
			return [
				f"#define {macro(self.prefix, struct.name, local, 'FRAC_BITS')} "
				f"{scalar.frac_bits}u",
				f"#define {macro(self.prefix, struct.name, local, 'SCALE')} "
				f"{scalar.scale}",
			]
		if scalar.is_bcd:
			return [
				f"#define {macro(self.prefix, struct.name, local, 'DIGITS')} "
				f"{scalar.digits}u",
				f"#define {macro(self.prefix, struct.name, local, 'MAX')} "
				f"{scalar.decimal_max}u",
			]
		return []

	def _field_comment(self, entry: Resolved) -> list[str]:
		placement = entry.placement
		vector    = entry.vector
		offset    = vector.get(Axis.OFFSET).render()
		axes      = " ".join(
			f"{axis.value}={vector.get(axis).render()}"
			for axis in (Axis.SIZE, Axis.ALIGN, Axis.REPR, Axis.ATOMIC, Axis.MUTATE))

		lines = [
			f"/* {placement.path} : {placement.type_name}  at {offset}",
			f" * {axes}",
		]
		lines.extend(self._scale_note(placement))
		lines.append(" */")
		return lines

	def _scale_note(self, placement: Placement) -> list[str]:
		"""What the stored integer means, for a type where that needs saying."""
		scalar = placement.scalar
		if scalar is None:
			return []

		if scalar.is_fixed_point:
			return [" *",
			        " * The accessors carry the stored integer; the value it"
			        " means is that",
			        f" * divided by {scalar.scale}"
			        f" -- {scalar.frac_bits} fractional bits,"
			        f" {scalar.int_bits} integer.",
			        " * No floating point is generated: the target may have"
			        " none, and the",
			        " * scale is exact."]

		if scalar.is_bcd:
			return [" *",
			        f" * {scalar.digits} packed decimal digits: the accessors"
			        f" decode and encode,",
			        f" * and the value runs from 0 to {scalar.decimal_max}."]
		return []

	def _tlv_region(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A run of tag-length-value items, walked as the schema describes them.

		The walk is generated rather than called into: `situ.h` carries the
		primitives -- a varint read, a bounds-checked sub-view -- and the loop
		that knows what a tag decodes to and how each wire type sizes its value
		belongs to the schema. It used to be the other way round. A cursor with
		`tag >> 3` and protobuf's four wire types hardcoded sat in the runtime,
		generated code never called it, and the one test that used it
		hand-wrote the field dispatch that `known` already declares.

		Every item is found by walking from the start, which is what
		`access = Sequential` means and why the by-name accessors are O(n). The
		cursor is the honest shape of the construct.
		"""
		grammar = placement.tlv_grammar
		if grammar is None or not grammar.walkable:
			return self._unwalkable_tlv(placement)

		local = c_name(self._local(struct, placement))
		item  = ident(self.prefix, struct.name, local, "item_t")

		lines = self._tlv_item_type(struct, placement, grammar, item)
		lines.extend(self._tlv_read(struct, placement, grammar, item, local))
		lines.extend(self._tlv_cursor(struct, placement, grammar, item,
		                              local))
		lines.extend(self._tlv_by_name(struct, placement, grammar, item, local))
		lines.extend(self._tlv_typed(struct, placement, grammar, item, local))
		lines.extend(self._tlv_write(struct, placement, grammar, local))
		return lines

	def _tlv_write(self, struct: ResolvedStruct, placement: Placement,
			grammar: TlvGrammar, local: str) -> list[str]:
		"""Write one item from its parts: the tag, the value's extent, the value.

		The tag's encoder is derived from `tag_decode` (`situc.tlv_write`),
		and what the caller handed is held to the reader's own expressions:
		the tag composed is decoded as `_read` decodes it, and a part that
		does not come back -- a `wire` of 9 in three bits -- is refused
		rather than spilling into its neighbour. The value is held to the
		rule its selector chooses, so the item written is one `_read` reads
		back to the same parts, extent and bytes.
		"""
		tag_varint = self._tlv_tag_varint(placement)
		refused = tlv_write.writer_refusal(placement, grammar, tag_varint)
		write = ident(self.prefix, struct.name, local, "write")
		if refused is not None:
			return [f"/* No `{write}`: {refused}. */", ""]

		width = tlv_write.tag_bits(placement, tag_varint)
		found, _ = tlv_write.components(grammar, width)
		simple = not grammar.tag_decode
		handed = {one.name for one in found}
		params = ("uint64_t tag" if simple else
		          ", ".join(f"uint32_t {part_argument(one.name)}" for one in found))

		# An extended part (26.1262) puts a value its bits hold, and no
		# label, in the tag; any other as the first extension whose range
		# holds it -- its label in the tag, the value less the bias after.
		plans = tlv_write.extensions(grammar, found, width)
		inner = {one.name: part_argument(one.name) for one in found}
		for plan in plans:
			inner[plan.part] = f"situ_tag_{part_argument(plan.part)}"
		composed = "tag" if simple else " | ".join(
			f"((uint64_t){inner[one.name]} << {one.shift})" if one.shift
			else f"(uint64_t){inner[one.name]}" for one in found)
		lines = [
			f"/* Write one item of `{placement.name}` at `out`: the tag composed",
			" * from its parts, the value's extent where its rule writes one, and",
			" * the value. `*written` is the item's length.",
			" *",
			" * SITU_ERR_BOUNDS where `cap` cannot hold it; SITU_ERR_CONSTRAINT",
			" * where a part does not fit its bits, or the value is not one its",
			" * rule accepts. Parts the tag carries from item to item are the",
			" * caller's to compute: this writes the parts, not a running sum. */",
			f"static inline situ_err_t {write}(uint8_t *out, uint32_t cap,",
			f"\t\t{params},",
			"\t\tconst uint8_t *value, uint32_t value_len, uint32_t *written)",
			"{",
		]
		for plan in plans:
			value = part_argument(plan.part)
			reserved = [f"{value} >= {plan.direct}u"] + [
				f"{value} == {label}u" for label in plan.labels]
			lines += [f"\tuint32_t situ_tag_{value} = {value};",
			          f"\tuint64_t situ_ext_{value} = 0u;",
			          f"\tuint32_t situ_wide_{value} = 0u;",
			          f"\tif ({' || '.join(reserved)}) {{"]
			for index, (label, wide, bias) in enumerate(plan.cases):
				lines += [
					f"\t\t{'if' if index == 0 else '} else if'} ((uint64_t){value}"
					f" >= {bias}u && (uint64_t){value} - {bias}u <="
					f" {(1 << 8 * wide) - 1}u) {{",
					f"\t\t\tsitu_tag_{value}  = {label}u;",
					f"\t\t\tsitu_ext_{value}  = (uint64_t){value} - {bias}u;",
					f"\t\t\tsitu_wide_{value} = {wide}u;",
				]
			lines += ["\t\t} else {",
			          "\t\t\treturn SITU_ERR_CONSTRAINT;",
			          "\t\t}", "\t}"]
		if not simple:
			lines.append(f"\tconst uint64_t tag = {composed};")
		lines += ["\tuint32_t at = 0u;", "", "\t*written = 0u;"]
		if width < 64:
			lines += [f"\tif (tag > {(1 << width) - 1}u) {{",
			          "\t\treturn SITU_ERR_CONSTRAINT;", "\t}"]
		# Held to the reader's expressions, so the reader stays the one
		# authority on what a tag means.
		back = [f"(uint32_t)({part.source}) != {inner[part.name]}"
		        for part in grammar.tag_decode if part.name in handed]
		if back:
			lines += [f"\tif ({' || '.join(back)}) {{",
			          "\t\treturn SITU_ERR_CONSTRAINT;", "\t}"]
		lines.append("")

		# What a rule asks of the tag that the caller did not hand over --
		# CoAP's `escape` -- is computed as `_read` computes it.
		wanted = set()
		if grammar.selector is not None:
			wanted.add(grammar.selector)
		for rule in grammar.rules:
			if rule.kind == "computed" and rule.source is not None:
				wanted |= {part.name for part in grammar.tag_decode
				           if re.search(rf"\b{re.escape(part.name)}\b",
				                        rule.source)}
		derived = {part.name: f"situ_{c_name(part.name)}"
		           for part in grammar.tag_decode
		           if part.name in wanted and part.name not in handed}
		lines += [f"\tconst uint32_t {name} = (uint32_t)({part.source});"
		          for part in grammar.tag_decode
		          for name in [derived.get(part.name)] if name is not None]
		leaves = {one: part_argument(one) for one in handed} | derived

		lines += self._tlv_put_tag(placement, tag_varint, width)
		little = placement.endian is ast.Endian.LITTLE
		for plan in plans:
			value = part_argument(plan.part)
			lines += [
				f"\tif (situ_wide_{value} > cap - at) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				f"\tfor (uint32_t situ_i = 0u; situ_i < situ_wide_{value}; situ_i++) {{",
				f"\t\tconst uint32_t situ_shift = 8u * ("
				+ ("situ_i" if little else f"situ_wide_{value} - 1u - situ_i")
				+ ");",
				f"\t\tout[at + situ_i] = (uint8_t)(situ_ext_{value} >> situ_shift);",
				"\t}",
				f"\tat = at + situ_wide_{value};",
			]
		lines.append("")
		if grammar.selector is None:
			lines += self._tlv_put_length(grammar.length_type or "u8", "\t",
			                              placement)
		else:
			lines.append(f"\tswitch ({leaves[grammar.selector]}) {{")
			for rule in grammar.rules:
				if rule.label is None:
					continue
				lines.append(f"\tcase {rule.label}u:")
				lines += self._tlv_put_rule(struct, rule, tag_varint,
				                            placement, leaves)
			default = next((rule for rule in grammar.rules
			                if rule.label is None), None)
			lines.append("\tdefault:")
			if default is None:
				lines.append("\t\treturn SITU_ERR_CONSTRAINT;")
			else:
				lines += self._tlv_put_rule(struct, default, tag_varint,
				                            placement, leaves)
			lines.append("\t}")
		lines += [
			"",
			"\tif (value_len > cap - at) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"\tfor (uint32_t situ_i = 0u; situ_i < value_len; situ_i++) {",
			"\t\tout[at + situ_i] = value[situ_i];",
			"\t}",
			"\t*written = at + value_len;",
			"\treturn SITU_OK;",
			"}",
			"",
		]
		# One per `known` item whose parts the entry states (protobuf's
		# `username`: field 2, wire 2), so a caller names the item rather
		# than its numbers.
		for item, values in tlv_write.named(grammar, found):
			args = ", ".join(f"{value}u" for value in values)
			lines += [
				f"/* Write one `{item}` item: `{write}` with the parts the",
				" * schema's `known` entry states. */",
				f"static inline situ_err_t {write}_{c_name(item)}(uint8_t *out,"
				" uint32_t cap,",
				"\t\tconst uint8_t *value, uint32_t value_len, uint32_t *written)",
				"{",
				f"\treturn {write}(out, cap, {args}, value, value_len, written);",
				"}",
				"",
			]
		lines += self._tlv_put_typed(struct, placement, local)
		return lines

	def _typed_writes(self, placement: Placement
			) -> list[tlv_write.TypedWrite]:
		"""The region's items written from their value (26.1959)."""
		return tlv_write.typed(placement, self.schema, self.resolved.structs,
		                       self._tlv_tag_varint(placement))

	def _tlv_put_typed(self, struct: ResolvedStruct, placement: Placement,
			local: str) -> list[str]:
		"""A `known` item written from its value: `_value`'s other way round,
		and for a run of them the whole run in one item (26.1959)."""
		lines: list[str] = []
		width = tlv_write.tag_bits(placement, self._tlv_tag_varint(placement))
		for one in self._typed_writes(placement):
			held  = one.held
			known = held.known
			name  = ident(self.prefix, struct.name, local, "put",
			              c_name(known.name))
			write = ident(self.prefix, struct.name, local, "write",
			              c_name(known.name))
			ctype = self._typed_ctype(held)
			if not held.run:
				lines += [
					f"/* Write one `{known.name}` item holding `value`, one"
					f" `{known.type_name}`:",
					f" * `{write}` of its bytes. SITU_ERR_CONSTRAINT where",
					" * the type has no spelling for it. */",
					f"static inline situ_err_t {name}(uint8_t *out,"
					" uint32_t cap,",
					f"\t\t{ctype} value, uint32_t *written)",
					"{",
					f"\tuint8_t situ_held[{16 if held.element == 'varint' else held.width}];",
					*self._typed_put(held, placement, "value", "situ_held",
					                 f"sizeof situ_held", "\t",
					                 ["\t\t*written = 0u;",
					                  "\t\treturn SITU_ERR_CONSTRAINT;"]),
					f"\treturn {write}(out, cap, situ_held, situ_used, written);",
					"}",
					"",
				]
				continue
			fixed = held.element == "scalar"
			measured = ["\t\tconst uint32_t situ_used = "
			            f"situ_{varint_stem(held.varint)}_len("
			            f"{varint_measure(held.varint, 'situ_raw', 'u')});"] \
				if not fixed else []
			lines += [
				f"/* Write one `{known.name}` item holding the `count`"
				f" `{known.type_name}` at",
				" * `values`, one after another. SITU_ERR_BOUNDS where `cap`",
				" * cannot hold it, SITU_ERR_CONSTRAINT where the type has no",
				" * spelling for one of them. */",
				f"static inline situ_err_t {name}(uint8_t *out, uint32_t cap,",
				f"\t\tconst {ctype} *values, uint32_t count,"
				" uint32_t *written)",
				"{",
				f"\tconst uint64_t tag = {one.tag}u;",
				"\tuint32_t value_len = 0u;",
				"\tuint32_t at = 0u;",
				"",
				"\t*written = 0u;",
				*([f"\tif (count > cap / {held.width}u) {{",
				   "\t\treturn SITU_ERR_BOUNDS;", "\t}",
				   f"\tvalue_len = count * {held.width}u;"] if fixed else [
				   "\tfor (uint32_t situ_i = 0u; situ_i < count; situ_i++) {",
				   f"\t\tconst uint64_t situ_raw = {self._typed_raw(held, 'values[situ_i]')};",
				   *measured,
				   "",
				   *self._typed_fits(held, "situ_raw", "\t\t",
				                     ["\t\t\treturn SITU_ERR_CONSTRAINT;"]),
				   "\t\tif (situ_used > cap - value_len) {",
				   "\t\t\treturn SITU_ERR_BOUNDS;", "\t\t}",
				   "\t\tvalue_len = value_len + situ_used;",
				   "\t}"]),
				*self._tlv_put_tag(placement, self._tlv_tag_varint(placement),
				                   width),
				*self._tlv_put_length(one.length_type, "\t", placement),
				"\tif (value_len > cap - at) {",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				"\tfor (uint32_t situ_i = 0u; situ_i < count; situ_i++) {",
				*self._typed_put(held, placement, "values[situ_i]", "out + at",
				                 "cap - at", "\t\t",
				                 ["\t\t\treturn SITU_ERR_CONSTRAINT;"]),
				"\t\tat = at + situ_used;",
				"\t}",
				"\t*written = at;",
				"\treturn SITU_OK;",
				"}",
				"",
			]
		return lines

	def _typed_raw(self, held: TypedRead, value: str) -> str:
		"""`value` as the 64 bits its varint spells."""
		assert held.varint is not None
		if held.enum is not None and held.scalar is not None:
			value = f"({self._ctype(held.scalar)}){value}"
		if held.varint.transform is ast.VarintTransform.ZIGZAG:
			return f"situ_zigzag_encode({value})"
		if held.scalar is not None and held.scalar.signed:
			return f"(uint64_t)(int64_t){value}"
		return f"(uint64_t){value}"

	@staticmethod
	def _typed_fits(held: TypedRead, raw: str, indent: str,
			refuse: list[str]) -> list[str]:
		"""A number past what its varint may hold, refused."""
		assert held.varint is not None
		if held.varint.max_bits >= 64:
			return []
		return [f"{indent}if ({raw} > {(1 << held.varint.max_bits) - 1}u) {{",
		        *refuse, f"{indent}}}"]

	def _typed_put(self, held: TypedRead, placement: Placement, value: str,
			into: str, room: str, indent: str,
			refuse: list[str]) -> list[str]:
		"""`value` spelled at `into`, `situ_used` bytes of it."""
		if held.element == "varint":
			assert held.varint is not None
			tail = varint_put_tail(held.varint, "u")
			return [
				f"{indent}const uint64_t situ_raw = {self._typed_raw(held, value)};",
				f"{indent}const uint32_t situ_used = situ_"
				f"{varint_stem(held.varint)}_put({into}, {room},"
				f" situ_raw{tail});",
				"",
				*self._typed_fits(held, "situ_raw", indent, refuse),
				f"{indent}if (situ_used == 0u) {{", *refuse, f"{indent}}}",
			]
		assert held.scalar is not None
		one = tlv_read.element_placement(placement, held)
		if held.element == "number":
			little = placement.endian is ast.Endian.LITTLE
			return [
				f"{indent}const uint64_t situ_raw = (uint64_t){value};",
				f"{indent}uint32_t situ_used = 0u;",
				"",
				f"{indent}while (situ_used < {held.width}u"
				" && situ_raw >> (8u * situ_used) != 0u) {",
				f"{indent}\tsitu_used++;",
				f"{indent}}}",
				f"{indent}for (uint32_t situ_i = 0u; situ_i < situ_used; situ_i++) {{",
				f"{indent}\t{into}[situ_i] = (uint8_t)(situ_raw >> (8u * "
				+ ("situ_i" if little else "(situ_used - 1u - situ_i)") + "));",
				f"{indent}}}",
			]
		return [
			f"{indent}const uint32_t situ_used = {held.width}u;",
			"",
			f"{indent}{self._store_statement(held.scalar, one, into, value, 0)}"
			.replace(f"({into})[0u]", f"({into})[0]"),
		]

	def _tlv_put_fixed(self, width: int, value: str, indent: str,
			placement: Placement) -> list[str]:
		"""`value` in `width` bytes at `out + at`, in the region's order."""
		little = _order_suffix(placement.endian) != "be"
		suffix = {2: "16", 4: "32", 8: "64"}.get(width)
		if width == 1:
			put = [f"{indent}out[at] = (uint8_t){value};"]
		elif suffix is not None:
			order = _order_suffix(placement.endian)
			put = [f"{indent}situ_put_{order}{suffix}(out + at,"
			       f" (uint{suffix}_t){value});"]
		else:
			put = [f"{indent}out[at + {i}u] = (uint8_t)({value} >> "
			       f"{8 * i if little else 8 * (width - 1 - i)});"
			       for i in range(width)]
		return [f"{indent}if (cap - at < {width}u) {{",
		        f"{indent}\treturn SITU_ERR_BOUNDS;",
		        f"{indent}}}",
		        *put,
		        f"{indent}at = at + {width}u;"]

	def _tlv_put_tag(self, placement: Placement,
			tag_varint: ast.VarintDecl | None, width: int) -> list[str]:
		"""The tag, written as the type the schema named."""
		if placement.tlv_tag_bits is not None:
			return self._tlv_put_fixed((width + 7) // BITS_PER_BYTE, "tag",
			                           "\t", placement)
		tail = varint_put_tail(tag_varint, "u") if tag_varint else ""
		return [
			"\t{",
			f"\t\tconst uint32_t used = situ_{varint_stem(tag_varint)}_put("
			f"out + at, cap - at, tag{tail});",
			"",
			"\t\tif (used == 0u) {",
			"\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t}",
			"\t\tat = at + used;",
			"\t}",
		]

	def _tlv_put_length(self, length_type: str, indent: str,
			placement: Placement) -> list[str]:
		"""`prefixed(T)`: the value's length in T, ahead of it."""
		declared = next((decl for decl in self.schema.varints()
		                 if decl.name == length_type), None)
		if declared is not None:
			bound = ([f"{indent}if ((uint64_t)value_len >"
			          f" {(1 << declared.max_bits) - 1}u) {{",
			          f"{indent}\treturn SITU_ERR_CONSTRAINT;",
			          f"{indent}}}"] if declared.max_bits < 32 else [])
			return [
				*bound,
				f"{indent}{{",
				f"{indent}\tconst uint32_t used = situ_{varint_stem(declared)}"
				f"_put(out + at, cap - at, value_len"
				f"{varint_put_tail(declared, 'u')});",
				"",
				f"{indent}\tif (used == 0u) {{",
				f"{indent}\t\treturn SITU_ERR_BOUNDS;",
				f"{indent}\t}}",
				f"{indent}\tat = at + used;",
				f"{indent}}}",
			]
		scalar = lookup(length_type)
		width  = (scalar.bits + 7) // 8 if scalar is not None else 1
		bound  = ([f"{indent}if (value_len > {(1 << (8 * width)) - 1}u) {{",
		           f"{indent}\treturn SITU_ERR_CONSTRAINT;",
		           f"{indent}}}"] if width < 4 else [])
		return [*bound, *self._tlv_put_fixed(width, "value_len", indent,
		                                     placement)]

	def _tlv_put_rule(self, struct: ResolvedStruct, rule: ValueRule,
			tag_varint: ast.VarintDecl | None, placement: Placement,
			leaves: dict[str, str]) -> list[str]:
		"""One arm of the writer's dispatch: the value held to its rule."""
		if rule.kind == "fixed":
			return [f"\t\tif (value_len != {rule.size}u) {{",
			        "\t\t\treturn SITU_ERR_CONSTRAINT;",
			        "\t\t}",
			        "\t\tbreak;"]
		if rule.kind == "computed":
			assert rule.source is not None
			rendered = self._over_fields(struct, rule.source, "out",
			                             bounded=True, extra=leaves)
			return [f"\t\tif ((uint32_t)situ_nonneg_u32({rendered})"
			        " != value_len) {",
			        "\t\t\treturn SITU_ERR_CONSTRAINT;",
			        "\t\t}",
			        "\t\tbreak;"]
		if rule.kind == "self_delimiting":
			# The value measures itself, so it has to be exactly one: the
			# bytes it occupies are what `_read` would take it to be.
			return [
				"\t\t{",
				"\t\t\tuint64_t carried = 0;",
				f"\t\t\tif (situ_{varint_stem(tag_varint)}_get(value,"
				f" value_len, {varint_limits(tag_varint, 'u')}, &carried)"
				" != value_len || value_len == 0u) {",
				"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
				"\t\t\t}",
				"\t\t}",
				"\t\tbreak;",
			]
		if rule.kind == "error":
			return ["\t\treturn SITU_ERR_CONSTRAINT;"]
		return [*self._tlv_put_length(rule.length_type or "u8", "\t\t",
		                              placement),
		        "\t\tbreak;"]

	def _unwalkable_tlv(self, placement: Placement) -> list[str]:
		"""A region that does not describe how to find its own items."""
		return [
			f"/* No accessors for `{placement.name}`: the region says how its",
			" * items are tagged and not how long their values are, so a walk",
			" * has nowhere to put the second item. Give it a `value_size`",
			" * dispatch, or a `length_type` for the simple form. */",
		]

	def _tlv_tag_varint(self, placement: Placement) -> ast.VarintDecl | None:
		"""The tag's declaration, which says how long it may be and how it is
		read: a schema that bounds its tags at 16 bits gets a bound the walk
		can use, and one that does not is not silently held to protobuf's.
		"""
		return next((decl for decl in self.schema.varints()
		             if decl.name == placement.tlv_tag_varint), None)

	@staticmethod
	def _tlv_spelled(declared: "ast.VarintDecl | None", held: str,
			indent: str) -> list[str]:
		"""A `minimal` tag or length in its one spelling (26.1572): `30 81 01
		05` is no DER, whose schema says `minimal`, and every reader took
		it for `30 01 05`. Asked once the bytes it counts are there."""
		if declared is None or not declared.minimal:
			return []
		return [
			f"{indent}if (used != situ_{varint_stem(declared)}_len("
			f"{varint_measure(declared, held, 'u')})) {{",
			f"{indent}\treturn SITU_ERR_CONSTRAINT;",
			f"{indent}}}",
		]

	def _tlv_tag_read(self, placement: Placement,
			tag_varint: ast.VarintDecl | None) -> list[str]:
		"""The tag, read as the type the schema named.

		A declared varint by its own encoding; a SCALAR as that scalar, in
		the region's byte order. The second case read a 64-bit leb128 until
		26.664 -- the width came from a varint declaration and a scalar has
		none -- so `tag_type = u8` consumed two bytes for any tag at or
		above 0x80, which is every CoAP option delta of 8 or more.
		"""
		bits = placement.tlv_tag_bits
		if bits is None:
			return [
				f"\tused = situ_{varint_stem(tag_varint)}_get(situ_base(view)"
				f" + at, situ_remaining_u32(view.limit, at),"
				f" {varint_limits(tag_varint, 'u')}, &tag);",
				"\tif (used == 0u) {",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				*self._tlv_spelled(tag_varint, "tag", "\t"),
			]

		width = (bits + 7) // BITS_PER_BYTE
		return [
			f"\tif (situ_remaining_u32(view.limit, at) < {width}u) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			f"\ttag  = (uint64_t)"
			f"{self._fixed_length_read(width, placement.endian, placement)};",
			f"\tused = {width}u;",
		]

	def _tlv_item_type(self, struct: ResolvedStruct, placement: Placement,
			grammar: TlvGrammar, item: str) -> list[str]:
		"""The cursor: one item's extent, and what its tag decoded to.

		The decoded parts are members named by the schema. That is the point of
		reading the item grammar: `field` and `wire` are this schema's words for
		them, and a backend that invented its own would be describing protobuf
		rather than the region in front of it.
		"""
		parts = [f"\tuint32_t    {part_name(part.name)};"
		         f"\t/* {part.source} */" for part in grammar.tag_decode]
		parts += [f"\tuint32_t    {part_name(part.name)};"
		          f"\t/* carried: {part.source} */"
		          for part in grammar.tag_running]

		return [
			f"/* One item of `{placement.name}`, and where the next one starts.",
			" *",
			" * `at` and `next` bound the item; `value_at` and `value_len` bound",
			" * its value. Both are offsets into the same view, so nothing here",
			" * outlives the bytes it describes. */",
			f"typedef struct {{",
			"\tsitu_view_t view;",
			"\tuint32_t    at;",
			"\tuint32_t    next;",
			f"\tuint64_t    tag;\t/* the raw tag, as read */",
			*parts,
			"\tuint32_t    value_at;",
			"\tuint32_t    value_len;",
			f"}} {item};",
			"",
		]

	def _tlv_held(self, placement: Placement, part: TagPart) -> str:
		"""A part as the 32 bits an item has for it: the largest of them for
		one past them, which is no field `known` names (26.1955)."""
		grammar = placement.tlv_grammar
		assert grammar is not None
		if part.name in tlv_wide_parts(grammar, self._tlv_tag_varint(placement),
		                               placement.tlv_tag_bits):
			return (f"({part.source}) > UINT32_MAX ? UINT32_MAX"
			        f" : (uint32_t)({part.source})")
		return f"(uint32_t)({part.source})"

	def _tlv_carried(self, struct: ResolvedStruct, grammar: TlvGrammar,
			part: TagPart) -> str:
		"""One carried value, over `previous` and this item's own parts.

		Bounded leaves and one clamp (14.2b), as a size expression is: the
		parts come off a tag the message chose, and a sum over a region's
		worth of them is exactly where a 32-bit accumulator would wrap.
		"""
		leaves = {one.name: f"out->{part_name(one.name)}"
		          for one in grammar.tag_decode}
		leaves["previous"] = f"{c_name(part.name)}_in"
		return "situ_nonneg_u32(" + self._over_fields(
			struct, part.source, "out", bounded=True, extra=leaves) + ")"

	def _tlv_read(self, struct: ResolvedStruct, placement: Placement,
			grammar: TlvGrammar, item: str, local: str) -> list[str]:
		"""Read the item at `at`: its tag, its parts, and where its value ends."""
		read     = ident(self.prefix, struct.name, local, "read")
		tag_varint = self._tlv_tag_varint(placement)

		# The parts are named by the schema, so how wide the column has to be
		# is not knowable until here.
		assigned = ["view", "at", "tag"] + [part_name(part.name)
		                                    for part in grammar.tag_decode] \
		                                 + [part_name(part.name)
		                                    for part in grammar.tag_running]
		width    = max(len(name) for name in assigned)
		stored   = [f"\tout->{name.ljust(width)} = {value};" for name, value in
		            (("view", "view"), ("at", "at"), ("tag", "tag"))]
		stored  += [f"\tout->{part_name(part.name).ljust(width)}"
		            f" = {self._tlv_held(placement, part)};"
		            for part in grammar.tag_decode]
		# The carried values, after the parts, because each reads them. The
		# parts are locals rather than `out->` reads here only in the sense
		# that `out` is already written: order is the dependency.
		# Parts whose value is, for some values, in bytes after the tag
		# (26.1262): read before the carried values, which sum them, and
		# counted in `used`, so the value starts after them.
		stored  += self._tlv_extensions(grammar, placement)
		stored  += [f"\tout->{part_name(part.name).ljust(width)}"
		            f" = (uint32_t){self._tlv_carried(struct, grammar, part)};"
		            for part in grammar.tag_running]

		carried = "".join(f"uint32_t {c_name(part.name)}_in, "
		                  for part in grammar.tag_running)
		carries = [
			" *",
			*[f" * `{c_name(part.name)}_in` is `{part.name}` for the item"
			  f" before this one, and 0" for part in grammar.tag_running],
			*[f" * before the first: the value is carried rather than read,"
			  f" so an item" for part in grammar.tag_running[:1]],
			*[" * reached by offset alone cannot have one."
			  for part in grammar.tag_running[:1]],
		] if grammar.tag_running else []

		lines = [
			f"/* Read the item at `at`. SITU_ERR_BOUNDS where the region ends or",
			" * an item runs past it; SITU_ERR_CONSTRAINT for a wire type this",
			" * schema does not describe.",
			*carries,
			" */",
			f"static inline situ_err_t {read}(situ_view_t view, uint32_t at,",
			f"\t\t{carried}{item} *out)",
			"{",
			"\tuint64_t tag  = 0;",
			"\tuint32_t used = 0u;",
			"\tuint32_t size = 0u;",
			"",
			"\tif (at >= view.limit) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"",
			*self._tlv_tag_read(placement, tag_varint),
			"",
			# Not an item: the tag `end` names closes the region, and the
			# walk stops there as at the region's end (26.1261).
			*([f"\tif (tag == {grammar.end}u) {{",
			   "\t\treturn SITU_ERR_BOUNDS;",
			   "\t}"] if grammar.end is not None else []),
			*stored,
			"\tat = at + used;",
			"",
		]
		if grammar.end is not None:
			reading = [line.replace("return SITU_ERR_BOUNDS;", "return 0u;")
			           for line in self._tlv_tag_read(placement, tag_varint)]
			lines = [
				f"/* The length of `{placement.name}`'s end tag at `at`, or 0 where",
				" * the bytes there are not it. */",
				f"static inline uint32_t "
				f"{ident(self.prefix, struct.name, local, 'end_len')}"
				"(situ_view_t view, uint32_t at)",
				"{",
				"\tuint64_t tag  = 0;",
				"\tuint32_t used = 0u;",
				"",
				*reading,
				f"\treturn tag == {grammar.end}u ? used : 0u;",
				"}",
				"",
			] + lines

		lines.extend(self._tlv_value_extent(struct, grammar, tag_varint,
		                                    placement))
		lines.extend([
			"",
			"\tif (size > situ_remaining_u32(view.limit, at)) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"",
			"\tout->value_at  = at;",
			"\tout->value_len = size;",
			"\tout->next      = at + size;",
			"\treturn SITU_OK;",
			"}",
			"",
		])
		return lines

	def _tlv_extensions(self, grammar: TlvGrammar,
			placement: Placement) -> list[str]:
		"""`tag_extend`: a part holding one of the values named takes its
		value from the scalar after the tag (and after any extension read
		before it), plus the bias -- CoAP's 13 and 14 (26.1262)."""
		lines: list[str] = []
		for part, cases in grammar.extend:
			field = f"out->{part_name(part)}"
			for index, (label, wide, bias) in enumerate(cases):
				read = (self._fixed_length_read(wide, placement.endian,
				                                placement)
				        .replace("(view) + at)", "(view) + at + used)")
				        .replace("[at + ", "[at + used + ")
				        .replace("[at]", "[at + used]"))
				lines += [
					f"\t{'if' if index == 0 else '} else if'} ({field} == {label}u) {{",
					f"\t\tif (situ_remaining_u32(view.limit, at + used) < {wide}u) {{",
					"\t\t\treturn SITU_ERR_BOUNDS;",
					"\t\t}",
					*([f"\t\t{field} = {read} > {0xFFFFFFFF - bias}u",
					   f"\t\t\t? UINT32_MAX : (uint32_t){read} + {bias}u;"]
					  if wide >= 4 else
					  [f"\t\t{field} = (uint32_t){read} + {bias}u;"]),
					f"\t\tused = used + {wide}u;",
				]
			if cases:
				lines.append("\t}")
		return lines

	def _tlv_value_extent(self, struct: ResolvedStruct, grammar: TlvGrammar,
			tag_varint: ast.VarintDecl | None, placement: Placement) -> list[str]:
		"""Where the value ends, dispatched exactly as the schema dispatches it.

		The simple form has no dispatch: one `length_type` sizes every value,
		so there is nothing to switch on.
		"""
		if grammar.selector is None:
			return self._tlv_prefixed_size(grammar.length_type or "u8", "\t",
			                               placement)

		lines = [f"\tswitch (out->{part_name(grammar.selector)}) {{"]
		for rule in grammar.rules:
			if rule.label is None:
				continue
			lines.append(f"\tcase {rule.label}u:")
			lines.extend(self._tlv_one_rule(struct, grammar, rule, tag_varint,
			                                placement))

		default = next((rule for rule in grammar.rules if rule.label is None), None)
		lines.append("\tdefault:")
		if default is None or default.kind == "error":
			lines.extend([
				"\t\t/* `default: error`: a wire type this schema does not",
				"\t\t * describe, so where the value ends is not knowable. */",
				"\t\treturn SITU_ERR_CONSTRAINT;",
			])
		else:
			lines.extend(self._tlv_one_rule(struct, grammar, default, tag_varint,
			                                placement))
		lines.append("\t}")
		return lines

	def _tlv_one_rule(self, struct: ResolvedStruct, grammar: TlvGrammar,
			rule: ValueRule, tag_varint: ast.VarintDecl | None,
			placement: Placement) -> list[str]:
		"""One arm of the dispatch, sizing a value the way section 9.5 says."""
		if rule.kind == "fixed":
			return [f"\t\tsize = {rule.size}u;", "\t\tbreak;"]

		if rule.kind == "computed":
			# The tag's own parts are the leaves, already stored on `out`.
			# Bounded leaves, signed arithmetic, one clamp (14.2b): a part is
			# whatever the tag said, so `length + 13` on a lying tag would
			# otherwise wrap and size the value small enough to fit.
			assert rule.source is not None
			rendered = self._over_fields(
				struct, rule.source, "out", bounded=True,
				extra = {part.name: f"out->{part_name(part.name)}"
				         for part in grammar.tag_decode})
			return [f"\t\tsize = (uint32_t)situ_nonneg_u32({rendered});",
			        "\t\tbreak;"]

		if rule.kind == "error":
			return ["\t\treturn SITU_ERR_CONSTRAINT;"]

		if rule.kind == "self_delimiting":
			# The value carries its own extent, so reading it *is* measuring
			# it: the bytes it occupies are the bytes the read consumed.
			return [
				"\t\t{",
				"\t\t\tuint64_t carried = 0;",
				f"\t\t\tused = situ_{varint_stem(tag_varint)}_get(situ_base(view)"
				f" + at, situ_remaining_u32(view.limit, at),"
				f" {varint_limits(tag_varint, 'u')}, &carried);",
				"\t\t\tif (used == 0u) {",
				"\t\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t\t}",
				*self._tlv_spelled(tag_varint, "carried", "\t\t\t"),
				"\t\t\tsize = used;",
				"\t\t}",
				"\t\tbreak;",
			]

		return [*self._tlv_prefixed_size(rule.length_type or "u8", "\t\t",
		                                 placement),
		        "\t\tbreak;"]

	def _tlv_prefixed_size(self, length_type: str, indent: str,
			placement: Placement) -> list[str]:
		"""`prefixed(T)`: a length in T, then that many bytes.

		The length is read where the value would start, and the value starts
		after it -- so `at` moves twice for one item, which is the shape that
		makes a length prefix different from a fixed width.
		"""
		declared = next((decl for decl in self.schema.varints()
		                 if decl.name == length_type), None)

		if declared is not None:
			return [
				f"{indent}{{",
				f"{indent}\tuint64_t length = 0;",
				f"{indent}\tused = situ_{varint_stem(declared)}_get(situ_base(view)"
				f" + at, situ_remaining_u32(view.limit, at),"
				f" {varint_limits(declared, 'u')}, &length);",
				f"{indent}\tif (used == 0u) {{",
				f"{indent}\t\treturn SITU_ERR_BOUNDS;",
				f"{indent}\t}}",
				f"{indent}\tat = at + used;",
				f"{indent}\tif (length > (uint64_t)(situ_remaining_u32(view.limit, at))) {{",
				f"{indent}\t\treturn SITU_ERR_BOUNDS;",
				f"{indent}\t}}",
				*self._tlv_spelled(declared, "length", indent + "\t"),
				f"{indent}\tsize = (uint32_t)length;",
				f"{indent}}}",
			]

		scalar = lookup(length_type)
		width  = (scalar.bits + 7) // 8 if scalar is not None else 1
		return [
			f"{indent}{{",
			f"{indent}\tif (situ_remaining_u32(view.limit, at) < {width}u) {{",
			f"{indent}\t\treturn SITU_ERR_BOUNDS;",
			f"{indent}\t}}",
			f"{indent}\tsize = "
			f"{self._fixed_length_read(width, placement.endian, placement)};",
			f"{indent}\tat = at + {width}u;",
			f"{indent}}}",
		]

	def _fixed_length_read(self, width: int,
			endian: ast.Endian | None,
			placement: Placement | None = None) -> str:
		"""A length prefix or a tag of a fixed width, in the region's order.

		A region whose order comes from an `endian_marker` has no static
		answer, and reading it statically is 26.833: the tag was read one
		way here and another way by the other backends, whatever the
		marker said. The predicate is the one the field reads use.
		"""
		suffix = {2: "16", 4: "32", 8: "64"}.get(width)
		if suffix is None and width > 1:
			# `length_type = u24` read its first byte alone, so `00 00 08`
			# was a length of zero here and eight in Rust and Python.
			big    = _composed(width, little=False)
			little = _composed(width, little=True)
			if placement is not None and placement.marker is not None:
				predicate = self._marker_predicate(placement)
				return f"(uint32_t)({predicate} ? {little} : {big})"
			return f"(uint32_t){little if _order_suffix(endian) == 'le' else big}"
		if suffix is None:
			return "(uint32_t)situ_base(view)[at]"
		if placement is not None and placement.marker is not None:
			predicate = self._marker_predicate(placement)
			return (f"(uint32_t)({predicate}"
			        f" ? situ_get_le{suffix}(situ_base(view) + at)"
			        f" : situ_get_be{suffix}(situ_base(view) + at))")
		order = _order_suffix(endian)
		return f"(uint32_t)situ_get_{order}{suffix}(situ_base(view) + at)"

	def _typed_check(self, typed: TypedTag, keyed: str,
			selector: str | None) -> list[str]:
		"""A known value held to its `type` (26.1167): a whole number of
		elements, each holding its struct's own checks -- or one struct
		over the whole of it (26.1956)."""
		width = typed.element_bytes
		if typed.fills:
			assert typed.struct is not None
			wired = (f" && item.{part_name(selector)} == {typed.wire}u"
			         if selector and typed.wire is not None else "")
			asked = f"{ident(self.prefix, typed.struct, 'validate')}(situ_one)"
			if typed.bound is not None:
				asked = (f"{ident(self.prefix, typed.struct, 'check_within')}"
				         "(situ_one, NULL, situ_deep + 1u)")
			return [
				f"\t\tif ({keyed} == {typed.tag}u{wired}) {{",
				"\t\t\tsitu_view_t situ_one;",
				"\t\t\tsitu_err_t situ_held = situ_view_sub(view,"
				" item.value_at, item.value_len, &situ_one);",
				"",
				# Refused rather than followed, so that the stack is what
				# the schema says and not what the message does.
				*([f"\t\t\tif (situ_deep >= {typed.bound}u) {{",
				   "\t\t\t\treturn "
				   + ("SITU_ERR_CONSTRAINT;" if typed.malformed
				      else "SITU_ERR_DEPTH;"),
				   "\t\t\t}"] if typed.bound is not None else []),
				"\t\t\tif (situ_held == SITU_OK) {",
				f"\t\t\t\tsitu_held = {asked};",
				"\t\t\t}",
				"\t\t\tif (situ_held != SITU_OK) {",
				"\t\t\t\treturn situ_held;",
				"\t\t\t}",
				"\t\t}"]
		if typed.most is not None:
			return [f"\t\tif ({keyed} == {typed.tag}u"
			        f" && item.value_len > {typed.most}u) {{",
			        "\t\t\treturn SITU_ERR_CONSTRAINT;",
			        "\t\t}"]
		lines = [f"\t\tif ({keyed} == {typed.tag}u) {{",
		         f"\t\t\tif (item.value_len % {width}u != 0u) {{",
		         "\t\t\t\treturn SITU_ERR_CONSTRAINT;",
		         "\t\t\t}"]
		if typed.struct is not None:
			check = ident(self.prefix, typed.struct, "validate")
			lines += [
				"\t\t\tfor (uint32_t situ_k = 0u; situ_k < item.value_len;"
				f" situ_k += {width}u) {{",
				"\t\t\t\tsitu_view_t situ_one;",
				"\t\t\t\tsitu_err_t situ_held = situ_view_sub(view,"
				f" item.value_at + situ_k, {width}u, &situ_one);",
				"",
				"\t\t\t\tif (situ_held == SITU_OK) {",
				f"\t\t\t\t\tsitu_held = {check}(situ_one);",
				"\t\t\t\t}",
				"\t\t\t\tif (situ_held != SITU_OK) {",
				"\t\t\t\t\treturn situ_held;",
				"\t\t\t\t}",
				"\t\t\t}"]
		return lines + ["\t\t}"]

	def _tlv_cursor(self, struct: ResolvedStruct, placement: Placement,
			grammar: TlvGrammar, item: str, local: str) -> list[str]:
		"""`first` and `next`: the region walked from its own start."""
		read  = ident(self.prefix, struct.name, local, "read")
		first = ident(self.prefix, struct.name, local, "first")
		nxt   = ident(self.prefix, struct.name, local, "next")
		count = ident(self.prefix, struct.name, local, "count")
		whole = ident(self.prefix, struct.name, local, "whole")
		ends  = ident(self.prefix, struct.name, local, "end_len")
		base  = self._base_expression(struct, placement, gated=False)
		# The tag `find` matches on, decision 0023's part or the raw tag,
		# held against every tag `known` names (26.738).
		admitted = tlv_admitted_tags(placement)
		keyed    = (f"item.{part_name(grammar.identity)}" if grammar.identity
		            else "item.tag")
		unknown  = " && ".join(f"{keyed} != {tag}u" for tag in admitted or ())
		# One counter per tag `known` admits once, in the same walk (26.740).
		single   = tlv_single_tags(placement)
		# `ordering = ascending`: identities never decrease (26.741).
		ordered  = placement.tlv_ordered
		# A known value held to its `type` (26.1167).
		typed    = tlv_typed_tags(self.schema, placement,
		                          self.resolved.structs)
		deep     = any(one.bound is not None for one in typed)

		# A carried value starts at zero and is handed on by `next`. The
		# seed is what makes the walk the only way to a number: a caller
		# with an offset and no chain has nothing to pass.
		seeds  = "".join("0u, " for _ in grammar.tag_running)
		onward = "".join(f"item->{part_name(part.name)}, "
		                 for part in grammar.tag_running)
		carried_note = ([" *",
		                 " * The carried values start at zero here, which is"
		                 " what makes the",
		                 " * first item's own delta its first number."]
		                if grammar.tag_running else [])

		return [
			f"/* The first item, or SITU_ERR_BOUNDS if the region is empty.",
			*carried_note,
			" */",
			f"static inline situ_err_t {first}(situ_view_t view, {item} *out)",
			"{",
			f"\treturn {read}(view, {base}, {seeds}out);",
			"}",
			"",
			f"/* The item after this one. The cursor carries its own view, so",
			" * walking needs nothing the caller has to keep in step. */",
			f"static inline situ_err_t {nxt}({item} *item)",
			"{",
			*([f"\t{item} held = *item;",
			   "",
			   f"\treturn {read}(held.view, held.next, "
			   + "".join(f"held.{part_name(part.name)}, "
			             for part in grammar.tag_running)
			   + "item);"]
			  if grammar.tag_running else
			  [f"\treturn {read}(item->view, item->next, item);"]),
			"}",
			"",
			f"/* How many items are present. A walk, like everything else here:",
			" * nothing in the region records a count. */",
			f"static inline uint32_t {count}(situ_view_t view)",
			"{",
			f"\t{item} item;",
			f"\tuint32_t n = 0u;",
			f"\tsitu_err_t err = {first}(view, &item);",
			"",
			"\twhile (err == SITU_OK) {",
			"\t\tn   = n + 1u;",
			f"\t\terr = {nxt}(&item);",
			"\t}",
			"\treturn n;",
			"}",
			"",
			# What `check` asks, and the count cannot say: the walk above
			# stops at the first item it cannot read and counts what came
			# before, so a truncated item and a `default: error` arm both
			# read as the region ending there. Nothing validated a region
			# at all, so `example/protobuf` passed a cut varint, a value
			# claiming five bytes and holding two, and a wire type its own
			# schema declares an error -- each as zero items (26.737).
			f"/* Whether the items fill the region exactly: SITU_OK where the",
			" * walk ends at the region's end, and otherwise the error that",
			" * stopped it -- SITU_ERR_BOUNDS for an item the frame cuts short,",
			" * SITU_ERR_CONSTRAINT for one the schema says is an error"
			+ (", or" if admitted or single or ordered else ". */"),
			*([" * for a tag outside `known`, which `unknown = error` refuses",
			   " * (26.738)" + (", or" if single or ordered else ". */")]
			  if admitted else []),
			*([" * for a second item with a tag `duplicate_tags = error` admits",
			   " * once (26.740)" + (", or" if ordered else ". */")]
			  if single else []),
			*([" * for an item out of `ordering = ascending` order (26.741). */"]
			  if ordered else []),
			# Declared here as well: the struct a value holds may come
			# after this one in the schema, and its prototype with it.
			*sorted({("static inline " if self._imported(one.struct) else "")
			         + (f"situ_err_t {ident(self.prefix, one.struct, 'validate')}"
			            "(situ_view_t view);" if one.bound is None else
			            f"situ_err_t {ident(self.prefix, one.struct, 'check_within')}"
			            "(situ_view_t view, uint32_t *which,"
			            " uint32_t situ_deep);") for one in typed
			         if one.struct is not None}),
			*([f"static inline situ_err_t {whole}_within(situ_view_t view,"
			   " uint32_t situ_deep)"] if deep else
			  [f"static inline situ_err_t {whole}(situ_view_t view)"]),
			"{",
			f"\t{item} item;",
			f"\tuint32_t end = {base};",
			*[f"\tuint32_t seen_{tag} = 0u;" for tag in single],
			*(["\tuint64_t last = 0u;"] if ordered else []),
			f"\tsitu_err_t err = {first}(view, &item);",
			"",
			"\twhile (err == SITU_OK) {",
			*([f"\t\tif ({unknown}) {{",
			   "\t\t\treturn SITU_ERR_CONSTRAINT;",
			   "\t\t}"] if admitted else []),
			*[line for tag in single for line in (
				f"\t\tif ({keyed} == {tag}u && ++seen_{tag} > 1u) {{",
				"\t\t\treturn SITU_ERR_CONSTRAINT;",
				"\t\t}")],
			*([f"\t\tif ((uint64_t){keyed} < last) {{",
			   "\t\t\treturn SITU_ERR_CONSTRAINT;",
			   "\t\t}",
			   f"\t\tlast = (uint64_t){keyed};"] if ordered else []),
			*[line for one in typed
			  for line in self._typed_check(one, keyed,
			                                    grammar.selector)],
			"\t\tend = item.next;",
			f"\t\terr = {nxt}(&item);",
			"\t}",
			*([f"\tif (end < view.limit && {ends}(view, end) != 0u) {{",
			   "\t\treturn SITU_OK;",
			   "\t}"] if grammar.end is not None else []),
			"\treturn end >= view.limit ? SITU_OK : err;",
			"}",
			"",
			*([f"static inline situ_err_t {whole}(situ_view_t view)",
			   "{",
			   f"\treturn {whole}_within(view, 0u);",
			   "}",
			   ""] if deep else []),
			*(self._tlv_len(struct, placement, item, base, first, nxt)
			  if grammar.end is not None else []),
		]

	def _tlv_len(self, struct: ResolvedStruct, placement: Placement,
			item: str, base: str, first: str, nxt: str) -> list[str]:
		"""How far a region that names its `end` reaches, marker included.

		What places a member after it (26.1261): the items walked to the
		end tag, whose bytes are the region's own last. A walk stopping
		anywhere else -- a cut item, an error arm -- reaches the frame's end,
		which leaves the member after it empty, and `_whole` reports the
		region as malformed."""
		local = c_name(self._local(struct, placement))
		ends  = ident(self.prefix, struct.name, local, "end_len")
		return [
			f"/* How many bytes `{placement.name}` occupies, its end tag included. */",
			f"static inline uint32_t {ident(self.prefix, struct.name, local, 'len')}"
			"(situ_view_t view)",
			"{",
			f"\t{item} item;",
			f"\tconst uint32_t start = {base};",
			"\tuint32_t end = start;",
			f"\tsitu_err_t err = {first}(view, &item);",
			"",
			"\twhile (err == SITU_OK) {",
			"\t\tend = item.next;",
			f"\t\terr = {nxt}(&item);",
			"\t}",
			"\tif (start > view.limit) {",
			"\t\treturn 0u;",
			"\t}",
			f"\tif (end < view.limit && {ends}(view, end) != 0u) {{",
			f"\t\treturn end + {ends}(view, end) - start;",
			"\t}",
			"\treturn situ_remaining_u32(view.limit, start);",
			"}",
			"",
		]

	def _tlv_by_name(self, struct: ResolvedStruct, placement: Placement,
			grammar: TlvGrammar, item: str, local: str) -> list[str]:
		"""`find`, and one accessor per tag the schema names.

		The identity part is decision 0023's: which decoded part a `known` key
		matches is declared where more than one could be meant, because an
		accessor comparing the wrong part still finds an item.
		"""
		if not grammar.known:
			return []

		first = ident(self.prefix, struct.name, local, "first")
		nxt   = ident(self.prefix, struct.name, local, "next")
		find  = ident(self.prefix, struct.name, local, "find")
		keyed = (f"item->{part_name(grammar.identity)}" if grammar.identity
		         else "(uint32_t)item->tag")
		named = ("the part `%s` decodes to" % grammar.identity if grammar.identity
		         else "the raw tag")

		lines = [
			f"/* The first item whose tag is `tag`, matched against {named}",
			" * (decision 0023). O(n): the region is walked from the start,",
			" * which is what `access = Sequential` costs. */",
			f"static inline situ_err_t {find}(situ_view_t view, uint32_t tag,",
			f"\t\t{item} *item)",
			"{",
			f"\tsitu_err_t err = {first}(view, item);",
			"",
			"\twhile (err == SITU_OK) {",
			f"\t\tif ({keyed} == tag) {{",
			"\t\t\treturn SITU_OK;",
			"\t\t}",
			f"\t\terr = {nxt}(item);",
			"\t}",
			"\treturn err;",
			"}",
			"",
		]

		for known in grammar.known:
			accessor = ident(self.prefix, struct.name, local,
			                 self._known_name(placement, known.name))
			described = f"tag {known.tag}"
			if known.wire is not None:
				described += f", wire type {known.wire}"
			if known.type_name is not None:
				described += f", carrying {known.type_name}"
				described += "[]" if known.repeated else ""
			lines.extend([
				f"/* `{known.name}`: {described}. */",
				f"static inline situ_err_t {accessor}(situ_view_t view, {item} *item)",
				"{",
				f"\treturn {find}(view, {known.tag}u, item);",
				"}",
				"",
			])

		return lines

	#: What a region's own functions are called after its name.
	_TLV_WORDS = frozenset({"count", "end_len", "find", "first", "item_t",
	                        "len", "next", "offset", "read", "whole", "write"})

	def _known_name(self, placement: Placement, name: str) -> str:
		"""A `known` item's accessor after its region's name. Where the
		region has a function of that name the item's takes a `_`, as a
		member that is a keyword does: an Android log message has a field
		`next`, and its header declared `fields_next` twice (26.1954)."""
		grammar = placement.tlv_grammar
		written = {f"write_{c_name(known.name)}"
		           for known in (grammar.known if grammar else ())}
		taken = self._TLV_WORDS | written | {
			f"{'next' if held.run else 'value'}_{c_name(held.known.name)}"
			for held in tlv_read.typed_reads(
				placement, self.schema, self.resolved.structs,
				self._tlv_tag_varint(placement))} | {
			f"put_{c_name(one.held.known.name)}"
			for one in self._typed_writes(placement)}
		called = c_name(name)
		return f"{called}_" if called in taken else called

	def _tlv_typed(self, struct: ResolvedStruct, placement: Placement,
			grammar: TlvGrammar, item: str, local: str) -> list[str]:
		"""A `known` item's value, read as its `type` (`situc.tlv_read`)."""
		keyed = (f"item->{part_name(grammar.identity)}" if grammar.identity
		         else "item->tag")
		lines: list[str] = []
		for held in tlv_read.typed_reads(
				placement, self.schema, self.resolved.structs,
				self._tlv_tag_varint(placement)):
			known  = held.known
			name   = ident(self.prefix, struct.name, local,
			               "next" if held.run else "value",
			               c_name(known.name))
			ctype  = self._typed_ctype(held)
			taken  = (f"const {item} *item, situ_cursor_t *cursor, {ctype} *out"
			          if held.run else f"const {item} *item, {ctype} *out")
			unlike = [f"{keyed} != {known.tag}u"]
			if held.wires is not None:
				unlike.append(self._not_among(
					f"item->{part_name(grammar.selector or '')}", held.wires))
			lines += [
				*self._typed_note(held),
				f"static inline situ_err_t {name}({taken})",
				"{",
				"\tconst situ_view_t view = item->view;",
				*(["\tconst uint32_t at = cursor->at;"] if held.run else []),
				*(["\tuint64_t raw = 0u;", "\tuint32_t used;"]
				  if held.element == "varint" else []),
				*(["\tsitu_err_t err;"]
				  if held.element == "struct" and held.run else []),
				"",
				f"\tif ({' || '.join(unlike)}) {{",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
				*(["\tif (at >= item->value_len) {",
				   "\t\treturn SITU_ERR_BOUNDS;",
				   "\t}"] if held.run else []),
				*self._typed_value(held, placement),
				"}",
				"",
			]
		return lines

	@staticmethod
	def _not_among(held: str, labels: tuple[int, ...]) -> str:
		"""`held` is none of `labels`."""
		tests = " && ".join(f"{held} != {label}u" for label in labels)
		return f"({tests})" if len(labels) > 1 else tests

	@staticmethod
	def _typed_note(held: TypedRead) -> list[str]:
		"""What one typed read answers, and how it refuses."""
		said = f"{held.known.type_name}"
		if held.run:
			return [
				f"/* The next `{said}` in the value of a `{held.known.name}`",
				" * item: the first for a zeroed cursor, SITU_ERR_BOUNDS once",
				" * the value is over. SITU_ERR_CONSTRAINT where the item is not",
				" * one of these, or its value ends inside an element. */"]
		return [
			f"/* The value of a `{held.known.name}` item, one `{said}`.",
			" * SITU_ERR_CONSTRAINT where the item is not one of these, or its",
			" * value is not exactly one. */"]

	def _typed_ctype(self, held: TypedRead) -> str:
		"""What a typed read hands out."""
		if held.element == "struct":
			return "situ_view_t"
		if held.enum is not None:
			return ident(self.prefix, held.enum, "t")
		if held.scalar is not None:
			return self._ctype(held.scalar)
		assert held.varint is not None
		return ("int64_t" if held.varint.transform is ast.VarintTransform.ZIGZAG
		        else "uint64_t")

	def _typed_value(self, held: TypedRead,
			placement: Placement) -> list[str]:
		"""The body: the value held to its extent, and read."""
		at    = "item->value_at + at" if held.run else "item->value_at"
		room  = "item->value_len - at" if held.run else "item->value_len"
		ctype = self._typed_ctype(held)
		wrong = ["\t\treturn SITU_ERR_CONSTRAINT;", "\t}"]

		def on(width: str) -> list[str]:
			return ([f"\tcursor->at = at + {width};",
			         "\tcursor->n  = cursor->n + 1u;"] if held.run else [])

		if held.element == "varint":
			assert held.varint is not None
			stem  = f"situ_{varint_stem(held.varint)}"
			value = ("situ_zigzag_decode(raw)" if held.varint.transform
			         is ast.VarintTransform.ZIGZAG else "raw")
			if held.enum is not None and held.scalar is not None:
				value = f"({self._ctype(held.scalar)}){value}"
			return [
				f"\tused = {stem}_get(situ_base(view) + {at}, {room},"
				f" {varint_limits(held.varint, 'u')}, &raw);",
				"\tif (used == 0u"
				+ ("" if held.run else " || used != item->value_len") + ") {",
				*wrong,
				*self._tlv_spelled(held.varint, "raw", "\t"),
				f"\t*out = ({ctype}){value};",
				*on("used"),
				"\treturn SITU_OK;",
			]

		if held.element == "struct":
			if not held.run:
				short = (f"item->value_len < {held.width}u" if held.fills
				         else f"item->value_len != {held.width}u")
				return [
					*([f"\tif ({short}) {{", *wrong] if held.width else []),
					"\treturn situ_view_sub(view, item->value_at,"
					" item->value_len, out);"]
			return [
				f"\tif ({room} < {held.width}u) {{", *wrong,
				f"\terr = situ_view_sub(view, {at}, {held.width}u, out);",
				"\tif (err != SITU_OK) {", "\t\treturn err;", "\t}",
				*on(f"{held.width}u"),
				"\treturn SITU_OK;"]

		assert held.scalar is not None
		one = tlv_read.element_placement(placement, held)
		if held.element == "number":
			order = bit_extractor(held.scalar, one)
			raw   = (f"situ_bits_get_{order}(situ_base(view) +"
			         " item->value_at, 0u, item->value_len * 8u)")
			if held.scalar.signed:
				raw = f"situ_sign_extend({raw}, item->value_len * 8u)"
			return [
				f"\tif (item->value_len > {held.width}u) {{", *wrong,
				f"\t*out = item->value_len == 0u ? ({ctype})0 : ({ctype}){raw};",
				"\treturn SITU_OK;"]
		load = self._load_expression(
			held.scalar, one, f"situ_base(view) + {at}", offset=0)
		return [
			(f"\tif ({room} < {held.width}u) {{" if held.run
			 else f"\tif (item->value_len != {held.width}u) {{"), *wrong,
			f"\t*out = ({ctype})({load});",
			*on(f"{held.width}u"),
			"\treturn SITU_OK;"]

	def _indexed_region(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""An offset table, then the elements it reaches (section 9.3).

		The whole point of the construct is that element N is one read of entry
		N plus a base, whatever the elements weigh -- which is why `access`
		stays Random through a region whose elements are not the same size.
		Nothing walked the table for a long time, so the header said so and
		stopped there.

		Insertion is still not an operation, and for the reason it never was:
		every offset after the insertion point would have to move.
		"""
		table = placement.index_table
		if table is None:
			return []

		local   = c_name(self._local(struct, placement))
		start   = self._base_expression(struct, placement, gated=False)
		count   = self._count_expression(struct, placement)
		width   = table.entry_bits // BITS_PER_BYTE
		element = self.resolved.structs.get(table.element or "")

		lines = []
		# Behind a variable member the table has a start to find, and nothing
		# else here emits one: the header named a function nobody defined.
		if placement.offset_bits is None:
			lines.extend(self._offset_function(struct, placement))
		lines.extend(self._index_table(struct, placement, table, local, start,
		                               count, width))
		lines.extend(self._index_element(struct, placement, table, local,
		                                 element))
		return lines

	def _index_table(self, struct: ResolvedStruct, placement: Placement,
			table: IndexTable, local: str, start: str, count: str,
			width: int) -> list[str]:
		"""`count` and `offset`: the table itself, before anything it reaches."""
		counter = ident(self.prefix, struct.name, local, "count")
		offset  = ident(self.prefix, struct.name, local, "offset")
		read    = self._index_entry_read(placement, width)

		return [
			f"/* `{placement.name}` is an offset table of {width}-byte entries,"
			f" then the",
			" * elements it reaches. Element N is one read of entry N plus a"
			" base,",
			" * whatever the elements weigh -- which is why `access` stays"
			" Random",
			" * through a region whose elements need not be the same size.",
			" *",
			" * Insertion is not an operation here: every offset after the",
			" * insertion point would have to move. Rebuild the region"
			" instead. */",
			f"static inline uint32_t {counter}(situ_view_t view)",
			"{",
			f"\treturn {count};",
			"}",
			"",
			f"/* The offset held in entry `index`, as written -- measured from",
			f" * {self._index_base_noun(table)}. */",
			f"static inline situ_err_t {offset}(situ_view_t view, uint32_t index,",
			"\t\tuint32_t *out)",
			"{",
			f"\tuint32_t at = situ_element_u32({start}, index, {width}u);",
			"",
			f"\tif (index >= {counter}(view)) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			f"\tif (!situ_in_bounds(view, at, {width}u)) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"",
			f"\t*out = {read};",
			"\treturn SITU_OK;",
			"}",
			"",
		]

	def _index_entry_read(self, placement: Placement, width: int) -> str:
		"""One table entry, in the region's byte order.

		Which may not be static: a region inside `[endian = from(marker)]`
		has its order in the data, and reading an entry statically is 26.833
		-- this read big where Python's read little, so one schema had two
		wire formats. The predicate is the one the field reads use.
		"""
		if width == 1:
			return "(uint32_t)situ_base(view)[at]"
		if placement.marker is not None:
			predicate = self._marker_predicate(placement)
			bits      = width * 8
			return (f"(uint32_t)({predicate}"
			        f" ? situ_get_le{bits}(situ_base(view) + at)"
			        f" : situ_get_be{bits}(situ_base(view) + at))")
		order = _order_suffix(placement.endian)
		return f"(uint32_t)situ_get_{order}{width * 8}(situ_base(view) + at)"

	def _index_base_noun(self, table: IndexTable) -> str:
		if table.base == "message":
			return "the start of the *message*"
		if table.base == "member":
			return f"the start of `{table.base_member}`"
		return "the start of this region"

	def _index_element(self, struct: ResolvedStruct, placement: Placement,
			table: IndexTable, local: str,
			element: ResolvedStruct | None) -> list[str]:
		"""`at`: a view over the element an entry reaches.

		Emitted only where the element's extent is computable. An offset with
		no length is a position and not a frame, and handing back a view over
		bytes whose end is a guess is the kind of thing this refuses.
		"""
		if element is None:
			held = table.element or placement.type_name
			return [
				f"/* No `{local}_at`: the element type is `{held}`, which is not"
				" a struct this",
				" * build can frame -- so an entry gives where an element starts"
				" and not",
				" * how far it runs. `situ_base(view) + <offset>` is the element;"
				" what is in",
				" * it is the caller's to know. */",
			]

		extent = self._element_extent_call(element)
		if extent is None:
			return [
				f"/* No `{local}_at`: one `{element.name}` has no extent this"
				" build can",
				" * compute, so an entry gives a position and not a view."
				" The offsets",
				" * are still readable above. */",
			]

		offset = ident(self.prefix, struct.name, local, "offset")
		at     = ident(self.prefix, struct.name, local, "at")

		# A message-relative offset is not bounded by this frame, so the
		# accessor takes the message the same way a located member's does
		# (9.8): only `situ_msg_t` knows where offset zero is. One that
		# varies is measured over the rest of the message (26.1917).
		if table.base == "message":
			return [
				f"/* A view over element `index`. Its offset is measured from"
				f" the start",
				" * of the *message*, so both are taken: the view reads the"
				" table, the",
				" * message says where zero is.",
				" *",
				" * Nothing about this frame says the element is inside the"
				" buffer, so",
				" * that is checked here on every call rather than once at the"
				" region",
				" * boundary -- which is what measuring from the message"
				" costs. */",
				f"static inline situ_err_t {at}(const situ_msg_t *msg,"
				f" situ_view_t view,",
				"\t\tuint32_t index, situ_view_t *out)",
				"{",
				"\tuint32_t found = 0u;",
				f"\tsitu_err_t err = {offset}(view, index, &found);",
				"",
				"\tif (err != SITU_OK) {",
				"\t\treturn err;",
				"\t}",
				*([f"\treturn situ_view_at(msg, found,"
				   f" {macro(self.prefix, element.name, 'SIZE_FIXED')}, out);"]
				  if element.layout.is_fixed_size else [
				   "\tsitu_view_t probe;",
				   "",
				   "\t/* Its extent is in its own bytes: measured over the rest"
				   " of the",
				   "\t * message, then narrowed to. */",
				   "\tif (found > msg->size) {",
				   "\t\treturn SITU_ERR_BOUNDS;",
				   "\t}",
				   "\terr = situ_view_at(msg, found, msg->size - found,"
				   " &probe);",
				   "\tif (err != SITU_OK) {",
				   "\t\treturn err;",
				   "\t}",
				   "\treturn situ_view_at(msg, found,",
				   f"\t\t{ident(self.prefix, element.name, 'extent')}(probe"
				   f"{self._child_args(struct, placement)}), out);"]),
				"}",
				"",
			]

		origin = (self._index_member_base(struct, table)
		          if table.base == "member"
		          else self._base_expression(struct, placement, gated=False))

		return [
			f"/* A view over element `index`, whose offset is measured from",
			f" * {self._index_base_noun(table)}. */",
			f"static inline situ_err_t {at}(situ_view_t view, uint32_t index,",
			"\t\tsitu_view_t *out)",
			"{",
			"\tuint32_t found = 0u;",
			f"\tsitu_err_t err = {offset}(view, index, &found);",
			"\tuint32_t start;",
			"",
			"\tif (err != SITU_OK) {",
			"\t\treturn err;",
			"\t}",
			f"\tstart = {origin} + found;",
			*self._index_element_extent(
				element, self._child_args(struct, placement)),
			"}",
			"",
		]

	def _index_element_extent(self, element: ResolvedStruct,
			args: str = "") -> list[str]:
		"""Narrow the view to one element, measuring it first where it varies.

		A fixed element is its own macro. A variable one has to be measured,
		and measuring needs a view over it -- so the sequence is: take the
		largest view the frame allows, ask the element how long it is, and
		narrow to that. Handing back the provisional view instead would give
		the caller everything to the end of the region and call it an element.
		"""
		if element.layout.is_fixed_size:
			return [f"\treturn situ_view_sub(view, start,"
			        f" {macro(self.prefix, element.name, 'SIZE_FIXED')}, out);"]

		return [
			"\t{",
			"\t\tsitu_view_t probe;",
			"",
			"\t\t/* The extent is in the element's own bytes, so it takes a",
			"\t\t * view to read and a view is what it decides. Measure over",
			"\t\t * the rest of the region, then narrow. */",
			"\t\tif (start > view.limit) {",
			"\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t}",
			"\t\tif (situ_view_sub(view, start, situ_remaining_u32(view.limit, start), &probe)",
			"\t\t\t\t!= SITU_OK) {",
			"\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t}",
			f"\t\treturn situ_view_sub(view, start,",
			f"\t\t\t{ident(self.prefix, element.name, 'extent')}(probe{args}),"
			" out);",
			"\t}",
		]

	def _index_member_base(self, struct: ResolvedStruct,
			table: IndexTable) -> str:
		"""Where the member `base` names starts, within this frame."""
		found = self.resolved.find(f"{struct.name}.{table.base_member}")
		if found is None:
			return "0u"
		return self._base_expression(struct, found.placement, gated=False)

	def _region_note(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		"""An opaque region: bytes, which is the whole of what it supports.

		A pointer and a length, which is exactly what its capability vector
		allows -- treat-as-bytes and nothing more.
		"""
		placement = entry.placement
		local     = c_name(self._local(struct, placement))
		base      = self._base_expression(struct, placement)
		# A FIXED region's length is its size: it has no expression, since
		# nothing in the message sizes it, and asking for one answered
		# nothing -- `opaque reserved[16]` got no accessor in three backends
		# and a length of 0 in C, at a static offset (26.1049).
		length    = (f"{placement.size_bits // BITS_PER_BYTE}u"
		             if placement.is_fixed_size
		             and placement.size_bits % BITS_PER_BYTE == 0
		             else self._length_expression(struct, placement))

		# Held to the frame, as any run's is, for a caller who did not
		# `validate` (26.1835).
		reach = f"situ_remaining_u32(view.limit, {base})"
		if placement.sized_by == "remaining":
			pass		# what is left, and no more
		elif not placement.is_fixed_size:
			length = f"situ_min_u32({length}, {reach})"
		elif placement.offset_bits is None:
			length = f"{reach} >= {length} ? {length} : 0u"
		return [
			"/* Treat-as-bytes, which is the whole of what an `opaque` region",
			" * supports: no interior access, and whole-region replacement only",
			" * at the same size. */",
			f"static inline uint32_t "
			f"{ident(self.prefix, struct.name, local, 'len')}(situ_view_t view)",
			"{",
			*(["	(void)view;"] if placement.is_fixed_size
			  and placement.offset_bits is not None else []),
			f"	return {length};",
			"}",
			f"static inline uint8_t *"
			f"{ident(self.prefix, struct.name, local, 'ptr')}(situ_view_t view)",
			"{",
			f"	return situ_base(view) + {base};",
			"}",
		]

	def _variant_note(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A variant has no accessor of its own: exactly one arm is present.

		Its *members* do, and each asks the discriminant first. Reading one
		arm's bytes while another is present stays inside the view -- the
		extent bounds it -- and means nothing, which is the kind of wrong
		answer situ exists to refuse. `SITU_ERR_VERSION` is the same code
		`default: error` returns, because it is the same mistake seen from
		the other end.
		"""
		arms = ", ".join(f"`{name}`" for name, _ in placement.arm_sizes)
		late = traverse.carried_arm(struct, placement)
		if late is not None:
			return [f"/* `{placement.name}` is in a message from version"
			        f" {late.since} on, and no part", " * of an older one. */"]
		return [
			f"/* `{placement.name}` is a variant: exactly one of"
			f"{f' {arms}' if arms else ' its arms'} is",
			" * present, and which one is in the discriminant. The variant has no",
			" * accessor of its own -- there is no one thing to hand back -- and",
			" * each arm's members are below, guarded. */",
		]

	def _gated_arm_member(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""One arm member inside a sealed region, through the gate.

		The plain arm's two questions, asked of the gate's view: is this
		the arm present, and is it in the frame. Neither was asked -- the
		member took the ordinary gated getter, which reads where the arm
		sits whatever the discriminant says, so a two-byte arm was read
		past a message the frame accepted holding the one-byte arm its
		discriminant chose (ASan, 26.760).

		A scalar only. Every other arm shape is declined here in words: the
		plain arm's families take `situ_view_t`, and a gated one that read
		the plain view would be the bypass 26.571 closed.
		"""
		local  = c_name(self._local(struct, placement))
		scalar = placement.scalar
		guard  = self._arm_guard(struct, placement, gated=True)
		head   = ["", f"/* {placement.path}, present when the discriminant"
		          " selects", " * its arm, read through the gate."]
		if guard is None or scalar is None or placement.array_count is not None \
				or placement.sized_by is not None or data_sized(placement) \
				or placement.delimiters or placement.offset_bits is None \
				or placement.type_name in self.resolved.structs:
			return [*head, " *",
			        " * ...and this arm's shape has no gated accessor in this",
			        " * backend, so there is none. */"]
		test, arm = guard
		head[-1] = f" * `{arm}`, read through the gate. */"
		gate   = self._gate_type(struct, placement)
		ctype  = self._field_ctype(placement)
		base   = self._base_expression(struct, placement, gated=True)
		loaded = self._load_expression(
			scalar, placement, self._value_base(struct, placement, gated=True),
			offset=self._value_offset(placement))
		touch  = (placement.size_bits + 7) // BITS_PER_BYTE
		return [
			*head,
			f"static inline situ_err_t {ident(self.prefix, struct.name, local, 'get')}"
			f"({gate} gate, {ctype} *out)",
			"{",
			f"\tif ({test}) {{",
			"\t\treturn SITU_ERR_VERSION;",
			"\t}",
			f"\tif (!situ_in_bounds(gate.view, {base}, {touch}u)) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			f"\t*out = ({ctype})({loaded});",
			"\treturn SITU_OK;",
			"}",
		]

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
				needs = f"{fixed}u" if fixed is not None \
					else raw and f"({raw})"
		length = self._variant_length(struct, variant) \
			if needs is not None and not in_a_region(struct, variant) else None
		if length is None:
			return lines
		kept: list[str] = []
		for at, line in enumerate(lines):
			kept.append(line)
			if line == "\t}" and lines[at - 1] == "\t\treturn SITU_ERR_VERSION;":
				kept += [f"\tif (({length}) < {needs}) {{",
				         "\t\treturn SITU_ERR_BOUNDS;", "\t}"]
		return kept

	def _versioned_member(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		"""The accessors of a `[since]` run of structs or varint: its member's
		own, each refusing a message whose version has not got it (26.1792).

		Its count is no exception, so what the walks read without asking is
		`<name>_elements`, as a count that cannot refuse; every caller asked
		the version first. `<name>_span` and `_len` answer the same way.
		"""
		arm    = entry.placement
		own    = traverse.as_a_member(struct, arm)
		stem   = ident(self.prefix, struct.name, c_name(self._local(struct, own)))
		reads  = self._over_fields(struct, arm.version_field or "", "view")
		gate   = [f"\tif ({reads} < {arm.since}u) {{",
		          "\t\treturn SITU_ERR_VERSION;", "\t}"]
		# The frame's minimum is an older version's and does not reach a
		# number's digits at a constant offset, as `_versioned_bounds` has it.
		short  = (f"!situ_in_bounds(view, {own.offset_bytes}u,"
		          f" {own.size_bits // BITS_PER_BYTE}u)"
		          if own.radix is not None and own.is_fixed_size
		          and own.offset_bits is not None else None)
		if short is not None:
			gate += [f"\tif ({short}) {{", "\t\treturn SITU_ERR_BOUNDS;", "\t}"]
		absent = f"{reads} < {arm.since}u" + (f" || {short}" if short else "")
		guards = {
			"at": gate, "next": gate, "get": gate,
			"ptr": [f"\tif ({absent}) {{", "\t\treturn NULL;", "\t}"],
			# Nothing else asks the version for these, whose parse would be
			# handed the NULL above with a length (26.2014).
			**dict.fromkeys(("value", "significand", "exponent"),
			                [f"\tif ({absent}) {{", "\t\treturn 0;", "\t}"]),
		}
		lines: list[str] = []
		guard: list[str] = []
		counted = ""
		for line in self._field_body(struct, replace(entry, placement=own)):
			lines.append(line)
			if line == "{":
				lines.extend(guard)
				guard = []
			if line.startswith("static inline"):
				guard = next((held for name, held in guards.items()
				              if f"{stem}_{name}(" in line), [])
				if f" {stem}_count(" in line:
					counted = line
		if counted:
			tail = self._member_tail(struct, own)
			call = self._argument_args_in(struct, counted)
			lines.extend([
				"",
				f"/* How many a message from version {arm.since} on has;"
				" an older one has no such",
				" * member to count. */",
				f"static inline situ_err_t {stem}{traverse.ASKED_COUNT}"
				f"(situ_view_t view,"
				f" uint32_t *out{tail})",
				"{", *gate,
				f"\t*out = {stem}_count(view{call});",
				"\treturn SITU_OK;", "}",
			])
			self._versioned_counts.append(stem)
		return lines

	def _arm_member(self, struct: ResolvedStruct, placement: Placement,
			test: str, arm: str) -> list[str]:
		"""`_arm_member_lines`, less an `if (0)` block.

		An always-present arm's absent test is `0` (`_arm_guard`), and the
		block it guards can never run; dropped here once rather than in
		each shape below, and left out rather than written so that a
		consumer's analyser has no constant condition to report.
		"""
		# The rest of a variant whose size is read inside a region (26.1840).
		if traverse.framed_inside(struct, placement):
			return [f"/* No accessor for `{placement.path}`: it ends where"
			        " its variant does,", " * whose size is read from"
			        " inside the region. What `inside()` gives reads",
			        " * both. */"]
		lines = self._arm_in_window(struct, None, placement, self._arm_member_lines(struct, placement, test, arm))
		if test != "0":
			return lines
		kept: list[str] = []
		closing: str | None = None
		for line in lines:
			if closing is not None:
				if line == closing:
					closing = None
				continue
			if line.strip() == "if (0) {":
				closing = line[:len(line) - len(line.lstrip())] + "}"
				continue
			kept.append(line)
		return kept

	def _arm_member_lines(self, struct: ResolvedStruct, placement: Placement,
			test: str, arm: str) -> list[str]:
		"""One member of one variant arm, behind the test that it is present.

		The check is per access rather than once, and that is what the
		construct costs: which arm is there is a fact about the message, and
		nothing about the frame or the view records the answer. A caller who
		has already dispatched pays for the branch twice, which is the price
		of an accessor that cannot be used wrongly.
		"""
		placement = traverse.opaque_as_bytes(placement)

		# A `pad_to(n)` ARM gets no accessor, as a pad MEMBER does not
		# (26.848): the scalar branch below answers ONE byte of a span it
		# bounds-checks whole, a pad is a reserved RUN nothing is meant to
		# read, and the extent arithmetic does not need one -- a pad's
		# length comes from `pad_to`, not from the data. `situc diff`
		# probed it in all four, so the differential compared it and the
		# four agreed on one byte of three.
		if placement.pad_to is not None:
			return ["", f"/* {placement.path} is reserved: no accessor, and"
			        " a pad is a run", " * the message sizes, so there is no"
			        " value to hand back. */"]

		# AN ARM PLACED BY `at` (26.1044): the member a located field
		# would be, behind the arm's test. It occupies nothing in the
		# frame, so the variant measures it as zero, and it is reached
		# from the message as any located member is -- which is how a
		# chain ends on a sentinel: `case K: nothing none; default: chain
		# following at head.next;`.
		if placement.located is not None:
			located = self._located_accessor(struct, placement)
			opened  = located.index("{")
			return [
				"",
				f"/* {placement.path}, present when the discriminant selects"
				f" `{arm}`. */",
				*located[:opened + 1],
				f"\tif ({test}) {{",
				"\t\treturn SITU_ERR_VERSION;",
				"\t}",
				# `validate` hands the view's owner, which a view acquired
				# without a message has not got.
				"\tif (msg == NULL) {",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				*located[opened + 1:],
			]

		local  = c_name(self._local(struct, placement))
		scalar = placement.scalar
		base   = self._base_expression(struct, placement)

		head = [
			"",
			f"/* {placement.path}, present when the discriminant selects"
			f" `{arm}`.",
			" *",
			" * Reading another arm's bytes as this one's stays inside the view",
			" * and means nothing, so the accessor asks first and refuses. The",
			" * code is `default: error`'s, being the same mistake from the",
			" * other end. */",
		]

		# Its offset, where the variant's own is the message's. Every accessor
		# below names `<member>_offset(view)` through `_base_expression`, and
		# this path returned before the block that emits one -- so an arm
		# behind a delimited member produced a header calling a function
		# nothing defines. The ordinary members have had this since 26.27.
		if placement.offset_bits is None:
			blocker = self._offset_blocker(struct, placement)
			if blocker is not None:
				return head + self._unresolvable_offset(placement, blocker)
			head.extend(self._offset_function(struct, placement))

		# `data_sized` in the guard, not just the two spellings that name a
		# count: `i32 run[n + 1]` sets neither `array_count` nor `sized_by`,
		# so an arm that is a run of values looked exactly like a scalar arm
		# and got a getter for the first element. The same sentence 26.47
		# wrote about the ordinary member dispatch, in the parallel one an
		# arm has.
		# A DELIMITED ARM (26.423), before the scalar branch below, which it
		# otherwise satisfies: `u8 line[] until "\n"` has a `scalar` and no
		# `array_count`, so it took that branch and got a ONE-BYTE getter.
		# Measured over `"hello\n"`, the arm answered 104 -- the letter `h`
		# -- where the identical member answers a five-byte span. Not one of
		# the four arm emitters mentioned delimiters at all, so all four did
		# it, and they agreed.
		#
		# The `_ptr` shape a fixed-count byte-run arm already gets, with the
		# length coming from a scan rather than a constant: pointer and
		# length out through parameters, because the gate needs an error
		# return and `_len` hands back a bare `uint32_t` that cannot carry
		# one.
		if placement.delimiters and scalar is not None:
			# What a member asks the scan, an arm asks: its quotes, its
			# escapes and several delimiters, which this left out, and
			# `[trim]` off the value and not off the span (26.1836).
			many   = len(placement.delimiters) > 1
			sym    = ident(self.prefix, struct.name, local, "delim")
			len_fn = ident(self.prefix, struct.name, local, "len")
			scan   = (ident(self.prefix, struct.name, local, "raw_len")
			          if placement.trimmed else len_fn)
			span_fn = ident(self.prefix, struct.name, local, "span")
			term_fn = ident(self.prefix, struct.name, local, "terminated")
			at     = self._base_expression(struct, placement, gated=False)
			# The tail its offset reaches: an arm behind a member a parameter
			# sizes is placed by the argument, and `_len(view)` named `arg_n`
			# undeclared -- uf2's file name after its payload (26.1337).
			# `_reaching_*`, not `_member_*`, which asks the length renderer
			# and so cycles back here (26.815).
			tail   = self._reaching_tail(struct, placement)
			call   = self._reaching_call(struct, placement)
			start  = f"situ_base(view) + {at}"
			limit  = self._scan_limit(struct, placement, at)
			search = self._scan_call(placement, start, limit, sym,
			                         "took" if many else None)
			took   = ["\tuint32_t took = 0u;", ""] if many else []
			value  = start
			trims: list[str] = []
			if placement.trimmed:
				kept   = ident(self.prefix, struct.name, local, "trim_set")
				count  = len(placement.trim_set)
				value  = (f"{start} + situ_trim_start({start},"
				          f" {scan}(view{call}), {kept}, {count}u)")
				trims  = [
					"",
					"/* `[trim]`: the whitespace at either end is framing, so"
					" the span",
					" * keeps it and the value does not. */",
					f"static const uint8_t {kept}[{count}] = {{"
					+ ", ".join(f"0x{byte:02X}u"
					            for byte in placement.trim_set) + "};",
					"",
					f"static inline uint32_t {len_fn}(situ_view_t view{tail})",
					"{",
					f"\treturn situ_trim_len({start}, {scan}(view{call}),"
					f" {kept}, {count}u);",
					"}",
				]
			scans  = [
				*head,
				*self._delimiter_table(placement, sym),
				"",
				# UNGATED, and that is safe for the reason the extent
				# arithmetic is: `_required` reaches these only inside its
				# own test on the discriminant -- `kind == 1 ?
				# held_line_span : ...` -- so the scan never runs for an arm
				# the message did not select. They could not gate anyway: a
				# length is a `uint32_t` with no room to say
				# `SITU_ERR_VERSION`, which is why the value itself comes
				# out through `_ptr`'s parameters instead.
				f"static inline uint32_t {scan}(situ_view_t view{tail})",
				"{",
				*took,
				# To the cap, as a member's is (26.431).
				f"\treturn {search};",
				"}",
				"",
				# `until` CONSUMES its delimiter and `before` does not:
				# 26.291 calls the first a terminator belonging to the
				# member it ends and the second a separator belonging to
				# neither side. The arm span added it either way, so the
				# four backends answered `before` exactly as they answer
				# `until` -- but only INSIDE AN ARM, contradicting their own
				# top-level answer for the same member, and every member
				# after the variant was read one byte late (26.444).
				#
				# Mine, from the arm-span work: the accessors taught the
				# emitters about delimiters and not about which of the two
				# kinds. The walker had it right all along, which is how it
				# surfaced -- four agreeing backends can hide anything the
				# fifth description does not check.
				*(["/* Content plus the delimiter: where the next member"
				   " starts.",
				   " * Where the delimiter is missing there is nothing to"
				   " add --",
				   " * the arm ran to the end of what the view holds. */",
				   f"static inline uint32_t {span_fn}(situ_view_t view{tail})",
				   "{",
				   # One scan for both halves where several may end it.
				   *([*took[:1], f"\tconst uint32_t content = {search};", "",
				      "\treturn content + took;"] if many else
				     [f"\tconst uint32_t content = {scan}(view{call});", "",
				      f"\treturn content + (content < {limit}",
				      f"\t\t? {len(placement.delimiter)}u : 0u);"]),
				   "}"]
				  if placement.delimiter_consumed else
				  ["/* The content alone. `before` makes the delimiter a"
				   " SEPARATOR",
				   " * belonging to neither side, so the next member starts"
				   " at it",
				   " * rather than past it. */",
				   f"static inline uint32_t {span_fn}(situ_view_t view{tail})",
				   "{",
				   f"\treturn {scan}(view{call});",
				   "}"]),
				"",
				# The delimiter is THERE, which is what separates a complete
				# frame from one cut short. A delimited member has had this
				# accessor all along and an arm had none, so the arm's own
				# check had nothing to ask (26.423). Ungated for the same
				# reason `_len` is, and a `bool` could not carry
				# `SITU_ERR_VERSION` even if it wanted to. `int` rather
				# than `bool` to match the member's, whose spelling is the
				# one this header's includes support.
				"/* Whether the delimiter is within the view: a frame that does",
				" * not hold it was cut short, and the scan above stopped at",
				" * the end rather than at the end of the member. */",
				f"static inline int {term_fn}(situ_view_t view{tail})",
				"{",
				f"\treturn {scan}(view{call}) < {limit};",
				"}",
				*trims,
				"",
				f"static inline situ_err_t {ident(self.prefix, struct.name, local, 'ptr')}"
				"(situ_view_t view, const uint8_t **out, uint32_t *len"
				# The scalar arm's tail, for its reason: the test above is
				# the discriminant's, and a variant switched on a parameter
				# asks it of the argument (26.1182).
				f"{self._member_tail(struct, placement)})",
				"{",
				f"\tif ({test}) {{",
				"\t\treturn SITU_ERR_VERSION;",
				"\t}",
				f"\t*out = {value};",
				f"\t*len = {len_fn}(view{call});",
				"\treturn SITU_OK;",
				"}",
			]
			if placement.name.startswith(HELD):
				at_ptr = next(at for at, line in enumerate(scans)
				              if line.startswith("static inline situ_err_t"))
				scans[at_ptr:at_ptr] = self._delimited_from(
					struct, placement, scan, span_fn, term_fn, sym,
					len(placement.delimiters[0]), tail)
			return [*scans, *self._measured_from(struct, placement, scans)]

		if scalar is not None and placement.array_count is None \
				and placement.sized_by is None \
				and not data_sized(placement):
			ctype = self._field_ctype(placement)
			# The placement's own base and offset, the way the ordinary
			# scalar getter reads one. Passing the member's byte offset as
			# the *pointer* produced `(1u)[1u]`, and passing `offset=0`
			# silently read the arm's first byte instead of its own.
			loaded = self._load_expression(
				scalar, placement, self._value_base(struct, placement),
				offset=self._value_offset(placement))
			# The arm question and the FRAME question are two, and this
			# asked only the first. A struct's minimum is the shortest arm's,
			# so an arm past that minimum sits outside a frame acquisition
			# accepted: `dnsname`'s `label` is one byte at its smallest, and
			# `body_pointer_low` reads byte 1 whenever `form` says 3. C and
			# C++ read past the view; Rust panics and Python raises, which is
			# safe and is still four answers to one question (26.325).
			span  = byte_span(placement)
			touch = (span[1] if span is not None
			         else (placement.size_bits + 7) // BITS_PER_BYTE)
			return [
				*head,
				# The same tail the arm's sub-view accessor takes below,
				# and for the same two reasons: this body reads the
				# discriminant and its own offset, either of which can
				# reach an argument (0050).
				f"static inline situ_err_t {ident(self.prefix, struct.name, local, 'get')}"
				f"(situ_view_t view, {ctype} *out"
				f"{self._member_tail(struct, placement)})",
				"{",
				f"\tif ({test}) {{",
				"\t\treturn SITU_ERR_VERSION;",
				"\t}",
				f"\tif (!situ_in_bounds(view, {base}, {touch}u)) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				f"\t*out = ({ctype})({loaded});",
				"\treturn SITU_OK;",
				"}",
			]

		if scalar is not None and scalar.bits == BITS_PER_BYTE:
			length = (self._length_expression(struct, placement)
			          if self._has_length(struct, placement) else None)
			if length is None:
				return [*head, "/* ...and its length is not one this can"
				        " compute, so no accessor. */"]
			return [
				*head,
				f"static inline situ_err_t {ident(self.prefix, struct.name, local, 'ptr')}"
				"(situ_view_t view, const uint8_t **out, uint32_t *len"
				# The scalar arm's tail, for its reason: the test above is
				# the discriminant's, and a variant switched on a parameter
				# asks it of the argument (26.1182).
				f"{self._member_tail(struct, placement)})",
				"{",
				f"\tif ({test}) {{",
				"\t\treturn SITU_ERR_VERSION;",
				"\t}",
				f"\t*out = situ_base(view) + {base};",
				# Clamped for the reason every other run is (see `_array`): the
				# length is the message's. A DNS label declaring 55 bytes in a
				# five-byte frame handed back that 55 here, and an arm is where
				# it was missed -- the ordinary path clamps in its `_len`, and
				# this one builds the length itself.
				f"\t*len = situ_min_u32({length},",
				f"\t\tsitu_remaining_u32(view.limit, {base}));",
				"\treturn SITU_OK;",
				"}",
			]

		if scalar is not None and indexed_elements(placement):
			lines = self._arm_elements(struct, placement, local, base, test,
			                           scalar)
			if lines is not None:
				return [*head, *lines]

		# A struct-typed arm: `case msg_type.hello: Hello hello;`, which is
		# section 9.6's own example and so the common shape rather than the
		# exotic one. A sub-view over it, guarded the same way -- the arm's
		# own members are its type's to emit, which is what makes this the
		# whole of the work.
		#
		# Not a RUN of them, whatever ends it: `pt recs[] while (x != 0)`
		# sets no count and no driving field, and was handed back as one
		# `pt` through `_view` (26.781).
		nested = self.resolved.structs.get(placement.type_name or "")
		if nested is not None and placement.array_count is None \
				and placement.sized_by is None \
				and not is_struct_run(self.resolved.structs, placement):
			found = arm_of(struct, placement)
			if found is not None and found[0].size_expr is not None:
				# The variant's own size is the arm's window (26.1040):
				# `remaining` inside it ends where the variant does.
				size = (f"situ_nonneg_u32({self._over_fields(struct, found[0].size_expr, 'view', bounded=True)})")
			elif nested.layout.is_fixed_size:
				size = macro(self.prefix, nested.name, "SIZE_FIXED")
			elif self._has_extent(nested):
				size = "size"
			else:
				return [*head, f"/* ...and one `{placement.type_name}` cannot be"
				        " measured, so there is no",
				        " * sub-view to hand back. */"]

			lines = [*head]

			# How many bytes this arm occupies, where its type has no one
			# size. The variant's own length chain names this helper -- it is
			# what places whatever follows the variant -- and only the
			# *ordinary* nested member emitted one, so an arm of a
			# variable-size struct produced a header calling a function
			# nothing defines. Ungated on purpose: the switch that calls it
			# has already asked which arm is there, and a measurement that
			# refused would make that switch unable to add anything up.
			if size == "size":
				lines.extend(self._arm_extent(struct, placement, local, base,
				                              nested.name))

			# A variant ARM behind a parameter reads two things that can
			# reach an argument: its own offset, and the DISCRIMINANT it
			# tests. Both are in the body, so the signature carries the
			# tail.
			#
			# This was left alone on a first pass, and the note said why:
			# plumbing the view alone turned *undeclared `arg_n`* into
			# *too few arguments*, because `_over_fields` rendered the
			# discriminant read as `<disc>_get(view)` against a definition
			# that took the tail. That call site is fixed now, so the two
			# halves land together -- which is what made a half-fix worse
			# than the absence, and what makes this one whole.
			taken = (f"situ_view_t view, situ_view_t *out"
			         f"{self._member_tail(struct, placement)}")
			body = [
				f"\tif ({test}) {{",
				"\t\treturn SITU_ERR_VERSION;",
				"\t}",
			]
			if size == "size":
				body.extend([
					"\tsitu_view_t whole;",
					"",
					f"\tif (situ_view_sub(view, {base}, situ_remaining_u32(view.limit, {base}),"
					" &whole) != SITU_OK) {",
					"\t\treturn SITU_ERR_BOUNDS;",
					"\t}",
					f"\tconst uint32_t size = "
					f"{ident(self.prefix, nested.name, 'extent')}"
					f"(whole{self._child_args(struct, placement)});",
					# An arm at the frame's end measures 0, and fewer bytes
					# than one can take is none (26.1466).
					*([f"\tif (size < {floor}u) {{",
					   "\t\treturn SITU_ERR_BOUNDS;",
					   "\t}"] if (floor := traverse.size_floor(
					       self.resolved.structs, nested.name)) else []),
				])
			# The variant's window is the arm's too, and a window
			# narrower than the struct can be is no struct: Rust asked
			# its minimum and the other three handed out the window
			# (mqtt's SUBSCRIBE in a one-byte body, 26.1466).
			floor = traverse.size_floor(self.resolved.structs, nested.name)
			if size not in ("size", macro(self.prefix, nested.name, "SIZE_FIXED")) \
					and floor:
				body.extend([f"\tif ({size} < {floor}u) {{",
				             "\t\treturn SITU_ERR_BOUNDS;",
				             "\t}"])
			body.append(f"\treturn situ_view_sub(view, {base}, {size}, out);")
			# The tail is the struct's, and one arm may read only some of
			# it: `variant f[hlen]` beside a `u8 data[bsize]` took `bsize`
			# and read `hlen` alone, which `-Werror` refuses (26.1330).
			lines.extend([
				f"static inline situ_err_t "
				f"{ident(self.prefix, struct.name, local, 'view')}({taken})",
				"{",
				*self._argument_unused(struct, taken, *body),
				*body,
				"}",
			])
			return lines

		if is_struct_run(self.resolved.structs, placement):
			lines = self._arm_run(struct, placement, local, base, test)
			if lines:
				return [*head, *lines]

		return [*head, f"/* ...and `{placement.name}` is not a shape this"
		        " backend reaches into yet. */"]

	def _arm_run(self, struct: ResolvedStruct, placement: Placement,
			local: str, base: str, test: str) -> list[str]:
		"""A run of records in an arm: how many there are, one by its number,
		and the one after the last handed out (26.2064).

		`validate`'s walk of the same run, so the two agree about where a
		record starts, up to the end of the variant where it states one. Each
		asks first whether the arm is the one present, and the count comes
		out through a parameter for that reason.
		"""
		variant = own_variant_of(struct, placement)
		element = self.resolved.structs[placement.type_name]
		if variant is None or not element.layout.is_fixed_size and not (
				self._has_extent(element)
				and has_computable_extent(self.resolved.structs, element)):
			return []
		framed = variant.size_expr is not None
		ends: list[str] = []
		if variant.size_expr is not None:
			size = ("situ_nonneg_u32(" + self._over_fields(
				struct, variant.size_expr, "view", bounded=True) + ")")
			ends = [f"\tconst uint32_t arm_end = situ_advance_u32({base},"
			        f" {size}, view.limit);"]

		def walked(each: list[str]) -> list[str]:
			walk = self._element_validation(
				struct, placement, base, each=each,
				limit="arm_end" if framed else "view.limit")
			return [re.sub(r"\bview\.limit\b", "arm_end", line)
			        for line in walk] if framed else walk

		whole = walked([])
		if not whole:
			return []
		asks  = [f"\tif ({test}) {{", "\t\treturn SITU_ERR_VERSION;", "\t}"]
		tail  = self._member_tail(struct, placement)
		names = {one: ident(self.prefix, struct.name, local, one)
		         for one in ("count", "at", "next")}
		if traverse.one_stride(self.resolved.structs, placement):
			return self._arm_run_by_stride(struct, placement, base, names,
			                               [*asks, *ends], framed)
		count = f"situ_view_t view, uint32_t *out{tail}"
		at    = f"situ_view_t view, uint32_t index, situ_view_t *out{tail}"
		at_body = [
			"{", *asks, *ends,
			*walked(["\t\tif (n == index) {",
			         "\t\t\treturn situ_view_sub(view, at, size, out);",
			         "\t\t}"]),
			"\treturn SITU_ERR_BOUNDS;",
			"}",
		]
		count_body = ["{", *asks, *ends, *whole, "\t*out = n;",
		              "\treturn SITU_OK;", "}"]

		def unused(taken: str, body: list[str]) -> list[str]:
			return [body[0], *self._argument_unused(struct, taken, *body),
			        *body[1:]]

		return [
			f"static inline situ_err_t {names['count']}({count})",
			*unused(count, count_body),
			"",
			"/** Record `index`, walked to from the first. For all of them"
			" in turn,",
			f" * `{names['next']}`. */",
			f"static inline situ_err_t {names['at']}({at})",
			*unused(at, at_body),
			*self._cursor_of(names["next"], tail, unused(at, at_body)),
		]

	def _arm_run_by_stride(self, struct: ResolvedStruct, placement: Placement,
			base: str, names: dict[str, str], asks: list[str],
			framed: bool) -> list[str]:
		"""`_arm_run` for records of one size, each found by its number."""
		size = macro(self.prefix, placement.type_name or "", "SIZE_FIXED")
		end  = "arm_end" if framed else "view.limit"
		room = f"situ_remaining_u32({end}, {base}) / {size}"
		if placement.sized_by != "remaining":
			room = (f"situ_min_u32({self._count_expression(struct, placement)},"
			        f"\n\t\t{room})")
		tail  = self._member_tail(struct, placement)
		args  = self._member_args(struct, placement)
		count = f"situ_view_t view, uint32_t *out{tail}"
		at    = f"situ_view_t view, uint32_t index, situ_view_t *out{tail}"
		next_ = f"situ_view_t view, situ_cursor_t *cursor, situ_view_t *out{tail}"
		counted = [*asks, f"\t*out = {room};", "\treturn SITU_OK;"]
		found   = [
			"\tuint32_t held = 0u;",
			f"\tconst situ_err_t e = {names['count']}(view, &held{args});",
			"",
			"\tif (e != SITU_OK) {", "\t\treturn e;", "\t}",
			"\tif (index >= held) {", "\t\treturn SITU_ERR_BOUNDS;", "\t}",
			f"\treturn situ_view_sub(view, {base} + index * {size}, {size},"
			" out);",
		]
		stepped = [
			"\tif (cursor->n == 0u) {",
			f"\t\tconst situ_err_t e = {names['count']}(view,"
			f" &cursor->total{args});",
			"",
			"\t\tif (e != SITU_OK) {", "\t\t\treturn e;", "\t\t}",
			"\t}",
			"\tif (cursor->n >= cursor->total) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			f"\tcursor->at = cursor->n == 0u ? {base} : cursor->at + {size};",
			"\tcursor->n  = cursor->n + 1u;",
			f"\treturn situ_view_sub(view, cursor->at, {size}, out);",
		]

		def function(name: str, taken: str, body: list[str]) -> list[str]:
			return [f"static inline situ_err_t {name}({taken})", "{",
			        *self._argument_unused(struct, taken, *body), *body, "}"]

		return [
			*function(names["count"], count, counted), "",
			"/** Record `index`, found by its number. */",
			*function(names["at"], at, found), "",
			"/** The record after the one `cursor` last handed out, or the first",
			" * for a zeroed cursor; SITU_ERR_BOUNDS once the run is over. */",
			*function(names["next"], next_, stepped),
		]

	def _arm_extent(self, struct: ResolvedStruct, placement: Placement,
			local: str, base: str, nested: str) -> list[str]:
		"""How many bytes an arm of a variable-size struct occupies here.

		The same helper `_sub_view` emits for an ordinary nested member, and
		for the same reason: an expression cannot make a view positioned at
		the member, so the member emits something that can.
		"""
		site   = ident(self.prefix, struct.name, local, "extent")
		extent = ident(self.prefix, nested, "extent")
		# An arm that IS the recursion -- `case 1: node kid`, which is how a
		# tagged tree is written and how JSON's value reaches its object.
		# The depth travels with it exactly as it does through a run's span
		# and through an ordinary nested member; without it the counter
		# restarts at every level of the tree and `[depth]` bounds nothing.
		deep  = self._descends(struct, nested)
		# This helper DERIVES the arm's offset, so it takes the wide tail
		# (26.817). It had a hard-coded parameter list over a body that
		# embeds both `base` and `_child_args`, while the offset chain that
		# places whatever follows the variant called it with the tail --
		# three errors for the handed spelling and two for the base-only
		# one. The arm's `_view`, emitted thirty lines above by the same
		# method, already carries a tail, and the comment there already
		# states the rule: an arm reads two things that can reach an
		# argument, its own offset and the discriminant it tests.
		reach = self._reaching_tail(struct, placement)
		taken = f"(situ_view_t view, uint32_t depth{reach})" if deep \
		        else f"(situ_view_t view{reach})"
		# Past the bytes, an empty view rather than 0, where the arm is not
		# the recursion: its length may be its arguments' alone, read from
		# bytes that have arrived -- HTTP/2's padded HEADERS before its
		# payload -- as Python reads it (26.1182). A recursive arm keeps the
		# 0, or an empty view would walk to its depth cap.
		start = base if deep else f"situ_min_u32({base}, view.limit)"
		body  = [
			"\tsitu_view_t whole;",
			"",
			f"\tif (situ_view_sub(view, {start}, "
			f"situ_remaining_u32(view.limit, {base}), &whole) != SITU_OK) {{",
			"\t\treturn 0u;",
			"\t}",
			(f"\treturn {extent}_at(whole, depth + 1u"
			 f"{self._child_args(struct, placement)});" if deep
			 else f"\treturn {extent}"
			      f"(whole{self._child_args(struct, placement)});"),
			"}",
		]
		# Measured by cursor the variant's start is in hand, and deriving it
		# here would measure everything in front of it again (26.909).
		tail = self._handed_tail(struct, placement)
		held = [] if not self._passes(struct) else [
			f"static inline uint32_t {site}_from"
			+ ("_at" if deep else "")
			+ (f"(situ_view_t view, uint32_t base, uint32_t depth{tail})"
			   if deep else f"(situ_view_t view, uint32_t base{tail})"),
			"{",
			"\tsitu_view_t whole;",
			"",
			("\tif (situ_view_sub(view, base, " if deep else
			 "\tif (situ_view_sub(view, situ_min_u32(base, view.limit), ")
			+ "situ_remaining_u32(view.limit, base), &whole) != SITU_OK) {",
			"\t\treturn 0u;",
			"\t}",
			body[-2],
			"}",
		]
		return [
			*held,
			*self._marked_copy(struct, held),
			*([""] if held else []),
			f"/* How many bytes `{placement.name}` occupies, for the switch",
			" * that places whatever follows the variant. */",
			f"static inline uint32_t {site}" + ("_at" if deep else "") + taken,
			"{",
			# The tail is the arm's, which reaches an argument through the
			# discriminant its accessors test; the extent tests none, so a
			# variant switched on a parameter -- HTTP/2's `padded` -- took
			# `arg_padded` and never read it (26.1182).
			*self._argument_unused(struct, taken, *body),
			*body,
		] + ([
			"",
			f"static inline uint32_t {site}(situ_view_t view{reach})",
			"{",
			f"\treturn {site}_at(view, 0u"
			f"{self._reaching_call(struct, placement)});",
			"}",
		] if deep else [])

	def _arm_elements(self, struct: ResolvedStruct, placement: Placement,
			local: str, base: str, test: str,
			scalar: ScalarType) -> list[str] | None:
		"""An arm that is a run of values wider than a byte.

		The byte-run arm above hands back a pointer and a length, which this
		one may not: the element is ValueConverted, so the bytes are not the
		values. So it is the pair the ordinary run got in 26.47 -- a count and
		an indexed getter -- with the discriminant test in front of each, and
		an error rather than a value because there is nothing to return when
		the arm is not the one present.

		Both spellings of the count. `u16 x[3]` in an arm is as unreachable as
		`u16 x[n]` was: the arm's base is usually dynamic, so neither of them
		is covered by the acquiring bounds check either.

		None where the length has no closed form, which the caller reports the
		way it does for a byte run.
		"""
		if placement.array_count is not None:
			declared: str | None = f"{traverse.fixed_run_bytes(placement)}u"
		elif self._has_length(struct, placement):
			declared = self._length_expression(struct, placement)
		else:
			declared = None
		if declared is None:
			return None

		ctype  = self._field_ctype(placement)
		count  = ident(self.prefix, struct.name, local, "count")
		getter = ident(self.prefix, struct.name, local, "get")
		load   = self._run_element(scalar, placement,
		                           f"situ_base(view) + {base}")
		held   = self._elements_here(
			struct, placement,
			f"situ_min_u32({declared},\n"
			f"\t\tsitu_remaining_u32(view.limit, {base}))")

		# The arguments the text reaches, as the located accessor asks:
		# a run read in the order its struct was handed reads `arg_order`
		# in its load, and neither function took it (26.970).
		counted = self._argument_tail_in(struct, test, declared, base)
		handed  = self._argument_args_in(struct, test, declared, base)
		got     = self._argument_tail_in(struct, test, declared, base, load)
		return [
			f"static inline situ_err_t {count}(situ_view_t view, uint32_t *out"
			f"{counted})",
			"{",
			f"\tif ({test}) {{",
			"\t\treturn SITU_ERR_VERSION;",
			"\t}",
			# Clamped to the frame, like every other count the message
			# decides: what this answers is how many elements are here.
			f"\t*out = {held};",
			"\treturn SITU_OK;",
			"}",
			f"static inline situ_err_t {getter}(situ_view_t view,"
			f" uint32_t index, {ctype} *out{got})",
			"{",
			"\tuint32_t held = 0u;",
			"\tconst situ_err_t e = " f"{count}(view, &held{handed});",
			"",
			"\tif (e != SITU_OK) {",
			"\t\treturn e;",
			"\t}",
			"\tif (index >= held) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			f"\t*out = ({ctype})({load});",
			"\treturn SITU_OK;",
			"}",
		]

	def _arm_guard(self, struct: ResolvedStruct,
			placement: Placement,
			gated: bool = False) -> tuple[str, str] | None:
		"""The test that this arm is the one present, and the arm's name.

		None where the member is not in a variant arm, or where the variant
		is one this cannot dispatch on -- an unresolvable discriminant, or a
		`default` arm, which is present exactly when no `case` matched and so
		needs the negation of all of them.

		An arm inside a SEALED region reads its discriminant through the
		gate, and only `_gated_arm_member` asks for that (`gated`): every
		other caller is a check over the plain view, which cannot read the
		interior and never could, so they are answered None as they were
		before `arm_of` found such an arm at all (26.760).
		"""
		found = arm_of(struct, placement)
		if found is None:
			return None
		variant, arm = found

		if (self._gate_type(struct, placement) is not None) != gated:
			return None
		# A variant inside a REGION names the region's members, which
		# `_over_fields` does not read: they are this struct's, under the
		# region's prefix, and through the gate where it is sealed.
		interior: dict[str, str] | None = None
		if in_a_region(struct, variant):
			if placement.since:
				return None
			region   = variant.path.rsplit(".", 1)[0] + "."
			interior = {held.name: ident(self.prefix, struct.name,
			                             c_name(self._local(struct, held)),
			                             "get")
			            + ("(gate)" if gated else "(view)")
			            for held in struct.layout.placements
			            if held.path.startswith(region)
			            and "." not in held.path[len(region):]
			            and held.scalar is not None
			            and held.array_count is None
			            and held.sized_by is None
			            and held.radix is None and held.varint is None}
			if "." in (variant.discriminant or ""):
				return None
		held = self._disc(struct, variant, "gate.view" if gated else "view",
		                  extra=interior)

		# `[since]` ON THE ARM, folded into the same condition (26.424).
		# Every arm accessor asks `_arm_guard` whether this arm is absent
		# and answers SITU_ERR_VERSION when it is -- and an arm the
		# message's own version predates is absent in exactly that sense,
		# so the two belong in one test rather than two.
		#
		# Without it a version-1 message was judged by a version-2 rule:
		# `case 2: u8 b [since = 2, must_eq = 9]` refused `ver = 1` for
		# holding the wrong byte, when at version 1 the field is not there
		# at all. The ordinary member's accessor has always emitted this
		# test, and says why in its own generated comment -- "a field that
		# is not there is not a field that is wrong". An arm's had only
		# the discriminant.
		older = ""
		if placement.since and placement.version_field:
			older = (f" || {self._version(struct, placement, 'view')}"
			         f" < {placement.since}u")

		if arm.value is None:
			# A `default` arm: present when nothing else matched -- and so
			# ALWAYS, where nothing else is. A default with no `case`
			# beside it is how a single struct is framed by a length the
			# message carries; this said None for it, the accessor was
			# never written, and the check went on calling it, so the
			# generated C did not compile (openmlx4, 2026-11-19). `0` is
			# never absent; `_arm_member` drops the block it would guard.
			matched = matched_values(variant)
			if not matched:
				return (older[len(" || "):] or "0",
				        arm.source or "default")
			test = " || ".join(_is(held, one.value) for one in matched)
			# One comparison is bare, as a `case` arm's is: wrapped, it
			# became `if ((arg_kind == 0u))`, which clang warns on by
			# default (-Wparentheses-equality) in every consumer's build.
			if len(matched) == 1 and not older:
				return test, arm.source or "default"
			return f"({test}{older})", arm.source or "default"
		if older:
			return (f"({_is_not(held, arm.value)}{older})",
			        arm.source or str(arm.value))
		return _is_not(held, arm.value), arm.source or str(arm.value)

	def _prefix_reach(self, struct: ResolvedStruct, text: str,
			constant: int) -> int:
		"""How many bytes the guard on an extent's lengths has to see: the
		fixed prefix, and every getter the lengths call at a static offset.

		WebSocket's `frame` has one whole fixed byte and reads `masked`, a
		bit of the next, to size its key: a walk handing the extent a
		one-byte tail read a byte past the buffer -- ASan, once a stream
		of frames joined the flat set and its slow check was asked
		(26.1220). The answer stays the constant, as Rust and Python read
		the absent bit as zero and come to it too."""
		reach = constant
		for one in struct.layout.placements:
			if one.offset_bits is None or one.scalar is None \
					or "." in one.path[len(struct.name) + 1:]:
				continue
			getter = ident(self.prefix, struct.name,
			               c_name(self._local(struct, one)), "get")
			if re.search(rf"\b{getter}\(view\b", text):
				# The scalar's own width: `masked` shares its byte with the
				# length after it and adds nothing to the offset chain.
				width = max(one.scalar.bits, traverse.fixed_span_bits(one))
				reach = max(reach, (one.offset_bits + width + 7) // 8)
		return reach

	def _varint_run(self, struct: ResolvedStruct, placement: Placement,
			declared: "ast.VarintDecl", held: str, base: str, width: int,
			read: str, taken: str, ctype: str,
			decoded: str, encoded: str) -> list[str]:
		"""`uvar v[n]` -- a run of varints, walked (26.683).

		Four accessors, which is what a Sequential run answers: how many
		there are, how far the run reaches, how far it reaches AT LEAST,
		and the value at an index. The span is what places every member
		after the run, and is the one the single-varint path got wrong by
		measuring one element.

		`_at` walks from the first element because an element's offset is
		the sum of the lengths before it. `project.md` states that as the
		capability -- "`access` of an array of varints is `Sequential`,
		never `Random`" -- so the cost is the documented one rather than a
		shortcut nobody declared.

		A run that stops early stops: a truncated or overlong element ends
		the walk, which makes the span the bytes actually there and lets
		`validate` report the frame as short rather than the accessor
		inventing a length.

		`_span_min` exists because that is the wrong answer for
		`required`, and dangerously so. Measured on `{ 3, 0x81 }` -- a
		six-byte message of which two had arrived -- the walk broke on the
		truncated first element, the span came back 0, and `required`
		answered SITU_OK: a caller would have stopped reading and parsed a
		message missing four bytes.

		Where the walk stops early the minimum is every byte PRESENT plus
		one, and then one for each element it never started. The first
		version counted one byte for the element it stopped inside, which
		is a true lower bound and a loose one: a single truncated element
		whose first byte had arrived was credited with the one byte it
		already had, so a run that is the last member of its struct read
		as complete. The form here is exact for every prefix measured.

		It saturates for the same reason every other arithmetic in
		`required` does -- a declared count of four billion is a need
		nobody can satisfy rather than a sum that wraps (26.556).

		`decoded` rather than the raw bytes, because a `svar` run holds
		zigzag-encoded elements and the single-element path has always
		applied the transform. The first draft of this returned the raw
		value: -1 would have read as 1, 1 as -2, and nothing in the frame
		would have looked wrong.
		"""
		local = c_name(self._local(struct, placement))
		# `minimal` is a property of EVERY element, and the single-varint
		# path checks it in the accessor that decodes. `_at` is that
		# accessor here, so the refusal belongs in it; `_span` goes on
		# measuring the bytes that are actually there, a padded element
		# occupying its padding whether the schema admits it or not.
		refuse = ([
			"",
			f"\t\t/* `{placement.varint}` is `minimal`: a padded element is"
			" a second",
			"\t\t * encoding of one value, which this schema does not"
			" admit. */",
			f"\t\tif (used != {encoded}) {{",
			"\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t}",
		] if declared.minimal else [])
		count = ident(self.prefix, struct.name, local, "count")
		span  = ident(self.prefix, struct.name, local, "span")
		least = ident(self.prefix, struct.name, local, "span_min")
		at_fn = ident(self.prefix, struct.name, local, "at")
		view  = held.split(".")[0]
		# `uvar v[remaining]`: the frame says how many BYTES and nothing
		# says how many varints, so the count is a walk to the end of the
		# view, and an element the frame cuts short is not counted --
		# `check` refuses that frame (26.742). This answered the constant
		# `0u` until 26.733 and was declined in all four after it.
		if walks_to_the_frame_end(placement):
			counted = [
				f"\tuint32_t at = {base};",
				"\tuint32_t seen = 0u;",
				"",
				f"\twhile (at < {held}.limit) {{",
				"\t\tuint64_t raw = 0;",
				f"\t\tuint32_t used = {read};",
				"",
				"\t\tif (used == 0u) {",
				"\t\t\tbreak;",
				"\t\t}",
				"\t\tat   += used;",
				"\t\tseen += 1u;",
				"\t}",
				"\treturn seen;",
			]
			says = [
				f"/* How many `{placement.varint}`s `{placement.name}` holds:"
				" the whole",
				" * ones from its start to the end of the frame, which is"
				" what sizes it.",
				" * One the frame cuts short is not counted (26.742). */",
			]
		else:
			total   = self._count_expression(struct, placement, held)
			counted = [f"\treturn (uint32_t){total};"]
			says    = [
				f"/* How many `{placement.varint}`s `{placement.name}` holds:"
				" the count",
				" * the message declares, bounded (14.2b). */",
			]

		walk = [
			f"\tuint32_t at = {base};",
			f"\tuint32_t n = {count}({view});",
			"\tuint32_t seen = 0u;",
			"",
			"\twhile (seen < n) {",
			"\t\tuint64_t raw = 0;",
			"\t\tuint32_t used;",
			"",
			f"\t\tif (at >= {held}.limit) {{",
			"\t\t\tbreak;",
			"\t\t}",
			f"\t\tused = {read};",
			"\t\tif (used == 0u) {",
			"\t\t\tbreak;",
			"\t\t}",
		]
		at_body = [
			"{",
			*walk,
			*refuse,
			"\t\tif (seen == index) {",
			f"\t\t\t*out = {decoded};",
			"\t\t\treturn SITU_OK;",
			"\t\t}",
			"\t\tat   += used;",
			"\t\tseen += 1u;",
			"\t}",
			"\treturn SITU_ERR_BOUNDS;",
			"}",
		]
		return [
			*says,
			f"static inline uint32_t {count}({taken})",
			"{",
			*counted,
			"}",
			"",
			f"/* How far `{placement.name}` reaches, in bytes: the sum of"
			" each",
			f" * element's own length, 1 to {width} apiece. This is what"
			" places",
			" * every member after the run. */",
			f"static inline uint32_t {span}({taken})",
			"{",
			*walk,
			"\t\tat   += used;",
			"\t\tseen += 1u;",
			"\t}",
			f"\treturn at - ({base});",
			"}",
			"",
			f"/* How far `{placement.name}` reaches AT LEAST: the bytes of"
			" the",
			" * elements that are whole, plus one for each that is not"
			" there",
			" * yet. `required` asks this one, because a truncated element"
			" makes",
			" * the span above SHORTER and a short span reads as a"
			" complete",
			" * message. */",
			f"static inline uint32_t {least}({taken})",
			"{",
			*walk,
			"\t\tat   += used;",
			"\t\tseen += 1u;",
			"\t}",
			"\tif (seen < n) {",
			"\t\t/* The walk stopped early, so the run needs MORE than what",
			"\t\t * is here: every byte present plus one, and then one for",
			"\t\t * each element it never started. Counting one for the",
			"\t\t * element it stopped INSIDE was the loose version -- a",
			"\t\t * single truncated element reported a minimum of one byte",
			"\t\t * where one byte of it had already arrived, so a run that",
			"\t\t * is the last member read as complete. */",
			f"\t\treturn situ_need_u32(",
			f"\t\t\tsitu_need_u32(situ_remaining_u32({held}.limit,"
			f" {base}), 1u),",
			"\t\t\tn - seen - 1u);",
			"\t}",
			f"\treturn at - ({base});",
			"}",
			"",
			f"/* The `index`th `{placement.varint}` of `{placement.name}`,"
			" reached by",
			" * walking: this run is Sequential and the walk is the cost"
			" the",
			" * capability names; `_next` walks the whole run in one pass.",
			" *",
			" * SITU_OK            decoded; *out is the value",
			" * SITU_ERR_BOUNDS    `index` is past the count, or the frame"
			" ends",
			" *                    mid-element",
			" * SITU_ERR_CONSTRAINT  the element is padded and"
			" `minimal` is",
			" *                    declared */",
			f"static inline situ_err_t {at_fn}({taken}, uint32_t index,"
			f" {ctype} *out)",
			*at_body,
			*self._varint_cursor_of(
				ident(self.prefix, struct.name, local, "next"), taken, ctype,
				at_body, walks_to_the_frame_end(placement)),
		]


	def _varint_field(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Decode a varint field, and say how wide it turned out to be.

		Two accessors, because a varint answers two questions and a caller
		usually wants one of them. `_get` decodes the value; `_len` says how
		many bytes it occupied, which is what every member after it in this
		frame is measured through. That is what `offset = Dynamic` costs here,
		and it is a read rather than a scan.

		There was no accessor at all until this, and the note said so -- but
		the note was the smaller half of the problem. `_length_expression` had
		no case for a varint either, so it fell through to the array branch and
		returned a length of zero: every member after a varint got an offset
		computed as though the varint were not there, and read the varint's own
		bytes. Silently, and with an accessor that looked like any other.
		"""
		declared = next((decl for decl in self.schema.varints()
		                 if decl.name == placement.varint), None)
		if declared is None:
			return []

		local  = c_name(self._local(struct, placement))
		get    = ident(self.prefix, struct.name, local, "get")
		length = ident(self.prefix, struct.name, local, "len")
		# Through the gate where there is one (26.571). This passed
		# `gated=False` and took `situ_view_t`, so a varint inside a sealed
		# region had its decoder, its `_value` and its `_len` reachable
		# WITHOUT the verification token section 14.3 exists to demand --
		# while every other member kind in this backend takes the gate. C++
		# emits nothing for such a member and Python and Rust put it on the
		# gate, so the bypass was this backend's alone.
		gate   = self._gate_type(struct, placement)
		taken  = f"{gate} gate" if gate else "situ_view_t view"
		held   = "gate.view" if gate else "view"
		base   = self._base_expression(struct, placement,
		                               gated=gate is not None)
		width  = declared.max_bytes
		signed = declared.transform is ast.VarintTransform.ZIGZAG
		ctype  = "int64_t" if signed else "uint64_t"

		decoded = ("(int64_t)situ_zigzag_decode(raw)" if signed else "raw")

		# The two encodings differ in which end the groups come from, and the
		# big-endian one in what its last permitted byte carries -- eight bits
		# and no continuation flag where there is no spare bit for one.
		# Saturating: this is a LENGTH handed to a reader, and a wrapped
		# one tells it there are four billion bytes to decode from an
		# offset past the end (26.675).
		room = f"situ_remaining_u32({held}.limit, at)"
		stem = f"situ_{varint_stem(declared)}"
		read = (f"{stem}_get(situ_base({held}) + at, {room},"
		        f" {varint_limits(declared, 'u')}, &raw)")
		encoded = f"{stem}_len({varint_measure(declared, 'raw', 'u')})"

		# A RUN of varints, which `project.md` section 828 documents as a
		# construct whose `access` is Sequential: the layout and the
		# capability map have always carried it -- `uvar v[n]` is
		# `Bounded(0, count * max_bytes)` with `access=Sequential` -- and no
		# backend emitted a run for it. The dispatch above returns on
		# `varint is not None` before any array branch, so `v[n]` got the
		# SINGLE varint's accessors and `required` measured one element:
		# bbq-predictor read 3 bytes where 5 were there (26.683).
		#
		# Sequential by construction and not by choice: an element's offset
		# is the sum of the lengths before it, so reaching index `i` is a
		# walk of `i` decodes. That is what the documented axis says.
		if is_varint_run(placement):
			return self._varint_run(struct, placement, declared, held,
			                        base, width, read, taken, ctype,
			                        decoded, encoded)

		minimal = ([
			"",
			"\t/* `minimal` is declared, so a padded encoding is a different",
			"\t * encoding of the same value and this schema does not admit",
			"\t * one. Without the check `canonical` would be a claim nothing",
			"\t * enforced. */",
			f"\tif (used != {encoded}) {{",
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}",
		] if declared.minimal else [])

		return [
			f"/* `{placement.name}` is a `{placement.varint}`: 1 to {width}"
			f" bytes, and how",
			" * many is in the bytes themselves.",
			" *",
			" * SITU_OK            decoded; *out is the value",
			" * SITU_ERR_BOUNDS    the frame ends mid-value, or it is longer"
			" than",
			f" *                    the {width} bytes this type allows",
			*([" * SITU_ERR_CONSTRAINT a non-minimal encoding, which `minimal`"
			   " refuses"] if declared.minimal else []),
			" */",
			f"static inline situ_err_t {get}({taken}, {ctype} *out)",
			"{",
			f"	uint32_t at = {base};",
			"	uint64_t raw = 0;",
			"	uint32_t used;",
			"",
			# At a base of zero the question is whether the frame holds a
			# byte at all, and `0u >= limit` asked it in the form an
			# analyser reads as an unsigned compared with zero (26.1092).
			(f"	if ({held}.limit == 0u) {{" if base == "0u"
			 else f"	if (at >= {held}.limit) {{"),
			"		return SITU_ERR_BOUNDS;",
			"	}",
			"",
			f"	used = {read};",
			"	if (used == 0u) {",
			"		return SITU_ERR_BOUNDS;",
			"	}",
			*minimal,
			"",
			f"	*out = {decoded};",
			"	return SITU_OK;",
			"}",
			"",
			f"/* The same value, read where an error cannot be returned: the",
			" * length arithmetic downstream of this field is not fallible, and",
			" * making it so would put an error path in every accessor after"
			" it.",
			" *",
			" * `validate` is what makes this safe -- an unvalidated frame"
			" reads",
			" * zero, which is the bargain every other accessor makes with the",
			" * bounds check it did not do. */",
			f"static inline {ctype} "
			f"{ident(self.prefix, struct.name, local, 'value')}({taken})",
			"{",
			f"\t{ctype} value = 0;",
			"",
			f"\t(void){get}({'gate' if gate else 'view'}, &value);",
			"\treturn value;",
			"}",
			"",
			f"/* How many bytes `{placement.name}` occupies. Zero where it"
			f" cannot be",
			" * read at all, which keeps every offset derived from it inside"
			" the",
			" * frame -- a width guessed at the maximum would push them past"
			" the end.",
			" * A caller who needs to tell the two apart asks `_get`. */",
			f"static inline uint32_t {length}({taken})",
			"{",
			f"	uint32_t at = {base};",
			"	uint64_t raw = 0;",
			"",
			(f"	if ({held}.limit == 0u) {{" if base == "0u"
			 else f"	if (at >= {held}.limit) {{"),
			"		return 0u;",
			"	}",
			f"	return {read};",
			"}",
		]

	def _reserved_note(self, placement: Placement) -> list[str]:
		return [
			"",
			f"/* {placement.path} : {placement.type_name} -- reserved, no accessor.",
			" * Reserved regions are validated on parse, not exposed; see the",
			" * validate function below. */",
		]

	def _marker(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		"""The byte-order marker's constants and accessors (section 8.3).

		The marker is compared as a byte sequence, not decoded as a number: it
		has to be readable before its own byte order is known. Reading it big
		endian and comparing against the literal as written is the only
		interpretation that does not presuppose the answer.

		The host constant is what a writer uses instead of hardcoding an order,
		which is what makes the writer deterministic even though the format is
		not canonical.
		"""
		from situc.expr import evaluate

		marker = self.markers[placement.type_name or placement.name]
		scalar = placement.scalar
		assert scalar is not None

		env    = self.resolved.layout.env
		little = evaluate(marker.little, env)
		big    = evaluate(marker.big, env)
		width  = scalar.bits
		base   = macro(self.prefix, struct.name, placement.name)
		local  = c_name(self._local(struct, placement))

		return [
			f"#define {base}_LITTLE 0x{little:0{width // 4}X}u",
			f"#define {base}_BIG    0x{big:0{width // 4}X}u",
			"",
			"/* The host's own order, resolved at compile time. A writer stores",
			" * this rather than picking an order, so the writer is deterministic",
			" * even though the format admits both. */",
			"#if SITU_HOST_BIG",
			f"#define {base}_HOST {base}_BIG",
			"#else",
			f"#define {base}_HOST {base}_LITTLE",
			"#endif",
			"",
			f"static inline int "
			f"{ident(self.prefix, struct.name, local, 'is_little')}(situ_view_t view)",
			"{",
			f"\tconst uint{width}_t held = situ_get_be{width}(situ_base(view) +"
			f" {placement.offset_bytes}u);",
			"",
			f"\treturn {self._marker_test(marker, 'held', 'little', width)};",
			"}",
			# The marker as read, big-endian whatever it says: what a
			# member hands a struct that takes its order as an argument
			# (`record(order = magic)`), and the one reading of it that
			# does not presuppose the answer.
			f"static inline uint{width}_t "
			f"{ident(self.prefix, struct.name, local, 'get')}(situ_view_t view)",
			"{",
			f"\treturn situ_get_be{width}(situ_base(view) + {placement.offset_bytes}u);",
			"}",
			f"static inline uint{width}_t "
			f"{ident(self.prefix, struct.name, local, 'host')}(void)",
			"{",
			f"\treturn {base}_HOST;",
			"}",
			f"static inline void "
			f"{ident(self.prefix, struct.name, local, 'set_host')}(situ_view_t view)",
			"{",
			f"\tsitu_put_be{width}(situ_base(view) + {placement.offset_bytes}u, {base}_HOST);",
			"}",
		]

	def _value_base(self, struct: ResolvedStruct, placement: Placement,
			gated: bool = False) -> str:
		"""The pointer a scalar accessor loads from.

		A statically placed field reads from the view base at a constant
		displacement. A dynamically placed one has its offset resolved first,
		so the displacement folds into the pointer and the load itself stays a
		single access.

		A gated accessor reads through the wrapper's view, which is the same
		frame view: the gate is a compile-time obligation, not a different base,
		so the load is still `base + K`.
		"""
		base = "situ_base(gate.view)" if gated else "situ_base(view)"
		if placement.offset_bits is not None:
			return base
		return f"({base} + {self._base_expression(struct, placement, gated)})"

	def _value_offset(self, placement: Placement) -> int | None:
		return None if placement.offset_bits is not None else 0

	def _scalar_bytes(self, scalar: ScalarType) -> int:
		"""How many bytes a scalar's load touches. A bit-packed field is
		inside a container the layout already placed, and its container is
		what has to be in the view."""
		return max(1, (scalar.bits + BITS_PER_BYTE - 1) // BITS_PER_BYTE)

	def _version(self, struct: ResolvedStruct, placement: Placement,
			held: str) -> str:
		"""The version a `[since]` member asks, of the view `held` names."""
		assert placement.version_field is not None
		if traverse.handed_version(struct, placement):
			return self._over_fields(struct, placement.version_field, held)
		reads = ident(self.prefix, struct.name,
		              c_name(placement.version_field), "get")
		return f"{reads}({held})"

	def _version_of(self, struct: ResolvedStruct, field: Placement,
			held: str) -> str:
		"""The same, of the version field itself."""
		if field.parameter:
			return self._argument_name(field)
		return f"{ident(self.prefix, struct.name, c_name(field.name), 'get')}" \
		       f"({held})"

	def _versioned_read(self, struct: ResolvedStruct, placement: Placement,
			held: str) -> str:
		"""A `[since]` scalar as a length or a choice reads it: its value,
		and zero where the frame stops before it (26.1792).

		Its getter has an error to hand back and an expression nowhere to
		put one. What reads it is `[since]` its version or a later one
		(append-only), and asks the version first."""
		scalar = placement.scalar
		assert scalar is not None
		base  = (f"situ_base({held})" if placement.offset_bits is not None
		         else "(situ_base(%s) + %s)" % (held, self._base_expression(
			         struct, placement, held == "gate.view")))
		start = (f"{placement.offset_bytes}u"
		         if placement.offset_bits is not None
		         else self._base_expression(struct, placement,
		                                    held == "gate.view"))
		load  = self._load_expression(
			scalar, placement, base,
			offset=None if placement.offset_bits is not None else 0)
		return (f"(situ_in_bounds({held}, {start},"
		        f" {self._scalar_bytes(scalar)}u) ? {load} : 0)")

	def _fits(self, struct: ResolvedStruct, placement: Placement,
			bytes_: int, held: str = "view", gated: bool = False) -> str | None:
		"""Whether a fixed-size member at a *dynamic* offset is in the view.

		None where the question does not arise: a statically placed member is
		inside the frame by the bounds check that acquired the view (20.2),
		which is the argument that makes every constant-offset access
		unchecked. A member placed after a variable-length region is not
		covered by it -- its offset is a sum of lengths the message chose, and
		`example/packet` put its tag 65 kilobytes past a 62-byte view.

		The offset is already clamped to the view (`situ_advance_u32`), so
		what remains to ask is whether the member *fits* there. It is the same
		bargain 26.27 struck for lengths: the accessor answers safely, and
		`validate` reports the message as malformed.

		A parameter is in no frame, past a run or not: its value is the
		caller's (26.1616).
		"""
		if placement.parameter:
			return None
		if traverse.out_of_the_parents_reach(
				struct, self.resolved.structs, placement) \
				and plain_steps(struct, placement, handed=True) and not gated:
			local = c_name(local_name(struct, placement))
			outer = self.resolved.find(
				f"{struct.name}.{local_name(struct, placement).split('.')[0]}")
			assert outer is not None
			return (f"{ident(self.prefix, struct.name, local, 'in_frame')}"
			        f"({held}{self._reaching_call(struct, outer.placement)})")
		if placement.offset_bits is not None:
			return None
		base = self._base_expression(struct, placement, gated)
		return f"situ_in_bounds({held}, {base}, {bytes_}u)"

	def _is_array(self, placement: Placement) -> bool:
		"""Whether this member is a run of elements rather than one nested
		struct.

		**Asked of the placement, not of the resolved table.** This used to
		be `self.resolved.find(placement.path + "[]") is not None` -- whether
		the resolver had absorbed the element's members under `x[]` -- which
		is a property of the resolver's output standing in for a property of
		the schema. The two agree for every non-recursive element, which is
		why the corpus could not tell them apart.

		They come apart on a struct that names itself (0054). Absorbing a
		recursive element's members would not terminate, so the resolver
		correctly emits none -- and the proxy then answered "not an array"
		for `node children[count]`, routing a run to the single-nested-struct
		path. The header called a span nothing defined.

		**The resolver's answer is kept and the placement is asked only where
		it cannot have one.** Replacing the proxy outright was wrong and the
		suite said so in 25 places: `dnsname`, `netlink`, `ipv6ext` and
		`edges` have members that satisfy "has a count or a length field"
		and are single nested structs to the resolver, so widening this
		routed them to the run path and their `_view` helpers stopped being
		emitted.

		A self-referencing element is the one case where the resolver has no
		answer to defer to -- absorbing its members would not terminate -- so
		that is the only case this adds.
		"""
		if self.resolved.find(placement.path + "[]") is not None:
			return True
		# A versioned run's elements are under its arm (26.1792).
		if self.resolved.find(
				f"{placement.path}.{HELD}{placement.name}>[]") is not None:
			return True
		return (self._recursive(placement.type_name or "")
		        and (placement.array_count is not None
		             or placement.sized_by is not None
		             # A `while` run declares neither a count nor a driving
		             # field, so the three tests above miss it and a run was
		             # routed to the single-nested-struct path: `validate`
		             # called a `_view` helper a run does not have, and the
		             # generated source did not compile. The recursive
		             # `while` run was never built, which is why the corpus
		             # could not say so.
		             or placement.repeat_while is not None
		             or data_sized(placement)))

	def _member_after_region(self, struct: ResolvedStruct,
			region: Placement) -> Placement | None:
		"""The first top-level member declared after `region`, or None.

		An empty region's position, which nothing else in the struct
		states: it has no interior to borrow a start from, and the member
		following it begins exactly where it would have.
		"""
		order = list(struct.layout.placements)
		here  = next((i for i, held in enumerate(order)
		              if held.path == region.path), None)
		if here is None:
			return None
		top = {held.path for held in self._top_level(struct)}
		return next((held for held in order[here + 1:]
		             if held.path in top), None)

	def _disc(self, struct: ResolvedStruct, variant: Placement,
			held: str, bounded: bool = False,
			extra: dict[str, str] | None = None) -> str:
		"""A variant's discriminant, as C over the view `held`.

		`switch (remaining)` (26.1125) is a shape the frame's length
		decides: the bytes from where the variant starts to the end of the
		view, which is what `remaining` means in a size (26.986)."""
		source = variant.discriminant or ""
		if "remaining" in source:
			at = next(one for one in struct.layout.placements
			          if one.path == variant.path)
			start = self._base_expression(struct, at)
			if held != "view":
				start = start.replace("(view)", f"({held})")
			extra = {**(extra or {}), "remaining":
			         f"situ_remaining_u32({held}.limit, {start})"}
		text = grouped(source, self._over_fields(struct, source, held, bounded,
		                                         extra))
		text = traverse.numbered(variant, text, lambda part: self._over_fields(
			struct, part, held, bounded, extra))
		if not traverse.signed_discriminant(struct, variant):
			return text
		return f"(int64_t)({text})"

	def _remaining_from(self, struct: ResolvedStruct, placement: Placement,
			held: str) -> dict[str, str] | None:
		"""`remaining` in a member's size: the bytes from where the member
		starts to the end of the view, as the walkers have always read it.

		`u64 x[remaining / 8]` named no field, so the solver took it for a
		constant and every backend read one element (26.986). Offered only
		over `view`, the name every offset function is written against.
		"""
		if held != "view" or "remaining" not in (placement.size_expr or ""):
			return None
		start = self._base_expression(struct, placement)
		return {"remaining": self._framed(
			struct, placement, "view",
			f"situ_remaining_u32(view.limit, {start})")}

	def _framed(self, struct: ResolvedStruct, placement: Placement,
			held: str, room: str) -> str:
		"""`remaining` for a member: an arm's ends where its variant does."""
		variant = traverse.framing_variant(struct, placement)
		return room if variant is None else \
			f"situ_min_u32({room}, " \
			f"{self._length_expression(struct, variant, held)})"

	def _base_in(self, struct: ResolvedStruct, placement: Placement,
			held: str) -> str:
		"""`_base_expression` in the view named `held`: a `while` over elements
		took each one's nested struct from where the parent's frame has it
		(26.2045)."""
		return re.sub(r"\bview\b", held, self._base_expression(struct, placement))

	def _base_expression(self, struct: ResolvedStruct, placement: Placement,
			gated: bool = False) -> str:
		"""Where this member starts, in bytes, as a C expression.

		An `authenticated` region has no offset function, because it is not a
		member: it consumes no bytes of its own and names bytes its members
		already account for (`traverse.NOT_A_MEMBER`). Where such a region sits
		at a constant offset nobody noticed; behind a variable-length member,
		two callers -- the covered span a tag hands its algorithm, and
		`validate`'s bounds check -- named a function nothing defines, and the
		generated header did not compile. Its start is its first member's, for
		the reason `_region_end` gives for its end being its last member's.
		"""
		if placement.offset_bits is not None:
			return f"{placement.offset_bytes}u"
		if placement.from_end is not None:
			return f"situ_from_end_u32(view.limit, {placement.from_end}u)"
		if placement.kind in NOT_A_MEMBER:
			inside = [held for held in self._top_level(struct)
			          if placement.name in held.regions]
			if inside:
				return self._base_expression(struct, inside[0], gated)
			# An EMPTY region has no first member to take a position from,
			# and `0u` is not a position -- it is the start of the struct.
			# A tag covering it was handed the whole frame, its own bytes
			# included, which is the one range a tag must never be given.
			#
			# It needs BOTH halves to go wrong: an empty region AND a
			# dynamic one. Static-and-empty returns above on
			# `offset_bits`, and dynamic-and-non-empty takes the branch
			# above this. Measured over the four cells (26.448).
			#
			# Where it sits is where the member after it begins: the
			# region consumes no bytes, so its start, its end and that
			# member's offset are one number. Declaration order comes
			# from the layout, which carries the region; `_top_level`
			# drops it, which is why the list is filtered rather than
			# indexed.
			after = self._member_after_region(struct, placement)
			if after is not None:
				return self._base_expression(struct, after, gated)
			return "view.limit"
		# A VARIANT has no offset function either: C emits one per arm
		# member, and every arm starts where the variant does. So it starts
		# where its first arm member starts -- the authenticated region's
		# answer above, for the same reason. Behind a variable-length member
		# `validate`'s frame check for a variant whose arms are all one size
		# named `situ_s_body_offset`, which nothing defines, and the source
		# did not compile; C++, Rust and Python inline the sum (26.749).
		if placement.kind == "variant":
			first = next((member for _arm, member
			              in arm_members(struct, placement)
			              if member is not None
			              # `at` puts its arm elsewhere (26.1825).
			              and member.located is None), None)
			if first is not None:
				return self._base_expression(struct, first, gated)
		local    = c_name(self._local(struct, placement))
		argument = "gate.view" if gated else "view"
		# The struct's arguments travel with the view (0050): an offset
		# function sums the lengths in front of this member, and one of those
		# lengths can be the caller's own number. Passed from here rather
		# than at each of this method's callers, which is what keeps the one
		# offset call in the tree in step with the one definition.
		named = "offset" if placement.index_table is None else "start"
		return (f"{ident(self.prefix, struct.name, local, named)}"
		        f"({argument}{self._argument_args(struct)})")

	def _top_level(self, struct: ResolvedStruct) -> list[Placement]:
		"""The struct's own members, in order, partitioning its bytes exactly.

		An `authenticated` region is left out: it consumes no bytes of its own,
		it names bytes its members already account for, and counting both would
		double every offset after it. A `sealed` region stays, because its
		members are the codec's output and are not in this list.
		"""
		return own_members(struct)

	# -- leads (`skip`) --------------------------------------------------

	def _leads_here(self, struct: ResolvedStruct,
			placement: Placement) -> bool:
		"""Whether THIS struct emits the lead family for this member.

		Asked in one place because the stride and the scan have to agree
		about it: a stride emitted where the scan is not is a call to a
		function nobody defines, which C refuses at the point of use and
		the other three would not notice until the accessor ran.

		The exclusions are `_field_body`'s own. A nested struct's member
		belongs to that struct, an element's field belongs to the element
		type, and an arm's members are emitted by a family of their own --
		each has its own offset chain, and the lead belongs beside it.
		"""
		if not placement.skip:
			return False
		if self._arm_guard(struct, placement) is not None:
			return False
		if not is_own_member(struct, placement):
			return False
		return (self._has_length(struct, placement)
		        and self._offset_blocker(struct, placement) is None)

	def _lead_scan(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The byte set, and how many leading bytes are in it.

		A set rather than a delimiter list, and the difference is the whole
		construct: a scan matches a SEQUENCE and stops before it, a lead
		tests one byte at a time and stops at the first that is not in the
		set. `situ_skip` is that, and it is why `situ_scan_any` could not be
		reused with one-byte alternatives -- it would answer where the
		whitespace STARTS.
		"""
		local  = c_name(self._local(struct, placement))
		sym    = ident(self.prefix, struct.name, local, "lead_set")
		fn     = ident(self.prefix, struct.name, local, "lead_from")
		count  = len(placement.skip)
		bytes_ = ", ".join(f"0x{byte:02X}u" for byte in placement.skip)
		shown  = " ".join(one.replace("\\", "\\\\")
		                  for one in placement.skip_shown) or f"{count} byte(s)"

		return [
			"",
			f"/* The bytes that may stand in front of `{placement.name}`:"
			f" {shown}.",
			" *",
			" * They are the member's own, so the struct still partitions its",
			" * bytes exactly -- what the lead costs is the offset, which is",
			" * a scan from here on rather than a number. */",
			f"static const uint8_t {sym}[{count}] = {{{bytes_}}};",
			"",
			f"static inline uint32_t {fn}(situ_view_t view, uint32_t at)",
			"{",
			f"\treturn situ_skip(situ_base(view) + at,"
			f" situ_remaining_u32(view.limit, at), {sym}, {count}u);",
			"}",
		]

	def _stride_helpers(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""How far a lead member reaches: its lead plus its content.

		One function rather than adding the lead at every site, because the
		sites are the offset chain of every later member, the struct's
		extent and the offsets cache -- and a lead added at three of those
		and missed at the fourth is a member placed on top of another with
		nothing to report it.
		"""
		local  = c_name(self._local(struct, placement))
		lead   = ident(self.prefix, struct.name, local, "lead_from")
		stride = ident(self.prefix, struct.name, local, "stride")
		start  = ident(self.prefix, struct.name, local, "start")
		deep   = self._lead_needs_depth(struct, placement)

		if placement.is_fixed_size:
			content = f"{fixed_span_bits(placement) // BITS_PER_BYTE}u"
		else:
			content = self._content_length_expression(
				struct, placement, "view", running="at + lead",
				depth="depth" if deep else None)

		suffix = "_at" if deep else ""
		carry  = ", uint32_t depth" if deep else ""
		pass_  = ", depth" if deep else ""

		reach = [
			f"static inline uint32_t {stride}_from{suffix}(situ_view_t view,"
			f" uint32_t at{carry})",
			"{",
			f"\tconst uint32_t lead = {lead}(view, at);",
			"",
			f"\treturn lead + ({content});",
			"}",
		]
		return [
			"",
			f"/* How far `{placement.name}` reaches from `at`: the whitespace",
			" * in front of it, then the member itself. Every sum over the",
			" * members of this struct goes through here, which is what keeps",
			" * the lead from being counted in some of them and not others. */",
			*reach,
			*self._marked_copy(struct, reach),
			"",
			f"static inline uint32_t {stride}{suffix}(situ_view_t view{carry})",
			"{",
			f"\treturn {stride}_from{suffix}(view, {start}(view){pass_});",
			"}",
		]

	# -- delimited members (section 8.6.1) ------------------------------

	def _is_record_run(self, placement: Placement) -> bool:
		"""`T x[] until "D"` where T is a struct: a run of records, not bytes.

		The two spell alike and mean different things, and getting them
		confused is silent. For a byte array the delimiter ends the *content*,
		so the scan looks for it anywhere. For a run of records it ends the
		*run*, and is only a terminator where an element would otherwise
		start -- a CRLF inside the first header line is part of that line, not
		the end of the block. Scanning for it anywhere found the first one and
		stopped there.
		"""
		return (bool(placement.delimiters)
		        and placement.type_name in self.structs)

	def _is_counted_run(self, placement: Placement) -> bool:
		"""`T x[n]` where T is a struct with no single size."""
		return is_counted_run(self.resolved.structs, placement)

	def _is_run_element(self, name: str) -> bool:
		"""Whether anything needs to know how long one `name` is.

		A run walks them, a nested member has to size its sub-view, and an
		`indexed` region has to narrow an offset to one element. All three read
		the same function, and gating it on the run alone left the nested case
		reaching for `SIZE_FIXED` instead -- and later left an indexed region
		saying it could not compute an extent that was simply not emitted.
		"""
		if self._run_elements is None:
			self._run_elements = self._named_by_a_run()
		return name in self._run_elements

	def _named_by_a_run(self) -> frozenset[str]:
		"""Every struct `_is_run_element` says yes to: the schema's and the
		same each time, where one question looked at every member of it."""
		return frozenset(
			held.type_name for other in self.resolved.structs.values()
			for held in (entry.placement for entry in other.entries)
			if self._is_record_run(held) or held.repeat_while is not None
			or held.kind == "indexed"
			# A *count*-driven run of struct elements walks them too,
			# and this did not name it: `adv_report reports[num]`,
			# where each report carries its own `data[data_length]`,
			# got no extent function -- and the accessor above reached
			# for `SIZE_FIXED` on a struct that has no such macro
			# (26.36).
			or self._is_counted_run(held) or self._is_nested_member(held))

	def _is_nested_member(self, placement: Placement) -> bool:
		"""One nested struct, not a run of them.

		A `while` run declares neither a count nor a driving field, so it
		answered True here until the nesting probe asked the question for
		its own sake: `node kids[] while (more != 0)` was rendered as a
		single nested `node` and probed with a `_view` accessor that does
		not exist for a run. The two other callers `or` this with the run
		tests, so the looseness was inert until something needed the
		distinction rather than the union.
		"""
		return (placement.kind == "field"
		        and not placement.delimiters
		        and placement.array_count is None
		        and placement.sized_by is None
		        and placement.size_expr is None
		        and placement.repeat_while is None
		        and placement.type_name in self.structs)

	def _recursive(self, name: str) -> bool:
		"""Whether this struct can contain itself (0054).

		Its extent calls its own run's span and that span calls the extent
		back, so two things follow that no other struct needs: the pair has
		to be forward-declared, since no emission order puts both above the
		other; and the recursion has to carry a depth, or a hostile message
		nests as deep as its own length allows.

		`traverse` owns the decision and the other three backends were
		already asking it; this one had its own copy, written before the
		shared one existed and never retired. The copies then disagreed the
		moment the shared one learned about mutual cycles -- so `item` in an
		`expr -> item -> expr` pair was recursive to three backends and not
		to this one, which emitted a call to a `_span_at` it never defined.
		"""
		return is_recursive(self.resolved.structs, name)

	def _descends(self, struct: ResolvedStruct, name: str) -> bool:
		"""Whether a member of `struct` typed `name` carries the depth."""
		return descends(self.resolved.structs, struct, name)

	def _nesting_probe(self, struct: ResolvedStruct) -> list[str]:
		"""How deep this message actually nests, for `validate` to judge.

		`extent_at` cannot answer it: at the limit it returned zero, and zero
		is also what an absent run returns, so a message that nested too deep
		measured short and validated clean. It answers the rest of the view
		there now (26.1127), which a message that merely ends there answers
		too -- a length is still not a verdict. That is 26.113's "wrong values
		indistinguishable from right ones" with the limit folded into a
		length, and it is why the refusal cannot live in the extent.

		So this walks and counts instead, capped one above the format's own
		`[depth]` so it terminates on any input. It is O(message) and only
		for a recursive type -- a cost the schema asked for by declaring a
		depth, and the reason `validate` otherwise leaves array elements to
		the caller does not reach it: this reads no element's *values*, only
		how far the structure goes.

		**And it navigates by frame, not through the accessors.** A sub-view
		from `_at` or `_view` is sized by the element's extent, and the
		extent is bounded -- so the probe was looking through a window the
		bound had already closed, and could not see past the thing it exists
		to see past. In the direct case that was invisible: one restart per
		level with a whole `[depth]` of headroom is enough to reach one past
		the bound, which is all the probe needs. In a mutual cycle a turn
		costs two levels and the truncation compounds, so `nesting`
		saturated exactly AT the bound and `validate` returned OK for a
		message twice as deep as the format allows.

		Taking `situ_remaining_u32(view.limit, at)` instead makes the descent independent of
		the quantity being judged. The extent is still used to step to the
		next sibling, and a zero there stops the walk -- after that element
		has been probed, which is the case that matters: an element whose
		extent the bound refused is an element the probe has already
		reported on.
		"""
		if not self._recursive(struct.name):
			return []

		name  = ident(self.prefix, struct.name, "nesting")
		# One above whichever bound this build enforces. Where `[limit]` is
		# below `[depth]` that is the limit, and the consequence is worth
		# stating rather than hiding: **this build then refuses a too-deep
		# message without determining whether it is also malformed**, because
		# finding that out costs exactly the frames `[limit]` exists to save.
		cap   = min(depth_limit(self.schema, struct.name),
		            declared_depth(self.schema, struct.name)) + 1
		# A member's position may follow an argument, and so may what a
		# child is handed, so the probe takes the tail as `_extent_at` does.
		tail  = self._argument_tail(struct)
		lines = [
			"",
			f"/* How deep this `{struct.name}` nests, capped at {cap + 1}.",
			" *",
			" * Capped so it terminates on any input, and one above the",
			" * bound THIS BUILD ENFORCES -- not the declared depth, which",
			" * this said until a schema stated `[depth]` and `[limit]`",
			" * separately and the two stopped being one number. A probe",
			" * that saturated at the bound could not tell a conforming",
			" * message from a violating one. */",
			f"static inline uint32_t {name}_at(situ_view_t view,"
			f" uint32_t depth{tail});",
			f"static inline uint32_t {name}_at(situ_view_t view,"
			f" uint32_t depth{tail})",
			"{",
			f"\tuint32_t deepest = depth;",
			"",
			f"\tif (depth > {cap}u) {{",
			f"\t\treturn depth;\t/* capped: past here the answer is"
			" \"too deep\" */",
			"\t}",
		]
		# A view shorter than the struct's fixed bytes holds no child, and the
		# offsets below read the fixed prefix unguarded, as an extent past its
		# own guard does. Unreachable while an extent at the cap answered 0 --
		# the parent stopped short before handing such a view down -- and
		# reached once it answered the rest of the view (26.1127).
		least = traverse.size_floor(self.resolved.structs, struct.name)
		if least:
			lines.extend([
				f"\tif (!situ_in_bounds(view, 0u, {least}u)) {{",
				"\t\treturn depth;\t/* nothing here to descend into */",
				"\t}"])
		# The cycle, not this struct. `expr -> item -> expr` descends into
		# `item`, so the probe calls the PEER's `_nesting_at` and the two
		# bounce -- which is what makes the count a count of nested structs
		# rather than of turns. Keyed on `own_members` and on the cycle,
		# where this read `entries` and `type_name == struct.name`: that is
		# direct self-reference over a FLATTENED list, so it matched
		# `expr.items[].body` -- a member of the element -- and generated a
		# walk over an accessor spelled for a member `expr` does not have.
		cycle = set(recursion_cycle(self.resolved.structs, struct.name))
		for placement, guard in self._recursive_members(struct, cycle):
			target = placement.type_name or ""
			local  = c_name(self._local(struct, placement))
			peer   = ident(self.prefix, target, "nesting")
			handed = self._child_args(struct, placement, index="i")
			# A varint cut short ahead of it leaves it unplaced: it would be
			# read at the varint's own start, the same struct again, to the
			# cap -- a lone CBOR `d9` "nested too deep" (26.1135).
			cut = [ident(self.prefix, struct.name,
			             c_name(self._local(struct, held)), "len")
			       + "(view) == 0u"
			       for held in traverse.cut_short_ahead(struct, placement)]
			if cut:
				lines.extend([f"\tif ({' || '.join(cut)}) {{",
				              "\t\treturn deepest;",
				              "\t}"])

			if holds_of(placement) in cycle:
				peer = ident(self.prefix, holds_of(placement) or "", "nesting")
				lines.extend([
					"\t{",
					"\t\tsitu_view_t element;",
					"",
					f"\t\tif ({ident(self.prefix, struct.name, local, 'view')}"
					"(view, &element"
					f"{self._member_args(struct, placement)}) == SITU_OK) {{",
					f"\t\t\tconst uint32_t found = {peer}_at(element,"
					" depth + 1u);",
					"",
					"\t\t\tif (found > deepest) {",
					"\t\t\t\tdeepest = found;",
					"\t\t\t}",
					"\t\t}",
					"\t}",
				])
				continue

			if placement.located is not None:
				# Placed by `at`, so it is reached from the MESSAGE, as
				# `validate` reaches it, through the view's owner -- not from
				# this frame, which does not contain it (openmlx4's FS2:
				# `chain following at head.next`). The accessor's view is
				# sized by one element's extent, which no longer walks the
				# chain, so it does not close before the bound as a frame
				# window would. A view with no message has no chain to follow.
				lines.extend([
					"\t{",
					"\t\tsitu_view_t element;",
					"",
					"\t\tif (view.owner != NULL",
					f"\t\t\t\t&& {ident(self.prefix, struct.name, local, 'view')}"
					"(view.owner, view, &element) == SITU_OK",
					*([] if guard is None else [f"\t\t\t\t&& ({guard})"]),
					"\t\t\t\t) {",
					f"\t\t\tconst uint32_t found = {peer}_at(element,"
					f" depth + 1u{handed});",
					"",
					"\t\t\tif (found > deepest) {",
					"\t\t\t\tdeepest = found;",
					"\t\t\t}",
					"\t\t}",
					"\t}",
				])
				continue

			base = self._base_expression(struct, placement, gated=False)

			if self._is_nested_member(placement):
				# One of them, not a run: `item.body` is a single `expr`,
				# and `node.body.kid` is the arm of a tagged tree.
				# Inside the frame, as the other three ask: a member at its
				# very end is an empty view `situ_view_sub` hands back, and
				# counting it read as a level nobody sent (26.904).
				room   = self._probe_room(struct, placement, base)
				inside = (f"{base} < view.limit" if room is None
				          else f"{room} > 0u")
				room   = room or f"situ_remaining_u32(view.limit, {base})"
				reach  = (f"{inside} && situ_view_sub(view, {base},"
				          f" {room}, &element) == SITU_OK")
				lines.extend([
					"\t{",
					"\t\tsitu_view_t element;",
					"",
					f"\t\tif ({reach}",
					*([] if guard is None else [f"\t\t\t\t&& ({guard})"]),
					"\t\t\t\t) {",
					f"\t\t\tconst uint32_t found = {peer}_at(element,"
					f" depth + 1u{handed});",
					"",
					"\t\t\tif (found > deepest) {",
					"\t\t\t\tdeepest = found;",
					"\t\t\t}",
					"\t\t}",
					"\t}",
				])
				continue

			element = self.resolved.structs[placement.type_name]
			step    = self._element_extent_call(element, handed)
			if step is None:
				continue
			# The emitted `_count`, not `_count_expression`. The latter
			# renders the length field a COUNTED run reads and answers a
			# literal `0u` for a `while` run, which has no such field -- so
			# the loop never ran, the probe returned `depth`, and `validate`
			# could not refuse a too-deep message through a `while` run at
			# all. The accessor answers for every run shape because it is
			# the same function the run's own walk uses.
			#
			# A count the schema states has no accessor (26.1819).
			count   = ident(self.prefix, struct.name, local, "count")
			more, none = self._steps(placement, n="i")
			counted = (f"{placement.array_count}u"
			           if placement.array_count is not None else
			           f"{count}(view{self._run_count_args(struct, placement)})")
			lines.extend([
				"\t{",
				f"\t\tuint32_t at = {base};",
				"\t\tuint32_t i;",
				f"\t\tconst uint32_t n = {counted};",
				"",
				f"\t\tfor (i = 0u; i < n && {more}; i++) {{",
				"\t\t\tsitu_view_t element;",
				"\t\t\tuint32_t    found;",
				"\t\t\tuint32_t    size;",
				"",
				"\t\t\tif (situ_view_sub(view, at, situ_remaining_u32(view.limit, at),"
				" &element)",
				"\t\t\t\t\t!= SITU_OK) {",
				"\t\t\t\tbreak;",
				"\t\t\t}",
				f"\t\t\tfound = {peer}_at(element, depth + 1u{handed});",
				"\t\t\tif (found > deepest) {",
				"\t\t\t\tdeepest = found;",
				"\t\t\t}",
				f"\t\t\tsize = {step};",
				f"\t\t\tif ({none} || size > situ_remaining_u32(view.limit, at)) {{",
				"\t\t\t\tbreak;",
				"\t\t\t}",
				"\t\t\tat = at + size;",
				"\t\t}",
				"\t}",
			])
		# Past the cap the answer is "too deep" whatever the rest holds, and
		# every such answer is the same number, `cap + 1`. So stop there
		# rather than probing the siblings: each sibling is stepped over by
		# an extent measured from depth 0, and a run of CBOR maps behind a
		# few levels of other items probed one level's bytes again per
		# level -- 160 bytes took 2.4 billion instructions in `_check`, a
		# run of 40 maps a second at -O1, about 1.6 times per map added.
		stopped: list[str] = []
		for line in lines:
			stopped.append(line)
			if line.strip() == "deepest = found;":
				indent = line[:len(line) - len(line.lstrip())]
				stopped.extend([f"{indent}if (deepest > {cap}u) {{",
				                f"{indent}\treturn deepest;\t/* too deep:"
				                " nothing further changes that */",
				                f"{indent}}}"])
		lines = stopped
		walked = lines[lines.index("{") + 1:]
		if not re.search(r"\bview\b", "\n".join(walked)):
			lines.append("\t(void)view;")
		lines.extend(self._argument_unused(struct, tail, *walked))
		lines.extend(["\treturn deepest;", "}",
		              "",
		              f"static inline uint32_t {name}(situ_view_t view{tail})",
		              "{",
		              f"\treturn {name}_at(view, 0u"
		              f"{self._argument_args(struct)});",
		              "}"])
		return lines + self._loop_probe(struct, cap)

	def _loops(self, struct: ResolvedStruct) -> str | None:
		"""The loop probe's name where the over-limit branch asks one."""
		if chain_link(self.resolved.structs, self.schema, struct.name) is None:
			return None
		return ident(self.prefix, struct.name, "loops")

	def _loop_probe(self, struct: ResolvedStruct, cap: int) -> list[str]:
		"""Whether a linked list comes back to an element it has passed.

		Asked only past `[limit]`, where the answer decides between DEPTH
		and CONSTRAINT and costs nothing on any message under the limit
		(`traverse.chain_link`, 26.1254). Two cursors, one stepping twice
		as the other steps once, meet if the chain loops: no memory and
		no second walk of the whole chain, and `cap` steps find every loop
		that the probe above could reach before its cap.
		"""
		loops = self._loops(struct)
		if loops is None or depth_limit(self.schema, struct.name) \
				>= declared_depth(self.schema, struct.name):
			return []
		link  = chain_link(self.resolved.structs, self.schema, struct.name)
		assert link is not None
		guard = next((held for placement, held
		              in self._recursive_members(struct, {struct.name})
		              if placement.path == link.path), None)
		step  = ident(self.prefix, struct.name, "link")
		local = c_name(self._local(struct, link))
		return [
			"",
			f"/* The `{struct.name}` the chain goes on to from `view`, where it",
			" * goes on. */",
			f"static inline int {step}(situ_view_t view, situ_view_t *next)",
			"{",
			"\treturn view.owner != NULL",
			f"\t\t&& {ident(self.prefix, struct.name, local, 'view')}"
			"(view.owner, view, next) == SITU_OK",
			*([] if guard is None else [f"\t\t&& ({guard})"]),
			"\t\t;",
			"}",
			"",
			f"/* Whether the chain from `view` links back to a `{struct.name}`"
			" it has",
			" * passed: endless, so malformed, where one merely longer than",
			" * `[limit]` is well formed and refused as DEPTH (26.1254). */",
			f"static inline int {loops}(situ_view_t view)",
			"{",
			"\tsitu_view_t slow = view;",
			"\tsitu_view_t fast = view;",
			"\tuint32_t    step;",
			"",
			# As many steps as the message has bytes, which is at least
			# as many elements as it can hold: two cursors meet within the
			# chain's tail and its loop together, and `[limit]` steps
			# missed a loop entered late (26.1496).
			"\tfor (step = 0u; view.owner != NULL && step <= view.owner->size;"
			" step++) {",
			f"\t\tif (!{step}(fast, &fast) || !{step}(fast, &fast)",
			f"\t\t\t\t|| !{step}(slow, &slow)) {{",
			"\t\t\treturn 0;",
			"\t\t}",
			"\t\tif (fast.base == slow.base && fast.limit == slow.limit) {",
			"\t\t\treturn 1;",
			"\t\t}",
			"\t}",
			"\treturn 0;",
			"}",
		]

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
		return self._framed(struct, placement, "view",
		                    f"situ_remaining_u32(view.limit, {start})")

	def _recursive_members(self, struct: ResolvedStruct,
			cycle: set[str]) -> list[tuple[Placement, str | None]]:
		"""Members of `struct` typed as something in its cycle, arms too,
		each with the condition under which it is there.

		`own_members` answers for the frame and drops a variant's arms,
		which is right for placing bytes and wrong here: `case 1: node kid`
		is a member of this struct that holds the recursion, and it is how a
		tagged tree is written. An arm's own placement is reached through
		`arm_members`, so the two lists are asked separately and joined.

		**An arm carries a guard and an ordinary member does not.** The arm
		is present only when the discriminant selects it, and a probe that
		descended regardless would read whatever follows the discriminant as
		the recursive type -- so a leaf whose other arm happens to hold a
		byte the probe reads as a tag comes back nested, and `validate`
		refuses a message the format allows. The condition is the same
		comparison the extent's own ternary chain makes.
		"""
		found: list[tuple[Placement, str | None]] = []
		for placement in own_members(struct):
			if (placement.type_name or "") in cycle \
					or holds_of(placement) in cycle:
				found.append((placement, None))
				continue
			if placement.kind != "variant" or placement.discriminant is None:
				continue
			disc = self._disc(struct, placement, "view")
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

	def _depth_checks(self, struct: ResolvedStruct) -> list[str]:
		"""`validate`'s two depth verdicts, which are different verdicts.

		Past the format's own `[depth]` the message is malformed and gets
		`SITU_ERR_CONSTRAINT`, exactly as a thirteenth month does. Past this
		build's `[limit]` it is well formed and refused anyway, and gets
		`SITU_ERR_DEPTH` -- a statement about the reader rather than about
		the bytes. A receiver that logged them alike would report its own
		configuration as an attack (0054).
		"""
		if not self._recursive(struct.name):
			return []
		declared = declared_depth(self.schema, struct.name)
		limit    = depth_limit(self.schema, struct.name)
		name     = ident(self.prefix, struct.name, "nesting")
		handed   = self._argument_args(struct)
		loops    = self._loops(struct)
		if limit < declared:
			return [
				f"\t/* This build follows `{struct.name}` only {limit} deep"
				f" (`[limit]`), where",
				f"\t * {format_allows(self.schema, struct.name)}. Past the"
				" limit the message",
				"\t * is refused as more than this reader will spend --"
				" which is a",
				"\t * statement about the reader, not about the bytes, and"
				" is why this",
				"\t * is not SITU_ERR_CONSTRAINT.",
				"\t *",
				"\t * Such a message is NOT also judged against the format's"
				" own depth:",
				"\t * finding that out means walking to it, which costs"
				" exactly the",
				"\t * frames the limit exists to save. */",
				f"\tif ({name}(view{handed}) > {limit}u) {{",
				"\t\t/* The struct, not one of its members: nesting is the",
				"\t\t * shape's property and no member is the one that",
				"\t\t * broke it. Said here because `check`'s contract is",
				"\t\t * that every refusal sets `*which` on the line above",
				"\t\t * it -- a rule the depth checks did not know about,",
				"\t\t * and the first recursive schema in the corpus is",
				"\t\t * what asked. */",
				"\t\t*which = 0xFFFFFFFFu;",
				*(["\t\treturn SITU_ERR_DEPTH;"] if loops is None else
				  ["\t\t/* Unless it loops: then no limit would take it. */",
				   f"\t\treturn {loops}(view) ? SITU_ERR_CONSTRAINT"
				   " : SITU_ERR_DEPTH;"]),
				"\t}",
			]
		return [
			f"\t/* `{struct.name}` nests at most {declared} deep"
			" (`[depth]`), so a message",
			"\t * past it is malformed in the way a thirteenth month is. */",
			f"\tif ({name}(view{handed}) > {declared}u) {{",
			"\t\t/* The struct, not one of its members: nesting is the",
			"\t\t * shape's property and no member broke it. */",
			"\t\t*which = 0xFFFFFFFFu;",
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}",
		]

	def _recursive_prototypes(self, struct: ResolvedStruct) -> list[str]:
		"""Forward declarations for a struct that names itself.

		`extent` calls the run's span and the span calls `extent` back on
		each element. There is no order that puts both above the other, which
		is what a prototype is for -- and without them the header does not
		compile: an implicit declaration and a conflicting type, which is
		what `build` refused rather than emitting while 0054 was half built.
		"""
		if not self._recursive(struct.name):
			return []
		# `declared_depth` and NOT `depth_limit`, because this sentence
		# describes the `_at` form's own guard and that guard is the
		# format's `[depth]`. The two spellings are the same number for
		# every schema that states only `[depth]`, which is every schema in
		# this repository -- so the wrong one read correctly from the day
		# `[limit]` arrived until a schema stated both. With `[depth] = 8,
		# limit = 3` the header said "bounded by 3" over code reading
		# `depth >= 9u`: a false statement about a stack bound, in the file
		# a user reads to decide whether to trust one.
		bound = declared_depth(self.schema, struct.name) + 1
		# The whole cycle, not this struct. `expr`'s run accessors call
		# `situ_item_extent`, and `item` is emitted after `expr`, so
		# declaring only `expr`'s pair leaves the header refusing to compile
		# on an implicit declaration -- the same failure a self-cycle has
		# without any prototype at all, one struct further round.
		#
		# Repeated where more than one struct of the cycle emits them, which
		# C permits for a declaration and which is cheaper than deciding
		# which member of the cycle is allowed to speak: that decision would
		# have to agree with the emission order, and the emission order is
		# not this function's to know.
		cycle = recursion_cycle(self.resolved.structs, struct.name)
		lines = [
			"",
			f"/* `{struct.name}` can contain itself"
			+ ("" if len(cycle) == 1
			   else f" through {' -> '.join(cycle)}") + ", so its extent",
			" * and the span of the run holding it call each other. No",
			" * emission order puts both above the other, which is what",
			" * these are for.",
			" *",
			f" * The `_at` form carries the depth, bounded by {bound} rather",
			" * than by the message's own length: a hostile message would",
			" * otherwise nest as deep as its bytes allow, and 20.1 promises",
			" * generated code has a bounded stack. */",
		]
		for peer in cycle:
			name = ident(self.prefix, peer, "extent")
			deep = ident(self.prefix, peer, "nesting")
			peer_struct = self.resolved.structs.get(peer)
			# Only a peer that has an extent. A cycle through `[holds]` can
			# pass through a struct no run walks: `held_boxes` is reached
			# by the bytes that hold it, so nothing asks how long it is and
			# `_struct_extent` defines nothing. The prototype alone is
			# `-Werror=unused-function`, the trap 26.679 records below.
			taken = ("" if peer_struct is None
			         else self._argument_tail(peer_struct))
			if peer_struct is None or self._has_extent(peer_struct):
				lines.extend([
					f"static inline uint32_t {name}(situ_view_t view{taken});",
					f"static inline uint32_t {name}_at(situ_view_t view,"
					f" uint32_t depth{taken});",
				])
				if peer_struct is not None and self._reads(peer_struct):
					lines.extend(self._marked_prototypes(peer_struct))
			lines.extend([
				# The nesting probe bounces round the cycle the same way and
				# needs the same declarations. It declared itself and only
				# itself, which is all a self-cycle needs and one short of
				# what a mutual one does.
				f"static inline uint32_t {deep}_at(situ_view_t view,"
				f" uint32_t depth{taken});",
			])
			# And the verdict pair, for the same reason one step along.
			# `form`'s `check` calls `list`'s `validate` -- a variant arm is
			# a struct and validating the arm is validating that struct --
			# and `list` is emitted after `form`, so the call was ahead of
			# its declaration. hull reported it from its own frontend
			# protocol: a three-line schema importing `canonical.situ` and
			# using `form` produced a header that would not compile, an
			# implicit declaration and then a conflicting type (26.679).
			#
			# `canonical.situ` on its own compiles, which is what says it is
			# the emission order rather than the pair: a schema that IMPORTS
			# the cycle emits the pair in the other order.
			#
			# ONLY for an IMPORTED peer, and `static inline` to match.
			# `_validate_decl` chooses the form on `_imported`: a struct
			# that arrives by import is defined `static inline` in the
			# header with no prototype, which is the case that needs one;
			# a struct of this schema's own is DECLARED non-static in the
			# header already and defined in the `.c`, so a prototype here
			# is both wrong in form and redundant.
			#
			# Declaring it `static` for an own struct is what the gate
			# caught: `situ_object_check` declared static and never
			# defined, which `-Werror=unused-function` refuses. The form
			# was read off `canonical.situ`, which is imported, and
			# generalised to every cycle -- one schema's shape taken for
			# the rule.
			if peer_struct is not None and self._imported(peer):
				tail = self._argument_tail(peer_struct)
				lines.extend([
					f"static inline situ_err_t "
					f"{ident(self.prefix, peer, 'validate')}"
					f"(situ_view_t view{tail});",
					f"static inline situ_err_t "
					f"{ident(self.prefix, peer, 'check')}"
					f"(situ_view_t view, uint32_t *which{tail});",
				])
			# AND `required`, which is the next function along the same
			# argument. A nested member frames itself through the nested
			# struct's own `required` (26.684), and in a cycle that call
			# is ahead of its definition: `json`'s `element` nests
			# `value`, and `value` is emitted after it, so the header did
			# not compile on an implicit declaration. `sexpr` and
			# `edges.nest_group` the same.
			#
			# Unlike the verdict pair this is needed for an OWN struct as
			# well, because `required` is `static inline` in the header
			# either way -- it is not part of the `.c`.
			#
			# Gated on `_frames_itself`, which renders it and looks: a
			# prototype for a `static inline` the emitter then declines to
			# define is `-Werror=unused-function`, and that is exactly the
			# trap 26.679's own comment above records falling into.
			if peer_struct is not None and self._frames_itself(peer_struct):
				lines.extend(self._required_prototypes(peer_struct))
		return lines + self._predicate_prototypes(struct, cycle)

	def _required_prototypes(self, struct: ResolvedStruct) -> list[str]:
		"""A cycle peer's `required`, and its depth-carrying form (26.1174)."""
		name = ident(self.prefix, struct.name, "required")
		tail = self._argument_tail(struct)
		return [
			f"static inline situ_err_t {name}"
			f"(const uint8_t *data, uint32_t have, uint32_t *need{tail});",
			*([f"static inline situ_err_t {name}_at"
			   f"(const uint8_t *data, uint32_t have, uint32_t *need{tail},"
			   " uint32_t depth);"]
			  if carries_framing_depth(self.resolved.structs, struct) else []),
		]

	def _marked_prototypes(self, struct: ResolvedStruct) -> list[str]:
		"""What a walk over this struct calls to measure one and ask about it."""
		name  = ident(self.prefix, struct.name, "extent")
		lines = [f"static inline {self._field_ctype(held)} "
		         f"{ident(self.prefix, struct.name, c_name(self._local(struct, held)), 'get')}"
		         "_from(situ_view_t view, uint32_t at);"
		         for held in self._reads(struct)
		         if held.scalar is not None
		         and held.varint is None and held.radix is None]
		lines.extend(
			f"static inline {'uint64_t' if held.varint else self._field_ctype(held)} "
			f"{ident(self.prefix, struct.name, c_name(self._local(struct, held)), 'value')}"
			"_from(situ_view_t view, uint32_t known);"
			for held in self._reads(struct)
			if held.varint is not None or held.radix is not None)
		return [*lines,
		        f"static inline uint32_t {name}_marked_at(situ_view_t view,"
		        f" uint32_t depth, uint32_t *marks"
		        f"{self._argument_tail(struct)});"]

	def _predicate_prototypes(self, struct: ResolvedStruct,
			cycle: list[str]) -> list[str]:
		"""Getters a `while` predicate reads on a peer in this cycle.

		A `while` run's walk asks the element a question -- `sep == 0x2C` --
		which is a getter on the element's struct, and `containment_order`
		cannot put both members of a cycle first. So `object`'s walk called
		`situ_member_sep_get` seventeen hundred lines above its definition
		and the header did not compile. The other three backends are
		unaffected: C++ orders classes and declares the cycle's, Rust and
		Python resolve names at call time.

		Only scalars, and only the names the predicate actually contains: a
		`static inline` declared and never defined is a warning, and this
		header is built with `-Werror`.
		"""
		import re

		lines: list[str] = []
		for placement in own_members(struct):
			# A COUNTED run crosses the cycle for the `required` declaration
			# below and has no predicate, so it reaches the first half of this
			# loop and not the second. `expr`'s run of `item` asked
			# `situ_item_required` two hundred lines above its definition and
			# the header did not compile -- the same failure the `while` run
			# had, in the run spelling this loop did not name (26.557).
			counted = self._is_counted_run(placement)
			if placement.repeat_while is None and not counted:
				continue
			element = self.resolved.structs.get(placement.type_name or "")
			if element is None or element.name not in cycle:
				continue
			# `_required` frames a run one element at a time by asking the
			# element the same question, so it crosses the cycle too --
			# `frameable` because that is what decides whether the element
			# has one to call, and declaring a `static inline` nothing
			# defines is a warning this header treats as an error.
			if frameable(self.resolved.structs, element):
				lines.extend(self._required_prototypes(element))
			if placement.repeat_while is None:
				continue
			for held in readable_names(element):
				local = local_name(element, held)
				if held.scalar is None or "." in local:
					continue
				if not re.search(rf"\b{re.escape(local)}\b",
				                 placement.repeat_while):
					continue
				lines.append(
					f"static inline {self._field_ctype(held)} "
					f"{ident(self.prefix, element.name, c_name(local), 'get')}"
					f"(situ_view_t view{self._member_tail(element, held)});")
		return lines

	def _once_in_flight(self, question: str, struct: ResolvedStruct,
			ask: Callable[[], bool]) -> bool:
		"""A yes or no that is had by rendering, rendered once.

		Each arm of a cycle asks it of every other, and CBOR's eighteen
		structs were rendered 38520 times to write their header once
		(26.1406). Kept with what is in flight, where a cycle is cut -- of
		that, what this struct leads to: with all of it, hull's manifest asked
		30744 times for 69 structs that hold no cycle (26.1887).
		"""
		extents, required = (
			traverse.leading_back(self.resolved.structs, struct.name,
			                      frozenset(flight))
			for flight in (self._in_extent, self._in_required))
		key = (question, struct.name, extents, required)
		if key not in self._answered:
			self._answered[key] = ask()
		return self._answered[key]

	def _has_extent(self, struct: ResolvedStruct) -> bool:
		"""Whether `_struct_extent` emits anything for this struct."""
		return self._once_in_flight("extent", struct,
		                            lambda: bool(self._struct_extent(struct)))

	def _struct_extent(self, struct: ResolvedStruct) -> list[str]:
		"""How many bytes one instance of a variable struct occupies.

		Needed to walk a run of them: the next element starts where this one
		ends, and for a struct whose own members are delimited that is not a
		constant. A fixed-size struct has `SIZE_FIXED` and needs none of this.

		**Most who ask want a yes or no** -- "does this struct have an extent
		function", `_has_extent` -- and one of them is reached from
		inside the emission of the same struct's own extent. That is fine
		for a run, whose element is a different struct, and it does not
		terminate for a variant arm that IS the recursion: the arm's length
		is the struct's extent, which asks for the arm's length. Answered
		from `_in_extent` rather than by recursing, and the answer is yes --
		a recursive extent exists and is bounded by `[depth]`, which is
		precisely what makes the arm describable.
		"""
		# Only where something walks a run of these. Emitted for every variable
		# struct it was dead code in most headers, and in one case a function
		# that summed a member with no resolvable length and returned a
		# confident zero.
		if not self._is_run_element(struct.name) \
				and not traverse.a_rule_measures_an_arms_run(
				    self.schema, self.resolved.structs, struct):
			return []
		if struct.name in self._in_extent:
			# Re-entered from its own arm. A non-empty answer, because every
			# caller that can arrive here is asking whether the function
			# exists; the one caller that wants the lines is the outer call,
			# which is still running and will return them.
			return ["/* recursive: this struct's own extent, in flight */"]
		# The arithmetic is shared (traverse.extent_parts); only rendering the
		# per-member lengths is C's business.
		by_version = version_steps(struct)
		if by_version is not None:
			return self._versioned_extent(struct, *by_version)
		parts = extent_parts(self.resolved.structs, struct)
		if parts is None:
			return []
		constant, variable = parts

		self._in_extent.add(struct.name)
		try:
			return self._peek_guarded(
				struct, self._extent_body(struct, constant, variable))
		finally:
			self._in_extent.discard(struct.name)

	def _versioned_extent(self, struct: ResolvedStruct, field: Placement,
			base: int, steps: tuple[tuple[int, int], ...]) -> list[str]:
		"""The extent of a struct whose length is its version's (26.766).

		The members every version carries, then each `[since]` step the
		version reaches. `extent_parts` summed every member, so a nested
		version-1 struct pushed what follows it to where a version-3 one
		ends. The short-frame floor every extent here has, with the version
		field inside it.
		"""
		version = self._version_of(struct, field, "view")
		lines = [
			"",
			f"/* How many bytes one `{struct.name}` occupies at this view's"
			" base: its",
			" * version's length (19.4). */",
			f"static inline uint32_t {ident(self.prefix, struct.name, 'extent')}"
			f"(situ_view_t view{self._argument_tail(struct)})",
			"{",
			*self._argument_unused(struct, self._argument_tail(struct),
			                        version),
			f"\tif (!situ_in_bounds(view, 0u, {base}u)) {{",
			f"\t\treturn {base}u;",
			"\t}",
			f"\tconst uint64_t version = (uint64_t){version};",
			f"\tuint32_t extent = {base}u;",
			"",
		]
		for since, end in steps:
			lines.extend([f"\tif (version >= {since}u) {{",
			              f"\t\textent = {end}u;", "\t}"])
		lines.extend(["\treturn extent;", "}"])
		return lines

	def _version_tail(self, struct: ResolvedStruct, total: str,
			read: str, indent: str = "\t",
			brought: tuple[Placement, int, tuple[tuple[int, int], ...]]
				| None = None) -> list[str]:
		"""The `[since]` tail a message's version reaches, added to `total`.

		`versioned_tail` takes it out of the constant; this puts back what
		the message's own version carries (26.768). Empty where there is
		no such tail, so a caller can add it unconditionally.
		"""
		tail = brought or versioned_tail(self.resolved.structs, struct)
		if tail is None:
			return []
		lines = [f"{indent}{{",
		         f"{indent}\tconst uint64_t version = (uint64_t)({read});",
		         ""]
		for since, added in tail[2]:
			lines.extend([f"{indent}\tif (version >= {since}u) {{",
			              f"{indent}\t\t{total} = situ_need_u32({total},"
			              f" {added}u);",
			              f"{indent}\t}}"])
		return [*lines, f"{indent}}}"]

	def _peek_guarded(self, struct: ResolvedStruct,
			lines: list[str]) -> list[str]:
		"""An extent's lines with each read of this struct's own peeks
		guarded: the field where its bytes are here, zero where they are
		not -- what the Rust and Python getters answer, and so what the
		four agree on.

		A peek consumes nothing, so the constant-prefix guard does not
		cover it: `peek u3 major` left CBOR's `item` reading its major type
		out of a zero-length view, past the buffer, under ASan from
		`validate` on two bytes. Guarding the whole extent instead was
		tried twice and each split the readers: answering the constant
		(0) accepted a zero-byte `tree` that Rust and Python refuse,
		answering the floor (1) refused a zero-byte CBOR value they
		accept. Rust reads the missing discriminant as zero and measures
		that arm -- `tree`'s default arm is a byte, `item`'s arm 0 none --
		and so does this. Own peeks only, each to a whole byte, as the
		layout counts the struct's minimum (hull's findings 14, 16)."""
		own = f"{struct.name}."
		for held in (entry.placement for entry in struct.entries):
			if not (held.peek and held.offset_bits is not None
			        and held.size_bits is not None
			        and held.path.startswith(own)
			        and "." not in held.path[len(own):]):
				continue
			reach  = -(-(held.offset_bits + held.size_bits) // BITS_PER_BYTE)
			getter = (ident(self.prefix, struct.name,
			                c_name(self._local(struct, held)), "get")
			          + "(view)")
			safe   = (f"(situ_in_bounds(view, 0u, {reach}u) ? {getter}"
			          " : 0u)")
			lines  = [line.replace(getter, safe) for line in lines]
		return lines

	def _extent_body(self, struct: ResolvedStruct, constant: int,
			variable: list[Placement]) -> list[str]:
		"""The extent function itself, with `_in_extent` held by the caller.

		Split out so the marker covers every length this renders -- the
		plain forms and the `_at` ones. It covered only the first, and the
		second is where a recursive arm asks for its own struct's extent
		again.
		"""
		terms: list[str | tuple[str, int]] = []
		least, rest = 0, False
		whole = ends_in_the_frame(self.resolved.structs, struct, always=True)
		# The view, and not a sum: a walked run stops at a cut element, and a
		# view narrowed to it would hide it from `validate` (26.907). Never
		# less than what it holds in front of its tail, or a parent handed
		# back a view its fixed getters read past (26.1374).
		if whole:
			least = struct.layout.size_bytes
			front, held = before_the_rest(self.resolved.structs, struct)
			if held and all(self._measured_length(struct, one) is not None
			                for one in held):
				constant, variable, rest = front, held, True
			else:
				constant, variable = 0, []
				terms = [f"view.limit < {least}u ? {least}u : view.limit"
				         if least else "view.limit"]
				if versioned_tail(self.resolved.structs, struct):
					# Its version is read, so it has to be here.
					constant = least
					terms    = [f"view.limit < {least}u ? 0u"
					            f" : view.limit - {least}u"
					            if least else "view.limit"]
		for placement in variable:
			length = self._measured_length(struct, placement)
			if length is None:
				return []
			terms.append(length)
		tail = versioned_tail(self.resolved.structs, struct)
		ending: list[str] = []
		if tail is not None:
			# Behind a tail that takes the rest of the frame there is no
			# room for it, and none to take off (26.1950).
			constant -= 0 if whole else tail[1]
			ending = self._version_tail(struct, "extent",
			        self._version_of(struct, tail[0], "view"))

		name = ident(self.prefix, struct.name, "extent")
		head = [
			"",
			f"/* How many bytes one `{struct.name}` occupies at this view's base.",
			" *",
			" * A run of these is walked rather than indexed, and the walk needs",
			" * to know where each one ends. For a struct whose own members are",
			" * delimited that is a scan, not a constant. */",
		]

		if not self._recursive(struct.name):
			# The argument tail, since a length here may read one (0050) --
			# which nothing reached until a parent could hand one down
			# (0068): no parent measured a struct that takes one.
			taken = self._argument_tail(struct)
			lines = [*head,
			         f"static inline uint32_t {name}(situ_view_t view{taken})",
			         "{"]
			# The lengths below are read OUT OF the fixed prefix, so the
			# prefix has to be here before any of them is touched. It was
			# not checked: a walk hands this function whatever remains of
			# the frame -- `situ_view_sub(view, at, situ_remaining_u32(view.limit, at), ...)`
			# succeeds for any size -- and `adv_report`, whose extent adds
			# `base[8]` to a constant 10, read seven bytes past a five-byte
			# element. libFuzzer found it in a second (26.322).
			#
			# Zero, because that is already the walk's stop signal: every
			# caller reads it as "not an element" and breaks. Refusing would
			# need a second return channel in eleven callers to say what a
			# short tail already means.
			#
			# Only where a term reads the bytes: a length that is the
			# caller's argument alone -- HTTP/2's prioritized field block,
			# five fixed bytes and the rest of the frame's length -- is
			# readable with none of them here, and the guard answered 5
			# where Rust and Python answered the length (26.1182).
			body: list[str] = []
			deeper = traverse.nested_reach(self.schema, struct)
			if (constant or deeper) \
					and any(re.search(r"\bview\b", str(term))
					        for term in [*terms, *ending]):
				said  = "\n".join(map(str, [*terms, *ending] if whole
				                            else terms))
				reach = max(self._prefix_reach(struct, said, constant), deeper)
				# Short of those bytes, the extent is measured over a copy
				# reading zero past the frame, as Rust's and Python's
				# getters read: answering the prefix counted hull's cut
				# `entry` where they did not (26.1449), and one that ends in
				# the frame was no element where they did (26.1871).
				padded = traverse.padded_reach(struct, reach)
				if padded is not None:
					body.extend([
						f"\tuint8_t padded[{padded}];",
						"",
						f"\tif (!situ_in_bounds(view, 0u, {padded}u)) {{",
						f"\t\tview = situ_view_padded(view, padded, {padded}u);",
						"\t}",
						"",
					])
				else:
					body.extend([
						f"\tif (!situ_in_bounds(view, 0u, {reach}u)) {{",
						(f"\t\treturn view.limit < {least}u ? {least}u"
						 " : view.limit;" if rest else
						 # Its least, which the frame does not hold: the
						 # fixed part alone was an element of a run where
						 # Rust and Python had none (26.2043).
						 f"\t\treturn {max(constant, struct.layout.size_bytes)}u;"
						 "\t/* the lengths below are not here to read */"),
						"\t}",
						"",
					])
			body.append(f"\tuint32_t extent = {constant}u;")
			body.extend(f"\textent = situ_add_sat_u32(extent, ({term}));" for term in terms)
			# What stands in front of a tail that takes the rest: the view
			# is the extent wherever it holds that much.
			if rest:
				body.extend(["\tif (extent < view.limit) {",
				             "\t\textent = view.limit;", "\t}"])
			body.extend(ending)
			lines.extend(body)
			# `(void)view;` WHERE THE BODY DOES NOT NAME IT, read off the
			# body rather than guessed from its shape.
			#
			# The test was `not terms and not ending` -- no variable member
			# at all -- and that is not the same question. A struct whose
			# whole extent is its ARGUMENT has a term, and that term reads
			# `arg_block` rather than the view:
			#
			#     struct negotiated { parameter u8 block [stream];
			#                         u8 body[block]; }
			#     struct holder { u8 blk; negotiated(block = 2) one; u8 b; }
			#
			# emitted `situ_negotiated_extent(situ_view_t view, uint8_t
			# arg_block)` whose body names only `arg_block`, so gcc refused
			# the generated header under this project's own
			# `-Wall -Wextra -Werror`: a legal schema that does not compile.
			# Reachable since 0068 step 2 gave a parent a way to hand a
			# constant down, and the bounds check above hid it wherever the
			# struct also had a fixed prefix -- that line names `view`, and
			# it is emitted only `if constant and terms` (26.813).
			#
			# The same rule as `_argument_unused` below, which reads its own
			# signature and body for exactly this reason and says so.
			if not re.search(r"\bview\b", "\n".join(body)):
				lines.append("\t(void)view;")
			lines.extend(self._argument_unused(struct, taken, *body))
			lines.extend(["\treturn extent;", "}"])
			return lines

		# A struct that names itself. The body carries the depth so the
		# recursion is bounded by the schema rather than by the message's
		# length, and the plain form is the entry point at zero.
		#
		# **At the limit this answers zero, which stops the walk rather than
		# refusing**, and 26.113 is right that a limit folded into an answer
		# produces wrong values indistinguishable from right ones. `extent`
		# returns a length and has no error channel, so the refusal lives in
		# `validate` and this is a stack backstop -- safe for the reason a
		# text number's `_value` is safe: a validated frame never reaches it,
		# and an unvalidated one reads short, which is the bargain every
		# accessor here makes with the bounds check it did not do.
		# **The format's `[depth]`, not this build's `[limit]`.** The view a
		# caller gets for an element is sized by this, so capping here at the
		# smaller number does not refuse a deep message -- it makes the bytes
		# past the cap invisible, and every walk over them silently short.
		# `limit` is a refusal and refusals belong in `validate`; a cap on a
		# length can only truncate.
		# One ABOVE the format's depth, so that a message which nests too far
		# is still *measurable* and can therefore be refused. Capped at the
		# depth itself, the bytes of the offending level are invisible: every
		# walk over them comes back short and `validate` sees a conforming
		# message. "At the limit" and "past the limit" have to be
		# distinguishable, or the limit can only truncate.
		limit = declared_depth(self.schema, struct.name) + 1
		steps = self._cursor(struct)
		if steps is not None:
			return self._extent_by_cursor(struct, constant, bool(variable),
			                              steps, limit, head)
		deep  = [length for placement in variable
		         if (length := self._measured_length(struct, placement, "depth"))
		         is not None]
		# The view above, which this list is built without: a recursive struct
		# ending in its frame came out as zero bytes long.
		if terms and not variable:
			deep = [str(one) for one in terms]
		taken = self._argument_tail(struct)
		lines = [*head,
		         f"static inline uint32_t {name}_at(situ_view_t view,"
		         f" uint32_t depth{taken})",
		         "{",
		         f"\tuint32_t extent = {constant}u;",
		         "",
		         f"\tif (depth >= {limit}u) {{",
		         "\t\treturn view.limit;\t/* `[depth]`/`[limit]`: the rest (26.1127) */",
		         "\t}"]
		# The plain branch's guard, for its reason (26.322): a walk hands
		# this whatever remains of the frame, one byte of it included, and
		# the lengths are read out of the fixed prefix. `validate` reached
		# past a one-byte message through `all_fits` here (26.901).
		deeper = traverse.nested_reach(self.schema, struct)
		if (constant or deeper) \
				and any(re.search(r"\bview\b", term)
				        for term in [*deep, *ending]):
			said   = "\n".join(deep)
			reach  = max(self._prefix_reach(struct, said, constant), deeper)
			# Over a copy reading zero past the frame, for the plain
			# branch's reason: C++ guards only the prefix here and reads its
			# peeks as zero, and C alone counted a cut node (26.1449).
			padded = traverse.padded_reach(struct, reach)
			if padded is not None:
				lines.extend([
					f"\tuint8_t padded[{padded}];",
					"",
					f"\tif (!situ_in_bounds(view, 0u, {padded}u)) {{",
					f"\t\tview = situ_view_padded(view, padded, {padded}u);",
					"\t}"])
			else:
				lines.extend([
					f"\tif (!situ_in_bounds(view, 0u, {reach}u)) {{",
					f"\t\treturn {constant}u;\t/* the lengths below are not"
					" here to read */",
					"\t}"])
		lines.extend(f"\textent = situ_add_sat_u32(extent, ({term}));" for term in deep)
		lines.extend(ending)
		if not re.search(r"\bview\b", "\n".join(lines[len(head) + 2:])):
			lines.append("\t(void)view;")
		lines.extend(self._argument_unused(struct, taken,
		                                   *lines[len(head) + 2:]))
		lines.extend(["\treturn extent;", "}", "",
		              f"static inline uint32_t {name}(situ_view_t view{taken})",
		              "{", f"\treturn {name}_at(view, 0u"
		              f"{self._argument_args(struct)});", "}"])
		return lines

	def _extent_by_cursor(self, struct: ResolvedStruct, constant: int,
			variable: bool, steps: list[CursorStep], limit: int,
			head: list[str]) -> list[str]:
		"""The extent of a struct with something behind its recursion.

		Summing the members measures the recursion once for itself and once
		for each term behind it, every one of which finds its own base by
		measuring it again, so a level cost twice the level below it and a few
		dozen bytes of `[` never finished (26.909). So each member is measured
		from where the last one ended, and the saturating cursor is the offset
		chain's own arithmetic, kept beside the plain sum `extent` has always
		been.

		A field read behind the recursion is found by the same pass. `marks`
		holds where each one is, for the terms here and for a `while` run over
		this struct, whose condition asks about the element it just measured.
		"""
		reads = self._reads(struct)
		name  = ident(self.prefix, struct.name, "extent")
		taken = self._argument_tail(struct)
		args  = self._argument_args(struct)
		body  = [f"\tmarks[{index}] = view.limit;"
		         for index in range(len(reads))]
		body.extend([
			f"\tif (depth >= {limit}u) {{",
			"\t\treturn view.limit;\t/* `[depth]`/`[limit]`: the rest (26.1127) */",
			"\t}"])
		deeper = traverse.nested_reach(self.schema, struct)
		if (constant or deeper) and variable:
			body.extend([
				f"\tif (!situ_in_bounds(view, 0u, {constant}u)) {{",
				f"\t\treturn {constant}u;\t/* the lengths below are not"
				" here to read */",
				"\t}"])
		for step in steps:
			if step.kind == "advance":
				body.append(f"\tat = situ_advance_u32(at, {step.size}u,"
				            " view.limit);")
				continue
			member = step.member
			assert member is not None
			if step.kind == "read":
				index = [held.path for held in reads].index(member.path)
				where = "at"
				if member.skip:
					lead  = ident(self.prefix, struct.name,
					              c_name(self._local(struct, member)),
					              "lead_from")
					where = (f"situ_advance_u32(at, {lead}(view, at),"
					         " view.limit)")
				body.append(f"\tmarks[{index}] = {where};")
				continue
			# A pad's length is how far `at` is from the next multiple, which
			# only the cursor knows: it has no expression, and `0` here left
			# the padding out of the sum `at` had just moved past.
			if step.kind == "pad":
				# Held to the frame, as every measure holds it (26.1640,
				# 26.1902): `required` asks for the whole of it.
				body.extend([f"\tterm = situ_align_up_u32(at, {step.size}u,"
				             " view.limit) - at;",
				             "\textent = situ_add_sat_u32(extent, term);",
				             "\tat += term;"])
				continue
			length = self._reading_marks(struct, self._length_expression(
				struct, member, running="at", depth="depth"))
			for one in self._measures.get(member.path, ()):
				length = re.sub(rf"\b{one}\(view\b", f"{one}_from(view, at",
				                length)
			# A length that says where it starts says the same thing.
			if member.offset_bits is None:
				length = length.replace(self._base_expression(struct, member),
				                        "at")
			body.extend([f"\tterm = {length};", "\textent = situ_add_sat_u32(extent, term);",
			             "\tat = situ_advance_u32(at, term, view.limit);"])
		# The prefix guard by what the lengths below it read, as the plain
		# extent's (26.1220).
		guard = f"\tif (!situ_in_bounds(view, 0u, {constant}u)) {{"
		if guard in body:
			reach = max(deeper, self._prefix_reach(
				struct, "\n".join(body), constant))
			body[body.index(guard)] = \
				f"\tif (!situ_in_bounds(view, 0u, {reach}u)) {{"
		inner = "_marked_at" if reads else "_at"
		carry = ", uint32_t *marks" if reads else ""
		lines = [*head,
		         f"static inline uint32_t {name}{inner}(situ_view_t view,"
		         f" uint32_t depth{carry}{taken})",
		         "{",
		         f"\tuint32_t extent = {constant}u;",
		         "\tuint32_t at = 0u;",
		         *(["\tuint32_t term;"]
		           if any(step.kind in ("term", "pad") for step in steps)
		           else []),
		         "",
		         *self._argument_unused(struct, taken, *body),
		         *body,
		         "\treturn extent;",
		         "}"]
		if reads:
			lines.extend([
				"",
				f"static inline uint32_t {name}_at(situ_view_t view,"
				f" uint32_t depth{taken})",
				"{",
				f"\tuint32_t marks[{len(reads)}];",
				"",
				f"\treturn {name}_marked_at(view, depth, marks{args});",
				"}"])
		lines.extend(["",
		              f"static inline uint32_t {name}(situ_view_t view{taken})",
		              "{", f"\treturn {name}_at(view, 0u{args});", "}"])
		return lines

	def _cursor(self, struct: ResolvedStruct) -> list[CursorStep] | None:
		"""How this struct measures itself, where a sum would not do.

		Held once it is known, because the answer is asked for every field
		and the lengths it depends on are rendered to find out.
		"""
		if struct.name not in self._cursors:
			self._cursors[struct.name] = None
			steps = (cursor_walk(self.resolved.structs, struct)
			         if self._is_run_element(struct.name) else None)
			if steps is not None and all(
					step.member is None or step.kind in ("read", "pad")
					or self._has_length(struct, step.member)
					for step in steps):
				self._cursors[struct.name] = steps
		return self._cursors[struct.name]

	def _reads(self, struct: ResolvedStruct,
			own: bool = False) -> list[Placement]:
		"""The fields a pass over this struct records, in `marks` order.

		The whole list, or with `own` what the struct's own terms read and so
		what its helpers have to be handed. Nothing where nothing measures
		the struct by cursor, which is what keeps a walk asking the accessor.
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
					or self._has_length(struct, step.member)
					for step in walk[0]):
				self._walks[struct.name] = walk
		return self._walks[struct.name]

	def _walked_index(self, struct: ResolvedStruct,
			placement: Placement) -> int | None:
		"""Where the pass notes `placement`, or None where it does not."""
		walk = self._walk(struct)
		for index, held in enumerate(walk[1] if walk is not None else ()):
			if held.path == placement.path:
				return index
		return None

	def _walked_prototype(self, struct: ResolvedStruct) -> list[str]:
		"""The pass is called from accessors emitted ahead of it."""
		if self._walk(struct) is None:
			return []
		name = ident(self.prefix, struct.name, "walked")
		return [f"static inline uint32_t {name}(situ_view_t view, uint32_t index"
		        f"{self._argument_tail(struct)});", ""]

	def _walked(self, struct: ResolvedStruct) -> list[str]:
		"""Where each field a length reads is, found in one pass (26.918)."""
		walk = self._walk(struct)
		if walk is None:
			return []
		steps, reads = walk
		body = [f"\tmarks[{index}] = view.limit;"
		        for index in range(len(reads))]
		starts = self._passed_starts(struct, steps)
		kept   = {member.path: name for member, name in starts.values()}
		marked = {member.path for member in reads}
		if starts:
			finer = traverse._steps_over(struct, traverse.own_members(struct),
			                             marked | set(kept))
			assert finer is not None, "each starts on a byte"
			last  = max(at for at, step in enumerate(finer)
			            if step.kind == "read" and step.member == reads[-1])
			steps = finer[:last + 1]
		for step in steps:
			if step.kind == "advance":
				body.append(f"\tat = situ_advance_u32(at, {step.size}u,"
				            " view.limit);")
				continue
			member = step.member
			assert member is not None
			if step.kind == "read" and member.path in kept:
				body.append(f"\tconst uint32_t {kept[member.path]} = at;")
			if step.kind == "read" and member.path not in marked:
				continue
			if step.kind == "read":
				index = [held.path for held in reads].index(member.path)
				where = "at"
				if member.skip:
					lead  = ident(self.prefix, struct.name,
					              c_name(self._local(struct, member)),
					              "lead_from")
					where = (f"situ_advance_u32(at, {lead}(view, at),"
					         " view.limit)")
				body.append(f"\tmarks[{index}] = {where};")
				continue
			if step.kind == "pad":
				body.append(f"\tat = situ_align_up_u32(at, {step.size}u,"
				            " view.limit);")
				continue
			length = self._walk_term(struct, member)
			assert length is not None, "`_walk` asked"
			for call, (_, name) in starts.items():
				length = length.replace(call, name)
			body.append(f"\tat = situ_advance_u32(at, ({length}), view.limit);")
		name  = ident(self.prefix, struct.name, "walked")
		taken = self._argument_tail(struct)
		return [f"/* Where the fields `{struct.name}`'s lengths read are, in one"
		        " pass. */",
		        f"static inline uint32_t {name}(situ_view_t view, uint32_t index"
		        f"{taken})",
		        "{",
		        f"\tuint32_t marks[{len(reads)}];",
		        "\tuint32_t at = 0u;",
		        "",
		        *self._argument_unused(struct, taken, *body),
		        *body,
		        "\treturn marks[index];",
		        "}",
		        ""]

	def _passed_starts(self, struct: ResolvedStruct, steps: list[CursorStep],
			) -> dict[str, tuple[Placement, str]]:
		"""Each offset function the walk's own terms call, the member of the
		struct that starts there, and the local that keeps it. A length read
		in a variant's arm or an element asks where that is, and the function
		asks the walk it was called from, without end (26.2096)."""
		terms = [text for step in steps
		         if step.kind == "term" and step.member is not None
		         if (text := self._walk_term(struct, step.member))]
		held: dict[str, tuple[Placement, str]] = {}
		for one in struct.layout.placements:
			if one.offset_bits is not None or one.skip \
					or one.index_table is not None:
				continue
			local = c_name(self._local(struct, one))
			name  = ident(self.prefix, struct.name, local, "offset")
			call  = f"{name}(view{self._argument_args(struct)})"
			if not any(call in text for text in terms):
				continue
			for member in traverse.own_members(struct):
				if member.path == one.path or (
						member.kind == "variant"
						and one.path.startswith(f"{member.path}.")):
					held[call] = (member, c_name(self._local(struct, member))
					              + "_start")
		return held

	def _walk_term(self, struct: ResolvedStruct,
			member: Placement) -> str | None:
		"""How long `member` is, from the walk's cursor and its marks."""
		# A variant's arms from the cursor, as every other step is: an
		# arm measured through its own extent derives its start, which
		# reads the discriminants this pass exists to find, so the walk
		# asked itself again -- a stack overflow in all four backends
		# (26.992). Python's copy says how hull met it.
		measured = (self._variant_length(struct, member, running="at")
		            if member.kind == "variant"
		            else self._length_expression(struct, member, running="at"))
		if measured is None:
			return None
		length = self._reading_marks(struct, measured)
		if member.offset_bits is None:
			length = length.replace(self._base_expression(struct, member), "at")
		return length

	def _reading_marks(self, struct: ResolvedStruct, text: str,
			held: str = "view", marks: str = "marks") -> str:
		"""`text` with each read behind the recursion taken from `marks`,
		and each helper that makes one handed them."""
		for index, member in enumerate(self._reads(struct)):
			getter = ident(self.prefix, struct.name,
			               c_name(self._local(struct, member)), "get")
			text = re.sub(rf"\b{getter}\({held}(, [^()]*)?\)",
			              f"{getter}_from({held}, {marks}[{index}])", text)
			# By name as well, since a walk can be emitted ahead of the element
			# it asks about.
			value = ident(self.prefix, struct.name,
			              c_name(self._local(struct, member)), "value")
			for one in sorted({*self._measures.get(member.path, ()), value}):
				text = re.sub(rf"\b{one}\({held}\b",
				              f"{one}_from({held}, {marks}[{index}]", text)
			# A count reads its field where it sits rather than through the
			# accessor, so what it names is the offset.
			if held == "view":
				text = text.replace(self._base_expression(struct, member),
				                    f"{marks}[{index}]")
		for helper in self._marked.get(struct.name, ()):
			text = re.sub(rf"\b{helper}\({held}\b",
			              f"{helper}_marked({held}, {marks}", text)
		return text

	def _from_noted(self, struct: ResolvedStruct, index: int, term: str) -> str:
		"""`term` with a read of the noted field made where the caller has
		it, which is what kept each from walking to it again."""
		moved = self._reading_marks(struct, term)
		if set(re.findall(r"marks\[(\d+)\]", moved)) != {str(index)} \
				or "_marked(" in moved:
			return term
		return moved.replace(f"marks[{index}]", "noted")

	def _delimited_from(self, struct: ResolvedStruct, placement: Placement,
			scan: str, span: str, ended: str, sym: str, width: int,
			tail: str) -> list[str]:
		"""The scans of a carried delimited member from where the caller has
		it, which is what `required` asks an ordinary one (26.1792)."""
		limit = self._scan_limit(struct, placement, "at")
		taken = f"(situ_view_t view, uint32_t at{tail})"
		over  = (f" + ({scan}_from(view, at) < {limit} ? {width}u : 0u)"
		         if placement.delimiter_consumed else "")
		unused = [f"\t(void){part.split()[-1]};"
		          for part in tail.split(",") if part.strip()]
		return [
			f"static inline uint32_t {scan}_from(situ_view_t view, uint32_t at)",
			"{",
			f"\treturn situ_scan(situ_base(view) + at, {limit}, {sym},"
			f" {width}u);",
			"}",
			"",
			f"static inline uint32_t {span}_from{taken}",
			"{", *unused,
			f"\treturn {scan}_from(view, at){over};",
			"}",
			"",
			f"static inline int {ended}_from(situ_view_t view, uint32_t at)",
			"{",
			f"\treturn {scan}_from(view, at) < {limit};",
			"}",
			"",
		]

	def _measured_from(self, struct: ResolvedStruct, placement: Placement,
			lines: list[str]) -> list[str]:
		"""The functions in `lines` that find `placement` for themselves,
		over again for a caller that knows where it is.

		Their offset is every member in front of it measured over, which from
		inside an extent is the second measurement (26.909).
		"""
		if not self._passes(struct) or placement.offset_bits is not None:
			return []
		text = "\n".join(lines)
		base = self._base_expression(struct, placement)
		held = {found.group(1): found.group(0) for found in re.finditer(
			r"^static inline [^\n(]*?(\w+)\(situ_view_t view[^\n]*\)\n"
			r"\{\n.*?^\}$", text, re.M | re.S)}
		names: set[str] = set()
		while True:
			more = {name for name, body in held.items()
			        if name not in names and (base in body or any(
			            re.search(rf"\b{one}\(view\b", body) for one in names))}
			if not more:
				break
			names |= more
		copies = []
		for name in held:
			if name not in names or re.search(rf"\b{name}_from\(", text):
				continue
			body = held[name].replace(base, "known").replace(
				f"{name}(situ_view_t view", f"{name}_from(situ_view_t view,"
				" uint32_t known", 1)
			for one in names:
				body = re.sub(rf"\b{one}\(view\b", f"{one}_from(view, known",
				              body)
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
		local = c_name(self._local(struct, placement))
		span  = ident(self.prefix, struct.name, local, "span")
		asked = ident(self.prefix, struct.name, local, "count")
		found = re.search(rf"^static inline uint32_t {span}_from\(.*?^\}}$",
		                  "\n".join(copies), re.M | re.S)
		# Of an element's own run there is none here, and its count reads
		# what this struct cannot name (26.1998).
		if found is None:
			return []
		count = self._count_expression(struct, placement)
		return self._marked_copy(
			struct, found.group(0).replace(
				f"{asked}(view)", f"(uint32_t){count}").split("\n"))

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
		found = re.search(r"(\w+)\(situ_view_t view", held)
		assert found is not None
		self._marked.setdefault(struct.name, []).append(found.group(1))
		return ["", *held.replace(
			found.group(0), f"{found.group(1)}_marked(situ_view_t view,"
			" const uint32_t *marks", 1).split("\n")]

	def _required(self, struct: ResolvedStruct) -> list[str]:
		"""How many bytes a whole message needs, given the ones so far.

		The framing question, which every stream receiver answers by hand and
		gets wrong on the truncated-length case: a `u32` length read from four
		bytes that have not all arrived is three bytes and a guess.

		It is the extent again, computed defensively. The extent function
		assumes its bytes are present, because a walk has already bounds-
		checked the frame; this one is called on a prefix and has to check
		before every read.

		`at` starts at the sum of *every* fixed member, including the ones
		after the variable member being measured, and grows by each variable
		length as it is resolved. A length field always precedes the member it
		sizes (section 10), so everything the next expression reads lies below
		the member's base, and a check against the base is sufficient.

		It was also the check made, and that cost a caller a round trip: a
		length ending at offset 6 was read only once offset 8 had arrived, so
		a six-byte prefix was told 8 and the next ask learned the total. The
		copyright holder settled 26.693 the other way -- `required` reads
		every length that is readable (26.946) -- so where the expression
		names only fields at static offsets the check is against where those
		fields end, `traverse.length_readable_from`, and elsewhere it is
		still the base.
		"""
		if struct.layout.register is not None:
			return []

		# A fixed-size struct is the easiest framing there is and was being
		# declined, because `extent_parts` returns None for one -- it exists
		# to measure the variable case and says so by refusing the other.
		# Correct for its own purpose and the wrong question here.
		if struct.layout.is_fixed_size and struct.layout.is_byte_sized:
			return self._required_fixed(struct)
		by_version = version_steps(struct)
		if by_version is not None:
			return self._required_versioned(struct, *by_version)

		# `frameable` IS THE AUTHORITY HERE, not a second opinion (26.729).
		# 26.728 found the two predicates disagreeing for five structs:
		# `frame.framed_structs` asks `frameable` and emits a Reader, while
		# this function applied its own conditions and emitted a comment, so
		# three backends shipped a frame layer that does not compile.
		#
		# Asking the same question is what keeps them in step, and it is what
		# this function needed rather than a third condition: the one that
		# would have caught `proto_message` is `frameable`'s new `tlv` branch,
		# and the comment below already named that case without being able to
		# see it -- `variable` holds the tlv placement, so `not variable` is
		# false and the struct fell through to a walk whose only term is the
		# literal zero.
		#
		# Where this function is WIDER than `frameable` -- a pad in the extent
		# chain, which C has and the other three have not -- that is a
		# capability the shared predicate should grow rather than one to keep
		# by not asking. It does not reach here: `frameable` has no pad branch
		# to disagree with, and the five structs this change declines are the
		# three holding a tlv region and nothing else.
		if not frameable(self.resolved.structs, struct):
			return self._unframeable(struct)

		parts = extent_parts(self.resolved.structs, struct)
		if parts is None:
			return self._unframeable(struct)

		constant, variable = parts
		if constant == 0 and not variable:
			# Nothing to frame: every buffer, including an empty one, holds a
			# complete message. Unreachable now that `frameable` is asked
			# first, and kept because it is this function's own statement of
			# the thing that went wrong.
			return self._unframeable(struct, "a complete one can be zero bytes,"
			        " so every buffer already holds one")

		steps: list[str] = []
		floor = peek_floor(struct)
		# What the opening guard establishes for the rest of the function:
		# `have` never changes, so a later `have < K` for a K at or below it
		# cannot be true and a `have >= K` cannot be false -- the condition a
		# static analyser calls known, 54 times over the corpus (26.1107).
		# Local, not on `self`: framing a variant asks `_required` of its
		# arms' structs, which would overwrite it mid-function. And its own
		# name: `floor` is each member's floor further down.
		opened = floor
		# And every constant guard after it raises it, the members being
		# framed in order on one path: a `have < 5u` after `have < 6u` was
		# the commonest of the rest (26.1107).
		established = opened or 0
		if floor:
			steps.extend(["", f"\tif (have < {floor}u) {{",
			              f"\t\t*need = {floor}u;",
			              "\t\treturn SITU_ERR_TRUNCATED;", "\t}"])
		tail = versioned_tail(self.resolved.structs, struct)
		# EVERY VARIABLE MEMBER'S FLOOR IS OWED FROM THE START (26.952). `at`
		# already holds every fixed member, the ones after the member being
		# measured included, so an early answer owed them; it did not owe
		# the floors of the variable members after it, and netlink's
		# message was told 16 below six bytes and 20 once its type arrived.
		# Each member's floor is taken back out as it is reached, before its
		# own length goes in -- a length is never below its floor, so no
		# answer falls, and the walks that credit an element's floor
		# themselves find it removed first.
		floors = [traverse.nested_floor(self.resolved.structs, one)
		          for one in variable]
		at = str(constant - (tail[1] if tail else 0) + sum(floors)) + "u"
		# WHERE EACH MEMBER SITS, derived rather than asked for (26.684).
		# `at` is a running TOTAL and includes every fixed member, the ones
		# AFTER this one included, so it is not an offset; and the offset
		# accessor is not available here -- it is emitted later in the
		# header than this function, and for a member behind an optional
		# one it is not emitted at all. The gaps plus the lengths this loop
		# already accumulates give the offset for nothing.
		#
		# None is the safety net rather than a case: `framing_gaps` derived
		# them for all 107 corpus structs that have an extent, and checked
		# 100 first-member bases against the layout's own static offsets
		# with no mismatch. Where it declines, every branch below falls
		# back to what it did before.
		gaps = framing_gaps(self.resolved.structs, struct)
		cursor = "pos" if gaps is not None else None

		# Where each member's steps start, and the versioned one among them:
		# a `[since]` member no scalar is framed as the member it was
		# written as, where the version has it (26.1792).
		starts: list[int] = []
		arms = [traverse.carried_arm(struct, one) for one in variable]
		fixed: dict[int, int] = {}
		outside = established
		for index, placement in enumerate(variable):
			starts.append(len(steps))
			placement = traverse.as_a_member(struct, arms[index] or placement)
			# A guard inside a version's `if` asked its question there only.
			if index and arms[index - 1] is not None:
				established = outside
			outside = established
			# Owed from the start, once the version says it is there.
			arm = arms[index]
			if arm is not None and placement.is_fixed_size:
				assert arm.since is not None
				held = placement.size_bits // BITS_PER_BYTE
				fixed[arm.since] = fixed.get(arm.since, 0) + held
				if cursor and index + 1 < len(variable):
					steps.append(f"\t{cursor} = situ_need_u32({cursor}, {held}u);")
				steps.extend(self._gap_step(cursor, gaps, index))
				continue
			if placement.kind == "indexed":
				return self._unframeable(struct, "an `indexed` region reaches"
				        " wherever its furthest element ends, which its offset"
				        " table does not say")
			if not self._has_length(struct, placement):
				return self._unframeable(struct)
			local = c_name(self._local(struct, placement))

			# A pad reads nothing, so none of the below applies to it: no
			# bytes have to have arrived to know how long it is, and the
			# length is `align_up(at, n) - at` (0043). `_length_expression`
			# answers the array count, which a pad has not got, so this came
			# out as `at = at + ((uint32_t)0u)` -- a pad counted as zero
			# bytes, under a comment about reading bytes that reads none. A
			# frame reader then asked for one to three bytes too few and
			# resynchronised inside the next message, on every message
			# (26.265).
			#
			# NOT clamped, which is why this does not reuse the accessors'
			# `situ_align_up_u32(at, n, view.limit)`. That clamp is right
			# where the question is which bytes are in the frame and wrong
			# here, where the question is how many a whole one needs:
			# clamping would shorten the answer to what has already arrived,
			# which is the one thing `required` must never do.
			#
			# **AND THIS PARAGRAPH DESCRIBED A LINE THAT DID NOT EXIST**
			# until 26.730. The emitted term WAS the accessors' form, limit
			# and all, so the clamp the paragraph forbids was the one in the
			# code beside it -- and it is not merely loose. A struct ending
			# in a pad has no fixed bytes after it to carry `at` past
			# `have`, so the clamp drags the total down to exactly what
			# arrived and `have >= at` comes out TRUE:
			#
			#     struct s { u16 used; u8 data[used]; pad_to(4); }
			#     used = 3, so a whole one is eight bytes
			#
			#     have=4  truncated need=5
			#     have=5  COMPLETE  need=5   <-- three bytes short
			#     have=6  COMPLETE  need=6
			#     have=7  COMPLETE  need=7
			#
			# That is the one-sided safety property, the only one this tree
			# calls one: a caller told complete stops reading and parses
			# bytes that are not there. `situ_pad_to_u32` is the unclamped
			# padding and has been in the runtime all along -- it is what
			# `situ_align_up_u32` is built from.
			#
			# The corpus could not see it: both `padded.situ` pad structs
			# carry a `u16 trailer`, whose two fixed bytes keep `at` at
			# `have + 2` and so keep the comparison false. A trailing pad is
			# an ordinary shape -- chunk padding in RIFF, TIFF and ELF -- and
			# `edges.situ` carries one now.
			pad = pad_alignment(placement)
			if pad is not None:
				# `at` is a running TOTAL, not a running offset: the constant
				# it starts from is every fixed member, including the ones
				# AFTER this pad. So the alignment is taken at the pad's own
				# base rather than at `at`, or a `pad_to(4)` behind a 2-byte
				# length and in front of a 2-byte trailer aligns `2 + n + 2`
				# and answers 4 where the truth is 6.
				base = cursor or self._base_expression(struct, placement)
				steps.extend([
					"",
					f"\t/* {placement.path}: a pad reads nothing. Its length"
					f" is where it",
					f"\t * ends, the next multiple of {pad}, less where it"
					" starts -- and",
					"\t * `at` is a total rather than an offset, so the"
					" alignment is",
					"\t * taken at the pad's own base (0043). */",
					"\t{",
					f"\t\tconst uint32_t len ="
					f" situ_pad_to_u32({base}, {pad}u);",
					"",
					"\t\tat = situ_need_u32(at, len);",
					*([f"\t\t{cursor} = situ_need_u32({cursor}, len);"]
					  if cursor else []),
					"\t}",
				])
				steps.extend(self._gap_step(cursor, gaps, index))
				continue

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
			ready = (f"{early}u" if early is not None
			         and not is_run(placement, self.structs)
			         else cursor or "at")
			# WHERE THE CURSOR IS STILL ZERO -- before the first variable
			# member, with no fixed bytes in front of it -- `have < pos` is
			# a comparison no unsigned value can make true: dead code a
			# static analyser names, six times in raidcfgd's three schemas
			# (26.1074). Only zero is replaced; a nonzero start keeps the
			# name, so `pos` is still read where it is declared. The nested
			# and variant framings below ask the same guard again, and are
			# told it was asked.
			known = ("0u" if cursor is not None and gaps
			         and index == 0 and gaps[0] == 0 else None)
			if ready == cursor and known is not None:
				ready = known
			# And before a nested struct's bytes arrive, its own floor
			# is owed already: it needs no reading (26.946). `at` holds it
			# from the start, and gives it back here (26.952).
			floor = floors[index]
			# `at` is still its opening total less this member's floor
			# here, and where that is zero, `*need < at` cannot be true --
			# the clamp below asks nothing (26.1092).
			at_is_zero = index == 0 and int(at.rstrip("u")) - floor == 0
			guarded = ready != "0u" and not _already_have(ready, established)
			steps.extend([
				"",
				# The sentence only over the guard it explains: alone, it
				# reads as a check somebody forgot to write.
				*([f"\t/* {placement.path}: reading its length means reading"
				   " bytes that",
				   "\t * have to be here first. */",
				   f"\tif (have < {ready}) {{",
				   "\t\t*need = at;",
				   "\t\treturn SITU_ERR_TRUNCATED;",
				   "\t}"] if guarded else []),
				*([f"\tif (at < UINT32_MAX) {{",
				   f"\t\tat -= {floor}u; /* its own length goes in below */",
				   "\t}"] if floor else []),
			])
			if guarded and ready[:-1].isdigit() and ready.endswith("u"):
				established = max(established, int(ready[:-1]))
			# A counted run of variable-size elements is framed the same way,
			# and was not. `is_run` names the two spellings that END where the
			# bytes decide; a count ends where the count says, which reads as
			# a different question and is the same one -- each element still
			# has to be whole, and the accessors' walk stops at the end of the
			# buffer indistinguishably from the end of the run (26.557).
			if (is_run(placement, self.structs)
					or self._is_counted_run(placement)):
				walk = self._framing_walk(
					struct, placement, cursor,
					cursor if index + 1 < len(variable) else None)
				if walk is None:
					return self._unframeable(struct, "a run whose element"
					        " cannot be framed cannot be framed either")
				steps.extend(walk)
				# The walk advanced both itself, element by element, so
				# only the fixed bytes after the run are left to add.
				steps.extend(self._gap_step(cursor, gaps, index))
				continue

			# A SINGLE VARINT whose bytes have not all arrived. Its `_len`
			# answers ZERO for one it cannot read -- the lax-reader
			# convention, which is right for the offset chain and wrong
			# here -- so `required` added nothing for the member and
			# reported a complete message. `one { uvar v; }` answered
			# SITU_OK with `*need` of 0 for a one-byte buffer holding
			# `0x81`, and `col`'s walk then took three such elements and
			# called two bytes of five whole (26.685).
			#
			# One byte more than has arrived, which is the delimiter
			# branch's answer below and for the same reason: how much more
			# a continuation byte promises is a question only the sender
			# can answer, and the honest lower bound is to read again and
			# ask again. A run of them is its own case -- `_span_min`.
			if placement.varint is not None \
					and not is_varint_run(placement):
				width = ident(self.prefix, struct.name, local, "len")
				steps.extend([
					f"\tif ({width}(view) == 0u) {{",
					f"\t\t/* {placement.path}: mid-varint, so one more byte"
					" and ask again. */",
					*self._partial_need(cursor),
					*([] if at_is_zero else [
					"\t\t/* ... and never below the total the walk has",
					"\t\t * already accounted. The two are different",
					"\t\t * quantities and neither bounds the other, so",
					"\t\t * `framed`'s six fell to five the moment its",
					"\t\t * fourth byte arrived (26.726). */",
					"\t\tif (*need < at) {",
					"\t\t\t*need = at;",
					"\t\t}"]),
					"\t\treturn SITU_ERR_TRUNCATED;",
					"\t}",
				])

			# WHERE THE MEMBER STARTS, which is the cursor and not `at`
			# (26.743). `at` is a running TOTAL that already holds every
			# fixed member after this one, so handing it over as a start
			# scanned for `until "\0"` four bytes past where the label
			# began: a terminator before that point was never seen, and
			# one after it ended the label early -- C answered 162 where
			# the other three answered 166, and called a message complete
			# whose run had not all arrived. The corpus differential found
			# it the first time it asked `required`. Without a cursor the
			# fallback is the old one, which `framing_gaps` makes
			# unreachable over the corpus.
			start = cursor or "at"
			if placement.delimiters:
				terminated = ident(self.prefix, struct.name, local, "terminated")
				steps.extend(self._awaited(
					placement, cursor, f"{terminated}_from(view, {start})",
					at_is_zero))
			# Saturating at UINT32_MAX, not wrapping. A plain `+` here read
			# seven bytes declaring a `u32` length of 0xFFFFFFFF as a
			# COMPLETE message: `7 + 0xFFFFFFFF` is 6, so `*need` was 6 and
			# the verdict was OK (26.556). Not `situ_advance_u32`, whose
			# clamp is to the view -- the comment above this loop says why
			# that would be the one thing `required` must never do.
			# `leaf_bounded=False`, and this is the only caller that asks
			# for it. `situ_need_u32` saturates at `UINT32_MAX`, which is
			# what this function must report -- a need no caller can
			# satisfy, where the message claims one. Bounded, a `u32`
			# length of 0xFFFFFFFF came back as 0x80000004: two gigabytes,
			# which a caller CAN supply, and would then be handed a body
			# truncated from the four the message declared (26.651).
			# The cursor is advanced only where a LATER variable member
			# reads it. Rust's `-D warnings` refuses the last member's
			# dead store outright; the other three accept it in silence,
			# and dead arithmetic reads as arithmetic somebody meant.
			ahead = cursor if index + 1 < len(variable) else None
			nested = (self._nested_framing(struct, placement, cursor,
			                               ahead, ready, known, established)
			          or self._variant_framing(struct, placement, cursor,
			                                   ahead, ready, known,
			                                   established))
			if nested is not None:
				steps.extend(nested)
				steps.extend(self._gap_step(cursor, gaps, index))
				continue

			length = self._length_expression(struct, placement,
			                                 running=start,
			                                 leaf_bounded=False)
			if cursor is None:
				steps.append(f"\tat = situ_need_u32(at, {length});")
			else:
				# Bound once: the length expression can be a chain of
				# accessor calls, and the cursor needs the same number the
				# total does.
				steps.extend([
					"\t{",
					f"\t\tconst uint32_t len = {length};",
					"",
					"\t\tat = situ_need_u32(at, len);",
					*([f"\t\t{ahead} = situ_need_u32({ahead}, len);"]
					  if ahead else []),
					"\t}",
				])
			steps.extend(self._gap_step(cursor, gaps, index))

		starts.append(len(steps))
		brought = traverse.brought_at_once(struct, tail, fixed)
		for index in reversed(range(len(variable))):
			arm = arms[index]
			own = steps[starts[index]:starts[index + 1]]
			gap = self._gap_step(cursor, gaps, index)
			if arm is not None and own != gap:
				steps[starts[index]:starts[index + 1]] = self._framed_from(
					struct, arm, own, gap,
					not brought and not any(arms[:index]))

		if brought is not None:
			# THE `[since]` TAIL, which the message's version decides and
			# `at` was opened without (26.768). The version has to have
			# arrived to be read; until it has, `at` is the lower bound.
			carrier = brought[0]
			assert carrier.scalar is not None
			ends = version_readable_from(carrier)
			first = starts[0] if any(arms) else len(steps)
			steps[first:first] = [
				"",
				f"\t/* The members `{struct.name}`'s version adds (19.4). */",
				*([f"\tif (have < {'at' if ends is None else f'{ends}u'}) {{",
				   "\t\t*need = at;",
				   "\t\treturn SITU_ERR_TRUNCATED;",
				   "\t}"] if ends != 0 else []),
				*self._version_tail(struct, "at",
				        self._version_of(struct, carrier, "view")
				        if carrier.parameter or ends is None
				        else self._load_expression(
					        carrier.scalar, carrier, "data"), brought=brought),
			]

		# Only where something reads through it. A length that is arithmetic
		# over nothing -- a varint's, say -- leaves the local set and unused,
		# which is `-Werror` under `-Wunused-but-set-variable`.
		# COMMENTS STRIPPED FIRST, because a member's name is in them. Each
		# step carries `/* s.<name>: ... */`, so a bare substring test over
		# the whole step list answers about the schema's names as well as
		# about the code -- and a member called `view`, `preview`,
		# `viewport`, `overview` or `reviewer` made `uses_view` true with
		# nothing reading the local: *"variable `view` set but not used"*,
		# an error under this project's flags. Measured, five of five.
		#
		# The Rust sibling has stripped them since it was written and its
		# comment says why -- `Dirty` appears in a doc comment there, and
		# `unused_imports` is an error under `-D warnings`. This is that,
		# arriving in C by the same route (26.702). `uses_cursor` is tested
		# the same way for the same reason: nothing stops a member being
		# named for the cursor either.
		# A comment's continuation is `*` and then a space, a slash or the
		# end of the line; `*need = ...` is code. The bare `*` read every
		# `_partial_need` line as a comment, and only a dead `have < pos`
		# guard kept `pos` declared where that line was its one reader
		# (26.1074).
		code = [line for line in steps
		        if not re.match(r"\s*(/\*|//|\*(\s|/|$))", line)]
		uses_cursor = cursor is not None and uses_local(code, cursor)
		uses_view = any("view" in line for line in code)
		view_lines = [
			"\t/* A view over what has arrived, so every length expression"
			" below",
			"\t * reads through the same bounds the accessors do. */",
			"\tview.base       = (uint8_t *)(uintptr_t)(const void *)data;",
			"\tview.limit      = have;",
			"\tview.generation = 0u;",
			# No message yet: these bytes have arrived and nothing owns
			# them. `situ_view_check` reads an absent owner as "nothing
			# can have moved under this", which is exactly true here --
			# and leaving the field uninitialised would have the checked
			# build dereference whatever was on the stack.
			"\tview.owner      = NULL;",
		] if uses_view else ["\t(void)data;"]

		size_min = macro(self.prefix, struct.name, "SIZE_MIN")
		name     = ident(self.prefix, struct.name, "required")
		given    = self._argument_tail(struct)
		bounded  = self._recursive(struct.name)
		depth_check: list[str] = []
		refused  = ""
		if bounded:
			# A level of the cycle per call, refused one past the bound
			# `validate` judges by: `[depth]` as malformed, a smaller
			# `[limit]` as more than this build follows (0054, 26.1174).
			declared = declared_depth(self.schema, struct.name)
			limit    = depth_limit(self.schema, struct.name)
			refused  = ("SITU_ERR_DEPTH" if limit < declared
			            else "SITU_ERR_CONSTRAINT")
			depth_check = [
				f"\t/* `{struct.name}` nests at most {min(declared, limit)}"
				" deep, and each level",
				"\t * is a call: past the bound the message is refused,"
				" which no",
				"\t * further byte can change, and the stack stays bounded"
				" (20.1). */",
				f"\tif (depth > {min(declared, limit)}u) {{",
				"\t\t*need = have;",
				f"\t\treturn {refused};",
				"\t}",
			]
		lines = [
			"",
			f"/* How many bytes a whole `{struct.name}` needs, given `have` of"
			" them.",
			" *",
			" * SITU_OK            a complete one is present; *need is its"
			" length",
			" * SITU_ERR_TRUNCATED not yet; *need is a lower bound on the total",
			" *",
			" * For framing a stream: read, ask, read the difference, ask"
			" again. The",
			" * length fields are read only once the bytes holding them have"
			" arrived,",
			" * which is the case every hand-written version of this gets"
			" wrong.",
			*([" *",
			   f" * {refused:<18} nested past its bound, which no more"
			   " bytes mend"]
			  if bounded else []),
			" */",
			# The arguments too, where the struct takes any (0050): how far
			# a message reaches can follow one, and a framer that could not
			# be told would answer about a different message. Same order and
			# spelling as the accessors, so a caller holding both hands them
			# on rather than remembering two shapes.
			f"static inline situ_err_t {name}{'_at' if bounded else ''}"
			f"(const uint8_t *data, uint32_t have, uint32_t *need"
			f"{given}{', uint32_t depth' if bounded else ''})",
			"{",
			f"\tuint32_t at = {at};",
			*([f"\tuint32_t {cursor} = {gaps[0]}u;"]
			  if uses_cursor and gaps else []),
			*(["\tsitu_view_t view;"] if uses_view else []),
			"",
			*depth_check,
			*self._argument_unused(struct, self._argument_tail(struct), *steps),
			# NO FLOOR FROM `SIZE_MIN`, and that is the fix for 26.693.
			#
			# `SIZE_MIN` is derived from the DECLARED CONSTRAINTS -- a
			# `u8 len [min = 1]` makes the run it sizes at least one byte,
			# so `station_id` is at least two and `head_body` at least
			# eleven. The walk below computes its total from the ACTUAL
			# bytes, which a framer is handed before anything has validated
			# them, so for a message violating a `[min]` the two disagree:
			# bbq-predictor's `head_body` answered truncated-need-11 at ten
			# bytes and COMPLETE-need-10 at eleven, which is the one-sided
			# safety property rather than a monotonicity break.
			#
			# A framing function may not hold a bound it is structurally
			# unable to enforce. Framing precedes validation by design --
			# that is what this function is for -- so the floor goes and
			# the walk answers: every member's own guard already refuses
			# short input with a need, and the final line reports `at`,
			# which is the only number computed from what arrived.
			#
			# `SIZE_MIN` keeps its other uses. The view guard holds it
			# because a VALID message really is that long, and the map
			# prints it for the same reason; what changes is that the one
			# function asked about unvalidated prefixes stops quoting it.
			*view_lines,
			*steps,
			"",
			"\t*need = at;",
			"\treturn have >= at ? SITU_OK : SITU_ERR_TRUNCATED;",
			"}",
		]
		if bounded:
			lines.extend([
				"",
				f"static inline situ_err_t {name}"
				f"(const uint8_t *data, uint32_t have, uint32_t *need{given})",
				"{",
				f"\treturn {name}_at(data, have, need"
				f"{self._argument_args(struct)}, 0u);",
				"}",
			])
		return lines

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
		ends  = 0 if field.parameter else version_readable_from(field)
		body  = steps[:-len(gap)] if gap and steps[-len(gap):] == gap else steps
		body  = body[1:] if body[:1] == [""] else body
		assert field.scalar is not None
		version = (self._over_fields(struct, field.name, "view")
		           if field.parameter else
		           self._load_expression(field.scalar, field, "data"))
		first   = first and not field.parameter		# known from the start
		return [
			*(["",
			   f"\t/* The version decides whether `{arm.path.rsplit('.', 1)[0]}`"
			   " is there (19.4). */",
			   f"\tif (have < {ends}u) {{",
			   "\t\t*need = at;",
			   "\t\treturn SITU_ERR_TRUNCATED;",
			   "\t}"] if first else [""]),
			f"\tif ({version} >= {arm.since}u) {{",
			*[f"\t{line}" if line else line for line in body],
			"\t}",
			*gap,
		]

	@staticmethod
	def _partial_need(cursor: str | None,
			unspent: int | None = None) -> list[str]:
		"""What a member still arriving owes: one byte past what is here.

		ON TOP OF `at`, which holds every fixed member after this one, where
		it was `have + 1` floored at `at` -- two quantities, and the larger
		of them is not the sum. `edges.text_driver_moved` is a varint and
		then six fixed bytes: told 9 at eight bytes of continuation, and 15
		a byte later whatever that byte was (26.952). The member runs from
		the cursor, so what has arrived of it is `have - cursor`, and it is
		at least one byte longer. Without a cursor the old floor stands.
		"""
		if cursor is None:
			return ["\t\t*need = situ_need_u32(have, 1u);"]
		if unspent is not None:
			ahead = cursor if not unspent \
				else f"situ_need_u32({cursor}, {unspent}u)"
			return [f"\t\t*need = situ_need_u32(at, situ_remaining_u32(have, {ahead}));",
			        "\t\tif (*need <= have) {",
			        "\t\t\t*need = situ_need_u32(have, 1u);",
			        "\t\t}"]
		# `have` is past the cursor whenever this runs -- the guard before
		# the member answered otherwise -- and the test is kept anyway,
		# since a wrapped subtraction here is a need of four billion.
		return [f"\t\t*need = situ_need_u32(at, (have > {cursor} ?"
		        f" have - {cursor} : 0u) + 1u);"]

	def _frames_itself(self, struct: ResolvedStruct) -> bool:
		"""Whether `_required` is emitted for this struct at all.

		Asked by rendering it, because the decline has many causes --
		an `indexed` region, a member with no computable length, a
		`[remaining]` tail, a register -- and a predicate listing them
		would be a second copy of this function's own branches.

		It exists for the prototypes: a forward declaration of a
		`static inline` the emitter then declines to define is
		`-Werror`, which is the trap 26.679 is about.
		"""
		if struct.name in self._in_required:
			# Re-entered from its own arm. Yes, for `_struct_extent`'s
			# reason: a recursive `required` exists and is bounded by
			# `[depth]`, which is what makes the arm describable at all.
			# The outer call is what renders the lines.
			return True
		return self._once_in_flight("required", struct,
		                            lambda: self._renders_required(struct))

	def _renders_required(self, struct: ResolvedStruct) -> bool:
		name = ident(self.prefix, struct.name, "required")
		self._in_required.add(struct.name)
		try:
			rendered = self._required(struct)
		finally:
			self._in_required.discard(struct.name)
		return any(f"situ_err_t {name}(" in line for line in rendered)

	def _framed_call(self, struct: ResolvedStruct,
			inner: str) -> tuple[str, str]:
		"""The `required` a framing step calls, and the depth it hands on.

		A level of a cycle is a level of `[depth]` here as it is in
		`nesting`, and through the same rule (`descends`): framing followed
		every `[` of a hostile message one stack frame apiece, so 100000 of
		them overflowed the stack of a reader that `validate` would have
		refused at the 65th level (26.1174).
		"""
		name = ident(self.prefix, inner, "required")
		if self._recursive(struct.name) \
				and carries_framing_depth(self.resolved.structs,
				                          self.resolved.structs[inner]) \
				and self._descends(struct, inner):
			return f"{name}_at", ", depth + 1u"
		return name, ""

	def _refusal_passed(self, inner: str, indent: str) -> list[str]:
		"""A nested `required`'s refusal, handed up rather than read as short.

		Every other answer from below is a need, and turning it into
		TRUNCATED is right; a struct that can reach a cycle can also refuse
		a message as too deep, and reading that as "send more" asked a
		framer for bytes that could never help (26.1174).
		"""
		if not reaches_a_cycle(self.resolved.structs, inner):
			return []
		return [f"{indent}if (e == SITU_ERR_CONSTRAINT || e == SITU_ERR_DEPTH) {{",
		        f"{indent}\t*need = have;",
		        f"{indent}\treturn e;",
		        f"{indent}}}"]

	def _nested_framing(self, struct: ResolvedStruct,
			placement: Placement,
			cursor: str | None,
			ahead: str | None = None,
			checked: str | None = None,
			known: str | None = None,
			established: int = 0) -> list[str] | None:
		"""Framing a nested struct: through its own `required` (26.684).

		`framed` added the nested member's EXTENT, and an extent walk
		stops early when the bytes run out -- so the quantity it added
		got smaller as the message got shorter, and once the fixed prefix
		had arrived it could never report truncation again. `outer { u8
		h; col c; }` answered complete at two bytes of five.

		`validate` has never had the fault because `validate` DELEGATES:
		it makes a sub-view and calls the nested struct's own validator.
		This is the same delegation one function over, and the same call
		`_framing_walk` already makes per element of a run.

		None without a cursor, because the base is what this needs and
		the cursor is what supplies it -- the first version asked
		`_base_expression` and named an offset accessor that `mqtt`'s
		`connect_body.will` does not have.
		"""
		if cursor is None:
			return None
		name = placement.type_name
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

		required, deeper = self._framed_call(struct, inner.name)
		return [
			"",
			f"\t/* {placement.path}: a nested `{inner.name}` frames itself.",
			"\t * Its EXTENT shrinks when the bytes run out, so adding that",
			"\t * reported a complete message; this asks the same question",
			"\t * one level down, as `validate` does (26.684). */",
			"\t{",
			"\t\tuint32_t   part = 0u;",
			"\t\tsitu_err_t e;",
			"",
			*self._framing_guard(cursor, cursor, checked, known, established),
			f"\t\te = {required}(data + {cursor},",
			f"\t\t                situ_remaining_u32(have, {cursor}),"
			f" &part{self._child_args(struct, placement)}{deeper});",
			*self._refusal_passed(inner.name, "\t\t"),
			"\t\tif (e != SITU_OK) {",
			"\t\t\t*need = situ_need_u32(at, part);",
			"\t\t\treturn SITU_ERR_TRUNCATED;",
			"\t\t}",
			"\t\tat = situ_need_u32(at, part);",
			*([f"\t\t{ahead} = situ_need_u32({ahead}, part);"]
			  if ahead else []),
			"\t}",
		]

	def _variant_framing(self, struct: ResolvedStruct,
			placement: Placement,
			cursor: str | None,
			ahead: str | None = None,
			checked: str | None = None,
			known: str | None = None,
			established: int = 0) -> list[str] | None:
		"""Framing a variant: through the selected arm's own `required`.

		`_nested_framing` with a discriminant in front of it, and the
		shape bbq-predictor reported: `framed` inside a variant arm
		answered OK for a three-byte buffer where the arm's own struct
		said four.

		None unless EVERY arm is accounted for -- a fixed one by its
		size, a struct one by its own framing -- because a chain handling
		some arms would report the rest as zero bytes, which is this
		fault again with a smaller blast radius.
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

		# The loop below binds `case` rather than rebinding `arm`: one
		# name for the arm `arm_members` yields and another for the
		# planned entry, because mypy reads a rebind as narrowing and
		# because two meanings on one name is what this tree keeps
		# catching.
		# The fourth slot is what the arm hands its type, which the other
		# four `required` call sites in this emitter have always passed and
		# this one dropped: `situ_kid_required(data + pos, ..., &part)`
		# against a definition taking a trailing argument (26.817).
		chosen = traverse.discriminant_readable_from(
			struct, placement, self.resolved.layout.env.named_constants)
		plan: list[tuple[object, str | None, str, str, list[str]]] = []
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
				called, deeper = self._framed_call(struct, inner.name)
				plan.append((arm, called, "",
				             self._child_args(struct, member) + deeper,
				             self._refusal_passed(inner.name, "\t\t\t")))
			elif member.is_fixed_size:
				plan.append((arm, None,
				             f"{member.size_bits // BITS_PER_BYTE}u", "", []))
			elif member.delimiters and inner is None:
				# A run to a delimiter, waited for as a member's is (26.2107).
				awaited[id(arm)] = self._awaited(
					member, cursor, ident(
						self.prefix, struct.name,
						c_name(self._local(struct, member)), "terminated")
					+ f"(view{self._member_args(struct, member)})")
				plan.append((arm, None,
				             f"({self._length_expression(struct, member, leaf_bounded=False)})",
				             "", []))
			elif (inner is None or a_run_of_fixed_structs(
					self.resolved.structs, member)) and not member.delimiters \
					and not is_run(member, self.structs) \
					and self._has_length(struct, member) \
					and traverse.sized_arm_readable(
						struct, member, self.structs, chosen,
						self.resolved.layout.env.named_constants):
				# An arm the data or the caller sizes -- `u8 bytes[length]`
				# beside struct arms, HTTP/2's unpadded DATA -- as Python
				# frames it (26.1052). Declining it sent the whole variant
				# back to the extent, which shrinks when the bytes run out,
				# and the four answered differently (26.1182). Only where
				# its length reads nothing the guard has not established,
				# since this backend's reads in `required` are not checked.
				plan.append((arm, None,
				             f"({self._length_expression(struct, member, leaf_bounded=False)})",
				             "", []))
			else:
				return None	# an arm this cannot frame
		if not awaited and not any(call for _, call, _, _, _ in plan):
			return None	# every arm fixed: the extent cannot shrink

		disc  = self._disc(struct, placement, "view")
		# The discriminant read BOUNDS-CHECKED, zero where it has not
		# arrived (26.753). A getter at a static offset trusts the view to
		# have been acquired with the struct's minimum, and `required`'s
		# view is whatever has arrived: `peek u8 kind` at `have = 0` read
		# `data[0]`, a byte the caller never handed over, and chose the arm
		# off it -- so C's answer for an empty buffer varied run to run
		# while C++, Rust and Python, whose reads check, answered 3.
		found = self.resolved.find(f"{struct.name}.{placement.discriminant}")
		held  = found.placement if found is not None else None
		# Not a parameter, which is the caller's and in hand with no byte
		# here: HTTP/2's `padded`, read as 0 at `have = 0`, chose the unpadded
		# arm and measured a padded frame by it (26.1182).
		if held is not None and held.offset_bits is not None \
				and held.scalar is not None and not held.parameter \
				and held.offset_bits % BITS_PER_BYTE == 0:
			# What it takes of the message, which is no scalar's width where
			# it is digits: `hex u32 size until "\r\n"` is whole at three
			# bytes, and asked for four it chose the arm of zero (26.1826).
			reach = (held.offset_bits + held.size_bits + BITS_PER_BYTE - 1) \
			        // BITS_PER_BYTE
			if reach > max(peek_floor(struct), established):
				disc = f"(have >= {reach}u ? {disc} : 0u)"
		elif held is None:
			# An expression, whole when the last field it reads is (26.1882).
			whole = traverse.fields_end(struct, placement.discriminant or "",
			                            self.resolved.layout.env.consts)
			if whole is not None \
					and whole > max(peek_floor(struct), established):
				# A sum of comparisons is an `int`, which beside `0u`
				# changes its sign and `-Wextra` says so (26.2030).
				if not traverse.signed_discriminant(struct, placement):
					disc = f"(uint64_t){disc}"
				disc = f"(have >= {whole}u ? {disc} : 0u)"
		# Guarded where the discriminant ends rather than where the
		# variant begins: the arm is chosen from it, and an arm with no
		# bytes yet answers its floor (26.946).
		opens = f"{chosen}u" if chosen is not None else cursor
		# A peeked discriminant behind a lead is at the cursor and has to
		# have ARRIVED, not merely its offset: guarded at `have < pos` it
		# read as zero, and with `default: error` an empty buffer was whole
		# (`traverse.peeked_at_the_cursor`). The answer is never below
		# `at`, nor below the byte, and never above either.
		peeked = (traverse.peeked_at_the_cursor(struct, placement)
		          if chosen is None else None)
		arrived = f"situ_need_u32({cursor}, {peeked}u)"
		guard  = ([f"\t\tif (have < {arrived}) {{",
		           f"\t\t\t*need = {arrived} > at ? {arrived} : at;",
		           "\t\t\treturn SITU_ERR_TRUNCATED;",
		           "\t\t}"] if peeked else
		          self._framing_guard(opens, cursor, checked, known,
		                              established))
		lines = [
			"",
			f"\t/* {placement.path}: the arm the discriminant selects frames",
			"\t * itself. Its EXTENT shrinks when the bytes run out, so",
			"\t * adding that reported a complete message -- reported by",
			"\t * bbq-predictor against a variant arm (26.684). */",
			"\t{",
			"\t\tuint32_t   part = 0u;",
			"\t\tsitu_err_t e = SITU_OK;",
			"",
			*guard,
		]
		opened = False
		for case, call, size, handed, passed in plan:
			# `default:` matches anything, so it is the final `else`.
			value = getattr(case, "value", None)
			if value is None:
				head = "\t\t} else {" if opened else "\t\t{"
			else:
				head = (f"\t\t}} else if ({disc} == {traverse.case_label(value)}) {{"
				        if opened else
				        f"\t\tif ({disc} == {traverse.case_label(value)}) {{")
			lines.append(head)
			opened = True
			if call is None:
				lines.extend(f"\t\t{line}"
				             for line in awaited.get(id(case), ()))
				lines.append(f"\t\t\tpart = {size};")
			else:
				lines.extend([
					f"\t\t\te = {call}(data + {cursor},",
					"\t\t\t                situ_remaining_u32(have,"
					f" {cursor}), &part{handed});",
					*passed,
					"\t\t\tif (e != SITU_OK) {",
					"\t\t\t\t*need = situ_need_u32(at, part);",
					"\t\t\t\treturn SITU_ERR_TRUNCATED;",
					"\t\t\t}",
				])
		lines.extend([
			"\t\t}",
			"\t\t(void)e;",
			"\t\tat = situ_need_u32(at, part);",
			*([f"\t\t{ahead} = situ_need_u32({ahead}, part);"]
			  if ahead else []),
			"\t}",
		])
		return lines

	@staticmethod
	def _framing_guard(operand: str, cursor: str, checked: str | None,
			known: str | None, established: int = 0) -> list[str]:
		"""`have < operand`, unless it cannot be true or was just asked.

		Where the operand is the cursor and the cursor is known to be zero,
		the comparison is dead; where the caller's own guard asked the same
		number a line above, it would be asked twice (26.1074).
		"""
		value = known if operand == cursor and known is not None else operand
		if value == "0u" or value == checked \
				or _already_have(value, established):
			return []
		return [f"\t\tif (have < {value}) {{",
		        "\t\t\t*need = at;",
		        "\t\t\treturn SITU_ERR_TRUNCATED;",
		        "\t\t}"]

	def _gap_step(self, cursor: str | None, gaps: list[int] | None,
			index: int) -> list[str]:
		"""Step the cursor over the fixed bytes after this member.

		`gaps[i]` is the fixed bytes BEFORE variable member `i`, so what
		follows member `i` is `gaps[i + 1]` -- and nothing follows the
		last one that anybody reads, so there is no gap to add there.
		Zero is the common case and emits nothing: a step of zero bytes
		reads as arithmetic somebody meant.
		"""
		if cursor is None or gaps is None or index + 1 >= len(gaps):
			return []
		gap = gaps[index + 1]
		if gap == 0:
			return []
		return [f"\t{cursor} = situ_need_u32({cursor}, {gap}u);"]

	def _awaited(self, placement: Placement, cursor: str | None,
			terminated: str, at_is_zero: bool = False) -> list[str]:
		"""`required` of a run its delimiter ends, until that is here: a
		member's, and an arm's, which was its extent, and that stops with the
		bytes (26.2107)."""
		most = traverse.capped_scan(placement, cursor)
		return [
			f"\tif (!{terminated}"
			+ (f" && have - {cursor} < {most}u" if most is not None
			   else "") + ") {",
			"\t\t/* The delimiter is not in what we have. How much"
			" more is a",
			"\t\t * question only the sender can answer, so the honest"
			" lower",
			"\t\t * bound is one byte: read again and ask again. */",
			*self._partial_need(cursor, traverse.unspent(placement)),
			*([] if at_is_zero else [
			"\t\t/* ... and never below the total the walk has",
			"\t\t * already accounted. The two are different",
			"\t\t * quantities and neither bounds the other, so",
			"\t\t * `framed`'s six fell to five the moment its",
			"\t\t * fourth byte arrived (26.726). */",
			"\t\tif (*need < at) {",
			"\t\t\t*need = at;",
			"\t\t}"]),
			"\t\treturn SITU_ERR_TRUNCATED;",
			"\t}",
		]

	def _framing_walk(self, struct: ResolvedStruct,
			placement: Placement,
			cursor: str | None = None,
			ahead: str | None = None) -> list[str] | None:
		"""Framing a run: one element at a time, through the element's own
		`required`.

		The walk the accessors use cannot answer this. It stops when the
		terminator stands where an element would, when an element runs past
		the view, and when the bytes run out -- and it cannot tell the first
		from the last, which are opposite answers to "is a whole one here?".
		So the run was declined for a record run and, worse, *accepted* for a
		`while` run: two bytes of a nine-byte reply came back complete, with
		`need` reported as zero (26.31).

		Asking the element's own `required` is what separates them. It is the
		same question one level down, it already distinguishes truncation from
		completion, and it is emitted for every element type this can reach --
		`traverse.frameable` is the check, and it recurses for the same reason
		this does.
		"""
		element = self.resolved.structs.get(placement.type_name or "")
		if element is None or not frameable(self.resolved.structs, element):
			return None

		local    = c_name(self._local(struct, placement))
		required, deeper = self._framed_call(struct, element.name)
		passed   = self._refusal_passed(element.name, "\t\t")
		cap      = placement.repeat_cap if placement.repeat_while else None
		# `_count_expression`, not the emitted `_count` accessor, and C is the
		# only backend where the two differ: it inlines a LITERAL count rather
		# than emitting a function for it, so `piece two[2]` has no
		# `situ_pieces_two_count` and asking for one was an implicit
		# declaration. The warning on the recursion probe's own choice points
		# the other way for a reason that does not reach here -- it answers
		# `0u` for a `while` run, which has no counting field, and this branch
		# is taken only for a counted one.
		count    = self._count_expression(struct, placement)
		# A run that ends at a sum adds as it frames: its count is a walk of
		# its own, and asked for each element made this quadratic (26.1979).
		summed: list[str] = []
		if placement.tally_each is not None:
			assert placement.size_expr is not None
			held = tallies.parts(placement.size_expr)
			assert held is not None
			count  = f"(sum < {self._tally_goal(struct, held[1])} ? n + 1u : n)"
			summed = ["\t\tif (situ_view_sub(view, pos, part, &element)"
			          " != SITU_OK) {",
			          "\t\t\tbreak;",
			          "\t\t}",
			          "\t\tn   = n + 1u;",
			          "\t\tsum = sum + "
			          f"{self._tally_adds(struct, placement, element)};"]
		# The VALUE rather than `SITU_<element>_SIZE_MIN`. A macro cannot be
		# forward-declared, and in a mutual cycle the element's `#define`
		# lands after the function reading it: `expr`'s run of `item` read
		# `SITU_ITEM_SIZE_MIN` forty lines above the `#define`. The emitted
		# comment names the macro so the number is still traceable.
		minimum  = f"{traverse.owed_floor(self.resolved.structs, placement, element)}u"
		min_name = macro(self.prefix, element.name, "SIZE_MIN")
		# A counted run needs the counter for its own termination rather than
		# for a cap, so it carries one whether or not `repeat_cap` is set.
		counted  = self._is_counted_run(placement)
		each     = traverse.hands_its_index(placement)

		body = [
			"\t\tuint32_t   part;",
			"\t\tsitu_err_t e;",
		]

		empty = [] if not traverse.may_be_empty(
			self.resolved.structs, element.name) else [
			f"\t\tif ({self._steps(placement, limit='have', size='part')[1]}) {{",
			"\t\t\t*need = situ_need_u32(have, 1u);",
			"\t\t\treturn SITU_ERR_TRUNCATED;",
			"\t\t}",
		] if traverse.passes_empty(self.resolved.structs, placement) else [
			"\t\t/* An element of no bytes is followed by itself: the run ends here,",
			"\t\t * as every walk of it does (26.1592). */",
			"\t\tif (part == 0u) {",
			"\t\t\tbreak;",
			"\t\t}",
		]
		if placement.repeat_while is not None:
			body.extend([
				"\t\tsitu_view_t element;",
				"",
				# The guard above covers reading the LENGTH; this covers
				# using it. `at` has since been advanced by a length the
				# message chose, so `have - at` underflows and `data + at`
				# is past the end -- with `n = 8` in a two-byte message the
				# varint reader walked from outside the buffer (26.678).
				# Saturating as well, so the two defences are independent.
				"\t\tif (have < pos) {",
				"\t\t\t*need = at;",
				"\t\t\treturn SITU_ERR_TRUNCATED;",
				"\t\t}",
				f"\t\te = {required}(data + pos,"
				" situ_remaining_u32(have, pos),"
				f" &part{self._child_args(struct, placement, index='n')}{deeper});",
				*passed,
				"\t\tif (e != SITU_OK) {",
				"\t\t\t*need = situ_need_u32(at, part);",
				"\t\t\treturn SITU_ERR_TRUNCATED;",
				"\t\t}",
				# A whole element of nothing never advances the walk: the run
				# ends there, as every other walk ends at a zero-extent
				# element. Without it `required` spun on a run whose element
				# said "complete" of no bytes (found 2026-11-24).
				"\t\tif (part == 0u"
				" || situ_view_sub(view, pos, part, &element) != SITU_OK) {",
				"\t\t\tbreak;",
				"\t\t}",
				"\t\tat  = situ_need_u32(at, part);",
				"\t\tpos = situ_need_u32(pos, part);",
				"",
				"\t\t/* The condition is asked about the element just read,"
				" which is",
				"\t\t * the whole difference from a delimiter -- and it can"
				" only be",
				"\t\t * asked once that element is known to be entirely"
				" here. */",
				f"\t\tif (!({self._element_condition(element, placement, struct, index='n')})) {{",
				"\t\t\tbreak;",
				"\t\t}",
				*([] if cap is None and not each else ["\t\tn = n + 1u;"]),
				*([] if cap is None else [
					f"\t\tif (n == {cap}u) {{",
					"\t\t\tbreak;",
					"\t\t}",
				]),
			])
		elif self._is_counted_run(placement):
			# A counted run of variable-size elements. The accessors' walk
			# stops where an element would run past the view and returns what
			# it reached, so a buffer holding two of five declared elements
			# came back COMPLETE with `need` equal to `have` -- reported by
			# `raidcfgd`, whose decoder walks to the declared count itself
			# because of it (26.557).
			#
			# The count is read through the view, which is sound for the
			# reason the walk above it already relies on: the bytes holding
			# it precede this member, so `required` has already checked that
			# they arrived.
			body.extend([
				*(["\t\tsitu_view_t element;"] if summed else []),
				"",
				f"\t\tif (n >= {count}) {{",
				"\t\t\tbreak;",
				"\t\t}",
				# The guard above covers reading the LENGTH; this covers
				# using it. `at` has since been advanced by a length the
				# message chose, so `have - at` underflows and `data + at`
				# is past the end -- with `n = 8` in a two-byte message the
				# varint reader walked from outside the buffer (26.678).
				# Saturating as well, so the two defences are independent.
				"\t\tif (have < pos) {",
				"\t\t\t/* Not one byte of this element yet, and the count",
				"\t\t\t * is read: each element still owed is at least its",
				"\t\t\t * floor (26.946). */",
				"\t\t\t*need = situ_need_u32(at,",
				f"\t\t\t        situ_need_mul_u32({count} - n, {minimum}));",
				"\t\t\treturn SITU_ERR_TRUNCATED;",
				"\t\t}",
				f"\t\te = {required}(data + pos,"
				" situ_remaining_u32(have, pos),"
				f" &part{self._child_args(struct, placement, index='n')}{deeper});",
				*passed,
				"\t\tif (e != SITU_OK) {",
				"\t\t\t/* The element is short, so its own lower bound is"
				" part of",
				"\t\t\t * this run's -- and so is a minimum for each element"
				" the",
				"\t\t\t * count still promises after it. That minimum is"
				" the",
				"\t\t\t * STRUCTURAL one, every value constraint ignored,"
				" because",
				f"\t\t\t * it has to agree with what each of those elements"
				f" will",
				f"\t\t\t * itself report once reached -- {min_name} is"
				" derived from",
				"\t\t\t * the constraints and made this total fall as bytes"
				" arrived",
				"\t\t\t * (26.724). */",
				"\t\t\t*need = situ_need_u32(at, part);",
				f"\t\t\t*need = situ_need_u32(*need,"
				f" situ_need_mul_u32({count} - n - 1u,"
				f" {minimum}));",
				"\t\t\treturn SITU_ERR_TRUNCATED;",
				"\t\t}",
				*empty,
				*summed,
				"\t\tat  = situ_need_u32(at, part);",
				"\t\tpos = situ_need_u32(pos, part);",
				*([] if summed else ["\t\tn = n + 1u;"]),
			])

		else:
			assert placement.delimiters
			delim = placement.delimiter
			sym   = ident(self.prefix, struct.name, local, "delim")
			# The room for the terminator, asked so that it cannot wrap:
			# `pos` saturates, and `pos + 1u` past UINT32_MAX was the case
			# the `have < pos` guard below existed to catch. Asked this way,
			# that guard asked a question already answered -- the one shape
			# of cppcheck's `have < pos` findings, 10 over the corpus
			# (26.1108).
			capped = traverse.capped_framing(placement)
			short  = ["\t\t\t*need = at > have ? at : situ_need_u32(have, 1u);"] \
				if capped is not None and capped.open_end else None
			ends   = [
				f"\t\tif (run_end - pos < {len(delim) if capped.simple else 1}u) {{",
				"\t\t\tbreak;", "\t\t}"] if capped is not None else []
			inside = "" if capped is None or capped.simple \
				else f"run_end - pos >= {len(delim)}u && "
			lacks  = f"(have < pos || have - pos < {len(delim)}u)" if inside \
				else f"have < pos || have - pos < {len(delim)}u"
			body.extend([
				"",
				*ends,
				f"\t\tif ({inside}{lacks}) {{",
				*(short or [f"\t\t\t*need = at + {len(delim)}u;"]),
				"\t\t\treturn SITU_ERR_TRUNCATED;",
				"\t\t}",
				"",
				"\t\t/* The terminator only terminates where an element would"
				" start.",
				"\t\t * It belongs to this member, as a delimiter does. */",
				f"\t\tif ({inside}situ_scan(data + pos, {len(delim)}u, {sym},"
				f" {len(delim)}u) == 0u) {{",
				# `at` always; the cursor only where something reads it after this
				# break, and Rust's `-D warnings` says so outright.
				f"\t\t\tat = situ_need_u32(at, {len(delim)}u);",
				# The cursor too, where a member after the run reads it:
				# framed from the terminator itself, `tail` read its
				# atom one byte early in all four (26.757).
				*([f"\t\t\tpos = situ_need_u32(pos, {len(delim)}u);"] if ahead else []),
				"\t\t\tbreak;",
				"\t\t}",
				# No `have < pos` here: the terminator's guard above holds
				# `have >= pos` already, without wrapping (26.1108).
				f"\t\te = {required}(data + pos,"
				" situ_remaining_u32(have, pos),"
				f" &part{self._child_args(struct, placement, index='n')}{deeper});",
				*passed,
				*(["\t\t/* It does not fit in what the run has left, so it is",
				   "\t\t * not the run's. */",
				   "\t\tif (part > run_end - pos) {", "\t\t\tbreak;", "\t\t}"]
				  if capped is not None else []),
				"\t\tif (e != SITU_OK) {",
				*(short or ["\t\t\t*need = situ_need_u32(at, part);"]),
				"\t\t\treturn SITU_ERR_TRUNCATED;",
				"\t\t}",
				*empty,
				"\t\tat  = situ_need_u32(at, part);",
				"\t\tpos = situ_need_u32(pos, part);",
				*(["\t\tn = n + 1u;"] if each else []),
			])

		# WHERE THIS ELEMENT STARTS, which is not the running total (26.685).
		# `at` is the sum of every fixed member INCLUDING the ones after this
		# run -- `_required`'s docstring says so -- and it was passed as the
		# element's offset as well. The two coincide only when nothing follows
		# the run: put a `u16 t` after it and `at` opens at 3 while the run
		# starts at 1, so every element was read two bytes late and
		# `withtail`'s six-byte message came back COMPLETE at five, with a
		# reader resynchronising one byte into the next one.
		#
		# The pad branch in `_required` already knew this -- its comment says
		# `at` is a total rather than an offset and it takes the base
		# expression for exactly this reason. The knowledge was one branch
		# away from the code that needed it.
		#
		# Both advance by each element's `part`: the total because that is
		# what `required` answers, the cursor because that is where the next
		# element begins.
		# The CALLER's cursor where there is one, which is 26.684's half of
		# this: `required` derives every member's offset from the gaps and
		# the lengths it already sums, so the walk advances that rather
		# than opening a second one from a base expression. The fallback
		# is the base call, which is what this did alone -- and which
		# names an offset accessor that `mqtt`'s `connect_body.will` does
		# not have.
		own = cursor is None
		base = self._base_expression(struct, placement) if own else cursor
		# The counter exists only where a cap reads it, and the block is the
		# cursor's as well where the walk owns one: both belong to this
		# member's walk, and a second run in the same struct would
		# otherwise redeclare them.
		loop = ["\tfor (;;) {", *body, "\t}"]
		loop = ["\t{",
		        *([f"\t\tuint32_t pos = {base};"] if own else []),
		        *([f"\t\tconst uint32_t run_end = situ_need_u32(pos,"
		           f" {placement.delimiter_cap}u);"]
		          if traverse.capped_framing(placement) is not None else []),
		        *(["\t\tuint32_t n = 0u;"] if cap is not None or counted
		          or each else []),
		        *(["\t\tuint64_t sum = 0u;"] if summed else []),
		        *[f"\t{line}" if line else line for line in loop], "\t}"]

		return [
			"",
			f"\t/* {placement.path}: a run of `{element.name}`, framed one"
			" element at",
			"\t * a time. The walk the accessors use stops at the end of the"
			" bytes",
			"\t * as readily as at the end of the run; this asks each element"
			" whether",
			"\t * it is whole, which is the same question one level down. */",
			*loop,
		]

	def _required_versioned(self, struct: ResolvedStruct, field: Placement,
			base: int, steps: tuple[tuple[int, int], ...]) -> list[str]:
		"""Framing a struct whose length is its version's (19.4, 26.766).

		The members every version carries, then each `[since]` step the
		message's own version admits. It answered the newest version's
		length for every message, so a version-1 message in a stream was
		framed with the start of the next one.
		"""
		assert field.scalar is not None
		read = (self._argument_name(field) if field.parameter
		        else self._load_expression(field.scalar, field, "data"))
		lines = [
			"",
			f"/* How many bytes a whole `{struct.name}` needs, given `have` of"
			" them.",
			" *",
			" * Its length is its version's: the members every version"
			" carries, and",
			" * then each `[since]` member the message's own version"
			" reaches. */",
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, 'required')}"
			"(const uint8_t *data, uint32_t have, uint32_t *need"
			f"{self._argument_tail(struct)})",
			"{",
			*self._argument_unused(struct, self._argument_tail(struct)),
			f"\tuint32_t at = {base}u;",
			"",
			*([f"\tif (have < {version_readable_from(field)}u) {{",
			   "\t\t*need = at;",
			   "\t\treturn SITU_ERR_TRUNCATED;",
			   "\t}"] if not field.parameter else []),
			"\t{",
			f"\t\tconst uint64_t version = (uint64_t)({read});",
			"",
		]
		for since, end in steps:
			lines.extend([f"\t\tif (version >= {since}u) {{",
			              f"\t\t\tat = {end}u;", "\t\t}"])
		lines.extend([
			"\t}",
			"\t*need = at;",
			"\treturn have >= at ? SITU_OK : SITU_ERR_TRUNCATED;",
			"}",
		])
		return lines

	def _required_fixed(self, struct: ResolvedStruct) -> list[str]:
		"""Framing a struct with one size: it is that size."""
		size = macro(self.prefix, struct.name, "SIZE_FIXED")
		return [
			"",
			f"/* How many bytes a whole `{struct.name}` needs, given `have` of"
			" them.",
			" *",
			" * This one has a single size, so the answer never depends on the"
			" bytes.",
			" * It is generated anyway: a caller framing a stream should not"
			" have to",
			" * write one loop for the fixed messages and another for the rest,"
			" and",
			" * a struct that gains a length field later keeps the same call. */",
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, 'required')}"
			"(const uint8_t *data, uint32_t have, uint32_t *need"
			f"{self._argument_tail(struct)})",
			"{",
			"\t(void)data;",
			# The tail is unconditional here, where an accessor's is not.
			# `required` is called by generic framing code -- rung 4's
			# reader -- which cannot know whether THIS struct's extent
			# happens to read the argument, so one shape for every struct is
			# the whole point of it. It was conditional until 2026-09-17 and
			# a MEANING-ONLY parameter, one that sizes nothing, left the
			# struct fixed-size and reached this branch: the reader passed an
			# argument the header did not take, and `-Werror` called it *too
			# many arguments*. A `[stream]` one that sizes a member was fine,
			# because then the extent arithmetic does read it -- so the bug
			# was invisible in exactly the case the feature was built for.
			*self._argument_unused(struct, self._argument_tail(struct)),
			f"\t*need = {size};",
			# A struct of no bytes is in every buffer, including an empty one,
			# and saying that as `have >= 0` is a comparison the compiler
			# knows is always true -- an error under `-Werror=type-limits`,
			# which the generated C is built with. MQTT has three such
			# structs: PINGREQ, PINGRESP and DISCONNECT carry nothing, and
			# `struct nothing { }` is how a variant arm says so.
			*(["\t(void)have;", "\treturn SITU_OK;"]
			  if struct.layout.size_bytes == 0 else
			  [f"\treturn have >= {size} ? SITU_OK : SITU_ERR_TRUNCATED;"]),
			"}",
		]

	def _unframeable(self, struct: ResolvedStruct,
			why: str | None = None) -> list[str]:
		"""Why no `_required` was emitted, where it would be looked for."""
		if struct.layout.register is not None:
			return []		# a register is not framed; it is addressed

		reason = why or (
			"it ends where the view ends, so how long one is is the"
			" transport's answer rather than the message's"
			if any(p.sized_by == "remaining" for p in self._top_level(struct))
			else "one of its members has no length this can compute")
		return [
			"",
			f"/* No `{struct.name}_required`: {reason}.",
			" * Framing such a message is the layer below's job -- situ can say"
			" what",
			" * the bytes mean and not when they have all arrived. */",
		]

	@staticmethod
	def _cursor_of(name: str, tail: str, body: list[str]) -> list[str]:
		"""A run's `_next`, derived from the body of its walking `_at` (0060).

		Every walking `_at` opens `at = <base>; n = 0` and hands out the
		element at `n == index`. Resumed from the cursor, the same lines
		start at the element handed out last, with `n` one short of the
		one wanted, so the walk reads that element again -- which is where
		a `while` run asks whether it ended -- and hands out the next. One
		element re-read per call keeps a full pass linear, and the walk is
		the run's own: a cursor written as a second loop would one day
		disagree with `_at` about where an element starts, which is the
		reason `_walk_prologue` is shared.

		`body` is the `_at` from its `{` to its `}`; each line the rewrite
		keys on must be there exactly once, or this is a shape the
		derivation was not written for and nothing is emitted for it.
		"""
		yields = "\t\t\treturn situ_view_sub(view, at, size, out);"
		starts = [line for line in body if line.startswith("\tuint32_t at = ")]
		counts = [line for line in body if line == "\tuint32_t n  = 0u;"]
		if len(starts) != 1 or len(counts) != 1 or body.count(yields) != 1:
			return []

		base = starts[0].removeprefix("\tuint32_t at = ").removesuffix(";")
		lines = []
		for line in body:
			if line == starts[0]:
				lines.extend([
					"\tconst uint32_t index = cursor->n;",
					f"\tuint32_t at = index == 0u ? {base} : cursor->at;",
				])
			elif line == counts[0]:
				lines.append("\tuint32_t n  = index == 0u ? 0u : index - 1u;")
			elif line.startswith("\tconst uint32_t run_end = at + "):
				# A `max` is measured from the run's start, where `at` is
				# on the first call alone (26.2073).
				ended = line.removeprefix("\tconst uint32_t run_end = ")
				lines.extend(["\tif (index == 0u) {",
				              f"\t\tcursor->total = {ended}", "\t}",
				              "\tconst uint32_t run_end = cursor->total;"])
			elif line == yields:
				lines.extend([
					"\t\t\tcursor->at = at;",
					"\t\t\tcursor->n  = index + 1u;",
					yields,
				])
			elif re.fullmatch(r"\tif \(index >= .+\) \{", line) \
					and not any("cursor->total" in one for one in lines):
				# The count once per pass, on the cursor (26.1224).
				counted = line.removeprefix("\tif (index >= ") \
					.removesuffix(") {")
				lines.extend(["\tif (index == 0u) {",
				              f"\t\tcursor->total = {counted};", "\t}",
				              "\tif (index >= cursor->total) {"])
			else:
				lines.append(line)
		return [
			"",
			f"/** The element after the one `cursor` last handed out, or the",
			" * first for a zeroed cursor: SITU_OK with *out set, SITU_ERR_BOUNDS",
			" * once the run is over. `_at` walks from the start on every call;",
			" * this walks from where the last call stopped, so a pass over the",
			" * whole run is linear. */",
			f"static inline situ_err_t {name}(situ_view_t view,"
			f" situ_cursor_t *cursor, situ_view_t *out{tail})",
			*lines,
		]

	@staticmethod
	def _varint_cursor_of(name: str, taken: str, ctype: str,
			body: list[str], to_frame_end: bool) -> list[str]:
		"""A varint run's `_next`, derived from the body of its `_at` (26.1173).

		The varint `_at` opens `at = <base>; n = <count>; seen = 0` and
		hands out the element at `seen == index`. An element is whole
		once decoded, so nothing about it needs asking again: the cursor
		keeps where the NEXT element starts, and the same lines resume
		there with `seen = index`. A run sized by the frame counts by
		walking to its end; the walk stops exactly where that count
		would, so `_next` leaves the count out rather than walking the
		run once per call.

		Nothing is emitted for a body without each keyed line exactly once.
		"""
		starts = [line for line in body if line.startswith("\tuint32_t at = ")]
		counts = [line for line in body if line.startswith("\tuint32_t n = ")]
		seens  = [line for line in body if line == "\tuint32_t seen = 0u;"]
		yields = [line for line in body if line.startswith("\t\t\t*out = ")]
		if not all(len(found) == 1 for found in (starts, counts, seens, yields)):
			return []

		base  = starts[0].removeprefix("\tuint32_t at = ").removesuffix(";")
		lines = []
		for line in body:
			if line == starts[0]:
				lines.extend([
					"\tconst uint32_t index = cursor->n;",
					f"\tuint32_t at = index == 0u ? {base} : cursor->at;",
				])
			elif line == counts[0] and to_frame_end:
				lines.extend([
					"\t/* No count: counting walks to the frame's end, and the"
					" walk",
					"\t * below stops exactly where counting would. */",
					"\tconst uint32_t n = UINT32_MAX;",
				])
			elif line == seens[0]:
				lines.append("\tuint32_t seen = index;")
			elif line == yields[0]:
				lines.extend([
					line,
					"\t\t\tcursor->at = at + used;",
					"\t\t\tcursor->n  = index + 1u;",
				])
			else:
				lines.append(line)
		return [
			"",
			"/** The element after the one `cursor` last handed out, or the",
			" * first for a zeroed cursor: SITU_OK with *out set, SITU_ERR_BOUNDS",
			" * once the run is over, and whatever `_at` refuses an element"
			" for.",
			" * `_at` walks from the start on every call; this walks from"
			" where",
			" * the last call stopped, so a pass over the whole run is"
			" linear. */",
			f"static inline situ_err_t {name}({taken},"
			f" situ_cursor_t *cursor, {ctype} *out)",
			*lines,
		]

	def _walk_prologue(self, base: str, cap: str, extent: str) -> list[str]:
		"""The head of a `while` run's loop: one element measured and bounded.

		Shared because the index walks exactly the same way and must, or the
		two disagree about where an element starts -- and a second copy of a
		loop with two break conditions is how they would.
		"""
		return [
			f"\tuint32_t at = {base};",
			"\tuint32_t n  = 0u;",
			"",
			f"\twhile (at < view.limit{cap}) {{",
			"\t\tsitu_view_t element;",
			"\t\tuint32_t    size;",
			"",
			f"\t\tif (situ_view_sub(view, at, situ_remaining_u32(view.limit, at), &element)"
			" != SITU_OK) {",
			"\t\t\tbreak;",
			"\t\t}",
			f"\t\tsize = {extent};",
			"\t\tif (size == 0u || size > situ_remaining_u32(view.limit, at)) {",
			"\t\t\t/* A zero-extent element would walk here forever, and one",
			"\t\t\t * running past the limit was never in this frame. */",
			"\t\t\tbreak;",
			"\t\t}",
		]

	def _run_index(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The second accessor family, for a run: its element offsets, once.

		A run is `access = Sequential` -- element N is reached by reading the
		N-1 before it -- so `_at` walks from the base every call and visiting
		every element costs O(N^2). This resolves the offsets in one pass and
		indexes them, which is the axis the map says is weak and the only one
		worth spending memory on: the *bytes* are already reachable by
		pointer, so copying them buys nothing. What is expensive here is
		finding them.

		The storage is the caller's. `max N` in the schema is what makes the
		array a fixed size, so an uncapped run gets no index rather than an
		allocation -- generated code never allocates (invariant 4), and the
		cap is the schema saying how much memory this may cost.
		"""
		if not self.materialize:
			return []

		cap = placement.repeat_cap or placement.delimiter_cap
		if cap is None:
			return [
				"",
				f"/* No index for `{placement.name}`: the run has no `max`, so",
				" * how many offsets to hold is not a number this knows and the",
				" * array would have to be allocated. Add `max N` and the index",
				" * costs N words of the caller's memory. */",
			]

		# The index walks the run itself, in one pass, so it needs what the
		# walk needs. Building it by calling the walking accessor per element
		# is quadratic again, which is the whole thing it exists to avoid.
		element = self.resolved.structs.get(placement.type_name or "")
		extent  = (None if element is None
		           else self._element_extent_call(
		                   element, self._child_args(struct, placement,
		                                             index="n")))
		if element is None or extent is None:
			return []

		base = self._base_expression(struct, placement, gated=False)
		if placement.repeat_while is not None:
			cond = self._element_condition(element, placement, struct)
			walk = self._walk_prologue(base, f" && n < {cap}u", extent)
		else:
			# A record run stops where the terminator stands rather than on a
			# condition, so it shares that walk instead. The cap is the
			# scan's, and it bounds the index for the same reason.
			cond = None
			syms, _tables = self._record_symbols(
				ident(self.prefix, struct.name,
				      c_name(self._local(struct, placement)), "delim"),
				tuple(placement.delimiters))
			walk = self._record_prologue(base, placement, syms, extent)

		local  = c_name(self._local(struct, placement))
		kind   = ident(self.prefix, struct.name, local, "index_t")
		build  = ident(self.prefix, struct.name, local, "index")
		fetch  = ident(self.prefix, struct.name, local, "indexed")
		macro_ = macro(self.prefix, struct.name, local, "CAP")

		return [
			"",
			f"/* An index over `{placement.path}`: where each element starts.",
			" *",
			f" * The map calls this run `access = Sequential`, which is the"
			" cost of",
			" * a walk: reaching element N means reading the N-1 before it, so"
			" the",
			" * `_at` accessor above starts from the base every call and"
			" visiting",
			" * every element is quadratic. Building this is one pass; every"
			" lookup",
			" * after it is arithmetic.",
			" *",
			" * The memory is the caller's, and `max` in the schema is what"
			" bounds",
			" * it. Nothing here allocates. */",
			f"#define {macro_} {cap}u",
			"",
			f"typedef struct {kind} {{",
			"	uint32_t count;",
			"	/* One more than `count`: the last entry is where the run",
			"	 * ends, so an element's size is the difference between",
			"	 * neighbours and the last one needs no special case. */",
			f"	uint32_t start[{macro_} + 1u];",
			f"}} {kind};",
			"",
			f"static inline situ_err_t {build}(situ_view_t view, {kind} *out"
			f"{self._reaching_tail(struct, placement)})",
			"{",
			*walk,
			"		/* Recorded before advancing, so `start[n]` is where element",
			"		 * n begins. The walk is the run's own -- the same lines the",
			"		 * accessors above use -- because an index that disagreed",
			"		 * with the walk about where an element starts would be",
			"		 * worse than no index. */",
			"		out->start[n] = at;",
			"		at = at + size;",
			"		n  = n + 1u;",
			*([] if cond is None else [
				f"		if (!({cond})) {{",
				"			break;",
				"		}",
			]),
			"		if (n == " + str(cap) + "u) {",
			"			break;",
			"		}",
			"	}",
			"",
			"	/* One pass. Building this by calling the walking accessor per",
			"	 * element would be quadratic again, which is what the first",
			"	 * version did -- and it measured 13% faster than the walk",
			"	 * instead of the order of magnitude the shape promises. */",
			"	out->count    = n;",
			"	out->start[n] = at;",
			"	return SITU_OK;",
			"}",
			"",
			f"/* Element `index`, in constant time. The view must be the one the",
			" * index was built from: it holds offsets, not pointers, so a"
			" different",
			" * view of the same bytes is fine and a different message is"
			" not. */",
			f"static inline situ_err_t {fetch}(const {kind} *idx,"
			" situ_view_t view,",
			"		uint32_t index, situ_view_t *out)",
			"{",
			"	uint32_t start;",
			"",
			"	if (index >= idx->count) {",
			"		return SITU_ERR_BOUNDS;",
			"	}",
			"	start = idx->start[index];",
			"	/* Arithmetic, not a walk. Calling the walking accessor here",
			"	 * would build an index and then ignore it, which is what the",
			"	 * first version of this did. */",
			"	return situ_view_sub(view, start,",
			"		idx->start[index + 1u] - start, out);",
			"}",
		]

	def _repeat_while(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		"""A run ending after the element that fails a condition (8.6.6).

		Two protocols asked for this and neither could be written with a
		delimiter: SMTP's multiline reply ends after the line whose separator
		is a space, and an IPv6 extension chain ends after the header whose
		`next_header` names an upper-layer protocol. The difference from
		`until` is the quantifier -- that asks about the position before each
		element, and this asks about the element just read.

		Never empty: the first element is parsed before the condition is
		evaluated, and whether the run is there at all is a `variant`'s
		question.
		"""
		placement = entry.placement
		element   = self.resolved.structs.get(placement.type_name or "")
		if element is None:
			return []

		extent = self._element_extent_call(
			element, self._child_args(struct, placement, index="n"))
		if extent is None:
			return [
				f"/* No accessors for `{placement.name}`: one"
				f" `{placement.type_name}` has no",
				" * extent this build can compute, so the run cannot be"
				" walked. */",
			]

		local = c_name(self._local(struct, placement))
		base  = self._base_expression(struct, placement, gated=False)
		cond  = self._element_condition(element, placement, struct)
		cap   = ("" if placement.repeat_cap is None
		         else f" && n < {placement.repeat_cap}u")

		count = ident(self.prefix, struct.name, local, "count")
		at    = ident(self.prefix, struct.name, local, "at")
		span  = ident(self.prefix, struct.name, local, "span")

		# A `while` run of a recursive element: the span carries the depth,
		# exactly as the counted run's does. It did not, and only the counted
		# form was ever compiled -- `extent_at` called `_span_at` and nothing
		# defined one, so `struct node [depth] { u8 more; node kids[] while
		# (...); }` emitted a header that does not build. The two run shapes
		# are separate emitters and the fix had been written for one of them.
		deep    = self._descends(struct, element.name)
		deeper  = (f"{ident(self.prefix, element.name, 'extent')}"
		           "_at(element, depth + 1u"
		           f"{self._child_args(struct, placement, index='n')})")
		# The wide pair, as a counted run's: each of these embeds `base`
		# or walks with what the element is handed (26.904).
		reach   = self._reaching_tail(struct, placement)
		reached = self._reaching_call(struct, placement)

		walk  = self._walk_prologue(base, cap, extent)
		# The walk an extent makes asks the element about itself from what
		# measuring it found, or the question measures it again (26.909).
		found = self._reads(element) if deep else []
		if found:
			deeper = (f"{ident(self.prefix, element.name, 'extent')}"
			          "_marked_at(element, depth + 1u, read"
			          f"{self._child_args(struct, placement, index='n')})")
		from_ = self._walk_prologue("start", cap,
		                            deeper if deep else extent)
		asked = self._element_condition(element, placement, struct,
		                                bool(found))
		spans = [
			f"static inline uint32_t {span}_from"
			+ (f"_at(situ_view_t view, uint32_t start, uint32_t depth{reach})"
			   if deep else f"(situ_view_t view, uint32_t start{reach})"),
			"{",
			*([f"\tuint32_t read[{len(found)}];"] if found else []),
			*from_,
			"\t\tat = at + size;",
			"\t\tn  = n + 1u;",
			f"\t\tif (!({asked})) {{",
			"\t\t\tbreak;",
			"\t\t}",
			"\t}",
			"\t(void)n;",
			"\treturn at - start;",
			"}",
		]

		ended = [
			"/* Whether the last element read says the run is over: a frame that",
			" * stops first cut it short. */",
			f"static inline int {ident(self.prefix, struct.name, local, 'ended')}"
			f"(situ_view_t view{reach})",
			"{",
			*[line.replace("break;", "return 0;") for line in walk],
			"\t\tat = at + size;",
			"\t\tn  = n + 1u;",
			f"\t\tif (!({cond})) {{",
			"\t\t\treturn 1;",
			"\t\t}",
			"\t}",
			"\t(void)n;",
			# `| end`: leaving the loop is reaching the frame's end, which
			# ends such a run; only an element that would not fit, above,
			# does not.
			("\treturn 1;" if placement.repeat_or_end
			 else "\treturn 0;" if placement.repeat_cap is None
			 else f"\treturn n >= {placement.repeat_cap}u;"),
			"}",
			"",
		] if asks_its_end(placement) else []

		at_body = [
			"{",
			*walk,
			"\t\tif (n == index) {",
			"\t\t\treturn situ_view_sub(view, at, size, out);",
			"\t\t}",
			"\t\tat = at + size;",
			"\t\tn  = n + 1u;",
			f"\t\tif (!({cond})) {{",
			"\t\t\tbreak;",
			"\t\t}",
			"\t}",
			"\treturn SITU_ERR_BOUNDS;",
			"}",
		]

		return [
			*ended,
			f"/* `{placement.name}` is a run of `{placement.type_name}` ending"
			f" after the",
			f" * element for which `{placement.repeat_while}` is false. The"
			" element that",
			" * ends it is part of the run: the condition is asked about it"
			" after it",
			" * has been read, which is the whole difference from a"
			" delimiter. */",
			f"static inline uint32_t {count}(situ_view_t view{reach})",
			"{",
			*walk,
			"\t\tat = at + size;",
			"\t\tn  = n + 1u;",
			f"\t\tif (!({cond})) {{",
			"\t\t\tbreak;",
			"\t\t}",
			"\t}",
			"\treturn n;",
			"}",
			"",
			f"static inline situ_err_t {at}(situ_view_t view, uint32_t index,"
			f" situ_view_t *out{reach})",
			*at_body,
			*self._cursor_of(ident(self.prefix, struct.name, local, "next"),
			                 reach, at_body),
			"",
			"/* The walk, from a base the caller already knows: the same",
			" * helper every delimited member has, for the same reason. */",
			*spans,
			*self._marked_copy(struct, spans),
			*self._span_entries(span, base, deep, reach, reached),
		]

	def _run_fits(self, struct: "ResolvedStruct", placement: Placement,
			local: str, base: str, count: str,
			nested: str | None) -> list[str]:
		"""Whether every element the count declares is inside the frame.

		A separate walk, and a separate function, because `_span` cannot
		carry a verdict: it is summed into the enclosing struct's `_extent`,
		so an unsatisfiable value there wraps when added -- 4294967298 in
		Python and 2 in C against a pinned 27, which is how the first
		attempt at this was caught (26.676). `_span` keeps its one meaning
		and this answers the other question.

		**A zero extent is not the frame's doing.** It is a `[depth]` cap or
		a degenerate element, and `check`'s nesting guard already refuses
		the first -- before this, in the same function. So the walk stopping
		there means "cannot tell from here", which is reported as fitting
		and left to that guard. Treating it as a short frame is what made
		the first attempt refuse `[depth]`-capped messages with the wrong
		error.

		Asked by `check` and by nothing else, which is what keeps the other
		three consumers of a run's span untouched: the indexed accessor
		walks for itself, and the following member's offset and the
		enclosing extent want the span and no verdict.
		"""
		element = self.resolved.structs.get(nested or "")
		if element is None or self._element_extent_call(element) is None:
			return []
		# A `[remaining]` run has no declared count to fall short of, but
		# its last element can still run past the frame: mqtt's
		# `filters[remaining]` with a string claiming five bytes and
		# holding two was valid with `count = 0`, the count's walk
		# dropping what it could not place (26.736). So it walks to the
		# end of the frame instead of to a count, and the call site asks
		# the same predicate.
		to_end = placement.sized_by == "remaining"
		# And at most `max N` elements of it (26.1802).
		cap    = traverse.cap_count(self.resolved.structs, placement)

		deep = self._descends(struct, nested or "")
		name = ident(self.prefix, struct.name, local, "fits")
		args = self._child_args(struct, placement, index="n")
		each = traverse.hands_its_index(placement)
		more, none = self._steps(placement)
		size = (f"{ident(self.prefix, nested or '', 'extent')}_at"
		        f"(element, depth + 1u{args})" if deep else
		        f"{ident(self.prefix, nested or '', 'extent')}"
		        f"(element{args})")
		body = [
			"",
			f"/* Whether every one of `{placement.path}`'s declared elements"
			" is inside",
			" * the frame. `check` asks this; a run's span cannot answer it,"
			" being",
			" * summed into the enclosing extent (26.676).",
			" *",
			" * A zero extent is a `[depth]` cap or a degenerate element"
			" rather than a",
			" * short frame, so the walk stopping there answers yes and"
			" leaves the",
			" * message to the nesting guard above. */",
			*([] if cap is None else [
				f"/* And no more than {cap} of them: bytes left behind those"
				" are more than",
				" * its declared cap (26.1802). */"]),
			# The parent's tail where this walk hands the element an
			# argument of the parent's own (0068 step 5, the run half).
			# `_reaching_tail` and `_reaching_call` are one predicate, so this
			# signature and every call to it cannot disagree (26.815).
			f"static inline int {name}"
			+ (f"_at(situ_view_t view, uint32_t depth"
			   f"{self._reaching_tail(struct, placement)})" if deep
			   else f"(situ_view_t view"
			        f"{self._reaching_tail(struct, placement)})"),
			"{",
			*([f"	uint32_t at = {base};",
			   *([] if cap is None and not each else ["	uint32_t n  = 0u;"]),
			   "",
			   "	while (at < view.limit) {"] if to_end else
			  [f"	const uint32_t total = {count};",
			   f"	uint32_t at = {base};",
			   "	uint32_t n  = 0u;",
			   "",
			   "	while (n < total) {"]),
			"		situ_view_t element;",
			"		uint32_t    size;",
			"",
			*([] if to_end else [
				"		if (at >= view.limit) {" if more == "at < view.limit"
				else f"		if (!({more})) {{",
				"			return 0;",
				"		}",
			]),
			*([] if cap is None else [
				f"		if (n == {cap}u) {{",
				"			return 0;",
				"		}",
			]),
			"		if (situ_view_sub(view, at,"
			" situ_remaining_u32(view.limit, at), &element)",
			"				!= SITU_OK) {",
			"			return 0;",
			"		}",
			f"		size = {size};",
			f"		if ({none}) {{",
			f"			return {0 if cap is not None or none != 'size == 0u' or never_empty(self.resolved.structs, placement) else 1};",
			"		}",
			"		if (size > situ_remaining_u32(view.limit, at)) {",
			"			return 0;",
			"		}",
			*(["		at = at + size;"]
			  if to_end and cap is None and not each
			  else self._step_over(placement, "total")),
			"	}",
			"	return 1;",
			"}",
		]
		if not deep:
			return body
		return body + [
			"",
			f"static inline int {name}(situ_view_t view"
			f"{self._reaching_tail(struct, placement)})",
			"{",
			f"	return {name}_at(view, 0u"
			f"{self._reaching_call(struct, placement)});",
			"}",
		]

	def _span_entries(self, span: str, base: str, deep: bool,
			reach: str = "", reached: str = "") -> list[str]:
		"""The entry points over a run's `_from` walk.

		Four where the element is recursive and two where it is not: the
		`_at` forms carry the counter and the plain ones start it at zero,
		for a caller who has no business knowing it exists. Shared because
		the three run emitters had grown their own answers to this and only
		one of them had the recursive half.

		`reach` and `reached` are the parent's argument tail and the matching
		call, for a run whose walk reaches one of the parent's own parameters
		(0068 step 5). They default to empty, so a run that hands nothing
		reads byte for byte as it did.

		**This is the shape `_argument_tail`'s own note predicted would
		still be unplumbed**: "a run of VARIABLE-sized structs sized by an
		argument, whose `_span` walk is threaded through the shared
		`_span_entries`". It has neither the struct nor the placement in
		scope -- that is what being shared by three emitters costs -- so
		the caller that has them passes the texts in (26.815).

		**One pair for all four forms, the wide one.** A form that embeds
		`base` needs it because an offset call carries the struct's whole
		argument list (26.817), and a `_from` form needs it because the walk
		it calls takes it. The recursive `_from` once took a narrower tail
		than the `_from_at` it calls, which only a run of a struct that can
		contain itself could reach (26.904).
		"""
		if not deep:
			return ["",
			        f"static inline uint32_t {span}"
			        f"(situ_view_t view{reach})",
			        "{",
			        f"\treturn {span}_from(view, {base}{reached});",
			        "}"]
		return [
			"",
			f"static inline uint32_t {span}_from"
			f"(situ_view_t view, uint32_t start{reach})",
			"{",
			f"\treturn {span}_from_at(view, start, 0u{reached});",
			"}",
			"",
			f"static inline uint32_t {span}_at"
			f"(situ_view_t view, uint32_t depth{reach})",
			"{",
			f"\treturn {span}_from_at(view, {base}, depth{reached});",
			"}",
			"",
			f"static inline uint32_t {span}(situ_view_t view{reach})",
			"{",
			f"\treturn {span}_from_at(view, {base}, 0u{reached});",
			"}",
		]

	def _element_extent_call(self, element: ResolvedStruct,
			args: str = "") -> str | None:
		"""How one element's length is read, as an expression over `element`.

		`args` is what the run hands each element (0068), from `_child_args`
		-- one value for every element, rendered over the parent's `view`,
		which every run walk holds beside `element`.
		"""
		if element.layout.is_fixed_size:
			return f"{macro(self.prefix, element.name, 'SIZE_FIXED')}"
		if not self._has_extent(element):
			return None
		return f"{ident(self.prefix, element.name, 'extent')}(element{args})"

	def _element_condition(self, element: ResolvedStruct,
			placement: Placement, struct: ResolvedStruct,
			marked: bool = False, index: str = "(n - 1u)") -> str:
		"""The predicate, as C over the element's own view.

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

		**The element's own arguments are what the run hands it.** A field
		behind an argument-sized member is read through the element's tail,
		rendered as the element's bare `arg_x`, and the walk holds no such
		name unless the PARENT has one -- which `node(b = n) kids[] while
		(more != 0)` does, with another value. That compiled and read the
		wrong byte, so each is replaced by what the member hands it, in one
		pass so that a replacement is not replaced again (26.904). `index` is
		that element's, which the walks have counted by then (26.1897).
		"""
		read = functools.partial(
			self._over_fields, element, held = "element",
			extra = {"remaining": "situ_remaining_u32(view.limit, at)"})
		rendered = (read(placement.repeat_while or "")
		            if placement.repeat_ast is None else
		            exact.condition(self.schema, self.resolved, element,
		                            placement.repeat_ast, read, exact.c_cast))
		if marked:
			rendered = self._reading_marks(element, rendered, "element", "read")
		return self._as_handed(struct, placement, element, rendered, index)

	def _as_handed(self, struct: ResolvedStruct, placement: Placement,
			element: ResolvedStruct, text: str, index: str) -> str:
		"""What reads `element`, with each of its arguments as the run hands
		it over the parent's `view`."""
		if not placement.arguments:
			return text
		given  = dict(placement.arguments)
		handed = {}
		for held in self._arguments(element):
			assert held.scalar is not None
			handed[self._argument_name(held)] = \
				f"(({self._ctype(held.scalar)})" \
				f"({self._handed_value(struct, held, given[held.name], member=placement, index=index)}))"
		return re.sub(r"\b(" + "|".join(map(re.escape, handed)) + r")\b",
		              lambda found: handed[found.group(1)], text)

	def _size_term(self, struct: ResolvedStruct, path: str) -> str | None:
		"""`size(member)` or `size(s)`: `traverse.size_term` (26.981).

		A variant is measured as the struct's own extent measures it, with a
		run in an arm walked: `[fills_frame]` over one stopped the compiler
		(26.1869). A `tlv` region has the rest of the frame: C said it had no
		bytes, and the others stopped (26.2097)."""
		return traverse.size_term(
			self.resolved, struct, path,
			lambda one, held: f"situ_remaining_u32(view.limit, {self._base_expression(one, held)})"
			if held.kind == "tlv" else self._measured_length(one, held)
			if held.kind == "variant" else self.size(one, held))

	def _tally_call(self, struct: ResolvedStruct, run: str, goal: str,
			held: str) -> str:
		"""How many elements of `run` add up to `goal` (26.1979)."""
		member = traverse.member_named(struct, run)
		name   = ident(self.prefix, struct.name,
		               c_name(self._local(struct, member)), "tally")
		return (f"(int64_t){name}({held}, {self._base_in(struct, member, held)},"
		        f" {self._tally_goal(struct, goal, held)}"
		        f"{self._reaching_call(struct, member)})")

	def _tally_goal(self, struct: ResolvedStruct, goal: str,
			held: str = "view") -> str:
		"""The number the sum ends at."""
		return ("situ_nonneg_u32("
		        f"{self._over_fields(struct, goal, held, bounded=True)})")

	def _tally_adds(self, struct: ResolvedStruct, placement: Placement,
			element: ResolvedStruct) -> str:
		"""What `element`, the one before `n`, adds."""
		assert placement.tally_each is not None
		return "situ_nonneg_u32(" + self._as_handed(
			struct, placement, element, self._over_fields(
				element, placement.tally_each, "element", bounded=True),
			"(n - 1u)") + ")"

	def _tally_walk(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The walk behind it: it stops where the sum reaches the number, and
		says one element more than there are where the frame ends first, which
		a reader refuses as it does any count that lies."""
		element = self.resolved.structs.get(placement.type_name or "")
		if placement.tally_each is None or element is None:
			return []
		extent = self._element_extent_call(
			element, self._child_args(struct, placement, index="n"))
		if extent is None:
			return []
		name  = ident(self.prefix, struct.name,
		              c_name(self._local(struct, placement)), "tally")
		adds  = self._tally_adds(struct, placement, element)
		return [
			"",
			f"/* How many elements of `{placement.name}` add up to `goal`, by"
			f" `{placement.size_shown}`:",
			" * one more than the frame holds where it ends first. */",
			f"static inline uint32_t {name}(situ_view_t view, uint32_t start,"
			f" uint32_t goal{self._reaching_tail(struct, placement)})",
			"{",
			"\tuint64_t sum = 0u;",
			*self._walk_prologue("start", " && sum < goal", extent),
			"\t\tat  = at + size;",
			"\t\tn   = n + 1u;",
			f"\t\tsum = sum + {adds};",
			"\t}",
			"\treturn sum < goal ? n + 1u : n;",
			"}",
			"",
		]

	def _sum_run(self, struct: ResolvedStruct, run: str, held: str) -> str:
		"""`sum(run)`: the elements added, from the bytes (26.896)."""
		found = self.resolved.find(f"{struct.name}.{run}")
		assert found is not None
		member = found.placement
		base   = self._base_expression(struct, member)
		count  = self._count_expression(struct, member, held)
		width  = summed_width(member)
		big    = int(member.endian is ast.Endian.BIG)
		return (f"((int64_t)situ_sum_run(situ_base({held}) + {base}, {count},"
		        f" {width}u, {big}, situ_remaining_u32({held}.limit, {base})))")

	def _element(self, struct: ResolvedStruct, source: str, index: str,
			held: str) -> tuple[str, bool]:
		"""One element of a run, `table[k].length`, and whether it is signed
		(26.1895)."""
		read  = elements.of_text(source, struct.name, self.resolved.structs)
		where = ("0" if read.arm is not None else
		         self._over_fields(struct, index, held, bounded=True))
		if read.through:
			# By a function over the holder's own view: `_elements_through`.
			holder = read.through[0]
			return (f"{self._element_name(struct, read)}({held},"
			        f" {self._base_expression(struct, holder)}"
			        + (f", {where}" if read.arm is None else "") + ")"), \
				read.signed
		return self._element_of(struct, read, where, held), read.signed

	def _element_name(self, struct: ResolvedStruct,
			read: "elements.ElementRead") -> str:
		return ident(self.prefix, struct.name,
		             c_name(".".join(elements.spelled(read))), "element_at")

	def _element_of(self, struct: ResolvedStruct,
			read: "elements.ElementRead", where: str, held: str) -> str:
		"""`read`, a run or an arm of `struct` itself, over the view `held`."""
		base  = self._base_expression(struct, read.run)
		room  = f"situ_remaining_u32({held}.limit, {base})"
		if read.arm is not None:
			# A variant is a run of the one arm it chose, within its stated
			# size where it has one (26.1896).
			count = (f"({self._arm_present(struct, read.run, read.arm, held)})"
			         " ? 1u : 0u")
			if read.run.size_expr is not None:
				room = (f"situ_min_u32({room},"
				        f" {self._length_expression(struct, read.run, held)})")
		else:
			count = self._count_expression(struct, read.run, held)
		load  = (f"situ_element_u64(situ_base({held}) + {base},"
		         f" {room}, {where}, {count},"
		         f" {read.stride}u, {read.first}u, {read.width}u,"
		         f" {int(read.big)})")
		return element_value(load, read.shift, read.bits, read.signed,
		                     read.width, "UINT64_C({})", "(int64_t){}")

	def _lets_named(self, struct: ResolvedStruct, source: str,
			held: str) -> dict[str, tuple[str, bool]]:
		"""Each `let` of `struct` that `source` names, as its getter over
		`held`, and whether it is signed: a rule over a run and a run's own
		end read one of the element, which is computed modulo 2^64 and held
		to its width by that getter alone (26.2027)."""
		found = traverse.lets_named(self.schema, struct.name, source)
		bodies = self._let_bodies(struct) if found else {}
		return {let.name: (
			f"{ident(self.prefix, struct.name, c_name(let.name), 'get')}"
			f"({held}{self._argument_args_in(struct, bodies.get(let.name, ''))})",
			let.type_ref.scalar is not None and let.type_ref.scalar.signed)
			for let in found}

	def _over_fields(self, struct: ResolvedStruct, source: str,
			held: str, bounded: bool = False,
			extra: dict[str, str] | None = None,
			widened: bool = False) -> str:
		"""A schema expression over a struct's own fields, as C.

		Every name in it is a field of `struct`, so each becomes that field's
		getter over the view named by `held`. Longest name first, or `len`
		would rewrite the `len` inside `hdr_ext_len`.

		`bounded` holds every leaf to `SITU_LEAF_MAX` and widens it to
		`int64_t`, which a *size* expression asks for (14.2b). Two things
		make it necessary and neither is optional. The arithmetic has to be
		signed *throughout* -- an unsigned getter, or `align_up` emitting
		`- 1u`, makes the subexpression unsigned and it wraps before anything
		can look at its sign. And it has to stay inside `int64_t`, or a
		varint a lying message set to 1.6e19 overflows, wraps negative, and a
		clamp reads it as zero -- putting the member after it a few bytes in
		rather than past the frame.

		The bound costs nothing observable: a length at or past the view's
		limit saturates against the frame either way.
		"""
		counted = tallies.parts(source)
		if counted is not None:
			return self._tally_call(struct, *counted, held)
		source = truths_joined(source)
		if bounded:
			source = exact.sized(self.resolved, struct, source)
		def in_held(text: str | None) -> str | None:
			return text and re.sub(r"\bview\b", held, text)

		if "sum(" in source or "size(" in source:
			source, sums = with_sums(
				source, lambda run: self._sum_run(struct, run, held),
				lambda path: in_held(self._size_term(struct, path)))
			extra = {**(extra or {}), **sums}
		signs: dict[str, tuple[str, bool]] = {}
		if "[" in source:
			source, signs = with_elements(
				source, lambda text, index: self._element(struct, text, index,
				                                          held))
		source, extra = with_index(source, extra)
		# `offset(s)` in a `when`: this view's distance from its message's
		# start, through the owner `check` already reads located members
		# through. A view with no message is at zero, as it is the root.
		source, here = traverse.with_offset_self(source, struct.name)
		if here:
			extra = {**(extra or {}), traverse.HERE:
			         f"((int64_t)(({held}).owner != NULL ? (uint32_t)"
			         f"(situ_base({held}) - ({held}).owner->base) : 0u))"}

		def leaf(text: str, signed: bool) -> str:
			if widened and not bounded:
				# Signed throughout, as `bounded` is, and held at the TYPE's
				# maximum rather than the leaf's: `required`'s reading, as a
				# count's leaf is (`_count_read`). Unwidened, a varint's
				# `uint64_t` reached `situ_nonneg_u32` raw (26.1355).
				return (f"(int64_t)({text})" if signed
				        else f"situ_saturate_i64({text})")
			if not bounded:
				return text
			helper = "situ_leaf_i64" if signed else "situ_leaf_u64"
			return f"{helper}({text})"

		# Its own scalars and its nested structs': `at file.pixel_offset` names
		# a field of a header nested in this struct, and the dotted path was
		# emitted verbatim -- an identifier in C that does not exist.
		by_local = readable_by_name(struct)
		lets     = self._lets_named(struct, source, held)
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
		          if name not in by_local}
		source = constants_written(source, {
			name: value for name, value in consts.items()
			if name not in (extra or {})})

		def read(local: str) -> str:
			if local in signs:
				return leaf(local, signs[local][1])
			if extra is not None and local in extra:
				# A name the caller supplies as a C expression rather than
				# a field of this struct. Only where the caller says so:
				# `remaining` means nothing in a size expression, and a
				# name that resolves everywhere is a name that resolves
				# where it should not.
				#
				# `sum()` and `offset(s)` arrive as `int64_t`, and the
				# unsigned leaf takes `uint64_t`: converted implicitly, as
				# it was, clang called it a sign change (26.1235). The cast
				# says the same conversion out loud.
				if bounded:
					return leaf(f"(uint64_t){extra[local]}", False)
				return extra[local]
			if local in lets:
				return leaf(*lets[local])
			if local in consts:
				# A compile-time constant is bounded here rather than at
				# run time: it cannot be what overflows, and wrapping it
				# would put a helper call around a literal.
				value = consts[local]
				if bounded:
					value = max(-0x7FFFFFFF, min(value, 0x7FFFFFFF))
				return str(value)
			placement = by_local[local]
			# A parameter is the argument the caller supplied (0050),
			# carried on the signature rather than read from the buffer. It
			# occupies no bytes, so the offset it would be read at is where
			# the member AFTER it begins -- a read there compiles and
			# measures the wrong byte, which is why every backend refused
			# one until it had somewhere to carry it.
			#
			# A bare identifier on purpose. Where a function that embeds
			# this expression has not been given the tail, the generated C
			# names an identifier that is not there and the compiler says
			# so; the alternative shapes all read *something*.
			if placement.parameter:
				return leaf(self._argument_name(placement),
				            traverse.is_signed(placement))
			through = read_through_its_struct(struct, placement)
			if through is not None:
				start = self._base_in(struct, through, held)
				return leaf(
					f"{ident(self.prefix, struct.name, c_name(local), 'value_at')}"
					f"({held}, {start}"
					f"{self._handed_call(struct, through)})",
					_reads_signed(placement))
			if placement.since is not None and placement.scalar is not None:
				return leaf(self._versioned_read(struct, placement, held),
				            traverse.is_signed(placement))
			if "." not in local:
				# A varint's `_get` is fallible and takes an out-parameter;
				# `_value` is the read that cannot fail, which is what an
				# offset sum needs and what the count form already uses.
				#
				# And a text number's is fallible for the same reason -- the
				# digits may not be digits -- so it has the same helper. Only
				# the *nested* branch below knew that, so `decimal u32 n[4];
				# u8 run[n + 1]` called a two-argument function with one
				# argument. The count form beside it has been right since
				# 26.46: two spellings, one of them asked (invariant 69).
				which = ("value"
				         if placement.varint is not None
				         or placement.radix is not None
				         else "word" if traverse.run_word(
					         self.resolved.layout.env.byte_enums,
					         placement) is not None
				         else "get")
				# The member's own tail (0050). This read renders a call
				# to an accessor whose arity moves with whether ITS
				# arithmetic reaches an argument, and the call was written
				# with the view alone -- so a discriminant placed after a
				# parameter gave `situ_frame_kind_get(view)` against a
				# definition taking `(view, arg_n)`, in every arm accessor
				# and every check that reads it.
				#
				# `_member_args` is `_member_tail`'s other half, so this
				# call and that definition ask one question and cannot
				# disagree.
				return leaf(
					f"{ident(self.prefix, struct.name, c_name(local), which)}"
					f"({held}{self._member_args(struct, placement)})",
					traverse.is_signed(placement))
			# A label of bytes is read as the word it is (26.1970).
			placement = traverse.run_word_placement(
				self.resolved.layout.env.byte_enums, placement) or placement
			# Its offset counts from a struct the message places, so the
			# read starts there, and answers zero where the frame stops
			# short, as any read at such an offset does (26.916).
			nest = behind_a_length(struct, local)
			if nest is not None:
				outer = c_name(local_name(struct, nest[0]))
				start = (f"{ident(self.prefix, struct.name, outer, 'offset')}"
				         f"({held}{self._member_args(struct, nest[0])})")
				assert placement.scalar is not None
				width = nest[1] + bytes_of_a_read(placement, placement.scalar)
				load  = self._load_expression(placement.scalar, placement,
				                              f"(situ_base({held}) + {start})")
				return leaf(f"(situ_remaining_u32({held}.limit, {start})"
				            f" >= {width}u ? {load} : 0)",
				            traverse.is_signed(placement))
			# A text number is digits, not bytes of an integer. Reading it
			# where it sits gave `situ_get_be32` over eight ASCII characters
			# -- a plausible number nobody wrote, which is the shape 26.32
			# rates worst. The value helper parses them.
			if placement.radix is not None:
				return leaf(
					f"{ident(self.prefix, struct.name, c_name(local), 'value')}"
					f"({held})",
					traverse.is_signed(placement))
			# A nested member has no accessor of this struct's own, and its
			# offset is a constant here, so it is read where it sits.
			assert placement.scalar is not None
			return leaf(self._load_expression(placement.scalar, placement,
			                                  f"situ_base({held})"),
			            traverse.is_signed(placement))

		return filled(wide_shifts(expand_calls(
			over_fields([*by_local, *consts, *lets, *(extra or {}), *signs], source,
			            sheltered(read, ("situ_leaf_u64(", "situ_leaf_i64("),
			                      signs)),
			c_spelling), "INT64_C({})", "((int64_t){})"), signs)

	def _record_prologue(self, base: str, placement: Placement,
			syms: list[str], extent: str) -> list[str]:
		"""The head of a record run's loop, shared with its index.

		The `while` run's equivalent is `_walk_prologue`; the difference is
		this one asks whether the terminator stands where an element would
		before measuring anything. Both are shared for the same reason: an
		index built by a second copy of the walk would eventually disagree
		with the walk about where an element starts.

		`open_end` where the frame may end the run -- `before`, or `| end`
		-- so an element in the frame's last bytes is walked: guarding the
		loop by the terminator's own room dropped one shorter than it.
		"""
		delims   = tuple(placement.delimiters)
		open_end = record_open(placement)
		lead     = traverse.element_lead(self.resolved.structs, placement)
		simple   = record_simple(delims, open_end)
		guard    = f"at + {len(delims[0])}u <= view.limit" if simple \
			else "at < view.limit"
		return traverse.capped_walk([
			f"\tuint32_t at = {base};",
			"\tuint32_t n  = 0u;",
			"",
			f"\twhile ({guard}) {{",
			"\t\tsitu_view_t element;",
			"\t\tuint32_t    size;",
			"",
			"\t\t/* The terminator only terminates where an element would",
			"\t\t * start. Inside one it is that element's own byte. */",
			*([f"\t\tif ({self._record_match(delims, syms, simple)}) {{",
			   "\t\t\tbreak;",
			   "\t\t}"] if not lead else [
			   "\t\t/* Past the element's lead (26.995): the whitespace before",
			   "\t\t * the terminator is the lead of an element that turned",
			   "\t\t * out to be the terminator, and the walk steps over it. */",
			   "\t\tstatic const uint8_t lead_set[] = {"
			   + ", ".join(f"0x{one:02X}u" for one in lead) + "};",
			   "\t\tconst uint32_t lead = situ_skip(situ_base(view) + at,"
			   f" situ_remaining_u32(view.limit, at), lead_set, {len(lead)}u);",
			   f"\t\tif ({self._record_match(delims, syms, simple, True)}) {{",
			   "\t\t\tat += lead;",
			   "\t\t\tbreak;",
			   "\t\t}"]),
			f"\t\tif (situ_view_sub(view, at, situ_remaining_u32(view.limit, at), &element)"
			" != SITU_OK) {",
			"\t\t\tbreak;",
			"\t\t}",
			f"\t\tsize = {extent};",
			"\t\tif (size == 0u || size > situ_remaining_u32(view.limit, at)) {",
			"\t\t\t/* A zero-extent element would walk here forever, and one",
			"\t\t\t * running past the limit was never in this frame. */",
			"\t\t\tbreak;",
			"\t\t}",
		], placement, "uint32_t at = ",
			"const uint32_t run_end = at + situ_min_u32(CAPu,"
			" situ_remaining_u32(view.limit, at));",
			"view.limit", "run_end")

	@staticmethod
	def _record_match(delims: tuple[bytes, ...], syms: list[str],
			simple: bool, past_lead: bool = False) -> str:
		"""Whether one of the terminators stands at `at`, or at `at + lead`
		where the caller has measured an element's lead (26.995)."""
		if past_lead:
			return " || ".join(
				f"(at + lead + {len(one)}u <= view.limit && situ_scan("
				f"situ_base(view) + at + lead, {len(one)}u, {sym},"
				f" {len(one)}u) == 0u)"
				for one, sym in zip(delims, syms))
		if simple:
			width = len(delims[0])
			return (f"situ_scan(situ_base(view) + at, {width}u, {syms[0]}, "
			        f"{width}u) == 0u")
		return "\n\t\t    || ".join(
			f"(at + {len(one)}u <= view.limit && situ_scan(situ_base(view)"
			f" + at, {len(one)}u, {sym}, {len(one)}u) == 0u)"
			for one, sym in zip(delims, syms))

	def _record_took(self, delims: tuple[bytes, ...], syms: list[str],
			consumed: bool, open_end: bool) -> list[str]:
		"""Step past the terminator the walk stopped at, where it is the run's.

		`before` leaves it to whatever comes next, and with several the one
		longest standing there is stepped over, as a byte scan takes it. Where
		the run ran out of buffer instead there is none.
		"""
		if not consumed:
			return []
		if record_simple(delims, open_end):
			# Where it stands, and not merely where there is room for it:
			# a walk stopped by a cut element added the terminator's width
			# anyway, so cbor's chunked string with no `0xff` measured two
			# where the walkers say one.
			width = len(delims[0])
			return [f"\tif (at + {width}u <= view.limit"
			        f" && {self._record_match(delims, syms, True)}) {{",
			        f"\t\tat = at + {width}u;",
			        "\t}"]
		# The longest standing there, as a byte scan takes it: `\r\n` and
		# `\r` both match at a CRLF, and the newline is the run's.
		ranked = sorted(zip(delims, syms), key=lambda pair: -len(pair[0]))
		lines: list[str] = []
		for index, (one, sym) in enumerate(ranked):
			test = self._record_match((one,), [sym], False)
			lines += [f"\t{'} else ' if index else ''}if ({test}) {{",
			          f"\t\tat = at + {len(one)}u;"]
		return [*lines, "\t}"]

	@staticmethod
	def _record_symbols(sym: str, delims: tuple[bytes, ...]) -> tuple[
			list[str], list[str]]:
		"""The terminators as static arrays: their names, and the lines."""
		names = [sym] + [f"{sym}_{index}" for index in range(1, len(delims))]
		lines = [f"static const uint8_t {name}[{len(one)}] = "
		         f"{{{', '.join(f'0x{byte:02X}u' for byte in one)}}};"
		         for name, one in zip(names, delims)]
		return names, lines

	def _record_run(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A run of records, ending where the terminator would be an element.

		Three functions, and a walk in each rather than one cached count: a
		view is a value and situ never allocates, so there is nowhere *here*
		to put a table of offsets. There is somewhere in the caller, which is
		what `--materialize` uses -- `max N` on the run bounds the array and
		the caller owns it. `indexed` is the construct for a caller who needs
		O(1), and the map says `access = Sequential` here so nobody reaches for
		this expecting it.

		Every walk is bounded twice over -- by the view's limit, and by
		refusing to advance on a zero-extent element. The second is not
		theoretical: a record whose members are all delimited and all empty
		occupies no bytes, and a walk that took it would not terminate on
		input somebody chose.
		"""
		assert placement.delimiters
		element = self.resolved.structs[placement.type_name]
		# A *fixed-size* element has no extent function -- its extent is its
		# size and every caller has that already -- and reading that absence
		# as "cannot measure" declined the whole run while the offset chain
		# went on naming its span. The same sentence 26.46 wrote about a
		# `while` run over a fixed element, in the other construct that walks
		# one: a fix stated for one construct is a fix owed to its family
		# (invariant 65).
		fixed = element.layout.is_fixed_size
		if not fixed and (not self._has_extent(element)
				or not has_computable_extent(self.resolved.structs, element)):
			return self._unwalkable_run(struct, placement)

		local  = c_name(self._local(struct, placement))
		delims = tuple(placement.delimiters)
		open_  = record_open(placement)
		base   = self._base_expression(struct, placement, gated=False)
		extent = (macro(self.prefix, element.name, "SIZE_FIXED") if fixed
		          else f"{ident(self.prefix, element.name, 'extent')}"
		               f"(element{self._child_args(struct, placement, index='n')})")

		sym   = ident(self.prefix, struct.name, local, "delim")
		count = ident(self.prefix, struct.name, local, "count")
		at    = ident(self.prefix, struct.name, local, "at")
		span  = ident(self.prefix, struct.name, local, "span")

		# The third run shape, and the third place this had to be said. A
		# record run of a recursive element carries the depth like the other
		# two -- and like the `while` run, it had never been compiled.
		deep   = not fixed and self._descends(struct, element.name)
		deeper = (f"{ident(self.prefix, element.name, 'extent')}"
		          "_at(element, depth + 1u"
		          f"{self._child_args(struct, placement, index='n')})")
		reach   = self._reaching_tail(struct, placement)
		reached = self._reaching_call(struct, placement)

		syms, tables = self._record_symbols(sym, delims)
		walk = self._record_prologue(base, placement, syms, extent)
		at_body = [
			"{",
			*walk,
			"\t\tif (n == index) {",
			"\t\t\treturn situ_view_sub(view, at, size, out);",
			"\t\t}",
			"\t\tat = at + size;",
			"\t\tn  = n + 1u;",
			"\t}",
			"\treturn SITU_ERR_BOUNDS;",
			"}",
		]
		from_ = self._record_prologue("start", placement, syms,
		                              deeper if deep else extent)
		spans = [
			f"static inline uint32_t {span}_from"
			+ (f"_at(situ_view_t view, uint32_t start, uint32_t depth{reach})"
			   if deep else f"(situ_view_t view, uint32_t start{reach})"),
			"{",
			*from_,
			"\t\tat = at + size;",
			"\t\tn  = n + 1u;",
			"\t}",
			"\t(void)n;",
			"",
			*(["\t/* The terminator belongs to this member, as a delimiter does.",
			   "\t * Where the run ran out of buffer instead there is none to",
			   "\t * count. */"] if placement.delimiter_consumed else
			  ["\t/* `before`: the terminator is the next member's. */"]),
			*traverse.capped_tests(
				self._record_took(delims, syms, placement.delimiter_consumed,
				                  open_), placement, "view.limit", "run_end"),
			"\treturn at - start;",
			"}",
		]

		ended = [
			"/* Whether the terminator stands where the walk ends: a frame that",
			" * runs out first was cut short, as for any delimited member. */",
			f"static inline int {ident(self.prefix, struct.name, local, 'ended')}"
			f"(situ_view_t view{reach})",
			"{",
			*[line.replace("break;", "return 1;", 1) if index == walk.index(
				"\t\t\tbreak;") else line.replace("break;", "return 0;")
			  for index, line in enumerate(walk)],
			"\t\tat = at + size;",
			"\t\tn  = n + 1u;",
			"\t}",
			"\t(void)n;",
			"\treturn 0;",
			"}",
			"",
		] if must_be_terminated(placement) else []

		return [
			f"/* `{placement.name}` is a run of `{element.name}`, ending where",
			f" * {' or '.join(render_delimiter(one) for one in delims)} stands in for one. Walked rather than",
			" * indexed: a view is a value and nothing here allocates, so there",
			" * is nowhere in this header to keep a table of offsets. Build with",
			" * `--materialize` and a `max` on the run for one the caller owns. */",
			*tables,
			"",
			*ended,
			f"static inline uint32_t {count}(situ_view_t view{reach})",
			"{",
			*walk,
			"\t\tat = at + size;",
			"\t\tn  = n + 1u;",
			"\t}",
			"\treturn n;",
			"}",
			"",
			f"static inline situ_err_t {at}(situ_view_t view, uint32_t index,"
			f" situ_view_t *out{reach})",
			*at_body,
			*self._cursor_of(ident(self.prefix, struct.name, local, "next"),
			                 reach, at_body),
			"",
			"/* The walk, from a base the caller already knows.",
			" *",
			" * Same bargain the delimited members make: everything that",
			" * accumulates offsets has `at` in hand, and the plain `_span`",
			" * re-resolves the base by rescanning every member before this",
			" * one. This was the last member kind without the helper. */",
			*spans,
			*self._marked_copy(struct, spans),
			*self._span_entries(span, base, deep, reach, reached),
		]

	def _unwalkable_run(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A run whose element has no extent this backend can compute.

		Said rather than skipped. The member is in the map with a size and an
		offset, and a header that simply lacked the accessor would leave a
		reader looking for a typo.
		"""
		return [
			f"/* No accessors for `{placement.name}`: one `{placement.type_name}`",
			" * has no extent this build can compute, so the run cannot be",
			" * walked and nothing after it can be placed. A `[remaining]`",
			" * member inside the element is the usual cause -- it consumes",
			" * whatever view it is given, so a second element has nowhere to",
			" * begin. */",
		]

	def _delimited(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Content, length, and where the member ends.

		Three functions rather than one, because a caller and the next member
		want different numbers. `_len` is the content, which is what a reader
		of the field wants. `_span` is content plus delimiter, which is what
		the following member's offset is computed from -- the delimiter belongs
		to this member's extent even though it is not part of its value, for
		the reason `nul_terminated` counts its capacity.

		`_terminated` is separate from both. A member whose delimiter is
		missing is truncated rather than empty, and a getter is not the place
		to decide what to do about that; `validate` is.
		"""
		assert placement.delimiters

		local  = c_name(self._local(struct, placement))
		delim  = placement.delimiter
		bytes_ = ", ".join(f"0x{byte:02X}u" for byte in delim)
		base   = self._base_expression(struct, placement, gated=False)
		# An argument can place this member, and every form below asks where
		# it starts.
		tail   = self._member_tail(struct, placement)
		args   = self._member_args(struct, placement)
		limit  = self._scan_limit(struct, placement, base)

		sym        = ident(self.prefix, struct.name, local, "delim")
		ptr        = ident(self.prefix, struct.name, local, "ptr")
		length     = ident(self.prefix, struct.name, local, "len")
		span       = ident(self.prefix, struct.name, local, "span")
		terminated = ident(self.prefix, struct.name, local, "terminated")

		raw = ident(self.prefix, struct.name, local, "raw_len")
		# Trimming separates the two questions a delimited member answers.
		# The *framing* is the scan: where the delimiter is, and therefore
		# where the next member starts. The *value* is what is left after the
		# whitespace at either end. Without `[trim]` they are the same number
		# and only one function is emitted for both.
		scan_len = raw if placement.trimmed else length

		many = len(placement.delimiters) > 1
		took = ident(self.prefix, struct.name, local, "took")
		consumed = placement.delimiter_consumed

		lines = [
			f"/* `{placement.name}` runs to the first "
			+ (self._delimiter_list(placement) if many
			   else render_delimiter(delim))
			+ ". Reaching anything after",
			" * it means this scan, which is why the map calls their offsets"
			" Scanned",
			" * rather than Dynamic: it is a search, and the delimiter may not"
			" be there. */",
		] + self._delimiter_table(placement, sym) + [
			"",
			"/* The scan, from a base the caller already knows.",
			" *",
			" * Everything that accumulates offsets -- the offset functions,",
			" * `_required`, the offset cache -- walks the members in order and",
			" * has `at` in hand. Calling the plain `_span` there re-resolves",
			" * the base by rescanning every member before it, so a loop over M",
			" * members costs M^2 scans while looking like one pass. Measured:",
			" * an eight-member record took three times *longer* through a",
			" * cache built that way than through the per-call offsets it was",
			" * meant to replace. */",
			f"static inline uint32_t {scan_len}_from(situ_view_t view,"
			" uint32_t at)",
			"{",
		] + ([
			"\tuint32_t took = 0u;",
			"",
			f"\treturn {self._scan_call(placement, 'situ_base(view) + at', self._scan_limit(struct, placement, 'at'), sym, 'took')};",
		] if many else [
			f"\treturn {self._scan_call(placement, 'situ_base(view) + at', self._scan_limit(struct, placement, 'at'), sym)};",
		]) + [
			"}",
			"",
		] + ([
			"/* How long the alternative that matched is. The span includes"
			" the",
			" * delimiter, and with several of them that length is a"
			" property of",
			" * the message rather than of the schema -- so it is read"
			" rather than",
			" * written as a constant. The span takes both from one scan"
			" (26.1232). */",
			f"static inline uint32_t {took}_from(situ_view_t view,"
			" uint32_t at)",
			"{",
			"\tuint32_t took = 0u;",
			"",
			f"\t(void){self._scan_call(placement, 'situ_base(view) + at', self._scan_limit(struct, placement, 'at'), sym, 'took')};",
			"\treturn took;",
			"}",
			"",
		] if many else []) + [
			f"static inline uint32_t {scan_len}(situ_view_t view{tail})",
			"{",
			f"\treturn {scan_len}_from(view, {base});",
			"}",
			"",
			f"static inline int {terminated}_from(situ_view_t view, uint32_t at)",
			"{",
			f"\treturn {scan_len}_from(view, at) < ({self._scan_limit(struct, placement, 'at')});",
			"}",
			"",
			f"static inline int {terminated}(situ_view_t view{tail})",
			"{",
			f"\treturn {terminated}_from(view, {base});",
			"}",
			"",
			# The tail every `_span_from` caller hands (`_length_expression`
			# asks `_reaching_call`), not the member's: in a marked struct
			# the member's is the order argument, and `required` called
			# ELF's interpreter path without it (26.1348).
			f"static inline uint32_t {span}_from(situ_view_t view, uint32_t at"
			f"{self._reaching_tail(struct, placement)})",
			"{",
			*self._argument_unused(struct,
			                       self._reaching_tail(struct, placement)),
			"\t/* The delimiter is this member's too, so the next member starts",
			"\t * after it. Where it is missing there is nothing to add: the",
			"\t * member ran to the end of the buffer, and claiming the extra",
			"\t * bytes would put the next one past the limit its own bounds",
			"\t * check trusts. */",
			# `before` adds nothing: the delimiter is a SEPARATOR and
			# belongs to neither side, so the member ends where the scan
			# stopped and the next one starts at the delimiter itself.
			# One scan for both halves (26.1232): the offset and how long
			# the delimiter there is come out of the same call, and asking
			# them apart scanned the member twice, three times with its
			# check -- half of an HTTP head's cost.
			(f"\treturn {scan_len}_from(view, at);" if not consumed else
			 "\tuint32_t took = 0u;\n"
			 "\tconst uint32_t end = "
			 + self._scan_call(placement, 'situ_base(view) + at',
			                   self._scan_limit(struct, placement, 'at'), sym, 'took')
			 + ";\n\n\treturn end + took;"
			 if many else
			 f"\tconst uint32_t end = {scan_len}_from(view, at);\n\n"
			 f"\treturn end + (end < ({self._scan_limit(struct, placement, 'at')})"
			 f" ? {len(delim)}u : 0u);"),
			"}",
			"",
			f"static inline uint32_t {span}"
			f"(situ_view_t view{self._reaching_tail(struct, placement)})",
			"{",
			f"\treturn {span}_from(view, {base}{self._reaching_call(struct, placement)});",
			"}",
			"",
		]

		if not placement.trimmed:
			lines.extend([
				f"static inline const uint8_t *{ptr}(situ_view_t view{tail})",
				"{",
				f"\treturn situ_base(view) + {base};",
				"}",
			])
			return lines

		# The set the schema states, passed rather than known: `[trim]` used
		# to remove HTTP's OWS wherever it appeared, so a format that calls
		# CR and LF whitespace kept them in the value. A table per member,
		# the way `_lead_scan` emits one, because the symbol is already
		# per-member and a shared one would need a file-level emission point
		# this function does not have.
		local = c_name(self._local(struct, placement))
		set_  = ident(self.prefix, struct.name, local, "trim_set")
		bytes_ = ", ".join(f"0x{byte:02X}u"
		                   for byte in placement.trim_set)
		count = len(placement.trim_set)

		lines.extend([
			"/* `[trim]`: the whitespace at either end is framing rather than",
			" * value, so the span above is unchanged -- those bytes are still",
			" * this member's -- and these two describe what is left.",
			" *",
			" * The set is this schema's `whitespace`, or space and tab where",
			" * it states none, which is what every schema written before that",
			" * directive meant. */",
			f"static const uint8_t {set_}[{count}] = {{{bytes_}}};",
			"",
			f"static inline const uint8_t *{ptr}(situ_view_t view{tail})",
			"{",
			f"\treturn situ_base(view) + {base} + situ_trim_start(situ_base(view) + {base},"
			f" {scan_len}(view{args}), {set_}, {count}u);",
			"}",
			"",
			f"static inline uint32_t {length}(situ_view_t view{tail})",
			"{",
			f"\treturn situ_trim_len(situ_base(view) + {base}, {scan_len}(view{args}),"
			f" {set_}, {count}u);",
			"}",
		])
		return lines

	def _fixed_text_number(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Digits in a field of declared width, padded (section 8.6.2).

		SMTP's reply code and HTTP's status are both this: exactly three
		digits, no delimiter, and the leading zero is required rather than
		tolerated. That last part is why this is `Canonical` where a delimited
		text number is not -- `007` is the only spelling of seven here, not a
		second one.

		The range is the field's, not the type's. `decimal u16 code[3]` holds
		0..999, and a check written against `u16` would accept a value the
		three bytes cannot represent.
		"""
		assert placement.radix is not None
		scalar = placement.scalar
		assert scalar is not None
		width  = placement.array_count or 0
		limit  = placement.radix_max or 0

		local = c_name(self._local(struct, placement))
		ctype = self._field_ctype(placement)
		# ALWAYS from the base, which this asked a proxy about (26.572). The
		# condition was `base.isdigit() or base.endswith("u")` -- a test for
		# "is this a constant" standing in for "is this an offset needing a
		# base", and `_base_expression` has three return paths, all three of
		# them byte counts and none a pointer. So the answer was always yes,
		# and the two shapes that are not constants returned a `uint32_t`
		# from a function declared `const uint8_t *`:
		#
		#     static inline const uint8_t *situ_m2_d_ptr(situ_view_t view)
		#     { return situ_m2_d_offset(view); }
		#
		# `-Wint-conversion`, which this project's own `-Werror` makes an
		# error, so situc emitted C its own build refuses.
		#
		# A DYNAMIC OFFSET IS THE ONLY SHAPE THAT REACHES IT from here, and
		# the first version of this comment said an empty `authenticated`
		# region did too. It cannot: that path wants `kind` in
		# `NOT_A_MEMBER`, which is `element` or `authenticated`, and this
		# function is only ever called for a `field` carrying a `radix`. The
		# other two paths are still worth removing the proxy from, because
		# the proxy was never answering the question either way.
		base  = f"situ_base(view) + {self._base_expression(struct, placement)}"

		# A WIDTH THE SCHEMA DECLARES IS NOT A WIDTH THE FRAME HAS (26.714).
		# This passed the declared width to `situ_parse_uint` with nothing
		# checking the bytes were there, so a text number at a DYNAMIC
		# offset read past the end -- ASan caught it as a one-byte
		# heap-buffer-overflow through `edges.situ`'s `text_driver_moved`,
		# and 45 of the 51 text reads in the corpus pass a declared width.
		#
		# `_fits` and not a check of its own, because the question is the
		# one every other accessor here already asks and its answer is
		# `None` for a constant offset: *a statically placed member is
		# inside the frame by the bounds check that acquired the view
		# (20.2)*. Guarding unconditionally was this fix's first version
		# and it put 39 always-reached branches into `cpio`'s header, whose
		# offsets are all constant -- stricter than the scalar getter
		# beside it, which reads `situ_base(view)[9u]` unchecked for the
		# same reason.
		#
		# Refused rather than clamped. `min(width, remaining)` would parse
		# the digits that ARE there and hand back a different number --
		# "1234" with two bytes left is 12, not an error -- and a length
		# field quietly reading 12 is worse than the over-read, because
		# nothing downstream can tell. `SITU_ERR_BOUNDS` rather than
		# `CONSTRAINT`: the digits are not wrong, they are absent.
		sized = placement.array_count is None
		reach = ""
		if sized:
			reach = self._length_expression(struct, placement) or "0u"
		at = self._base_expression(struct, placement)
		held_fits = (f"(({reach}) <= situ_remaining_u32(view.limit, {at}))"
		             if sized else self._fits(struct, placement, width))
		fits = ([f"\tif (!{held_fits}) {{", "\t\treturn SITU_ERR_BOUNDS;",
		         "\t}", ""] if held_fits is not None else [])
		digits = (f"{ident(self.prefix, struct.name, local, 'len')}(view)"
		          if sized else f"{width}u")

		return [
			# A count the message states is held to the frame, as no written
			# width has to be (26.924).
			*(["",
			   f"static inline uint32_t "
			   f"{ident(self.prefix, struct.name, local, 'len')}(situ_view_t view)",
			   "{",
			   f"\tconst uint32_t room = situ_remaining_u32(view.limit, {at});",
			   f"\tconst uint32_t held = {reach};",
			   "",
			   "\treturn held < room ? held : room;",
			   "}"] if sized else []),
			"",
			*([f"/* `{placement.name}`: one {scalar.name} in as many bytes as"
			   " the message says, its",
			   f" * {'high' if placement.radix == ast.BYTES else 'low'} byte"
			   " first. A value past the type is refused. */"]
			  if placement.is_bytes else [
				f"/* `{placement.name}`: {width} digits, padded, holding 0..{limit}.",
				" *",
				f" * The range is the field's rather than {scalar.name}'s: three"
				" bytes cannot",
				f" * hold what {scalar.name} can, and a check against the type"
				" would accept a",
				" * value the field cannot represent. */"] if not sized else [
				f"/* `{placement.name}`: a {scalar.name} in as many digits as"
				" the message says. */"]),
			f"static inline const uint8_t *"
			f"{ident(self.prefix, struct.name, local, 'ptr')}(situ_view_t view)",
			"{",
			f"\treturn {base};",
			"}",
			"",
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, local, 'get')}"
			f"(situ_view_t view, {ctype} *out)",
			"{",
			"\tuint64_t value;",
			"",
			*fits,
			f"\tif ({_uint_parser(placement)}({ident(self.prefix, struct.name, local, 'ptr')}"
			f"(view), {digits}, {placement.radix}u, {limit}u, &value) != 0) {{",
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}",
			f"\t*out = ({ctype})value;",
			"\treturn SITU_OK;",
			"}",
		]

	def _text_number(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A number written as digits, read through a getter that can fail.

		Out-parameter and an error code, not a return value. Every other
		scalar getter in this header returns the value, because every other
		conversion is total -- a byte swap has an answer for any bit pattern.
		A decimal parse does not, and a getter that returned 0 for `12x4`
		would be handing back a number nobody wrote.

		That difference is the whole of what `repr = TextConverted` means, and
		it shows up in the signature rather than in a comment.
		"""
		assert placement.radix is not None
		scalar = placement.scalar
		assert scalar is not None

		local  = c_name(self._local(struct, placement))
		ctype  = self._field_ctype(placement)
		length = ident(self.prefix, struct.name, local, "len")
		ptr    = ident(self.prefix, struct.name, local, "ptr")
		# `octal` was missing from this table, so a DELIMITED octal number
		# raised KeyError out of the generator: 26.756 tested the fixed
		# width alone, and this is the delimited getter (26.951).
		base   = {8: "octal", 10: "decimal",
		          16: "hexadecimal"}[placement.radix]
		limit  = placement.radix_max
		floor  = placement.radix_min

		# A signed text number takes the other parse: an optional leading
		# `-`, then digits, and never a `+` or a `-0`. It is delimited by
		# construction -- `wellformed` refuses the fixed-width form, because
		# a sign costs a byte and a fixed width cannot pay it -- so the
		# range is the type's rather than the digit count's.
		if placement.scaled:
			# The fallible read reports BOTH parts, for the reason
			# `_significand` and `_exponent` are two accessors: the value is
			# two numbers and there is no single one to put in an
			# out-parameter (0056).
			call = (f"\tif (situ_parse_scaled({ptr}(view), {length}(view), "
			        f"{self._int64_literal(floor)}, "
			        f"{self._int64_literal(limit)}, &value, &scale) != 0) {{")
			held = "\tint64_t value;\n\tint32_t scale;"
			said = (f"a significand outside {floor}..{limit}, and an exponent "
			        "that does not fit an int32")
		elif scalar.signed:
			call = (f"\tif ({_int_parser(placement)}({ptr}(view), {length}(view), "
			        f"{placement.radix}u, {self._int64_literal(floor)}, "
			        f"{self._int64_literal(limit)}{_signs(placement)}, &value)"
			        " != 0) {")
			held = "\tint64_t value;"
			said = f"outside {floor}..{limit}"
		else:
			call = (f"\tif ({_uint_parser(placement)}({ptr}(view), {length}(view), "
			        f"{placement.radix}u, {limit}u, &value) != 0) {{")
			held = "\tuint64_t value;"
			said = f"above {limit}"

		return [
			"",
			(f"/* `{placement.name}` is an exact decimal: the digits between"
			 if placement.scaled else
			 f"/* `{placement.name}` is a {base} number: the digits between the"),
			f" * start of the member and its delimiter, in the range of"
			f" {scalar.name}.",
			" *",
			# This sentence used to claim no OTHER scalar getter in the
			# header could fail, and `edges.h` carried it five times --
			# five getters each claiming to be the only one -- while
			# holding 23 getters that take an out-parameter and return an
			# error, a `[since]` member's and a varint's among them
			# (26.565). What is true is the contrast with a fixed-width
			# read, which is what the sentence was reaching for.
			#
			# The retired wording is deliberately NOT quoted here: a
			# comment carrying the same literal as an emitted line is how
			# two sabotages in this session landed on the comment and
			# established nothing.
			" * This one takes an out-parameter because the conversion can"
			" fail,",
			" * which reading a fixed-width field cannot. Empty digits, a"
			" byte",
			" * that is not one,",
			f" * and anything {said} are all SITU_ERR_CONSTRAINT. */",
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, local, 'get')}"
			+ (f"(situ_view_t view, {ctype} *out, int32_t *power)"
			   if placement.scaled else f"(situ_view_t view, {ctype} *out)"),
			"{",
			held,
			"",
			call,
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}",
			f"\t*out = ({ctype})value;",
			*(["\t*power = scale;"] if placement.scaled else []),
			"\treturn SITU_OK;",
			"}",
		]

	def _coded_delimited_note(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A region found by scanning and then decoded (section 13.6).

		Scan first, decode second, and the order is the protocol's rather than
		a convenience: SMTP's dot-stuffing protects its own terminator, so
		`CRLF . CRLF` is unambiguous in the encoded bytes and would not be in
		the decoded ones. A decoder that ran first would have to know where to
		stop, which is what the scan is for.
		"""
		local   = c_name(self._local(struct, placement))
		decoded = self._decode_accessor(struct, placement)

		# What follows decides what this says. The note read "there is no
		# accessor for the decoded bytes" whatever came after it, which was
		# true while the decode was emitted for `table` kernels alone and
		# became a contradiction sitting directly above one.
		about = ([" * The decoded bytes are below: the transform is derived"
		          " from the kernel,",
		          f" * so the length is {placement.codec}'s to report and not"
		          " this header's to",
		          " * guess."] if decoded else
		         [" * There is no accessor for the decoded bytes: the transform"
		          " is the",
		          f" * caller's to run, and its length is {placement.codec}'s"
		          " to report rather",
		          " * than this header's to guess."])

		return [
			"",
			f"/* `{placement.name}` is `{placement.codec}` output, and the"
			f" pointer above is",
			" * the encoded form.",
			" *",
			*about,
			" *",
			" * The scan runs on the encoded bytes, which is the order the"
			" format",
			" * specifies -- a stuffing code protects its own terminator, so"
			" the",
			" * sequence is unambiguous here and would not be after"
			" decoding. */",
			*decoded,
		]

	def _coded_calls(self, struct: ResolvedStruct,
			placement: Placement) -> tuple[str, str]:
		"""A coded region's `_len` and `_ptr`, as calls from a function
		holding `view`: each with the arguments its definition declares.

		A region whose interior a `parameter` sizes -- `deflated(packed =
		compressed)`, a ZIP entry's data -- reads that argument in `_len`.
		Its definition takes the tail its own text names, and these calls
		are derived from the same text, so the two cannot disagree; a
		function embedding the call declares the argument in turn by naming
		it. The calls said `(view)` alone, and such a schema compiled in no
		C compiler.
		"""
		local  = c_name(self._local(struct, placement))
		base   = self._base_expression(struct, placement)
		length = self._region_length(struct, placement) or ""
		return (f"{ident(self.prefix, struct.name, local, 'len')}(view"
		        f"{self._argument_args_in(struct, length, base)})",
		        f"{ident(self.prefix, struct.name, local, 'ptr')}(view"
		        f"{self._argument_args_in(struct, base)})")

	def _coded_region(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The encoded bytes of a coded region, and the decode beside them."""
		local = c_name(self._local(struct, placement))
		base  = self._base_expression(struct, placement)
		# A size the message states is the extent, `remaining` included:
		# a PNG zTXt's text runs to the end of its chunk (26.1503).
		stated = traverse.stated_region(placement) is not None
		if (placement.size_max_bits is None and not stated) \
				or placement.size_bits % BITS_PER_BYTE:
			return [
				f"/* No accessor for `{placement.name}`: its encoded extent is",
				f" * {placement.codec}'s to report and not a number this"
				" knows. */",
			]

		# The interior's extent through the codec's expansion, which is what
		# `traverse.region_extent` answers and what the offset of everything
		# after the region already used. This returned `size_bits`, the
		# region's *minimum* -- so a region whose interior the data sizes
		# reported zero bytes, with a pointer at the right place and no
		# refusal: `coded body(c) { u8 content[n]; }` is `n` bytes of wire and
		# every backend said it was empty (26.35). A fixed interior is
		# unaffected; its minimum is its extent.
		length = self._region_length(struct, placement)
		if length is None:
			return [
				f"/* No accessor for `{placement.name}`: its encoded extent is",
				f" * {placement.codec}'s to report and not a number this"
				" knows. */",
			]
		return [
			"",
			f"/* `{placement.name}` is `{placement.codec}` output, and these"
			" are the",
			" * bytes on the wire rather than the value. What they mean is"
			" behind",
			" * the transform (13.5), which is what `stage = TransformTime`"
			" says. */",
			f"static inline uint32_t "
			f"{ident(self.prefix, struct.name, local, 'len')}(situ_view_t view"
			f"{self._argument_tail_in(struct, length, base)})",
			"{",
			# A fixed interior renders to a constant, and an unused parameter
			# is an error under this project's own flags.
			# Clamped like every other length the message decides: the
			# interior is sized by fields an attacker fills in, and this
			# returns a length beside a pointer.
			f"\treturn situ_min_u32({length},",
			f"\t\tsitu_remaining_u32(view.limit, {base}));",
			"}",
			f"static inline const uint8_t *"
			f"{ident(self.prefix, struct.name, local, 'ptr')}(situ_view_t view"
			f"{self._argument_tail_in(struct, base)})",
			"{",
			f"\treturn situ_base(view) + {base};",
			"}",
			*self._decode_accessor(struct, placement),
		]

	def _decode_accessor(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Run the codec once, into a buffer the caller owns (13.5).

		The interior of a coded region is `stage = TransformTime`: the
		plaintext is not in the message, so unlike every other accessor here
		this one has somewhere to put the answer only if the caller says
		where. Nothing allocates (invariant 4), so the buffer and its capacity
		are parameters, and the bound the caller needs is a macro beside them.

		For a `table` or a `stuffing` kernel, which are the two whose derived
		decoder this build emits with a settled shape: `(in, count, out) ->
		count`. It was `table` alone, on the argument that the other families
		were described and not generated -- which stopped being true without
		this note noticing.

		What differs between them is what `count` measures, and that is not a
		guess: a `table` kernel is bit-oriented by construction, and a
		`stuffing` kernel declares `unit`, because HDLC counts bits where COBS
		scans bytes. Getting it wrong would pass a byte count to a bit loop and
		decode an eighth of the region.
		"""
		codec = self.codecs.get(placement.codec or "")
		if codec is None:
			return []

		# A tier-1 codec: the user supplies the implementation, and the
		# tier-1 ABI (13.2a) is what it is bound to. That shape is settled by
		# the contract rather than by a kernel, so the accessor can call it --
		# which it could not while the only settled shape was a derived
		# kernel's, so an `extern` codec's region handed back its bytes and
		# nothing else (26.35).
		symbol = decoder_symbol(self.schema, placement.codec or "", self.prefix)
		if symbol is not None:
			return self._extern_decode(struct, placement, codec, symbol)

		if codec.kernel is None:
			return []
		if not decodes_here(codec):
			return []		# the decoder's shape is the kernel's, and
					# only some of them are settled

		# `decode_ratio`, not `codec.ratio`: a length-preserving kernel
		# declares no ratio and its decoded size is the encoded one.
		ratio = decode_ratio(codec)
		if ratio is None or ratio[0] == 0:
			return []

		# A bit-oriented kernel counts bits; a byte or stream one counts
		# bytes. The region's span is bytes either way, so exactly one of
		# these two needs the conversion.
		bitwise = decode_counts_bits(codec)
		scale   = " * 8u" if bitwise else ""
		unscale = " / 8u" if bitwise else ""

		local   = c_name(self._local(struct, placement))
		# `_len` and not `_span`: the span includes the delimiter, and the
		# delimiter is not the codec's to transform. Decoding it as content
		# put SMTP's `CRLF . CRLF` through the unstuffer and handed back two
		# extra bytes -- which nothing caught while the accessor was emitted
		# for `table` kernels alone and no delimited region used one.
		span    = (f"{ident(self.prefix, struct.name, local, 'len')}(view)"
		           if placement.delimiters
		           else self._length_expression(struct, placement))
		decoded = macro(self.prefix, struct.name, local, "DECODED_MAX")
		bound   = decode_bound(codec, placement)

		# The macro is emitted only where `decode_bound` has a number, and
		# the sentence above it named the macro unconditionally -- so a
		# delimited region, whose encoded extent nothing bounds, told the
		# caller to size by an identifier no header defines. `example/slip`
		# and `example/smtp` are both that shape, and both said it.
		capacity = (f"`{decoded}`" if bound is not None else
		            f"`{span}`" if ratio == (1, 1) else
		            f"`{span}` scaled by {ratio[1]}/{ratio[0]}")

		# Three shapes, not two. A BOUNDED ratio now yields 1:1 from
		# `decode_ratio`, and calling that "preserves length" would be a new
		# false sentence where the old one had been the wrong arithmetic:
		# `slip` does not preserve length, it shrinks whenever the sender
		# stuffed anything, and the buffer is sized for the frame that did
		# not need to.
		if getattr(codec, "expansion", None) is ast.Expansion.RATIO_BOUNDED:
			shape = [f" * `{placement.codec}` stuffs bytes in, so decoding"
			         " takes them out and",
			         " * never puts more back. The decoded form is at most as"
			         " long as the",
			         " * bytes on the wire, and that is the buffer. */"]
		elif ratio == (1, 1):
			shape = [f" * `{placement.codec}` preserves length, so the"
			         " decoded form is exactly",
			         " * as long as the bytes on the wire -- the buffer is the"
			         " same size. */"]
		else:
			shape = [f" * `{placement.codec}` is {ratio[0]}:{ratio[1]}, so"
			         " the decoded form is that much",
			         " * smaller than the bytes on the wire. */"]

		out = [
			"",
			f"/* The decoded bytes of `{placement.name}`, into a buffer the"
			" caller owns.",
			" *",
			" * Its interior is `stage = TransformTime` (13.5): the plaintext"
			" is not",
			" * in the message, so this is the one accessor here that needs"
			" somewhere",
			" * to put its answer. Nothing allocates, so the buffer is the"
			" caller's",
			f" * and {capacity} is how large it has to be.",
			" *",
			*shape,
		]
		if bound is not None:
			out.append(f"#define {decoded} {bound}u")
		out.extend([
			f"extern uint32_t {ident(self.prefix, placement.codec or '', 'decode')}"
			f"(const uint8_t *in, uint32_t {'bits' if bitwise else 'len'},"
			f" uint8_t *out);",
			"",
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, local, 'decode')}"
			"(situ_view_t view, uint8_t *out, uint32_t cap, uint32_t *len)",
			"{",
			f"\tconst uint32_t encoded = {span};",
			f"\tconst uint32_t need    = encoded * {ratio[1]}u / {ratio[0]}u;",
			"",
			"\tif (cap < need) {",
			"\t\t/* Not room for what the codec will produce. Reported rather",
			"\t\t * than truncated: half a decode is not a shorter message. */",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			f"\t*len = {ident(self.prefix, placement.codec or '', 'decode')}("
			f"{ident(self.prefix, struct.name, local, 'ptr')}(view),",
			f"\t\tencoded{scale}, out){unscale};",
			"\treturn SITU_OK;",
			"}",
		])
		return out

	def _unplaceable_coverage(self, placement: Placement) -> list[str]:
		"""Why no scattered accessor exists when a covered offset is unknown.

		The span list is built before the codec is called, so every covered
		run has to have an address by then. A member whose offset the layout
		could not fix has none, and there is nothing honest to put in the
		array -- so this is refused rather than guessed at.
		"""
		covered = ", ".join(f"`{name}`" for name in placement.coded_covers)
		return [
			"",
			f"/* No transform accessor for `{placement.name}`: it covers"
			f" {covered},",
			" * and one of those does not sit at an offset this layout can"
			" fix.",
			" *",
			" * The scattered ABI (13.2b) is handed a list of spans, and a"
			" span is",
			" * an address and a length. An offset nobody can compute is not"
			" one. */",
		]

	def _scattered_transform(self, struct: ResolvedStruct, placement: Placement,
			symbol: str, runs: list[tuple[Placement, Placement]]) -> list[str]:
		"""A region whose transform covers spans outside it (13.2b, 14.1a).

		In place, and over a span list rather than one pointer. That is the
		whole reason the scattered form of the ABI exists: header protection
		masks bytes that are not adjacent, and gathering them into a buffer
		would copy exactly what a zero-copy accessor is for.

		No output buffer and no `_len`, because 14.1a admits only a
		length-preserving codec here -- in place is meaningful only where the
		answer is the same size as the question.

		Emitted for a contiguous coverage too, where the list is one span.
		The alternative was to send a contiguous clause through the ordinary
		ABI and a split one through this, which would mean a field inserted
		between two covered spans silently changed which symbol a schema
		demands. One clause, one contract, whatever the layout does.
		"""
		local  = c_name(self._local(struct, placement))
		length = f"{ident(self.prefix, struct.name, local, 'len')}(view)"
		names  = ", ".join(f"`{name}`" for name in placement.coded_covers)

		# 14.1b: whether a tag covers this transform's input or its output.
		# `before` means the tag covers the output, so applying the transform
		# leaves the tag stale and the accessor has to say so -- which is why
		# it takes the message. `after` means the tag was computed over the
		# untransformed bytes and is still correct, so it does not.
		order = next((attr.value.name for attr in placement.attrs
		              if attr.name == "tag_order"
		              and isinstance(attr.value, ast.NameRef)), None)
		tags  = sorted({tag for held in struct.layout.placements
		                if held is placement
		                or held.name in placement.coded_covers
		                for tag in held.covered_by})
		stales = order == "before" and bool(tags)
		params = ("situ_msg_t *msg, situ_view_t view" if stales
		          else "situ_view_t view")

		out = [
			"",
			f"/* Apply and remove `{placement.codec}` across `{placement.name}`"
			f" and {names}.",
			" *",
			" * In place, over the spans below (13.2b). The codec is handed"
			" every",
			" * run at once rather than one call per run, because a mask"
			" derived",
			" * per call is a different transform -- which is what a `covers`",
			" * clause is asking for and why it does not decompose.",
			" *",
			*(["	 * The message is mutated directly, and no tag covers"
			   " these bytes,",
			   "	 * so there is nothing to go stale. */"] if not tags else
			  ["	 * `tag_order = before`: the tag covers this transform's"
			   " *output*,",
			   f"	 * so applying it leaves {', '.join(tags)} stale. That is"
			   " why this",
			   "	 * takes the message -- call it, then recompute and"
			   " finalize. */"] if stales else
			  ["	 * `tag_order = after`: the tag covers this transform's"
			   " *input*, so",
			   "	 * it was computed over the untransformed bytes and stays"
			   " correct.",
			   f"	 * Compute and finalize {', '.join(tags)} first, then call"
			   " this. */"]),
			f"extern situ_err_t {symbol}_encode_spans(const situ_span_t *spans,",
			"		uint32_t count);",
			f"extern situ_err_t {symbol}_decode_spans(const situ_span_t *spans,",
			"		uint32_t count);",
		]

		for direction in ("encode", "decode"):
			out += [
				"",
				f"static inline situ_err_t "
				f"{ident(self.prefix, struct.name, local, direction, 'spans')}"
				f"({params})",
				"{",
				f"	situ_span_t spans[{len(runs)}];",
			]
			for index, (first, last) in enumerate(runs):
				assert first.offset_bits is not None
				assert last.offset_bits is not None
				lead = (last.offset_bits - first.offset_bits) // 8
				tail = (length if last is placement
				        else f"{last.size_bits // 8}u")
				size = f"{lead}u + {tail}" if lead else tail
				out += [
					f"	spans[{index}].base = situ_base(view)"
					f" + {first.offset_bits // 8}u;",
					f"	spans[{index}].len  = {size};",
				]
			if not stales:
				out += [
					f"	return {symbol}_{direction}_spans(spans, {len(runs)}u);",
					"}",
				]
				continue

			bits = " | ".join(self._tag_bit(struct, tag) for tag in tags)
			out += [
				f"	situ_err_t err = {symbol}_{direction}_spans(spans,"
				f" {len(runs)}u);",
				"	if (err != SITU_OK) {",
				"		return err;",
				"	}",
				# Only on success: a transform that refused the input has not
				# changed the bytes, so the tag is exactly as stale as it was.
				f"	situ_msg_mark_dirty(msg, {bits});",
				"	return SITU_OK;",
				"}",
			]

		return out

	def _extern_decode(self, struct: ResolvedStruct, placement: Placement,
			codec: ast.CodecDecl, symbol: str) -> list[str]:
		"""The decode of a tier-1 region, through the ABI its `impl` binds.

		Same bargain as the derived one: the plaintext is not in the message,
		nothing allocates, so the buffer and its capacity are the caller's and
		a macro says how large it has to be. What differs is only who wrote
		the function -- and that its error is its own to report, because a
		tier-1 codec may fail where a table lookup cannot.
		"""
		local = c_name(self._local(struct, placement))
		# `_len`, which clamps: the region's extent is its interior's, and the
		# interior is sized by fields the message chose. Handing the codec a
		# length past the frame is the one thing this accessor must not do.
		span, start = self._coded_calls(struct, placement)
		decoded = macro(self.prefix, struct.name, local, "DECODED_MAX")
		bound   = decode_bound(codec, placement)

		# A `covers` clause takes the scattered form of the ABI instead
		# (13.2b): in place, over a span list, whatever the layout does.
		if placement.coded_covers:
			runs = coded_spans(struct, placement)
			if runs is None:
				return self._unplaceable_coverage(placement)
			return self._scattered_transform(struct, placement, symbol, runs)

		out = [
			"",
			f"/* The decoded bytes of `{placement.name}`, into a buffer the"
			" caller owns.",
			" *",
			*([f" * `{symbol}_decode` is generated from `{placement.codec}`'s"
			   " kernel,",
			   " * by `gen-derived` (26.1532). */"]
			  if decodes_in_room(self.schema, placement.codec or "") else [
			f" * `{placement.codec}` is a tier-1 codec: `{symbol}_decode` is"
			" the",
			" * implementation this schema binds, and situ never learns what"
			" it does",
			" * (13.1). The ABI is 13.2a's, which is the one shape a caller"
			" and a",
			" * generated accessor can both assume. */"]),
		]
		# A region whose encoded size the message states (26.1498): the
		# decoded size is its interior's, which the caller's buffer must
		# hold, the decoder is handed exactly that as its capacity -- so an
		# output longer than the message says is the decoder's refusal, the
		# bomb -- and one shorter is this function's, the mismatch.
		rule = traverse.decoded_extent(struct, placement, codec,
		                               self.resolved.structs)
		most_stated = traverse.stated_maximum(placement,
		                                      self.resolved.layout.env)
		if traverse.stated_region(placement) is not None:
			unreadable = rule is None or any(
				not self._length_is_readable(struct, one)
				for one in rule.variable)
			if unreadable and most_stated is not None:
				# No field says how many bytes decoding must give -- a PNG
				# zTXt's text -- and `[max]` says how many it may: the
				# decoder is handed that much room, so more is its refusal,
				# the bomb; there is no mismatch to ask (26.1503).
				taken = self._argument_tail_in(struct, span, start)
				out.extend([
					f"#define {decoded} {most_stated}u",
					f"extern situ_err_t {symbol}_decode(const uint8_t *in,"
					" uint32_t in_len,",
					"		uint8_t *out, uint32_t out_cap, uint32_t *out_len);",
					"",
					f"static inline situ_err_t "
					f"{ident(self.prefix, struct.name, local, 'decode')}"
					"(situ_view_t view, uint8_t *out, uint32_t cap, uint32_t *len"
					f"{taken})",
					"{",
					f"\tif (cap < {decoded}) {{",
					"\t\treturn SITU_ERR_BOUNDS;",
					"\t}",
					"\tsitu_err_t err;",
					"",
					"\t/* As much room as `[max]` allows and no more: longer",
					"\t * output is the decoder's to refuse under 13.2a. */",
					f"\terr = {symbol}_decode({start}, {span}, out, {decoded}, len);",
					"\tif (err != SITU_OK) {",
					"\t\treturn err;",
					"\t}",
					*self._decoded_check(struct, placement),
					"}",
				])
				return out
			if unreadable or rule is None:
				return ["",
				        f"/* No decode for `{placement.name}`: its interior's"
				        " size is not one this",
				        " * can read before decoding, so neither the bound"
				        " nor the mismatch can be",
				        " * stated (26.1498). */"]
			want = " + ".join(
				[f"{rule.constant}u"]
				+ [f"({self._length_expression(struct, one, 'view')})"
				   for one in rule.variable])
			most = traverse.decoded_max(struct, placement)
			if most is not None:
				out.append(f"#define {decoded} {most}u")
			# The interior's size may read a `parameter`, as a ZIP entry's
			# does; then both functions take it, named by what they hold.
			measure = (f"{ident(self.prefix, struct.name, local, 'decoded_len')}"
			           f"(view{self._argument_args_in(struct, want)})")
			taken   = self._argument_tail_in(struct, want, span, start)
			out.extend([
				f"extern situ_err_t {symbol}_decode(const uint8_t *in,"
				" uint32_t in_len,",
				"		uint8_t *out, uint32_t out_cap, uint32_t *out_len);",
				"",
				f"/** How many bytes decoding `{placement.name}` must give: its"
				" interior's",
				" * own extent, from fields outside it (26.1498). */",
				f"static inline uint32_t "
				f"{ident(self.prefix, struct.name, local, 'decoded_len')}"
				f"(situ_view_t view{self._argument_tail_in(struct, want)})",
				"{",
				*([] if re.search(r"\bview\b", want) else ["\t(void)view;"]),
				f"\treturn situ_nonneg_u32((int64_t)({want}));",
				"}",
				"",
				f"static inline situ_err_t "
				f"{ident(self.prefix, struct.name, local, 'decode')}"
				"(situ_view_t view, uint8_t *out, uint32_t cap, uint32_t *len"
				f"{taken})",
				"{",
				f"\tconst uint32_t want = {measure};",
				"\tsitu_err_t     err;",
				"",
				"\tif (cap < want) {",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				"\t/* Exactly as much room as the message says: more output is",
				"\t * the decoder's to refuse, which 13.2a's ABI makes it. */",
				f"\terr = {symbol}_decode({start}, {span}, out, want, len);",
				"\tif (err != SITU_OK) {",
				"\t\treturn err;",
				"\t}",
				"\tif (*len != want) {",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
				*self._decoded_check(struct, placement),
				"}",
			])
			return out
		if bound is not None:
			out.append(f"#define {decoded} {bound}u")
		out.extend([
			f"extern situ_err_t {symbol}_decode(const uint8_t *in,"
			" uint32_t in_len,",
			"		uint8_t *out, uint32_t out_cap, uint32_t *out_len);",
			"",
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, local, 'decode')}"
			"(situ_view_t view, uint8_t *out, uint32_t cap, uint32_t *len"
			f"{self._argument_tail_in(struct, span, start)})",
			"{",
			f"	return {symbol}_decode({start},",
			f"		{span}, out, cap, len);",
			"}",
		])
		return out

	def _token_compare(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""How to ask whether a delimited value is a particular token.

		Emitted for every delimited byte run, not only the case-insensitive
		ones, because the question "is this field `Content-Length`" is the
		thing a caller of a text format actually asks -- and the answer depends
		on what the schema says about case. Leaving it to the caller means
		leaving them to decide, and the schema has already decided.

		`[case_insensitive]` folds ASCII case; without it this is a plain
		compare. Either way the length is checked first, so a prefix is not a
		match -- which `strncmp` against a literal would have made it.
		"""
		local  = c_name(self._local(struct, placement))
		ptr    = ident(self.prefix, struct.name, local, "ptr")
		length = ident(self.prefix, struct.name, local, "len")
		fold   = "situ_ascii_ci_eq" if placement.case_insensitive else "situ_bytes_eq"

		how = ("folding ASCII case, because the schema says this token is "
		       "case-insensitive" if placement.case_insensitive
		       else "byte for byte")

		return [
			"",
			f"/* Whether `{placement.name}` is a given token, compared {how}.",
			" *",
			" * The length is checked first, so a prefix is not a match --"
			" which is",
			" * what `strncmp` against a literal quietly makes it. */",
			f"static inline int {ident(self.prefix, struct.name, local, 'eq')}"
			"(situ_view_t view, const uint8_t *other, uint32_t other_len"
			f"{self._member_tail(struct, placement)})",
			"{",
			f"\treturn {fold}({ptr}(view{self._member_args(struct, placement)}),"
			f" {length}(view{self._member_args(struct, placement)}),"
			" other, other_len);",
			"}",
		]

	def _scan_limit(self, struct: ResolvedStruct, placement: Placement,
			base: str) -> str:
		"""How far the scan may run: to the cap, to the end of the variant
		whose arm this is, or to the end of the buffer (26.1900)."""
		room = self._framed(struct, placement, "view",
		                    f"situ_remaining_u32(view.limit, {base})")
		if placement.delimiter_cap is None:
			return room
		# The smaller of the two, not the cap alone: a cap larger than what is
		# left would read past the extent the one bounds check established.
		return f"situ_min_u32({placement.delimiter_cap}u, {room})"

	def _delimiter_list(self, placement: Placement) -> str:
		"""Every alternative, for a comment: ``"," `` or ``"]" `` or ...."""
		return " or ".join(render_delimiter(one)
		                   for one in placement.delimiters)

	def _delimiter_table(self, placement: Placement, sym: str) -> list[str]:
		"""The delimiter bytes `_scan_call` names, one or several."""
		def row(name: str, held: bytes) -> str:
			return (f"static const uint8_t {name}[{len(held)}] = {{"
			        + ", ".join(f"0x{byte:02X}u" for byte in held) + "};")

		if len(placement.delimiters) == 1:
			return [row(sym, placement.delimiter)]
		if byte_set(placement):
			# One byte each: the set itself, which `situ_scan_bytes` reads
			# (26.1230), and nothing for a table nobody would.
			return [row(sym, b"".join(one[:1] for one in placement.delimiters))]
		count = len(placement.delimiters)
		return [
			*(row(f"{sym}_{i}", one)
			  for i, one in enumerate(placement.delimiters)),
			f"static const uint8_t *const {sym}[{count}] = {{"
			+ ", ".join(f"{sym}_{i}" for i in range(count)) + "};",
			f"static const uint8_t {sym}_len[{count}] = {{"
			+ ", ".join(f"{len(one)}u" for one in placement.delimiters) + "};",
		]

	def _scan_call(self, placement: Placement, data: str, limit: str,
			sym: str, took: str | None = None) -> str:
		delim = placement.delimiter
		assert delim is not None

		quote  = (f"{placement.delimiter_quote}u"
		          if placement.delimiter_quote is not None else "SITU_NO_BYTE")
		escape = (f"{placement.delimiter_escape}u"
		          if placement.delimiter_escape is not None else "SITU_NO_BYTE")
		relaxed = (placement.delimiter_quote is not None
		           or placement.delimiter_escape is not None)

		if len(placement.delimiters) > 1:
			# `until "," | "]" | "}"`, and with an escaping form the fifth
			# scan: the quote's state carried past every alternative
			# (26.955), which is what a CSV field ending at a comma or a
			# line end needs.
			assert took is not None, "the caller has to name a `took`"
			if byte_set(placement):
				return (f"situ_scan_bytes({data}, {limit}, {sym}, "
				        f"{len(placement.delimiters)}u, &{took})")
			if relaxed:
				return (f"situ_scan_any_relaxed({data}, {limit}, {sym}, "
				        f"{sym}_len, {len(placement.delimiters)}u, {quote}, "
				        f"{escape}, &{took})")
			return (f"situ_scan_any({data}, {limit}, {sym}, {sym}_len, "
			        f"{len(placement.delimiters)}u, &{took})")

		if not relaxed:
			return f"situ_scan({data}, {limit}, {sym}, {len(delim)}u)"

		return (f"situ_scan_relaxed({data}, {limit}, {sym}, "
		        f"{len(delim)}u, {quote}, {escape})")

	def _offsets(self, struct: ResolvedStruct) -> list[str]:
		"""Every dynamic offset in this struct, resolved in one pass.

		The other half of what `access = Sequential` costs. A run makes
		reaching element N a walk of the N-1 before it; a *scan* makes
		reaching member N a rescan of the N-1 before it, and `_offset` does
		that on every call -- so reading three members of an HTTP request line
		scans the target twice.

		What that is worth depends on how many members there are, and this
		comment used to say `4ms against 77ms` for that request line. It is
		not: measured in all four backends, three members is inside the noise
		and eight is 3x (26.30). The 4ms was taken against a baseline that no
		longer exists -- `_span` rescanned from the start of the struct then,
		and fixing that took the per-call path with it.

		Same bargain as the run index and the same reason it is off by
		default: this is memory the caller did not ask for. Nothing here
		allocates; the struct has one word per dynamically-placed member and
		the schema decides how many that is.
		"""
		if not self.materialize:
			return []

		dynamic = [held for held in self._top_level(struct)
		           if held.offset_bits is None and held.located is None]
		if not dynamic:
			return []		# every offset is already a constant

		# The accumulation is `_offset_function`'s, run once for all of them
		# rather than once per member. Bailing where that one bails: a member
		# whose length is unknown stops the chain for everything after it.
		# A running constant, flushed where it belongs rather than summed up
		# front: a fixed member *after* a variable one is not part of the
		# offsets before it, and totalling them all first put every recorded
		# offset ahead of itself by the width of everything that followed.
		plan = offset_plan(struct, self._top_level(struct),
		                   lambda held: self._has_length(struct, held))
		if plan is None:
			return [
				"",
				f"/* No offset cache for `{struct.name}`: a member has no"
				" length this",
				" * can compute, so the offsets after it cannot be resolved in"
				" one",
				" * pass any more than one at a time. */",
			]

		steps: list[str] = []
		for step in plan:
			if step.kind == "record":
				assert step.placement is not None
				local = c_name(self._local(struct, step.placement))
				# A member may be called `struct` (26.1416).
				slot  = bare_name(self._local(struct, step.placement))
				if step.placement.skip:
					# The recorded offset is where the MEMBER starts, which
					# is past its lead -- `at` is where the whitespace does.
					# The advance below re-reads the lead as part of the
					# stride rather than consuming it here, so that `at`
					# stays the value every other term is measured from.
					lead = ident(self.prefix, struct.name, local, "lead_from")
					steps.append(f"\tout->{slot} = at + {lead}(view, at);")
				else:
					steps.append(f"\tout->{slot} = at;")
			elif step.placement is None:
				steps.append(f"\tat = at + {step.size}u;")
			else:
				steps.append("\tat = at + ("
					+ self._length_expression(struct, step.placement,
					                          running="at") + ");")

		kind    = ident(self.prefix, struct.name, "offsets_t")
		build   = ident(self.prefix, struct.name, "offsets")
		fields  = [f"\tuint32_t {bare_name(self._local(struct, held))};"
		           for held in dynamic]

		return [
			"",
			f"/* Where each dynamically-placed member of `{struct.name}`"
			" starts.",
			" *",
			" * `_offset` resolves one member by summing what precedes it, so"
			" it",
			" * rescans every delimited member ahead of the one asked for --"
			" on",
			" * every call. This is that sum, once, for all of them.",
			" *",
			" * The memory is the caller's: one word per member below. */",
			f"typedef struct {kind} {{",
			*fields,
			f"}} {kind};",
			"",
			# THE ARGUMENT TAIL, which this function did not take while
			# its steps rendered reads of one. `_argument_tail`'s own
			# docstring enumerates the functions still spelling
			# `situ_view_t view` alone and says neither has a schema in
			# this tree; the offset cache was missing from that list, and
			# it is the one that does -- `edges.situ`'s `negotiated`,
			# under `--materialize`, where the body says `arg_block` and
			# the signature declared nothing (26.701).
			f"static inline void {build}(situ_view_t view, {kind} *out"
			f"{self._argument_tail(struct)})",
			"{",
			"\tuint32_t at = 0u;",
			"",
			*self._argument_unused(struct, self._argument_tail(struct),
			                       *steps),
			*(["\t(void)view;"]
			  if not any("view" in one for one in steps) else []),
			*steps,
			"}",
		]

	def _offset_function(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Resolve a dynamic offset by summing what precedes it.

		Everything before the first variable-length member contributes a
		constant; each variable-length member contributes its own length, read
		from the field that drives it. That field always has a static offset,
		because a size expression may only name a field declared before it and
		everything before the first dynamic member is statically placed.
		"""
		local = c_name(self._local(struct, placement))
		walked = self._walked_index(struct, placement)
		if walked is not None and not placement.skip:
			name = ident(self.prefix, struct.name, "walked")
			return [f"static inline uint32_t "
			        f"{ident(self.prefix, struct.name, local, 'offset')}"
			        f"(situ_view_t view{self._argument_tail(struct)})",
			        "{",
			        f"\treturn {name}(view, {walked}u"
			        f"{self._argument_args(struct)});",
			        "}"]

		parts = preceding_parts(struct, placement)
		if parts is None:
			return self._unresolvable_offset(placement, placement)

		# In declaration order, not constants-first. `running` is handed to
		# each scan as the byte it starts at, so the accumulator has to *be*
		# that byte when the scan is emitted -- and pre-summing every constant
		# put the bytes that follow the variable part into the base as well.
		# A delimited member then scanned from four bytes past its own start,
		# and everything after it was placed on the wrong bytes while the
		# arithmetic total still looked right.
		#
		# It needed a trailing fixed member after a variable one to show,
		# which is a shape the composed space had no cell for until the
		# versioning axis appended one.
		walk  = self._walk(struct)
		noted = (parts_after(struct, walk[1], placement, parts)
		         if walk is not None else None)
		if noted is not None and noted[0] == 0 and not any(
				length is not None
				and self._from_noted(struct, 0, length) != length
				for length in (self._length_expression(struct, other,
				                                       running="offset")
				               for other in noted[1]
				               if not isinstance(other, int)
				               and self._alignment(struct, other) is None)):
			noted = None	# it reads no noted field, so walked nothing
		leading  = 0
		for part in parts if noted is None else ():
			if not isinstance(part, int):
				break
			leading += part

		constant = leading
		if noted is not None:
			parts = noted[1]
		terms: list[str | tuple[str, str]] = []
		seen     = 0

		for other in parts:
			if isinstance(other, int):
				seen += other
				if seen > leading:
					terms.append(str(other) + "u")
				continue
			unit = self._alignment(struct, other)
			if unit is not None:
				# A pad advances the sum to the next multiple, not by a
				# fixed length (0043). Marked so the emit loop below aligns
				# instead of adding.
				terms.append(("align", unit))
				continue
			if not self._has_length(struct, other):
				return self._unresolvable_offset(placement, other)
			# `running="offset"` -- the sum in hand, rather than letting
			# `_span` re-resolve the base by rescanning everything before
			# this member. Without it each term's base is computed from
			# scratch, so this function is not linear in the members before
			# it but in the work of resolving each of them; an eight-member
			# record measured 10.3 seconds where the same reads now take 0.3.
			terms.append(self._length_expression(struct, other,
			                                     running="offset"))

		# A lead member's chain gets its own name, and `_offset` is built on
		# top of it. Reaching the member means summing what precedes it and
		# THEN reading the whitespace, and those are two facts: the stride
		# helper needs the first alone, every accessor needs the second, and
		# a single function could only have answered one of them.
		leads = bool(placement.skip)
		outer = ident(self.prefix, struct.name, local, "offset")
		# `_start` for an index table too, whose `_offset` is entry N's.
		inner = ident(self.prefix, struct.name, local,
		              "start" if leads or placement.index_table is not None
		              else "offset")

		tail  = self._argument_tail(struct)
		lines = [
			f"static inline uint32_t {inner}(situ_view_t view{tail})",
			"{",
			f"\tuint32_t offset = {constant}u;",
		]
		if noted is not None:
			name = ident(self.prefix, struct.name, "walked")
			lines[-1:] = [f"\tconst uint32_t noted = {name}(view, {noted[0]}u"
			              f"{self._argument_args(struct)});",
			              "\tuint32_t offset = noted;", ""]
			terms = [term if isinstance(term, tuple)
			         else self._from_noted(struct, noted[0], term)
			         for term in terms]
		# Saturating, because a term is a length the message chose: `hdr.length
		# = 0xffff` put `example/packet`'s tag 65581 bytes into a 62-byte view
		# and the accessor handed that pointer back, which an address sanitizer
		# stopped three seconds into the first real fuzz run. A wide length
		# field is worse than out of range -- `offset + by` in `uint32_t` wraps
		# to an offset that is *inside* the frame and points at the wrong
		# bytes, which nothing downstream can detect. So every term stops at
		# the view, and `validate` reports the message as malformed (26.27).
		for term in terms:
			if isinstance(term, tuple):
				lines.append(f"\toffset = situ_align_up_u32(offset, {term[1]},"
				             " view.limit);")
			else:
				lines.append(f"\toffset = situ_advance_u32(offset, ({term}),"
				             " view.limit);")

		if not terms:
			lines.append("\t(void)view;")
		# The tail here is UNIFORM across a struct -- every offset function
		# takes every argument, so a caller has one shape to remember -- and
		# a uniform tail costs a `(void)` for whatever this particular
		# offset does not read. That companion was missing: a MEANING-ONLY
		# parameter, one whose value sizes nothing, reaches no term of any
		# offset, so `situ_frame_tail_offset(view, arg_mode)` took an
		# argument it never named and `-Werror=unused-parameter` refused the
		# header. Same half-applied rule as `required` had, one function
		# along, and invisible for the same reason: a `[stream]` parameter
		# that sizes a member IS a term, so the case the feature was built
		# for never showed it.
		#
		# `lines[1:]` and not `lines`: the signature is `lines[0]` and it
		# spells every argument by definition, so passing it as body text
		# makes every argument look used and the guard emits nothing. The
		# helper's own docstring warns about reading the wrong side of
		# this; the first version of this call made exactly that mistake.
		lines.extend(self._argument_unused(struct, tail, *lines[1:]))

		lines.extend(["", "\treturn offset;", "}"])

		if leads:
			lead = ident(self.prefix, struct.name, local, "lead_from")
			lines.extend([
				"",
				f"/* Past the whitespace, which is where `{placement.name}`",
				" * actually starts. Saturating like every other term: a lead",
				" * that runs to the end of the view leaves the member outside",
				" * it, and the accessors' own bounds check is what reports"
				" that. */",
				f"static inline uint32_t {outer}(situ_view_t view{tail})",
				"{",
				f"\tconst uint32_t start = "
				f"{inner}(view{self._argument_args(struct)});",
				"",
				f"\treturn situ_advance_u32(start, {lead}(view, start),"
				" view.limit);",
				"}",
			])
		return lines

	def _located_accessor(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A member the data positions, reached through the message.

		`situ_view_t` is `{ base, limit, generation }` and carries no message
		origin -- only `situ_msg_t` knows where offset zero is. So an accessor
		for a located member takes both, which is a different signature from
		every other accessor here and is the honest one: the offset is
		measured from the start of the message, and a view is a window part
		way into it.

		The alternative was a fourth word in every view, growing the core type
		by half for a construct few schemas use. Section 9.8.
		"""
		local  = c_name(self._local(struct, placement))
		offset, length = self._located_texts(struct, placement)
		wide   = self._over_fields(struct, placement.located or "", "view",
		                           bounded = True)
		if placement.located_from_self:
			wide = f"((int64_t)(situ_base(view) - msg->base) + ({wide}))"
		if length is None:
			return [
				f"/* No accessor for `{placement.name}`: it is placed by"
				f" `{placement.located_shown}`,",
				" * and how long it is is not something this can work out. */",
			]
		return self._located_accessor_body(struct, placement, local, offset,
		                                   wide, length)

	def _located_texts(self, struct: ResolvedStruct, placement: Placement
	                   ) -> tuple[str, str | None]:
		"""A located member's offset and length as `_view` renders them --
		which decide its arguments, so `check`'s call reads them here too:
		it handed the view alone, and an `at` over a parameter took one
		(26.1360)."""
		offset = self._over_fields(struct, placement.located or "", "view")
		if placement.located_from_self:
			# Counted from this struct's start: where the view begins in the
			# message (26.1600).
			offset = f"((uint32_t)(situ_base(view) - msg->base) + ({offset}))"
		# `x[n] at o [size = 4]` is its `n` bytes, not the four it may have:
		# the other languages and both walkers read so (26.1842).
		length = (str(placement.size_bits // BITS_PER_BYTE)
		          if placement.is_fixed_size and not data_sized(placement)
		          and placement.size_bits % BITS_PER_BYTE == 0
		          else self._length_expression(struct, placement)
		          if self._has_length(struct, placement) else None)
		# A STRUCT the data sizes is measured where the message places it:
		# its extent over the message from `at` on. The length above named
		# `<member>_extent(view)`, a frame-relative helper never emitted for
		# a located member, and the header did not compile (26.967). Past
		# the end, the length is one no message holds, so the check below
		# refuses it.
		# A run to the end, placed by `at`, reaches the end of the MESSAGE
		# from where it is placed -- Kaitai's `size-eos` at a `pos`, LUKS's
		# payload -- and the length above measured the frame from an offset
		# a located member does not have, naming a `_offset` never emitted
		# (26.1333).
		if isinstance(placement.length_ast, ast.Remaining):
			length = "msg->size - at"
		inner = self.resolved.structs.get(placement.type_name or "")
		if inner is not None and not placement.is_fixed_size:
			# A struct whose every instance is the same length has no
			# extent function to call -- a chain ending in a variant of
			# zero-length arms is one -- so its length is that constant.
			fixed  = (inner.layout.is_fixed_size
			          and inner.layout.size_bits % BITS_PER_BYTE == 0)
			length = (str(inner.layout.size_bits // BITS_PER_BYTE) if fixed
			          else None if not self._has_extent(inner) else
			          f"at > msg->size ? UINT32_MAX : "
			          f"{ident(self.prefix, inner.name, 'extent')}"
			          "((situ_view_t){msg->base + at, msg->size - at,"
			          " msg->generation, msg}"
			          f"{self._child_args(struct, placement)})")
		return offset, length

	def _located_accessor_body(self, struct: ResolvedStruct,
			placement: Placement, local: str, offset: str, wide: str,
			length: str) -> list[str]:

		# `at expr` is the other place an argument moves a member (0050), and
		# the one where it moves it without sizing anything: the offset is
		# the expression, so an `at` over an argument reaches this and
		# nothing else. Read off the rendered offset and length rather than
		# from the struct, because a located member at a constant offset
		# takes nothing.
		taken = self._argument_tail_in(struct, offset, length)

		reaches = [test for test in
		           (self._fits(struct, named, self._scalar_bytes(named.scalar))
		            for named in traverse.fields_placing(struct, placement)
		            if named.scalar is not None)
		           if test is not None]

		return [
			"",
			f"/* `{placement.name}` sits at `{placement.located_shown}` bytes from the",
			" * start of the *message*, not from this view. Both are taken:"
			" the view",
			" * reads the offset field, the message says where zero is.",
			" *",
			" * The offset is the message's, so nothing about this frame says"
			" it is",
			" * inside the buffer. That is checked here, on every call, rather"
			" than",
			" * once at the frame boundary -- which is what a message-relative",
			" * offset costs. */",
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, local, 'view')}"
			f"(const situ_msg_t *msg, situ_view_t view, situ_view_t *out"
			f"{taken})",
			"{",
			# REFUSE where the frame does not reach the field the offset
			# is computed from, rather than taking the zero its getter
			# hands back. Set by the copyright holder after
			# `Probe.LOCATED` found all four answering `ok=1 len=2
			# first=234` over a 22-byte frame that cannot reach
			# `located_tail.spot`: the unreadable field read as zero, so
			# the run was served from offset 0 -- two real bytes of the
			# message under a name whose offset nobody wrote, which is
			# the plausible number this repository rates worst (26.654).
			#
			# Only for a field at a DYNAMIC offset: `_fits` answers None
			# for a constant one, which the bounds check that acquired
			# the view already covers (20.2). bmp's `file.pixel_offset`
			# is that case and needs nothing; edges' `spot` sits after a
			# variable-length member and is the one that does.
			*(["\tif (!(" + " && ".join(reaches) + ")) {",
			   "\t\treturn SITU_ERR_BOUNDS;",
			   "\t}"] if reaches else []),
			# Wide, then narrowed: an offset built from fields can pass 32
			# bits -- openmlx4's MFA data sits at `high << 32 | low`, and in
			# 32 bits that shift was undefined and the result cut to the low
			# half, so the accessor served bytes from offset 0x18 for an
			# offset of 0x1_0000_0018 (26.1037). Every leaf held as a size
			# expression's is, and the sum refused past the message.
			f"\tconst int64_t  at_wide = (int64_t)({wide});",
			"\tif (at_wide < 0 || at_wide > (int64_t)msg->size) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"\tconst uint32_t at = (uint32_t)at_wide;",
			f"\tconst uint32_t n  = (uint32_t)({length});",
			"",
			*self._argument_unused(struct, taken, offset, length),
			# An `at` that reads nothing from the frame leaves the view
			# unused, and `-Wunused-parameter` under `-Werror` refuses that.
			# Two ways in: an `at` over an argument alone (0050), and the
			# older `u8 m at 2;` -- a constant offset with a fixed length,
			# which named neither the view nor anything in it and so has
			# never compiled. `situc build` reported success either way.
			#
			# The text is the whole condition. This was additionally guarded
			# on the struct taking an argument, which was the conservative
			# choice while the parameter work was in flight and is what left
			# the constant case broken: a schema with no parameter cannot
			# reach the argument branch, and its `at 2` still had an unused
			# view. Asking whether the rendered expressions mention the view
			# answers both, and cannot answer wrongly -- an expression that
			# uses the view necessarily spells it.
			*(["\t(void)view;"]
			  if "view" not in f"{offset}{length}" else []),
			*([f"\tif (n < {floor}u) {{",
			   "\t\treturn SITU_ERR_BOUNDS;",
			   "\t}"] if (floor := traverse.located_floor(
			       self.resolved.structs, placement)) else []),
			"\tif (n > msg->size || at > msg->size - n) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"\tout->base       = msg->base + at;",
			"\tout->limit      = n;",
			"\tout->generation = msg->generation;",
			# The message it is a view OF, as `situ_view_at`'s is: a struct
			# placed here may place a member of its own by `at`, and its
			# `check` reaches that member through this (26.967).
			"\tout->owner      = msg;",
			"\treturn SITU_OK;",
			"}",
			*self._located_value(struct, placement, taken),
		]

	def _located_value(self, struct: ResolvedStruct, placement: Placement,
			taken: str) -> list[str]:
		"""`<name>_value`: the number a placed scalar holds (26.959).

		Read through `<name>_view`, so the message-relative bounds check is
		that function's alone; an argument the offset takes is handed on
		(26.1852).
		"""
		if not located_value(placement):
			return []
		scalar = placement.scalar
		assert scalar is not None
		local = c_name(self._local(struct, placement))
		ctype = self._field_ctype(placement)
		load  = self._load_expression(scalar, placement, "held.base", 0)
		given = self._argument_args_in(
			struct, *(text or "" for text
			          in self._located_texts(struct, placement))) if taken else ""
		return [
			"",
			f"/* `{placement.name}`'s value, read where `"
			f"{ident(self.prefix, struct.name, local, 'view')}` says it is. */",
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, local, 'value')}"
			f"(const situ_msg_t *msg, situ_view_t view, {ctype} *out{taken})",
			"{",
			"\tsitu_view_t      held;",
			f"\tconst situ_err_t err = "
			f"{ident(self.prefix, struct.name, local, 'view')}"
			f"(msg, view, &held{given});",
			"",
			"\tif (err != SITU_OK) {",
			"\t\treturn err;",
			"\t}",
			f"\t*out = ({ctype}){load};",
			"\treturn SITU_OK;",
			"}",
		]

	def _offset_blocker(self, struct: ResolvedStruct,
			placement: Placement) -> Placement | None:
		"""The earlier member whose extent is unknown, if there is one.

		Over the members this one is *placed after*, which for a member inside
		an arm or a sealed region is not the struct's own list: the other arm
		of a variant does not precede it -- it is the alternative to it -- and
		walking the struct made an arm nobody can measure block the arm beside
		it. `traverse` decides that order once, for the same reason the offset
		sum reads it (26.50).
		"""
		for other in walk_order(struct, placement):
			if other.path == placement.path:
				return None
			if other.is_fixed_size:
				continue
			# A struct of no fixed size under a gate, which `preceding_parts`
			# also stops at: nothing measures one through it (26.1454).
			if a_struct_behind_the_gate(other) \
					or a_variant_chosen_inside(struct, other):
				return other
			if not self._has_length(struct, other):
				return other
		return None

	def _unresolvable_offset(self, placement: Placement,
			blocker: Placement) -> list[str]:
		"""No offset function, and the reason, where it will be looked for.

		A region whose codec expands by a bounded ratio or without bound has no
		length until it is decoded, so nothing after it has an offset either.
		Emitting arithmetic that ignored that would put every later accessor on
		the wrong bytes, which is the one failure mode worse than a missing
		accessor.

		A counted run of variable-length elements is the other reason, and
		this said the codec sentence about it: `e recs[c]` has no codec, and a
		note naming one for a struct is a diagnostic that is simply false.

		THE BARE MEMBER NAME, AND NOT THE PATH, WHICH WAS TRIED AND
		WITHDRAWN (26.571). The path reads better and
		`test_the_backends_refuse_the_same_members` can only see a path, so
		this note is invisible to the comparison that exists to catch a
		member one backend declines and another emits. It is still the bare
		name, because "No accessor for" is written at six sites here and the
		other five name the bare member: changing two of them put one phrase
		in two shapes, broke the test that pins this note's wording, and --
		the part that decided it -- turned a NEGATIVE assertion elsewhere
		into one that passes whatever happens, since it looks for a spelling
		nothing would emit any more.

		So the detector's blind spot is a finding about the detector and is
		recorded as such. Moving all six is its own change, and it is not
		free: the `parameter` one fires in the corpus.
		"""
		if self._is_counted_run(blocker):
			return [
				f"/* No accessor for `{placement.name}`: it starts after "
				f"`{blocker.name}`, a run",
				f" * of `{blocker.type_name}`, whose length is the sum of its"
				" elements' extents.",
				" * The count says how many there are and each one says how"
				" long it is,",
				" * so the run is walked rather than measured -- and this"
				" backend emits",
				" * no walk that returns the total.",
				" *",
				" * A fixed-size element gives the run a stride, and a"
				" delimiter or a",
				" * `while` condition gives it a span function. */",
			]

		# A struct of no fixed size under a gate (26.1454): it reached the
		# codec sentence below with its own type for the codec's name.
		if a_struct_behind_the_gate(blocker):
			return [
				f"/* No accessor for `{placement.name}`: it starts after "
				f"`{blocker.name}`, a",
				f" * `{blocker.type_name}` of no fixed size inside a sealed"
				" region, and no",
				" * backend measures a struct through the gate. A fixed-size"
				" struct, or",
				" * a length field before it, keeps what follows"
				" addressable. */",
			]

		# A LENGTH ONLY THE DECODER CAN PRODUCE, which is not a length
		# (26.570) -- and the blocker is then a MEMBER inside a region
		# rather than the region itself. `Placement.codec` is stamped on
		# everything a region contains, so the sentence below named that
		# codec as though the member were one: `sealed_self_sized.body.n`
		# is a varint and C told the reader "codec `edge_varint` has no
		# closed-form expansion". The same false-diagnostic class the
		# counted-run branch above exists to avoid (26.689).
		if length_is_transform_output(blocker):
			return [
				f"/* No accessor for `{placement.name}`: it starts after "
				f"`{blocker.name}`, whose",
				" * length is in its own bytes -- and from outside the"
				f" region those bytes",
				f" * are `{blocker.codec}`'s output, so the number read out of"
				" them is not",
				" * a length of anything (26.440).",
				" *",
				" * A fixed-width field states its length in the schema,"
				" where this",
				" * view can see it. */",
			]

		# A length named by a field the region holds too, which the plain
		# view an offset is worked out on cannot read: the codec sentence
		# below spoke of "codec `u8`" (26.1833).
		if blocker.codec is not None and blocker.kind in ("field", "variant"):
			return [
				f"/* No accessor for `{placement.name}`: it starts after "
				f"`{blocker.name}`, whose",
				" * length is read from inside the region, and an offset here"
				" is worked",
				" * out on the view outside it. What `inside()` gives reads"
				" both. */",
			]

		# A VARIANT NO ARM CHAIN CAN MEASURE, which reached the codec
		# sentence with `blocker.type_name` the literal word "variant", so
		# the note read "codec `variant` has no closed-form expansion".
		# A run of records in an arm did it until each was walked (26.1877);
		# one whose records say no length of their own still does (26.689).
		if blocker.kind == "variant":
			return [
				f"/* No accessor for `{placement.name}`: it starts after the"
				f" variant",
				f" * `{blocker.name}`, and one of its arms has no length this"
				" can compute,",
				" * so how far the variant reaches depends on an arm that"
				" cannot be",
				" * measured.",
				" *",
				" * An arm holding a nested struct is measured by that"
				" struct's own",
				" * extent, and a run of structs by walking it. */",
			]

		# A REGION WHOSE CODEC IS CLOSED FORM, blocked by its interior: a
		# length read from a field inside it, or a walk over it, which from
		# the plain view is the codec's output (26.440). The sentence below said the codec has
		# no closed-form expansion and that a `length_preserving` one would
		# help -- of a codec declared `length_preserving` (26.758).
		if blocker.kind in ("coded", "sealed") and expansion_is_closed_form(
				self.codecs.get(blocker.type_name or "")):
			return [
				f"/* No accessor for `{placement.name}`: it starts after "
				f"`{blocker.name}`, whose",
				" * length is read from its own interior -- and from outside"
				" the region",
				f" * those bytes are `{blocker.type_name}`'s output, so what"
				" is read there",
				" * is not a length of anything (26.440).",
				" *",
				" * A length field before the region keeps the members after"
				" it addressable. */",
			]

		return [
			f"/* No accessor for `{placement.name}`: it starts after "
			f"`{blocker.name}`, whose",
			f" * codec `{blocker.type_name}` has no closed-form expansion, so how many",
			" * bytes it occupies is not known until it has been decoded.",
			" *",
			" * A `length_preserving` codec, or one with a fixed or exact-ratio",
			" * expansion, keeps the members after it addressable. */",
		]

	def _least_run_check(self, struct: ResolvedStruct, placement: Placement,
			element: ResolvedStruct) -> list[str]:
		"""A run of elements nobody can step over, held to what is known: as
		many as the count declares, each of its minimum. `validate` took two
		declared elements over an empty frame for well formed (26.1382)."""
		least = element.layout.size_bytes
		local = local_name(struct, placement)
		if not least or "." in local or arm_of(struct, placement) is not None:
			return []
		room = ("situ_remaining_u32(view.limit,"
		        f" {self._base_expression(struct, placement)})")
		if placement.sized_by == "remaining":
			test = f"{room} != 0u && {room} < {least}u"
		else:
			count = (f"{placement.array_count}u"
			         if placement.array_count is not None else
			         ident(self.prefix, struct.name, c_name(local), "count")
			         + f"(view{self._member_args(struct, placement)})")
			test = f"{room} / {least}u < {count}"
		return [
			f"\t/* {placement.path}: no `{element.name}` can be measured, and"
			" each is",
			f"\t * {least} bytes at least (26.1382). */",
			f"\tif ({test}) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
		]

	def _run_fits_call(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`check`'s call to a counted run's `_fits` predicate, or nothing.

		Emitted for the same shape `_run_fits` defines, so the definition
		and the call cannot drift apart: a counted run of elements with a
		computable extent. The predicate was emitted for `pieces.two` and
		never called, because a LITERAL count declares no length of its own
		and reaches none of `_fits_check`'s branches -- found by the walker
		disagreeing rather than by reading, which is the third enumeration
		this entry has cost (26.676).
		"""
		element = self.resolved.structs.get(placement.type_name or "")
		if (element is None or not self._is_counted_run(placement)
				or steps_over(self.resolved.structs, placement, element)
				and self._element_extent_call(element) is None):
			return []
		if not steps_over(self.resolved.structs, placement, element):
			return self._least_run_check(struct, placement, element)
		# `_is_counted_run` admits a `[remaining]` run, and this asks no
		# further: the definition walks one to the end of the frame
		# (26.736). It used to decline it as having no count to fall short
		# of, and that guard was dead here for a while -- C's
		# `_count_expression` answers a string where the other three
		# answer None -- so C alone checked mqtt's two runs and the four
		# disagreed about check numbering. Both halves dropping the guard
		# in all four at once is what keeps the numbering agreed.

		name = ident(self.prefix, struct.name,
		             local_name(struct, placement), "fits")
		return [
			f"\t/* {placement.path}: every element the count declares is in"
			" the",
			"\t * frame. No span check can see this -- a span is how far the"
			" run",
			"\t * REACHED, and a walk that gave up early reaches less"
			" (26.676). */",
			f"\tif (!{name}(view"
			f"{self._reaching_call(struct, placement)})) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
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
		if placement.varint is None or is_varint_run(placement):
			return []
		width = ident(self.prefix, struct.name, c_name(self._local(struct, placement)), "len") + "(view)"
		return [
			f"\t/* {placement.path}: a varint whose bytes run out before it",
			"\t * ends is not one (26.778). */",
			f"\tif ({width} == 0u) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			*self._varint_spelled(struct, placement),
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
		instead (26.689): the walk that measures such a run stops at a record
		the frame cuts, and so never says that one is.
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
		base   = self._base_expression(struct, placement)
		if length is None:
			return self._arm_caps(struct, placement, base, None) \
				+ self._arms_fit(struct, placement, base)
		# One of a size the schema writes is in the frame as any fixed member
		# is; its arms are asked whether they are inside it (26.1900).
		return ([] if fixed and placement.offset_bits is not None else [
			f"\t/* {placement.path}: the arm the discriminant selects has to",
			"\t * fit the frame (26.777). */",
			f"\tif (situ_remaining_u32(view.limit, {base}) < ({length})) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
		]) + self._arm_strides(struct, placement, length) \
		  + self._arm_caps(struct, placement, base, length) \
		  + self._sized_arm_runs(struct, placement, base, length)

	def _arm_present(self, struct: ResolvedStruct, placement: Placement,
			arm: Arm, over: str = "view") -> str:
		"""The test that this arm is the one the message holds, for a check
		over the arm: the discriminant selects it, and the message's version
		carries it.

		Spelled at each of five sites until 26.1790, and none of them asked
		the version: an arm a message predates is absent (26.424), so a
		check on its bytes judged what the sender never wrote.
		"""
		disc   = self._disc(struct, placement, over)
		others = [one.value for one, _ in arm_members(struct, placement)
		          if one.value is not None]
		if arm.value is not None:
			when = _is(disc, arm.value)
		elif others:
			when = " && ".join(_is_not(disc, value)
			                   for value in others)
		else:
			when = "1"
		for held, member in arm_members(struct, placement):
			if held is arm and member is not None and member.since \
					and member.version_field:
				reads = self._over_fields(struct, member.version_field, over)
				newer = f"{reads} >= {member.since}u"
				when  = newer if when == "1" else f"({when}) && {newer}"
		return when

	def _sized_arm_runs(self, struct: ResolvedStruct, placement: Placement,
			base: str, length: str) -> list[str]:
		"""A run of records an arm of a sized variant holds, walked to the
		end the variant states before any of its elements is validated.

		`_arms_fit` walks such a run where the variant states no size; a
		stated one framed only the elements (26.1040), so the run's own
		questions came after them or not at all. A record cut by the
		variant's end was BOUNDS only once every record before it had
		validated, where the walkers and every other run ask the frame first
		(26.789, 26.790), and a run a terminator or a `while` ends was never
		asked whether it ended: C passed `until ";"` with no `;` in the arm,
		C++, Rust and Python called it BOUNDS, and both walkers CONSTRAINT,
		as for the same run anywhere else (26.1683). The walk is
		`_arms_fit`'s, with the variant's end for the frame's.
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
				f"\t/* {member.path}: the run as the arm's frame ends it,"
				" before its",
				"\t * elements (26.1683). */",
				f"\tif ({when}) {{",
				f"\t\tconst uint32_t arm_end = situ_advance_u32({base},"
				f" {length}, view.limit);",
				"",
				*[re.sub(r"\bview\.limit\b", "arm_end", line)
				  for line in walk],
				"\t}",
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
		         else f"situ_remaining_u32(view.limit, {base})")
		lines: list[str] = []
		for arm, member, most in found:
			when = self._arm_present(struct, placement, arm)
			lines.extend([
				f"\t/* {member.path}: its declared cap, {member.remaining_cap}"
				" elements (26.1803). */",
				f"\tif (({when}) && ({room}) > {most}u) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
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
				f"\t/* {placement.path}: the arm is whole {stride}-byte elements */",
				f"\tif (({when}) && ({length}) % {stride}u != 0u) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
			])
		for arm, member, fixed in windows:
			when = self._arm_present(struct, placement, arm)
			needs = (str(fixed) if fixed is not None
			         else self._raw_length_expression(struct, member))
			lines.extend([
				f"\t/* {member.path}: the arm is inside the size the variant"
				" states */",
				f"\tif (({when}) && ({length}) < ({needs})) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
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
		return self._arms_fit(struct, placement,
		                      self._base_expression(struct, placement),
		                      tails=True)

	def _arms_fit(self, struct: ResolvedStruct, placement: Placement,
			base: str, tails: bool = False) -> list[str]:
		"""Each arm held to the frame on its own, where no one length can be.

		An arm holding a counted run of records has no closed-form length,
		so `_variant_length` declines the whole variant and `check` said
		nothing about any arm: a record declaring more bytes than the
		message holds validated clean in C, C++ and Rust while both walkers
		refused it (26.689). The run is walked here as `_run_fits` walks a
		top-level one, and every arm that does have a length gets
		`_variant_fits`'s test under its own discriminant value.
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
					f"\t/* {member.path}: every record the count declares is"
					" in the",
					"\t * frame. No accessor walks a run in an arm, so this"
					" does (26.689). */",
					f"\tif ({when}) {{",
					*self._own_cursor(walk),
					"\t}",
				])
				continue
			walk = self._arm_ended_walk(struct, member, base, tail)
			if walk is not None:
				lines.extend([
					f"\t/* {member.path}: what follows the variant is in the",
					"\t * frame, after the run as far as it reaches (26.785). */",
					f"\tif ({when}) {{",
					*self._own_cursor(walk),
					"\t}",
				])
				continue
			if member.is_fixed_size and member.size_bits == 0:
				continue		# nothing to fit
			if member.is_fixed_size:
				length = f"{member.size_bits // BITS_PER_BYTE}u"
			elif self._has_length(struct, member):
				length = self._length_expression(struct, member)
			else:
				continue
			lines.extend([
				f"\t/* {member.path}: the arm the discriminant selects has to",
				"\t * fit the frame (26.777, 26.689). */",
				f"\tif (({when}) && situ_remaining_u32(view.limit, {base})"
				f" < ({length}){f' + {tail}u' if tail else ''}) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
			])
		return lines

	@staticmethod
	def _own_cursor(walk: list[str]) -> list[str]:
		"""A walk whose cursor is `run_at`: the one-pass check copies such a
		block into a walk whose own cursor is `at`, and -Wshadow said so in a
		consumer's build (26.1238). Code lines only; the walks spell it `at`
		for their other callers."""
		return [line if line.lstrip().startswith(("/*", "*"))
		        else re.sub(r"\bat\b", "run_at", line) for line in walk]

	def _arm_run_walk(self, struct: ResolvedStruct, member: Placement,
			base: str, tail: int = 0) -> list[str] | None:
		"""The walk over a counted run of records in an arm, or None.

		The shape `_run_fits` walks at the top level: a counted run of an
		element with an extent.
		A recursive element spends the depth as the top-level `_run_fits_at`
		does from `check`'s zero: each element is measured at depth one, and
		a `[depth]` cap answers zero, which ends the walk (26.786).

		A `[remaining]` run walks to the end of the frame instead of to a
		count, as `_run_fits` does (26.736). Nothing follows one (26.782),
		so it has no tail to hold.
		"""
		element = self.resolved.structs.get(member.type_name or "")
		if (element is None or not self._is_counted_run(member)
				or member.delimiters
				or member.repeat_while is not None
				or element.layout.is_fixed_size
				or self._element_extent_call(element) is None):
			return None
		to_end = member.sized_by == "remaining"
		cap    = traverse.cap_count(self.resolved.structs, member)
		size   = (f"{ident(self.prefix, element.name, 'extent')}"
		          f"_at(element, 1u{self._child_args(struct, member, index='n')})"
		          if self._descends(struct, element.name)
		          else self._element_extent_call(
		                  element, self._child_args(struct, member, index="n")))
		each   = traverse.hands_its_index(member)
		more, none = self._steps(member)
		return [
			*([f"\t\tuint32_t at = {base};",
			   *([] if cap is None and not each else ["\t\tuint32_t n  = 0u;"]),
			   "",
			   "\t\twhile (at < view.limit) {"] if to_end else
			  [f"\t\tconst uint32_t total = "
			   f"{self._count_expression(struct, member)};",
			   f"\t\tuint32_t at = {base};",
			   "\t\tuint32_t n  = 0u;",
			   "",
			   "\t\twhile (n < total) {"]),
			"\t\t\tsitu_view_t element;",
			"\t\t\tuint32_t    size;",
			"",
			# The declared cap: bytes left behind N elements (26.1802).
			*([] if cap is None else [
				f"\t\t\tif (n == {cap}u) {{",
				"\t\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t\t}",
			]),
			("\t\t\tif (at >= view.limit" if more == "at < view.limit"
			 else f"\t\t\tif (!({more})") + " || situ_view_sub(view, at,"
			" situ_remaining_u32(view.limit, at), &element) != SITU_OK) {",
			"\t\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t\t}",
			f"\t\t\tsize = {size};",
			f"\t\t\tif ({none}) {{",
			("\t\t\t\treturn SITU_ERR_BOUNDS;"
			 if cap is not None or none != "size == 0u" or never_empty(self.resolved.structs, member)
			 else "\t\t\t\tbreak;"),
			"\t\t\t}",
			"\t\t\tif (size > situ_remaining_u32(view.limit, at)) {",
			"\t\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t\t}",
			"\t\t\tat = at + size;",
			*([] if to_end and cap is None and not each
			  else ["\t\t\tn  = n + 1u;"]),
			"\t\t}",
			*([] if not tail else [
				f"\t\tif (situ_remaining_u32(view.limit, at) < {tail}u) {{",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
			]),
		]

	def _arm_ended_walk(self, struct: ResolvedStruct, member: Placement,
			base: str, tail: int, spans: bool = False) -> list[str] | None:
		"""The tail after an arm's `while` or delimited run of records.

		Such a run has no length any backend computes for an arm, so the
		members after the variant were held to the frame by nothing --
		while both walkers measured the run and refused a message whose
		tail the frame cuts short (26.785). The walk is the run's own
		`_span_from`, which an arm does not emit: an element the frame does
		not hold ends the run rather than refusing it (26.680, and netlink's
		reason in `walk._while_walk`), so the tail is all there is to hold.

		`spans` is the walk with nothing asked behind it, for `_arm_spans`.
		"""
		element = self.resolved.structs.get(member.type_name or "")
		# With no tail the walk is asked for the terminator alone (26.926).
		ended = not tail and not spans
		if ((ended and not asks_its_end(member))
				or element is None
				or not is_struct_run(self.resolved.structs, member)
				or (member.repeat_while is None and not member.delimiters)
				or not spans and self._recursive(element.name)):
			return None
		extent = self._element_extent_call(
			element, self._child_args(struct, member, index="n"))
		if extent is None:
			return None
		if member.repeat_while is not None:
			cap  = ("" if member.repeat_cap is None
			        else f" && n < {member.repeat_cap}u")
			cond = self._element_condition(element, member, struct)
			body = [
				*(["\tint found = 0;"] if ended else []),
				*self._walk_prologue(base, cap, extent),
				"\t\tat = at + size;",
				"\t\tn  = n + 1u;",
				f"\t\tif (!({cond})) {{",
				*(["\t\t\tfound = 1;"] if ended else []),
				"\t\t\tbreak;",
				"\t\t}",
				"\t}",
				# `| end`: reaching the frame's end ended it too (26.927).
				*([("\tif (!found"
				    + ("" if member.repeat_cap is None
				       else f" && n < {member.repeat_cap}u")
				    + (" && at < view.limit" if member.repeat_or_end else "")
				    + ") {"),
				   "\t\treturn SITU_ERR_CONSTRAINT;",
				   "\t}"] if ended else []),
			]
		else:
			delims = tuple(member.delimiters)
			open_  = record_open(member)
			syms, tables = self._record_symbols("terminator", delims)
			prologue = self._record_prologue(base, member, syms, extent)
			body = [
				*[f"\t{line}" for line in tables],
				*(["\tint found = 0;"] if ended else []),
				*[line.replace("break;", "found = 1;\n\t\t\tbreak;", 1)
				  if ended and index == prologue.index("\t\t\tbreak;") else line
				  for index, line in enumerate(prologue)],
				"\t\tat = at + size;",
				"\t\tn  = n + 1u;",
				"\t}",
				*(["\tif (!found) {",
				   "\t\treturn SITU_ERR_CONSTRAINT;",
				   "\t}"] if ended else
				  traverse.capped_tests(
					  self._record_took(delims, syms, member.delimiter_consumed,
					                    open_), member, "view.limit", "run_end")),
			]
		body.append("\t(void)n;")
		if tail:
			body.extend([
				f"\tif (situ_remaining_u32(view.limit, at) < {tail}u) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
			])
		return [f"\t{line}" if line else line for line in body]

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
		base   = self._base_expression(struct, placement)
		if length is None or base is None:
			return []
		path = placement.path
		return [
			f"\t/* {path}: the extent its codec gives the interior has to fit",
			"\t * the frame. The accessor clamps; this is where a region that",
			"\t * does not fit is called malformed (26.776). */",
			f"\tif (situ_remaining_u32(view.limit, {base}) < ({length})) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
		]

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
		if self._gate_type(struct, placement):
			return []
		local = c_name(self._local(struct, placement))
		ctype = "int64_t" if placement.varint_signed else "uint64_t"
		run   = is_varint_run(placement)
		count = f"{ident(self.prefix, struct.name, local, 'count')}(view)"
		read  = (f"{ident(self.prefix, struct.name, local, 'at')}(view,"
		         f" {count} - 1u, &spelled)" if run else
		         f"{ident(self.prefix, struct.name, local, 'get')}(view,"
		         " &spelled)")
		return [
			f"\t/* {placement.path}: `{placement.varint}` is `minimal`, so a"
			" longer",
			"\t * spelling of the value is refused (26.1572). */",
			"\t{",
			f"\t\t{ctype} spelled = 0;",
			"",
			(f"\t\tif ({count} != 0u && {read} == SITU_ERR_CONSTRAINT) {{"
			 if run else f"\t\tif ({read} == SITU_ERR_CONSTRAINT) {{"),
			"\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t}",
			"\t}",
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
		lines: list[str] = []
		cap = traverse.cap_bytes(self.resolved.structs, placement)
		if cap is not None:
			lines.extend([
				f"\t/* {placement.path}: its declared cap (26.1822). */",
				f"\tif ({room} > {cap}u) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
			])
		stride = remaining_stride(self.resolved.structs, placement)
		if stride is not None:
			lines.extend([
				f"\t/* {placement.path}: whole {stride}-byte elements (26.1822). */",
				f"\tif ({room} % {stride}u != 0u) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
			])
		return lines

	def _fits_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A length the message declares must fit the frame it is in.

		Nothing checked this, so `u8 opts[hdr.length]` with a `u16` length in a
		32-byte frame was a message that parsed clean and handed out a pointer
		to 65535 bytes. The accessor clamps, which is what keeps a caller who
		skips validation memory-safe; this is what tells a caller who does not
		skip it that the message is malformed rather than short.

		The two are different answers and both are needed. Clamping alone
		silently turns a lie into a truncation.
		"""
		if "." in placement.path[len(struct.name) + 1:]:
			return self._opened_run_fits(struct, placement)
		placed = traverse.placed_pin(placement)
		if placed is not None:
			return self._within_pin(
				placement, self._raw_length_expression(struct, placement),
				placed)

		# A run placed by `at` is where the message puts it, and `[remaining]`
		# there is to the message's end, which this view does not know
		# (26.1829).
		if placement.located is not None \
				and placement.sized_by == "remaining":
			return []

		# Whether every element a counted run declares is inside the frame,
		# computed FIRST and prepended to whatever the branches below
		# decide. A literal count reaches none of them -- `pieces.two` is
		# `piece two[2]`, which declares no length of its own and is not
		# fixed-size, so it got no check at all: the predicate was emitted
		# and never called, while the walker asked and refused. The
		# disagreement is what found it, and agreement over one layout is
		# the invariant six descriptions exist to keep (26.676).
		run_fits = self._run_fits_call(struct, placement)

		# A `[remaining] max N` run's own length against its cap, which the
		# struct-level `view.limit > SITU_X_SIZE_MAX` guard bounds only when
		# nothing variable precedes the run. `u8 n; u8 d[n]; u8 t[remaining]
		# max 2` has a maximum of 258, so a six-byte frame is accepted and
		# `t` is four bytes against a cap of two -- reported by
		# bbq-predictor and recorded as 26.681.
		#
		# 0059 is explicit that a cap REFUSES a longer frame rather than
		# truncating: "such a cap restates a bound the enclosing format
		# guarantees, so a message exceeding it is malformed". The
		# struct-level guard was read as discharging that, and it does for a
		# run at a static offset, where the two numbers coincide.
		run_cap = traverse.cap_bytes(self.resolved.structs, placement)
		if run_cap is not None:
			at = self._base_expression(struct, placement)
			run_fits = run_fits + [
				f"\t/* {placement.path}: its declared cap. The struct's own",
				"\t * maximum bounds this run only where nothing variable",
				"\t * precedes it (26.681, decision 0059). */",
				f"\tif (situ_remaining_u32(view.limit, {at})"
				f" > {run_cap}u) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
			]
		run_fits = run_fits + self._remaining_divides(
			placement, self._base_expression(struct, placement))
		run_fits = run_fits + self._varints_reach_the_end(
			struct, placement, self._base_expression(struct, placement))

		# The other half of the same sentence, one step further on. A member
		# *placed* after a variable-length region has an offset that is a sum
		# of lengths the message chose, so "does the frame contain it" is a
		# question the acquiring bounds check did not answer for it either.
		# `example/packet`'s tag is sixteen fixed bytes and was 65 kilobytes
		# past a 62-byte view.
		run_fits = run_fits + self._region_fits(struct, placement)
		run_fits = run_fits + self._variant_fits(struct, placement)
		run_fits = run_fits + self._arm_run_elements(struct, placement)
		run_fits = run_fits + self._arm_tails(struct, placement)
		run_fits = run_fits + self._varint_whole(struct, placement)

		# A run of varints the schema counts, whose last the struct's
		# minimum does not cover (26.1679).
		if varints_the_schema_counts(placement):
			least = ident(self.prefix, struct.name,
			              c_name(self._local(struct, placement)), "span_min")
			run_fits = run_fits + [
				f"\t/* {placement.path}: every varint the schema counts is in",
				"\t * the frame, the last not cut short (26.1679). */",
				"\tif (situ_remaining_u32(view.limit,"
				f" {self._base_expression(struct, placement)}) < {least}(view)) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				*self._varint_spelled(struct, placement),
			]

		if not declares_its_own_length(placement):
			extent = self._fixed_extent(placement)
			if extent is None or placement.offset_bits is not None:
				return run_fits
			# Nor a variant some versions have nothing in: `_variant_fits`
			# asked the version already (26.1790).
			if has_a_versioned_arm(struct, placement):
				return run_fits
			# Not a region holding `[since]` members, whose size is the
			# newest version's: it refused every whole older message. Its
			# members are checked one by one, the versioned ones inside
			# their version guard, which is all the other three ask (26.771).
			if versioned_region(struct, placement) is not None:
				return run_fits
			# And only where the offset exists. `validate` called the offset
			# function of a member the emitter had just declined to place, so
			# a schema with a counted run of variable elements produced a
			# header that names a function nothing defines -- the same
			# mistake the accessor block above documents, one function along.
			if self._offset_blocker(struct, placement) is not None:
				return run_fits
			# A LOCATED member is the third way into that same fault, and it
			# is not about a blocker: `at off` has no `_offset` function by
			# design, because its offset is the MESSAGE's rather than this
			# view's. `_base_expression` renders one anyway, so
			# `u8 marker at off;` produced a `check` naming
			# `situ_frame_marker_offset(view)` and a header that would not
			# compile -- from a `situc build` that reported success.
			#
			# And the check could not be written here even with the function
			# in hand. `situ_in_bounds(view, ...)` asks whether the FRAME
			# contains the member, and a located member's offset is not
			# measured from the frame; `check` takes a view and no message,
			# so the question it would need to ask is not expressible in its
			# signature. Its accessor asks it instead, on every call, which
			# is what `offset = DataPlaced` in the map costs.
			if placement.located is not None:
				return run_fits + [
					f"\t/* {placement.path}: located at `{placement.located_shown}`"
					" from the start of",
					"\t * the MESSAGE, so whether the frame contains it is not"
					" a question",
					"\t * this view can answer -- and `check` has no message."
					" Its own",
					"\t * accessor bounds-checks against the message on every"
					" call. */",
				]
			return run_fits + [
				f"\t/* {placement.path}: its offset is a sum of lengths the"
				" message",
				"\t * chose, so the frame is not known to contain it. The"
				" accessor",
				"\t * answers safely; this is where the message is called"
				" malformed. */",
				f"\tif (!situ_in_bounds(view,"
				f" {self._base_expression(struct, placement)}, {extent}u)) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
			]

		# The same fault as the block above, on the branch that DOES declare
		# its own length. `_raw_length_expression` names `<member>_span`
		# for a counted run, and that function is emitted only where the
		# element has an extent this backend can compute -- so a run of a
		# struct whose variant ends in a bare `opaque` default produced
		# `check` calling a function nothing defines. The accessor path has
		# declined this shape since it learned to; the check did not ask
		# (26.471).
		element = self.resolved.structs.get(placement.type_name or "")
		if (element is not None and self._is_counted_run(placement)
				and not steps_over(self.resolved.structs, placement, element)):
			return run_fits + [
				f"\t/* {placement.path}: no extent this backend can compute,",
				f"\t * one `{placement.type_name}` being as long as the view it",
				"\t * was handed. The accessor is declined above; there is no",
				"\t * length here to hold against the frame either. */",
			]

		declared = self._raw_length_expression(struct, placement)
		base     = self._base_expression(struct, placement)
		pinned   = pinned_bytes(placement)
		# All of a pinned member's room has to be there, not only as much of
		# it as the message fills: behind a member the data sizes nothing
		# else asked, and the next one began past the frame (26.1417).
		room = declared if pinned is None else f"{pinned}u"
		lines = [
			f"\t/* {placement.path}: the length the message declares has to fit",
			"\t * the frame it is in. The accessor clamps; this is where a",
			"\t * message that does not fit is called malformed. */",
			f"\tif (situ_remaining_u32(view.limit, {base}) < ({room})) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
		]
		lines += self._varint_run_fits(struct, placement, base)


		# And against the pin, which the frame check does not cover: it
		# compares with what is left in the *view*, and anything after this
		# member makes that larger than the member itself (0039).
		return run_fits + lines + self._within_pin(placement, declared, pinned)

	def _within_pin(self, placement: Placement, declared: str,
			pinned: int | None) -> list[str]:
		"""A length the message declares is within its `[size = N]` (0039)."""
		if pinned is None:
			return []
		return [
			f"\t/* {placement.path}: and within the {pinned} bytes"
			" `[size]` pins it to,",
			"\t * which is a smaller bound than the frame and the one the"
			" schema",
			"\t * actually promised. */",
			f"\tif (({declared}) > {pinned}u) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
		]

	def _remaining_divides(self, placement: Placement,
			base: str) -> list[str]:
		"""`check`'s test that a `[remaining]` run is whole elements.

		The count divides what the frame leaves and drops the remainder, so
		`u16 v[remaining]` over three bytes was one element with a byte
		nobody read, and `check` passed it (26.736).
		"""
		stride = remaining_stride(self.resolved.structs, placement)
		if stride is None:
			return []
		return [
			f"\t/* {placement.path}: and what the frame leaves is whole"
			f" {stride}-byte",
			"\t * elements, which the count's division cannot see"
			" (26.736). */",
			f"\tif (situ_remaining_u32(view.limit, {base}) % {stride}u != 0u)"
			" {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
		]

	def _varints_reach_the_end(self, struct: ResolvedStruct,
			placement: Placement, base: str) -> list[str]:
		"""`check`'s test that a `[remaining]` run of varints is whole.

		Its count stops where the frame does, so `_span_min` is `_span` and
		`_varint_run_fits`' test cannot fail. What can be wrong is the
		frame's last element, cut short: then the walk stops before the
		limit, and the bytes after it are a varint nobody can read (26.742).
		"""
		if not walks_to_the_frame_end(placement):
			return []
		local = c_name(self._local(struct, placement))
		span  = ident(self.prefix, struct.name, local, "span")
		count = ident(self.prefix, struct.name, local, "count")
		cap   = traverse.cap_count(self.resolved.structs, placement)
		return [
			f"\t/* {placement.path}: and the frame is whole varints, the"
			" last",
			"\t * not cut short (26.742). */",
			f"\tif (situ_remaining_u32(view.limit, {base}) != {span}(view))"
			" {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			*([] if cap is None else [
				f"\t/* {placement.path}: and no more than its declared cap"
				" (26.1802). */",
				f"\tif ({count}(view) > {cap}u) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
			]),
			*self._varint_spelled(struct, placement),
		]

	def _varint_run_fits(self, struct: ResolvedStruct, placement: Placement,
			base: str) -> list[str]:
		"""`check`'s test that every varint a run declares is in the frame.

		The comparison before it holds the frame against `_span`, which is
		how far the walk REACHED -- and the walk stops at the limit, so it
		can never reach past it and the comparison can never fail. `{ 3,
		0x01, 0x01 }` against `u8 n; uvar v[n];` validated OK with two of
		three elements present, in all four backends (26.735). That is
		26.676 again: a run of records learned it and got `_fits`, and the
		varint run, written seven entries later, did not.

		`_span_min` is the question already answered: it is the span where
		the walk completed and more than the frame holds where it did not,
		so holding the frame against it refuses exactly the short run.
		"""
		if not is_varint_run(placement) or walks_to_the_frame_end(placement):
			return []
		local = c_name(self._local(struct, placement))
		least = ident(self.prefix, struct.name, local, "span_min")
		return [
			f"\t/* {placement.path}: and every element the count declares is",
			"\t * in the frame, which the comparison above cannot see -- the",
			"\t * span is how far the walk REACHED (26.735). */",
			f"\tif (situ_remaining_u32(view.limit, {base}) < {least}(view)) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			*self._varint_spelled(struct, placement),
		]

	def _fixed_extent(self, placement: Placement) -> int | None:
		"""How many bytes this member occupies, where that is a constant.

		A scalar's container, a counted array's run, a fixed-size nested
		struct. None for anything the data sizes, which the branch above
		already covers.
		"""
		if not placement.is_fixed_size:
			return None
		if placement.size_bits % BITS_PER_BYTE:
			return None		# a bit-packed field's container is placed, not it
		return placement.size_bits // BITS_PER_BYTE or None

	def _discriminant_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`default: error` -- the discriminant must select an arm.

		Section 14.5 says an unrecognised discriminant is rejected on parse,
		and until now nothing rejected it. `SITU_ERR_VERSION` has meant
		"unknown version or variant discriminant" since the runtime header was
		written and was returned by nothing.
		"""
		if classify_check(struct, placement, self.structs) \
				is not Check.DISCRIMINANT:
			return []

		if placement.discriminant is None:
			return []
		found = traverse.discriminant_refused(
			placement, self._disc(struct, placement, "view"), " && ", " || ",
			traverse.case_label)
		if found is None:
			return []
		test, said = found
		return [
			f"\t/* {placement.path}: {said} */",
			f"\tif ({test}) {{",
			"\t\treturn SITU_ERR_VERSION;",
			"\t}",
		]

	def _alignment(self, struct: ResolvedStruct,
			other: Placement) -> str | None:
		"""What `other` aligns the running offset to, where it does."""
		pad = pad_alignment(other)
		if pad is not None:
			return f"{pad}u"
		arms = arm_alignments(struct, other)
		if arms is None or other.discriminant is None:
			return None
		held  = self._disc(struct, other, "view")
		chain = "1u"
		for arm, unit in reversed(arms):
			# An arm that answers what the chain already does adds a branch
			# whose two values agree -- cppcheck's duplicateValueTernary,
			# hundreds of times over a corpus -- and nothing else.
			if arm.value is not None and f"{unit}u" == chain:
				continue
			chain = (f"{unit}u" if arm.value is None
			         else f"({_is(held, arm.value)} ? {unit}u : {chain})")
		return chain

	def _variant_length(self, struct: ResolvedStruct, placement: Placement,
			held: str = "view", depth: str | None = None,
			running: str | None = None,
			leaf_bounded: bool = True,
			measured: bool = True,
			cursor: str | None = None) -> str | None:
		"""How many bytes the selected arm occupies, as one expression.

		A ternary chain rather than a `switch`, because callers want this
		inside a sum -- the extent of the struct around it, or the offset of
		whatever follows. C has no statement-expression that is not an
		extension, and a helper function per variant would need the same
		chain inside it anyway.

		An unmatched discriminant yields zero. That is not a claim that such a
		message is empty; it is the value the walk already refuses to advance
		by, so `default: error` arrives as the run stopping rather than as a
		length nobody can justify.

		An arm that is a run of records is as long as a walk over it says
		(`_arm_spans`). `measured` false is `validate` asking of the arms
		themselves: it holds such a run to the frame record by record, since
		the walk stops where one is cut and says how far it got (26.1877).
		`cursor` is where a sum in progress has the variant, which that walk
		always takes: finding it for itself, each such variant would measure
		every one ahead of it twice over.
		"""
		# `variant body[length]` (26.1040): the variant is as long as it
		# says, whichever arm is there, and `validate` holds the arm to it.
		# Unbounded where `required` asks, as a run's length is (26.651): a
		# bounded `u32` leaf answered 2^31 - 1 for a 3.5-gigabyte BMP
		# header, a need a caller can meet, where C++ and Python said the
		# need the message states (26.1355).
		if placement.size_expr is not None:
			# Read inside a region, where this view has no name for it: the
			# compiler stopped on it with a traceback (26.1840).
			if a_variant_chosen_inside(struct, placement):
				return None
			whole = not leaf_bounded and traverse.stays_whole(
				struct, placement.size_expr)
			return (f"situ_nonneg_u32("
			        f"{self._over_fields(struct, placement.size_expr, held, bounded=not whole, widened=whole)})")

		if not placement.arm_cases or placement.discriminant is None:
			return None

		held_disc = self._disc(struct, placement, held)

		refused = held_disc if traverse.takes_what_remains(placement) \
			else "0u"
		chain   = refused		# no arm matched
		for arm, member in reversed(arm_members(struct, placement)):
			if member is None and arm.opaque:
				# The run `traverse.rest_as_a_run` says, from where the
				# VARIANT starts: C has no offset function under its name,
				# and `_base_expression` knows whose to ask.
				start = running if running is not None \
					else self._base_expression(struct, placement)
				rest  = "(" + self._framed(
					struct, placement, held,
					f"situ_remaining_u32({held}.limit, {start})") + ")"
				chain = (rest if arm.value is None else
				         f"({_is(held_disc, arm.value)} ? {rest} : {chain})")
				continue
			if member is None:
				# `error`: the zero above, or under a `default` that holds
				# something that value's own (26.1911).
				if arm.value is not None and chain != refused:
					chain = (f"({_is(held_disc, arm.value)}"
					         f" ? {refused} : {chain})")
				continue
			since  = member.since
			member = traverse.as_a_member(struct, member)
			if member.located is not None:
				length = "0u"	# placed from the message, not in the frame
			elif member.is_fixed_size:
				length = f"{member.size_bits // BITS_PER_BYTE}u"
			elif measured and traverse.measures_an_arms_run(
					self.resolved.structs, struct, placement, member):
				length = self._arm_span(struct, placement, member, held,
				                        running or cursor)
			elif not self._has_length(struct, member):
				return None
			else:
				# The depth travels into the arm too, or a tagged tree
				# restarts the counter at every level -- the run's span and
				# the ordinary nested member both carry it, and the arm was
				# the third member kind that reaches a recursive type.
				# Unbounded where `required` asks, as the variant's own
				# size is (26.651, 26.1355): an arm `u8 b[n]` held its `n`
				# to 2^31 - 1 there, a need a caller can meet (26.1685).
				# One to a delimiter has a form handed its start only where
				# the start is asked for (26.2110).
				begun  = None if member.delimiters \
					and placement.offset_bits is not None else running
				length = (
					f"({self._length_expression(struct, member, held, running=begun, depth=depth, leaf_bounded=leaf_bounded)})")

			# An arm the message's version predates is ABSENT, and frames
			# as no bytes: the holder's answer to the versioned arm
			# (26.947). The accessor already treats it so (26.424).
			if since is not None and member.version_field:
				version = self._over_fields(struct, member.version_field, held)
				length = f"({version} >= {since}u ? {length} : 0u)"
			if arm.value is None:
				chain = length		# `default:` with an arm; matches anything
			elif length != chain:
				# Not where it answers what the chain already does: the two
				# branches would agree, which is the same number spelled
				# with a comparison in front of it.
				chain = (f"({_is(held_disc, arm.value)}"
				         f" ? {length} : {chain})")
		return chain

	def _arm_span(self, struct: ResolvedStruct, variant: Placement,
			member: Placement, held: str = "view",
			running: str | None = None) -> str:
		"""How far an arm's run of records reaches, from where the variant
		starts: `running`, where the caller has it."""
		start = running if running is not None \
			else self._base_expression(struct, variant)
		if member.sized_by == "remaining":
			return f"situ_remaining_u32({held}.limit, {start})"
		span = ident(self.prefix, struct.name,
		             c_name(self._local(struct, member)), "span")
		return (f"{span}_from({held}, {start}"
		        f"{self._reaching_call(struct, member)})")

	def _arm_spans(self, struct: ResolvedStruct,
			variant: Placement) -> list[tuple[str, list[str]]]:
		"""`<arm>_span_from`, for each run of records in an arm of `variant`
		(26.1788), and the copy of each for a caller holding the marks.

		The walk `check` makes over such a run, stopping where that refuses:
		a span says how far the run reached, and `check` whether it is whole.
		"""
		found: list[tuple[str, list[str]]] = []
		for member in traverse.arm_runs_to_measure(self.resolved.structs, struct):
			if not member.path.startswith(variant.path + "."):
				continue
			walk = (self._arm_run_walk(struct, member, "start")
			        or self._arm_ended_walk(struct, member, "start", 0,
			                                spans=True))
			assert walk is not None, "`has_computable_extent` asked the element"
			body = [line.replace("return SITU_ERR_BOUNDS;", "break;")[1:]
			        for line in walk]
			taken = self._reaching_tail(struct, member)
			span  = ident(self.prefix, struct.name,
			              c_name(self._local(struct, member)), "span")
			lines = self._peek_guarded(struct, [
				f"static inline uint32_t {span}_from(situ_view_t view,"
				f" uint32_t start{taken})",
				"{",
				*body,
				*self._argument_unused(struct, taken, *body),
				"\treturn at - start;",
				"}",
			])
			found.append((f"{span}_from", [
				"",
				f"/* How far `{member.path}` reaches from `start`, its records",
				" * walked. */",
				*lines]))
			copy = self._marked_copy(struct, lines)
			if copy:
				found.append((f"{span}_from_marked", copy))
		return found

	def _measured_length(self, struct: ResolvedStruct, placement: Placement,
			depth: str | None = None) -> str | None:
		"""A member's length as its struct's extent sums it, or None."""
		return (self._length_expression(struct, placement, depth=depth)
		        if self._has_length(struct, placement) else None)

	def _length_expression(self, struct: ResolvedStruct, placement: Placement,
			held: str = "view", running: str | None = None,
			depth: str | None = None, leaf_bounded: bool = True) -> str:
		"""The length a caller sees, clamped to `[size = N]` where one is.

		`leaf_bounded` is True for every caller but one. `required` passes
		False, because what it answers is not an offset inside the frame
		but a byte count to hand a caller, and those want different
		saturation: 14.2b holds a leaf to `SITU_LEAF_MAX` so that four
		backends place a member identically, while `required` must report
		a need no caller can satisfy where the message claims one. Bounded,
		a `u32` length of 0xFFFFFFFF comes back as a need of 0x80000004 --
		two gigabytes, which a caller CAN satisfy, and would then be handed
		a body truncated from the four the message declared. Set by the
		copyright holder: `required` saturates at the type's maximum
		(26.651).

		A pinned member holds N bytes whatever the length field says, so a
		declared 127 inside a 16-byte pin is 16 here. `validate` wants the
		raw value instead -- it reports the 127 as malformed -- and asks
		`_raw_length_expression` for it.

		The clamp lives here rather than at the accessor sites because
		there are four of them per backend and the differential found the
		one that was missed (0039).
		"""
		found = self._raw_length_expression(struct, placement, held,
		                                    running, depth, leaf_bounded)
		pin   = pinned_bytes(placement)
		if pin is None or found is None:
			return found
		return f"situ_min_u32({found}, {pin}u)"

	def _raw_length_expression(self, struct: ResolvedStruct, placement: Placement,
			held: str = "view", running: str | None = None,
			depth: str | None = None, leaf_bounded: bool = True) -> str:
		"""How many bytes a member occupies, at runtime -- lead included.

		A `skip` member's SPAN is its lead plus its content, and this is the
		function every offset chain and every extent sums, so the lead has to
		be inside the answer here rather than at the sites. `_stride` is that
		sum; `_content_length_expression` below is the content alone, which
		is what the stride helper itself is written from.
		"""
		if placement.skip:
			local  = c_name(self._local(struct, placement))
			stride = ident(self.prefix, struct.name, local, "stride")
			deep   = "_at" if self._lead_needs_depth(struct, placement) else ""
			carry  = f", {depth or '0u'}" if deep else ""
			if running is not None:
				return f"{stride}_from{deep}({held}, {running}{carry})"
			return f"{stride}{deep}({held}{carry})"
		return self._content_length_expression(struct, placement, held,
		                                       running, depth, leaf_bounded)

	def _lead_needs_depth(self, struct: ResolvedStruct,
			placement: Placement) -> bool:
		"""Whether a lead member's content length carries the depth counter.

		Only where the content is itself a recursive struct or a run of one.
		A lead in front of a scalar or a byte run has nothing to count, and
		emitting the `_at` form for it would name a depth no caller has.
		"""
		return self._descends(struct, placement.type_name or "")

	def _content_length_expression(self, struct: ResolvedStruct,
			placement: Placement, held: str = "view",
			running: str | None = None,
			depth: str | None = None, leaf_bounded: bool = True) -> str:
		"""How many bytes a variable-length member occupies, at runtime.

		`held` names the view in scope, which is `gate.view` inside a sealed
		region: the length is read from a plaintext field at the same offsets,
		through whichever view the caller holds.

		The member's CONTENT, so a lead is not in it. `_raw_length_expression`
		adds that, and the one caller that wants the content alone is the
		stride helper, which is where the two are put back together.
		"""
		# A `tlv` region that names its `end` is walked to it; one that does
		# not reaches the frame's end, and nothing may follow it (26.1260,
		# 26.1261).
		if placement.kind == "tlv" and placement.tlv_grammar is not None \
				and placement.tlv_grammar.end is not None:
			local = c_name(self._local(struct, placement))
			return f"{ident(self.prefix, struct.name, local, 'len')}({held})"
		gated = held != "view"

		# A pad at an offset the data decides is whatever reaches the next
		# multiple from where it stands. This said nothing for one, and the
		# sum read that as zero: a RIFF chunk of odd size ended a byte early,
		# and the next was read from its pad (26.928). Clamped, as a pad past
		# the frame is as many bytes as are there (26.578).
		if placement.pad_to is not None and placement.offset_bits is None:
			start = running if running is not None else \
				self._base_expression(struct, placement, gated=gated)
			return (f"(situ_align_up_u32({start}, {placement.pad_to}u,"
			        f" {held}.limit) - ({start}))")

		# A delimited member's extent is not a closed form: it is wherever the
		# delimiter turns out to be. The member emits its own `_span`, which
		# scans, and everything downstream sums that call rather than trying to
		# inline the search (section 8.6.1).
		if (placement.delimiters or placement.repeat_while is not None
				or self._is_counted_run(placement)):
			# One name for "how far this member reaches", whichever kind it
			# is: a byte array's `_span` is its content plus the delimiter, a
			# record run's is its elements plus the terminator, and a `while`
			# run's is its elements.
			local = c_name(self._local(struct, placement))
			span  = ident(self.prefix, struct.name, local, "span")
			# Inside a recursive struct's `_at` body the span carries the
			# depth on, or the counter restarts one level down and bounds
			# nothing -- 26.112's "a bound with a public entry point that
			# restarts it is not a bound", met in a generator.
			# `running` is the offset a caller accumulating them already has.
			# Without it `_span` re-resolves the base by rescanning every
			# member before this one, so a loop over M members costs M^2
			# scans while reading as one pass -- which is what `_required`
			# was doing, and what made the first offset cache slower than
			# the per-call offsets it replaced.
			# Every member kind that reaches here emits the `_from` form: a
			# byte array's scan, a record run's walk and a `while` run's.
			# The runs were the exception until the walks grew the helper,
			# and the exception cost a full rescan of everything before the
			# run on every accumulating pass over it.
			# `_at` only where the ELEMENT recurses, which is what makes
			# the form exist at all. A delimited byte run has no element
			# struct and no `_at` span, and this asked for one whenever a
			# depth was in scope: `u8 key[] until "\""` inside a recursive
			# struct named a `_span_at` nothing defines. JSON's object key
			# is the first delimited member inside a recursive struct in
			# this repository.
			deep = depth is not None and self._descends(
				struct, placement.type_name or "")
			# The parent's tail where the run hands its element one of
			# the parent's own parameters (0068 step 5). Neither predicate
			# asks the length renderer, so naming one here cannot cycle
			# the way the wider `_member_reads_arguments` did (26.815).
			#
			# The wide one, because every span form in this family needs
			# it: the two that embed `base` for the obvious reason, and
			# the `_from` pair because their walk condition calls this
			# run's `_count`, which takes the wide tail itself (26.817).
			handed = self._reaching_call(struct, placement)
			if running is not None:
				return (f"{span}_from_at({held}, {running}, {depth}{handed})"
				        if deep
				        else f"{span}_from({held}, {running}{handed})")
			return (f"{span}_at({held}, {depth}{handed})" if deep
			        else f"{span}({held}{handed})")

		# A nested struct with no single size. Its own `_extent` needs a view
		# positioned at the member, which is not something an expression can
		# make -- so the member emits a helper that does, and this calls it.
		# Without this the sum treated the member as zero bytes wide and put
		# whatever follows it at the same offset.
		nested = self.resolved.structs.get(placement.type_name or "")
		if (nested is not None and not nested.layout.is_fixed_size
				and placement.kind == "field"
				and placement.array_count is None
				and placement.sized_by is None
				and not placement.delimiters):
			assert self._has_extent(nested), "_has_length checks this first"
			local = c_name(self._local(struct, placement))
			site  = ident(self.prefix, struct.name, local, "extent")
			# The same rule as the span above, and the case that made a
			# mutual cycle unbounded: `item.body` is a plain nested `expr`,
			# so the chain runs extent -> span -> extent -> THIS -> extent,
			# and calling the plain form here started the counter again
			# every turn of the cycle. A self-cycle never reaches this
			# branch -- its recursion is always through a run -- which is
			# why it went unseen while the direct case worked.
			if depth is None or not self._descends(struct, nested.name):
				# The offset the caller has already accumulated, where it has
				# one. `{site}(held)` re-derives this member's own offset by
				# summing every earlier member's extent, and each of those did
				# the same -- 3^k for one access (26.555). `_from` is emitted
				# only for the non-recursive case, which is why the condition
				# is the same one that picks the plain name.
				# The emitter makes `_from` only for a non-recursive nested
				# type, so the condition here has to be that one and not the
				# branch condition above: `depth is None` is true for a
				# RECURSIVE type too, and asking for a `_from` nobody emitted
				# is an implicit declaration -- which `json.situ` found at
				# once, being recursive through a run.
				if running is not None and not self._descends(struct, nested.name):
					return (f"{site}_from({held}, {running}"
					        f"{self._handed_call(struct, placement)})")
				# `{site}` and `{site}_at` derive this member's offset, so
				# they take the wide tail; `_from` above is handed it and
				# takes the narrow one (26.817).
				return (f"{site}({held}"
				        f"{self._reaching_call(struct, placement)})")
			if running is not None:
				return (f"{site}_from_at({held}, {running}, {depth}"
				        f"{self._handed_call(struct, placement)})")
			return (f"{site}_at({held}, {depth}"
			        f"{self._reaching_call(struct, placement)})")

		# An `indexed` region's count counts entries, and an entry is an
		# `offset_type` wide (`traverse.index_entry_bytes`).
		entry = index_entry_bytes(placement)
		if entry is not None:
			table = self._count_expression(struct, placement, held,
			                               leaf_bounded=leaf_bounded)
			return f"situ_need_mul_u32((uint32_t){table}, {entry}u)"

		if placement.kind == "variant":
			# Where the arms are measured from: `arm_offset` says when.
			chain = self._variant_length(struct, placement, held, depth,
			                             arm_offset(struct, placement,
			                                        running, depth),
			                             leaf_bounded, cursor=running)
			assert chain is not None, "callers check _has_length first"
			return chain

		if placement.kind in ("coded", "sealed"):
			length = self._region_length(struct, placement, held)
			assert length is not None, "callers check _has_length first"
			return length

		# A size that is arithmetic over a field rather than a bare reference
		# to one. `sized_by` holds a path and holds nothing for this, so the
		# count branch below returned zero -- for `data[(len + 1) * 8 - 2]`,
		# which is a length counted in units and about as common as a length
		# gets.
		# A run of varints is counted by it and as long as its own bytes say.
		if placement.size_expr is not None and placement.varint is None:
			# Bounded leaves, signed arithmetic, one clamp (14.2b) -- and
			# where `required` asks, said whole where 64 bits hold it, as a
			# lone field and a sized variant's size are (26.651, 26.1536):
			# `b[align_up(n, 4)]` asked for 2^31 of a message stating 2.4
			# gigabytes (26.1685).
			whole = not leaf_bounded and traverse.stays_whole(
				struct, placement.size_expr)
			rendered = self._over_fields(struct, placement.size_expr
			                             if whole else exact.counted(
			                                 self.resolved, struct, placement),
			                             held, bounded=not whole, widened=whole,
			                             extra=self._remaining_from(
			                                 struct, placement, held))
			if placement.tally_each is not None and running is not None:
				rendered = rendered.replace(
					f"({held}, {self._base_expression(struct, placement)},",
					f"({held}, {running},", 1)
			return f"situ_nonneg_u32({traverse.run_bytes(placement, rendered)})"

		if placement.kind == "opaque" and placement.sized_by != "remaining":
			# An opaque region's size expression is already a byte count; there
			# are no elements to multiply by.
			return "(uint32_t)" + self._count_expression(
				struct, placement, held, leaf_bounded=leaf_bounded)

		# A varint is as long as its own bytes say. Without this it fell to the
		# count branch below, which found no `sized_by` and returned zero -- so
		# everything after a varint was placed as though it occupied nothing.
		if placement.varint is not None:
			local = c_name(self._local(struct, placement))
			# A RUN's length is its span. This returned the single
			# element's `_len`, so `required` reported the header plus the
			# first varint -- 3 bytes where 5 were there -- and every
			# member after the run was placed on top of it (26.683).
			if not is_varint_run(placement):
				which = "len"
			elif leaf_bounded:
				which = "span"
			else:
				# `required`'s caller. A run whose first element is
				# truncated has a span of zero, which reads as a
				# complete message; the minimum counts a byte for each
				# element not yet there.
				which = "span_min"
			return f"{ident(self.prefix, struct.name, local, which)}({held})"

		element_bits = placement.element_bits
		if element_bits is None:
			# A run of structs inside a recursion cycle carries no element
			# width -- the element's layout is not final when the run is
			# placed -- and one byte was assumed: mach-o's run of eight-byte
			# blob indexes was required at a byte each, where C++, Rust and
			# Python read the element's own size (26.1365).
			inner = self.resolved.structs.get(placement.type_name or "")
			if inner is not None and inner.layout.is_fixed_size:
				element_bits = inner.layout.size_bits
		element = (BITS_PER_BYTE if element_bits is None
		           else element_bits) // BITS_PER_BYTE

		if placement.sized_by == "remaining":
			# Saturating. A plain subtraction wraps when the members before it
			# claim more than the view holds, which is a length the message
			# chooses rather than one the schema does.
			start = (running if running is not None and depth is not None
			         else self._base_expression(struct, placement, gated))
			room = self._framed(struct, placement, held,
			                    f"situ_remaining_u32({held}.limit, {start})")
			if placement.tail_source is not None:
				left = self._over_fields(struct, placement.tail_source, held)
				room = f"situ_remaining_u32({room}, (uint32_t)({left}))"
			return (f"situ_remaining_u32({room}, {placement.tail_bytes}u)"
			        if placement.tail_bytes else room)

		count = self._count_expression(struct, placement, held,
		                               leaf_bounded=leaf_bounded)
		if traverse.bit_run(placement):
			# In 64 bits: a count is 32 of them and an element fewer than
			# 64, and the bytes saturate as a product does (26.1837).
			return ("situ_nonneg_u32("
			        f"{traverse.run_bytes(placement, f'(int64_t){count}')})")
		if element == 1:
			return f"(uint32_t){count}"
		# `required`'s caller saturates the product as well as the sum. A
		# count of 3436581234 two-byte elements is 6873162468 bytes, which
		# a plain `uint32_t` product wraps to 2578195172: a need a caller
		# CAN satisfy, where the message claims more than any can -- 26.651
		# through the multiplication rather than the addition. Rust and
		# Python answered 4294967295 and C and C++ the wrapped figure, and
		# the corpus differential found it on `pickle_wstring` (26.743).
		# And the accessors saturate it too: their count is held to
		# `SITU_LEAF_MAX` first, and 2^31 - 1 elements of more than two
		# bytes still wrap. fuzznet's verify memo, 0x40000001 digests of
		# 32 bytes, placed its signature at byte 37 where Rust, Python and
		# the walker place it past the frame (26.1677).
		return f"situ_need_mul_u32((uint32_t){count}, {element}u)"

	def _region_length(self, struct: ResolvedStruct, region: Placement,
			held: str = "view") -> str | None:
		"""How many bytes a coded or sealed region occupies, at runtime.

		Its interior extent put through the codec's expansion, which is the
		same rule the solver applies and the only one available: the region's
		bytes are the transform's output, so nothing in them can be read to find
		out how many there are.

		None where the expansion has no closed form -- a bounded ratio or an
		unbounded one -- because then the length genuinely is not computable
		without decoding, and a wrong number here would silently misplace every
		member after it.

		And None where an interior member's own length cannot be read from
		this view, which is the same sentence arriving by a second route
		(26.440). `u8 body[len]` inside a sealed region is sized by a field
		inside that region, whose getter takes the GATE -- and this
		arithmetic runs on the plain view, where there is none. The count
		path answered `array_count or 0` for it, so the region measured
		`1u + ((uint32_t)0u)` and the tag after it was read from a fixed
		offset whatever `len` said. C++, Rust and Python declined the member
		outright, so C was alone, and alone in answering wrongly.
		"""
		rule = region_extent(struct, region,
		                     self.codecs.get(region.type_name), self.resolved.structs)
		if rule is None:
			return None

		# Asked before anything is rendered: `_length_expression` cannot
		# report a miss, it can only substitute, which is how the zero got
		# in.
		if any(not self._length_is_readable(struct, member)
		       for member in rule.variable):
			return None

		# A VARIANT INTERIOR WITH NO CLOSED-FORM LENGTH, asked here for the
		# same reason and in the same place (26.441). `_content_length_
		# expression` asserts "callers check _has_length first" for a
		# variant whose length is None -- and the caller that did not check
		# is this function, reached from `_has_length` itself, so the
		# assertion fired while the question was being answered.
		#
		# Recursion is what produces the None: `case 1: node child` inside
		# the region makes the variant's length inexpressible, and the
		# assert then reported it as a traceback rather than a decline. C
		# alone; the other three build the same schema.
		#
		# Asked of `_variant_length` directly rather than of `_has_length`,
		# which would re-enter this function for a recursive struct and not
		# terminate.
		if any(member.kind == "variant"
		       and self._variant_length(struct, member, held) is None
		       for member in rule.variable):
			return None

		lengths = [self._length_expression(struct, member, held)
		           for member in rule.variable]
		# The `[since]` tail the message's version carries (26.774).
		if rule.version is not None:
			version = self._version_of(struct, rule.version, held)
			lengths += [f"((uint64_t){version} >= {since}u"
			            f" ? {added}u : 0u)" for since, added in rule.steps]
		inner   = " + ".join([f"{rule.constant}u"]
		                     + [f"({length})" for length in lengths])
		wide    = " + ".join([f"(int64_t){rule.constant}"]
		                     + [f"(int64_t)({length})" for length in lengths])

		# Even `preserving` adds, wherever the interior has a constant
		# part: `inner` is `32u + (length)` for keystore's sealed region,
		# and a length that has saturated to `UINT32_MAX` makes that sum
		# wrap to 31. Nothing in the corpus reaches it -- a stride-1 run
		# caps at `SITU_LEAF_MAX`, and the one stride-2 run inside a
		# region is driven by a `u8` -- so this is the kind that was
		# measured UNREACHABLE and fixed anyway, because it was the last
		# arithmetic in this function outside the clamp and an exception
		# wider than its reason is how a rule stops being enforced
		# (26.650).
		if rule.kind == "preserving":
			return inner if not rule.variable else f"situ_nonneg_u32({wide})"

		# The arithmetic kinds in `int64_t`, clamped once -- 14.2b, and
		# not optional here. Each length above is already clamped, which
		# makes it as large as `UINT32_MAX`, and `situ_nonneg_u32`
		# saturates there rather than at `SITU_LEAF_MAX`: so a `ratio`
		# codec doubling a clamped length computed `2147483648 * 2u` in
		# `uint32_t`, which is exactly 2^32 and therefore exactly ZERO.
		# A `coded` body then read as empty where Python and Rust read 45
		# bytes (26.646).
		#
		# `situ_nonneg_u32`'s own comment names that product, having been
		# fixed for a multiplication INSIDE the clamped expression. This
		# function put one outside it, which is the same rule failing one
		# level out: a clamp bounds only the arithmetic it encloses.
		if rule.kind == "add":
			return f"situ_nonneg_u32(({wide}) + {rule.add})"
		if rule.kind == "ratio":
			return f"situ_nonneg_u32((({wide}) * {rule.out}) / {rule.into})"
		# Whole groups only, so a partial one still costs a full group.
		return (f"situ_nonneg_u32(((({wide}) + {rule.group_in - 1})"
		        f" / {rule.group_in}) * {rule.group_out})")

	def _ungated_scan_note(self, placement: Placement) -> list[str]:
		"""No accessor for a scanned member inside a gated region (26.571).

		This backend's accessors for a delimited run and for a text number
		take `situ_view_t` and scan from it, and the whole family did so
		inside a sealed region too -- so `<region>_<member>_ptr` handed out
		a pointer into the sealed plaintext with no verification token at
		all, which is section 14.3's stage gate not merely weakened but
		absent. Measured against the tree before the fix, so it is older
		than this change; latent only because no schema here had the shape.

		Declined rather than routed through the gate, which is what the
		varint family above does. The difference is the scan: a varint's
		three functions name the view twice and a scanned member's eight or
		nine thread it through `_scan_limit` and the trim helpers, and an
		ungated pointer into plaintext is not a thing to leave standing
		while that is rewritten. C++ emits nothing for such a member either,
		so this agrees with it.

		What it does NOT settle: Python and Rust put a (one-byte, scalar)
		accessor for one of these on the gate, so the four backends still
		disagree about whether a scanned member is reachable through a gate
		at all. That is a capability question rather than a bypass, it is a
		new public API in two backends, and it is recorded for the holder.
		"""
		return [
			f"/* No accessor for `{placement.name}`: it is scanned, and this",
			" * backend's scan takes the plain view rather than the gate -- so",
			" * emitting one would reach the sealed interior without the token",
			" * section 14.3 requires. Reach these bytes through the region's",
			" * own accessors after the tag verifies.",
			" */",
		]

	def _length_is_readable(self, struct: ResolvedStruct,
			placement: Placement) -> bool:
		"""Whether every name this member's extent depends on is readable.

		Asked of the RENDERER rather than re-deriving the name table, so the
		two cannot drift: `_over_fields` raises `UnknownName` for exactly
		the names it would fail to emit, which is the question.

		A SELF-DELIMITING member names nothing at all, which is why the
		checks below could not see one: a varint's length is in its own
		continuation bits and a delimited run's is wherever the scan
		stopped. Inside a coded region those bytes are the codec's output,
		so the length is no more readable than a driver behind the gate --
		the same sentence by a third route (26.570).
		"""
		if length_is_transform_output(placement):
			return False

		if placement.size_expr is not None:
			try:
				self._over_fields(struct, placement.size_expr, "view",
				                  extra=self._remaining_from(struct, placement,
				                                             "view"))
			except UnknownName:
				return False
			return True

		if placement.sized_by is None:
			return True
		# `remaining` is a KEYWORD in that slot, not a field name: the rest
		# of the frame, which every view can measure. Treating it as a
		# driver to look up made this say no for tcp's payload, icmp's
		# rest, mqtt's and three more -- caught by diffing the corpus's
		# generated C against HEAD, not by any test.
		if placement.sized_by == "remaining":
			return True
		# A driver whose path does not resolve from this struct. The count
		# path fell back to `array_count or 0` here, which for a member that
		# HAS a driver means zero -- the silent half of 26.440.
		return self.resolved.find(
			f"{struct.name}.{placement.sized_by}") is not None

	def _has_length(self, struct: ResolvedStruct, placement: Placement) -> bool:
		"""Whether a member's runtime extent has a closed form."""
		# A length only a transform can produce is not a length (26.570).
		# `_length_is_readable` says the same thing and is what the REGION
		# length asks; this is what the offset blocker asks, and a member
		# whose length cannot be read has no closed form either. C was the
		# one backend that EMITTED the accessor -- `situ_m_sealed_v_len`
		# reading the varint out of ciphertext -- so the three that named a
		# function nobody defines at least failed loudly. The silent half
		# again (26.440), in the same subsystem.
		if length_is_transform_output(placement):
			return False

		# A run inside a variant arm has no length here, because the arm's
		# family of accessors has none for it: the ordinary member path emits
		# `_span`, `_at` and `_count` for a run, and answering yes named a span
		# nothing defines. Whoever wants to know how long the arm is asks the
		# variant, which walks it with `_arm_spans` (26.1877).
		if arm_of(struct, placement) is not None \
				and (placement.repeat_while is not None
				     or self._is_record_run(placement)
				     or self._is_counted_run(placement)):
			return False

		# A run whose element has no computable extent cannot be walked, so
		# how far it reaches is unknown and nothing after it can be placed.
		# Without this the offset chain called a `_span` that was never
		# emitted, which is a compile error rather than a wrong answer -- but
		# only because C forbids the call, not because anything checked.
		# Whether the element or the nested struct can be measured from its
		# own bytes is a fact about the layout, so it is asked in one place --
		# `gen-checks` needs the same answer to decide whether a check may
		# call an accessor this decided not to emit.
		element = self.resolved.structs.get(placement.type_name or "")
		if element is not None and not element.layout.is_fixed_size:
			# A *counted* run of variable elements. Its length is the sum of
			# `count` extents, which is a loop and not a closed form -- and
			# no backend emits a span function for it. This fell through to
			# the counted-array branch below, which multiplies the count by
			# an element width: `e recs[c]` where `e` is variable placed
			# whatever follows the run `c` *bytes* past its start, silently.
			# The other three decline the member and say so, so C was alone
			# in answering, and alone in answering wrongly.
			nested_member = (placement.kind == "field"
			                 and not placement.delimiters
			                 and placement.array_count is None
			                 and placement.sized_by is None)
			# A counted run as well: of elements nobody can measure it has
			# no span, and the member behind it called one (26.1382).
			if (placement.repeat_while is not None
					or self._is_record_run(placement)
					or self._is_counted_run(placement) or nested_member):
				return (has_computable_extent(self.resolved.structs, element)
				        if nested_member else
				        steps_over(self.resolved.structs, placement, element))

		# A LENGTH THIS VIEW CANNOT READ is not a length (26.440). A member
		# inside a `sealed` region is reached through the gate, so its
		# getter takes one -- and the extent arithmetic that places whatever
		# follows the region runs on the plain view, where no gate exists.
		# From outside the seal the interior is the codec's output, so this
		# is not a plumbing gap: the bytes are genuinely not readable there.
		#
		# C answered anyway, and answered ZERO. `u8 body[len]` inside a
		# sealed region emitted `situ_min_u32((uint32_t)0u, ...)` and the
		# region's extent became `1u + ((uint32_t)0u)`, so the tag after it
		# was read from a fixed offset whatever `len` said -- a wrong parser
		# that compiles and runs, while C++, Rust and Python all declined
		# the member and said so. The arithmetic spelling `body[len + 1]`
		# raised `UnknownName` out of the renderer in all four instead.
		#
		# Both are this one question answered wrongly, so it is asked here,
		# where the other three already ask it.
		if not self._length_is_readable(struct, placement):
			return False

		if placement.kind == "variant":
			return self._variant_length(struct, placement) is not None
		if placement.kind not in ("coded", "sealed"):
			return True

		# A delimited region's wire length is wherever the terminator turns
		# out to be, whatever the codec does to the bytes on the way past it.
		# `_raw_length_expression` knows that -- it asks about the delimiter
		# before anything else and answers with the region's own `_span`
		# scan. This asked the codec's *expansion* instead, which for slip's
		# stuffing is `ratio_bounded(2, 1)` and has no closed form, so
		# `region_extent` said None and `_required` was declined. The two
		# functions differ only in which question they ask first.
		#
		# It did not stop there, because `frame.py` is guided by the shared
		# `traverse.frameable` rather than by this: the reader was emitted
		# and called `situ_frame_required`, which nothing defines. slip's
		# header carried "No `frame_required`: one of its members has no
		# length this can compute" sixty-seven lines below the
		# `situ_frame_datagram_span` it would have used, and the generated
		# code did not compile. C++, Rust and Python all emit `required`
		# for the same schema, so C was alone -- and alone in a layer no
		# test compiled.
		if placement.delimiters:
			return True
		return self._region_length(struct, placement) is not None

	def _count_expression(self, struct: ResolvedStruct, placement: Placement,
			held: str = "view", leaf_bounded: bool = True) -> str:
		"""Read the field that drives a member's length, bounded.

		`_count_read` finds the count and says whether it came out of the
		message; this clamps it when it did. One clamp, at the exit, which
		is what 14.2b asks for -- the five reading branches each used to
		return their own expression and only one of them bounded anything
		(26.646).
		"""
		counted, from_data = self._count_read(struct, placement, held,
		                                      leaf_bounded=leaf_bounded)
		if not from_data:
			return counted

		# Bounded leaves, signed arithmetic, one clamp (14.2b). A count
		# places every member after the run, so an unbounded one does not
		# merely answer wrongly: it answers differently per backend, and
		# the members land in as many places. C is the backend where that
		# is invisible, because a narrowing cast turns an implausible
		# count into a plausible one -- `(uint32_t)` over a varint's
		# 637019603630 gave 1364443822 and nothing looked wrong.
		return f"situ_nonneg_u32({counted})"

	def _count_read(self, struct: ResolvedStruct, placement: Placement,
			held: str = "view", leaf_bounded: bool = True) -> tuple[str, bool]:
		"""The count itself, and whether a message supplied it.

		Usually a constant-offset load, but not always: the driving field has to
		precede the member it sizes, which does not mean it precedes every
		dynamic member. A second variable-length region can be counted by a
		field that is itself dynamically placed, so this goes through the same
		base resolution as any other read.

		The second half of the pair is what the clamp keys on. A count
		written in the schema -- `array_count` -- is not a leaf and needs
		no bound; everything a message can lie about does.

		`leaf_bounded` False leaves the leaf alone, for `required` and for
		nothing else -- see `_length_expression`, which says why the two
		want different saturation. The `nonneg` the caller applies stays
		either way: dropping the bound does not mean dropping the clamp,
		it means clamping at the TYPE's maximum rather than the leaf's.
		"""
		def leaf(text: str, signed: bool = False) -> str:
			# Bounded and unbounded differ only in WHERE they saturate,
			# so the unbounded form is a sibling call rather than a bare
			# cast: `(int64_t)` of a varint set to 1.6e19 is negative,
			# and the clamp after it reads zero (26.651). A signed source
			# is already inside `int64_t`, so the cast is exact there and
			# `situ_nonneg_u32` caps it.
			if not leaf_bounded:
				return (f"(int64_t)({text})" if signed
				        else f"situ_saturate_i64({text})")
			helper = "situ_leaf_i64" if signed else "situ_leaf_u64"
			return f"{helper}({text})"

		# A count written as arithmetic: the expression *is* the count, and
		# only the bare-reference form needs a driver looked up. Falling
		# through to `array_count or 0` made `vrec run[n + 1]` a run of zero
		# elements -- so the walk stopped immediately, and every member after
		# it landed at the run's own start while the other three walked it
		# (invariant 69).
		if placement.sized_by is None and placement.size_expr is not None:
			# `bounded` holds each leaf to `SITU_LEAF_MAX` and widens the
			# arithmetic to `int64_t`; the caller clamps the result. No
			# `* element_bytes` as the length path has -- that is bytes
			# and this is elements, and multiplying after the clamp would
			# leave the domain again.
			return (self._over_fields(struct, placement.size_expr, held,
			                          bounded=leaf_bounded,
			                          extra=self._remaining_from(
			                              struct, placement, held)), True)

		if placement.sized_by is None:
			fixed = (placement.index_table.count_fixed
			         if placement.index_table is not None
			         else placement.array_count)
			return (f"{fixed or 0}u", False)

		target = traverse.driver_of(self.resolved, struct, placement)
		if target is None:
			return (f"{placement.array_count or 0}u", False)

		# A `[stream]` driver is the argument the caller supplied (0050),
		# carried on the signature. The second of the two spellings a length
		# has -- `body[n]` arrives here and `body[n + 1]` goes through
		# `_over_fields` above -- and this is the one a backend misses,
		# because the arithmetic form is the one anybody writing the feature
		# tries first (invariant 69).
		# Caller-supplied rather than read (0050), and bounded all the
		# same: the C parameter is a `uint32_t` and Python's is an `int`,
		# so a caller passing 2^40 would have the two disagree for the
		# same reason a lying varint did.
		if target.placement.parameter:
			return (leaf(self._argument_name(target.placement)), True)

		# A field of a struct the message places: the expression reads it
		# where it is, and a constant offset here is not one (26.916).
		if is_behind_a_length(struct, target.placement):
			return (leaf(self._over_fields(
				struct, local_name(struct, target.placement), held),
				traverse.is_signed(target.placement)), True)

		# A varint driver has no scalar and no constant offset, so neither the
		# load below nor the check above applies to it. It reached the `scalar
		# is None` guard and returned zero, which made `u8 payload[n]` a
		# zero-length field with a correctly computed offset -- the second of
		# the two silent zeros a varint used to produce.
		if target.placement.varint is not None:
			local = c_name(self._local(struct, target.placement))
			return (leaf(f"{ident(self.prefix, struct.name, local, 'value')}"
			             f"({held})",
			             traverse.is_signed(target.placement)), True)

		if target.placement.scalar is None:
			return (f"{placement.array_count or 0}u", False)

		if target.placement.since is not None:
			signed = target.placement.scalar.signed
			kind   = "int64_t" if signed else "uint64_t"
			return (leaf(f"({kind})" + self._versioned_read(
				struct, target.placement, held), signed), True)

		# A text driver's value is digits, not bits. Loading it with
		# `situ_get_be32` read the ASCII as a big-endian integer, which is the
		# kind of wrong that produces a plausible number: "10" came out as
		# 0x3130.
		if target.placement.radix is not None:
			digits = self._text_count_expression(struct, target.placement,
			                                     held)
			return (leaf(digits, traverse.is_signed(target.placement)), True)

		# An own member's getter is that read already, the bound included,
		# and one call is smaller than its body again at every count: fuzznet
		# measured the generated C at +158 KB in a consumer (situ inbox
		# 20261124T0245Z), and each length behind a dynamic offset carried
		# a copy of its driver's getter.
		# Only where the read needs that bound -- the driver at an offset
		# the message decides; at a static one the bare load is smaller.
		local_target = local_name(struct, target.placement)
		if held == "view" and "." not in local_target \
				and not target.placement.parameter \
				and self._fits(struct, target.placement,
				               self._scalar_bytes(target.placement.scalar),
				               held, gated=False) is not None:
			got = (f"{ident(self.prefix, struct.name, c_name(local_target), 'get')}"
			       f"(view{self._member_args(struct, target.placement)})")
			kind = ("int64_t" if target.placement.scalar.signed
			        else "uint64_t")
			return (leaf(f"({kind}){got}", target.placement.scalar.signed),
			        True)

		loaded = self._load_expression(
			target.placement.scalar, target.placement,
			self._value_base(struct, target.placement, gated=held != "view"),
			offset=self._value_offset(target.placement))
		# A driver the message places can be past the view: the walk hands
		# `extent` whatever remains of the frame, and this load is the one
		# read on that path with no bound of its own. `get` answers zero
		# there; so does this (26.901).
		fits = self._fits(struct, target.placement,
		                  self._scalar_bytes(target.placement.scalar), held,
		                  gated=held != "view")
		if fits is not None:
			kind   = ("int64_t" if target.placement.scalar.signed
			          else "uint64_t")
			loaded = f"(({fits}) ? ({kind})({loaded}) : ({kind})0)"
		# A signed scalar can drive a count, and a negative one must not
		# become four billion on the way to the clamp.
		return (leaf(loaded, target.placement.scalar.signed), True)

	def _text_count_expression(self, struct: ResolvedStruct,
			driver: Placement, held: str = "view") -> str:
		"""A length written as digits, as an expression that cannot fail.

		The parse can fail, and this cannot: an offset function returning an
		error would make every accessor downstream of it fallible, and the
		whole shape of this API is that the checks happen once and the reads
		trust them.

		So the check happens once, in `validate`, which refuses a frame whose
		digits are not digits -- and this reads the same bytes knowing that.
		An unvalidated frame gets zero here, which is the same bargain as
		every other accessor on this header: they trust the bounds check they
		did not perform.

		`held` names the view in scope, which is `gate.view` inside a sealed
		region: this said `view` whatever the caller held, so a run inside a
		gate whose length is written in digits produced a function body
		naming a parameter that is not there.
		"""
		local = c_name(self._local(struct, driver))
		return f"{ident(self.prefix, struct.name, local, 'value')}({held})"

	@staticmethod
	def _int64_literal(value: int | None) -> str:
		"""An `int64_t` constant C will accept, INT64_MIN included.

		`INT64_C(-9223372036854775808)` is not that constant: C has no
		negative literals, so it is unary minus applied to
		9223372036854775808, which does not fit a signed 64-bit type. The
		compiler promotes it and `-Werror` refuses the file -- "integer
		constant is so large that it is unsigned".

		Found by `scaled i64`, and older than it: `decimal i64` has emitted
		this since signed text numbers arrived and no schema in the tree
		used one, so nothing ever compiled it. The construct that reaches
		for a wider type is what made an unused path run.
		"""
		if value == -(1 << 63):
			return "(-INT64_C(9223372036854775807) - 1)"
		return f"INT64_C({value})"

	# `radix_min` and `radix_max` are `int | None` on the placement and are
	# never None where a text number reaches these call sites -- the
	# property computes them from the scalar, which `wellformed` has
	# already required. Typed to accept it rather than asserted at four
	# call sites, since `None` would render as `INT64_C(None)` and fail to
	# compile rather than pass quietly.

	def _viewed_text_value(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A nested number whose digits a field counts, behind a member the
		message sizes, as its own struct's view reads it: `_nested_digits`
		reads the count from here, and here has no place for it (26.1844)."""
		found = self._nested_way(struct, placement, handing=True)
		if found is None:
			return []
		steps, owner, number, given = found
		if not self._member_reads_arguments(owner, number):
			given = ""
		ctype = self._field_ctype(placement)
		lines = [
			"",
			f"/* {placement.path}, as its own view reads it, where an error",
			" * cannot be returned: a field there counts the digits. */",
			f"static inline {ctype} "
			f"{ident(self.prefix, struct.name, c_name(self._local(struct, placement)), 'value')}"
			"(situ_view_t view)",
			"{",
			*[f"\tsitu_view_t held{depth};" for depth in range(len(steps))],
			"",
		]
		held = "view"
		for depth, (holder, step, handed) in enumerate(steps):
			lines += [f"\tif ({ident(self.prefix, holder, c_name(step), 'view')}"
			          f"({held}, &held{depth}{handed}) != SITU_OK) {{",
			          "\t\treturn 0;",
			          "\t}"]
			held = f"held{depth}"
		return [*lines, "\treturn "
		        f"{ident(self.prefix, owner.name, c_name(self._local(owner, number)), 'value')}"
		        f"({held}{given});", "}"]

	def _nested_digits(self, struct: ResolvedStruct,
			placement: Placement) -> str | None:
		"""How many digits a nested struct's number has where a field of that
		struct counts them, read from here; None where only its own view can
		say. This named a `_len` of the outer struct nobody emits, and
		`struct pd { u8 n; decimal u32 d[n] [minimal]; }` in another struct
		did not compile (26.1798)."""
		where, _, _ = self._local(struct, placement).rpartition(".")
		inner  = next((self.resolved.structs.get(entry.placement.type_name or "")
		               for entry in struct.entries
		               if entry.placement.path == f"{struct.name}.{where}"), None)
		source = placement.size_expr or placement.sized_by
		if inner is None or not source or placement.offset_bits is None \
				or re.search(r"\bremaining\b|\w\s*\(", source):
			return None
		names = sorted((self._local(inner, one)
		                for one in traverse.fields_named(inner, source)
		                if not one.parameter), key=len, reverse=True)
		if not names or len(names) != len(traverse.fields_named(inner, source)):
			return None
		read = re.sub(r"(?<![\w.])(" + "|".join(map(re.escape, names))
		              + r")(?![\w.])", rf"{where}.\1", source)
		return (f"situ_min_u32((uint32_t)situ_nonneg_u32("
		        f"{self._over_fields(struct, read, 'view', bounded=True)}),"
		        f" situ_remaining_u32(view.limit, {placement.offset_bytes}u))")

	def _text_value_helper(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The non-failing read, for the offset arithmetic that cannot fail."""
		assert placement.radix is not None
		scalar = placement.scalar
		assert scalar is not None

		local  = c_name(self._local(struct, placement))
		ctype  = self._field_ctype(placement)
		limit  = (placement.radix_max or 0) if placement.is_bytes \
			else (1 << scalar.bits) - 1

		# A nested member has no `_ptr` of this struct's own, and does not
		# need one: its offset is a constant here.
		# Unless a waived region holding it moves (26.1833).
		nested = "." in placement.path[len(struct.name) + 1:]
		base   = (f"situ_base(view) + {self._base_expression(struct, placement)}"
		          if nested
		          else f"{ident(self.prefix, struct.name, local, 'ptr')}(view)")

		# And a declared width is the width. `_len` is the *scan's* answer and
		# only a delimited field has one, so asking for it here named a second
		# function that does not exist.
		# In a region of this struct both are its own, and have one; in a
		# nested struct a field there counts them (26.1844).
		width = (f"{placement.array_count}u" if placement.array_count is not None
		         else nested and not placement.delimiters
		         and self._nested_digits(struct, placement)
		         or f"{ident(self.prefix, struct.name, local, 'len')}(view)")
		source = (base, width)
		signed_text = bool(placement.scalar and placement.scalar.signed) \
			and not placement.is_bytes

		# THE BOUNDS CHECK THE COMMENT BELOW PROMISES (26.714). It says an
		# unvalidated frame "reads zero, which is the same bargain every
		# other accessor makes with the bounds check it did not do" -- and
		# the scalar getters keep that bargain while this one read past the
		# frame instead.
		#
		# Through `_fits`, so the answer is `None` for a constant offset --
		# inside the frame by the acquiring check (20.2) -- and for a
		# delimited field, whose length is its own scan's answer and
		# already compared against `situ_remaining_u32`.
		held_fits = (self._fits(struct, placement, placement.array_count)
		             if placement.array_count is not None and not nested
		             else None)
		guard = ([f"	if (!{held_fits}) {{",
		          f"		return ({ctype})0;",
		          "	}",
		          ""]
		         if held_fits is not None else [])

		if placement.scaled:
			return self._scaled_value_helper(struct, placement, local,
			                                 source, ctype, guard)

		return [
			"",
			"/* The same bytes, read where an error cannot be returned: the"
			if placement.is_bytes else
			"/* The same digits, read where an error cannot be returned: the",
			" * offset arithmetic downstream of this field is not fallible, and",
			" * making it so would put an error path in every accessor after it.",
			" *",
			*([" * `validate` is what makes this safe -- it refuses a frame whose",
			   " * value is past the type, so a validated frame always reads here."]
			  if placement.is_bytes else [
				" * `validate` is what makes this safe -- it refuses a frame whose",
				" * digits are not digits, so a validated frame always parses here."]),
			" * An unvalidated one reads zero, which is the same bargain every",
			" * other accessor makes with the bounds check it did not do. */",
			f"static inline {ctype} "
			f"{ident(self.prefix, struct.name, local, 'value')}(situ_view_t view)",
			"{",
			# A signed text number reads through the signed parse here too,
			# or a negative value comes back as a refusal folded to zero --
			# which is the one answer this function is not allowed to be
			# wrong about, since everything downstream of it is arithmetic.
			("	int64_t value = 0;" if signed_text else
			 "	uint64_t value = 0u;"),
			"",
			*guard,
			((f"	(void){_int_parser(placement)}({source[0]}, {source[1]},"
			  f" {placement.radix}u, {self._int64_literal(placement.radix_min)},"
			  f" {self._int64_literal(placement.radix_max)}{_signs(placement)},"
			  " &value);") if signed_text else
			 (f"	(void){_uint_parser(placement)}({source[0]}, {source[1]},"
			  f" {placement.radix}u, {limit}u, &value);")),
			f"	return ({ctype})value;",
			"}",
		]

	def _scaled_value_helper(self, struct: ResolvedStruct,
			placement: Placement, local: str,
			source: tuple[str, str], ctype: str,
			guard: list[str]) -> list[str]:
		"""The significand and the power of ten, read where nothing can fail.

		Two accessors rather than one, because the value IS two numbers: a
		scaled member has no single integer to hand back, and handing back a
		double would be this backend choosing a rounding for every caller
		(0056). `value = significand * 10^exponent`, exactly.

		Both parse the same bytes rather than one calling the other. It is
		the same bargain `_value` makes -- an unvalidated frame reads zero --
		and sharing a cached parse would need somewhere to cache it, which a
		zero-copy accessor does not have.
		"""
		sig = ident(self.prefix, struct.name, local, "significand")
		exp = ident(self.prefix, struct.name, local, "exponent")
		call = (f"situ_parse_scaled({source[0]}, {source[1]},"
		        f" {self._int64_literal(placement.radix_min)},"
		        f" {self._int64_literal(placement.radix_max)}, &value, &scale)")

		return [
			"",
			f"/* `{placement.path}` is an exact decimal: its value is",
			f" * `{sig} * 10 ^ {exp}`.",
			" *",
			" * Two accessors because the value is two numbers. A double",
			" * would be this header choosing a rounding on the caller's",
			" * behalf, and `0.1` is where that choice shows (0056).",
			" *",
			" * `validate` is what makes these safe, as it is for every",
			" * other text number: it refuses a frame whose digits are not",
			" * a number, so a validated frame always parses here and an",
			" * unvalidated one reads zero. */",
			f"static inline {ctype} {sig}(situ_view_t view)",
			"{",
			"	int64_t value = 0;",
			"	int32_t scale = 0;",
			"",
			# Both halves, because both parse: a decimal is two numbers read
			# from one run of digits, so a missing run is two accessors
			# reading past the frame rather than one (26.714).
			*guard,
			f"	(void){call};",
			"	(void)scale;",
			f"	return ({ctype})value;",
			"}",
			"",
			f"/** The power of ten `{placement.name}`'s significand carries."
			" */",
			f"static inline int32_t {exp}(situ_view_t view)",
			"{",
			"	int64_t value = 0;",
			"	int32_t scale = 0;",
			"",
			*[one.replace(f"return ({ctype})0;", "return 0;") for one in guard],
			f"	(void){call};",
			"	(void)value;",
			"	return scale;",
			"}",
		]

	def _run_count_args(self, struct: ResolvedStruct,
			placement: Placement) -> str:
		"""What a run's emitted `_count` takes, as a call's trailing arguments.

		`_count` has a different body per run shape, so no one predicate on
		the member answers for all of them: each branch names what its own
		body reaches. The signature in each shape and every call ask this
		or the text it asks, so a call cannot pass what `_count` does not
		declare (26.815).
		"""
		if placement.repeat_while is not None or placement.delimiters:
			return self._reaching_call(struct, placement)
		if placement.array_count is not None:
			return ""
		inner = self.resolved.structs.get(placement.type_name or "")
		if placement.sized_by == "remaining" and inner is not None:
			if inner.layout.is_fixed_size:
				return self._argument_args_in(
					struct, self._base_expression(struct, placement,
					                              gated=False))
			if self._has_extent(inner):
				return self._reaching_call(struct, placement)
		return self._argument_args_in(
			struct, self._count_expression(struct, placement))

	def _remaining_count(self, struct: ResolvedStruct, placement: Placement,
			local: str, base: str, nested: str) -> list[str]:
		"""How many elements are left, counted by walking them.

		Bounded twice, as every generated walk is: by the view, and by
		refusing to advance on a zero-length element (invariant 24).
		"""
		return [
			f"/* How many `{nested}` are in what is left. There is no stride to",
			" * divide by -- each element says how long it is -- so counting"
			" them",
			" * means walking them. */",
			f"static inline uint32_t "
			f"{ident(self.prefix, struct.name, local, 'count')}"
			f"(situ_view_t view{self._reaching_tail(struct, placement)})",
			"{",
			f"\tuint32_t at = {base};",
			"\tuint32_t n  = 0u;",
			"",
			"\twhile (at < view.limit) {",
			"\t\tsitu_view_t element;",
			"\t\tuint32_t    size;",
			"",
			"\t\tif (situ_view_sub(view, at, situ_remaining_u32(view.limit, at), &element)"
			" != SITU_OK) {",
			"\t\t\tbreak;",
			"\t\t}",
			f"\t\tsize = {ident(self.prefix, nested, 'extent')}"
			f"(element{self._child_args(struct, placement, index='n')});",
			"\t\tif (size == 0u || size > situ_remaining_u32(view.limit, at)) {",
			"\t\t\tbreak;",
			"\t\t}",
			"\t\tat = at + size;",
			"\t\tn  = n + 1u;",
			"\t}",
			"\treturn n;",
			"}",
		]

	def _element_view(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Indexed access to one element of an array of structs.

		Acquiring the element view is the bounds check; the fields inside it are
		then constant offsets from its base (section 12.2). That is what gives a
		dynamically positioned static struct its static capabilities back, and
		why the accessors inside `Record` are the same ones a standalone
		`Record` would have.
		"""
		local  = c_name(self._local(struct, placement))
		nested = placement.type_name
		base   = self._base_expression(struct, placement)
		lines  = self._tally_walk(struct, placement)

		inner_struct = self.resolved.structs.get(nested or "")
		walked = (placement.sized_by == "remaining"
		          and inner_struct is not None
		          and not inner_struct.layout.is_fixed_size
		          and self._has_extent(inner_struct))
		# The same shape with a FIXED element, which the branch below was
		# written for and did not cover: `x[remaining]` over elements of
		# one size needs no walk, it needs a division -- and falling
		# through to `_count_expression` answered `array_count or 0`,
		# which for a `remaining` run is zero. Every index then refused,
		# so no element of the run was reachable at all (26.638).
		divided = (placement.sized_by == "remaining"
		           and inner_struct is not None
		           and inner_struct.layout.is_fixed_size
		           and placement.array_count is None)

		# What `_count` takes, decided per branch rather than from the
		# member's own length expression. `_run_count_args` is the one
		# answer, for here and for the nesting probe (26.815, 26.904).
		count_args = self._run_count_args(struct, placement)

		if placement.array_count is not None:
			lines.append(f"#define {macro(self.prefix, struct.name, local, 'COUNT')} "
			             f"{placement.array_count}u")
		elif divided:
			assert inner_struct is not None
			size = macro(self.prefix, inner_struct.name, "SIZE_FIXED")
			lines.extend([
				f"/* How many `{nested}` are in what is left. Each is "
				f"{size}",
				" * bytes, so the count is a division rather than a walk --"
				" and the",
				" * guard is for a view that ends before this member"
				" begins, which a",
				" * truncated message gives: the subtraction would wrap and"
				" the",
				" * division would answer a very large number. */",
				f"static inline uint32_t "
				f"{ident(self.prefix, struct.name, local, 'count')}"
				f"(situ_view_t view"
				f"{self._argument_tail_in(struct, base)})",
				"{",
				f"\tconst uint32_t base = {base};",
				"",
				"\tif (base >= view.limit) {",
				"\t\treturn 0u;",
				"\t}",
				f"\treturn (situ_remaining_u32(view.limit, base)) / {size};",
				"}",
			])
		elif walked:
			# `x[remaining]` over elements with no single size: the bytes left
			# are known and the number of elements in them is not, so the
			# count is the walk. `_count_expression` had no answer and
			# returned the fallback zero -- so the run read as empty, the walk
			# below never ran, and a schema that says "the rest of the frame
			# is records" came back with none of them. C++ formatted a Python
			# `None` into the same accessor, which at least did not compile.
			lines.extend(self._remaining_count(struct, placement, local,
			                                   base, nested or ""))
		elif placement.sized_by == "remaining":
			# How many the frame holds is how many can be stepped over, and
			# none can: this answered a constant zero (26.1382).
			return lines + [
				f"/* No {ident(self.prefix, struct.name, local, 'count')}():"
				f" one `{nested}` cannot be",
				" * measured from its own bytes, so a run of them can neither"
				" be counted",
				" * nor walked. */",
			]
		else:
			# The caller's argument where this run's count follows one
			# (0050) -- `item items[n]` is the same length in a different
			# member kind, and a run of structs reaches it here rather than
			# through `_array`.
			counted = self._count_expression(struct, placement)
			told = [
				f"static inline uint32_t "
				f"{ident(self.prefix, struct.name, local, 'count')}"
				f"(situ_view_t view{self._argument_tail_in(struct, counted)})",
				"{",
				*(["\t(void)view;"] if self._arguments(struct)
				  and "view" not in counted else []),
				f"\treturn (uint32_t){counted};",
				"}",
			]
			lines.extend(told)
			lines.extend(self._marked_copy(struct, told))

		# The element count, not just the message extent. `situ_view_sub` bounds
		# against the view, which is a weaker claim: an array that does not run
		# to the end of its struct has bytes after it that are inside the view
		# and are not elements. Indexing one step past the end used to land on
		# whatever followed and report SITU_OK.
		count = (macro(self.prefix, struct.name, local, "COUNT")
		         if placement.array_count is not None
		         else f"{ident(self.prefix, struct.name, local, 'count')}"
		              f"(view{count_args})")

		inner = self.resolved.structs.get(nested or "")
		fixed = inner is not None and inner.layout.is_fixed_size

		if not fixed:
			# An element with no single size is walked rather than indexed:
			# `base + index * stride` needs a stride, and the whole point of
			# this shape is that there is not one. The walk is the terminated
			# run's, with the count as the stopping rule instead of a
			# condition -- which is what an HCI advertising report is, `num`
			# reports each carrying its own `data[data_length]`.
			#
			# This emitted `SIZE_FIXED` for a struct that has no such macro,
			# so `situc build` succeeded and the header did not compile. The
			# other three backends declined the construct and said so; C
			# answered on its own and answered with a name nothing defines
			# (26.36).
			if inner is None or not self._has_extent(inner):
				return lines + [
					f"/* No {ident(self.prefix, struct.name, local, 'at')}():"
					f" one `{nested}` cannot be",
					" * measured from its own bytes, so a run of them cannot be"
					" walked. */",
				]
			more, none = self._steps(placement)
			counted_body = [
				"{",
				f"\tuint32_t at = {base};",
				"\tuint32_t n  = 0u;",
				"",
				# A run the frame ends is counted by this walk: the loop
				# below stops where `_count` would, and asking it first
				# walked the whole run on every call -- `_next`, the
				# cursor that is meant to make a pass linear, made it
				# quadratic (26.1217).
				*([] if walked else [
					f"\tif (index >= {count}) {{",
					"\t\treturn SITU_ERR_BOUNDS;",
					"\t}",
					""]),
				f"\twhile ({more}) {{",
				"\t\tsitu_view_t element;",
				"\t\tuint32_t    size;",
				"",
				"\t\tif (situ_view_sub(view, at, situ_remaining_u32(view.limit, at), &element)"
				" != SITU_OK) {",
				"\t\t\tbreak;",
				"\t\t}",
				f"\t\tsize = {ident(self.prefix, nested or '', 'extent')}"
				f"(element{self._child_args(struct, placement, index='n')});",
				f"\t\tif ({none} || size > situ_remaining_u32(view.limit, at)) {{",
				"\t\t\t/* A zero-extent element would walk here forever, and"
				" one",
				"\t\t\t * running past the limit was never in this frame. */",
				"\t\t\tbreak;",
				"\t\t}",
				"\t\tif (n == index) {",
				"\t\t\treturn situ_view_sub(view, at, size, out);",
				"\t\t}",
				*self._step_over(placement, "index"),
				"\t}",
				"\treturn SITU_ERR_BOUNDS;",
				"}",
			]
			lines.extend([
				# WHAT THIS COSTS, because the capability map does not say.
				# `access=Sequential` is honest about the class and a reader
				# takes it for a constant: it means reaching element `index`
				# walks `index` elements, so a loop over every element is
				# quadratic. Measured on a run of 1024 four-byte elements,
				# 6.56 ms against 0.0056 ms for a cursor -- 1177 times, on a
				# four-kilobyte message (0060).
				#
				# `raidcfgd` reported the symptom from a tree of these and
				# wrote the cursor by hand; fuzznet did the same, and the
				# holder settled it (0060): `_next` below is that cursor.
				*(["/** Element `index`. An argument says how long each is, so"
				   " the first",
				   " * one's size finds any of them. */"]
				  if traverse.one_size(self.resolved.structs, placement) else [
				f"/** Element `index`, walked: these have no single size, so",
				" * there is no stride to index by.",
				" *",
				f" * O(index). A loop calling this for every element is",
				" * O(n^2); walk the run with "
				f"`{ident(self.prefix, struct.name, local, 'next')}` instead.",
				" */"]),
				f"static inline situ_err_t "
				f"{ident(self.prefix, struct.name, local, 'at')}"
				f"(situ_view_t view, uint32_t index, situ_view_t *out"
				f"{self._reaching_tail(struct, placement)})",
				*counted_body,
				*self._cursor_of(
					ident(self.prefix, struct.name, local, "next"),
					self._reaching_tail(struct, placement), counted_body),
				"",
				"/* How far the whole run reaches. The count says how many"
				" elements there",
				" * are and each one says how long it is, so this is the same"
				" walk with no",
				" * index to stop at -- and it is what places every member"
				" after the run.",
				" *",
				" * Without it the run fell through to the counted-array"
				" branch, which",
				" * multiplies the count by an element width: a run of `n`"
				" variable",
				" * records was measured as `n` bytes, and whatever followed"
				" it read the",
				" * middle of the run. The other three backends declined the"
				" member",
				" * instead, so the four disagreed about the schema as well"
				" (26.46). */",
			])
			# A run that ends at a sum adds as it steps, in place of counting
			# by a walk of its own and then taking it again (26.1980).
			adding = None
			if placement.tally_each is not None:
				held = tallies.parts(placement.size_expr or "")
				assert held is not None
				adding = self._tally_goal(struct, held[1])
			spanning = [
				f"static inline uint32_t "
				f"{ident(self.prefix, struct.name, local, 'span')}_from"
				# The wide tail although it takes a start: the walk's
				# condition calls this run's `_count`, which takes the
				# wide tail itself, so the body names the argument through
				# that call. `_extent_from` is the one `_from` in this
				# family that is genuinely narrow -- its body is the
				# child's extent call and nothing else (26.817).
				+ (f"(situ_view_t view, uint32_t start"
				   f"{self._reaching_tail(struct, placement)})"
				   if not self._descends(struct, nested or "") else
				   f"_at(situ_view_t view, uint32_t start, uint32_t depth"
				   f"{self._reaching_tail(struct, placement)})"),
				"{",
				"\tuint32_t at = start;",
				"\tuint32_t n  = 0u;",
				# The count once: asked in the loop's condition it was read
				# for every element, and bitcoin's outputs' count, behind the
				# inputs, walked them each time (26.1218).
				*(["\tuint64_t sum = 0u;",
				   f"\tconst uint32_t total = {adding};"] if adding else
				  [] if walked else [f"\tconst uint32_t total = {count};"]),
				"",
				# A run the frame ends is counted by this same walk, so asking
				# its `_count` in the loop's condition walked the run again
				# for every element: a Matroska document's 547 bytes cost
				# 92,971 instructions (26.1217). The walk ends it alone.
				("\twhile (at < view.limit) {" if walked else
				 f"\twhile ({'sum' if adding else 'n'} < total && {more}) {{"),
				"\t\tsitu_view_t element;",
				"\t\tuint32_t    size;",
				"",
				"\t\tif (situ_view_sub(view, at, situ_remaining_u32(view.limit, at), &element)"
				" != SITU_OK) {",
				"\t\t\tbreak;",
				"\t\t}",
				(f"\t\tsize = {ident(self.prefix, nested or '', 'extent')}"
				 f"(element{self._child_args(struct, placement, index='n')});"
				 if not self._descends(struct, nested or "") else
				 f"\t\tsize = {ident(self.prefix, nested or '', 'extent')}"
				 "_at(element, depth + 1u"
				 f"{self._child_args(struct, placement, index='n')});"),
				f"\t\tif ({none} || size > situ_remaining_u32(view.limit, at)) {{",
				"\t\t\tbreak;",
				"\t\t}",
				*self._step_over(placement, "total"),
				*([f"\t\tsum = sum + {self._tally_adds(struct, placement, inner_struct)};"]
				  if adding and inner_struct is not None else []),
				"\t}",
				"\treturn at - start;",
				"}",
			]
			lines.extend(spanning)
			lines.extend(self._marked_copy(struct, spanning))
			span_name = ident(self.prefix, struct.name, local, "span")
			lines.extend(self._span_entries(
				span_name, base, self._descends(struct, nested or ""),
				self._reaching_tail(struct, placement),
				self._reaching_call(struct, placement)))
			lines.extend(self._run_fits(struct, placement, local, base,
			                            count, nested))
			return lines

		lines.extend([
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, local, 'at')}"
			f"(situ_view_t view, uint32_t index, situ_view_t *out"
			f"{self._member_tail(struct, placement)})",
			"{",
			f"\tconst uint32_t stride = {macro(self.prefix, nested, 'SIZE_FIXED')};",
			f"\tconst uint32_t base   = {base};",
			"",
			f"\tif (index >= {count}) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"",
			"\treturn situ_view_sub(view, situ_element_u32(base, index, stride),"
			" stride, out);",
			"}",
		])
		if placement.tally_each is not None:
			# Its count is a walk, and `_at` holds an index to it (26.1984).
			lines.extend([
				"",
				"/** The element after the one `cursor` last handed out, or the",
				" * first for a zeroed cursor: SITU_OK with *out set,"
				" SITU_ERR_BOUNDS",
				" * once the run is over. `_at` counts the run on every call, and",
				" * this once, so a pass over the whole run is linear. */",
				f"static inline situ_err_t "
				f"{ident(self.prefix, struct.name, local, 'next')}"
				f"(situ_view_t view, situ_cursor_t *cursor, situ_view_t *out"
				f"{self._member_tail(struct, placement)})",
				"{",
				f"\tconst uint32_t stride = {macro(self.prefix, nested, 'SIZE_FIXED')};",
				"\tconst uint32_t index  = cursor->n;",
				f"\tconst uint32_t at     = index == 0u ? {base}"
				" : cursor->at + stride;",
				"",
				"\tif (index == 0u) {",
				f"\t\tcursor->total = {count};",
				"\t}",
				"\tif (index >= cursor->total",
				"\t    || situ_view_sub(view, at, stride, out) != SITU_OK) {",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				"\tcursor->at = at;",
				"\tcursor->n  = index + 1u;",
				"\treturn SITU_OK;",
				"}",
			])
		return lines

	def _named(self) -> set[str]:
		"""Every dotted path the schema writes anywhere, as it is written."""
		if self._named_paths is None:
			self._named_paths = traverse.dotted_names(self.schema)
		return self._named_paths

	def _reached_through(self, struct: ResolvedStruct,
			outer: Placement) -> list[str]:
		"""Whether the frame holds `held.t`, for a member placed `at` it
		where only `held` can say where `t` is (26.654, 26.1393)."""
		lines: list[str] = []
		named = {one.path for entry in struct.entries
		         for one in traverse.fields_placing(struct, entry.placement)}
		for entry in struct.entries:
			held  = entry.placement
			steps = local_name(struct, held).split(".")
			if held.path not in named or held.scalar is None \
					or f"{struct.name}.{steps[0]}" != outer.path \
					or not traverse.out_of_the_parents_reach(
						struct, self.resolved.structs, held) \
					or not plain_steps(struct, held, handed=True):
				continue
			below, owner, view, given = self._descent(
				self.resolved.structs[outer.type_name or ""], steps[1:-1],
				"one", "return 0;", given=self._handed_as(struct, outer),
				rest=True)
			found = self.resolved.find(f"{owner.name}.{steps[-1]}")
			assert found is not None
			start = self._base_expression(struct, outer)
			least = traverse.least_bytes(self.resolved.structs, outer)
			room  = f"situ_remaining_u32(view.limit, {start})"
			width = self._scalar_bytes(held.scalar)
			own   = found.placement
			fits  = self._fits(owner, own, width) \
				or f"situ_in_bounds(view, {own.offset_bytes}u, {width}u)"
			# Its own arguments are what it was handed on the way.
			fits  = self._in_given(re.sub(r"\bview\b", view, fits), given)
			lines += [
				"",
				"static inline int"
				f" {ident(self.prefix, struct.name, c_name('.'.join(steps)), 'in_frame')}"
				f"(situ_view_t view{self._reaching_tail(struct, outer)})",
				"{",
				"\tsitu_view_t one;",
				*[f"\tsitu_view_t in{depth};" for depth in range(len(steps) - 2)],
				"",
				# The frame's rest and not `held`'s accessor, which asks for
				# the whole of it where one field is in question.
				"\tif (" + (f"{room} < {least}u\n\t    || " if least else "")
				+ f"situ_view_sub(view, {start}, {room}, &one) != SITU_OK) {{",
				"\t\treturn 0;",
				"\t}",
				*below,
				f"\treturn {fits};",
				"}",
			]
		return lines

	def _values_through(self, struct: ResolvedStruct,
			outer: Placement) -> list[str]:
		"""`h.n`'s read, for a varint of a nested struct an expression names.

		From where the caller says `h` starts, by `h`'s own `_value`, and zero
		where the frame does not reach it, as any read of a length that is not
		there (26.920).
		"""
		lines: list[str] = []
		least = traverse.least_bytes(self.resolved.structs, outer)
		for entry in struct.entries:
			held = entry.placement
			if read_through_its_struct(struct, held) is not outer:
				continue
			local = local_name(struct, held)
			# No expression reads it, or one does by this path in another
			# struct, where it is a number (26.1881).
			if held.varint is None and (held.scalar is None
			                            or local not in self._named()):
				continue
			# Nor below a struct placed by `at`, whose view wants the message:
			# an expression may not name what is in one (26.1886).
			if any(one.placement.located is not None
			       and held.path.startswith(f"{one.placement.path}.")
			       for one in struct.entries):
				continue
			ctype = "int64_t" if _reads_signed(held) else "uint64_t"
			steps = local.split(".")[1:]
			which = ("value" if held.varint is not None
			         or held.radix is not None else "get")
			below, owner, view, given = self._descent(
				self.resolved.structs[outer.type_name or ""], steps[:-1],
				"one", "return 0;", given=self._handed_as(struct, outer),
				rest=True)
			found = self.resolved.find(f"{owner.name}.{steps[-1]}")
			assert found is not None
			handed = self._given_args(owner, found.placement, given)
			lines += [
				"",
				f"static inline {ctype}"
				f" {ident(self.prefix, struct.name, c_name(local), 'value_at')}"
				f"(situ_view_t view, uint32_t at{self._handed_tail(struct, outer)})",
				"{",
				"	situ_view_t one;",
				*[f"	situ_view_t in{depth};" for depth in range(len(steps) - 1)],
				"",
				"	if (" + (f"situ_remaining_u32(view.limit, at) < {least}u\n"
				           "	    || " if least else "")
				+ "situ_view_sub(view, at, situ_remaining_u32(view.limit, at),"
				" &one) != SITU_OK) {",
				"		return 0;",
				"	}",
				*below,
				f"	return {ident(self.prefix, owner.name, c_name(steps[-1]), which)}"
				f"({view}{handed});",
				"}",
			]
		return lines

	def _elements_through(self, struct: ResolvedStruct,
			outer: Placement) -> list[str]:
		"""`h.table[k].len` and `h.opt.len`, each read this struct's members
		make of a run or an arm in the struct at `outer`: over that struct's
		own view from where the caller says it starts, and 0 where the frame
		does not hold the least it takes (26.1939)."""
		lines: list[str] = []
		for read in elements.reads_through(struct.name, outer,
		                                   self.resolved.structs):
			views = ["view", *(f"in{depth}"
			                   for depth in range(len(read.through)))]
			below: list[str] = []
			owner = struct
			for depth, holder in enumerate(read.through):
				at    = "at" if depth == 0 else re.sub(
					r"\bview\b", views[depth],
					self._base_expression(owner, holder))
				room  = f"situ_remaining_u32({views[depth]}.limit, {at})"
				least = traverse.least_bytes(self.resolved.structs, holder)
				below += [
					"\tif (" + (f"{room} < {least}u\n\t    || " if least else "")
					+ f"situ_view_sub({views[depth]}, {at}, {room},"
					f" &{views[depth + 1]}) != SITU_OK) {{",
					"\t\treturn 0;",
					"\t}",
				]
				owner = self.resolved.structs[holder.type_name]
			lines += [
				"",
				f"static inline {'int64_t' if read.signed else 'uint64_t'}"
				f" {self._element_name(struct, read)}"
				"(situ_view_t view, uint32_t at"
				+ (", int64_t which" if read.arm is None else "") + ")",
				"{",
				*[f"\tsitu_view_t {one};" for one in views[1:]],
				"",
				*below,
				"\treturn " + re.sub(r"\bview\b", views[-1], self._element_of(
					owner, read, "which" if read.arm is None else "0",
					"view")) + ";",
				"}",
			]
		return lines

	def _sub_view(self, struct: ResolvedStruct, placement: Placement) -> list[str]:
		"""A sub-view of a nested struct.

		`SIZE_FIXED` only exists where a struct has one size, so nesting a
		variable one emitted a reference to a macro that was never defined --
		since nested structs and variable structs both existed, and found by
		the first schema that nested one.
		"""
		nested = placement.type_name
		base   = self._base_expression(struct, placement)
		inner  = self.resolved.structs.get(nested)
		name   = ident(self.prefix, struct.name,
		               c_name(self._local(struct, placement)), "view")

		if (inner is not None and not inner.layout.is_fixed_size
				and self._has_extent(inner)):
			extent = ident(self.prefix, nested, "extent")
			site   = ident(self.prefix, struct.name,
			               c_name(self._local(struct, placement)), "extent")
			# A nested member of a type that can contain this one: the
			# helper carries the depth on, exactly as a run's span does.
			# Without it the cycle's counter reset here and `[depth]` bought
			# nothing at all for a mutual pair.
			deep   = self._descends(struct, nested or "")
			# The member's own tail, where what it hands the child names
			# one of this struct's arguments (0068 step 5).
			#
			# TWO questions, not one, which cost 26.817. `_from` takes the
			# offset as a parameter, so it reaches an argument only through
			# what it hands the child; `_extent` and `_extent_at` derive
			# the offset, and `_base_expression` renders that call with the
			# struct's whole argument list. So the narrow pair is `_from`'s
			# and every call to it, and the wide pair is the other two's.
			# One tail for all three over-declared `_from`, which is an
			# unused parameter and an error under this project's flags.
			tail   = self._handed_tail(struct, placement)
			handed = self._handed_call(struct, placement)
			reach  = self._reaching_tail(struct, placement)
			taken  = (f"(situ_view_t view, uint32_t depth{reach})" if deep
			          else f"(situ_view_t view{reach})")
			args   = self._child_args(struct, placement)
			passed = f"{extent}_at(whole, depth + 1u{args})" if deep \
			         else f"{extent}(whole{args})"
			# `_from` takes the offset its caller already has, which is what
			# makes an offset chain one forward pass instead of a tree.
			# Without it `_offset(k)` sums `_extent(i)` for every earlier
			# member, and each `_extent(i)` re-derived `_offset(i)` -- so the
			# cost went as 3^k and `raidcfgd` measured 3,000,000 calls and
			# 573 ms for one decode of a struct with ten variable members
			# (26.555). The `_from` shape is not new here: a delimited
			# member's `_span_from` has had it for the same reason, and the
			# comment there says "a loop over M members costs M^2 scans while
			# reading as one pass".
			#
			# `base` is also hoisted into a local. The expression is a call,
			# and writing it twice in one `situ_view_sub(view, base,
			# remaining(limit, base), ...)` doubled the whole subtree beneath
			# it -- the difference between 3^k and 2^k, before the `_from`
			# form removes the exponent altogether.
			plain = [] if deep else [
				f"/* How many bytes `{placement.name}` occupies, measured at an",
				" * offset the caller already knows. Summing these forward is",
				" * what keeps an offset chain linear. */",
				f"static inline uint32_t {site}_from(situ_view_t view,"
				f" uint32_t base{tail})",
				"{",
				"\tsitu_view_t whole;",
				"",
				"\tif (situ_view_sub(view, base, "
				"situ_remaining_u32(view.limit, base), &whole)"
				" != SITU_OK) {",
				"\t\treturn 0u;",
				"\t}",
				f"\treturn {extent}(whole{args});",
				"}",
				"",
			]
			# The same offset in hand for a type that recurses, which an
			# extent measuring by cursor is the one caller of (26.909).
			held = [
				f"static inline uint32_t {site}_from_at(situ_view_t view,"
				f" uint32_t base, uint32_t depth{tail})",
				"{",
				"\tsitu_view_t whole;",
				"",
				"\tif (situ_view_sub(view, base, "
				"situ_remaining_u32(view.limit, base), &whole)"
				" != SITU_OK) {",
				"\t\treturn 0u;",
				"\t}",
				f"\treturn {passed};",
				"}",
				"",
			] if deep and self._cursor(struct) is not None else []
			return plain + held + self._marked_copy(struct, plain + held) + [
				f"/* How many bytes `{placement.name}` occupies here. The",
				" * member after it starts at the end of this, and that was a",
				f" * constant zero until `{nested}` stopped having one size --",
				" * so the next member was placed on top of this one. */",
				f"static inline uint32_t {site}"
				+ ("_at" if deep else "") + taken,
				"{",
			] + ([
				f"\treturn {site}_from(view, {base}{handed});",
				"}",
			] if not deep else [
				f"\tconst uint32_t base = {base};",
				"\tsitu_view_t whole;",
				"",
				"\tif (situ_view_sub(view, base, "
				"situ_remaining_u32(view.limit, base), &whole)"
				" != SITU_OK) {",
				"\t\treturn 0u;",
				"\t}",
				f"\treturn {passed};",
				"}",
			]) + ([
				"",
				f"static inline uint32_t {site}(situ_view_t view{reach})",
				"{",
				f"\treturn {site}_at(view, 0u"
				f"{self._reaching_call(struct, placement)});",
				"}",
			] if deep else []) + [
				"",
				f"/* `{placement.name}` has no one size, so its extent is read",
				" * from the bytes. The sub-view is taken twice: once over what",
				" * is left, to give the extent function something to measure,",
				" * and once at the size it reports. */",
				f"static inline situ_err_t {name}(situ_view_t view, "
				f"situ_view_t *out{self._member_tail(struct, placement)})",
				"{",
				f"\tconst uint32_t base = {base};",
				"\tsitu_view_t whole;",
				"\tsitu_err_t  e;",
				"",
				"\te = situ_view_sub(view, base, "
				"situ_remaining_u32(view.limit, base), &whole);",
				"\tif (e != SITU_OK) {",
				"\t\treturn e;",
				"\t}",
				# A type that can contain this one is sized by the helper
				# above, one level down, as the other three size it. Sized
				# here from depth zero its view had a level more of the
				# message than the extent placing the next member counted,
				# so past `[depth]` C alone read a view of 20 bytes where
				# the rest read 12, and called it malformed where they
				# called it short (26.904).
				# Fewer bytes than the struct can ever take is no struct:
				# after a run the frame cut, `base` is the frame's end and
				# the extent of nothing came back as an empty view all
				# four backends handed out (26.1466).
				(f"\tconst uint32_t size = {site}(view"
				 f"{self._reaching_call(struct, placement)});" if deep
				 else f"\tconst uint32_t size = {extent}(whole{args});"),
				# The number, not `SIZE_MIN`: a struct that can contain
				# itself declares no such macro (cbor's `item`).
				*([f"\tif (size < {floor}u) {{",
				   "\t\treturn SITU_ERR_BOUNDS;",
				   "\t}"] if (floor := traverse.size_floor(
				       self.resolved.structs, nested)) else []),
				"\treturn situ_view_sub(view, base, size, out);",
				"}",
			]

		if inner is not None and not inner.layout.is_fixed_size:
			return [
				f"/* No sub-view for `{placement.name}`: one `{nested}` has no",
				" * extent this build can compute, so where it ends is not",
				" * known and nothing after it can be placed. */",
			]

		# A nested member's offset can be a sum that reaches an argument
		# (0050), and both signatures here were hard-coded with no tail --
		# so `struct frame { parameter u8 n [stream]; u8 body[n]; head
		# hdr; }` emitted `situ_frame_hdr_offset(view, arg_n)` inside a
		# function that never declared `arg_n`. A THIRD shape past the two
		# `_argument_tail`'s docstring names, and the only one of the three
		# an ordinary schema reaches: a fixed header after a variable body
		# is a normal thing to write.
		#
		# Conditional rather than uniform, which is the accessor rule --
		# the tail goes where the arithmetic reaches the argument, so a
		# signature says which accessors depend on the caller's fact.
		return [
			f"static inline situ_err_t {name}(situ_view_t view, "
			f"situ_view_t *out{self._member_tail(struct, placement)})",
			"{",
			f"\treturn situ_view_sub(view, {base}, "
			f"{macro(self.prefix, nested, 'SIZE_FIXED')}, out);",
			"}",
		]

	def _run_word(self, struct: ResolvedStruct, placement: Placement,
			local: str, taken: str) -> list[str]:
		"""A byte-run enum's bytes as one word, for a variant switching on
		it (26.1468): first byte most significant, as each case is folded,
		and zero where `_ptr` has no bytes to give."""
		width = traverse.run_word(self.resolved.layout.env.byte_enums,
		                          placement)
		if width is None:
			return []
		kind = "uint32_t" if width <= 4 else "uint64_t"
		ptr  = ident(self.prefix, struct.name, local, "ptr")
		held = taken.split(",")[0].split()[-1]
		args = self._member_args(struct, placement)
		return [
			f"/* `{placement.name}` as the word a variant compares its cases"
			" with: the",
			" * bytes first to last, the first most significant. */",
			f"static inline {kind} "
			f"{ident(self.prefix, struct.name, local, 'word')}({taken})",
			"{",
			f"	const uint8_t *p = {ptr}({held}{args});",
			f"	{kind} word = 0u;",
			"	if (p == NULL) {",
			"		return 0u;",
			"	}",
			f"	for (uint32_t i = 0u; i < {width}u; i++) {{",
			f"		word = ({kind})(word << 8) | p[i];",
			"	}",
			"	return word;",
			"}",
		]

	def _array(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		placement = entry.placement
		local     = c_name(self._local(struct, placement))
		scalar    = placement.scalar
		count     = placement.array_count
		assert scalar is not None

		# A RUN WHOSE LENGTH THIS VIEW CANNOT READ gets no accessors, which
		# is what C++, Rust and Python already do (26.440). `u8 body[len]`
		# inside a sealed region is driven by a field inside that region,
		# and the count path substituted `array_count or 0` for it -- so
		# `_len` was emitted returning `situ_min_u32((uint32_t)0u, ...)`,
		# zero for every message. Declining is the honest answer and the
		# one the other three give.
		#
		# `_length_is_readable` and NOT `_has_length`, which is weaker on
		# purpose: `_has_length` is already False for `payload[remaining]`,
		# whose length has no closed form and is nonetheless perfectly
		# resolvable as the rest of the frame. Gating on it declined tcp's
		# payload, icmp's, mqtt's and three more -- measured against HEAD
		# before this line was narrowed.
		if count is None and not self._length_is_readable(struct, placement):
			return [f"/* {placement.path}: this backend cannot resolve its"
			        " length. */"]

		gate  = self._gate_type(struct, placement)
		taken = (f"{gate} gate" if gate else "situ_view_t view") \
		        + self._member_tail(struct, placement)
		held  = "gate.view" if gate else "view"

		lines = []
		if count is not None:
			lines.append(
				f"#define {macro(self.prefix, struct.name, local, 'COUNT')} {count}u")
		else:
			# A run-time length: the count comes from the field that drives it,
			# and `remaining` measures to the end of the view.
			#
			# Clamped to what the view holds, because the field is the
			# message's. `u8 opts[hdr.length]` with a `u16` length claims up to
			# 65535 bytes, and this returned that number beside a pointer at
			# the frame base -- so a caller reading `ptr(view)[len(view) - 1]`
			# read 65 kilobytes past a 32-byte frame. Section 20.2 amortises
			# the bounds check at the frame boundary, and that argument holds
			# only for offsets the frame is known to contain; a length the
			# message chooses is not one.
			#
			# `validate` is where a malformed message is *reported*. This is
			# what keeps the accessor safe for a caller who did not ask.
			# Clamped to the pin as well as to the view. A pinned member
			# holds N bytes whatever the length field says, so a declared 127
			# inside a 16-byte pin is 16 here -- and `validate` is where the
			# 127 is reported as malformed. Without this the accessor handed
			# back a length reaching past the member into whatever follows,
			# which the four-backend differential caught the moment a pinned
			# member existed to catch it on (0039).
			declared = self._length_expression(struct, placement, held)
			lines.extend([
				f"static inline uint32_t "
				f"{ident(self.prefix, struct.name, local, 'len')}({taken})",
				"{",
				f"\treturn situ_min_u32({declared},",
				f"\t\tsitu_remaining_u32({held}.limit, "
				f"{self._base_expression(struct, placement, gated=gate is not None)}));",
				"}",
			])

		if scalar.bits == BITS_PER_BYTE:
			# A byte array is the bytes: MemoryIdentical, so a pointer is safe
			# and is what callers actually want.
			lines.extend(self._address_note(entry))
			# Unless the member is not there. A counted array at a dynamic
			# offset has a fixed extent and an offset the message chose, so
			# "the frame contains it" is not something the acquiring bounds
			# check established -- `packet.tag` is sixteen bytes after a
			# region a header field sizes, and a `0xffff` there put the
			# pointer past the end of the view.
			fits = (self._fits(struct, placement, count, held,
			                   gate is not None)
			        if count is not None else None)
			body = (f"\treturn situ_base({held}) + "
			        f"{self._base_expression(struct, placement, gated=gate is not None)};"
			        if fits is None else
			        f"\treturn {fits}\n\t\t? situ_base({held}) + "
			        f"{self._base_expression(struct, placement, gated=gate is not None)}"
			        "\n\t\t: NULL;")
			lines.extend([
				*([] if fits is None else [
					"/* NULL where the member does not fit the view: its offset"
					" is a sum",
					" * of lengths the message chose, so the frame is not known"
					" to hold",
					" * it. `validate` reports such a message as malformed"
					" (26.27). */",
				]),
				f"static inline uint8_t *"
				f"{ident(self.prefix, struct.name, local, 'ptr')}({taken})",
				"{",
				*self._argument_unused(struct, taken, body),
				body,
				"}",
			])
			lines.extend(self._nul_length(struct, placement, local, taken, held,
			                              gate is not None))
			lines.extend(self._run_word(struct, placement, local, taken))
			return lines

		lines.extend([
			f"/* No pointer accessor: the element type is {placement.type_name},",
			" * which is ValueConverted, so a pointer into it would alias bytes",
			" * that are not the value. Index the elements individually. */",
		])
		if count is None:
			# How many elements are *here*, which is not how many the message
			# claims: `_len` is already clamped to the view, and dividing it is
			# what turns that clamp into a loop bound a caller can trust. The
			# three other backends emit the same name for the same reason.
			# With the arguments its `_len` takes, which the count takes too:
			# `u16 values[n]` with `n` a parameter called `_len(view)` and
			# did not compile (26.1330).
			lines.extend([
				f"static inline uint32_t "
				f"{ident(self.prefix, struct.name, local, 'count')}({taken})",
				"{",
				"\treturn " + self._elements_here(
					struct, placement,
					f"{ident(self.prefix, struct.name, local, 'len')}"
					f"({'gate' if gate else 'view'}"
					f"{self._member_args(struct, placement)})", held) + ";",
				"}",
			])
		lines.extend(self._indexed_element(struct, entry, local, scalar,
		                                   taken, held, gate is not None))
		return lines

	def _elements_here(self, struct: ResolvedStruct, placement: Placement,
			size: str, held: str = "view") -> str:
		"""How many elements of a counted run `size` bytes hold.

		A bit run's last byte may hold more than the message counted, three
		nibbles taking two bytes, so its count is held to the message's as
		well (26.1837).
		"""
		assert placement.scalar is not None
		width = placement.scalar.bits
		if not traverse.bit_run(placement):
			return f"{size} / {width // BITS_PER_BYTE}u"
		fit = f"(uint32_t)((uint64_t){size} * 8u / {width}u)"
		if placement.array_count is None and placement.sized_by == "remaining":
			return fit
		count = self._count_expression(struct, placement, held)
		return f"situ_min_u32((uint32_t){count},\n\t\t{fit})"

	def _indexed_element(self, struct: ResolvedStruct, entry: Resolved,
			local: str, scalar: ScalarType, taken: str = "situ_view_t view",
			held: str = "view", gated: bool = False) -> list[str]:
		placement = entry.placement
		ctype     = self._field_ctype(placement)
		stride    = scalar.bits // BITS_PER_BYTE
		getter    = ident(self.prefix, struct.name, local, "get")

		# Through the gate where there is one. This took a plain view whatever
		# the member was, so every element of a `u16 x[4]` inside a `sealed`
		# region was readable without the verification token -- section 14.3's
		# one claim, and the map beside it saying `stage = VerifyGated` about
		# the same member. The scalar next to it in the same region needs the
		# gate; only the indexed path did not, because it is the one accessor
		# family that was written without one.
		base = self._base_expression(struct, placement, gated=gated)
		load = self._run_element(scalar, placement,
		                         f"situ_base({held}) + {base}")

		# A constant count at a constant offset is what section 20.2 amortises:
		# the frame was sized around it at acquisition, so every element is
		# known to be here and the index is the caller's business, as it is for
		# any C array.
		#
		# Neither of those holds when the message decides. `u16 a[n]` with an
		# `n` of 200 in an eight-byte frame handed back element 99 from four
		# hundred bytes past the end -- and a caller looping to `n` is doing
		# what the schema says. Invariant 41: an accessor whose extent comes
		# from the data carries its own bound.
		# The arguments the signature takes and the element's address does
		# not read are `(void)`: a run its parameter counts reads it only in
		# `_len` and `_count`, and the getter beside them did not compile
		# under `-Werror` (26.1330).
		if placement.array_count is not None and placement.offset_bits is not None:
			body = [f"\treturn ({ctype})({load});"]
			return [
				f"static inline {ctype} {getter}({taken}, uint32_t index)",
				"{",
				*self._argument_unused(struct, taken, *body),
				*body,
				"}",
			]

		if traverse.bit_run(placement):
			counted = (f"{placement.array_count}u"
			           if placement.array_count is not None else
			           f"{ident(self.prefix, struct.name, local, 'count')}"
			           f"({'gate' if gated else 'view'}"
			           f"{self._member_args(struct, placement)})")
			holds = f"index < {counted}"
			if placement.array_count is not None:
				holds += (f" && situ_in_bounds({held}, {base}, "
				          f"{traverse.fixed_run_bytes(placement)}u)")
		else:
			holds = (f"situ_in_bounds({held},"
			         f" situ_element_u32({base}, index, {stride}u), {stride}u)")
		body = [
			f"\treturn {holds}",
			f"\t\t? ({ctype})({load})",
			f"\t\t: ({ctype})0;",
		]
		return [
			"/* Zero where the element is not in the view: the count is the"
			" message's",
			" * and the frame was not sized around it. `validate` reports such a",
			" * message as malformed (26.27). */",
			f"static inline {ctype} {getter}({taken}, uint32_t index)",
			"{",
			*self._argument_unused(struct, taken, *body),
			*body,
			"}",
		]

	# -- scalars --------------------------------------------------------

	def _versioned_get(self, struct: ResolvedStruct, placement: Placement,
			ctype: str, taken: str, load: str,
			fits: str | None = None) -> list[str]:
		"""A member present only from a given version (section 19.4).

		Out-parameter and an error, because there is no value to return when
		the field is not there. A getter returning whatever follows would hand
		back the bytes of some later member, or of another message entirely --
		which is the bug this construct exists to make impossible, so it is
		not available to write.

		The offset is still a constant. `[since]` is append-only, so nothing
		before this member can move; what varies is only whether the bytes are
		present, and that is one comparison against a field at a known offset.

		**Except behind a member the message sizes** (26.770): `u8 n; u8
		d[n]; u16 x [since = 2];` places `x` where `n` says, and a version-2
		message that stops after `d` held no `x` -- the load read past the
		frame. `fits` is the guard every other scalar the message places
		has, answering zero where it does not fit (26.27, 26.73).
		"""
		assert placement.since is not None and placement.version_field is not None

		local   = c_name(self._local(struct, placement))
		held    = self._taken_view(taken)
		version = self._version(struct, placement, held)

		self._emitted.add(placement.path)

		return [
			f"/* Present from version {placement.since}. Reading it from an "
			f"earlier message",
			" * would return the bytes of whatever follows, so this reports"
			" rather",
			" * than guesses. The offset is a constant either way: `[since]` is",
			" * append-only, so nothing ahead of this member can move. */",
			f"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, local, 'get')}"
			f"({taken}, {ctype} *out)",
			"{",
			f"	if ({version} < {placement.since}u) {{",
			"		return SITU_ERR_VERSION;",
			"	}",
			*self._versioned_bounds(placement, held),
			*([f"	if (!{fits}) {{",
			   "		/* Zero where it does not fit: its offset is the"
			   " message's (26.27). */",
			   f"		*out = ({ctype})0;",
			   "		return SITU_OK;",
			   "	}"] if fits else []),
			f"	*out = ({ctype})({load});",
			"	return SITU_OK;",
			"}",
		]

	@staticmethod
	def _taken_view(taken: str) -> str:
		"""The view a signature's parameter names: `gate.view` for a gate.

		A versioned member inside a sealed region takes the gate, and its
		version test and bounds check named `view`, which is not in scope
		there -- the generated C did not compile (26.764). The version field
		itself is outside the region and plaintext, so reading it through
		the gate's view is reading it where it is.
		"""
		return "gate.view" if taken.endswith(" gate") else "view"

	def _versioned_bounds(self, placement: Placement,
			held: str = "view") -> list[str]:
		"""And the frame has to hold it, which the acquiring check did not say.

		The one place 20.2's argument does not reach. Every other
		constant-offset member is inside the frame because the view refused a
		buffer shorter than the struct's minimum -- and a versioned struct's
		minimum is its *first* version's, three bytes for `edges.versioned`.
		A message declaring version 2 in three bytes is a well-formed question
		about a member that is not there, and the getter read four bytes past
		the frame to answer it.

		Found by handing the four backends a short buffer with a large version
		byte: C read past the view, Rust panicked in `read_be`. The version
		test alone was the whole check in all four.
		"""
		width = self._scalar_bytes(placement.scalar) if placement.scalar else 0
		if not width or placement.offset_bits is None:
			return []
		return [
			f"\tif (!situ_in_bounds({held}, {placement.offset_bytes}u,"
			f" {width}u)) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
		]

	def _scalar_get(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		placement = entry.placement
		scalar    = placement.scalar
		if scalar is None:
			return []

		local  = c_name(self._local(struct, placement))
		ctype  = self._field_ctype(placement)
		getter = ident(self.prefix, struct.name, local, "get")
		gate   = self._gate_type(struct, placement)
		taken  = (f"{gate} gate" if gate else "situ_view_t view") \
		         + self._member_tail(struct, placement)
		base   = self._value_base(struct, placement, gated=gate is not None)
		load   = self._load_expression(scalar, placement, base,
		                               offset=self._value_offset(placement))

		# A scalar whose offset the message decides answers zero where it does
		# not fit, rather than reading whatever is at that address. The value
		# is wrong either way; one of the two is also a read past the frame.
		fits = self._fits(struct, placement, self._scalar_bytes(scalar),
		                  "gate.view" if gate else "view", gate is not None)

		if placement.since is not None:
			lines = self._versioned_get(struct, placement, ctype, taken, load,
			                            fits)
		elif fits is not None:
			lines = [
				f"/* Zero where the member does not fit the view: its offset is"
				" a sum of",
				" * lengths the message chose, so the frame is not known to"
				" hold it, and",
				" * `validate` reports such a message as malformed"
				" (26.27). */",
				f"static inline {ctype} {getter}({taken})",
				"{",
				f"\treturn {fits}",
				f"\t\t? ({ctype})({load})",
				f"\t\t: ({ctype})0;",
				"}",
			]
		else:
			lines = [
				f"static inline {ctype} {getter}({taken})",
				"{",
				f"\treturn ({ctype})({load});",
				"}",
			]

		if any(placement.path == held.path for held in self._reads(struct)):
			lines = [*lines, *self._getter_from(struct, placement, getter,
			                                    "\n".join(lines))]

		# A pointer accessor is offered only where the value is literally the
		# bytes. Section 20.2: never hand out a pointer into a converted field.
		if (entry.vector.get(Axis.REPR).base == "MemoryIdentical"
				and not scalar.is_bit_packed
				and placement.kind != "marker"
				and placement.type_name not in self.enums):
			lines.extend(self._address_note(entry))
			lines.extend([
				f"static inline {self._ctype(scalar)} *"
				f"{ident(self.prefix, struct.name, local, 'ptr')}({taken})",
				"{",
				f"\treturn ({self._ctype(scalar)} *)"
				f"({'situ_base(gate.view)' if gate else 'situ_base(view)'} + "
				f"{self._base_expression(struct, placement, gated=gate is not None)});",
				"}",
			])

		return lines

	def _getter_from(self, struct: ResolvedStruct, placement: Placement,
			getter: str, text: str) -> list[str]:
		"""The accessor again, for a caller that knows where the field is.

		Its offset is every member in front of it measured over, and the one
		caller of this has just measured them (26.909).
		"""
		offset = self._base_expression(struct, placement)
		start  = text.index("static inline")
		held   = re.sub(rf"\b{getter}\(.*\)\n", f"{getter}_from(situ_view_t"
		                " view, uint32_t at)\n", text[start:], count=1)
		return ["", *held.replace(offset, "at").split("\n")]

	def _scalar_set(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		placement = entry.placement
		scalar    = placement.scalar
		if scalar is None:
			return []

		refusal = self._setter_refusal(entry)
		if refusal is not None:
			return refusal

		# A field that drives a length gets one setter, not two: writing it
		# moves later members, so it has to bump the generation. The shifting
		# setter at the end of this struct's section is that one.
		local_path = self._local(struct, placement)
		if local_path in self._drivers(struct):
			return [
				f"/* No plain setter: `{local_path}` decides where later members",
				" * start, so writing it must invalidate outstanding views. Use",
				f" * {ident(self.prefix, struct.name, c_name(local_path), 'set')}(),",
				" * which takes the message and bumps its generation. */",
			]

		# A covered field gets one setter, not two: writing it leaves something
		# stale, so it has to mark the message dirty. The coverage-aware setter
		# at the end of this struct's section is that one.
		if placement.covered_by:
			return [
				f"/* No plain setter: `{placement.name}` is covered by "
				f"{', '.join(placement.covered_by)}, so",
				f" * writing it leaves {self._coverage_noun(struct, placement)}"
				" stale. Use",
				f" * {ident(self.prefix, struct.name, c_name(self._local(struct, placement)), 'set')}(),",
				" * which takes the message and marks the bit. */",
			]

		local = c_name(self._local(struct, placement))
		ctype = self._field_ctype(placement)
		setter = ident(self.prefix, struct.name, local, "set")
		# Where this member's own arithmetic reaches the caller's argument
		# (0050). A setter is the read's mirror: it stores at the offset the
		# getter loads from, so the two take the same fact or they write
		# somewhere the getter does not look.
		taken = "situ_view_t view" + self._member_tail(struct, placement)

		base  = self._value_base(struct, placement)
		store = self._store_statement(scalar, placement, base, "value",
		                              offset=self._value_offset(placement))

		# A versioned field is not there to be written in an older message,
		# and writing it anyway puts these bytes past the end of that message
		# -- into whatever the caller's buffer holds next. The getter refused
		# this from the start and the setter did not, which is the asymmetry
		# worth naming: reading the wrong bytes is a wrong answer, and writing
		# them is somebody else's data.
		if placement.since is not None and placement.version_field is not None:
			version = self._version(struct, placement, self._taken_view(taken))
			versioned_fits = self._fits(struct, placement,
			                            self._scalar_bytes(scalar),
			                            self._taken_view(taken))
			return [
				f"/* Present from version {placement.since}. Writing it to an "
				f"earlier message",
				" * would put these bytes past that message's end, so this"
				" refuses. */",
				f"static inline situ_err_t {setter}({taken}, "
				f"{ctype} value)",
				"{",
				f"\tif ({version} < {placement.since}u) {{",
				"\t\treturn SITU_ERR_VERSION;",
				"\t}",
				# The declared version is the message's claim, not a fact about
				# the buffer: `ver = 2` in three bytes passed this and wrote
				# four bytes past the frame. Same check as the getter, and the
				# side it matters more on.
				*self._versioned_bounds(placement, self._taken_view(taken)),
				# ...and where the MESSAGE places it, the 26.27 guard every
				# other setter at a dynamic offset has: a version-2 message
				# that stops after `d[n]` holds no `x`, and this stored past
				# it (26.770).
				*([f"\tif (!{versioned_fits}) {{",
				   "\t\treturn SITU_OK;\t/* does nothing where it does not"
				   " fit (26.27) */",
				   "\t}"] if versioned_fits else []),
				f"\t{store}",
				"\treturn SITU_OK;",
				"}",
			]

		# A write at an offset the message chose is the same hole as a read,
		# and worse: reading past the frame is a wrong answer and writing past
		# it is somebody else's data. The setter has no error channel, so it
		# does nothing -- and `validate` is where the caller learns why.
		fits = self._fits(struct, placement, self._scalar_bytes(scalar))
		# A value whose first byte the reader skips is not written: the
		# reader would pass over it and take the next byte for this member,
		# and a setter with no error channel can only decline (26.1432).
		lead = skipped_lead(placement)
		kept = None if lead is None else " && ".join(
			f"(((uint64_t)value >> {lead[1]}) & 0xFFu) != 0x{byte:02X}u"
			for byte in lead[0])
		skip_note = [] if kept is None else [
			"/* Writes nothing for a value whose first byte its reader skips:",
			" * the reader would pass over it and read the next byte as this",
			" * member (26.1432). */"]
		if fits is not None and kept is not None:
			fits = f"{fits} && {kept}"
		if fits is not None:
			return [*skip_note,
				"/* Does nothing where the member does not fit the view: its"
				" offset is a",
				" * sum of lengths the message chose, and writing past the"
				" frame is",
				" * somebody else's data. `validate` reports such a message"
				" (26.27). */",
				f"static inline void {setter}({taken}, {ctype} value)",
				"{",
				f"\tif ({fits}) {{",
				f"\t\t{store}",
				"\t}",
				"}",
			]

		if kept is not None:
			return [*skip_note,
			        f"static inline void {setter}({taken}, {ctype} value)",
			        "{", f"\tif ({kept}) {{", f"\t\t{store}", "\t}", "}"]
		return [
			f"static inline void {setter}({taken}, {ctype} value)",
			"{",
			f"\t{store}",
			"}",
		]

	def _address_note(self, entry: Resolved) -> list[str]:
		"""Say how long a pointer stays good.

		The pointer is valid now; what varies is what invalidates it. Section
		11.1's address axis exists to answer exactly that, so the answer belongs
		beside the accessor rather than only in the map.
		"""
		address = entry.vector.get(Axis.ADDRESS).base

		if address == "Stable":
			return []

		if address == "FrameStable":
			return ["/* The returned pointer is valid while the enclosing frame's",
			        " * base does not move. */"]

		return ["/* The returned pointer is invalidated by any write that changes",
		        " * the length of what precedes this field; see the INVALIDATION",
		        " * note on this struct's view accessor. */"]

	def _setter_refusal(self, entry: Resolved) -> list[str] | None:
		"""Explain a missing setter, in the header, where it will be looked for.

		A missing setter with no explanation is hostile (project.md section 4).
		The text is the same blame chain `situc explain` prints.
		"""
		mutate = entry.vector.get(Axis.MUTATE)
		if mutate.base in ("InPlaceFixed", "InPlaceSlack"):
			return None

		lines = [f"/* No setter: mutate is {mutate.render()}."]
		for weakening in entry.blame(Axis.MUTATE):
			lines.append(f" *   caused by: {weakening.rule.construct}")
			lines.append(f" *              {weakening.effect.because}")
			if weakening.rule.remedy:
				lines.append(f" *   remedy:    {weakening.rule.remedy}")
		lines.append(" */")
		return lines

	def _load_expression(self, scalar: ScalarType, placement: Placement,
			base: str, offset: int | None = None,
			bits: str | None = None) -> str:
		"""The value the field means, which is not always the bits it holds.

		BCD is the case where those differ by more than byte order: the nibbles
		are digits, so reading the number is a decode. Everything else falls
		through to the raw load unchanged.
		"""
		raw = self._raw_load(scalar, placement, base, offset, bits)
		if scalar.is_bcd:
			return f"situ_bcd_decode((uint64_t){raw}, {scalar.digits}u)"
		if scalar.kind is ScalarKind.FLOAT and scalar.bits in (32, 64):
			# The bits ARE the value, reinterpreted: a cast converted the
			# integer, so 1.5 read as 4.6e18 (26.1349). `f16` has no C
			# type and stays its bits.
			return f"situ_f{scalar.bits}_from_bits({raw})"
		return raw

	def _run_element(self, scalar: ScalarType, placement: Placement,
			start: str) -> str:
		"""The load of element `index` of a run beginning at `start`.

		Eight elements of a bit run are `bits` bytes whatever their width, so
		the byte is found by eights and only the last few bits are counted in
		bits: counting them all from the start passes 32 bits at half a
		gigabyte (26.1837).
		"""
		if not traverse.bit_run(placement):
			width = scalar.bits // BITS_PER_BYTE
			return self._load_expression(
				scalar, placement, f"{start} + index * {width}u", offset=0)
		lead = (placement.offset_bits or 0) % BITS_PER_BYTE
		return self._load_expression(
			scalar, placement, f"{start} + (index >> 3) * {scalar.bits}u",
			bits=(f"{lead}u + " if lead else "")
			     + f"(index & 7u) * {scalar.bits}u")

	def _raw_load(self, scalar: ScalarType, placement: Placement,
			base: str, offset: int | None = None,
			bits: str | None = None) -> str:
		offset = placement.offset_bytes if offset is None else offset

		if placement.marker is not None and not scalar.is_bit_packed \
				and scalar.bits > BITS_PER_BYTE:
			return self._conditional_load(scalar, placement, base, offset)

		if scalar.is_bit_packed:
			order = bit_extractor(scalar, placement)
			first = bits or f"{placement.offset_bits}u"
			raw   = f"situ_bits_get_{order}({base}, {first}, {scalar.bits}u)"
			if scalar.signed:
				return f"({self._ctype(scalar)})situ_sign_extend({raw}, {scalar.bits}u)"
			return f"({self._ctype(scalar)}){raw}"

		if scalar.bits == BITS_PER_BYTE:
			cast = self._ctype(scalar)
			return f"({cast})({base})[{offset}u]"

		suffix = _order_suffix(placement.endian)

		width = scalar.bits
		if width in WORD_WIDTHS:
			raw = f"situ_get_{suffix}{width}({base} + {offset}u)"
			return f"({self._ctype(scalar)}){raw}" if scalar.signed else raw

		# Non-word whole-byte widths (u24, u48) go through the bit path, which
		# handles any width without a special case.
		assembly = bit_extractor(scalar, placement)
		# Behind a member the data sizes, `base` holds the whole offset and
		# there is none of its own to add: this spelled that one `Noneu`,
		# and no `u24` after a run compiled (26.1378).
		at  = self._load_bits(offset)
		raw = f"situ_bits_get_{assembly}({base}, {at}u, {width}u)"
		if scalar.signed:
			return f"({self._ctype(scalar)})situ_sign_extend({raw}, {width}u)"
		return f"({self._ctype(scalar)}){raw}"

	def _conditional_load(self, scalar: ScalarType, placement: Placement,
			base: str, offset: int | None = None) -> str:
		"""A parse-time branch on the marker.

		The branch is on a public, layout-irrelevant value, so it is not a side
		channel (section 11.1).

		`offset` comes from the caller, as it does for every other load: a
		member at a dynamic offset has that offset folded into `base` and reads
		at zero. This asked the placement for a constant instead, and a
		marker-governed field behind a variable-length member crashed the
		compiler on the assertion inside `offset_bytes` -- an internal error
		where section 17 asks for a diagnostic, in the one backend that has had
		markers since phase 4. Every marker in the tree is in a header whose
		fields are all at constant offsets.
		"""
		predicate = self._marker_predicate(placement)
		width     = scalar.bits
		offset    = placement.offset_bytes if offset is None else offset
		if width in WORD_WIDTHS:
			return (f"{predicate} ? situ_get_le{width}({base} + {offset}u)"
			        f" : situ_get_be{width}({base} + {offset}u)")

		bits = self._load_bits(offset)
		raw  = (f"{predicate} ? situ_bits_get_lsb({base}, {bits}u, {width}u)"
		        f" : situ_bits_get_msb({base}, {bits}u, {width}u)")
		if scalar.signed:
			return (f"({self._ctype(scalar)})"
			        f"situ_sign_extend({raw}, {width}u)")
		return raw

	@staticmethod
	def _load_bits(offset: int) -> int:
		"""Where the bit path starts reading, in bits from `base`.

		What the caller passed, as the word path beside it adds, and never
		the placement's own offset: an element of an array has that folded
		into `base` already, so a `u24` run read every element as far past
		its place as the run is into the struct, and `validate` read past
		the message (26.1378).
		"""
		return offset * BITS_PER_BYTE

	def _marker_predicate(self, placement: Placement) -> str:
		owner = placement.path.partition(".")[0]
		held  = self.resolved.structs.get(owner)
		# A field of a nested struct's is governed by a name in THAT
		# struct's scope, which this view answers from its own (26.1785).
		found = traverse.nested_marker(self.resolved.structs, placement)
		given = (None if held is None else
		         traverse.marker_argument(held, placement) if found is None
		         else found if found.parameter else None)
		if given is not None:
			# Handed in rather than read: the caller's marker, as the
			# caller read it, against the literal the marker declares.
			# A bare identifier, so a function not given the argument's
			# tail fails to compile rather than reading a byte.
			marker = self.markers[given.type_name]
			width  = given.scalar.bits if given.scalar is not None else 32
			return self._marker_test(marker, self._argument_name(given),
			                         "little", width)
		if found is not None and found.path.count(".") > 1 \
				and found.scalar is not None and found.offset_bits is not None:
			width = found.scalar.bits
			return self._marker_test(
				self.markers[found.type_name or found.name],
				f"situ_get_be{width}(situ_base(view) + {found.offset_bytes}u)",
				"little", width)
		name = placement.marker or "" if found is None else found.name
		return ident(self.prefix, owner, name, "is_little") + "(view)"

	def _marker_test(self, marker: ast.EndianMarkerDecl, held: str,
			order: str, width: int) -> str:
		"""Whether `held` is one of the literals that say `order` (26.975).

		One literal is a bare comparison, as an `is_little` call is bare:
		wrapped, `if ({predicate})` became `if ((arg_order == 0x4949u))`,
		which clang warns on by default (-Wparentheses-equality). Several
		are parenthesised, `||` binding looser than what callers put
		around it."""
		tests = [f"{held} == 0x{one:0{width // 4}X}u"
		         for one in traverse.marker_literals(marker, order,
		                                             self.resolved.layout.env)]
		if len(tests) == 1:
			return tests[0]
		return "(" + " || ".join(tests) + ")"

	def _store_statement(self, scalar: ScalarType, placement: Placement,
			base: str, value: str, offset: int | None = None) -> str:
		"""Store the value the caller means, in the encoding the wire wants."""
		if scalar.is_bcd:
			value = f"situ_bcd_encode((uint64_t){value}, {scalar.digits}u)"
		if scalar.kind is ScalarKind.FLOAT and scalar.bits in (32, 64):
			value = f"situ_f{scalar.bits}_to_bits({value})"
		return self._raw_store(scalar, placement, base, value, offset)

	def _raw_store(self, scalar: ScalarType, placement: Placement,
			base: str, value: str, offset: int | None = None) -> str:
		offset = placement.offset_bytes if offset is None else offset

		if placement.marker is not None and not scalar.is_bit_packed \
				and scalar.bits > BITS_PER_BYTE:
			width     = scalar.bits
			predicate = self._marker_predicate(placement)
			if width in WORD_WIDTHS:
				return (f"if ({predicate}) {{\n"
				        f"\t\tsitu_put_le{width}({base} + {offset}u, "
				        f"(uint{width}_t){value});\n"
				        f"\t}} else {{\n"
				        f"\t\tsitu_put_be{width}({base} + {offset}u, "
				        f"(uint{width}_t){value});\n"
				        f"\t}}")
			bits = self._load_bits(offset)
			return (f"if ({predicate}) {{\n"
			        f"\t\tsitu_bits_set_lsb({base}, {bits}u, {width}u, "
			        f"(uint64_t){value});\n"
			        f"\t}} else {{\n"
			        f"\t\tsitu_bits_set_msb({base}, {bits}u, {width}u, "
			        f"(uint64_t){value});\n"
			        f"\t}}")

		if scalar.is_bit_packed:
			order = "lsb" if placement.bit_order is ast.BitOrder.LSB_FIRST else "msb"
			return (f"situ_bits_set_{order}({base}, {placement.offset_bits}u, "
			        f"{scalar.bits}u, (uint64_t){value});")

		if scalar.bits == BITS_PER_BYTE:
			return f"({base})[{offset}u] = (uint8_t){value};"

		suffix = _order_suffix(placement.endian)

		width = scalar.bits
		if width in WORD_WIDTHS:
			return (f"situ_put_{suffix}{width}({base} + {offset}u, "
			        f"(uint{width}_t){value});")

		assembly = _bit_assembly(placement.endian)
		return (f"situ_bits_set_{assembly}({base},"
		        f" {self._load_bits(offset)}u, "
		        f"{width}u, (uint64_t){value});")

	# -- validation -----------------------------------------------------

	def _token_check(self, struct: ResolvedStruct,
			placement: Placement,
			fixed: int | None = None,
			span: tuple[str, str] | None = None) -> list[str]:
		"""A delimited member typed by a token set holds one of its arms.

		Only where the set says `default = error`. `pass` means the protocol
		has an extension point and an unknown spelling is a message this
		reader does not understand rather than one that is malformed -- the
		same distinction section 8.7 draws for an enum, and the reason a
		token set carries the same keyword.
		"""
		decl = self.tokens.get(placement.type_name or "")
		if decl is None or decl.effective_default is not ast.EnumDefault.ERROR:
			return []

		local = c_name(self._local(struct, placement))
		ptr   = ident(self.prefix, struct.name, local, "ptr")
		which = ident(self.prefix, decl.name, "which")
		unknown = macro(self.prefix, decl.name, "unknown")
		# An ARM's `_ptr` takes the pointer and the length out through
		# parameters, so the gate has somewhere to put SITU_ERR_VERSION; a
		# member's returns a bare pointer. This called the member form on an
		# arm -- `case 'a': word w until " " | end;` -- and the header did
		# not compile (fuzznet, inbox 20261123T1616Z). The `[chars]` arm
		# check's shape, which met the same two signatures first.
		if fixed is None and "." in placement.path[len(struct.name) + 1:]:
			return [
				f"\t/* `{placement.name}` is one of `{decl.name}`'s"
				f" {len(decl.members)} spelling(s), where selected. */",
				"\t{",
				"\t\tconst uint8_t *token_at = NULL;",
				"\t\tuint32_t token_n = 0u;",
				f"\t\tconst situ_err_t got = {ptr}(view, &token_at, &token_n"
				f"{self._member_args(struct, placement)});",
				"",
				f"\t\tif (got == SITU_OK && {which}(token_at, token_n)"
				f" == {unknown}) {{",
				"\t\t\treturn SITU_ERR_CONSTRAINT;",
				"\t\t}",
				"\t\tif (got != SITU_OK && got != SITU_ERR_VERSION) {",
				"\t\t\treturn got;",
				"\t\t}",
				"\t}",
			]
		# A FIXED width has no `_len` accessor; the number is the length.
		wide  = (f"{fixed}u" if fixed is not None
		         else f"{ident(self.prefix, struct.name, local, 'len')}(view)")
		start, wide = span if span is not None else (f"{ptr}(view)", wide)
		return [
			f"\t/* `{placement.name}` is one of `{decl.name}`'s"
			f" {len(decl.members)} spelling(s). */",
			f"\tif ({ident(self.prefix, decl.name, 'which')}({start},"
			f" {wide})",
			f"\t\t\t== {macro(self.prefix, decl.name, 'unknown')}) {{",
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}",
		]

	def _delimiter_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A delimited member whose delimiter is missing is a truncated frame.

		The other half of section 8.6.1 -- that the content may not contain the
		delimiter -- is not checked here, because there is nothing to check:
		the scan stops at the first occurrence, so a parsed member's content
		cannot contain one. It holds by construction, which is stronger than a
		check. Writing is the direction where it can be broken, and a delimited
		member is written through its pointer, so the header says so where a
		pointer note already says the rest.
		"""
		local = c_name(self._local(struct, placement))
		delim = placement.delimiter
		assert delim is not None

		if self._is_record_run(placement):
			# A run's own walk stops at the frame without a word, and a run
			# the frame stops first was cut short, as `required` has always
			# said (26.926). Its elements are validated, as any run of
			# structs' are (26.789).
			if "." in placement.path[len(struct.name) + 1:]:
				return []
			element = self.resolved.structs[placement.type_name]
			walked  = element.layout.is_fixed_size or (
				self._has_extent(element)
				and has_computable_extent(self.resolved.structs, element))
			return [*([
				f"\t/* `{placement.name}` runs to {render_delimiter(delim)}, and a",
				"\t * frame that stops first was cut short. */",
				f"\tif (!{ident(self.prefix, struct.name, local, 'ended')}"
				f"(view{self._reaching_call(struct, placement)})) {{",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
			] if walked and must_be_terminated(placement) else []),
				*self._element_validation(struct, placement)]

		# `before` asks for nothing here: the delimiter belongs to what
		# follows, so its absence means there is nothing after this member
		# rather than that the frame stopped early. One decision, five
		# readers -- `traverse.must_be_terminated`.
		lines = [
			f"\t/* `{placement.name}` runs to {render_delimiter(delim)}, and a",
			"\t * frame that does not contain it was cut short: the member ran",
			"\t * to the end of the buffer rather than to its own end. */",
			f"\tif (!{ident(self.prefix, struct.name, local, 'terminated')}"
			f"(view{self._terminated_args(struct, placement)})) {{",
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}",
		] if must_be_terminated(placement) else []

		# The encoding, over the span the scan found. `_encoding_check`
		# below cannot reach a delimited member -- it needs a static offset
		# and a declared count to name the bytes, and a member running to a
		# delimiter has neither -- so `[encoding = ascii]` on one was parsed,
		# accepted and never checked. The compiler refuses an encoding it
		# cannot validate by *name*, saying "the schema would claim something
		# the code never tests", and this was that same claim going untested
		# on the placement axis instead.
		#
		# `_len` is the content, not the content plus its delimiter, so this
		# checks what the schema called text and not the byte that ends it.
		named = next((attr for attr in placement.attrs
		              if attr.name == "encoding"), None)
		spelling = getattr(named.value, "name", None) if named else None
		if spelling in ("ascii", "utf8", "utf16le", "utf16be"):
			lines.extend([
				"",
				f"\t/* {placement.path} [encoding = {spelling}] */",
				f"\tif (!situ_{spelling}_valid("
				f"{ident(self.prefix, struct.name, local, 'ptr')}(view),",
				f"\t\t\t{ident(self.prefix, struct.name, local, 'len')}(view))) {{",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
			])
		else:
			lines.extend(self._declared_encoding_check(
				struct, placement, named,
				f"{ident(self.prefix, struct.name, local, 'ptr')}(view)",
				f"{ident(self.prefix, struct.name, local, 'len')}(view)"))

		if placement.radix is not None:
			lines.append("")
			lines.extend(self._text_number_check(struct, placement, local))
			# And whatever the schema declared about the number itself. This
			# branch returns before the scalar path that emits those, so a
			# delimited text number's `[min]` and `[max]` reached no backend:
			# `999` passed `[min = 200, max = 599]` in all four and in the
			# walk, while `12x` was correctly refused -- the parse checked,
			# the range not. `_value` because a text number's getter is
			# fallible and takes an out-parameter.
			lines.extend(self._enum_check(
				placement, f"{ident(self.prefix, struct.name, local, 'value')}(view)"))
			lines.extend(self._attr_checks(
				struct, placement,
				f"{ident(self.prefix, struct.name, local, 'value')}(view)",
				self.resolved.layout.env))

		return lines

	def _text_number_check(self, struct: ResolvedStruct, placement: Placement,
			local: str) -> list[str]:
		"""A text number's spelling and its digits, in that order.

		One derivation for both forms of the construct. The delimited one has
		had this since text numbers arrived; the fixed-width one had nothing
		at all, because the chain that emits member checks reads its digit
		count as an array and drops it -- so `[minimal]` and the parse were
		absent from every `decimal u32 x[N]` in the tree, cpio's fourteen
		included.

		The spelling first and the number second, which is the order the
		delimited form established and the order the answers have to keep: a
		field of non-digits that is also padded is a `[minimal]` failure
		before it is a parse failure, and reordering these answers the same
		verdict for a different reason.
		"""
		if placement.radix is None:
			return []

		lines: list[str] = []
		ptr  = ident(self.prefix, struct.name, local, "ptr")
		wide = ident(self.prefix, struct.name, local, "len")
		# The fixed-width form has no `_len`: its length is the digit count
		# the schema declared, which is a constant here.
		count = (f"{wide}(view)"
		         if placement.delimiters or placement.array_count is None
		         else f"{placement.array_count}u")

		if spelling_check(placement):
			lines.extend([
				*(["\t/* `[minimal]`: no byte the value does not need. */"]
				  if placement.is_bytes else [
					"\t/* `[minimal]`: one spelling per value, so a leading zero",
					"\t * is a second way to write a number that already has one. */"]),
				f"\tif (!situ_{_spell(placement)}({ptr}(view),",
				f"\t\t\t{count}, {placement.radix}u{_rules(placement)})) {{",
				"\t\t return SITU_ERR_CONSTRAINT;",
				"\t}",
				"",
			])

		# A scaled number's getter reports both parts, so the check declares
		# somewhere for the second one to go. It is the parse that is being
		# checked here rather than either number, which is why neither is
		# read afterwards (0056).
		lines.extend([
			f"\t/* {placement.path}: its value has to be one the type holds. */"
			if placement.is_bytes else
			f"\t/* {placement.path}: its digits have to be digits, in range. */",
			"\t{",
			f"\t\t{self._field_ctype(placement)} parsed;",
			*(["\t\tint32_t power;"] if placement.scaled else []),
			f"\t\tsitu_err_t e = "
			f"{ident(self.prefix, struct.name, local, 'get')}"
			+ ("(view, &parsed, &power);" if placement.scaled
			   else "(view, &parsed);"),
			"",
			"\t\tif (e != SITU_OK) {",
			"\t\t\treturn e;",
			"\t\t}",
			"\t}",
		])
		return lines

	def _imported(self, name: str) -> bool:
		"""Whether this struct was spliced in by an `import` (26.559).

		`Schema.root` has said since 17.0a that position no longer tells you
		whose claim a declaration is and `decl.span.source.path` does. It was
		built so a whole-compilation directive could be compared against the
		file that wrote it, and nothing downstream had ever asked -- so two
		schemas importing one file each emitted its `check` and `validate`
		with external linkage, and a program holding both would not link.
		`raidcfgd` reported it on `situ_str_check`.
		"""
		if self._from_import is None:
			root = self.schema.root
			self._from_import = {decl.name: decl.span.source.path != root
			                     for decl in self.schema.structs()}
		return self._from_import.get(name, False)

	def _region_checks(self, struct: ResolvedStruct) -> list[str]:
		"""The check a sealed region's open asks of its interior (26.1465).

		`validate` holds the plain view and must not read behind a gate
		(26.564), so the interior's own constraints were asked by nobody:
		a `[must_eq]` on a sealed member was enforced by no backend. They
		are asked here, through the gate, and the open refuses a message
		whose interior breaks one -- after the tag, before any accessor.
		Each member gets an id past `validate`'s, so `*which` names it.
		"""
		lines: list[str] = []
		taken = len([member for member, _ in self._check_groups(struct)
		             if member])
		for entry in struct.entries:
			region = entry.placement
			if region.kind != "sealed" or region.unverified_ok \
					or "." in region.path[len(struct.name) + 1:]:
				continue
			local = c_name(self._local(struct, region))
			gate  = ident(self.prefix, struct.name, local, "t")
			groups = self._opened_groups(struct, region)
			held   = self.resolved.insides.get(region.path)
			if not groups and held is None:
				continue
			# The interior's accessors take the gate, and every check
			# below was written against `view`: hand them the gate.
			inside = re.escape(ident(self.prefix, struct.name, local)) + "_"
			# Where a member stands is asked of the view, gate or not.
			calls  = re.compile(rf"\b({inside}\w+(?<!_offset))\(view\b")
			body: list[str] = []
			for member, group in groups:
				if member:
					lines.append(
						f"#define {macro(self.prefix, struct.name, member, 'CHECK')}"
						f" {taken}u")
					taken += 1
				for one in group:
					if member and _REFUSES.match(one):
						indent = one[:len(one) - len(one.lstrip("\t"))]
						body.append(f"{indent}*which = "
						            f"{macro(self.prefix, struct.name, member, 'CHECK')};")
					body.append(calls.sub(r"\1(gate", one))
			# Declared where a check still reads it: an accessor takes the
			# gate, and a region of bounded scalars left it unused, which
			# `-Werror` refuses (26.1533).
			code  = [line for line in body if line.strip()
			         and not line.strip().startswith(("/*", "*", "//"))]
			views = any(re.search(r"(?<![.\w])view\b", line) for line in code)
			gates = views or held is not None or any(
				re.search(r"\bgate\b", line) for line in code)
			lines.extend([
				"",
				f"static inline situ_err_t {ident(self.prefix, struct.name, local, 'check')}"
				f"({gate} gate, uint32_t *which)",
				"{",
				*(["\tconst situ_view_t view = gate.view;"] if views else []),
				"\tuint32_t sink;",
				"",
				"\tif (which == NULL) {",
				"\t\twhich = &sink;",
				"\t}",
				f"\t*which = {_NO_CHECK};",
				*([] if gates else ["\t(void)gate;"]),
				*body,
				*(["\tsitu_view_t inside;",
				   f"\tconst situ_err_t err = "
				   f"{ident(self.prefix, struct.name, local, 'inside')}"
				   "(gate, &inside);",
				   "",
				   "\treturn err != SITU_OK ? err"
				   f" : {ident(self.prefix, held, 'validate')}(inside);"]
				  if held is not None else ["\treturn SITU_OK;"]),
				"}",
			])
		return lines

	def _opened_groups(self, struct: ResolvedStruct,
			region: Placement) -> list[tuple[str, list[str]]]:
		"""The check groups of `region`'s own members, as its open asks
		them -- none where the interior declares nothing, and then the open
		is the verdict alone, as before (26.1465)."""
		self._opening = region.path
		try:
			return [(member, group) for member, group
			        in self._check_groups(struct)
			        if self._is_inside(struct, member, region)]
		finally:
			self._opening = None

	def _is_inside(self, struct: ResolvedStruct, member: str,
			region: Placement) -> bool:
		"""Whether a check group's member is one of `region`'s own."""
		if not member:
			return False
		for entry in struct.entries:
			if c_name(self._local(struct, entry.placement)) == member:
				found = self._region_member(struct, entry.placement)
				return found is not None and found.path == region.path
		return False

	def _validate_decl(self, struct: ResolvedStruct) -> list[str]:
		ids = [member for member, _ in self._check_groups(struct) if member]
		if self._imported(struct.name):
			# Defined here as `static inline` rather than declared here and
			# defined in the `.c`. Another compilation that imports the same
			# file emits the same names, so external linkage makes a program
			# holding both fail to link -- and the two definitions need not
			# even agree, since `--define` can give an imported `const` a
			# different value in each. One copy per translation unit is what
			# the rest of this header already does, and it is the only form
			# that is right when the copies differ (26.559).
			return [
				"",
				f"/* `{struct.name}` arrives by `import`, so its checks are",
				" * `static inline` here rather than external in the `.c`:",
				" * another schema importing the same file defines the same",
				" * names, and those definitions need not agree. */",
				# The ids FIRST: these are definitions rather than
				# prototypes, so the bodies below read the macros and a
				# `#define` after them is a `#define` the compiler has not
				# seen. The external form declares and defines in different
				# files, which hid the order.
				*(f"#define {macro(self.prefix, struct.name, member, 'CHECK')}"
				  f" {at}u" for at, member in enumerate(ids)),
				*(f"#define {macro(self.prefix, struct.name, when.name, 'MSG')}"
				  f" {at}u" for at, when
				  in enumerate(traverse.messages(self.schema, struct.name))),
				*self._validate_body(struct, linkage="static inline "),
				*self._messages_body(struct, linkage="static inline "),
			]
		lines = [
			"",
			"/* Check every constraint this schema states: [must_eq], [max],",
			" * [min], and the reserved-bit policy. Called on parse under",
			" * SITU_CHECKED, and available explicitly in any build. */",
			# The arguments too, where the struct takes any (0050). A
			# constraint may be stated over one, and every bound the checks
			# read sits behind the members the argument places -- so a
			# `validate` that could not be told the argument would be
			# checking a different message.
			f"situ_err_t {ident(self.prefix, struct.name, 'validate')}"
			f"(situ_view_t view{self._argument_tail(struct)});",
			*self._follow_copy(struct),
			*self._joins(struct),
		]
		# `check` whether or not a member has an id: the source defines it
		# for every struct, and a struct with no member checks still has
		# its minimum to refuse. Declared only beside ids, 121 of them in
		# 33 schemas were external definitions no header declared -- a
		# caller asking which check refused a fixed header could not
		# (-Wmissing-prototypes, 26.1238).
		lines.extend([
			"",
			"/* The same walk, naming the member that refused. `*which` is one",
			" * of the ids below on a refusal and 0xFFFFFFFF when nothing",
			" * refused -- it is written either way, so a caller must not",
			" * expect its own value to survive the call. NULL asks for",
			" * the verdict alone. The id is the contract and the name is",
			" * a macro, so nothing here costs a string (0051). */",
			f"situ_err_t {ident(self.prefix, struct.name, 'check')}"
			f"(situ_view_t view, uint32_t *which"
			f"{self._argument_tail(struct)});",
		])
		lines.extend(
			f"#define {macro(self.prefix, struct.name, member, 'CHECK')} {at}u"
			for at, member in enumerate(ids))
		return lines

	def _messages_decl(self, struct: ResolvedStruct) -> list[str]:
		"""The sibling that reports every message this struct states (0051).

		Beside `validate` rather than inside it, and the reason is
		`validate`'s short circuit: order matters there because the first
		failure is the answer, which is right for a verdict and wrong for
		collecting messages. A caller who wants none never links this.

		The id is emitted always and the text only under `--messages`. Text
		needs a locale, a log format and a flash budget situ cannot choose,
		so the split is the one fixed point already takes -- the scale is a
		macro and the conversion is the caller's.
		"""
		held = traverse.messages(self.schema, struct.name)
		if not held:
			return []

		named = ident(self.prefix, struct.name, "messages")
		lines = [
			"",
			"/* Every message this schema states about a frame whose",
			" * predicate holds, in declaration order and without stopping",
			" * at the first. Writes at most `cap` ids and sets `*count` to",
			" * how many hold -- which may exceed `cap`, so a caller that",
			" * cares about truncation compares the two rather than",
			" * trusting that its buffer was big enough (0051). */",
			f"void {named}(situ_view_t view, uint32_t *ids, size_t cap,",
			f"\t\tsize_t *count{self._argument_tail(struct)});",
		]
		lines.extend(
			f"#define {macro(self.prefix, struct.name, when.name, 'MSG')} {at}u"
			for at, when in enumerate(held))

		if self.messages:
			lines.extend([
				"",
				"/* The default rendering of one id, or NULL for an id this",
				" * struct does not state. A consumer with its own catalogue",
				" * keys on the id and never calls this. */",
				f"const char *{ident(self.prefix, struct.name, 'message_text')}"
				"(uint32_t id);",
			])
		return lines

	def _let_reads(self, struct: ResolvedStruct) -> dict[str, str]:
		"""Each `let` of the struct as its getter over the view, for a `when`
		that reads one (26.1102): a let is a value of the view as a field is,
		computed modulo 2^64 and held to its width by that getter alone."""
		decl = next((one for one in self.schema.structs()
		             if one.name == struct.name), None)
		# Handed what its getter takes, read off the getter's own body as
		# its signature is (26.1348).
		bodies = self._let_bodies(struct)
		return {let.name: f"{ident(self.prefix, struct.name, c_name(let.name), 'get')}"
		                  f"(view{self._argument_args_in(struct, bodies.get(let.name, ''))})"
		        for let in (decl.lets if decl is not None else ())}

	def _let_bodies(self, struct: ResolvedStruct) -> dict[str, str]:
		"""Each `let` getter's body text, which decides what it takes."""
		text = "\n".join(self._lets(struct))
		decl = next((one for one in self.schema.structs()
		             if one.name == struct.name), None)
		result: dict[str, str] = {}
		for let in (decl.lets if decl is not None else ()):
			getter = ident(self.prefix, struct.name, c_name(let.name), 'get')
			at = text.find(f" {getter}(situ_view_t view")
			if at < 0:
				continue
			end = text.find("\n}", at)
			result[let.name] = text[at:end]
		return result

	def _same_reads(self, struct: ResolvedStruct,
			same: "dict[str, traverse.RunEquality | traverse.RunRule | traverse.RunLength | traverse.RunMatches | traverse.ArmRead]"
			) -> dict[str, str]:
		"""Each byte-run comparison of a `when` as C (26.1128): the
		runtime's byte compare over the two runs' pointers, read where any
		of the `when`'s fields are, over a view `validate` has measured."""
		def run(placement: Placement) -> str:
			return (f"{ident(self.prefix, struct.name, c_name(placement.name), 'ptr')}"
			        f"(view{self._member_args(struct, placement)})")
		def length(placement: Placement) -> str:
			# A run of bytes counted in a `when` (26.1171): its content,
			# no terminator, which `_len` already is.
			if placement.array_count is not None:
				# None of it where the frame does not hold it, as the other
				# three count it (26.2016).
				whole = f"UINT64_C({placement.array_count})"
				return (whole if placement.offset_bits is not None
				        and placement.since is None else
				        f"({run(placement)} != NULL ? {whole} : UINT64_C(0))")
			return (f"(uint64_t){ident(self.prefix, struct.name, c_name(placement.name), 'len')}"
			        "(view)")
		walks = traverse.shared_walks(self.schema, struct,
		                              self.resolved.structs)
		shared = {name: traverse.walk_of(walks, held)
		          for name, held in same.items()
		          if isinstance(held, traverse.RunRule)}
		return {name: (f"{found[0].said}[{found[1]}]"
		               if (found := shared.get(name)) is not None else
		               length(held.run)
		               if isinstance(held, traverse.RunLength) else
		               f"{self._matches_helper(struct, held)}(view)"
		               if isinstance(held, traverse.RunMatches) else
		               f"{ident(self.prefix, struct.name, held.helper)}(view)"
		               if isinstance(held, (traverse.RunRule,
		                                    traverse.ArmRead)) else
		               f"(situ_bytes_eq({run(held.left)}, {held.length}u, "
		               f"{run(held.right)}, {held.length}u) "
		               f"{'!=' if held.equal else '=='} 0)")
		        for name, held in same.items()}

	def _when(self, struct: ResolvedStruct, expr: ast.Expr,
			same: "dict[str, traverse.RunEquality | traverse.RunRule | traverse.RunLength | traverse.RunMatches | traverse.ArmRead]"
			) -> str:
		"""A `when` over this struct as a C condition, exact (26.1490)."""
		extra = {"remaining": "view.limit", **self._let_reads(struct),
		         **self._same_reads(struct, same)}
		return exact.condition(
			self.schema, self.resolved, struct, expr,
			lambda name: self._over_fields(struct, name, "view",
			                               extra = extra),
			exact.c_cast, same)

	def _messages_body(self, struct: ResolvedStruct,
			linkage: str = "") -> list[str]:
		"""`messages`, and its text table where one was asked for."""
		held = traverse.messages(self.schema, struct.name)
		if not held:
			return []

		named = ident(self.prefix, struct.name, "messages")
		# The arguments `check` takes, which a `when` may read: `messages`
		# named `arg_room` and took none, so a struct whose rule reads its
		# parameter did not compile (26.993).
		taken = self._argument_tail(struct)
		lines = [
			"",
			f"{linkage}void {named}(situ_view_t view, uint32_t *ids,"
			" size_t cap,",
			f"\t\tsize_t *count{taken})",
			"{",
			"	size_t held = 0;",
			"",
		]
		walked: set[str] = set()
		for when in held:
			expr, same = traverse.run_equalities(
				when.expr, struct, self.resolved.structs, when.name)
			lines.extend([
				*self._shared_walks(struct, same, walked),
				f"	/* {when.severity.value} {when.name} */",
				f"	if ({self._when(struct, expr, same)}) {{",
				"		if (held < cap) {",
				f"			ids[held] = "
				f"{macro(self.prefix, struct.name, when.name, 'MSG')};",
				"		}",
				"		held++;",
				"	}",
			])
		lines.extend(["", "	*count = held;"])
		# Not every rule reads every argument, and an unread parameter is an
		# error under this project's flags.
		start = lines.index("	size_t held = 0;") + 1
		lines[start:start] = self._argument_unused(struct, taken,
		                                           *lines[start:])
		# Nor does every rule read the bytes: HTTP/2's `prioritized_block`
		# refuses on its parameter alone, and `view` was unused (26.1182).
		if not any(re.search(r"\bview\b", line) for line in lines[start:]):
			lines.insert(start, "	(void)view;")
		lines.append("}")

		if self.messages:
			text = ident(self.prefix, struct.name, "message_text")
			lines.extend([
				"",
				f"const char *{text}(uint32_t id)",
				"{",
				"	switch (id) {",
			])
			for when in held:
				escaped = when.text.replace("\\", "\\\\").replace('"', '\\"')
				lines.extend([
					f"	case {macro(self.prefix, struct.name, when.name, 'MSG')}:",
					f'		return "{escaped}";',
				])
			lines.extend(["	default:", "		return NULL;", "	}", "}"])
		return lines

	def source(self) -> str:
		lines = [
			*self._banner(),
			f'#include "{self.basename}.h"',
			"",
		]
		# `_check_below` is this unit's own and a cycle calls it before it
		# is defined (26.1175).
		below = [f"static situ_err_t "
		         f"{ident(self.prefix, struct.name, 'check_below')}"
		         f"(situ_view_t view, uint32_t *which"
		         f"{self._argument_tail(struct)});"
		         for struct in self.resolved.structs.values()
		         if struct.layout.is_byte_sized and self._probes_once(struct)]
		bodies: dict[str, list[str]] = {}
		for struct in self.resolved.structs.values():
			# An imported struct's pair is `static inline` in the header, for
			# the reason `_imported` gives: another compilation importing the
			# same file would define the same external names (26.559).
			# Nor a register's: its header is the bus API of section 15,
			# which declares no buffer `check`, so the pair here was an
			# external definition nothing could call (26.1238).
			if struct.layout.is_byte_sized \
					and struct.layout.register is None \
					and not self._imported(struct.name) \
					and not is_linked(struct.name):
				bodies[struct.name] = self._validate_body(struct)
		fast = self._one_pass(bodies)
		below.extend(fast)
		for name in walks_called(self._uncalled,
		                         [*below, *self._one_pass_bodies]):
			lines.extend([*self._uncalled[name][1:], ""])
		if below:
			lines.extend([*below, ""])

		for name, body in bodies.items():
			lines.extend(body)
			lines.extend(self._messages_body(self.resolved.structs[name]))
		lines.extend(self._one_pass_bodies)

		from situc.codegen.c.registry import Registry
		for registry in self.schema.registries():
			lines.extend(Registry(self, registry).source())

		return "\n".join(lines) + "\n"

	def _one_pass(self, bodies: dict[str, list[str]]) -> list[str]:
		"""Each cycle's one-pass check (26.1196), where it can be derived.

		`bodies` is every struct's `check`, `check_below` and `validate`; a
		cycle whose fast checks derive has its `check` changed to try them
		first, and the fast checks themselves wait in `_one_pass_bodies` for
		the end of the file. Returns their prototypes.
		"""
		from situc.codegen.c.one_pass import OnePass
		self._one_pass_bodies: list[str] = []
		if not self.one_pass:
			return []
		prototypes: list[str] = []
		# The flat set first, so a cycle's leaf arm can be checked by its
		# leaf's fast check (26.1228); emitted after, with those kept.
		flat = self._flat_derive(bodies)
		used: set[str] = set()
		# Only a leaf whose walk gains: one worth its fast check, or one
		# descending into another of the set, as a CBOR string's chunks
		# are. A plain JSON number's fast check asks its value's offsets
		# again and cost 1.5 times its extent and validator.
		leaves: set[str] = set()
		for leaf, built in flat[1].items():
			text = "\n".join([*built.helpers, *built.body])
			if built.worth or any(
					called != leaf and called in flat[1]
					for called in re.findall(
						rf"\b{re.escape(self.prefix)}_(\w+)_check_fast\(",
						text)):
				leaves.add(leaf)
		done: set[str] = set()
		for name in bodies:
			struct = self.resolved.structs[name]
			if name in done or not self._probes_once(struct):
				continue
			cycle = recursion_cycle(self.resolved.structs, name)
			done.update(cycle)
			if not all(peer in bodies and self._probes_once(
					self.resolved.structs[peer]) for peer in cycle):
				continue
			below: dict[str, list[str]] = {}
			for peer in cycle:
				named = ident(self.prefix, peer, "check_below")
				signed = f"static situ_err_t {named}(situ_view_t view," \
				         " uint32_t *which)"
				if bodies[peer].count(signed) != 1:
					break
				start = bodies[peer].index(signed)
				below[peer] = bodies[peer][start:bodies[peer].index("}", start) + 1]
			deriving = OnePass(self, self._header_text)
			deriving.leaves = leaves
			derived  = deriving.derive(list(cycle), below)
			if derived is None:
				continue
			used |= deriving.leaves_used
			prototypes.extend(deriving.made_for("\n".join(
				line for built in derived.values()
				for line in (*built.helpers, *built.body))))
			for peer, built in derived.items():
				prototypes.extend(built.prototypes)
				self._one_pass_bodies.extend(["", *built.helpers, *built.body])
				bodies[peer] = self._tries_fast(peer, bodies[peer])
		prototypes.extend(self._flat_pass(bodies, flat, used))
		return prototypes

	def _flat_derive(self, bodies: dict[str, list[str]]) -> _FlatSet:
		"""The one-pass check of a struct nothing recurses through (26.1206).

		A struct holding a member of no one size placed every member after
		it by measuring it again, and a check asks each of those offsets
		several times: a DNS message of 134 bytes took 27 us in C, every
		resource re-walking its owner name for each field read after it and
		every run of resources re-walked for each run after it. The same
		walk as a cycle's (26.1196), over the structs of no one size and no
		arguments: each member measured once, front to back, and each child
		of the set checked by its own fast check on the way.

		Children are derived before their parents, so a struct whose fast
		check cannot be had is measured plainly by the struct holding it.
		Only a struct that gains tries its fast check from `check`; a leaf
		is kept where a parent's walk calls it. Derived here, before any
		cycle, and emitted by `_flat_pass`: the structs in the order they
		were derived, each one derived, and the pass that derived them.
		"""
		from situc.codegen.c.one_pass import OnePass, Refused, _Fast
		structs = self.resolved.structs
		candidates = [name for name in bodies
		              if not self._recursive(name)
		              and not self._argument_tail(structs[name])
		              and not structs[name].layout.is_fixed_size]
		below: dict[str, list[str]] = {}
		for name in candidates:
			signed = f"situ_err_t {ident(self.prefix, name, 'check')}" \
			         "(situ_view_t view, uint32_t *which)"
			if bodies[name].count(signed) == 1:
				start = bodies[name].index(signed)
				below[name] = bodies[name][start:bodies[name].index("}", start) + 1]
		# Children before parents: nothing here recurses, so the structs
		# held are a DAG, and each is derived against the set its children
		# already made -- a child that could not be had is measured plainly.
		order: list[str] = []
		seen: set[str] = set()

		def visit(name: str) -> None:
			if name in seen:
				return
			seen.add(name)
			for member in traverse.own_members(self.resolved.structs[name]):
				for held in (member.type_name,
				             *(arm.type_name for _, arm in
				               traverse.arm_members(self.resolved.structs[name],
				                                    member)
				               if arm is not None)):
					if held in below:
						visit(held)
			order.append(name)

		for name in sorted(below):
			visit(name)
		derived: dict[str, _Fast] = {}
		#: Why each struct is not in the set, for a test or a reader asking.
		self.flat_refused: dict[str, str] = {}
		one_pass = OnePass(self, self._header_text)
		one_pass.flat = True
		for name in order:
			one_pass.cycle = {*derived, name}
			try:
				derived[name] = one_pass._struct(self.resolved.structs[name],
				                                 below[name])
			except Refused as why:
				self.flat_refused[name] = str(why)
		return order, derived, one_pass

	def _flat_pass(self, bodies: dict[str, list[str]],
			flat: _FlatSet,
			used: set[str]) -> list[str]:
		"""The one-pass check of a struct nothing recurses through (26.1206),
		emitted: `flat` is `_flat_derive`'s, and `used` the structs a
		cycle's leaf arm calls the fast check of (26.1228)."""
		order, derived, one_pass = flat
		# Kept: each struct whose own check gains, and every struct its
		# walk calls -- a leaf such as a DNS label or an HTTP header field
		# gains nothing alone, and lets the run holding it be walked once.
		# And a cycle's leaf arm, which a CBOR item checks by its own.
		kept: set[str] = set()
		pending = [name for name in order
		           if name in derived and (derived[name].worth
		                                   or name in used)]
		while pending:
			name = pending.pop()
			if name in kept:
				continue
			kept.add(name)
			built = derived[name]
			text = "\n".join([*built.helpers, *built.body])
			pending.extend(called for called in re.findall(
				rf"\b{re.escape(self.prefix)}_(\w+)_check_fast\(", text)
				if called in derived and called != name)
		# Getters the derivation made, ahead of the checks calling them.
		prototypes: list[str] = one_pass.made_for("\n".join(
			line for name in order if name in kept
			for line in (*derived[name].helpers, *derived[name].body)))
		for name in order:
			if name not in kept:
				continue
			built = derived[name]
			prototypes.extend(built.prototypes)
			self._one_pass_bodies.extend(["", *built.helpers, *built.body])
			if built.worth:
				bodies[name] = self._tries_flat(name, bodies[name])
		return prototypes

	def _tries_flat(self, name: str, body: list[str]) -> list[str]:
		"""A flat struct's `check` asking its fast check first."""
		signed = f"situ_err_t {ident(self.prefix, name, 'check')}" \
		         "(situ_view_t view, uint32_t *which)"
		at = body.index(f"\t*which = {_NO_CHECK};", body.index(signed)) + 1
		marks = len(self._reads(self.resolved.structs[name]))
		return [*body[:at],
		        "\t{",
		        "\t\tuint32_t span;",
		        *([f"\t\tuint32_t marks[{marks}];"] if marks else []),
		        "",
		        f"\t\tif ({ident(self.prefix, name, 'check_fast')}(view, NULL,"
		        f" 0, &span{', marks' if marks else ''}, 0u) == SITU_OK) {{",
		        "\t\t\treturn SITU_OK;",
		        "\t\t}",
		        "\t}",
		        *body[at:]]

	def _tries_fast(self, name: str, body: list[str]) -> list[str]:
		"""`check` asking the one-pass check first, and `check_below` only
		for a refusal: what it refuses over and which member is the fast
		check's to give up on, not to answer (26.1196)."""
		struct = self.resolved.structs[name]
		below  = ident(self.prefix, name, "check_below")
		called = f"\treturn {below}(view, which);"
		depth  = self._depth_checks(struct)
		if body.count(called) != 1 or not depth:
			return body
		marks = len(self._reads(struct))
		# Before the probe, which walks the subtree measuring as it goes: the
		# fast check counts the same levels and gives up past the same bound,
		# so a message it accepts is one the probe passes.
		at = next((at for at in range(body.index(called), -1, -1)
		           if body[at:at + len(depth)] == depth), None)
		if at is None:
			return body
		return [*body[:at],
		        "\t{",
		        "\t\tuint32_t span;",
		        *([f"\t\tuint32_t marks[{marks}];"] if marks else []),
		        "",
		        f"\t\tif ({ident(self.prefix, name, 'check_fast')}(view, NULL,"
		        f" 0, &span{', marks' if marks else ''}, 0u) == SITU_OK) {{",
		        "\t\t\treturn SITU_OK;",
		        "\t\t}",
		        "\t}",
		        *body[at:]]

	def _from_a_version(self, struct: ResolvedStruct, arm: Placement,
			lines: list[str]) -> list[str]:
		"""Statements over a member only a message from `arm`'s version on
		has, asked of no other (26.1792)."""
		if not lines:
			return lines
		version = self._over_fields(struct, arm.version_field or "", "view")
		return [f"\tif ({version} >= {arm.since}u) {{",
		        *[f"\t{line}" if line else line for line in lines], "\t}"]

	def _carried_fits(self, member: Placement) -> list[str]:
		"""That the frame holds a carried member: `traverse.carried_end`."""
		end = traverse.carried_end(member)
		if end is None:
			return []
		return [
			f"\t/* {member.path}: all of it is in the frame (26.1853). */",
			f"\tif (view.limit < {end}u) {{",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
		]

	def _check_groups(self, struct: ResolvedStruct) -> list[tuple[str, list[str]]]:
		"""One group per member that `validate` says anything about.

		The identity 0051 asks for, at the granularity C can give it without
		restructuring four line-emitting helpers: `_checks_for` is called per
		entry, so the *member* is known here, while the check *kind* is
		decided inside `_member_checks`' own dispatch and is a later slice.
		"Which field refused" is the half a caller asks first and the half
		the walker already agrees about (26.232).

		A group with no refusal in it -- a member that is noted and not
		walked -- is numbered nothing, because an id nothing can report is
		an id that means "did not happen" and "has no name" at once.
		"""
		groups = []
		depth = self._depth_checks(struct)
		if depth:
			# Its own group, named for the struct rather than a member: the
			# nesting is a property of the whole thing, and 0051's "which
			# field refused" has no field to name here.
			groups.append(("", depth))
		for each in struct.entries:
			entry, arm = traverse.checked_as(self.resolved.structs, struct,
			                                 each)
			if entry is None:
				continue
			lines = [*self._checks_for(struct, entry),
			         *self._holds_check(struct, entry.placement),
			         *self._ordering_check(struct, entry.placement)]
			if arm is not None:
				lines = self._from_a_version(struct, arm, [
					*self._carried_fits(entry.placement), *lines])
			if not any(_REFUSES.match(one) for one in lines):
				groups.append(("", lines))
				continue
			groups.append((c_name(self._local(struct, entry.placement)), lines))
		return traverse.one_group_each(groups)

	def _ordering_check(self, struct: ResolvedStruct,
			placement: Placement, of_an_arm: bool = False,
			span: tuple[str, str] | None = None) -> list[str]:
		"""`[ascending]`: each element's key above the one before (26.985).

		After the run's own checks, which have established that the run is
		inside the frame, so every key read here is one the message holds.
		A byte key is compared byte by byte, highest first -- a digest or a
		name sorts that way -- and a number as the number it is, in the order
		its bytes are written. No `memcmp`: the runtime header includes no
		`string.h`, and a generated file should need nothing it does not.
		"""
		held = traverse.run_ordering(self.resolved.structs, placement)
		if not isinstance(held, traverse.RunOrdering) \
				or not of_an_arm and "." in self._local(struct, placement) \
				or placement.located is not None and span is None:
			return []
		if span is None:
			run   = "situ_base(view) + first"
			first = [f"\t\tconst uint32_t first = "
			         f"{self._base_expression(struct, placement, gated=False)};"]
			count = self._count_expression(struct, placement)
		else:
			run   = span[0]
			first = []
			count = f"{span[1]} / {held.stride}u"
		if held.key is None:
			compare = [
				"\t\t\tint      order = 0;",
				"\t\t\tuint32_t k;",
				"",
				f"\t\t\tfor (k = 0u; k < {held.key_bytes}u && order == 0; k++) {{",
				"\t\t\t\torder = (int)next[k] - (int)prev[k];",
				"\t\t\t}",
				"\t\t\tif (order <= 0) {",
			]
		else:
			assert held.key.scalar is not None
			bits  = held.key.scalar.bits
			order = "be" if held.key.endian is ast.Endian.BIG else "le"
			read  = ("{}[0]" if bits == BITS_PER_BYTE
			         else f"situ_get_{order}{bits}({{}})")
			if held.key.scalar.signed:
				read = f"(int{bits}_t){read}"
			compare = [f"\t\t\tif ({read.format('next')} <= "
			           f"{read.format('prev')}) {{"]
		return [
			f"\t/* {placement.path}: each key above the one before"
			" (26.985). */",
			"\t{",
			f"\t\tconst uint32_t total = {count};",
			*first,
			"\t\tuint32_t       i;",
			"",
			"\t\tfor (i = 1u; i < total; i++) {",
			f"\t\t\tconst uint8_t *prev = {run}"
			f" + (i - 1u) * {held.stride}u + {held.key_at}u;",
			f"\t\t\tconst uint8_t *next = prev + {held.stride}u;",
			"",
			*compare,
			"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t}",
			"\t\t}",
			"\t}",
		]

	def _rule_helpers(self, struct: ResolvedStruct,
			linkage: str) -> list[str]:
		"""One function per rule over a run's elements in this struct's
		`when`s (rules over lists, 2026-11-24): the run walked once, each
		element measured by its own extent and asked the rule's body over
		its own view. `any` and `all` answer 0 or 1, `count` how many."""
		lines: list[str] = []
		walks = traverse.shared_walks(self.schema, struct,
		                              self.resolved.structs)
		for when in traverse.messages(self.schema, struct.name):
			_expr, held = traverse.run_equalities(
				when.expr, struct, self.resolved.structs, when.name)
			for rule in held.values():
				if isinstance(rule, traverse.ArmRead):
					lines.extend(self._arm_read(struct, rule, when, linkage))
					continue
				if not isinstance(rule, traverse.RunRule):
					continue
				if rule.kind == "unique":
					lines.extend(self._unique_helper(struct, when, rule,
					                                 linkage))
					continue
				if traverse.walk_of(walks, rule) is not None:
					continue
				outer, asked = self._rule_parts(struct, rule)
				lines.extend([
					f"/* `{rule.kind}` over `{rule.run.path}`, for `{when.name}`:"
					" the run walked once. */",
					# `static inline` in the header, so a file including it and
					# calling none is not warned of an unused function; plain
					# `static` beside `check` in the source.
					f"{linkage or 'static '}"
					f"{self._tally([rule])} {ident(self.prefix, struct.name, rule.helper)}"
					"(situ_view_t view)",
					"{",
					*self._rule_walk(struct, rule.run, rule.element, outer,
					                 asked),
					f"\treturn {self._rule_answer(rule)};",
					"}",
					"",
				])
		for walk in walks:
			parts = [tuple(traverse.apart(one, at)
			               for one in self._rule_parts(struct, rule))
			         for at, (_, rule) in enumerate(walk.rules)]
			lines.extend([
				f"/* Every rule over `{walk.run.path}` that "
				+ ("refuses" if walk.rules[0][0].severity
				   is ast.Severity.REFUSE else "warns or notes")
				+ ", the run walked",
				" * once for them all (26.1570): `said`, in the order they are",
				" * stated. */",
				f"{linkage or 'static '}"
				f"void {ident(self.prefix, struct.name, walk.helper)}"
				f"(situ_view_t view,"
				f" {self._tally(rule for _, rule in walk.rules)} *said)",
				"{",
				*self._rule_walk(struct, walk.run, walk.element,
				                 [line for outer, _ in parts for line in outer],
				                 [line for _, asked in parts for line in asked]),
				*(traverse.apart([f"\tsaid[{at}] = {self._rule_answer(rule)};"],
				                 at)[0]
				  for at, (_, rule) in enumerate(walk.rules)),
				"}",
				"",
			])
		return lines

	@staticmethod
	def _rule_answer(rule: "traverse.RunRule") -> str:
		"""What a rule's walk says, of its tally."""
		# Of `n` elements, one fewer stands behind another (26.1571).
		every = "hits + 1u >= n" if rule.prior else "hits == n"
		return {"any": "hits != 0u ? 1u : 0u", "all": f"{every} ? 1u : 0u",
		        "after": "hits != 0u ? 1u : 0u", "count": "hits",
		        "at": "hits", "sum": "hits"}[rule.kind]

	@staticmethod
	def _tally(rules: "Iterable[traverse.RunRule]") -> str:
		"""What holds the answers of `rules`: a total takes 64 bits."""
		return "uint64_t" if any(one.kind == "sum" for one in rules) \
			else "uint32_t"

	def _rule_parts(self, struct: ResolvedStruct,
			rule: "traverse.RunRule") -> tuple[list[str], list[str]]:
		"""A rule's lines before the walk of its run, and those for each
		element."""
		element = rule.element
		asked   = [exact.condition(
			self.schema, self.resolved, element, stage,
			functools.partial(self._over_fields, element, held = "element",
			                  extra = traverse.outer_names(rule)),
			exact.c_cast, rule = rule, outer_of = struct)
			for stage in rule.stages()]
		outer   = [f"\t{self._tally([rule])} hits = 0u;",
		           *self._outer_reads(struct, rule)]
		# An element read by position that is not there makes the body false
		# for every element (26.1488).
		if any(traverse.positional(read, struct, self.resolved.structs)
		       for read in rule.outer):
			outer.insert(1, "\tint present = 1;")
			asked = [f"present && ({body})" for body in asked]
		# `after` (26.1569): each stage asked of the elements behind the one
		# that met the stage before it.
		body = asked[-1]
		if rule.parts > 1:
			outer.insert(1, "\tuint32_t stage = 0u;")
		early = [line for at, one in enumerate(asked[:-1]) for line in (
			f"\t\t{'} else if' if at else 'if'} (stage == {at}u) {{",
			f"\t\t\tif ({one}) {{",
			f"\t\t\t\tstage = {at + 1}u;",
			"\t\t\t}")]
		if rule.kind == "sum":
			added = exact.amount(
				self.schema, self.resolved, element, rule.body,
				functools.partial(self._over_fields, element, held = "element",
				                  extra = traverse.outer_names(rule)),
				exact.c_cast, rule, struct)
			present = "present" in "".join(outer)
			return outer, [
				*self._through_arms(rule),
				f"\t\thits = hits + {f'(present ? {added} : 0u)' if present else added};",
			]
		# What the body reads of the element before, kept from it (26.1571).
		kept = [(f"{traverse.PRIOR}{at}", self._read_type(held), held)
		        for at, held in enumerate(rule.prior)]
		outer += [f"\t{kind} {name} = 0;" for name, kind, _ in kept]
		if rule.prior:
			body = f"n != 0u && ({body})"
		return outer, [
			*self._through_arms(rule),
			*early,
			# `at` asks element `index` alone (26.1484).
			(f"\t\tif (n == {rule.index}u && ({body})) {{"
			 if rule.kind == "at" else
			 f"\t\t{'} else if' if early else 'if'} ({body}) {{"),
			"\t\t\thits = hits + 1u;",
			"\t\t}",
			*(f"\t\t{name} = ({kind})"
			  f"{self._over_fields(element, held.name, 'element')};"
			  for name, kind, held in kept),
		]

	def _run_total(self, struct: ResolvedStruct, run: Placement) -> str:
		"""How many elements a rule walks: a constant has no `_count`, and
		every rule over a run of a stated number did not compile (26.1576)."""
		if run.array_count is not None:
			return f"{run.array_count}u"
		return (f"(uint32_t){ident(self.prefix, struct.name, c_name(self._local(struct, run)), 'count')}"
		        "(view)")

	def _rule_walk(self, struct: ResolvedStruct, run: Placement,
			element: ResolvedStruct, outer: list[str],
			asked: list[str]) -> list[str]:
		"""A run walked once, `asked` of each element over its own view."""
		more, none = self._steps(run)
		return [
			f"\tconst uint32_t total = {self._run_total(struct, run)};",
			f"\tuint32_t at = {self._base_expression(struct, run)};",
			"\tuint32_t n = 0u;",
			*outer,
			"",
			f"\twhile (n < total && {more}) {{",
			"\t\tsitu_view_t element;",
			"\t\tuint32_t    size;",
			"",
			"\t\tif (situ_view_sub(view, at, situ_remaining_u32(view.limit,"
			" at), &element) != SITU_OK) {",
			"\t\t\tbreak;",
			"\t\t}",
			"\t\tsize = "
			f"{self._element_extent_call(element, self._child_args(struct, run, index='n'))};",
			f"\t\tif ({none} || size > situ_remaining_u32(view.limit,"
			" at)",
			"\t\t    || situ_view_sub(view, at, size, &element)"
			" != SITU_OK) {",
			"\t\t\tbreak;",
			"\t\t}",
			*(self._as_handed(struct, run, element, line, "n")
			  for line in asked),
			"\t\tat = at + size;",
			"\t\tn  = n + 1u;",
			"\t}",
		]

	def _shared_walks(self, struct: ResolvedStruct,
			same: "dict[str, traverse.RunEquality | traverse.RunRule | traverse.RunLength | traverse.RunMatches | traverse.ArmRead]", done: set[str]) -> list[str]:
		"""The walks a `when` reads an answer of, asked before the first that
		does and held for the rest."""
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
			lines += [
				f"\t{self._tally(rule for _, rule in walk.rules)}"
				f" {walk.said}[{len(walk.rules)}];",
				f"\t{ident(self.prefix, struct.name, walk.helper)}"
				f"(view, {walk.said});",
			]
		return lines

	def _arm_read(self, struct: ResolvedStruct, read: "traverse.ArmRead",
			when: ast.When, linkage: str) -> list[str]:
		"""What a `when` reads through the struct's own arm, `s.v.arm.m`
		(26.1551): through the arm's checked view, 0 where another is there
		-- which its `_has` twin says."""
		found = read.found
		assert found.arm is not None
		kind = "int" if read.there else self._read_type(found.member)
		view = ident(self.prefix, struct.name,
		             c_name(self._local(struct, found.arm)), "view")
		value = "1" if read.there else \
			f"({kind}){self._over_fields(found.holder, found.member.name, 'arm')}"
		return [
			f"/* `{found.arm.path}"
			+ ("`, whether it is there" if read.there
			   else f".{found.member.name}`") + f", for `{when.name}`. */",
			f"{linkage or 'static '}{kind} "
			f"{ident(self.prefix, struct.name, read.helper)}(situ_view_t view)",
			"{",
			"\tsitu_view_t arm;",
			"",
			f"\treturn {view}(view, &arm) == SITU_OK ? {value} : 0;",
			"}",
			"",
		]

	def _read_type(self, member: Placement) -> str:
		"""The type a rule holds a member's value in, a varint's its value's."""
		if member.scalar is not None:
			return self._ctype(member.scalar)
		return "int64_t" if member.varint_signed else "uint64_t"

	def _through_arms(self, rule: "traverse.RunRule") -> list[str]:
		"""What a rule's body reads through an arm of the element in hand
		(26.1548): the arm's own checked view, and whether it was there."""
		lines: list[str] = []
		for at, found in enumerate(rule.inner):
			assert found.arm is not None
			name = f"{traverse.INNER}{at}"
			kind = self._read_type(found.member)
			view = ident(self.prefix, found.element.name,
			             c_name(self._local(found.element, found.arm)), "view")
			lines += [
				f"\t\tsitu_view_t {name}_arm;",
				f"\t\t{kind} {name} = 0;",
				f"\t\tint {traverse.THERE}{at} = 0;",
				f"\t\tif ({view}(element, &{name}_arm"
				f"{self._member_args(found.element, found.arm)}) == SITU_OK) {{",
				f"\t\t\t{name} = ({kind})"
				f"{self._over_fields(found.holder, found.member.name, f'{name}_arm')};",
				f"\t\t\t{traverse.THERE}{at} = 1;",
				"\t\t}",
			]
		return lines

	def _outer_reads(self, struct: ResolvedStruct,
			rule: "traverse.RunRule") -> list[str]:
		"""What a rule's body reads of the struct its run is in, each read
		once over the enclosing view before the walk and held in a local of
		the field's own type, which the body names (26.1487)."""
		lines: list[str] = []
		for at, read in enumerate(rule.outer):
			assert isinstance(read, ast.Access)
			found = traverse.positional(read, struct, self.resolved.structs)
			if found is not None:
				lines.extend(self._positional_read(struct, found, at))
				continue
			path = traverse.outer_path(read)
			value = self.resolved.lets.get(f"{struct.name}.{path}")
			held  = value.placement if value is not None else next(
				one for one in struct.layout.placements
				if one.path == f"{struct.name}.{path}")
			lines.append(
				f"\tconst {self._read_type(held)} {traverse.OUTER}{at} = "
				f"{self._over_fields(struct, path, 'view')};")
		return lines

	def _positional_read(self, struct: ResolvedStruct,
			found: "traverse.Positional", at: int) -> list[str]:
		"""One element's member by position, before the walk (26.1488): the
		run walked to element N as the rule's own walk measures it, the arm
		taken through its own checked view, and `situ_present` cleared where
		either is not there -- which makes the body false for every element."""
		extent = self._element_extent_call(
			found.element, self._child_args(struct, found.run,
			                                index="index"))
		assert extent is not None, "rule_run_fault: the element measures itself"
		local  = c_name(self._local(struct, found.run))
		name   = f"{traverse.OUTER}{at}"
		item   = f"{name}_element"
		more, none = self._steps(found.run, at="place", n="index")
		read   = (self._over_fields(found.holder, found.member.name,
		                            f"{name}_arm")
		          if found.arm is not None else
		          self._over_fields(found.element, found.member.name, item))
		# Cast where it is read: an enum's getter hands back the enum,
		# which clang will not narrow to its width implicitly.
		kind   = self._read_type(found.member)
		taken  = ([f"\t\t\tif ({ident(self.prefix, found.element.name, c_name(self._local(found.element, found.arm)), 'view')}"
		           f"({item}, &{name}_arm"
		           f"{self._member_args(found.element, found.arm)}) == SITU_OK) {{",
		           f"\t\t\t\t{name} = ({kind}){read};",
		           "\t\t\t\tfound = 1;",
		           "\t\t\t}"]
		          if found.arm is not None else
		          [f"\t\t\t{name} = ({kind}){read};", "\t\t\tfound = 1;"])
		return [
			f"\t{self._read_type(found.member)} {name} = 0;",
			"\t{",
			f"\t\tconst uint32_t count = {self._run_total(struct, found.run)};",
			f"\t\tuint32_t place = {self._base_expression(struct, found.run)};",
			"\t\tuint32_t index = 0u;",
			"\t\tint      found = 0;",
			"",
			f"\t\twhile (index < count && {more}) {{",
			f"\t\t\tsitu_view_t {item};",
			*([f"\t\t\tsitu_view_t {name}_arm;"] if found.arm is not None
			  else []),
			"\t\t\tuint32_t    size;",
			"",
			f"\t\t\tif (situ_view_sub(view, place, situ_remaining_u32("
			f"view.limit, place), &{item}) != SITU_OK) {{",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			f"\t\t\tsize = {extent.replace('(element', f'({item}')};",
			f"\t\t\tif ({none} || size > situ_remaining_u32(view.limit,"
			" place)",
			f"\t\t\t    || situ_view_sub(view, place, size, &{item})"
			" != SITU_OK) {",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			f"\t\t\tif (index == {found.index}u) {{",
			*("\t" + self._as_handed(struct, found.run, found.element, line,
			                           "index")
			  for line in taken),
			"\t\t\t\tbreak;",
			"\t\t\t}",
			"\t\t\tplace = place + size;",
			"\t\t\tindex = index + 1u;",
			"\t\t}",
			"\t\tpresent = present && found;",
			"\t}",
		]

	def _unique_helper(self, struct: ResolvedStruct, when: ast.When,
			rule: "traverse.RunRule", linkage: str) -> list[str]:
		"""`unique`: no two elements share the key -- every pair compared,
		which `traverse.unique_key_fault` bounds (26.1170). 1 where all
		differ, 0 at the first pair that does not."""
		element = rule.element
		key     = rule.key
		assert key is not None
		extent  = self._element_extent_call(
			element, self._child_args(struct, rule.run, index="n"))
		assert extent is not None, "rule_run_fault: the element measures itself"
		local   = c_name(self._local(struct, rule.run))
		name    = c_name(key.name)

		args    = self._member_args(element, key)

		# Each side by what its own element was handed (26.1897).
		at_of = {"a": "n", "b": "m"}

		def mine(view: str, text: str) -> str:
			return self._as_handed(struct, rule.run, element, text, at_of[view])

		def read(view: str) -> str:
			return mine(view, f"{ident(self.prefix, element.name, name, 'get')}"
			                  f"({view}{args})")

		def held(view: str) -> str:
			if key.array_count is not None and key.size_bits is not None:
				# Of one length, which has no function (26.2047).
				return mine(view, f"{ident(self.prefix, element.name, name, 'ptr')}"
				                  f"({view}{args}), {key.size_bits // 8}u")
			return mine(view, f"{ident(self.prefix, element.name, name, 'ptr')}"
			                  f"({view}{args}), "
			                  f"{ident(self.prefix, element.name, name, 'len')}"
			                  f"({view}{args})")

		if key.array_count is not None or key.delimiters or key.sized_by \
				or key.size_expr is not None:
			same = f"situ_bytes_eq({held('a')}, {held('b')}) != 0"
		else:
			same = f"{read('a')} == {read('b')}"

		more, none = self._steps(rule.run)
		later = self._steps(rule.run, "bt", size="bsize", n="m")

		def measured(view: str, at: str, size: str) -> list[str]:
			extent = self._element_extent_call(element, self._child_args(
				struct, rule.run, index=at_of[view]))
			assert extent is not None
			ends = none if view == "a" else later[1]
			return [
				f"\t\tif (situ_view_sub(view, {at}, situ_remaining_u32(view.limit,"
				f" {at}), &{view}) != SITU_OK) {{",
				"\t\t\tbreak;",
				"\t\t}",
				f"\t\t{size} = {extent.replace('(element', f'({view}')};",
				f"\t\tif ({ends} || {size} > situ_remaining_u32(view.limit,"
				f" {at})",
				f"\t\t    || situ_view_sub(view, {at}, {size}, &{view})"
				" != SITU_OK) {",
				"\t\t\tbreak;",
				"\t\t}",
			]
		return [
			f"/* `unique` over `{rule.run.path}` by `{key.name}`, for"
			f" `{when.name}`: every pair compared. */",
			f"{linkage or 'static '}"
			f"uint32_t {ident(self.prefix, struct.name, rule.helper)}"
			"(situ_view_t view)",
			"{",
			f"\tconst uint32_t total = {self._run_total(struct, rule.run)};",
			f"\tuint32_t at = {self._base_expression(struct, rule.run)};",
			"\tuint32_t n = 0u;",
			"",
			f"\twhile (n < total && {more}) {{",
			"\t\tsitu_view_t a;",
			"\t\tuint32_t    size;",
			"",
			*measured("a", "at", "size"),
			"\t\t{",
			"\t\t\tuint32_t bt = at + size;",
			"\t\t\tuint32_t m  = n + 1u;",
			"",
			f"\t\t\twhile (m < total && {later[0]}) {{",
			"\t\t\t\tsitu_view_t b;",
			"\t\t\t\tuint32_t    bsize;",
			"",
			*[line.replace("\t\t", "\t\t\t\t", 1)
			  for line in measured("b", "bt", "bsize")],
			f"\t\t\t\tif ({same}) {{",
			"\t\t\t\t\treturn 0u;",
			"\t\t\t\t}",
			"\t\t\t\tbt = bt + bsize;",
			"\t\t\t\tm  = m + 1u;",
			"\t\t\t}",
			"\t\t}",
			"\t\tat = at + size;",
			"\t\tn  = n + 1u;",
			"\t}",
			"\treturn 1u;",
			"}",
			"",
		]

	def _validate_body(self, struct: ResolvedStruct,
			linkage: str = "") -> list[str]:
		named  = ident(self.prefix, struct.name, "check")
		lines  = [
			*self._rule_helpers(struct, linkage),
			*self._invariants(struct, linkage),
			*self._matches_helpers(struct, linkage),
			f"{linkage}situ_err_t {named}(situ_view_t view, uint32_t *which"
			f"{self._argument_tail(struct)})",
			"{",
			"\t/* One place rather than a guard at every refusal: a caller",
			"\t * that does not want the identity passes NULL, and the",
			"\t * refusals below stay one line each. */",
			"\tuint32_t sink;",
			"",
			"\tif (which == NULL) {",
			"\t\twhich = &sink;",
			"\t}",
			f"\t*which = {_NO_CHECK};",
		]

		# Before a single field is read. Every check below reaches a member
		# at an offset this struct's layout gives, and a view shorter than
		# the struct cannot hold them -- `validate` is documented as safe on
		# arbitrary bytes, being "the first thing a parser runs and the last
		# thing an attacker controls", and it was not.
		#
		# Acquisition already refuses a short frame; the paths that do not go
		# through it are the ones that bite. A variant arm takes its
		# sub-view with `situ_view_sub(view, 1u, size, out)` where `size` is
		# the arm's own extent, so a five-byte modbus frame produced a view
		# of nothing and `situ_read_write_request_validate` read the `u16` at
		# offset 6 straight past it. libFuzzer found it in a second (26.322).
		#
		# Skipped where the minimum is zero: `limit < 0u` is always false and
		# `-Wtype-limits` says so under `-Werror`, which is the same reason
		# the accessors skip it.
		# Not a register: its `check` takes a view for uniformity, but a
		# register is a bus transaction rather than bytes off a wire and
		# gets no size constants at all, so the macro this names would not
		# exist. The fuzz generator excludes them for the same reason.
		if struct.layout.size_bytes and struct.layout.register is None:
			lines.extend([
				"",
				f"\tif (view.limit < {macro(self.prefix, struct.name, 'SIZE_MIN')}) {{",
				"\t\t/* The whole struct is short, so no member is the one",
				"\t\t * that broke it -- the same case the depth checks",
				"\t\t * meet, and `check`'s contract is that every refusal",
				"\t\t * sets `*which` on the line above it. */",
				f"\t\t*which = {_NO_CHECK};",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
			])

		# The mirror of the floor above, and only where the cap was
		# DECLARED. A struct that merely has a maximum is read out of a
		# longer buffer every day; one ending in `[remaining] max N` is
		# not, because that run takes the whole remainder and a longer
		# view means it ran past its own stated bound (0059).
		capped = frame_cap(struct)
		if capped is not None and struct.layout.register is None \
				and enforceable_max(struct) is None:
			# The cap is bounded above what a frame length holds, so no view
			# this API can describe exceeds it and the comparison is dead.
			# `-Wtype-limits` says so in as many words -- *comparison is
			# always false due to limited range of data type* -- and `-Wextra`
			# turns it on, so this generated C did not compile under situc's
			# own flags (26.558). A check that cannot fire is worse than
			# none, being quoted afterwards as though it had.
			lines.extend([
				"",
				f"\t/* No ceiling check: `{capped.path}`'s cap puts this",
				f"\t * struct's maximum at {struct.layout.size_max_bytes} bytes,"
				" which no",
				"\t * `uint32_t` length reaches -- so no frame this API can",
				"\t * describe violates it, and the comparison would be one",
				"\t * the compiler proves false. */",
			])
		elif capped is not None and struct.layout.register is None:
			lines.extend([
				"",
				f"\tif (view.limit > {macro(self.prefix, struct.name, 'SIZE_MAX')}) {{",
				"\t\t/* The trailing run reaches further than the schema",
				"\t\t * says it may. No member is at fault -- the frame is",
				"\t\t * -- so `*which` says so, as the floor above does. */",
				f"\t\t*which = {_NO_CHECK};",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
			])

		checks = []
		for at, (member, group) in enumerate(self._check_groups(struct)):
			for one in group:
				if member and _REFUSES.match(one):
					indent = one[:len(one) - len(one.lstrip("\t"))]
					checks.append(f"{indent}*which = "
					              f"{macro(self.prefix, struct.name, member, 'CHECK')};")
				checks.append(one)

		# A check may be a comment and nothing else -- an array of structs is
		# noted rather than walked -- and a body of comments still leaves the
		# parameter unused, which is an error under the project's own flags.
		reads_view = any(
			line.strip() and not line.strip().startswith(("/*", "*", "//"))
			for line in checks)

		# A refused chain is named by the run followed, as both walkers
		# name it (26.1486).
		followed = traverse.follow_of(self.schema, self.resolved.structs,
		                              struct)
		chain: list[str] = []
		for one in self._follow_check(struct):
			if followed is not None and _REFUSES.match(one):
				indent = one[:len(one) - len(one.lstrip("\t"))]
				chain.append(f"{indent}*which = "
				             f"{macro(self.prefix, struct.name, c_name(self._local(struct, followed.run)), 'CHECK')};")
			chain.append(one)
		refusals = [*self._refuse_checks(struct), *chain]
		if not reads_view and not refusals:
			lines.append("\t(void)view;")
		# And the same for an argument no check happens to read: the tail is
		# this struct's rather than this function's, so `validate` takes it
		# whether or not a constraint mentions it (0050).
		lines.extend(self._argument_unused(
			struct, self._argument_tail(struct), *checks, *refusals))
		lines.extend(checks)
		lines.extend(refusals)

		lines.extend([
			"\treturn SITU_OK;", "}", "",
			f"{linkage}situ_err_t "
			f"{ident(self.prefix, struct.name, 'validate')}"
			f"(situ_view_t view{self._argument_tail(struct)})",
			"{",
			f"\treturn {named}(view, NULL{self._argument_args(struct)});",
			"}", "",
		])
		return self._probed_once(struct, self._counts_depth(struct, lines,
		                                                    linkage), linkage)

	def _counts_depth(self, struct: ResolvedStruct, lines: list[str],
			linkage: str) -> list[str]:
		"""`check` as `check_within`, handed how many messages deep this one
		is, and `check` over it from the top: a message that can hold itself
		(26.1957)."""
		if not any(traverse.follows_itself(self.schema, self.resolved.structs,
		                                   entry.placement)
		           for entry in struct.entries):
			return lines
		check  = ident(self.prefix, struct.name, "check")
		signed = f"{linkage}situ_err_t {check}(situ_view_t view, uint32_t *which)"
		at     = lines.index(signed)
		end    = lines.index("}", at) + 1
		within = f"{linkage}situ_err_t {check}_within(situ_view_t view," \
		         " uint32_t *which, uint32_t situ_deep)"
		return [*lines[:at], within, *lines[at + 1:end], "", signed, "{",
		        f"\treturn {check}_within(view, which, 0u);", "}",
		        *lines[end:]]

	def _decoded_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A decode's last lines: where the interior is one struct, that
		struct validated over the bytes just decoded (26.1509) -- an ICC
		profile's size and tags are the attacker's once inflated, as the
		message's fields were before."""
		inner = traverse.decoded_struct(struct, placement,
		                                self.resolved.structs)
		if inner is None:
			return ["\treturn SITU_OK;"]
		return [
			"\t/* What was decoded is checked as the message was: the",
			f"\t * interior is a {inner.name} (26.1509). */",
			"\t{",
			"\t\tsitu_msg_t  decoded_msg;",
			"\t\tsitu_view_t decoded;",
			"",
			"\t\tsitu_msg_init(&decoded_msg, out, *len);",
			f"\t\terr = {ident(self.prefix, inner.name, 'view')}"
			"(&decoded_msg, 0u, *len, &decoded);",
			"\t\tif (err != SITU_OK) {",
			"\t\t\treturn err;",
			"\t\t}",
			f"\t\treturn {ident(self.prefix, inner.name, 'validate')}(decoded);",
			"\t}",
		]

	def _joins(self, struct: ResolvedStruct) -> list[str]:
		"""A `join`'s copy (26.1508): the run's elements in order, and of
		each meeting the condition its byte run, appended to `out` -- PNG's
		IDAT bodies, one zlib stream. Past `[max]` is SITU_ERR_CONSTRAINT,
		past `cap` SITU_ERR_BOUNDS; an element the run's walk refuses ends
		the join, as it ends the walk, and the caller's `validate` is what
		says whether the message was whole."""
		lines: list[str] = []
		for held in traverse.join_of(self.schema, self.resolved.structs,
		                             struct):
			run  = c_name(self._local(struct, held.run))
			nxt  = ident(self.prefix, struct.name, run, "next")
			cond = self._over_fields(
				held.element, expr_to_source(held.condition, explicit=True),
				"join_e")
			take = c_name(self._local(held.element, held.take))
			ptr  = ident(self.prefix, held.element.name, take, "ptr")
			lens = ident(self.prefix, held.element.name, take, "len")
			if traverse.arm_of(held.element, held.take) is not None:
				get = [f"\t\tif ({ptr}(join_e, &join_ptr, &join_len)"
				       " != SITU_OK) {",
				       "\t\t\treturn SITU_ERR_CONSTRAINT;",
				       "\t\t}"]
			else:
				get = [f"\t\tjoin_ptr = {ptr}(join_e);",
				       f"\t\tjoin_len = {lens}(join_e);"]
			name = ident(self.prefix, struct.name, run, "join")
			lines.extend([
				"",
				f"/** {held.run.path}: of each element meeting the `join`'s"
				" condition, its",
				f" * `{held.take.name}`, in order, into `out` -- at most"
				f" {held.most} bytes, the join's",
				" * own bound, so a buffer that large always suffices"
				" (26.1508).",
				" * SITU_ERR_CONSTRAINT past the bound, SITU_ERR_BOUNDS"
				" where `cap` is short. */",
				f"static inline situ_err_t {name}(situ_view_t view,"
				" uint8_t *out,",
				"\t\tuint32_t cap, uint32_t *len)",
				"{",
				"\tsitu_cursor_t join_cur = {0u, 0u, 0u};",
				"\tsitu_view_t join_e;",
				"\tuint32_t join_total = 0u;",
				"",
				"\tif (out == NULL || len == NULL) {",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				"\t*len = 0u;",
				f"\twhile ({nxt}(view, &join_cur, &join_e) == SITU_OK) {{",
				"\t\tconst uint8_t *join_ptr = NULL;",
				"\t\tuint32_t join_len = 0u;",
				"",
				f"\t\tif (!({cond})) {{",
				"\t\t\tcontinue;",
				"\t\t}",
				*get,
				f"\t\tif (join_len > {held.most}u - join_total) {{",
				"\t\t\treturn SITU_ERR_CONSTRAINT;",
				"\t\t}",
				"\t\tif (join_len > cap - join_total) {",
				"\t\t\treturn SITU_ERR_BOUNDS;",
				"\t\t}",
				"\t\tfor (uint32_t join_i = 0u; join_i < join_len; join_i++) {",
				"\t\t\tout[join_total + join_i] = join_ptr[join_i];",
				"\t\t}",
				"\t\tjoin_total += join_len;",
				"\t}",
				"\t*len = join_total;",
				"\treturn SITU_OK;",
				"}",
			])
		return lines

	def _follow_copy(self, struct: ResolvedStruct) -> list[str]:
		"""`follow`'s copy (26.1482): the run's elements across every
		pointer, the pointers left out, into the caller's buffer -- a DNS
		name uncompressed. The walk is `validate`'s, with its bounds, so it
		ends where `validate` would; a run behind a pointer that `validate`
		would refuse is refused here too, and `cap` short of the bytes is
		SITU_ERR_BOUNDS with nothing promised in `out`."""
		held = traverse.follow_of(self.schema, self.resolved.structs, struct)
		if held is None:
			return []
		run   = c_name(self._local(struct, held.run))
		nxt   = ident(self.prefix, struct.name, run, "next")
		ended = ident(self.prefix, struct.name, run, "ended")
		again = ident(self.prefix, struct.name, "view")
		check = ident(self.prefix, held.element.name, "validate")
		size  = ident(self.prefix, held.element.name, "extent")
		cond  = self._over_fields(held.element, held.condition, "follow_e")
		last  = self._over_fields(held.element, held.condition, "follow_last")
		where = self._over_fields(held.element, held.offset, "follow_last")
		name  = ident(self.prefix, struct.name, run, "copy")
		return [
			"",
			f"/** {held.run.path}, every element across its pointers and the",
			" * pointers left out, into `out`: at most "
			f"{held.total} bytes, which is the",
			" * `follow`'s own bound, so a buffer that large always suffices",
			f" * (26.1482). SITU_ERR_CONSTRAINT where `validate` would refuse the",
			" * chain, SITU_ERR_BOUNDS where `cap` is short. */",
			f"static inline situ_err_t {name}(situ_view_t view, uint8_t *out,",
			"\t\tuint32_t cap, uint32_t *len)",
			"{",
			"\tconst situ_msg_t *follow_msg = view.owner;",
			"\tsitu_view_t follow_at = view;",
			"\tuint32_t follow_hops = 0u;",
			"\tuint32_t follow_total = 0u;",
			"",
			"\tif (out == NULL || len == NULL) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			"\tfor (;;) {",
			"\t\tsitu_cursor_t follow_cur = {0u, 0u, 0u};",
			"\t\tsitu_view_t follow_e;",
			"\t\tsitu_view_t follow_last = follow_at;",
			"\t\tint follow_any = 0;",
			"",
			f"\t\tif (follow_hops > 0u && !{ended}(follow_at)) {{",
			"\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t}",
			f"\t\twhile ({nxt}(follow_at, &follow_cur, &follow_e) == SITU_OK) {{",
			"\t\t\tfollow_last = follow_e;",
			"\t\t\tfollow_any = 1;",
			"\t\t\tif (follow_hops > 0u) {",
			f"\t\t\t\tconst situ_err_t follow_err = {check}(follow_e);",
			"",
			"\t\t\t\tif (follow_err != SITU_OK) {",
			"\t\t\t\t\treturn follow_err;",
			"\t\t\t\t}",
			"\t\t\t}",
			f"\t\t\tif (!({cond})) {{",
			f"\t\t\t\tconst uint32_t follow_n = {size}(follow_e);",
			"",
			f"\t\t\t\tif (follow_total + follow_n > {held.total}u) {{",
			"\t\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t\t}",
			"\t\t\t\tif (follow_total + follow_n > cap) {",
			"\t\t\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t\t\t}",
			"\t\t\t\tfor (uint32_t follow_i = 0u; follow_i < follow_n; follow_i++) {",
			"\t\t\t\t\tout[follow_total + follow_i] = situ_base(follow_e)[follow_i];",
			"\t\t\t\t}",
			"\t\t\t\tfollow_total += follow_n;",
			"\t\t\t}",
			"\t\t}",
			f"\t\tif (!follow_any || !({last})) {{",
			"\t\t\tif (follow_hops > 0u && !follow_any) {",
			"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t}",
			"\t\t\t*len = follow_total;",
			"\t\t\treturn SITU_OK;",
			"\t\t}",
			"\t\tif (follow_msg == NULL) {",
			"\t\t\treturn SITU_ERR_BOUNDS;	/* no message to follow into */",
			"\t\t}",
			"\t\t{",
			f"\t\t\tconst uint64_t follow_to = (uint64_t)({where});",
			"\t\t\tconst uint32_t follow_here ="
			" (uint32_t)(situ_base(follow_last) - follow_msg->base);",
			"",
			"\t\t\tif (follow_to >= follow_here"
			f" || ++follow_hops > {held.hops}u) {{",
			"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t}",
			f"\t\t\tif ({again}(follow_msg, (uint32_t)follow_to,",
			"\t\t\t\t\tfollow_msg->size - (uint32_t)follow_to,"
			" &follow_at) != SITU_OK) {",
			"\t\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t\t}",
			"\t\t}",
			"\t}",
			"}",
		]

	def _follow_check(self, struct: ResolvedStruct) -> list[str]:
		"""`follow` (26.1475): the chain a pointer starts, walked here.

		Each pointer strictly before itself, at most `hops` of them, and at
		most `total` bytes of elements behind them, so the walk ends within
		a number the schema states -- what c-ares's quadratic chase lacked.
		The first view's run is this `validate`'s own; one reached through a
		pointer is not, so its run's end and each element are asked here."""
		held = traverse.follow_of(self.schema, self.resolved.structs, struct)
		if held is None:
			return []
		run   = c_name(self._local(struct, held.run))
		nxt   = ident(self.prefix, struct.name, run, "next")
		ended = ident(self.prefix, struct.name, run, "ended")
		again = ident(self.prefix, struct.name, "view")
		check = ident(self.prefix, held.element.name, "validate")
		size  = ident(self.prefix, held.element.name, "extent")
		cond  = self._over_fields(held.element, held.condition, "follow_e")
		last  = self._over_fields(held.element, held.condition, "follow_last")
		where = self._over_fields(held.element, held.offset, "follow_last")
		return [
			f"\t/* {held.run.path} is followed (26.1475): a pointer strictly",
			f"\t * backward, at most {held.hops} of them and {held.total} bytes"
			" behind them. */",
			"\tif (view.owner != NULL) {",
			"\t\tconst situ_msg_t *follow_msg = view.owner;",
			"\t\tsitu_view_t follow_at = view;",
			"\t\tuint32_t follow_hops = 0u;",
			"\t\tuint32_t follow_total = 0u;",
			"",
			"\t\tfor (;;) {",
			"\t\t\tsitu_cursor_t follow_cur = {0u, 0u, 0u};",
			"\t\t\tsitu_view_t follow_e;",
			"\t\t\tsitu_view_t follow_last = follow_at;",
			"\t\t\tint follow_any = 0;",
			"",
			f"\t\t\tif (follow_hops > 0u && !{ended}(follow_at)) {{",
			"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t}",
			f"\t\t\twhile ({nxt}(follow_at, &follow_cur, &follow_e) == SITU_OK) {{",
			"\t\t\t\tfollow_last = follow_e;",
			"\t\t\t\tfollow_any = 1;",
			"\t\t\t\tif (follow_hops > 0u) {",
			f"\t\t\t\t\tconst situ_err_t follow_err = {check}(follow_e);",
			"",
			"\t\t\t\t\tif (follow_err != SITU_OK) {",
			"\t\t\t\t\t\treturn follow_err;",
			"\t\t\t\t\t}",
			"\t\t\t\t}",
			f"\t\t\t\tif (!({cond})) {{",
			f"\t\t\t\t\tfollow_total += {size}(follow_e);",
			f"\t\t\t\t\tif (follow_total > {held.total}u) {{",
			"\t\t\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t\t\t}",
			"\t\t\t\t}",
			"\t\t\t}",
			f"\t\t\tif (!follow_any || !({last})) {{",
			"\t\t\t\tbreak;",
			"\t\t\t}",
			"\t\t\t{",
			f"\t\t\t\tconst uint64_t follow_to = (uint64_t)({where});",
			"\t\t\t\tconst uint32_t follow_here ="
			" (uint32_t)(situ_base(follow_last) - follow_msg->base);",
			"",
			"\t\t\t\tif (follow_to >= follow_here"
			f" || ++follow_hops > {held.hops}u) {{",
			"\t\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t\t}",
			f"\t\t\t\tif ({again}(follow_msg, (uint32_t)follow_to,",
			"\t\t\t\t\t\tfollow_msg->size - (uint32_t)follow_to,"
			" &follow_at) != SITU_OK) {",
			"\t\t\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t\t\t}",
			"\t\t\t}",
			"\t\t}",
			"\t}",
		]

	def _probes_once(self, struct: ResolvedStruct) -> bool:
		"""Whether `check` splits into a probe and a `_check_below` (26.1175).

		A recursive struct's `check` asks `nesting` over its whole subtree
		before anything else, and every level of the cycle below it asked
		again: a JSON document six brackets deep was probed two dozen times,
		each probe a walk of what lay under it, and validation ran at 0.40
		MB/s. The probe at the top bounds every level under it -- a level
		below nests one less than the one above -- so a parent hands a
		descending child to `_check_below`, its checks without the probe.

		Only where every struct of the cycle states one bound, which is the
		condition under which "the top passed" implies "this level passes";
		and only in the `.c`, where a static helper is one translation
		unit's own. An imported struct's checks are `static inline` in the
		header, and keep their probe.
		"""
		if not self._recursive(struct.name) or not self._depth_checks(struct) \
				or self._imported(struct.name) or is_linked(struct.name):
			return False
		bounds = {(declared_depth(self.schema, peer),
		           depth_limit(self.schema, peer))
		          for peer in recursion_cycle(self.resolved.structs,
		                                      struct.name)}
		return len(bounds) == 1

	def _probed_once(self, struct: ResolvedStruct, lines: list[str],
			linkage: str) -> list[str]:
		"""`_validate_body`'s lines with the probe hoisted out (26.1174's
		sibling, 26.1175): calls to a descending child go to its
		`_check_below`, and this struct's own `check` becomes the probe and
		a call to its `_check_below` where `_probes_once` says so.

		Derived from the lines rather than written twice, so the two cannot
		disagree about a check: the depth group is located exactly, and a
		body without it is left as it was.
		"""
		if linkage or not self._recursive(struct.name):
			return lines
		named  = ident(self.prefix, struct.name, "check")
		signed = f"situ_err_t {named}(situ_view_t view, uint32_t *which" \
		         f"{self._argument_tail(struct)})"
		if lines.count(signed) != 1:
			return lines
		start = lines.index(signed)
		end   = lines.index("}", start) + 1
		# The calls inside this `check`, and nowhere else: `validate` below
		# it calls `check` and is not a level of anything.
		body  = lines[start + 1:end]
		for peer in recursion_cycle(self.resolved.structs, struct.name):
			held = self.resolved.structs[peer]
			if not self._probes_once(held) or not self._descends(struct, peer):
				continue
			below    = ident(self.prefix, peer, "check_below")
			validate = re.escape(ident(self.prefix, peer, "validate"))
			check    = re.escape(ident(self.prefix, peer, "check"))

			def lowered(found: re.Match[str], below: str = below) -> str:
				if found.group(1):
					return f"{below}({found.group(1)}, NULL)"
				return f"{below}({found.group(2)}, NULL"

			body = [re.sub(rf"\b(?:{validate}\((\w+)\)|{check}\((\w+), NULL)",
			               lowered, line)
			        for line in body]
		lines = [*lines[:start + 1], *body, *lines[end:]]
		if not self._probes_once(struct):
			return lines

		below = ident(self.prefix, struct.name, "check_below")
		depth = self._depth_checks(struct)
		probe = next((at for at in range(start, end - len(depth) + 1)
		              if lines[at:at + len(depth)] == depth), None)
		if probe is None:
			return lines
		head = lines[start + 1:probe]
		return [
			*lines[:start],
			f"static situ_err_t {below}(situ_view_t view, uint32_t *which"
			f"{self._argument_tail(struct)})",
			*head,
			*lines[probe + len(depth):end],
			"",
			"/* The probe, once, at the top of the cycle; every level below",
			" * is bounded by it, and is checked without probing again. */",
			signed,
			*head,
			*depth,
			f"\treturn {below}(view, which{self._argument_args(struct)});",
			"}",
			*lines[end:],
		]

	def _refuse_checks(self, struct: ResolvedStruct) -> list[str]:
		"""A `refuse` makes a message illegal, so `validate` says so (0051).

		Last, after every member check, and the other four descriptions put
		theirs in the same place. A `when` is a predicate over the whole
		struct, so a member that is wrong is the more specific answer -- and
		order decides which code comes back, so five descriptions agreeing
		about the verdict and not about the order would disagree on any
		frame that trips both.

		`*which` stays the sentinel. The CHECK ids name a member and a
		message has none; the MSG ids are a different space, and writing one
		into the other would hand a caller an id that resolves to whichever
		member happens to sit at that index. `messages` is what names a
		refusal of this kind.
		"""
		held = [when for when in traverse.messages(self.schema, struct.name)
		        if when.severity is ast.Severity.REFUSE]
		if not held:
			return []

		lines = ["", "\t/* What the schema refuses this message over (0051)."
		         " `*which` is set", "\t * to the sentinel rather than to an"
		         " id: a CHECK id names a member", "\t * and a `when` is a"
		         " predicate over the whole struct, so there",
		         "\t * is none to name. `messages` names one of these."
		         " Written on the", "\t * line above the refusal because"
		         " that is `check`'s contract. */"]
		walked: set[str] = set()
		for when in held:
			expr, same = traverse.run_equalities(
				when.expr, struct, self.resolved.structs, when.name)
			lines.extend([
				*self._shared_walks(struct, same, walked),
				f"\tif ({self._when(struct, expr, same)}) {{",
				f"\t\t/* {when.name} */",
				f"\t\t*which = {_NO_CHECK};",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
			])
		return lines

	def _checks_for(self, struct: ResolvedStruct, entry: Resolved) -> list[str]:
		"""Everything `validate` says about one member.

		The bounds question comes first and does not replace the rest: a
		member can be both out of the frame and constrained, and returning
		early on the first left `[must_eq]` unchecked for every dynamically
		placed field the moment the offset check landed.
		"""
		# A parameter's own bound is the solver's (26.545): it bounds the
		# argument the caller supplies, and no backend checks it -- Python
		# and Rust never did, and this read it through a getter nobody
		# emits, so the header did not compile (26.805).
		if entry.placement.parameter or self._unplaced(struct, entry.placement):
			return []
		# A versioned member's fit is asked *inside* its version gate, not
		# ahead of it. Asked ahead, a version 1 message was rejected as
		# truncated for not carrying a member version 1 does not have -- which
		# is the opposite of what 19.4 exists to say -- and, where the member
		# was present but the frame short, C reported the constraint against
		# the clamped zero while the other three reported bounds.
		versioned = (entry.placement.since is not None
		             and entry.placement.version_field is not None)

		placed = self._placed_checks(struct, entry.placement)
		if placed:
			return [*self._fits_check(struct, entry.placement), *placed]

		return [*([] if versioned
		          else self._fits_check(struct, entry.placement)),
		        *self._arm_fits_check(struct, entry.placement),
		        *self._arm_validation(struct, entry.placement),
		        *self._tlv_check(struct, entry.placement),
		        *self._arm_each(struct, entry.placement),
		        *self._reserved_since(struct, entry.placement,
		                              self._member_checks(struct, entry)),
		        *self._own_chars_check(struct, entry.placement)]

	def _placed_checks(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""What a run or a float placed by `at` is held to, over the bytes
		its own `_view` finds in the message (26.1842). The checks are those
		of a run in the frame; they read it at this view's offset, which a
		placed member does not have."""
		asked = traverse.placed_checks(self.resolved.structs, self.tokens,
		                               struct, placement)
		if not asked:
			return []
		scalar = placement.scalar
		assert scalar is not None
		local = c_name(self._local(struct, placement))
		held  = f"{local}_held"
		span  = (f"{held}.base", f"{held}.limit")
		env   = self.resolved.layout.env

		def number() -> list[str]:
			value = f"{local}_located"
			read  = self._load_expression(scalar, placement, span[0], offset=0)
			return [f"\tconst {self._ctype(scalar)} {value} = {read};", "",
			        *self._attr_checks(struct, placement, value, env)]

		made = {
			"pinned":    lambda: self._pinned_run_check(
				struct, placement, traverse.pinned_runs(placement) or (),
				span[0]),
			"digits":    lambda: self._bcd_run_check(struct, placement, span),
			"text":      lambda: [
				*self._encoding_check(struct, placement, scalar, span),
				*(self._nul_check(struct, placement, scalar, span[0])
				  if any(attr.name == "nul_terminated"
				         for attr in placement.attrs) else [])],
			"token":     lambda: self._token_check(struct, placement,
			                                       span=span),
			"chars":     lambda: self._chars_check(struct, placement, span),
			"matches":   lambda: self._matches_check(struct, placement,
			                                         arm=False, span=span),
			"ascending": lambda: self._ordering_check(struct, placement,
			                                          span=span),
			"number":    number,
		}
		checks = [line for kind in asked for line in made[kind]()]
		args   = self._argument_args_in(
			struct, *(text or "" for text
			          in self._located_texts(struct, placement)))
		fetch  = (f"{ident(self.prefix, struct.name, local, 'view')}"
		          f"(view.owner, view, &{held}{args})")
		must   = traverse.placed_held(asked)
		return [
			f"\t/* {placement.path}: at `{placement.located_shown}` from the"
			" start of the message */",
			"\t{",
			f"\t\tsitu_view_t {held};",
			"",
			*([f"\t\tif (view.owner == NULL || {fetch} != SITU_OK) {{",
			   "\t\t\treturn SITU_ERR_BOUNDS;",
			   "\t\t}",
			   *("\t" + line if line else line for line in checks)] if must else
			  [f"\t\tif (view.owner != NULL && {fetch} == SITU_OK) {{",
			   *("\t\t" + line if line else line for line in checks),
			   "\t\t}"]),
			"\t}",
		]

	def _reserved_since(self, struct: ResolvedStruct, placement: Placement,
			lines: list[str]) -> list[str]:
		"""A reserved member's checks, asked only of a message that has it.

		It has no accessor to say so, as every other versioned member's
		does: an older message was held to the pattern in whatever bytes
		followed it, and one the frame cut was read past its end (26.1756).
		"""
		if not traverse.reserved_from_a_version(struct, placement) or not lines:
			return lines
		assert placement.version_field is not None
		version = self._version(struct, placement, "view")
		fits = self._fits_check(struct, placement)
		if placement.offset_bits is not None and placement.is_fixed_size:
			end  = (placement.offset_bits + placement.size_bits + BITS_PER_BYTE - 1) \
				// BITS_PER_BYTE
			fits = [f"\tif (view.limit < {end}u) {{",
			        "\t\treturn SITU_ERR_BOUNDS;", "\t}"]
		return [f"\tif ({version} >= {placement.since}u) {{",
		        *[f"\t{line}" if line else line for line in [*fits, *lines]],
		        "\t}"]

	def _unplaced(self, struct: ResolvedStruct, placement: Placement) -> bool:
		"""Whether a member of this struct stands behind one nobody can
		measure. It has no accessor and says so, and its check and its setter
		called the ones it has not (26.1415)."""
		return placement.offset_bits is None and placement.located is None \
			and is_own_member(struct, placement) \
			and self._offset_blocker(struct, placement) is not None

	def _tlv_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A `tlv` region's items fill it exactly (26.737).

		Through `_whole`, which the cursor block defines beside `first` and
		`next` and which returns the error the walk stopped on -- so a cut
		item is BOUNDS and a `default: error` arm CONSTRAINT, as each
		accessor already reports them.
		"""
		if "." in placement.path[len(struct.name) + 1:]:
			return []
		grammar = placement.tlv_grammar
		if placement.kind != "tlv" or grammar is None or not grammar.walkable:
			return []
		whole = ident(self.prefix, struct.name,
		              c_name(self._local(struct, placement)), "whole")
		return [
			f"\t/* {placement.path}: every item is whole and admitted, to the"
			" end",
			"\t * of the region (26.737). */",
			"\t{",
			f"\t\tconst situ_err_t err = {whole}(view);"
			if not traverse.follows_itself(
				self.schema, self.resolved.structs, placement) else
			f"\t\tconst situ_err_t err = {whole}_within(view, situ_deep);",
			"",
			"\t\tif (err != SITU_OK) {",
			"\t\t\treturn err;",
			"\t\t}",
			"\t}",
		]

	def _arm_validation(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Validate the arm the discriminant selects, through its own type.

		Nothing did. A variant's check was the discriminant and nothing else,
		so every constraint inside an arm -- a `[must_eq]`, an enum with
		`default = error`, a `reserved` field the format says is zero -- was
		declared by the schema and enforced by no backend. It went unnoticed
		because no arm in this repository had a struct with a constraint in it
		until an ICMP fragmentation message did.

		Through the arm's own accessor, which already refuses the arm that is
		not present: asking the discriminant again here would be a second
		place that has to agree about which arm is there.

		The accessor refuses for two different reasons, though, and only one
		of them is this validator's business to pass over. `SITU_ERR_VERSION`
		is "not the arm this message carries", which is nothing to check.
		Anything else is "the arm this message *does* carry does not fit the
		frame" -- a Modbus read response whose byte count claims 256 bytes of
		a 40-byte frame -- and that is a malformed message, which is the
		question `validate` exists to answer (invariant 42).
		"""
		found = arm_of(struct, placement)
		if found is None or placement.type_name not in self.structs:
			return []
		# Not an arm in a sealed region: `validate` runs on the plain view,
		# where the interior is the codec's output, and the arm has no
		# `_view` to validate through (26.763).
		if self._region_arm(struct, placement):
			return []
		# Nor one of a variant nobody places, which has no accessor: behind a
		# run in another variant's arm, say. The other three decline it here
		# too, and C called the getter and the view it never wrote (26.1788).
		if self._offset_blocker(struct, found[0]) is not None:
			return []

		# One of them, not a run of them: `_view` is emitted for an arm that
		# *is* a struct, and this called it for an arm that is a run of one.
		# A run's elements have a walk of their own, `_arm_run_elements`.
		if not self._is_arm_struct(placement):
			return []

		inner = self.resolved.structs.get(placement.type_name or "")
		if inner is None or (not inner.layout.is_fixed_size
		                     and not self._has_extent(inner)):
			return []

		local = c_name(self._local(struct, placement))
		# `_member_args` against the accessor's `_member_tail`: one
		# question, so the call and the definition cannot disagree.
		# A located arm is reached from the message, through the view's
		# owner, as a located member is (26.1044).
		# Its arguments are left to the plumbing (26.1535), which gives the
		# accessor what its body reads and completes each call short of it:
		# passed here as well, a parameter choosing the arm went twice and
		# the header did not compile (26.1607).
		call = (f"{ident(self.prefix, struct.name, local, 'view')}"
		        "(view.owner, view, &arm)"
		        if placement.located is not None else
		        f"{ident(self.prefix, struct.name, local, 'view')}"
		        f"(view, &arm{self._member_args(struct, placement)})")
		# The arm's absent test first, the one its accessor answers
		# SITU_ERR_VERSION on: a JSON value opened all five arms' views,
		# and each absent one found `kind` behind its whitespace (26.1215).
		guard = self._arm_guard(struct, placement) \
			if placement.located is None else None
		if guard is not None and guard[0] != "0":
			call = f"!({guard[0]}) ? {call} : SITU_ERR_VERSION"
		return [
			f"\t/* {placement.path}: the arm the discriminant selects carries",
			"\t * its own constraints, and its own validator is what knows",
			"\t * them. A different arm is nothing to check; this arm not",
			"\t * fitting the frame is a malformed message. */",
			"\t{",
			"\t\tsitu_view_t arm;",
			f"\t\tconst situ_err_t got = {call};",
			"",
			"\t\tif (got == SITU_OK) {",
			f"\t\t\tconst situ_err_t err = "
			f"{ident(self.prefix, placement.type_name or '', 'validate')}"
			f"(arm{self._child_args(struct, placement)});",
			"",
			"\t\t\tif (err != SITU_OK) {",
			"\t\t\t\treturn err;",
			"\t\t\t}",
			"\t\t} else if (got != SITU_ERR_VERSION) {",
			"\t\t\treturn got;",
			"\t\t}",
			"\t}",
		]

	def _is_arm_struct(self, placement: Placement) -> bool:
		"""Whether an arm is one struct rather than a run of them."""
		return (placement.array_count is None
		        and not placement.delimiters
		        and placement.repeat_while is None
		        and not data_sized(placement))

	def _arm_fits_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The arm the discriminant selects has to fit the frame it is in.

		`_fits_check` skips a dotted path, and every arm member has one, so
		the whole of a variant was outside the length checks -- and a DNS label
		declaring 55 bytes in a five-byte frame is the same lie
		`u8 opts[hdr.length]` tells. The accessors clamp it now (26.35); this
		is the other half of that bargain, without which clamping silently
		turns a lie into a truncation.

		Asked through the accessor rather than by re-deriving the discriminant
		test: it already refuses the arm that is not present and already
		clamps, so a short answer *is* the mismatch. Duplicating the guard here
		would be a fifth place that has to agree about which arm is there.
		"""
		found = arm_of(struct, placement)
		scalar = placement.scalar
		if found is None or placement.sized_by is None or scalar is None:
			return []
		if scalar.bits != BITS_PER_BYTE \
				or traverse.framed_inside(struct, placement) \
				or not self._has_length(struct, placement):
			return []
		# Behind a gate it has no accessor on the plain view, and its bytes
		# are for the interior's own `validate` once it is open (26.1834).
		if self._gate_type(struct, placement) is not None:
			return []

		local = c_name(self._local(struct, placement))
		return [
			f"\t/* {placement.path}: the arm the discriminant selects has to",
			"\t * fit the frame. The accessor clamps; this is where a message",
			"\t * that does not fit is called malformed. */",
			"\t{",
			"\t\tconst uint8_t *held = NULL;",
			"\t\tuint32_t held_len = 0u;",
			"",
			f"\t\tif ({ident(self.prefix, struct.name, local, 'ptr')}"
			f"(view, &held, &held_len{self._member_args(struct, placement)})"
			" == SITU_OK",
			f"\t\t\t\t&& held_len < ({self._length_expression(struct, placement)})) {{",
			"\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t}",
			"\t}",
		]

	def _delegates(self, struct: ResolvedStruct,
			placement: Placement) -> bool:
		"""Whether this struct's `check` validates a member through its type.

		The condition the struct-typed branch below already decides, asked
		once so that `_checked_by_its_own_type` can lean on the SAME answer.
		Where the delegation is declined -- no sub-view was emitted, or the
		nested type has no extent to measure one with -- the nested
		validator is never called, and a member's own check is then the only
		coverage there is.
		"""
		if placement.scalar is not None \
				or placement.type_name not in self.structs:
			return False
		if self._offset_blocker(struct, placement) is not None:
			return False
		nested = self.resolved.structs.get(placement.type_name)
		if nested is not None and not nested.layout.is_fixed_size \
				and not self._has_extent(nested):
			return False
		return True

	def _checked_by_its_own_type(self, struct: ResolvedStruct,
			placement: Placement) -> bool:
		"""Whether a dotted member belongs to a type we delegate to (26.560).

		*An element's own members are checked under the element's struct, not
		here* is stated by six of the eight branches in `_member_checks`. Two
		did not have it -- the span attributes and a varint's value bounds --
		so `outer { inner i; u8 kind [max = 3]; }` emitted
		`SITU_OUTER_I_NAME_CHECK` and `SITU_OUTER_I_V_CHECK` beside the
		delegation that already covers them, and `SITU_OUTER_KIND_CHECK` came
		out 3 where the other three backends and the walkers say 1. `0051`
		calls the id the contract.

		**Not the bare dotted test those six use**, and that is the whole of
		why this is a method. A member of a `sealed` region is dotted too and
		has no nested validator to delegate to: its own check is the only one
		there is, and a dotted test would delete it. What makes a nested
		struct's member different is that something else checks it.
		"""
		rest = placement.path[len(struct.name) + 1:]
		parts = rest.split(".")
		if len(parts) < 2:
			return False
		# EVERY prefix, not just the first. A member inside a variant ARM is
		# two deep -- `s.x.c.count` -- and the first component is the
		# variant, which nothing delegates to, so this answered False and
		# the check was emitted here as well: `situ_s_x_c_count_get`, a name
		# nothing defines, where the accessor is `situ_col_count_get` on the
		# arm's own struct. The arm IS delegated to, one component further
		# in, and `situ_col_check` already makes that very check -- so the
		# duplicate was redundant as well as uncompilable (26.682).
		for depth in range(1, len(parts)):
			owner = self.resolved.find(
				f"{struct.name}.{'.'.join(parts[:depth])}")
			if owner is not None \
					and self._delegates(struct, owner.placement):
				return True
		return False

	def _member_checks(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		placement = entry.placement
		scalar    = placement.scalar

		# A run of an enum, element by element, and before every path below:
		# a counted one reached the scalar check and named a getter no array
		# has, and a fixed one left at the array test unchecked (26.1013).
		# Its own members only; a nested struct's is checked under it.
		if self._enum_run(placement) \
				and not self._dotted(struct, placement):
			return self._enum_run_check(
				struct, placement, c_name(self._local(struct, placement)))
		if traverse.is_bcd_run(placement) \
				and not self._dotted(struct, placement):
			return self._bcd_run_check(struct, placement)

		# A marker states one of its two orders; anything else is a header
		# that names none, which every read below would take as big
		# (26.964).
		if placement.kind == "marker" \
				and not self._dotted(struct, placement):
			held  = (f"{ident(self.prefix, struct.name, c_name(self._local(struct, placement)), 'get')}"
			         "(view)")
			marker = self.markers[placement.type_name or placement.name]
			bits   = placement.size_bits
			return [
				f"\t/* {placement.path}: one of its literals */",
				f"\tif (!({self._marker_test(marker, held, 'little', bits)})"
				f" && !({self._marker_test(marker, held, 'big', bits)})) {{",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
			]

		# A SIZED token member (0070): the span its length says, compared
		# against the arms as a delimited one's is. Its fit is `_fits_check`'s.
		if placement.type_name in self.tokens and not placement.delimiters \
				and not self._dotted(struct, placement):
			return self._token_check(struct, placement,
			                         fixed = placement.array_count)

		# An element's own members are checked under the element's struct, not
		# here -- the same rule the delimiter case applies below, and the same
		# reason: the discriminant is a field of `label`, not of the struct
		# holding a run of them, so this emitted a comparison against a name
		# that is not in scope.
		if placement.kind == "variant":
			if self._dotted(struct, placement):
				return []
			return self._discriminant_check(struct, placement)

		# A delimited member's delimiter has to be there. What needs no check
		# is that the content EXCLUDES the delimiter: the scan stops at the
		# first one, so it holds by construction rather than because anything
		# looks. A missing delimiter is different, and is the truncated-frame
		# case.
		#
		# This said "that is the one thing parse can check about it" until
		# 26.566, and the token check three lines down is one of the things
		# that contradicted it -- as does `[encoding]`, and a `max` on the
		# scan. The claim was about the delimiter and had been written about
		# parse.
		#
		# An element's own members are checked under the element's struct, not
		# here. They appear in this struct's entries under a dotted path
		# because the map names them, and carrying the delimiter through so
		# the map reads consistently brought them into this loop as well.
		if placement.delimiters:
			# A token set rides on the delimiter check rather than replacing
			# it: the two say different things, and both can fail. A frame
			# with no delimiter is truncated, and a complete frame holding a
			# word nobody declared is a constraint (0055).
			if not self._dotted(struct, placement):
				return [*self._delimiter_check(struct, placement),
				        *self._token_check(struct, placement)]

			# A DELIMITED ARM used to `return []` here (26.423), which is
			# the whole of why its `[encoding]` reached nobody: the line
			# read as "an arm's members belong to the arm" and meant "check
			# nothing". Gated rather than dropped, which is the answer this
			# file has reached four times now -- the answer to a check asked
			# unconditionally is to ask it conditionally, not to delete it.
			#
			# Written here rather than by reusing `_delimiter_check`, and
			# that is not a preference: a MEMBER's `_ptr` hands back a bare
			# pointer, while an ARM's takes the pointer and the length out
			# through parameters so that the gate has somewhere to put
			# `SITU_ERR_VERSION`. The member's lines name a function of the
			# same name and a different signature, so reusing them compiled
			# on nobody's machine -- measured, after reading the generated
			# text and believing it.
			# Read inside a region, whose own struct asks it (26.1840, 26.1900).
			if arm_of(struct, placement) is None \
					or traverse.framed_inside(struct, placement):
				return []
			guard = self._arm_guard(struct, placement)
			if guard is None:
				return []
			test, _name = guard
			# A run of records in an arm has no `_terminated`: no accessor
			# reaches into one, and the variant's own check walks it
			# (26.781).
			term = (ident(self.prefix, struct.name,
			              c_name(self._local(struct, placement)), "terminated")
			        if must_be_terminated(placement)
			        and not is_struct_run(self.resolved.structs, placement)
			        else None)
			inner = [
				*([f"\t/* `{placement.name}` runs to"
				   f" {render_delimiter(placement.delimiter)}, and a frame",
				   "\t * without it was cut short. */",
				   f"\tif (!{term}(view{self._terminated_args(struct, placement)})) {{",
				   "\t\treturn SITU_ERR_CONSTRAINT;",
				   "\t}"] if term else []),
				*(self._encoding_check(struct, placement, scalar)
				  if scalar is not None else []),
				*self._token_check(struct, placement),
				# A delimited TEXT NUMBER's spelling, digits and declared
				# range (26.852). 26.423 left these out in all four
				# together: the member path reads a parsed value through an
				# accessor an arm does not have, and an arm's `_ptr` takes
				# the pointer and the length out through PARAMETERS so the
				# gate has somewhere to put `SITU_ERR_VERSION` -- which is
				# the same signature difference the comment above records.
				# So the span comes out of that call and is parsed here.
				*self._arm_digits(struct, placement),
			]
			if not inner:
				return []
			return [
				f"\t/* {placement.path}: checked where the discriminant",
				"\t * selects this arm, and nothing to check where it does",
				"\t * not. */",
				f"\tif (!({test})) {{",
				*[f"\t{one}" if one.strip() else one for one in inner],
				"\t}",
			]

		# A struct-typed member carries its own constraints, and they are not
		# this function's to restate: delegate to the type's own validator.
		# Without this the enclosing struct validated nothing at all, so a
		# `Packet` whose `hdr.version` was wrong parsed clean -- which is the
		# bug `gen-checks` found on its first run.
		if scalar is None and placement.type_name in self.structs:
			# The same question `_checked_by_its_own_type` asks of a member of
			# this one, so the two cannot drift: what it skips is exactly what
			# this emits.
			if not self._delegates(struct, placement):
				return []		# no sub-view was emitted to validate through
			return self._nested_validation(struct, placement)

		# A reserved array is still a constraint. Skipping it left `reserved
		# u8[3]` unchecked in the one example where it matters most: those
		# three bytes sit inside an authenticated region, so a receiver that
		# ignores them lets a sender vary bytes the format calls fixed without
		# disturbing the tag. Section 8.8 calls that malleability control and
		# it is the reason reserved fields are a constraint rather than a
		# comment.
		# ...and a reserved run the *message* sizes is one too. It reached the
		# scalar branch below instead -- `array_count` being None for one --
		# and read it at a static offset it has not got, which is an assertion
		# out of the layout module rather than a diagnostic.
		#
		# A plain `reserved u16;` after a variable-length member is the same
		# crash with fewer moving parts, and it goes through here as well: for
		# a whole-byte scalar "the value is zero" and "every byte is zero" are
		# the same statement, whatever the byte order, so the byte loop
		# answers it without needing a load at an offset that is not a
		# constant.
		#
		# An element's own members are checked under the element's struct, not
		# here -- the same rule the variant and delimiter cases above state,
		# and a run's reserved padding is exactly that: `attrs[].<reserved0>`
		# appears in this struct's entries because the map names it, and its
		# length expression reads a field of the *element*.
		# 0052: `u8 sig[4] [must_eq = "WOZ2"]` is one span comparison. It sits
		# above the reserved run because both are byte loops over a fixed
		# count and only the expected bytes differ -- and below the variant
		# and delimiter cases, which are about members this one cannot be.
		# An element's own members are checked under the element's struct,
		# not here -- the same rule the variant, delimiter and reserved-run
		# branches state, and for the same reason. Without it `packet`
		# emitted the `connect` arm's magic inline and refused every packet
		# that was not a CONNECT, whatever the discriminant said.
		#
		# The four-way differential caught it on a random buffer: C said
		# constraint where the other three said ok, which is the one shape
		# that test exists to find.
		pinned = pinned_runs(placement)
		if pinned is not None:
			dotted = self._dotted(struct, placement)
			if not dotted:
				return self._pinned_run_check(struct, placement, pinned)
			# A pinned SPAN inside a variant arm -- a byte-run enum's
			# membership, or a `[must_eq]` on a run. Suppressed until now
			# for the reason the comment above gives, and the answer to a
			# check asked unconditionally is to ask it conditionally.
			#
			# `_arm_guard` hands back the test the arm's own accessors use
			# to refuse `SITU_ERR_VERSION`, which is "NOT this arm", so the
			# check runs under its negation. Reusing the member's check
			# verbatim rather than writing a second byte comparison: the
			# two would then be two places that have to agree about what
			# `[must_eq = "BM" | "MZ"]` means.
			guard = self._arm_guard(struct, placement)
			if guard is None:
				return []
			test, _name = guard
			inner = self._pinned_run_check(struct, placement, pinned)
			# And the span has to BE there before it is compared. A
			# struct's `SIZE_MIN` is its SHORTEST arm, so a fixed-size arm
			# longer than that ends past a frame the view accepted --
			# `u8 kind; variant { case 1: sig marker; case 2: u8 flag; }`
			# has SIZE_MIN 2 and a two-byte marker at offset 1. Without
			# this guard the comparison below reads byte 2 of a two-byte
			# frame: AddressSanitizer calls it a heap-buffer-overflow, and
			# Rust panics on the same slice.
			#
			# An ordinary pinned member does not need it because
			# `_fits_check` covers one at a dynamic offset, and
			# `_arm_fits_check` covers a `sized_by` arm. A FIXED-size arm
			# past the minimum is the cell neither reaches -- and it is
			# reachable only now, because until this branch existed the
			# check was not emitted at all.
			width = byte_span(placement)
			guard_lines = []
			if width is not None:
				guard_lines = [
					f"\t\tif (!situ_in_bounds(view,"
					f" {self._base_expression(struct, placement)},"
					f" {width[1]}u)) {{",
					"\t\t\treturn SITU_ERR_BOUNDS;",
					"\t\t}",
				]
			return [
				f"\t/* {placement.path}: checked where the discriminant",
				"\t * selects this arm, and nothing to check where it does",
				"\t * not. */",
				f"\tif (!({test})) {{",
				*guard_lines,
				# A blank separator stays blank: indenting it makes a
				# line holding one tab, which the style gate reads as
				# trailing whitespace -- and does, correctly.
				*[f"\t{one}" if one.strip() else one for one in inner],
				"\t}",
			]

		if scalar is not None and placement.kind == "reserved" \
				and not self._dotted(struct, placement) \
				and (placement.array_count is not None
				     or data_sized(placement)
				     or (placement.offset_bits is None
				         and not scalar.is_bit_packed)):
			return [*self._pad_bounds_check(struct, placement),
			        *self._reserved_array_check(struct, placement, scalar)]

		# `[encoding]` is a claim about what the bytes are. Section 8.6 offers
		# it, and it was accepted and dropped on the floor until now: a schema
		# could declare a field ASCII and the generated code would neither
		# check it nor record it.
		#
		# Both, where the field declares both, and that is the whole of the
		# fix: these were two branches of one chain, so `u8 name[16]
		# [nul_terminated, encoding = utf8]` got the encoding check and the
		# terminator went unchecked -- in the one backend that had had the
		# check longest. The other three emit both and disagreed with C about
		# `edges.labelled` for as long as the attribute pair has existed.
		# A data-sized run carries its encoding too, wherever it starts: a
		# `u16 data[length]` Pickle string states that `length` counts code
		# units, and an encoding nobody checks is worse than none (0044).
		# `nul_terminated` stays on the fixed-count path -- its capacity is
		# the declared count, which a message-sized run does not have.
		if scalar is not None and (placement.array_count is not None
				or (data_sized(placement)
				    and _has_attr(placement.attrs, "encoding"))):
			# Checked under the type that owns it (26.560). This is the
			# branch `raidcfgd` reported: a nested `[encoding = utf8]` came
			# out at the parent's `base + 2u` with a length of 0, because the
			# member's length reads a field of the NESTED struct and the
			# parent cannot resolve it -- so the check could not fire. With a
			# fixed length it fires and is merely redundant, which is the
			# same fault wearing a working costume.
			if self._checked_by_its_own_type(struct, placement):
				return []

			# AND NOT THROUGH A GATE. `validate` holds a `situ_view_t` and
			# the interior of a `sealed` region is reachable only through the
			# gated type, whose own doc comment says *the only thing that
			# produces one is `<region>_open()`, which will not hand one out
			# until the tag has verified -- parsing attacker-controlled
			# plaintext before authenticating it is therefore not discouraged
			# here; it does not compile.* This branch read
			# `situ_base(view) + 3u` and did exactly that, by the one route
			# the design says is impossible.
			#
			# Measured: a `held` whose sealed six bytes carry 0x80 0x81 0x82
			# 0x83 -- which is what an encrypted field looks like -- was
			# REFUSED by C for not being UTF-8 and accepted by the other
			# three, so `validate` was judging ciphertext and the four
			# disagreed about a real message (26.564).
			#
			# `unverified_ok` is the schema saying a member may be read
			# before verification, and `_gate_type` already answers for both
			# -- so a member the author exempted keeps its checks.
			if self._gate_type(struct, placement) is not None \
					and self._opening is None:
				return []
			# Where it ends is said inside a region, whose own struct asks
			# all of this (26.1930).
			if traverse.framed_inside(struct, placement):
				return []
			attributed = [
				*(self._nul_check(struct, placement, scalar)
				  if _has_attr(placement.attrs, "nul_terminated")
				  and placement.array_count is not None else []),
				*(self._encoding_check(struct, placement, scalar)
				  if _has_attr(placement.attrs, "encoding") else []),
			]
			if attributed:
				# GATED WHERE THE MEMBER IS A VARIANT ARM (26.422). This
				# block sits above the dotted-path dispatch at the foot of
				# this function, so an arm reaches it first and returned
				# these checks bare -- every arm's span constraint asked of
				# every message, whichever arm the discriminant selected.
				#
				# Measured: `case 1: u8 name[4] [nul_terminated]` beside
				# `case 2: u8 txt[4] [encoding = utf8]` refused `kind = 1`
				# for not being UTF-8 and `kind = 2` for holding no
				# terminator, each message judged by the arm it did not
				# select, and `*which` naming that other arm.
				#
				# The same gate the pinned-run branch above uses, for the
				# same reason: the answer to a check asked unconditionally
				# is to ask it conditionally.
				if arm_of(struct, placement) is not None:
					guard = self._arm_guard(struct, placement)
					if guard is None:
						return []
					test, _name = guard
					return [
						f"\t/* {placement.path}: checked where the"
						" discriminant",
						"\t * selects this arm, and nothing to check where"
						" it does",
						"\t * not. */",
						f"\tif (!({test})) {{",
						*[f"\t{one}" if one.strip() else one
						  for one in attributed],
						"\t}",
					]
				return attributed

		# A fixed-width text number is one number in N digits, not N numbers,
		# and the bail-out below reads its digit count as an array and drops
		# it. So `decimal u32 magic[6] [min = 70701, max = 70702]` -- cpio's,
		# with a comment saying the alternative is "six bytes nothing
		# constrains" -- was checked by nothing at all: not the range, not
		# `[minimal]`, not whether the bytes are digits. `07070x` validated
		# clean. `traverse.classify_check` grew the same branch its accessor
		# twin already had; this backend keeps its own chain and needs it
		# here.
		text_number = (scalar is not None and placement.radix is not None
		               and not placement.delimiters)

		# A VARINT'S VALUE BOUNDS (26.426), before the bail below: it has no
		# `scalar` -- its width is in the bytes -- so it fell out here and
		# this backend emitted nothing, silently, while the header promised
		# "Check every constraint this schema states". The value is read
		# through the accessor already emitted for it, which answers an
		# error because a varint can be truncated or overlong; a bound on a
		# value nobody could read is nothing to check rather than something
		# that failed.
		if placement.varint is not None:
			# Checked under the type that owns it (26.560).
			if self._checked_by_its_own_type(struct, placement):
				return []
			local  = c_name(self._local(struct, placement))
			getter = ident(self.prefix, struct.name, local, "get")
			inner  = self._attr_checks(struct, placement, "value",
			                           self.resolved.layout.env)
			if not inner:
				return []
			return [
				f"\t/* {placement.path}: the bounds on a varint's value,"
				" read through",
				"\t * its own accessor -- there is no fixed width to load"
				" from. */",
				"\t{",
				f"\t\t{'' if placement.varint_signed else 'u'}int64_t value;",
				f"\t\tconst situ_err_t got = {getter}(view, &value);",
				"",
				# A varint the frame does not hold is a MALFORMED message
				# rather than a bound nobody can test, and the four accepting
				# one was a divergence `edges.bounded_varint` surfaced on its
				# first differential draw: `03 c3 a9` is a complete `small`
				# and a `large` whose continuation bit promises a byte the
				# frame has not got. Both walkers answered BOUNDS for those
				# bytes while all four backends answered OK -- and they
				# agreed, which is why nothing had reported it.
				"\t\tif (got != SITU_OK) {",
				f"\t\t\t*which = {macro(self.prefix, struct.name, local, 'check')};",
				"\t\t\treturn got;",
				"\t\t}",
				*[f"\t{one}" if one.strip() else one for one in inner],
				"\t}",
			]

		if scalar is None or (placement.array_count is not None
		                      and not text_number):
			return []
		if placement.kind == "marker":
			return []
		# A dotted path under this struct is one of two different things.
		# A nested struct's field belongs to the nested type and is checked
		# under it. A variant ARM is this struct's own member, and its
		# constraints were declared here and enforced by nobody.
		#
		# They were SUPPRESSED rather than gated, and the comment on the
		# pinned-run branch says why: `packet` emitted the `connect` arm's
		# magic inline and refused every packet that was not a CONNECT.
		# The answer to a check asked unconditionally is to ask it
		# conditionally, and the arm's own getter already refuses
		# `SITU_ERR_VERSION` for the arm that is not present -- which is
		# exactly what `_arm_validation` leans on for a STRUCT arm.
		if self._dotted(struct, placement):
			if arm_of(struct, placement) is None:
				return []
			return self._arm_member_checks(struct, entry)

		local  = c_name(self._local(struct, placement))
		lines  = []

		if placement.kind == "reserved":
			policy = _reserved_policy(placement.attrs)
			# A pad is its bytes, however many: read as its one-byte element
			# it checked the first of `pad_to(4)`'s three after a `u8`, and
			# a pad of none read the next member's first byte (26.1139).
			if pad_alignment(placement) is not None:
				return self._reserved_array_check(struct, placement, scalar)
			if policy in RESERVED_STATED:
				expect = "0" if policy == "must_be_zero" else _all_ones(scalar.bits)
				read   = self._load_expression(scalar, placement, "situ_base(view)")
				lines.extend([
					f"\t/* reserved {placement.type_name} [{policy}] */",
					f"\tif ({read} != {expect}) {{",
					"\t\treturn SITU_ERR_CONSTRAINT;",
					"\t}",
				])
			return lines

		getter = ident(self.prefix, struct.name, local, "get")
		env    = self.resolved.layout.env

		# A versioned member's getter has a different shape -- an out-parameter
		# and an error, because there is no value to return when the field is
		# not there -- and the checks below were written against the ordinary
		# one. `if (situ_s_magic_get(view) != 4660)` does not compile against
		# `situ_err_t situ_s_magic_get(view, uint16_t *out)`, so any schema
		# putting a constraint or an `error`-defaulting enum behind a `[since]`
		# emitted C that no compiler would take. It read as a gap in the
		# construct rather than in the checks, because nothing had ever
		# constrained a versioned member: `edges.situ` has three of them and
		# not an attribute between them.
		versioned = placement.since is not None \
		            and placement.version_field is not None

		# ...and only where the getter it names exists. Asked of the emitter
		# rather than worked out again here: this backend already decided
		# when it wrote the header, and re-deriving the decision is how the
		# same defect was found separately in three backends (26.74).
		if versioned and placement.path not in self._emitted:
			return []

		# A text number's `_get` is fallible and takes an out-parameter, as a
		# versioned member's does, so the constraints below read the
		# infallible `_value` -- and the parse is checked here rather than
		# left for whoever calls the getter first. The same two checks the
		# delimited form has had, in the same order: the spelling, then the
		# number.
		if text_number:
			lines.extend(self._text_number_check(struct, placement, local))
			value = f"{ident(self.prefix, struct.name, local, 'value')}(view)"
		else:
			value = (f"{local}_value" if versioned else
			         f"{getter}(view{self._member_args(struct, placement)})")

		lines.extend(self._enum_check(placement, value))

		# A BCD field can hold a bit pattern that is not a number: a nibble
		# above nine. The getter cannot report that -- it returns a number
		# either way -- so parsing is where it has to be caught.
		if scalar.is_bcd and placement.located is None:
			# Behind a member the data sizes, at the offset the bounds check
			# above held to the frame (26.1378).
			at  = (None if placement.offset_bits is not None
			       else self._base_expression(struct, placement))
			raw = (self._raw_load(scalar, placement, "situ_base(view)")
			       if at is None else
			       self._raw_load(scalar, placement,
			                      f"(situ_base(view) + {at})", 0))
			lines.extend([
				f"\t/* {placement.path}: every nibble must be a decimal digit */",
				f"\tif (!situ_bcd_valid((uint64_t){raw}, {scalar.digits}u)) {{",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
			])

		# Placed by `at`, and read where the message places it: the plain
		# getter does not exist for one, so the checks read the `_value`
		# beside its bytes, through the view's `owner` (26.967). A member
		# the message does not reach is BOUNDS, as both walkers say.
		if placement.located is not None:
			if not traverse.located_raw(placement):
				return []
			held   = f"{local}_located"
			checks = [*self._enum_check(placement, held),
			          *self._attr_checks(struct, placement, held, env)]
			if not checks and not (scalar is not None and scalar.is_bcd):
				return []
			assert scalar is not None
			stored = self._raw_load(scalar, placement, f"{local}_bytes.base",
			                        offset=0)
			# An enum has no `_value`, so its integer is loaded from the
			# bytes its `_view` places, in its own order (26.971).
			fetch = ([f"\t\tif (view.owner == NULL || "
			         f"{ident(self.prefix, struct.name, local, 'value')}"
			         f"(view.owner, view, &{held}) != SITU_OK) {{",
			         "\t\t\treturn SITU_ERR_BOUNDS;",
			         "\t\t}"]
			        if traverse.located_value(placement) else
			        [f"\t\tsitu_view_t {local}_bytes;",
			         "\t\tif (view.owner == NULL || "
			         f"{ident(self.prefix, struct.name, local, 'view')}"
			         f"(view.owner, view, &{local}_bytes) != SITU_OK) {{",
			         "\t\t\treturn SITU_ERR_BOUNDS;",
			         "\t\t}",
			         *([f"\t\tif (!situ_bcd_valid((uint64_t){stored},"
			            f" {scalar.digits}u)) {{",
			            "\t\t\treturn SITU_ERR_CONSTRAINT;",
			            "\t\t}"] if scalar.is_bcd else []),
			         f"\t\t{held} = ({self._ctype(scalar)})("
			         f"{self._load_expression(scalar, placement, f'{local}_bytes.base', offset=0)});"])
			return [
				f"\t/* {placement.path}: at `{placement.located_shown}` from the"
				" start of the message */",
				"\t{",
				f"\t\t{self._ctype(scalar)} {held} = 0;",
				*fetch,
				*([] if checks else [f"\t\t(void){held};"]),
				*("\t" + one for one in checks),
				"\t}",
			]

		lines.extend(self._attr_checks(struct, placement, value, env))

		# The gate is emitted for its own sake where the member has no
		# constraints at all: the fit check moved inside it, so a plain
		# `[since]` member with nothing to validate would otherwise get no
		# bounds check emitted anywhere -- which is how C came to accept a
		# frame the other three called short, in 149 cells of the full run.
		fits = self._fits_check(struct, placement)
		# EVERY versioned member, not only one with checks to gate. The
		# getter IS the frame check: it answers VERSION for a message older
		# than the field and BOUNDS for one whose version claims the field
		# and whose frame stops short of it. Gated on having something to
		# check, a plain `u16 extra [since = 3]` got nothing, and a version-3
		# message one byte short of `extra` validated in all four backends
		# while every one of their accessors refused the field (26.746).
		if versioned:
			return self._behind_a_version(placement, getter, local, lines,
			                              fits)

		return lines

	def _enum_run(self, placement: Placement) -> bool:
		"""A run of an `error`-defaulting enum, every element of which is
		held to its members (26.1013)."""
		enum = self.enums.get(placement.type_name or "")
		# Not a byte-string enum (`enum signature : u8[2]`), whose `[2]` is
		# one value's width rather than a count of them.
		return enum is not None and enum.width is None \
			and enum.effective_default is ast.EnumDefault.ERROR \
			and placement.scalar is not None and placement.since is None \
			and (placement.array_count is not None
			     or bool(placement.sized_by)
			     or placement.size_expr is not None)

	def _bcd_run_check(self, struct: ResolvedStruct, placement: Placement,
			span: tuple[str, str] | None = None) -> list[str]:
		"""Every nibble of a packed-decimal run. One counted by the data was
		checked at its first element alone, whether or not it had one, and
		read past an empty run at the message's end; a fixed one was checked
		not at all (26.1379). By the byte, digits having no byte order."""
		name  = ident(self.prefix, struct.name,
		              c_name(self._local(struct, placement)))
		args  = self._member_args(struct, placement)
		if traverse.bit_run(placement):
			# One digit an element, so its value is the nibble (26.1837).
			count = (f"{placement.array_count}u"
			         if placement.array_count is not None
			         else f"{name}_count(view{args})")
			return [
				f"\t/* {placement.path}: every nibble must be a decimal"
				" digit */",
				"\t{",
				f"\t\tconst uint32_t count = {count};",
				"",
				"\t\tfor (uint32_t i = 0u; i < count; i++) {",
				f"\t\t\tif ({name}_get(view{args}, i) > 9u) {{",
				"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
				"\t\t\t}",
				"\t\t}",
				"\t}",
			]
		width = (placement.element_bits or BITS_PER_BYTE) // BITS_PER_BYTE
		start = (f"{placement.offset_bytes}u"
		         if placement.offset_bits is not None else
		         self._base_expression(struct, placement)
		         if span is None else "0u")
		if span is not None:
			size = span[1]
		elif placement.array_count is not None:
			size = f"{placement.array_count * width}u"
		elif width == 1:
			size = f"{name}_len(view{args})"
		else:
			size = f"{name}_count(view{args}) * {width}u"
		return [
			f"\t/* {placement.path}: every nibble must be a decimal digit */",
			"\t{",
			*([f"\t\tconst uint32_t start = {start};"] if span is None else []),
			f"\t\tconst uint32_t size  = {size};",
			"",
			"\t\tfor (uint32_t i = 0u; i < size; i++) {",
			"\t\t\tif (!situ_bcd_valid((uint64_t)"
			+ ("(situ_base(view))[start + i]" if span is None
			   else f"{span[0]}[i]") + ", 2u)) {",
			"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t}",
			"\t\t}",
			"\t}",
		]

	def _enum_run_check(self, struct: ResolvedStruct, placement: Placement,
			local: str) -> list[str]:
		"""Each element of an enum run, through the enum's `_is_known`.

		This checked the run as one scalar, `_is_known(<run>_get(view))`,
		which names a getter no array has: a counted enum array emitted C
		that did not compile, and a fixed one was checked not at all
		(26.1013). A byte-wide element is read from the run's bytes; a wider
		one through the indexed getter, which applies the byte order.
		"""
		enum   = self.enums[placement.type_name or ""]
		known  = f"{ident(self.prefix, enum.name)}_is_known"
		name   = ident(self.prefix, struct.name, local)
		args   = self._member_args(struct, placement)
		ctype  = f"{ident(self.prefix, enum.name)}_t"
		if placement.array_count is not None:
			count = f"{placement.array_count}u"
		elif placement.element_bits == BITS_PER_BYTE:
			count = f"{name}_len(view{args})"
		else:
			count = f"{name}_count(view{args})"
		if placement.element_bits == BITS_PER_BYTE:
			head = [f"\t\tconst uint8_t *run = {name}_ptr(view{args});",
			        "",
			        "\t\tif (run == NULL) {",
			        "\t\t\treturn SITU_ERR_BOUNDS;",
			        "\t\t}"]
			# A signed enum's byte is a negative number, not one past 127
			# (26.1845).
			signed = placement.scalar is not None and placement.scalar.signed
			read = f"({ctype}){'(int8_t)' if signed else ''}run[i]"
		else:
			head = []
			read = f"{name}_get(view{args}, i)"
		return [
			f"\t/* {placement.path}: every element is a `{enum.name}`, which",
			"\t * rejects unknown values (section 8.7, 26.1013). */",
			"\t{",
			f"\t\tconst uint32_t count = {count};",
			*head,
			"",
			"\t\tfor (uint32_t i = 0u; i < count; i++) {",
			f"\t\t\tif (!{known}({read})) {{",
			"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t}",
			"\t\t}",
			"\t}",
		]

	def _enum_check(self, placement: Placement, value: str) -> list[str]:
		"""An enum with `default = error` admits its members and nothing else.

		The declaration said so all along; this is what makes it true.
		"""
		enum = self.enums.get(placement.type_name or "")
		if enum is None or enum.effective_default is not ast.EnumDefault.ERROR:
			return []
		return [
			f"\t/* {placement.path}: `{enum.name}` rejects unknown values"
			f" (section 8.7) */",
			f"\tif (!{ident(self.prefix, enum.name)}_is_known({value})) {{",
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}",
		]

	def _arm_digits(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A delimited text number arm's spelling, digits and bounds.

		Through the arm's own `_ptr`, whose signature differs from a
		member's: it takes the pointer and the length out through
		parameters, because the gate needs somewhere to put
		`SITU_ERR_VERSION`. So the span is bound to two locals and parsed
		from them, which is also why the member path's lines could not be
		reused -- they name a function of the same name and a different
		shape.

		The spelling first and the digits second, which is the order every
		reader emits: a field of non-digits that is also padded is a
		`[minimal]` failure before it is a parse failure.
		"""
		if placement.radix is None:
			return []
		local = c_name(self._local(struct, placement))
		ptr   = ident(self.prefix, struct.name, local, "ptr")
		limit = placement.radix_max or 0
		# A signed or a scaled one by the member's own parse (26.1836).
		signed = placement.scalar is not None and placement.scalar.signed
		held   = "int64_t" if signed or placement.scaled else "uint64_t"
		bounds = (f"{self._int64_literal(placement.radix_min or 0)},"
		          f" {self._int64_literal(limit)}") \
			if held == "int64_t" else ""
		parse  = (f"situ_parse_scaled({local}_at, {local}_count, {bounds},"
		          f" &{local}_parsed, &{local}_power)"
		          if placement.scaled else
		          f"{_int_parser(placement)}({local}_at, {local}_count,"
		          f" {placement.radix}u, {bounds}{_signs(placement)},"
		          f" &{local}_parsed)" if signed else
		          f"{_uint_parser(placement)}({local}_at, {local}_count,"
		          f" {placement.radix}u, {limit}u, &{local}_parsed)")
		spell = ([f"\t/* `[minimal]`: one spelling per value. */",
		          f"\tif (!situ_{_spell(placement)}({local}_at, {local}_count,"
		          f" {placement.radix}u{_rules(placement)})) {{",
		          "\t\treturn SITU_ERR_CONSTRAINT;",
		          "\t}"]
		         if spelling_check(placement) else [])
		return [
			"\t{",
			f"\t\tconst uint8_t *{local}_at = NULL;",
			f"\t\tuint32_t {local}_count = 0u;",
			f"\t\t{held} {local}_parsed = 0;",
			*([f"\t\tint32_t {local}_power = 0;"] if placement.scaled else []),
			"",
			f"\t\tif ({ptr}(view, &{local}_at, &{local}_count)"
			" != SITU_OK) {",
			"\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t}",
			*[f"\t{one}" for one in spell],
			f"\t\tif ({parse} != 0) {{",
			"\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t}",
			*[f"\t{one}" for one in
			  self._attr_checks(struct, placement, f"{local}_parsed",
			                    self.resolved.layout.env)],
			"\t}",
		]

	def _arm_pad_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A pad arm: every byte of the aligned span is zero (26.853)."""
		width = (placement.size_bits or 0) // BITS_PER_BYTE
		start = self._base_expression(struct, placement)
		guard = self._arm_guard(struct, placement)
		if not width or start is None or guard is None:
			return []
		absent, _named = guard

		local = c_name(self._local(struct, placement))
		return [
			f"\t/* {placement.path} is reserved, and a pad is a run: every",
			"\t * byte of it is zero where the discriminant selects this",
			"\t * arm, and nothing to check where it does not. */",
			f"\tif (!({absent})) {{",
			f"\t\tif (!situ_in_bounds(view, ({start}), {width}u)) {{",
			"\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t}",
			f"\t\tfor (uint32_t {local}_at = 0u; {local}_at < {width}u;"
			f" {local}_at++) {{",
			f"\t\t\tif (*(situ_base(view) + ({start}) + {local}_at)"
			" != 0u) {",
			"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t}",
			"\t\t}",
			"\t}",
		]

	def _arm_text_number(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""A fixed-width text number arm: digits, spelling, declared range.

		Read INLINE, from the span. The member path asks through `_ptr` and
		the fallible `_get`, and an arm has neither: all four backends
		decline the member in words and emit only the infallible `_value`
		helper the offset arithmetic after the arm needs -- which answers
		zero for bytes that are not digits, so a check resting on it could
		not fail.

		`_arm_guard` gives the ABSENT test, which is the one every arm
		accessor asks, so the check is written under its negation rather
		than under a second derivation of the same condition.
		"""
		scalar = placement.scalar
		width  = f"{placement.array_count or 0}u"
		limit  = placement.radix_max or 0
		start  = self._base_expression(struct, placement)
		guard  = self._arm_guard(struct, placement)
		if data_sized(placement):
			width = self._raw_length_expression(struct, placement)
		if scalar is None or width == "0u" or start is None or guard is None:
			return []
		absent, _named = guard

		local = c_name(self._local(struct, placement))
		asked = f"(int64_t){local}_parsed" if scalar.signed \
			else f"{local}_parsed"
		inner = self._attr_checks(struct, placement, asked,
		                          self.resolved.layout.env)
		spell = ([f"\t\t/* `[minimal]`: one spelling per value. */",
		          f"\t\tif (!situ_{_spell(placement)}(situ_base(view) + ({start}),"
		          f" {width}, {placement.radix}u{_rules(placement)})) {{",
		          "\t\t\treturn SITU_ERR_CONSTRAINT;",
		          "\t\t}"]
		         if spelling_check(placement) else [])

		return [
			f"\t/* {placement.path}: checked where the discriminant selects",
			"\t * this arm, and nothing to check where it does not. The span",
			"\t * has to be in the frame first: a struct's minimum is its",
			"\t * shortest arm's. */",
			f"\tif (!({absent})) {{",
			f"\t\tif (!situ_in_bounds(view, ({start}), {width})) {{",
			"\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t}",
			*spell,
			# `uint64_t`, which is what `situ_parse_uint` writes through:
			# the member's own narrower type would be an incompatible
			# pointer, and the bounds below compare fine against it.
			f"\t\tuint64_t {local}_parsed = 0;",
			"",
			f"\t\tif ({_uint_parser(placement)}(situ_base(view) + ({start}), {width},"
			f" {placement.radix}u, {limit}u, &{local}_parsed) != 0) {{",
			"\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t}",
			*[f"\t{one}" for one in inner],
			"\t}",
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
		if placement.kind == "reserved" and kind is None \
				and placement.array_count is not None \
				and placement.pad_to is None:
			kind = {"must_be_zero": "zeros", "must_be_one": "ones"}.get(
				traverse.reserved_constraint(placement.attrs) or "")
		ordered = self._ordering_check(struct, placement, of_an_arm=True)
		if ordered:
			ordered = [f"\tif ({self._arm_present(struct, *held)}) {{",
			           *[f"\t{line}" if line else line for line in ordered],
			           "\t}"]
		if kind is None:
			return ordered
		start = (f"{placement.offset_bytes}u"
		         if placement.offset_bits is not None
		         else self._base_expression(struct, placement))
		size  = (f"{placement.size_bits // BITS_PER_BYTE}u"
		         if placement.is_fixed_size
		         else self._raw_length_expression(struct, placement))
		assert placement.scalar is not None
		width = placement.scalar.bits // BITS_PER_BYTE
		if kind == "digits":
			said = "every nibble must be a decimal digit"
			bad  = ("!situ_bcd_valid((uint64_t)(situ_base(view))[start + i],"
			        " 2u)")
			step = "i++"
		elif kind in ("zeros", "ones"):
			said = f"reserved [{reserved_stated(placement)}]"
			want = "0u" if kind == "zeros" else "0xFFu"
			bad  = f"(situ_base(view))[start + i] != {want}"
			step = "i++"
		else:
			enum = self.enums[placement.type_name or ""]
			name = ident(self.prefix, enum.name)
			said = f"every element is a `{enum.name}`"
			load = self._load_expression(placement.scalar, placement,
			                             "(situ_base(view) + start + i)",
			                             offset=0)
			bad  = f"!{name}_is_known(({name}_t){load})"
			step = "i++" if width == 1 else f"i += {width}u"
		return [
			f"\t/* {placement.path}: {said}, where the message holds it",
			"\t * (26.1790). */"
			if kind in ("enum", "digits") else
			"\t * (26.1843). */",
			f"\tif ({self._arm_present(struct, *held)}) {{",
			f"\t\tconst uint32_t start = {start};",
			f"\t\tconst uint32_t size  = {size};",
			"",
			"\t\tif (size > situ_remaining_u32(view.limit, start)) {",
			"\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t}",
			f"\t\tfor (uint32_t i = 0u; i < size; {step}) {{",
			f"\t\t\tif ({bad}) {{",
			"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t}",
			"\t\t}",
			"\t}",
			*ordered,
		]

	def _arm_member_checks(self, struct: ResolvedStruct,
			entry: Resolved) -> list[str]:
		"""A FIELD arm's own constraints, behind the discriminant.

		`_arm_validation` does this for a struct arm by calling the arm's
		`_view` and passing over `SITU_ERR_VERSION`. A field arm has a
		getter of the same shape -- an out-parameter and an error -- so the
		gate is the same and only the thing checked differs.

		The value goes to `_attr_checks` as a LOCAL rather than as a
		getter call, which is a route that helper already has: its
		docstring names "a plain getter, an infallible `_value`, a local
		behind a version gate", and a delimited text number reaches it the
		same way. That one was the same defect in another construct --
		`[min]` and `[max]` on a delimited text number "reached no
		backend" until the value expression was changed.
		"""
		placement = entry.placement
		scalar    = placement.scalar

		# A PAD arm, which is a reserved RUN: every byte of the aligned
		# span has to be zero (26.848's other half). Read INLINE from the
		# span -- there is no accessor, 26.853 having declined the one
		# that read a single byte of it.
		if placement.pad_to is not None:
			return self._arm_pad_check(struct, placement)

		# A fixed-width TEXT NUMBER arm (26.850). Its digits, its spelling
		# and its declared range were asked by none of the six readers, and
		# this function's own first test is why for this backend: a text
		# number HAS a count, so it left by the line below with the spans.
		# The member path asks all three through the member's `_ptr` and
		# `_get`; an arm has neither, no backend reaching into one.
		if placement.radix is not None and not placement.delimiters:
			return self._arm_text_number(struct, placement)

		if scalar is None or placement.array_count is not None \
				or placement.sized_by is not None or data_sized(placement):
			return []		# spans go through the pinned-run branch

		local  = c_name(self._local(struct, placement))
		getter = ident(self.prefix, struct.name, local, "get")
		# A RESERVED arm's policy, which neither route asked (26.848). The
		# reserved branch in `_checks_for` sits BELOW the dotted-path test
		# that sends an arm here, so it never fired for one, and this
		# builder asked the enum and the bounds only. Against the
		# out-parameter the getter filled, which has settled the arm
		# question already.
		want   = reserved_want(placement)
		expect = None if want is None else ("0" if want == 0
		                                    else f"0x{want:X}u")
		inner  = [*([f"\t/* {placement.path} is reserved"
		             f" [{reserved_stated(placement)}] (section 8.8) */",
		             f"\tif (value != {expect}) {{",
		             "\t\treturn SITU_ERR_CONSTRAINT;",
		             "\t}"]
		            if want is not None else []),
		          *self._enum_check(placement, "value"),
		          *self._attr_checks(struct, placement, "value",
		                             self.resolved.layout.env)]
		if not inner:
			return []

		return [
			f"\t/* {placement.path}: the arm the discriminant selects carries",
			"\t * its own constraints. A different arm is nothing to check,",
			"\t * which is what the getter's SITU_ERR_VERSION says. */",
			"\t{",
			# The MEMBER's C type, not the scalar's. An enum-typed arm's
			# getter takes `situ_<enum>_t *`, and declaring the underlying
			# `uint8_t` here passed an incompatible pointer -- a warning
			# this project builds as an error. The ordinary member path
			# asks the same question the same way.
			f"\t\t{self._field_ctype(placement)} value;",
			f"\t\tconst situ_err_t got = {getter}(view, &value"
			f"{self._member_args(struct, placement)});",
			"",
			"\t\tif (got == SITU_OK) {",
			*[f"\t\t{one}" if one.strip() else one for one in inner],
			"\t\t} else if (got != SITU_ERR_VERSION) {",
			"\t\t\treturn got;",
			"\t\t}",
			"\t}",
		]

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
		run, index, member = target
		# No `count is None` branch: this backend's `_count_expression`
		# returns a `str`, where the other three return `str | None`. The
		# guard was copied across all four and is dead here -- mypy strict
		# said so, and a branch that cannot be taken is a claim about this
		# emitter that is not true of it.
		lines = self._element_guard_lines(
			run, index, self._count_expression(struct, run))
		# AND THE ELEMENT'S BYTES INSIDE THE FRAME (26.751). A count says
		# how many elements the message claims, not that the frame holds
		# them, and the bound is compared before the run's own frame check
		# where the bound names a run declared AFTER it: `u8 v [max =
		# n[0].f]; u8 c; rec n[c];` over `00 01` read `base[2]`, past a
		# two-byte view, in this backend and its C/C++ twin under ASan.
		# Rust and Python read safely and answer BOUNDS; so does this now.
		if run.element_bits is not None and member.scalar is not None \
				and member.offset_bits is not None:
			at = (f"({self._base_expression(struct, run)})"
			      f" + {index * (run.element_bits // 8) + member.offset_bits // 8}u")
			width = max(member.scalar.bits // 8, 1)
			lines += [
				f"\tif (!situ_in_bounds(view, {at}, {width}u)) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
			]
		return lines

	def _element_guard_lines(self, run: Placement, index: int,
			count: str) -> list[str]:
		return [
			f"\t/* {run.path}[{index}] has to be present to bound against. */",
			f"\tif (({count}) <= {index}u) {{",
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}",
		]

	def _attr_checks(self, struct: ResolvedStruct, placement: Placement,
			value: str, env: Env) -> list[str]:
		"""`[must_eq]`, `[min]` and `[max]`, against whatever reads the value.

		Split out because a delimited text number needs exactly these and
		reaches them by a different route: its own branch returns before the
		scalar path, so `decimal u32 code[] until " " [min = 200, max = 599]`
		had its digits parsed and its range tested by nothing, in all four
		backends. `value` differs between the routes -- a plain getter, an
		infallible `_value`, a local behind a version gate -- and that is the
		whole of what varies.
		"""
		from situc.expr import evaluate
		from situc.invariant import bound as bound_expression
		from situc.invariant import bound_refusal, bound_widening

		lines: list[str] = []
		for attr in placement.attrs:
			if attr.name not in ("must_eq", "max", "min") or attr.value is None:
				continue
			operator = {"must_eq": "!=", "max": ">", "min": "<"}[attr.name]

			# A bound the member's own type already guarantees generates a
			# comparison nothing can make true, and `-Wtype-limits` proves
			# it: `u8 a [max = 255]` broke the C build under this project's
			# own flags. Omitted in all four backends rather than in the one
			# that complains, because all four were emitting it and a check
			# that cannot fire is worse than none wherever it sits (0061).
			try:
				folded = evaluate(attr.value, env)
			except SituError:
				folded = None
			if folded is not None \
					and bound_cannot_fail(placement, attr.name, folded):
				continue

			try:
				expected: str = str(evaluate(attr.value, env))
				shown  = expected
				tested = f"{value} {operator} {expected}"
				if traverse.is_float(placement) \
						and abs(int(expected)) > 1 << 24:
					tested = f"(double){value} {operator} {expected}.0"
			except SituError as why:
				# Not a constant, which does not mean not a bound. A `[max]`
				# naming a sibling is checked against a message that is in
				# front of you, so the value is there to read -- and `wire`
				# has always published such a bound as committed contract
				# while this refused the schema outright, which is two
				# commands disagreeing about one file.
				rendered = bound_expression(struct, attr.value, self)
				if rendered is None:
					raise bound_refusal(struct, attr.value, why) from why
				too_wide = bound_widening(
					struct, placement, attr.value,
					self.resolved.layout.env.enums.get(placement.type_name, {}))
				if too_wide is not None:
					raise too_wide from why
				shown  = attr.value.span.text()
				tested = f"(int64_t){value} {operator} ({rendered})"
				if traverse.is_float(placement):
					tested = (f"(double){value} {operator}"
					          f" (double)({rendered})")

			guard = self._element_guard(struct, attr.value)
			if guard is not None:
				lines.extend(guard)

			lines.extend([
				f"\t/* {placement.path} [{attr.name} = {shown}] */",
				f"\tif ({tested}) {{",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
			])
		return lines

	def _behind_a_version(self, placement: Placement, getter: str,
			local: str, checks: list[str],
			fits: list[str]) -> list[str]:
		"""Constrain a versioned member only in the messages that carry it.

		Two things at once, and the first is why this exists: a versioned
		member's getter takes an out-parameter and returns an error, because
		there is no value to return when the field is not there. The checks
		were written against the ordinary getter, so `if (situ_s_magic_get
		(view) != 4660)` did not compile at all.

		The second is what the fixed code has to mean. `SITU_ERR_VERSION` says
		the message is older than this field: not a malformed message, and not
		a constraint to check -- there is nothing there to constrain. Any other
		refusal is the frame failing to hold a member it claims, which is the
		same two-questions-in-one-refusal as invariant 87.

		Wrapped rather than returned from early. Append-only means everything
		after a versioned member is versioned at least as high, so an early
		`return SITU_OK` would happen to be correct today -- and would silently
		stop checking the rest of the struct the moment that stopped being
		true.
		"""
		ctype = self._field_ctype(placement)
		return [
			f"\t/* {placement.path} arrives in version {placement.since}. A",
			"\t * message older than that does not carry it, and a field that",
			"\t * is not there is not a field that is wrong. */",
			"\t{",
			f"\t\t{ctype} {local}_value;",
			f"\t\tconst situ_err_t got = {getter}(view, &{local}_value);",
			"",
			"\t\tif (got != SITU_OK && got != SITU_ERR_VERSION) {",
			"\t\t\treturn got;",
			"\t\t}",
			"\t\tif (got == SITU_OK) {",
			*[f"\t{line}" for line in fits],
			*[f"\t{line}" for line in checks],
			"\t\t}",
			"\t}",
		]

	def _nul_length(self, struct: ResolvedStruct, placement: Placement,
			local: str, taken: str, held: str, gated: bool) -> list[str]:
		"""How much of a nul-terminated field is content.

		The capacity is a constant the header already carries; this is the
		other number, and the one a caller has to compute by hand otherwise.
		Bounded by the capacity, so an unterminated field reports the whole
		thing rather than running off the end -- `validate` is what refuses
		that, and a getter is not the place to discover it.
		"""
		if placement.array_count is None \
				or not _has_attr(placement.attrs, "nul_terminated"):
			return []

		base = self._base_expression(struct, placement, gated=gated)
		return [
			"",
			f"/* Content length: up to the first zero byte, or"
			f" {placement.array_count} if there is none. */",
			f"static inline uint32_t "
			f"{ident(self.prefix, struct.name, local, 'len')}({taken})",
			"{",
			# And by the frame: a field behind a run starts where a message
			# cut short ends, and its capacity was read past it (26.2013).
			*([f"\treturn situ_nul_len(situ_base({held}) + {base},",
			   f"\t\tsitu_min_u32({placement.array_count}u,"
			   f" situ_remaining_u32({held}.limit, {base})));"]
			  if self._fits(struct, placement, placement.array_count, held,
			                gated) is not None else
			  [f"\treturn situ_nul_len(situ_base({held}) + {base},"
			   f" {placement.array_count}u);"]),
			"}",
		]

	def _nul_check(self, struct: ResolvedStruct, placement: Placement,
			scalar: ScalarType, run: str | None = None) -> list[str]:
		"""A field declared nul-terminated must actually carry a terminator.

		The declared size is the capacity, so a field with no zero byte in it
		is not a short string -- it is a field whose content runs off the end,
		and every reader of it would have to guess where to stop.
		"""
		if scalar.bits != BITS_PER_BYTE or run is None \
				and placement.offset_bits is None \
				and self._offset_blocker(struct, placement) is not None:
			return []

		# Wherever it starts, as the encoding beside it: a static offset was
		# asked for, and C alone took a name with no terminator behind any
		# member of no fixed size (26.1843).
		count = placement.array_count or 0
		if run is None:
			at  = (f"{placement.offset_bytes}u"
			       if placement.offset_bits is not None
			       else self._base_expression(struct, placement))
			run = f"(situ_base(view)) + {at}"
		return [
			f"\t/* {placement.path} [nul_terminated]: the terminator must be"
			f" within the field */",
			f"\tif (!situ_nul_terminated({run},"
			f" {count}u)) {{",
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}",
		]

	def _declared_encoding_check(self, struct: ResolvedStruct,
			placement: Placement, named: ast.Attr | None,
			ptr: str, count: str) -> list[str]:
		"""`[encoding = from(f)]`: the check the message's own field picks.

		A token set is the mapping (0058): its arms are text keywords with
		names, so the arm names ARE the encodings and the `_which` accessor
		the set already generates is what selects the branch. Every arm is
		an encoding situ validates and every arm reads the element's width
		-- `check_encoding_from` refuses the set otherwise -- so the switch
		is total and the default is unreachable through a well-formed
		message.

		Written as a switch rather than a chain of ifs because the arm
		constants are what a reader checks this against: one line per arm,
		in the set's declaration order.

		`ptr` and `count` are the caller's, because the two forms name their
		bytes differently and nothing else about the check differs: a
		delimited member has `_ptr` and `_len`, and a fixed-count one has a
		constant offset and a constant width. Taking them as arguments is
		what stopped this being the delimited form's check only -- a
		fixed-count member the encoding governs was accepted by the front
		end and checked by nobody, in all six readings.
		"""
		from situc.wellformed import _encoding_source

		source = _encoding_source(named) if named else None
		if source is None:
			return []

		held_by = encoding_source(self.resolved.structs, struct, source)
		if held_by is None:
			return []
		set_name = held_by.type_name
		arms = self.resolved.layout.env.token_sets.get(set_name or "")
		if not arms:
			return []

		picked = (f"{ident(self.prefix, set_name, 'which')}("
		          f"{ident(self.prefix, struct.name, source, 'ptr')}(view), "
		          f"{ident(self.prefix, struct.name, source, 'len')}(view))")
		source_is = f"{placement.path} [encoding = from({source})]"
		lines = [
			"",
			f"\t/* {source_is} -- the arm",
			f"\t * `{source}` names says which check this is (0058). */",
			f"\tswitch ({picked}) {{",
		]
		for arm in arms:
			lines.extend([
				f"\tcase {macro(self.prefix, set_name, arm)}:",
				f"\t\tif (!situ_{arm}_valid({ptr},",
				f"\t\t\t\t{count})) {{",
				"\t\t\treturn SITU_ERR_CONSTRAINT;",
				"\t\t}",
				"\t\tbreak;",
			])
		lines.extend([
			"\tdefault:",
			"\t\t/* Unreachable through a well-formed message: the set's",
			"\t\t * own membership check above refuses an unknown arm. */",
			"\t\tbreak;",
			"\t}",
		])
		return lines

	def _encoding_check(self, struct: ResolvedStruct, placement: Placement,
			scalar: ScalarType,
			span: tuple[str, str] | None = None) -> list[str]:
		"""Text declared as an encoding must actually be in it.

		Strict, because RFC 3629 is: an overlong form or a surrogate half is a
		second spelling of a character that already has one, and accepting both
		means two byte sequences encode one value. That is the malleability
		problem of section 8.8 wearing different clothes.
		"""
		encoding = next((attr for attr in placement.attrs
		                 if attr.name == "encoding"), None)
		if encoding is None:
			return []
		# Wherever the member starts: the offset accessor answers, and
		# `validate` has already refused a frame that does not hold the run.
		# A length the message declares wanted a static offset here until
		# 26.1540, and C alone took text its schema calls malformed behind
		# any member of no fixed size.
		if span is None and placement.offset_bits is None \
				and self._offset_blocker(struct, placement) is not None:
			return []
		if scalar.bits % BITS_PER_BYTE != 0:
			return []

		from situc.wellformed import _encoding_source

		named = getattr(encoding.value, "name", None)

		# The validator scans bytes, so the count is bytes: a `u8` run is its
		# element count, a `u16` utf16 run is twice it. A message-sized run
		# reads its length the same way every other member after it does; the
		# expression already multiplies by the element width (0044).
		width = scalar.bits // BITS_PER_BYTE
		if span is not None:
			count = span[1]
		elif placement.array_count is not None:
			count = f"{placement.array_count * width}u"
		elif placement.delimiters:
			# The scan's own answer (26.423). `_length_expression` has no
			# delimiter case, so a delimited ARM reached here with no count
			# at all -- and a delimited MEMBER never reached here, being
			# served by the delimited branch which asks its `_len` directly.
			# Both emit `_len`, so asking it is one sentence for both.
			count = (f"{ident(self.prefix, struct.name, c_name(self._local(struct, placement)), 'len')}"
			         "(view)")
		else:
			count = self._length_expression(struct, placement)
		ptr = (span[0] if span is not None else
		       "(situ_base(view)) + "
		       f"{self._base_expression(struct, placement)}")

		# `[encoding = from(f)]` names no encoding here; the message does.
		# Same bytes, same place in the order, one switch instead of one
		# call -- and reaching it from here is what gives a FIXED-COUNT
		# member the check. It had none in any of the six readings, because
		# the declared form was called only from the delimited branch.
		#
		# Asked of `_encoding_source` rather than of the spelling, because
		# `ast.Call` carries a `name` of its own: `getattr(value, "name")`
		# on `from(kind)` answers "from", not None, so a `named is None`
		# test here emitted nothing and looked exactly like a member with no
		# encoding at all.
		if _encoding_source(encoding) is not None:
			return self._declared_encoding_check(struct, placement, encoding,
			                                     ptr, count)
		if named not in ("ascii", "utf8", "utf16le", "utf16be"):
			return []

		return [
			f"\t/* {placement.path} [encoding = {named}] */",
			f"\tif (!situ_{named}_valid({ptr}, {count})) {{",
			"\t\treturn SITU_ERR_CONSTRAINT;",
			"\t}",
		]

	def _own_chars_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The class check for a member of this struct, and nothing else: a
		nested struct's member is checked by that struct's `validate`, and
		`check_chars` refuses one in an arm or a sealed or coded region."""
		if arm_of(struct, placement) is not None:
			return [*self._arm_chars_check(struct, placement),
			        *self._matches_check(struct, placement, arm=True)]
		if "." in placement.path[len(struct.name) + 1:]:
			return []
		return [*self._chars_check(struct, placement),
		        *self._matches_check(struct, placement, arm=False)]

	def _matches_check(self, struct: ResolvedStruct, placement: Placement,
			arm: bool, chosen: "tuple[str, object] | None" = None,
			span: tuple[str, str] | None = None) -> list[str]:
		"""`[matches = g]`: the run's bytes are a word of the grammar
		(26.1473). One table step per byte through the minimal DFA
		`situc.grammar` builds -- the table the image carries -- and a stop
		at the dead state, where nothing can match any more. An arm's
		member is read behind its accessor's gate, as its class is."""
		from situc import grammar

		held = chosen if chosen is not None else \
			grammar.of(placement.attrs, self.resolved.layout.env.grammars)
		if held is None:
			return []
		name, dfa = held
		assert isinstance(dfa, grammar.Flat)
		local = c_name(self._local(struct, placement))
		args  = self._member_args(struct, placement)
		kind  = "uint8_t" if dfa.states <= 256 else "uint16_t"

		def rows(values: "tuple[int, ...] | bytes", per: int) -> list[str]:
			return [f"\t\t\t{', '.join(f'{one}u' for one in values[at:at + per])},"
			        for at in range(0, len(values), per)]

		ptr = ident(self.prefix, struct.name, local, "ptr")
		if arm:
			reach = [
				"\t\tconst uint8_t *matches_at = NULL;",
				"\t\tuint32_t matches_n = 0u;",
				f"\t\tconst situ_err_t got = {ptr}(view, &matches_at,"
				f" &matches_n{args});",
				"",
				"\t\tif (got == SITU_ERR_VERSION) {",
				"\t\t\tmatches_n = 0u;	/* another arm: nothing to check */",
				"\t\t} else if (got != SITU_OK) {",
				"\t\t\treturn got;",
				"\t\t}",
			]
		elif span is not None:
			reach = [f"\t\tconst uint8_t *matches_at = {span[0]};",
			         f"\t\tconst uint32_t matches_n = {span[1]};"]
		else:
			reach = [
				f"\t\tconst uint8_t *matches_at = {ptr}(view{args});",
				"\t\tconst uint32_t matches_n = " + (
					f"{placement.array_count}u;" if placement.array_count
					else f"{ident(self.prefix, struct.name, local, 'len')}"
					f"(view{args});"),
			]
		stop = ([] if dfa.dead < 0 else [
			f"\t\t\tif (matches_state == {dfa.dead}u) {{",
			"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t}",
		])
		check = [
			f"\t/* {placement.path} [matches = {name}]"
			f"{', where selected' if arm else ''} */",
			"\t{",
			"\t\tstatic const uint8_t matches_classes[256] = {",
			*rows(dfa.classes, 16),
			"\t\t};",
			f"\t\tstatic const {kind} matches_table[{len(dfa.table)}] = {{",
			*rows(dfa.table, dfa.class_count if dfa.class_count <= 16 else 16),
			"\t\t};",
			f"\t\tstatic const uint8_t matches_accepting[{len(dfa.accepting)}] = {{",
			*rows(dfa.accepting, 16),
			"\t\t};",
			*reach,
			f"\t\t{kind} matches_state = 0u;",
			"\t\tuint32_t matches_i;",
			"",
			"\t\tfor (matches_i = 0; matches_i < matches_n; matches_i++) {",
			f"\t\t\tmatches_state = matches_table[matches_state * {dfa.class_count}u",
			"\t\t\t\t+ matches_classes[matches_at[matches_i]]];",
			*stop,
			"\t\t}",
			"\t\tif (" + ("got == SITU_OK && " if arm else "")
			+ "((matches_accepting[matches_state >> 3]"
			" >> (matches_state & 7u)) & 1u) == 0u) {",
			"\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t}",
			"\t}",
		]
		return check

	def _matches_helpers(self, struct: ResolvedStruct,
			linkage: str) -> list[str]:
		"""`matches(s.f, g)` in a `when` (26.1493): one function per run and
		grammar the struct's `when`s ask, the grammar check `[matches]`
		makes, answering 1 or 0 rather than refusing."""
		from situc import grammar

		lines: list[str] = []
		made: set[str] = set()
		for when in traverse.messages(self.schema, struct.name):
			_expr, held = traverse.run_equalities(
				when.expr, struct, self.resolved.structs, when.name)
			for one in held.values():
				if not isinstance(one, traverse.RunMatches):
					continue
				helper = self._matches_helper(struct, one)
				if helper in made:
					continue
				made.add(helper)
				dfa = self.resolved.layout.env.grammars.get(one.grammar)
				assert dfa is not None, "wellformed: a declared grammar"
				body = [line.replace("return SITU_ERR_CONSTRAINT;",
				                     "return 0u;")
				        for line in self._matches_check(
				            struct, one.run, False,
				            (one.grammar, grammar.flat(dfa)))]
				lines.extend([
					f"/* matches({one.run.path}, {one.grammar}): 1 where the"
					" run is a word of the grammar (26.1493). */",
					f"{linkage or 'static '}uint64_t {helper}(situ_view_t view)",
					"{",
					*body,
					"\treturn 1u;",
					"}",
					"",
				])
		return lines

	def _matches_helper(self, struct: ResolvedStruct,
			held: "traverse.RunMatches") -> str:
		return ident(self.prefix, struct.name,
		             c_name(self._local(struct, held.run)), "is", held.grammar)

	def _arm_chars_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""An arm's class, behind the arm accessor's own gate (26.1105): the
		`_ptr` answers SITU_ERR_VERSION where another arm is selected, which
		is nothing to check, as `_arm_member_checks` reads a field arm."""
		from situc import chars

		held = chars.of(placement.attrs)
		if held is None:
			return []
		local = c_name(self._local(struct, placement))
		table = chars.table(held)
		rows  = [", ".join(f"0x{one:02X}u" for one in table[at:at + 8])
		         for at in range(0, len(table), 8)]
		shown = chars.canonical(held).replace("*/", "*\\/")
		return [
			f'\t/* {placement.path} [chars = "{shown}"], where selected */',
			"\t{",
			"\t\tstatic const uint8_t chars_table[32] = {",
			*(f"\t\t\t{row}," for row in rows),
			"\t\t};",
			"\t\tconst uint8_t *chars_at = NULL;",
			"\t\tuint32_t chars_n = 0u;",
			"\t\tuint32_t chars_i;",
			f"\t\tconst situ_err_t got = "
			f"{ident(self.prefix, struct.name, local, 'ptr')}(view, &chars_at,"
			f" &chars_n{self._member_args(struct, placement)});",
			"",
			"\t\tif (got == SITU_OK) {",
			"\t\t\tfor (chars_i = 0; chars_i < chars_n; chars_i++) {",
			"\t\t\t\tconst uint8_t b = chars_at[chars_i];",
			"",
			"\t\t\t\tif (((chars_table[b >> 3] >> (b & 7u)) & 1u) == 0u) {",
			"\t\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t\t}",
			"\t\t\t}",
			"\t\t} else if (got != SITU_ERR_VERSION) {",
			"\t\t\treturn got;",
			"\t\t}",
			"\t}",
		]

	def _chars_check(self, struct: ResolvedStruct, placement: Placement,
			span: tuple[str, str] | None = None) -> list[str]:
		"""`[chars = "..."]`: every byte of the run is in the class (26.1099).

		One table lookup per byte, against the 256-bit table `situc.chars`
		computes -- the same table the image carries, so no reader has its
		own idea of what a range includes. Read through the member's `_ptr`
		and `_len`, which every form of byte run has, so the check reaches a
		run wherever it sits.
		"""
		from situc import chars

		held = chars.of(placement.attrs)
		if held is None:
			return []
		local = c_name(self._local(struct, placement))
		args  = self._member_args(struct, placement)
		table = chars.table(held)
		rows  = [", ".join(f"0x{one:02X}u" for one in table[at:at + 8])
		         for at in range(0, len(table), 8)]
		shown = chars.canonical(held).replace("*/", "*\\/")
		return [
			f'\t/* {placement.path} [chars = "{shown}"] */',
			"\t{",
			"\t\tstatic const uint8_t chars_table[32] = {",
			*(f"\t\t\t{row}," for row in rows),
			"\t\t};",
			"\t\tconst uint8_t *chars_at = " + (
				f"{span[0]};" if span is not None else
				f"{ident(self.prefix, struct.name, local, 'ptr')}(view{args});"),
			# A counted run has no `_len`: its length is the schema's.
			"\t\tconst uint32_t chars_n = " + (
				f"{span[1]};" if span is not None
				else f"{placement.array_count}u;" if placement.array_count
				else f"{ident(self.prefix, struct.name, local, 'len')}"
				f"(view{args});"),
			"\t\tuint32_t chars_i;",
			"",
			"\t\tfor (chars_i = 0; chars_i < chars_n; chars_i++) {",
			"\t\t\tconst uint8_t b = chars_at[chars_i];",
			"",
			"\t\t\tif (((chars_table[b >> 3] >> (b & 7u)) & 1u) == 0u) {",
			"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t}",
			"\t\t}",
			"\t}",
		]

	def _pinned_run_check(self, struct: ResolvedStruct, placement: Placement,
			expected: tuple[bytes, ...], run: str | None = None) -> list[str]:
		"""`[must_eq = "WOZ2"]` on a byte run: one comparison, one check id.

		The per-byte spelling this replaces generated a load and a branch per
		byte, an invented member name per byte, and a comment rendering the
		magic in decimal -- so a reader holding the format reference could
		not see that the two were the same thing (0052). The literal is
		emitted as written for exactly that reason.
		"""
		base  = "0u" if run is not None else \
			self._base_expression(struct, placement)
		width = len(expected[0])
		shown = " | ".join(f'"{pinned_shown(run)}"' for run in expected)
		rows  = ",\n".join(
			"\t\t\t{ " + ", ".join(f"0x{byte:02X}u" for byte in run) + " }"
			for run in expected)
		# One `want` per alternative and a match flag, rather than a chain of
		# comparisons: a byte-run enum with six arms is six rows and the same
		# two loops, and the generated code stays the shape a reader can
		# check against the schema.
		return [
			f"\t/* {placement.path} [must_eq = {shown}] */",
			"\t{",
			f"\t\tstatic const uint8_t want[][{width}] = {{",
			rows + ",",
			"\t\t};",
			# `check_at`, not `at`: the one-pass check copies this block
			# into a walk whose cursor is `at`, and -Wshadow said so in a
			# consumer's build (26.1238).
			f"\t\tconst uint32_t check_at = {base};",
			"\t\tuint32_t a, i;",
			"\t\tint matched = 0;",
			"",
			f"\t\tfor (a = 0; a < {len(expected)}u && !matched; a++) {{",
			"\t\t\tmatched = 1;",
			f"\t\t\tfor (i = 0; i < {width}u; i++) {{",
			f"\t\t\t\tif (({run or 'situ_base(view)'})[check_at + i]"
			" != want[a][i]) {",
			"\t\t\t\t\tmatched = 0;",
			"\t\t\t\t\tbreak;",
			"\t\t\t\t}",
			"\t\t\t}",
			"\t\t}",
			"\t\tif (!matched) {",
			"\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t}",
			"\t}",
		]

	def _prefix_params(self, placement: Placement) -> str:
		"""`compute` and `check` take the prefix where the schema names one.

		`prefix(...)` is bytes the algorithm reaches before this message's,
		built by the caller and not present in the message at all (14.2a).
		The compiler knows the struct and its size; it does not and cannot
		know the contents, which come from a layer this schema does not
		describe. So the caller passes them, and the length is checked
		against the size the schema fixed.
		"""
		if placement.tag_prefix is None:
			return ""
		return " const uint8_t *prefix, uint32_t prefix_len,"

	def _prefix_tail(self, placement: Placement) -> str:
		"""The same parameters as a trailing list, for `check`.

		`compute` takes `out` last so its prefix sits in the middle and
		carries a trailing comma; `check` takes nothing after, so it needs
		a leading one. Reusing `compute`'s string and trimming produced
		`(situ_view_t view const uint8_t *prefix, ...,)`, which is two
		punctuation errors in one line and did not compile -- caught by the
		first schema to use it.
		"""
		if placement.tag_prefix is None:
			return ""
		return ", const uint8_t *prefix, uint32_t prefix_len"

	def _prefix_args(self, placement: Placement) -> str:
		return "" if placement.tag_prefix is None else " prefix, prefix_len,"

	# -- external arguments (0050) --------------------------------------

	def _arguments(self, struct: ResolvedStruct) -> list[Placement]:
		"""The `parameter`s this struct takes, in declaration order.

		Scalars by construction: `wellformed.check_parameters` refuses a
		struct-typed one, so the callers below may ask for a C type without
		a second guard for a case the front end has already closed.
		"""
		return [held for held in own_members(struct)
		        if held.parameter and held.scalar is not None]

	#: One definition, in `traverse`, because the writer at `--layer edit`
	#: takes the same argument under the same name.
	_argument_name = staticmethod(traverse.argument_name)

	def _argument_tail(self, struct: ResolvedStruct) -> str:
		"""Every argument this struct takes, as a signature's trailing
		parameters.

		**Trailing here, and held by the view a caller sees.** `typed.py`
		makes the generated `{ situ_view_t view; uint8_t arg_n; }` of it
		as a last pass over the text (26.1521), so the bodies here go on
		saying `view` and naming a bare argument, the gate types and the
		message-taking setters need no form of their own, and a caller
		never passes one loose.

		**An unplumbed path is a compile error, not a wrong byte.** A read
		of an argument renders as a bare identifier, so a function that
		embeds one without having been given the tail names something that
		is not there and gcc says so. That is what the whole-schema refusal
		bought until now, kept: what it replaces is a refusal at `situc
		build` with one at `cc`. A delimited member behind an argument-sized
		one still reaches a function spelling `situ_view_t view` alone: its
		scan takes no tail.

		Empty where the struct takes no parameter, which is every struct in
		the corpus: the text a caller sees is what it was, byte for byte.
		"""
		parts = []
		for held in self._arguments(struct):
			assert held.scalar is not None
			parts.append(f", {self._ctype(held.scalar)} "
			             f"{self._argument_name(held)}")
		return "".join(parts)

	def _argument_args(self, struct: ResolvedStruct) -> str:
		"""The same, as a call site's trailing arguments."""
		return "".join(f", {self._argument_name(held)}"
		               for held in self._arguments(struct))

	def _argument_tail_in(self, struct: ResolvedStruct, *body: str) -> str:
		"""The tail for a function built out of `body`: the arguments that
		text names, and no others.

		For the signatures that are not uniform across a struct -- a located
		member's, where `at off` reaches the argument and `at 4` does not --
		and it is the emitted text that decides, so the signature and what
		is inside it cannot disagree.
		"""
		text  = "\n".join(one for one in body if one)
		parts = []
		for held in self._arguments(struct):
			assert held.scalar is not None
			name = self._argument_name(held)
			if re.search(rf"\b{name}\b", text):
				parts.append(f", {self._ctype(held.scalar)} {name}")
		return "".join(parts)

	def _argument_args_in(self, struct: ResolvedStruct, *body: str) -> str:
		"""`_argument_tail_in`'s call site, over the same text.

		A declaration and the call that fills it have to agree about which
		arguments are there, and the only way they cannot drift is to derive
		both from one body. Keyed on the same `\bname\b` search, so a tail
		that declares two and a call that passes one is not expressible.
		"""
		text  = "\n".join(one for one in body if one)
		return "".join(
			f", {self._argument_name(held)}"
			for held in self._arguments(struct)
			if re.search(rf"\b{self._argument_name(held)}\b", text))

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
				local = c_name(self._local(struct, member))
				lines += [
					f"\t/* {member.path}: a nested struct whose own extent the",
					"\t * frame has to hold; its view is refused where not (26.1071). */",
					"\t{",
					"\t\tsitu_view_t nested;",
					"",
					f"\t\tif ({ident(self.prefix, struct.name, local, 'view')}"
					f"(view, &nested{self._member_args(struct, member)}) != SITU_OK) {{",
					"\t\t\treturn SITU_ERR_BOUNDS;",
					"\t\t}",
					"\t}",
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

	def _covered_tail(self, struct: ResolvedStruct,
			placement: Placement) -> str:
		"""The argument tail the covered-span accessor carries.

		Asked here rather than remembered, because the accessor is emitted by
		`_tag_support` and called from `_tag_codec`'s `compute`, which are
		different methods over one placement -- and a signature one of them
		believes in is how this went wrong. Both ask this.

		Only the byte-span form can name an argument: the bit-span form's
		offset and extent are literal integers, and the refusal form emits no
		function at all. So the span expressions are the body to ask about.
		"""
		spans = self._covered_spans(struct, placement)
		if spans is None:
			return ""
		return self._argument_tail_in(struct, *(str(one) for one in spans),
		                  *self._covered_fits(struct, placement))

	def _covered_args(self, struct: ResolvedStruct,
			placement: Placement) -> str:
		"""The same, as the call site `compute` writes."""
		spans = self._covered_spans(struct, placement)
		if spans is None:
			return ""
		return self._argument_args_in(struct, *(str(one) for one in spans),
		                  *self._covered_fits(struct, placement))

	def _member_reads_arguments(self, struct: ResolvedStruct,
			placement: Placement) -> bool:
		"""Whether this member's accessors reach the caller's argument.

		One answer for the definition and for every call, so the two cannot
		disagree about the shape of a signature. A member at a constant
		offset whose extent is a constant does not reach it, and an
		argument such an accessor took would be an unused parameter.

		Asked of the emitted arithmetic rather than of the placement,
		because the question is exactly "does the text this function is
		built from name one": an offset function carries the tail whenever
		this struct has an argument, so a dynamically placed member answers
		yes through its own base expression without this having to reason
		about which of the members in front of it the argument sizes.
		"""
		if not self._arguments(struct):
			return False

		texts = [self._base_expression(struct, placement)]
		# An arm's accessors ask which arm is there before anything else,
		# and `switch (kind)` over a parameter asks it of the argument. So
		# an arm at a static offset reached one through its test alone, and
		# a signature decided without that text named `arg_kind` undeclared
		# (26.904).
		found = arm_of(struct, placement)
		if found is not None and found[0].discriminant:
			texts.append(self._disc(struct, found[0], "view"))
		# And a `[since]` member's ask the version, which may be one.
		if traverse.handed_version(struct, placement) and (
				placement.since or any(
					held.path == placement.path
					and traverse.carried_arm(struct, held) is not None
					for held in own_members(struct))):
			texts.append(self._version(struct, placement, "view"))
		if self._has_length(struct, placement):
			length = self._length_expression(struct, placement)
			if length is not None:
				texts.append(length)
		# A member read in the order an argument states reads the argument
		# in every load and store, wherever it sits.
		if traverse.marker_argument(struct, placement) is not None:
			texts.append(self._marker_predicate(placement))

		text = "\n".join(texts)
		return any(re.search(rf"\b{self._argument_name(held)}\b", text)
		           for held in self._arguments(struct))

	def _handed_arguments(self, struct: ResolvedStruct) -> list[str]:
		"""What each member hands its type, as a function a C caller can ask.

		A C view carries no arguments (`_argument_tail`'s reasons), so a
		caller holding `situ_vol_ent_view`'s result has to pass the child's
		argument to every accessor on it -- and had no way to learn what
		the parent hands it but to re-derive the schema's expression by
		hand. This is that expression, in one place (0068).
		"""
		held = [placement for placement in own_members(struct)
		        if placement.arguments]
		for variant in own_members(struct):
			if variant.kind == "variant":
				held.extend(member for _, member in arm_members(struct, variant)
				            if member is not None and member.arguments)
		lines: list[str] = []
		for placement in held:
			inner = self.resolved.structs[placement.type_name or ""]
			wanted = {one.name: one for one in self._arguments(inner)}
			local = c_name(self._local(struct, placement))
			for name, source in placement.arguments:
				scalar = wanted[name].scalar
				assert scalar is not None
				value = self._handed_value(struct, wanted[name], source,
				                           member=placement, index="index")
				each  = (", uint32_t index" if elements.reads_index(source)
				         else "")
				tail  = each + self._argument_tail_in(struct, value)
				lines.extend([
					"",
					f"/* What `{placement.path}` hands `{inner.name}.{name}`: pass",
					" * it to the accessors on the view you take of it. */",
					f"static inline {self._ctype(scalar)} "
					f"{ident(self.prefix, struct.name, local, 'arg', name)}"
					f"(situ_view_t view{tail})",
					"{",
					*(["\t(void)view;"] if "view" not in value else []),
					f"\treturn ({self._ctype(scalar)})({value});",
					"}",
				])
		return lines

	def _step_over(self, placement: Placement, goal: str) -> list[str]:
		"""Past the element just measured, and where all are its size past as
		many as there are before `goal`, in one step (26.1990)."""
		if not traverse.one_size(self.resolved.structs, placement):
			return ["\t\tat = at + size;", "\t\tn  = n + 1u;"]
		return [
			"",
			"\t\t/* Every element is as long as this one. */",
			"\t\tconst uint32_t whole = situ_remaining_u32(view.limit, at) / size;",
			f"\t\tconst uint32_t by    = whole < {goal} - n ? whole : {goal} - n;",
			"",
			"\t\tat = at + by * size;",
			"\t\tn  = n + by;",
		]

	def _steps(self, placement: Placement, at: str = "at",
			limit: str = "view.limit", size: str = "size",
			n: str = "n") -> tuple[str, str]:
		"""Whether an element may start at `at`, and whether one of `size`
		ends the walk: `traverse.passes_empty`."""
		if not traverse.passes_empty(self.resolved.structs, placement):
			return f"{at} < {limit}", f"{size} == 0u"
		return (f"{at} <= {limit}",
		        f"({size} == 0u && {n} >= (uint64_t){limit} * 8u"
		        f" + {traverse.EMPTIES}u)")

	def _child_args(self, struct: ResolvedStruct, placement: Placement,
			held: str = "view", index: str | None = None) -> str:
		"""What this member hands its type, as a call's trailing arguments.

		`entry(block = hdr.block) e` (0068): each argument rendered in the
		PARENT over the view named by `held`, in the order the child declares
		its parameters, which is the order its tail takes them. Empty for a
		member whose type takes none. `index` is the element's own, where the
		member is a run that may hand one on (26.1897).
		"""
		return "".join(f", {value}" for value
		               in self._child_values(struct, placement, held, index))

	def _child_values(self, struct: ResolvedStruct, placement: Placement,
			held: str = "view", index: str | None = None) -> list[str]:
		"""`_child_args`, one by one."""
		if not placement.arguments:
			return []
		inner = self.resolved.structs[placement.type_name or ""]
		given = dict(placement.arguments)
		return [self._handed_value(struct, held_at, given[held_at.name], held,
		                           placement, index)
		        for held_at in self._arguments(inner)]

	def _handed_value(self, struct: ResolvedStruct, parameter: Placement,
			source: str, held: str = "view",
			member: Placement | None = None,
			index: str | None = None) -> str:
		"""One value handed to `parameter`, read in the parent over `held`.

		Held to the parameter's range where the type alone does not say it
		fits (`traverse.handed_range`, 26.904).

		`remaining` is the bytes from the member's start to the view's end,
		or for an arm of a sized variant to the variant's (26.1770), as in
		a size (26.986), and SIGNED: `remaining - count * 57` is how
		much room is left, and below zero is an answer, where `uint32_t`
		arithmetic would wrap it to four billion (26.993).
		"""
		extra = None
		if member is not None and held == "view" \
				and re.search(r"\bremaining\b", source):
			start = self._base_expression(struct, member)
			room  = self._framed(struct, member, held,
			                     f"situ_remaining_u32(view.limit, {start})")
			extra = {"remaining": f"(int64_t){room}"}
		bounds = traverse.handed_range(struct, parameter, source)
		said: Callable[[str], str] = str
		if member is not None:
			index = None if index is None else f"(int64_t){index}"
			said  = functools.partial(traverse.at_index, index=index,
			                          placement=member)
		if bounds is None:
			value = said(self._over_fields(struct, source, held, extra=extra))
			# `offset(s)` is this view's distance from the message's start,
			# rendered `int64_t` and never below zero: handed to a holder's
			# `u64` start (26.1601) it is cast, which clang's sign check
			# otherwise refuses (26.1606).
			if re.search(r"\boffset\(", source) and parameter.scalar \
					is not None and not parameter.scalar.signed:
				return f"({self._ctype(parameter.scalar)})({value})"
			# An enum is an `int`'s width or wider in C whatever it is on
			# the wire, and clang will not narrow one unasked (26.2119).
			if parameter.scalar is not None and any(
					one.name == source and one.type_name in self.enums
					for one in own_members(struct)):
				return f"({self._ctype(parameter.scalar)}){value}"
			return value
		assert parameter.scalar is not None
		value = said(self._over_fields(
			struct, exact.handed(self.resolved, struct, source), held,
			bounded=True, extra=extra))
		return (f"({self._ctype(parameter.scalar)})situ_clamp_i64({value},"
		        f" {bounds[0]}, {bounds[1]})")

	def _hands_own_argument(self, struct: ResolvedStruct,
			placement: Placement) -> bool:
		"""Whether what this member hands its child names one of THIS
		struct's arguments (0068 step 5).

		**Narrower than `_member_reads_arguments`, and deliberately so: it
		cannot ask the length renderer.** The nested-extent helpers --
		`_extent_from`, `_extent` and `_extent_at` -- reach an argument only
		through what they hand the child, because their base arrives as a
		parameter and their length IS the child's own extent call. So this
		is the whole question for their three signatures.

		Asking the wider predicate there was a cycle: it renders the length
		expression, the length expression for a nested member renders a call
		to `_extent_from`, and deciding that call's tail asked the predicate
		again. Python recursed until it ran out of stack. One question per
		signature, and the narrow one is cycle-free by construction.

		**This is `_extent_from`'s question and not its siblings'**, which
		the first version of this docstring got wrong by answering for all
		three at once: it said the base "arrives as a parameter", which is
		true of `_extent_from` alone. `_extent` and `_extent_at` DERIVE
		their offset, and `_reaches_own_argument` below is their question.
		"""
		if not self._arguments(struct):
			return False
		text = self._child_args(struct, placement, index="n")
		return any(re.search(rf"\b{self._argument_name(held)}\b", text)
		           for held in self._arguments(struct))

	def _reaches_own_argument(self, struct: ResolvedStruct,
			placement: Placement) -> bool:
		"""The same question for a helper that DERIVES this member's offset
		rather than taking it as a parameter (26.817).

		`_base_expression` renders the offset call with the struct's whole
		argument list, unconditionally -- the comment there says why: one
		call site in the tree, kept in step with one definition. So a body
		that embeds an offset call names every argument the struct has,
		whatever the member hands its child.

		That is how `u8 head[b]; kid(b = 2) k;` broke. The child is handed
		a constant, so `_hands_own_argument` says no on both sides and says
		it correctly; the argument arrives through `head[b]` making the
		member's offset dynamic, and the body read `arg_b` under a
		signature declaring nothing. All three of a plain member, a counted
		run and a variant arm were wrong the same way, which is what said
		the fault was this predicate's rather than any one emitter's.

		Safe where the length renderer is not, and for a structural reason:
		a member's offset is a sum over the members BEFORE it, so asking
		for it cannot reach this member's own length and the cycle
		`_hands_own_argument` exists to avoid cannot form.
		"""
		if not self._arguments(struct):
			return False
		# And a run of structs COUNTED by an argument: its walk stops at
		# the count, so `_at`, `_next`, `_span_from` and `_fits` all call
		# `_count(view, arg_n)` -- under signatures that declared nothing,
		# in the one shape no corpus schema had until ZIP's central
		# directory, `parameter u16 count; cd_entry entries[count];`
		# (26.1177).
		if placement.type_name in self.structs and placement.sized_by \
				and any(held.name == placement.sized_by
				        for held in self._arguments(struct)):
			return True
		# Or by an EXPRESSION over one, which sets no `sized_by`: nt-mdt's
		# `frame frames[last_frame + 1]` with `last_frame` handed down, and
		# `arg_last_frame` undeclared in `_at` (26.1334).
		if placement.type_name in self.structs and placement.size_expr \
				and placement.array_count is None \
				and any(re.search(rf"(?<![\w.]){re.escape(held.name)}\b",
				                  placement.size_expr)
				        for held in self._arguments(struct)):
			return True
		text = "\n".join([self._child_args(struct, placement, index="n"),
		                  self._base_expression(struct, placement)])
		return any(re.search(rf"\b{self._argument_name(held)}\b", text)
		           for held in self._arguments(struct))

	def _handed_tail(self, struct: ResolvedStruct,
			placement: Placement) -> str:
		"""The nested-extent helpers' tail: this struct's arguments where
		the member hands one on."""
		return (self._argument_tail(struct)
		        if self._hands_own_argument(struct, placement) else "")

	def _handed_call(self, struct: ResolvedStruct,
			placement: Placement) -> str:
		"""The same, as a call site's trailing arguments."""
		return (self._argument_args(struct)
		        if self._hands_own_argument(struct, placement) else "")

	def _reaching_tail(self, struct: ResolvedStruct,
			placement: Placement) -> str:
		"""`_reaches_own_argument`, as a signature's trailing parameters."""
		return (self._argument_tail(struct)
		        if self._reaches_own_argument(struct, placement) else "")

	def _reaching_call(self, struct: ResolvedStruct,
			placement: Placement) -> str:
		"""The same, as a call site's trailing arguments."""
		return (self._argument_args(struct)
		        if self._reaches_own_argument(struct, placement) else "")

	def _member_tail(self, struct: ResolvedStruct,
			placement: Placement) -> str:
		"""What this member's accessors add to their signature."""
		return (self._argument_tail(struct)
		        if self._member_reads_arguments(struct, placement) else "")

	def _terminated_args(self, struct: ResolvedStruct,
			placement: Placement) -> str:
		"""What `_terminated` is handed: an arm's takes the tail its offset
		reaches (26.1337), a member's the member's."""
		if arm_of(struct, placement) is not None:
			return self._reaching_call(struct, placement)
		return self._member_args(struct, placement)

	def _member_args(self, struct: ResolvedStruct,
			placement: Placement) -> str:
		"""The same, as a call site's trailing arguments."""
		return (self._argument_args(struct)
		        if self._member_reads_arguments(struct, placement) else "")

	def _argument_unused(self, struct: ResolvedStruct, taken: str,
			*body: str) -> list[str]:
		"""`(void)` for each argument in `taken` that `body` does not name.

		A function that takes an argument and does not read it is an unused
		parameter, which is an error under this project's flags. Some tails
		are decided per struct rather than per function -- `validate` takes
		the argument whether or not a constraint mentions it, so that a
		caller has one shape to remember -- and this is what that costs: the
		same `(void)view;` the emitter already writes where a body turns out
		to read nothing.

		Read off the signature rather than off the struct, because the
		opposite mistake is silent in the other direction: a `(void)` for an
		argument this function does NOT take names an identifier that is not
		there, which is the same compile error one line up from where it
		would otherwise have been.

		Word boundaries, because `parameter u8 n` and `parameter u8 name`
		give `arg_n` and `arg_name`, and a substring test would read the
		second as a use of the first.
		"""
		text  = "\n".join(body)
		lines = []
		for held in self._arguments(struct):
			name = self._argument_name(held)
			if not re.search(rf"\b{name}\b", taken):
				continue
			if not re.search(rf"\b{name}\b", text):
				lines.append(f"\t(void){name};")
		return lines

	def _is_parameter(self, struct: ResolvedStruct, path: str) -> bool:
		"""Whether a member of this struct, named the way the decision
		layer names one, is a `parameter`."""
		target = self.resolved.find(f"{struct.name}.{path}")
		return target is not None and target.placement.parameter

	def _codec_call(self, struct: ResolvedStruct, placement: Placement,
			codec: str) -> list[str]:
		"""The codec over the covered span, with `[self_as]`'s hole in it.

		A checksum covering its own field runs the algorithm with those
		bytes taken as a constant (14.2). The bytes are still there and
		generated code never allocates a copy, so the hole is passed to the
		codec rather than punched into a buffer -- which is what the
		`_self_span` accessor beside this has always described and nothing
		had ever called.

		Without it IPv4, ICMP and UDP could not bind a codec at all: their
		checksum is inside its own coverage, so a sum over the span as it
		stands reads the stored value and is wrong for every message.
		"""
		filler = _self_as(placement.attrs)
		before = placement.tag_prefix
		# A bit span: the offset is in bits and the codec counts them, so
		# the base is the view's own rather than a byte inside it. Neither
		# `[self_as]` nor a prefix has met one -- both are byte machinery,
		# and a schema that asks for both is refused below rather than
		# silently summed the wrong way (26.374).
		if covered_bit_span(struct, placement) is not None:
			return [f"\t*out = {codec}_bits(situ_base(view), at, n);"]

		# `covers(before)`: the span is the message's, from its start
		# (26.1050); `covered` refused a view with no owner.
		if placement.tag_before or placement.tag_after:
			return [f"\t*out = {codec}(view.owner->base + at, n);"]
		# `covers(message)`: the whole message, its own bytes read as
		# `self_as` -- whose span counts from this view, so it is moved to
		# the message's count before the sum (26.1117).
		if placement.tag_message and filler is not None:
			span = ident(self.prefix, struct.name,
			             c_name(self._local(struct, placement)), "self_span")
			return [
				"\tuint32_t hole_at, hole_n;",
				"",
				f"\tif ({span}(view, &hole_at, &hole_n) != SITU_OK) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
				"\thole_at += (uint32_t)(situ_base(view) - view.owner->base);",
				f"\t*out = {codec}_spans(NULL, 0, view.owner->base + at, n,"
				f" hole_at - at, hole_n, {filler:#04x}u);",
			]
		if filler is None and before is None:
			return [f"\t*out = {codec}(situ_base(view) + at, n);"]

		local = c_name(self._local(struct, placement))
		lines: list[str] = []

		# The prefix is summed first, so the hole's index is measured
		# against the concatenation rather than against the message.
		if before is None:
			head, ahead = "NULL, 0,", "0u"
		else:
			# The length check only where the prefix struct has a constant
			# size, because `_tag_prefix` emits the macro only then. The
			# first version referenced it unconditionally, so a schema whose
			# prefix is variable-length generated a header naming an
			# undeclared identifier -- reported by two backends writing the
			# same feature, and reproduced with a two-line schema.
			#
			# A variable prefix keeps the null check and loses the length
			# one, which is the honest position: the compiler does not know
			# how long it should be either.
			held = self.resolved.structs.get(placement.tag_prefix or "")
			fixed = (held is not None and held.layout.is_fixed_size)
			guard = "prefix == NULL"
			if fixed:
				guard += (" || prefix_len != "
				          + macro(self.prefix, struct.name, local,
				                  "PREFIX_BYTES"))
			lines.extend([
				f"\tif ({guard}) {{",
				"\t\treturn SITU_ERR_BOUNDS;",
				"\t}",
			])
			head, ahead = "prefix, prefix_len,", "prefix_len"

		if filler is None:
			lines.append(f"\t*out = {codec}_spans({head}"
			             " situ_base(view) + at, n, 0, 0, 0);")
			return lines

		span = ident(self.prefix, struct.name, local, "self_span")
		lines.extend([
			"\tuint32_t hole_at, hole_n;",
			"",
			f"\tif ({span}(view, &hole_at, &hole_n) != SITU_OK",
			"\t    || hole_at < at) {",
			"\t\treturn SITU_ERR_BOUNDS;",
			"\t}",
			f"\t*out = {codec}_spans({head} situ_base(view) + at, n,"
			f" {ahead} + (hole_at - at), hole_n, {filler:#04x}u);",
		])
		return lines

	def _pad_bounds_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""`pad_random(min, max)`: the pad's length falls within its bounds.

		The bounds are the part of 14.7 nothing else expresses, and the whole
		reason for them is that a pad hiding length must still be bounded --
		otherwise a peer claims a megabyte of padding inside a frame and a
		reader has no ceiling to check against (0045). So this is the check
		that makes the declaration mean something; without it the schema
		would state what the generated code does not enforce, which is what
		17.0 refuses and what 0045 refused a `random` content policy for.

		Emitted only where the length is a runtime value. A fixed count is a
		constant the layout has already held against the bounds, so a test
		here would be dead code that reads like a check.
		"""
		bounds = placement.pad_bounds
		if bounds is None or placement.array_count is not None:
			return []
		if placement.offset_bits is None \
				and self._offset_blocker(struct, placement) is not None:
			return []		# no offset function was emitted to read from

		low, high = bounds
		count = self._length_expression(struct, placement)
		lines = [
			f"\t/* {placement.path} pad_random({low}, {high}): a pad that",
			"\t * hides length is still bounded, or a peer can claim a",
			"\t * megabyte of padding and a reader has no ceiling. */",
			"\t{",
			f"\t\tconst uint32_t n = {count};",
			"",
		]
		# `low == 0` admits every length a `uint32_t` holds, so the lower
		# test would be `n < 0u` -- always false, and a warning on every
		# build that takes warnings seriously.
		test = f"n > {high}u" if low == 0 else f"n < {low}u || n > {high}u"
		lines.extend([
			f"\t\tif ({test}) {{",
			"\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t}",
			"\t}",
		])
		return lines

	def _reserved_array_check(self, struct: ResolvedStruct, placement: Placement,
			scalar: ScalarType) -> list[str]:
		"""Every element of a reserved array must hold the required pattern.

		However many there are. A run whose length the message decides -- the
		padding after a variable-length member, which is the only reason
		anybody writes one -- has no constant to loop to, and the count is the
		same length expression everything else about the member reads. The
		`_fits_check` above has already refused a frame that does not contain
		it, so the loop is inside the view by the time it runs.
		"""
		policy = _reserved_policy(placement.attrs)
		if policy not in RESERVED_STATED:
			return []
		if scalar.is_bit_packed or scalar.bits % BITS_PER_BYTE != 0:
			return []
		if placement.offset_bits is None \
				and self._offset_blocker(struct, placement) is not None:
			return []		# no offset function was emitted to read from

		expect = "0u" if policy == "must_be_zero" else "0xFFu"
		base   = self._base_expression(struct, placement)
		width  = scalar.bits // BITS_PER_BYTE
		pad    = pad_alignment(placement)
		if pad is not None:
			# The padding is `align_up(at, n) - at`, computed the same way
			# the offset function advances the running sum (0043), for a
			# static pad as for a dynamic one: the static one fell to the
			# scalar path and checked one byte of three (26.1139).
			count = f"situ_align_up_u32(check_at, {pad}u, view.limit) - check_at"
			shown = f" (pad_to {pad})"
		elif placement.array_count is not None:
			count = f"{placement.array_count * width}u"
			shown = f"[{placement.array_count}]"
		elif data_sized(placement):
			count = self._length_expression(struct, placement)
			shown = f"[{placement.size_expr or placement.sized_by}]"
		else:
			count = f"{width}u"
			shown = ""

		return [
			f"\t/* reserved {placement.type_name}{shown} [{policy}] */",
			"\t{",
			f"\t\tconst uint32_t check_at = {base};",
			f"\t\tconst uint32_t n  = {count};",
			"\t\tuint32_t i;",
			"",
			"\t\tfor (i = 0; i < n; i++) {",
			f"\t\t\tif ((situ_base(view))[check_at + i] != {expect}) {{",
			"\t\t\t\treturn SITU_ERR_CONSTRAINT;",
			"\t\t\t}",
			"\t\t}",
			"\t}",
		]

	def _holds_view(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""The struct a run of bytes holds, framed by those bytes (26.898)."""
		held = held_here(struct, placement)
		if held is None:
			return []
		local = c_name(self._local(struct, placement))
		tail  = self._member_tail(struct, placement)
		args  = self._member_args(struct, placement)
		least = traverse.size_floor(self.resolved.structs, held)
		# A run of a stated length has no reader for it (26.2106).
		length = (f"{placement.array_count}u"
		          if placement.array_count is not None else
		          f"{ident(self.prefix, struct.name, local, 'len')}"
		          f"(view{args})")
		return [
			"",
			f"/* {placement.path} holds a `{held}`: a view of exactly these",
			" * bytes, so `[remaining]` inside it ends where they do. */",
			"static inline situ_err_t "
			f"{ident(self.prefix, struct.name, local, 'view')}"
			f"(situ_view_t view, situ_view_t *out{tail})",
			"{",
			# Its getters trust this, as they do what acquires one (26.2008).
			*([f"\tif ({length} < {least}u) {{",
			   "\t\treturn SITU_ERR_BOUNDS;",
			   "\t}"] if least and placement.array_count is None else []),
			"\treturn situ_view_sub(view, "
			f"{self._base_expression(struct, placement)}, {length}, out);",
			"}",
		]

	def _holds_check(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""What a held struct says about the bytes that frame it (26.898),
		and a waived sealed region's interior about itself (26.1524)."""
		if placement.kind == "sealed" and placement.unverified_ok \
				and placement.path in self.resolved.insides:
			inside = ident(self.prefix, struct.name,
			               c_name(self._local(struct, placement)), "inside")
			whole  = self.resolved.insides[placement.path]
			return [
				f"\t/* All of {placement.path}, as the struct it is. */",
				"\t{",
				"\t\tsitu_view_t inside;",
				f"\t\tsitu_err_t err = {inside}(view, &inside);",
				"",
				"\t\tif (err == SITU_OK) {",
				f"\t\t\terr = {ident(self.prefix, whole, 'validate')}(inside);",
				"\t\t}",
				"\t\tif (err != SITU_OK) {",
				"\t\t\treturn err;",
				"\t\t}",
				"\t}",
			]
		held = held_here(struct, placement)
		if held is None:
			return []
		local = c_name(self._local(struct, placement))
		return [
			f"\t/* {placement.path} holds a `{held}` -- its own constraints */",
			"\t{",
			"\t\tsitu_view_t nested;",
			f"\t\tsitu_err_t err = {ident(self.prefix, struct.name, local, 'view')}"
			f"(view, &nested{self._member_args(struct, placement)});",
			"",
			"\t\tif (err != SITU_OK) {",
			"\t\t\treturn err;",
			"\t\t}",
			f"\t\terr = {ident(self.prefix, held, 'validate')}(nested);",
			"\t\tif (err != SITU_OK) {",
			"\t\t\treturn err;",
			"\t\t}",
			"\t}",
		]

	def _nested_validation(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Validate a struct-typed member through its own validator.

		Only a single member, not an array of them: validating every element of
		a counted array is a loop whose cost is not obvious from the call, and
		`validate` is called on every parse. An array of structs with
		constraints inside is worth saying out loud rather than quietly paying
		for.
		"""
		if self._dotted(struct, placement):
			return []		# reached through its parent, not directly
		if placement.kind == "indexed":
			return self._indexed_elements(struct, placement)
		if placement.kind != "field":
			# Only a plain member has a sub-view accessor to delegate through.
			# An element describes a whole array at once, and a region -- an
			# `indexed` table, an `opaque` span -- is reached by machinery that
			# is not a sub-view.
			return []

		local  = c_name(self._local(struct, placement))
		nested = placement.type_name

		# The same predicate the accessors use: an array is a placement with an
		# element entry beside it, which is not the same as one with a count.
		if self._is_array(placement) or self._is_record_run(placement) \
				or placement.repeat_while is not None:
			element = self.resolved.structs[placement.type_name]
			walked  = element.layout.is_fixed_size or (
				self._has_extent(element)
				and steps_over(self.resolved.structs, placement, element))
			return [*([
				f"\t/* `{placement.name}` ends by its own rule, and a frame that",
				"\t * stops first cut it short. */",
				f"\tif (!{ident(self.prefix, struct.name, local, 'ended')}"
				f"(view{self._reaching_call(struct, placement)})) {{",
				"\t\treturn SITU_ERR_CONSTRAINT;",
				"\t}",
			] if walked and placement.repeat_while is not None
			     and asks_its_end(placement) else []),
				*self._element_validation(struct, placement)]

		# Placed by `at`: its view is taken from the MESSAGE, which `check`
		# reaches through the view's `owner` (26.306). It called the
		# accessor with the view alone, which takes the message first, and
		# did not compile (26.967).
		if placement.located is not None:
			offset, length = self._located_texts(struct, placement)
			handed = self._argument_args_in(struct, offset, length or "")
			return [
				f"\t/* {placement.path} : {nested}, at `{placement.located_shown}`"
				" from the start of the message */",
				"\t{",
				"\t\tsitu_view_t nested;",
				"\t\tsitu_err_t err = view.owner == NULL ? SITU_ERR_BOUNDS",
				f"\t\t\t: {ident(self.prefix, struct.name, local, 'view')}"
				f"(view.owner, view, &nested{handed});",
				"",
				"\t\tif (err != SITU_OK) {",
				"\t\t\treturn err;",
				"\t\t}",
				f"\t\terr = {ident(self.prefix, nested, 'validate')}"
				f"(nested{self._child_args(struct, placement)});",
				"\t\tif (err != SITU_OK) {",
				"\t\t\treturn err;",
				"\t\t}",
				"\t}",
			]

		return [
			*self._entering_depth(struct, placement),
			f"\t/* {placement.path} : {nested} -- its own constraints */",
			"\t{",
			"\t\tsitu_view_t nested;",
			# `_member_args` is `_member_tail`'s other half: the
			# definition above and this call ask ONE question, so they
			# cannot disagree about whether the signature carries a tail.
			# Computing it from the rendered offset in each place
			# separately is how the two drift.
			f"\t\tsitu_err_t err = {ident(self.prefix, struct.name, local, 'view')}"
			f"(view, &nested{self._member_args(struct, placement)});",
			"",
			"\t\tif (err != SITU_OK) {",
			"\t\t\treturn err;",
			"\t\t}",
			f"\t\terr = {ident(self.prefix, nested, 'validate')}"
			f"(nested{self._child_args(struct, placement)});",
			"\t\tif (err != SITU_OK) {",
			"\t\t\treturn err;",
			"\t\t}",
			"\t}",
		]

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
		nested   = placement.type_name or ""
		declared = declared_depth(self.schema, nested)
		limit    = depth_limit(self.schema, nested)
		bound    = min(declared, limit)
		refused  = ("SITU_ERR_DEPTH" if limit < declared
		            else "SITU_ERR_CONSTRAINT")
		loops    = (self._loops(self.resolved.structs[nested])
		            if limit < declared else None)
		base     = self._base_expression(struct, placement)
		return [
			"\t{",
			f"\t\tconst uint32_t check_at = {base};",
			"\t\tsitu_view_t whole;",
			"",
			"\t\tif (check_at < view.limit && situ_view_sub(view, check_at,"
			" situ_remaining_u32(view.limit, check_at), &whole) == SITU_OK",
			f"\t\t\t\t&& {ident(self.prefix, nested, 'nesting')}(whole"
			f"{self._child_args(struct, placement)}) > {bound}u) {{",
			*([f"\t\t\treturn {refused};"] if loops is None else
			  ["\t\t\t/* Unless it loops: then no limit would take it"
			   " (26.1254). */",
			   f"\t\t\treturn {loops}(whole) ? SITU_ERR_CONSTRAINT"
			   " : SITU_ERR_DEPTH;"]),
			"\t\t}",
			"\t}",
		]

	def _arm_run_elements(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Every element of a run of structs in an arm, under its value.

		`_element_validation`'s walk, from where the variant starts, and only
		where the discriminant selects the arm. After the arm is held to the
		frame, in the variant's own group, so a refusal names the variant --
		as every other refusal about an arm does (26.790).
		"""
		if placement.kind != "variant" or "." in placement.path[
				len(struct.name) + 1:]:
			return []
		arms  = arm_members(struct, placement)
		base  = self._base_expression(struct, placement)
		lines: list[str] = []
		for arm, member in arms:
			if member is None or not is_struct_run(self.resolved.structs,
			                                       member):
				continue
			# A variant that states its size frames its arm: the walk ends
			# where the variant does, and an element past it is BOUNDS
			# (openmlx4, 2026-11-19).
			if placement.size_expr is not None:
				size = ("situ_nonneg_u32(" + self._over_fields(
					struct, placement.size_expr, "view", bounded=True) + ")")
				# A `while` or delimited run's walk reads the frame's end
				# as the view's, so the variant's is put in its place: the
				# bytes after the variant are no elements (26.1683).
				walk = self._element_validation(
					struct, member, base, limit="arm_end", overrun=True)
				walk = [
					walk[0], walk[1], walk[2], walk[3],
					f"\t\tconst uint32_t arm_end = situ_advance_u32({base},"
					f" {size}, view.limit);",
					*[re.sub(r"\bview\.limit\b", "arm_end", line)
					  for line in walk[4:]],
				] if len(walk) > 4 and walk[3] == "\t{" else walk
			else:
				walk = self._element_validation(struct, member, base)
			if not any(_REFUSES.match(one) for one in walk):
				continue
			when = self._arm_present(struct, placement, arm)
			lines.extend([
				f"\tif ({when}) {{",
				*[f"\t{line}" if line else line for line in walk],
				"\t}",
			])
		return lines

	def _indexed_elements(self, struct: ResolvedStruct,
			placement: Placement) -> list[str]:
		"""Every element an `indexed` region's table reaches, validated.

		Through the region's own `_at`, which finds each one by its offset
		and narrows to its extent. An entry pointing where the frame does
		not hold an element is BOUNDS, as an element of a counted run the
		frame does not hold is (26.676): skipping it, as this first did,
		passed a cell whose payload overran the page (26.792).
		"""
		element = self.resolved.structs.get(placement.type_name or "")
		if (element is None
				or (self._arguments(element) and not placement.arguments)):
			return []
		# An element with nothing to refuse still has to be there: asked of
		# the others alone, an entry pointing past the frame was BOUNDS or
		# clean by whether its element had a constraint (26.1380).
		asks  = self._element_refuses(element)
		local = c_name(self._local(struct, placement))
		count = ident(self.prefix, struct.name, local, "count")
		at    = ident(self.prefix, struct.name, local, "at")
		check = ident(self.prefix, element.name, "check")
		# Offsets from the message are followed through the view's owner, as
		# a member placed by `at` is (26.1917).
		table = placement.index_table
		rooted = table is not None and table.base == "message"
		fetch  = (f"view.owner == NULL || {at}(view.owner, view" if rooted
		          else f"{at}(view")
		# `_at` narrows to the element's extent, so it exists only where
		# one can be measured.
		if not element.layout.is_fixed_size \
				and not has_computable_extent(self.resolved.structs, element):
			return []
		return [
			f"\t/* {placement.path}: each `{element.name}` its table"
			" reaches, through",
			"\t * its own validator (26.792). */",
			"\t{",
			f"\t\tconst uint32_t total = {count}(view);",
			"\t\tuint32_t i;",
			"",
			"\t\tfor (i = 0u; i < total; i++) {",
			"\t\t\tsitu_view_t one;",
			*(["\t\t\tsitu_err_t  err;"] if asks else []),
			"",
			f"\t\t\tif ({fetch}, i, &one) != SITU_OK) {{",
			"\t\t\t\treturn SITU_ERR_BOUNDS;",
			"\t\t\t}",
			*([f"\t\t\terr = {check}(one, NULL"
			   f"{self._child_args(struct, placement)});",
			   "\t\t\tif (err != SITU_OK) {",
			   "\t\t\t\treturn err;",
			   "\t\t\t}"] if asks else []),
			"\t\t}",
			"\t}",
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
			limit: str = "view.limit", overrun: bool = False,
			each: list[str] | None = None) -> list[str]:
		"""Every element of a run of structs, through its own validator, or
		`each` done at every one of them, for an arm's accessors (26.2064).

		This said "a loop on every parse, and a caller who wants it should
		walk the elements", and so a DNS label, an HTTP header field, a
		netlink attribute or an id3 frame was checked as a member and never
		as an element of the run that carries them -- 21 of the corpus's 26
		runs of structs hold an element with checks of its own. Set by the
		copyright holder: `validate` validates a run's elements (26.789).

		One walk, the run's own: an element is what the run's walk steps
		over, with the extent that walk gives it, so a record the frame
		does not hold ends the walk here as it ends the run (26.680). A
		refusal names the RUN, as a nested member's names the member --
		`which` says which member of this struct refused.

		Only where the element can refuse something, which keeps a run of
		plain records from gaining an id that can never be reported. A
		recursive element and one taking arguments are not walked yet.

		`limit` is where the run's frame ends, the view's by default. An
		arm of a variant that states its size ends where the variant does
		(26.1040); walked to the view's end it validated the bytes after the
		variant as elements and could not see one running past it
		(openmlx4's MFA MAP, 2026-11-19). `overrun` refuses such an element
		as BOUNDS rather than ending the walk, which a run with accessors
		gets from its `_fits` and an arm's run, having none, did not.
		"""
		nested  = placement.type_name or ""
		element = self.resolved.structs.get(nested)
		check   = ident(self.prefix, nested, "check")
		if element is None:
			return []
		# An element taking arguments is validated with the ones the run
		# hands it (0068); one with none to hand is not walked yet.
		args = self._child_args(struct, placement, index="n")
		more, none = self._steps(placement, limit=limit)
		if each is not None and self._arguments(element) and not args:
			return []
		if (self._arguments(element) and not args) \
				or each is None and not self._element_refuses(element):
			return [
				f"\t/* {placement.path} is a run of `{nested}`. Its elements are",
				"\t * not validated here: one has nothing to refuse, names",
				"\t * itself, or takes arguments (26.789). */",
			]
		extent = self._element_extent_call(element, args)
		if extent is None:
			return []
		if base is None:
			base = self._base_expression(struct, placement, gated=False)
		step  = [
			"\t\tat = at + size;",
			"\t\tn  = n + 1u;",
		]
		if placement.repeat_while is not None:
			cap  = ("" if placement.repeat_cap is None
			        else f" && n < {placement.repeat_cap}u")
			head = self._walk_prologue(base, cap, extent)
			step = [*step,
			        f"\t\tif (!({self._element_condition(element, placement, struct)})) {{",
			        "\t\t\tbreak;",
			        "\t\t}"]
		elif placement.delimiters:
			delims = tuple(placement.delimiters)
			syms, tables = self._record_symbols("terminator", delims)
			head = [
				*[f"\t{line}" for line in tables],
				*self._record_prologue(base, placement, syms, extent),
			]
		else:
			to_end = placement.sized_by == "remaining"
			head = [
				*([] if to_end else [
					f"\tconst uint32_t total = "
					f"{self._count_expression(struct, placement)};"]),
				f"\tuint32_t at = {base};",
				"\tuint32_t n  = 0u;",
				"",
				(f"\twhile (at < {limit}) {{" if to_end
				 else f"\twhile (n < total && {more}) {{"),
				"\t\tsitu_view_t element;",
				"\t\tuint32_t    size;",
				"",
				f"\t\tif (situ_view_sub(view, at, situ_remaining_u32({limit},"
				" at), &element) != SITU_OK) {",
				"\t\t\tbreak;",
				"\t\t}",
				f"\t\tsize = {extent};",
				*([f"\t\tif ({none}) {{",
				   "\t\t\tbreak;",
				   "\t\t}",
				   f"\t\tif (size > situ_remaining_u32({limit}, at)) {{",
				   "\t\t\treturn SITU_ERR_BOUNDS;",
				   "\t\t}"]
				  if overrun else
				  [f"\t\tif ({none} || size > situ_remaining_u32({limit},"
				   " at)) {",
				   "\t\t\tbreak;",
				   "\t\t}"]),
			]
		if each is not None:
			return [*head, *each, *step, "\t}"]
		body = [
			*head,
			"\t\t{",
			"\t\t\tsitu_view_t one;",
			"\t\t\tsitu_err_t  err = situ_view_sub(view, at, size, &one);",
			"",
			"\t\t\tif (err == SITU_OK) {",
			f"\t\t\t\terr = {check}(one, NULL{args});",
			"\t\t\t}",
			"\t\t\tif (err != SITU_OK) {",
			"\t\t\t\treturn err;",
			"\t\t\t}",
			"\t\t}",
			*step,
			"\t}",
			"\t(void)n;",
		]
		body = self._own_cursor(body)
		return [
			f"\t/* {placement.path}: each `{nested}` the run holds, through its",
			"\t * own validator. A refusal names the run, or the variant it",
			"\t * is an arm of (26.789, 26.790). */",
			"\t{",
			*[f"\t{line}" if line else line for line in body],
			"\t}",
		]

	# -- helpers --------------------------------------------------------

	def _local(self, struct: ResolvedStruct, placement: Placement) -> str:
		return placement.path[len(struct.name) + 1 :]

	def _field_ctype(self, placement: Placement) -> str:
		"""The C type a field's accessors use.

		An enum field exposes its typedef rather than the backing width: the
		backing type is mandatory so that the layout is fixed (section 8.7), not
		so that callers have to remember which width it was.
		"""
		if placement.type_name in self.enums:
			return f"{ident(self.prefix, placement.type_name)}_t"

		scalar = placement.scalar
		assert scalar is not None
		return self._ctype(scalar)

	def _ctype(self, scalar: ScalarType) -> str:
		if scalar.kind is ScalarKind.FLOAT:
			return {16: "uint16_t", 32: "float", 64: "double"}[scalar.bits]

		width = _storage_width(scalar.bits)
		return f"int{width}_t" if scalar.signed else f"uint{width}_t"


def _declared_once(lines: list[str]) -> list[str]:
	"""The header without a file-scope prototype it already holds.

	Each struct of a recursive cycle declares what the cycle's walks call
	ahead of their definitions, and the peers' declarations came once per
	struct: 683 repeats in six schemas, each a -Wredundant-decls warning
	in a consumer's build (26.1238). A second identical prototype says
	nothing the first did not, so it is the one dropped."""
	seen: set[str] = set()
	kept: list[str] = []
	for line in lines:
		if re.fullmatch(r"static inline [^{};]+\);", line):
			if line in seen:
				continue
			seen.add(line)
		kept.append(line)
	return kept


def _storage_width(bits: int) -> int:
	for width in WORD_WIDTHS:
		if bits <= width:
			return width
	return 64


def _all_ones(bits: int) -> str:
	return f"0x{(1 << bits) - 1:X}u"


def _has_attr(attrs: tuple[ast.Attr, ...], name: str) -> bool:
	return any(attr.name == name for attr in attrs)


#: One definition, in `traverse`, because this file held one of four
#: byte-identical copies (26.579).
_self_as = traverse.self_as


#: One definition, in `traverse`, for the reason the line above gives: this
#: was the second of six copies, and the writer at `--layer edit` needed a
#: third C caller to agree with both.
_reserved_policy = traverse.reserved_policy


def _order_suffix(endian: ast.Endian | None) -> str:
	"""Which byte-order helper a scalar accessor calls.

	`native` resolves to `ne`, whose host-order branch the *C* compiler folds.
	It deliberately does not resolve here: situc runs on the machine building
	the code, which is not the machine running it, and baking one order into
	the output would be wrong for every cross build without saying so.
	"""
	if endian is ast.Endian.NATIVE:
		return "ne"
	return "le" if endian is ast.Endian.LITTLE else "be"


def _bit_assembly(endian: ast.Endian | None) -> str:
	"""The same choice for widths that are not a word: u24, u48."""
	if endian is ast.Endian.NATIVE:
		return "ne"
	return "lsb" if endian is ast.Endian.LITTLE else "msb"

